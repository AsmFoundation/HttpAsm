using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_tls13_server_config_init (tls/config.asm): every refusal by its answer, the
/// Certificate message it builds octet for octet, the signature schemes it maps each key kind to
/// (RSA-PSS's encoding bound by the modulus' size, an RSASSA-PSS key's bound hash and minimum
/// salt), the library's defaults, and the sizes a connection needs, recomputed here.
/// </summary>
public sealed unsafe class TlsConfigTests
{
    /// <summary>A loaded private key in native memory, freed (and zeroed) with the object.</summary>
    internal sealed class LoadedKey : IDisposable
    {
        /// <summary>The key.</summary>
        public PrivateKey* Key { get; }

        /// <summary>Loads a key file.</summary>
        /// <param name="file">The key's DER or PEM.</param>
        public LoadedKey(byte[] file)
        {
            Key = (PrivateKey*)NativeMemory.AllocZeroed((nuint)sizeof(PrivateKey));
            fixed (byte* f = file)
            {
                Assert.True(Native.PrivateKeyLoad(Key, f, (nuint)file.Length) > 0, "the key loads");
            }
        }

        /// <summary>Zeroes and frees the key.</summary>
        public void Dispose()
        {
            new Span<byte>(Key, sizeof(PrivateKey)).Clear();
            NativeMemory.Free(Key);
        }
    }

    /// <summary>A random source that is never called (a configuration only needs one set).</summary>
    /// <param name="context">Unused.</param>
    /// <param name="output">Unused.</param>
    /// <param name="length">Unused.</param>
    /// <returns>-1.</returns>
    [UnmanagedCallersOnly]
    private static int Never(void* context, byte* output, nuint length) => -1;

    /// <summary>Sets a configuration's "in" fields before init (a pointer type cannot be a
    /// generic argument, so not an Action).</summary>
    /// <param name="config">The configuration.</param>
    internal delegate void Setter(TlsServerConfig* config);

    /// <summary>Runs init over a configuration set by the test, a buffer of the given size.</summary>
    /// <param name="key">The key (or null).</param>
    /// <param name="chain">The certificates.</param>
    /// <param name="set">Sets the "in" fields.</param>
    /// <param name="capacity">The buffer's octets.</param>
    /// <param name="config">The configuration after init.</param>
    /// <param name="message">The buffer's octets after init (the Certificate message).</param>
    /// <returns>init's answer.</returns>
    internal static int Init(PrivateKey* key, IReadOnlyList<byte[]> chain, Setter? set, int capacity, out TlsServerConfig config, out byte[] message)
    {
        TlsServerConfig* c = (TlsServerConfig*)NativeMemory.AllocZeroed((nuint)sizeof(TlsServerConfig));
        byte* buffer = (byte*)NativeMemory.AllocZeroed((nuint)Math.Max(1, capacity));
        try
        {
            c->Key = key;
            c->Random = &Never;
            set?.Invoke(c);
            int answer = TlsServerHarness.InitConfig(c, chain, buffer, (nuint)capacity);
            config = *c;
            message = new ReadOnlySpan<byte>(buffer, capacity).ToArray();
            return answer;
        }
        finally
        {
            NativeMemory.Free(buffer);
            NativeMemory.Free(c);
        }
    }

    /// <summary>
    /// The refusals, each by its answer: no key, no random source, no chain, a list over its
    /// bound (17 groups, 5 suites), a group or suite the engine lacks, a group given twice (RFC
    /// 9846 4.3.7: the EncryptedExtensions' supported_groups never holds one twice), a
    /// max_message under 512 (-1); a certificate that does not parse, a leaf whose key is not the configuration's
    /// (-2); a buffer too small (-3, certificate_length then the octets it needs). A max_message
    /// of 512 is taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1-11", "RFC9846-4.3.7-6#1")]
    public void RefusesWhatItMust()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential p256 = TlsInteropTests.Make("p256");
        TlsInteropTests.Credential other = TlsInteropTests.Make("p256");
        using var key = new LoadedKey(p256.Key);
        byte[][] chain = [p256.Certificate];
        int room = p256.Certificate.Length + 64;
        Assert.Equal(-1, Init(null, chain, null, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => c->Random = null, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, [], null, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => c->GroupCount = 17, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => { c->Groups[0] = 0x0200; c->GroupCount = 1; }, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => { c->Groups[0] = 0x0017; c->Groups[1] = 0x001D; c->Groups[2] = 0x0017; c->GroupCount = 3; },
            room, out _, out _));                                                                     // a group twice
        Assert.Equal(0, Init(key.Key, chain, c => { c->Groups[0] = 0x0017; c->Groups[1] = 0x001D; c->GroupCount = 2; }, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => c->SuiteCount = 5, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => { c->Suites[0] = 0x1304; c->SuiteCount = 1; }, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => c->MaxMessage = 511, room, out _, out _));
        Assert.Equal(-1, Init(key.Key, chain, c => c->Flags = 8, room, out _, out _));          // a flag the engine lacks
        Assert.Equal(-1, Init(key.Key, chain, c => c->Flags = 2 * TlsEngine.NoAltSvc, room, out _, out _));      // the one behind the last that it has
        Assert.Equal(0, Init(key.Key, chain, c => c->Flags = TlsEngine.NoAltSvc, room, out _, out _));
        Assert.Equal(0, Init(key.Key, chain, c => c->MaxMessage = 512, room, out TlsServerConfig small, out _));
        Assert.Equal(512u, small.MaxMessage);
        Assert.Equal(-2, Init(key.Key, [[0x30, 0x03, 0x02, 0x01, 0x01]], null, room, out _, out _));
        Assert.Equal(-2, Init(key.Key, [other.Certificate], null, room, out _, out _));
        Assert.Equal(-2, Init(key.Key, [p256.Certificate, [0x30, 0x00]], null, room, out _, out _));   // a second that does not parse
        Assert.Equal(-3, Init(key.Key, chain, null, 10, out TlsServerConfig tooSmall, out _));
        Assert.Equal((nuint)(8 + p256.Certificate.Length + 5), tooSmall.CertificateLength);
    }

    /// <summary>
    /// The chains init refuses past what a Certificate message can carry, or whose leaf no
    /// TLS 1.3 signer reads (-2 each): a certificate of 2^24 octets (cert_data is
    /// opaque&lt;1..2^24-1&gt;: refused before it is read), a chain whose message body would pass
    /// 2^24 - 1 octets (two certificates of 8.4 MB after the leaf: each reads, the sum does not
    /// fit the uint24), and a leaf whose subjectPublicKeyInfo carries a key the library has no
    /// signer for (X25519's, RFC 8410: the certificate reads, its key does not).
    /// </summary>
    [Fact]
    public void RefusesChainsNoCertificateMessageCarries()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential p256 = TlsInteropTests.Make("p256");
        using var key = new LoadedKey(p256.Key);
        int room = p256.Certificate.Length + 64;
        Assert.Equal(-2, Init(key.Key, [p256.Certificate, new byte[1 << 24]], null, room, out _, out _));

        using ECDsa issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        byte[] Issue(System.Security.Cryptography.X509Certificates.CertificateRequest request)
        {
            var generator = System.Security.Cryptography.X509Certificates.X509SignatureGenerator.CreateForECDsa(issuer);
            using var c = request.Create(new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=issuer"), generator,
                now.AddDays(-1), now.AddDays(1), [1, 2, 3]);
            return c.RawData;
        }

        // 8.4 MB of a private extension's value: twice, plus the leaf, over 2^24 - 1
        using ECDsa big = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var bigRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=big", big, HashAlgorithmName.SHA256);
        bigRequest.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509Extension("1.3.6.1.4.1.99999.1", new byte[8_400_000], false));
        byte[] large = Issue(bigRequest);
        Assert.True(8 + p256.Certificate.Length + 5 + 2 * (large.Length + 5) - 4 > 0xFFFFFF);
        Assert.Equal(-2, Init(key.Key, [p256.Certificate, large, large], null, room, out _, out _));

        // an X25519 public key (id-X25519, no parameters) in the leaf
        var x25519 = new System.Security.Cryptography.X509Certificates.PublicKey(new Oid("1.3.101.110"), null,
            new AsnEncodedData(RandomNumberGenerator.GetBytes(32)));
        byte[] leaf = Issue(new System.Security.Cryptography.X509Certificates.CertificateRequest(
            new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=localhost"), x25519, HashAlgorithmName.SHA256));
        Assert.Equal(-2, Init(key.Key, [leaf], null, leaf.Length + 64, out _, out _));
    }

    /// <summary>
    /// What init fills: the Certificate message (RFC 9846 4.5.1: an empty context, each entry
    /// its cert_data and no extensions) octet for octet for a chain of three, the library's
    /// groups and suites in order, max_message's default, and the sizes: output_min recomputed
    /// here from the file's rule (the flight at 63-octet records, the largest share of the
    /// groups, the retry, the ServerHello, the reserve), memory its sum with max_message.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1-7#1")]
    public void FillsWhatAConnectionNeeds()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = TlsInteropTests.Make("p256");
        byte[] second = TlsInteropTests.Make("p384").Certificate;
        byte[] third = TlsInteropTests.Make("rsa2048").Certificate;
        using var key = new LoadedKey(leaf.Key);
        byte[][] chain = [leaf.Certificate, second, third];
        Assert.Equal(0, Init(key.Key, chain, null, 8000, out TlsServerConfig config, out byte[] buffer));
        byte[] entries = [.. chain.SelectMany(c => (byte[])[(byte)(c.Length >> 16), (byte)(c.Length >> 8), (byte)c.Length, .. c, 0, 0])];
        byte[] body = [0, (byte)(entries.Length >> 16), (byte)(entries.Length >> 8), (byte)entries.Length, .. entries];
        byte[] expected = TlsTestClient.Message(11, body);
        Assert.Equal((nuint)expected.Length, config.CertificateLength);
        Assert.Equal(expected, buffer[..expected.Length]);
        Assert.Equal((uint)TlsEngine.DefaultGroups.Length, config.GroupCount);
        for (int i = 0; i < TlsEngine.DefaultGroups.Length; i++)
        {
            Assert.Equal(TlsEngine.DefaultGroups[i], config.Groups[i]);
        }

        Assert.Equal(3u, config.SuiteCount);
        Assert.Equal(TlsEngine.DefaultSuites, new[] { config.Suites[0], config.Suites[1], config.Suites[2] });
        Assert.Equal(16384u, config.MaxMessage);
        Assert.Equal(1ul << 6, config.Schemes);

        // output_min, by the file's rule: the flight's plaintext (EncryptedExtensions and a
        // CertificateRequest with 80 octets of room each - 4g's compress_certificate in a request
        // among them; EncryptedExtensions with 4f's ALPN besides, one name of 255 octets at most
        // and its 7 of framing - the Certificate, a CertificateVerify of the largest P-256
        // signature, Finished) at 63-octet records, then the retry (93), a change_cipher_spec (6),
        // the ServerHello (95, its pre_shared_key's 6 - 4e: a resumption's ServerHello carries it -
        // and the largest share: SecP384r1MLKEM1024's 1665), the reserve (64), a KeyUpdate's
        // record (27), rounded up to 64; memory adds max_message, rounded to 16. (The
        // pre_shared_key's 6 were left out here until 4g's larger request room moved the sum past
        // a multiple of 64: the rounding had hidden them.)
        long plain = expected.Length + (4 + 2 + 80 + 7 + 255) + (4 + 1 + 2 + 80) + (72 + 8) + (4 + 48);
        long records = (plain + 62) / 63;
        long outputMin = (plain + 22 * records + 1665 + 93 + 6 + 95 + 6 + 64 + 27 + 63) & ~63L;
        Assert.Equal((nuint)outputMin, config.OutputMin);
        Assert.Equal((nuint)((outputMin + 16384 + 15) & ~15L), config.Memory);

        // with client authentication (any of the flags: in the handshake, or only after it with
        // _POST, whose post-handshake answer needs the span as much), the peer-chain span beside
        // them: max_message more; output_min the same (its CertificateRequest was counted already)
        foreach (uint flags in new[]
        {
            TlsEngine.ClientAuthRequest, TlsEngine.ClientAuthRequire, TlsEngine.ClientAuthRequest | TlsEngine.ClientAuthRequire,
            TlsEngine.ClientAuthPost, TlsEngine.ClientAuthPost | TlsEngine.ClientAuthRequest,
        })
        {
            Assert.Equal(0, Init(key.Key, chain, c => c->Flags = flags, 8000, out TlsServerConfig asking, out _));
            Assert.Equal((nuint)outputMin, asking.OutputMin);
            Assert.Equal((nuint)((outputMin + 2 * 16384 + 15) & ~15L), asking.Memory);
        }
    }

    /// <summary>
    /// (M3 step 9) output_min holds TLS 1.2's flights too, by tls/server12.asm's own measures (tls/engine.inc's TE12_*,
    /// written out here): the full flight - a ServerHello at its longest (343 octets but its session id and SCT list),
    /// the Certificate (TLS 1.2's form no longer than the plain message), a ServerKeyExchange at its longest (1,169:
    /// P-521's point, an RSA-8192 signature), a CertificateRequest's room (64), a record header a 2^14 octets -, an
    /// abbreviated handshake's (1,465) and a full one's last flight (1,090: the ticket, ChangeCipherSpec, Finished),
    /// each with the alert reserve (64). A configuration whose TLS 1.3 peaks are small (X25519 alone, an Ed25519 key:
    /// TLS 1.3's rule as FillsWhatAConnectionNeeds recomputes it) grows to TLS 1.2's; with HTTPASM_TLS_TLS13_ONLY it
    /// keeps TLS 1.3's alone; memory adds max_message to either.
    /// </summary>
    [Fact]
    public void SizesTheOutputForTls12Flights()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ed = TlsOpenSslCliTests.Make("ed25519");
        using var key = new LoadedKey(ed.Key);
        static void X25519Alone(TlsServerConfig* c)
        {
            c->Groups[0] = TlsEngine.X25519;
            c->GroupCount = 1;
        }

        Assert.Equal(0, Init(key.Key, [ed.Certificate], X25519Alone, 4000, out TlsServerConfig both, out _));
        Assert.Equal(0, Init(key.Key, [ed.Certificate], c =>
        {
            X25519Alone(c);
            c->Flags = TlsEngine.Tls13Only;
        }, 4000, out TlsServerConfig only, out _));
        long certificate = (long)both.CertificateLength;
        // TLS 1.3's peaks: the flight at 63-octet records with Ed25519's 64-octet signature and X25519's 32-octet
        // share, the retry, the ServerHello, the reserve and a KeyUpdate; two sealed tickets (266 octets each)
        long plain = certificate + (4 + 2 + 80 + 7 + 255) + (4 + 1 + 2 + 80) + (64 + 8) + (4 + 48);
        long flight13 = plain + (22 * ((plain + 62) / 63)) + 32 + 93 + 6 + 95 + 6 + 64 + 27;
        long tickets13 = (2 * (266 + (22 * ((266 + 62) / 63)))) + 64 + 27;
        long peak13 = Math.Max(flight13, tickets13);
        // TLS 1.2's
        long full = certificate + 343 + 1169 + 64;
        full += (5 * (full >> 14)) + 5 + 64;
        long peak12 = Math.Max(full, Math.Max(1465 + 64, 1090 + 64));
        Assert.True(peak12 > peak13, $"TLS 1.2 {peak12}, TLS 1.3 {peak13}");     // (the case's point: TLS 1.2 sizes it)
        long outputMin = (Math.Max(peak13, peak12) + 63) & ~63L;
        Assert.Equal((nuint)outputMin, both.OutputMin);
        Assert.Equal((nuint)((outputMin + 16384 + 15) & ~15L), both.Memory);
        Assert.Equal((nuint)((peak13 + 63) & ~63L), only.OutputMin);
    }

    /// <summary>
    /// The schemes each key kind makes (RFC 9846 4.3.3): an RSA key of 2048 bits all three
    /// rsa_pss_rsae ones, one of 1024 bits not SHA-512's (its encoding needs 2 hLen + 2 = 130
    /// octets: emLen is 128); an RSASSA-PSS key without parameters the three rsa_pss_pss ones,
    /// one bound to SHA-256 with a 32-octet minimum salt only SHA-256's, one bound to SHA-256
    /// with a 64-octet minimum salt none (init refuses: -1, TLS's salt is the hash's length);
    /// each curve its ECDSA scheme; Ed25519 and Ed448 theirs.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.3-1#1")]
    public void MapsEachKeyToTheSchemesItMakes()
    {
        Platform.RequireLinuxX64();
        static (int Answer, ulong Schemes) For(byte[] keyFile, byte[] certificate)
        {
            using var key = new LoadedKey(keyFile);
            int answer = Init(key.Key, [certificate], null, certificate.Length + 64, out TlsServerConfig config, out _);
            return (answer, config.Schemes);
        }

        using (RSA rsa = RSA.Create(1024))
        {
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            Assert.Equal((0, 0b011ul), For(rsa.ExportPkcs8PrivateKey(), cert.RawData));
        }

        TlsInteropTests.Credential rsa2048 = TlsOpenSslCliTests.Make("rsa");
        Assert.Equal((0, 0b111ul), For(rsa2048.Key, rsa2048.Certificate));
        TlsInteropTests.Credential pss = TlsOpenSslCliTests.Make("rsa-pss");
        Assert.Equal((0, 0b111000ul), For(pss.Key, pss.Certificate));
        TlsInteropTests.Credential pss256 = TlsOpenSslCliTests.Make("rsa-pss-sha256");
        Assert.Equal((0, 0b1000ul), For(pss256.Key, pss256.Certificate));
        TlsInteropTests.Credential pssBigSalt = TlsOpenSslCliTests.Make("rsa-pss-sha256-salt64");
        Assert.Equal(-1, For(pssBigSalt.Key, pssBigSalt.Certificate).Answer);
        foreach ((string kind, int bit) in new[] { ("p256", 6), ("p384", 7), ("p521", 8), ("ed25519", 9), ("ed448", 10) })
        {
            TlsInteropTests.Credential c = TlsOpenSslCliTests.Make(kind);
            Assert.Equal((0, 1ul << bit), For(c.Key, c.Certificate));
        }
    }
}
