using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 5: PKCS #12 (RFC 7292) and encrypted private keys - crypto/pkcs12kdf.asm (Appendix B's
/// KDF, PBKDF1), asn1/pbe.asm (the password's forms, MAC verification, every decryption scheme,
/// EncryptedPrivateKeyInfo) and asn1/pkcs12.asm (the PFX, its bags, the key and the certificates in
/// chain order). Held to OpenSSL's own KDF output, to C# models written from the RFCs
/// (<see cref="Pkcs12Model"/>), to .NET's exports, and to files every writer made.
/// </summary>
public sealed unsafe class Pkcs12Tests
{
    /// <summary>The httpasm_pkcs12 struct is the library's (id 57), and the table ends after it.</summary>
    [Fact]
    public void StructureMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)Unsafe.SizeOf<Pkcs12>(), Native.StructSize(57));
        Assert.Equal(88u, Native.StructSize(57));
        Assert.Equal(0u, Native.StructSize(58));                    // past the table
    }

    // ---- RFC 7292 Appendix B's KDF ---------------------------------------------------------------

    /// <summary>
    /// The KDF agrees with OpenSSL's own (3.0.13's PKCS12KDF, run once and kept here, the password
    /// given as its BMPString): the classic SHA-1 vectors (the "smeg" and "queeg" passwords of
    /// RFC 7292's era, IDs 1, 2 and 3, 1 and 1,000 iterations, a 24-octet 3DES key in two digest
    /// rounds) and one case under each other hash of B.2's table - SHA-224, SHA-256 at 2,048
    /// iterations, SHA-384, SHA-512 at 70 octets (two rounds of 64, the second cut), SHA-512/224,
    /// SHA-512/256.
    /// </summary>
    /// <param name="hash">The hash id.</param>
    /// <param name="password">The password text.</param>
    /// <param name="salt">The salt (hex).</param>
    /// <param name="id">The purpose ID.</param>
    /// <param name="iterations">r.</param>
    /// <param name="expected">OpenSSL's output (hex).</param>
    [Theory]
    [InlineData(1, "smeg", "0A58CF64530D823F", 1, 1, "8AAAE6297B6CB04642AB5B077851284EB7128F1A2A7FBCA3")]
    [InlineData(1, "smeg", "0A58CF64530D823F", 2, 1, "79993DFE048D3B76")]
    [InlineData(1, "smeg", "0A58CF64530D823F", 3, 1, "9BA6EF317B8CB9F4760AB2FA2E51C066F0DCE645")]
    [InlineData(1, "queeg", "05DEC959ACFF72F7", 1, 1000, "ED2034E36328830FF09DF1E1A07DD357185DAC0D4F9EB3D4")]
    [InlineData(1, "queeg", "05DEC959ACFF72F7", 2, 1000, "11DEDAD7758D4860")]
    [InlineData(2, "1234", "0102030405060708", 3, 2048, "77D1600027994976BAA0A1C9815DD425620A11516F7B99A437933D60")]
    [InlineData(3, "1234", "0102030405060708", 3, 2048, "53F6ACB9C815E3F87C275F071B144A4FA171971CD2AAF5C9ACC575EBCE103EFA")]
    [InlineData(4, "secret", "0011223344556677", 1, 100, "8D6BDA0CBF9286F72ED231349028659172C4E44BBA61A9DB7C8876F57C1FFC8687105F04F27D4A5224D9ED327D4F8EA1")]
    [InlineData(5, "pass", "00112233", 1, 7, "FCFE26854F64230B2809E25A0E96D27F1682DA024B7BF9C6EBB33048676EA1D874D633F5BE1EB9A71FD51253581B0E157396AA5059364E7081FBC462559E481ED28A44673001")]
    [InlineData(6, "pass", "00112233", 2, 3, "50A17B83BBC9FA346B8324277F9181E41D7A6E56B915BC79FFD895C8")]
    [InlineData(7, "pass", "00112233", 3, 3, "22130DED5369C55B2AA89B6FBC79CEE2E134731A88A60614CE5AC5FC3A912DB6")]
    public void DerivesAsOpenSslDoes(int hash, string password, string salt, int id, int iterations, string expected)
    {
        Platform.RequireLinuxX64();
        byte[] want = Convert.FromHexString(expected);
        Assert.Equal(want, Kdf(hash, id, Pkcs12Model.Bmp(password), Convert.FromHexString(salt), iterations, want.Length));
        Assert.Equal(want, Pkcs12Model.Kdf(hash, (byte)id, Pkcs12Model.Bmp(password), Convert.FromHexString(salt), iterations, want.Length));
    }

    /// <summary>
    /// The KDF agrees with the model on 700 random cases - every hash, every ID, passwords of 0 to
    /// 1,026 octets and salts of 0 to 512 (so I of no blocks, of one, of many, and S or P empty),
    /// 1 to 4 iterations, and outputs of 1 to 200 octets (one round, several, the last cut) - and
    /// writes exactly the octets asked for (a guard octet after them stays). Then I of no blocks at
    /// all (an empty password, an empty salt) under every hash, past its first round: the update of
    /// I between rounds has nothing to add to (the random cases met that only where a round was
    /// enough).
    /// </summary>
    [Fact]
    public void DerivesAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7292);
        for (int c = 0; c < 700; c++)
        {
            int hash = 1 + (c % 7), id = 1 + (c / 7 % 3);
            int passwordLength = c % 5 == 0 ? 0 : random.Next(0, 1027), saltLength = c % 11 == 0 ? 0 : random.Next(0, 513);
            byte[] password = RandomNumberGenerator.GetBytes(passwordLength), salt = RandomNumberGenerator.GetBytes(saltLength);
            int iterations = random.Next(1, 5), length = random.Next(1, 201);
            Assert.True(Pkcs12Model.Kdf(hash, (byte)id, password, salt, iterations, length).AsSpan().SequenceEqual(Kdf(hash, id, password, salt, iterations, length)),
                $"hash {hash}, id {id}, password {passwordLength}, salt {saltLength}, r {iterations}, n {length}");
        }

        for (int hash = 1; hash <= 7; hash++)
        {
            Assert.True(Pkcs12Model.Kdf(hash, 3, [], [], 2, 200).AsSpan().SequenceEqual(Kdf(hash, 3, [], [], 2, 200)), $"hash {hash}: I of no blocks");
        }
    }

    /// <summary>The KDF refuses what httpasm.h names, writing nothing: hashes 0 and 8, IDs 0 and 4, 0
    /// iterations, a length of 0, a password of 1,027 octets, a salt of 513.</summary>
    [Fact]
    public void RefusesKdfArgumentsOutOfRange()
    {
        Platform.RequireLinuxX64();
        byte[] password = new byte[1027], salt = new byte[513], output = new byte[32];
        fixed (byte* p = password, s = salt, o = output)
        {
            Assert.Equal(-1, Native.Pkcs12Kdf(0, 1, p, 10, s, 8, 1, o, 32));
            Assert.Equal(-1, Native.Pkcs12Kdf(8, 1, p, 10, s, 8, 1, o, 32));
            Assert.Equal(-1, Native.Pkcs12Kdf(1, 0, p, 10, s, 8, 1, o, 32));
            Assert.Equal(-1, Native.Pkcs12Kdf(1, 4, p, 10, s, 8, 1, o, 32));
            Assert.Equal(-1, Native.Pkcs12Kdf(1, 1, p, 10, s, 8, 0, o, 32));
            Assert.Equal(-1, Native.Pkcs12Kdf(1, 1, p, 10, s, 8, 1, o, 0));
            Assert.Equal(-1, Native.Pkcs12Kdf(1, 1, p, 1027, s, 8, 1, o, 32));
            Assert.Equal(-1, Native.Pkcs12Kdf(1, 1, p, 10, s, 513, 1, o, 32));
            Assert.Equal(0, Native.Pkcs12Kdf(1, 1, p, 1026, s, 512, 1, o, 32));      // the bounds themselves
        }

        Assert.Equal(Pkcs12Model.Kdf(1, 1, new byte[1026], new byte[512], 1, 32), output);
    }

    /// <summary>PBKDF1 under SHA-1 (RFC 8018 5.1) as the model computes it - empty and long
    /// passwords, 1, 2 and 1,000 iterations - and 0 iterations refused.</summary>
    [Fact]
    [Requirement("RFC8018-C-p10")]
    public void DerivesPbkdf1AsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        foreach ((int length, int iterations) in new[] { (0, 1), (8, 1), (8, 2), (64, 1000), (513, 3) })
        {
            byte[] password = RandomNumberGenerator.GetBytes(length), salt = RandomNumberGenerator.GetBytes(8), output = new byte[16];
            fixed (byte* p = password, s = salt, o = output)
            {
                Assert.Equal(0, Native.Pbkdf1Sha1(p, (nuint)length, s, (ulong)iterations, o));
            }

            Assert.Equal(Pkcs12Model.Pbkdf1(password, salt, iterations), output);
        }

        byte[] none = new byte[16];
        fixed (byte* o = none)
        {
            Assert.Equal(-1, Native.Pbkdf1Sha1(o, 0, o, 0, o));
        }
    }

    // ---- the password's BMPString form ------------------------------------------------------------

    /// <summary>
    /// Every Unicode scalar value, U+0000 to U+10FFFF but the surrogates (1,112,064 of them), as a
    /// one-character password: its BMPString is .NET's UTF-16BE of it and 00 00 - two octets below
    /// U+10000, a surrogate pair's four above - and so are passwords of many characters mixed.
    /// </summary>
    [Fact]
    public void FormsTheBmpStringOfEveryCharacter()
    {
        Platform.RequireLinuxX64();
        byte[] output = new byte[64];
        Span<byte> utf8 = stackalloc byte[4];
        Span<char> utf16 = stackalloc char[2];
        for (int code = 0; code <= 0x10FFFF; code++)
        {
            if (code is >= 0xD800 and <= 0xDFFF)
            {
                continue;
            }

            var rune = new Rune(code);
            int n = rune.EncodeToUtf8(utf8);
            int units = rune.EncodeToUtf16(utf16);
            long written;
            fixed (byte* o = output, u = utf8)
            {
                written = Native.Pkcs12Password(o, 64, u, (nuint)n);
            }

            if (written != (2 * units) + 2 || output[0] != (byte)(utf16[0] >> 8) || output[1] != (byte)utf16[0]
                || (units == 2 && (output[2] != (byte)(utf16[1] >> 8) || output[3] != (byte)utf16[1]))
                || output[2 * units] != 0 || output[(2 * units) + 1] != 0)
            {
                Assert.Fail($"U+{code:X4}: {written} octets, {Convert.ToHexString(output, 0, 8)}");
            }
        }

        var random = new Random(9879);
        for (int c = 0; c < 2000; c++)
        {
            var text = new StringBuilder();
            for (int k = random.Next(0, 40); k > 0; k--)
            {
                int code = random.Next(4) switch
                {
                    0 => random.Next(0x20, 0x7F),
                    1 => random.Next(0x80, 0x800),
                    2 => random.Next(0x800, 0xD800),
                    _ => random.Next(0x10000, 0x110000),
                };
                text.Append(new Rune(code).ToString());
            }

            Assert.Equal(Pkcs12Model.Bmp(text.ToString()), Bmp(Encoding.UTF8.GetBytes(text.ToString())));
        }

        Assert.Equal([0, 0], Bmp([]));                              // the empty password: the terminator
    }

    /// <summary>
    /// What is not UTF-8 is refused (-1) with the output wiped: octets no sequence starts with (a
    /// lone continuation, C0, C1, F5-FF), sequences cut by the end, a continuation missing, overlong
    /// forms of 3 and 4 octets, the surrogates' encodings (ED A0 80 to ED BF BF), and U+110000;
    /// each found after valid characters too (the output's earlier units wiped as well). A
    /// capacity under 2 x length + 2 is refused before anything is written, and so is a length
    /// whose 2 x length + 2 would wrap (2^61 and up: the text a guard page, never read).
    /// </summary>
    [Fact]
    public void RefusesTextThatIsNotUtf8()
    {
        Platform.RequireLinuxX64();
        string[] bad =
        [
            "80", "BF", "C0AF", "C1BF", "F5808080", "FF", "C2", "E282", "F09F98", "C241", "E241AC", "F09F41AC",
            "E08080", "E09FBF", "F0808080", "F08FBFBF", "EDA080", "EDBFBF", "F4908080",
        ];
        foreach (string hex in bad)
        {
            foreach (byte[] text in new[] { Convert.FromHexString(hex), [.. "ok "u8, .. Convert.FromHexString(hex)] })
            {
                byte[] output = new byte[(2 * text.Length) + 2];
                Array.Fill(output, (byte)0x55);
                fixed (byte* o = output, t = text)
                {
                    Assert.True(Native.Pkcs12Password(o, (nuint)output.Length, t, (nuint)text.Length) == -1, hex);
                }

                // every octet written is wiped (zero), every other untouched (0x55): the first
                // unit's place at least was written
                Assert.True(output.All(b => b is 0 or 0x55) && output[0] == 0 && output[1] == 0,
                    $"{hex}: the output not wiped: {Convert.ToHexString(output)}");
            }
        }

        // (the exact capacity into a buffer of exactly that size: a capacity larger than the buffer
        // handed over would let the library write past it - an earlier version of this test did)
        byte[] small = new byte[7], exact = new byte[8];
        fixed (byte* o = small, e = exact, t = "abc"u8)
        {
            Assert.Equal(-1, Native.Pkcs12Password(o, 7, t, 3));      // 2 x 3 + 2 = 8
            Assert.Equal(8, Native.Pkcs12Password(e, 8, t, 3));
            Assert.Equal("0061006200630000", Convert.ToHexString(exact));
        }

        using var guard = new GuardedBuffer();
        fixed (byte* e = exact)
        {
            Assert.Equal(-1, Native.Pkcs12Password(e, nuint.MaxValue, guard.AtPageEnd([]), (nuint)1 << 61));
        }
    }

    // ---- files .NET writes -----------------------------------------------------------------------

    /// <summary>
    /// .NET's own exports open: an RSA certificate with its key under each of
    /// Pkcs12ExportPbeParameters' choices - PBES2 with AES-256-CBC and HMAC-SHA256 (MAC SHA-256),
    /// and the legacy 3DES with SHA-1 (MAC SHA-1) - the key prepared (its public half the
    /// certificate's), the certificate's DER as written, a chain of one, the MAC and encryptions
    /// reported. The wrong password: -2, the key all zeros.
    /// </summary>
    [Fact]
    [Requirement("RFC7292-4-p7", "RFC7292-4.2-p3")]
    public void OpensWhatDotNetExports()
    {
        Platform.RequireLinuxX64();
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=PKCS12 Leaf", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        foreach ((Pkcs12ExportPbeParameters scheme, uint mac, uint encryptions) in new[]
        {
            (Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, (uint)Abi.HashSha256, 0x001u),
            (Pkcs12ExportPbeParameters.Pkcs12TripleDesSha1, (uint)Abi.HashSha1, 0x010u),
        })
        {
            byte[] pfx = certificate.ExportPkcs12(scheme, "correct horse");
            Opened opened = Open(pfx, "correct horse");
            Assert.True(opened.Answer == 1, $"{scheme}: {opened.Answer}");
            Assert.Equal((1u, mac, encryptions), (opened.Report.Mac, opened.Report.MacHash, opened.Report.Encryptions & encryptions));
            Assert.Equal(certificate.RawData, Assert.Single(opened.Certificates));
            Assert.Equal(1u, (uint)opened.Report.Chain);
            Assert.True(opened.KeyMatches(certificate.RawData), $"{scheme}: the key is not the certificate's");

            Opened wrong = Open(pfx, "wrong horse");
            Assert.Equal(-2, wrong.Answer);
            Assert.True(wrong.KeyAllZeros);
        }
    }

    // ---- every scheme, every MAC, every encoding -------------------------------------------------

    /// <summary>
    /// Every encryption the library opens, each a file whose key bag and certificate SafeContents
    /// are both under it, in DER and in BER (indefinite lengths, every OCTET STRING in segments,
    /// encryptedContent in BER's constructed form): PBES2 under each of RFC 8018's seven PRFs, with
    /// AES-128, -192 and -256, 3DES and DES; RC2 under every RC2ParameterVersion (160: 40 bits, 120:
    /// 64, 58: 128, 256 and 1,024 as themselves, absent: 32) and key lengths of 4 to 128 octets;
    /// keyLength written; the PRF left to its DEFAULT (SHA-1); RFC 7292 C's four PBEs; PBES1 under
    /// SHA-1 with DES and RC2. Each opens to the P-256 key and its certificate, the scheme's bit in
    /// encryptions.
    /// </summary>
    [Fact]
    [Requirement("RFC7292-4-p7", "RFC7292-4.2-p3", "RFC7292-D-p17", "RFC7292-D-p20", "RFC8018-A.2-p4", "RFC8018-C-p15", "RFC8018-B.2.3-p5",
        "RFC8018-C-p40")]
    public void OpensEveryEncryptionScheme()
    {
        Platform.RequireLinuxX64();
        var schemes = new List<(string Name, Encryption Scheme, uint Bit)>();
        for (int prf = 1; prf <= 7; prf++)
        {
            schemes.Add(($"PBES2 AES-256, PRF {prf}", new(Pbe.Pbes2, prf, Iterations: 64), 0x001));
        }

        foreach ((string cipher, uint bit) in new[] { ("aes128", 0x001u), ("aes192", 0x001u), ("des3", 0x002u), ("des", 0x004u) })
        {
            schemes.Add(($"PBES2 {cipher}", new(Pbe.Pbes2, Cipher: cipher, Iterations: 64), bit));
        }

        foreach ((int? version, int? keyLength) in new (int?, int?)[] { (58, null), (58, 16), (160, 5), (120, 8), (256, 32), (null, 4), (1024, 128) })
        {
            schemes.Add(($"PBES2 RC2, version {version}, key {keyLength}", new(Pbe.Pbes2, Cipher: "rc2", Iterations: 64, KeyLength: keyLength, Rc2Version: version), 0x008));
        }

        schemes.Add(("PBES2, keyLength written", new(Pbe.Pbes2, Iterations: 64, KeyLength: 32), 0x001));
        schemes.Add(("PBES2, the PRF by default", new(Pbe.Pbes2, Prf: Abi.HashSha1, Iterations: 64, PrfAbsent: true), 0x001));
        schemes.Add(("PKCS #12 3DES", new(Pbe.P12TripleDes, Iterations: 64), 0x010));
        schemes.Add(("PKCS #12 2-key 3DES", new(Pbe.P12TwoKeyTripleDes, Iterations: 64), 0x020));
        schemes.Add(("PKCS #12 RC2-128", new(Pbe.P12Rc2With128, Iterations: 64), 0x040));
        schemes.Add(("PKCS #12 RC2-40", new(Pbe.P12Rc2With40, Iterations: 64), 0x080));
        schemes.Add(("PBES1 SHA-1 DES", new(Pbe.Pbes1Sha1Des, Iterations: 64), 0x100));
        schemes.Add(("PBES1 SHA-1 RC2", new(Pbe.Pbes1Sha1Rc2, Iterations: 64), 0x200));
        var random = new Random(8018);
        var failures = new List<string>();
        foreach (bool ber in new[] { false, true })
        {
            foreach ((string name, Encryption scheme, uint bit) in schemes)
            {
                PfxSpec spec = new([new([new Bag("shrouded", Keys.LeafKey, [1], scheme)]), new([new Bag("cert", Keys.Leaf, [1])], scheme)],
                    new MacSpec(Iterations: 64), "scheme pass", ber);
                Opened opened = Open(Pkcs12Factory.Make(spec, random), "scheme pass");
                if (opened.Answer != KeyP256 || opened.Report.Encryptions != bit || opened.Certificates.Count != 1
                    || !opened.Certificates[0].AsSpan().SequenceEqual(Keys.Leaf) || !opened.KeyMatches(Keys.Leaf))
                {
                    failures.Add($"{name}{(ber ? " (BER)" : "")}: answer {opened.Answer}, encryptions {opened.Report.Encryptions:X}, {opened.Certificates.Count} certificates");
                }
            }
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));
    }

    /// <summary>
    /// Every MAC: RFC 7292's HMAC under each of Appendix B's seven hashes, its digest algorithm's
    /// parameters NULL or absent, iterations written or left to their DEFAULT of 1; RFC 9879's PBMAC1
    /// under PRFs and schemes of every size (keyLength 20 to 64, the HMAC's output size or not: 5-2#2's
    /// SHOULD is the writer's; PBKDF2 under HMAC-SHA-1 too, which 7-1#1 says implementations SHOULD NOT
    /// write - a reader takes the file its writer chose, the same paragraph calling attacks on SHA-1's
    /// HMAC impractical), MacData's iterations 0 there. PBMAC1 ignores MacData's macSalt and iterations
    /// whatever a writer left in them (4-2.1.3#1, 4-2.1.4#1): a salt other than PBKDF2's, an empty one
    /// (against 4-2.1.3#2's SHOULD NOT), a count of 0 (against 4-2.1.4#2's SHOULD) and one of 2^31 - 1
    /// (no work spent on it) verify alike. Each reports its kind and hash; each with one MAC octet
    /// changed is the wrong password's -2. PBMAC1 refuses (-1) keyLength absent (5-2#4), under 20
    /// octets (9-3#2's RECOMMENDED refusal) and over 64 (this library's bound); and answers -4 for what
    /// it MAY carry and this library does not implement - SHA-3's HMACs as the scheme or the PRF
    /// (5-1#3), another KDF (5-1#4: scrypt) - and for what it MUST NOT use (7-1#2): a digest of 160
    /// bits or less but SHA-1's, HMAC-MD5 and HMAC-RIPEMD-160, as either.
    /// </summary>
    [Fact]
    [Requirement("RFC9879-4-2.1.1", "RFC9879-4-2.1.2", "RFC9879-4-2.1.3#1", "RFC9879-4-2.1.3#2", "RFC9879-4-2.1.4#1", "RFC9879-4-2.1.4#2",
        "RFC9879-5-1#1", "RFC9879-5-1#2", "RFC9879-5-1#3", "RFC9879-5-1#4", "RFC9879-5-2#1", "RFC9879-5-2#2", "RFC9879-5-2#3", "RFC9879-5-2#4",
        "RFC9879-6-1", "RFC9879-7-1#1", "RFC9879-7-1#2", "RFC9879-9-3#1", "RFC9879-9-3#2")]
    public void VerifiesEveryMac()
    {
        Platform.RequireLinuxX64();
        var random = new Random(9879);
        var cases = new List<(string Name, MacSpec Mac, uint Kind)>();
        for (int hash = 1; hash <= 7; hash++)
        {
            cases.Add(($"HMAC {hash}", new MacSpec(Hash: hash, Iterations: 100), 1));
            cases.Add(($"HMAC {hash}, parameters absent", new MacSpec(Hash: hash, Iterations: 100, NullParameters: false), 1));
        }

        cases.Add(("HMAC, iterations by default", new MacSpec(IterationsAbsent: true), 1));
        foreach ((int prf, int hash, int keyLength) in new[] { (3, 3, 32), (5, 5, 64), (1, 3, 20), (2, 4, 48), (6, 7, 32), (7, 6, 28), (4, 2, 64) })
        {
            cases.Add(($"PBMAC1 PRF {prf}, HMAC {hash}, key {keyLength}", new MacSpec(true, hash, 100, Prf: prf, KeyLength: keyLength, MacDataIterations: 0), 2));
        }

        // macSalt and MacData's iterations are ignored: another salt than PBKDF2's, an empty one, counts of 0 and
        // 2^31 - 1 (a reader that took the count would spend 2^31 iterations, or refuse it as work)
        foreach ((byte[] macSalt, int iterations) in new (byte[], int)[] { ([1, 2, 3], 0), ([], 1), (new byte[20], int.MaxValue) })
        {
            cases.Add(($"PBMAC1, macSalt of {macSalt.Length} octets, MacData iterations {iterations}",
                new MacSpec(true, 3, 100, MacSalt: macSalt, MacDataIterations: iterations), 2));
        }

        var failures = new List<string>();
        foreach ((string name, MacSpec mac, uint kind) in cases)
        {
            // (every other file in BER: MacData, PBMAC1's parameters and the digest in segments)
            PfxSpec spec = new([new([new Bag("key", Keys.LeafKey), new Bag("cert", Keys.Leaf)])], mac, "mac pass", Ber: cases.IndexOf((name, mac, kind)) % 2 == 1);
            Opened opened = Open(Pkcs12Factory.Make(spec, random), "mac pass");
            if (opened.Answer != KeyP256 || opened.Report.Mac != kind || opened.Report.MacHash != (uint)mac.Hash)
            {
                failures.Add($"{name}: answer {opened.Answer}, mac {opened.Report.Mac}/{opened.Report.MacHash}");
            }

            Opened wrong = Open(Pkcs12Factory.Make(spec with { Mac = mac with { Wrong = true } }, random), "mac pass");
            if (wrong.Answer != -2 || !wrong.KeyAllZeros)
            {
                failures.Add($"{name}, a MAC octet changed: {wrong.Answer}");
            }
        }

        foreach (int? keyLength in new int?[] { null, 19, 65 })
        {
            PfxSpec spec = new([new([new Bag("cert", Keys.Leaf)])], new MacSpec(true, KeyLength: keyLength, Iterations: 10), "mac pass");
            int answer = Open(Pkcs12Factory.Make(spec, random), "mac pass").Answer;
            if (answer != -1)
            {
                failures.Add($"PBMAC1 keyLength {keyLength?.ToString() ?? "absent"}: {answer}");
            }
        }

        // hmacWithSHA3-256 (NIST's 2.16.840.1.101.3.4.2.14), id-scrypt (RFC 7914), hmacWithMD5 (RSADSI's
        // 1.2.840.113549.2.6) and HMAC-RIPEMD-160 (RFC 2857): -4, before any work (the MAC itself is PBKDF2's here)
        foreach ((string name, MacSpec refused) in new (string, MacSpec)[]
        {
            ("hmacWithSHA3-256 as the scheme", new MacSpec(true, Iterations: 10, SchemeOid: "2.16.840.1.101.3.4.2.14")),
            ("hmacWithSHA3-256 as the PRF", new MacSpec(true, Iterations: 10, PrfOid: "2.16.840.1.101.3.4.2.14")),
            ("scrypt as the KDF", new MacSpec(true, Iterations: 10, KdfOid: "1.3.6.1.4.1.11591.4.11")),
            ("hmacWithMD5 as the scheme", new MacSpec(true, Iterations: 10, SchemeOid: "1.2.840.113549.2.6")),
            ("hmacWithMD5 as the PRF", new MacSpec(true, Iterations: 10, PrfOid: "1.2.840.113549.2.6")),
            ("HMAC-RIPEMD-160 as the scheme", new MacSpec(true, Iterations: 10, SchemeOid: "1.3.6.1.5.5.8.1.4")),
            ("HMAC-RIPEMD-160 as the PRF", new MacSpec(true, Iterations: 10, PrfOid: "1.3.6.1.5.5.8.1.4")),
        })
        {
            Opened opened = Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)])], refused, "mac pass"), random), "mac pass");
            if (opened.Answer != -4 || opened.Report.Work != 0)
            {
                failures.Add($"PBMAC1 with {name}: {opened.Answer}, work {opened.Report.Work}");
            }
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));
    }

    /// <summary>
    /// RFC 9879 Appendix A's files, read from the pinned RFC itself (password "1234"): A.1 (SHA-256
    /// HMAC and PRF) MUST be readable, A.2 (SHA-256 HMAC, SHA-512 PRF) and A.3 (SHA-512 HMAC and PRF)
    /// SHOULD be - all three are, each a key and a certificate under PBMAC1; A.4 (an incorrect
    /// iteration count) and A.5 (an incorrect salt) MUST NOT be when integrity is verified: the MAC
    /// differs (-2); A.6 (keyLength missing) MUST NOT be: refused (-1).
    /// </summary>
    [Fact]
    [Requirement("RFC9879-A.1-1", "RFC9879-A.2-1", "RFC9879-A.3-1", "RFC9879-A.4-1", "RFC9879-A.5-1", "RFC9879-A.6-1")]
    public void ReadsRfc9879sTestVectors()
    {
        Platform.RequireLinuxX64();
        string xml = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "specs", "rfc", "rfc9879.xml"));
        var files = System.Text.RegularExpressions.Regex.Matches(xml, "<sourcecode type=\"test-vectors\"[^>]*>(.*?)</sourcecode>",
                System.Text.RegularExpressions.RegexOptions.Singleline)
            .Select(m => Convert.FromBase64String(System.Text.RegularExpressions.Regex.Replace(m.Groups[1].Value, "\\s", "")))
            .ToList();
        Assert.Equal(6, files.Count);
        for (int a = 0; a < 3; a++)
        {
            Opened opened = Open(files[a], "1234");
            Assert.True(opened.Answer > 0 && opened.Report.Mac == 2 && opened.Certificates.Count >= 1, $"A.{a + 1}: {opened.Answer}, mac {opened.Report.Mac}");
            Assert.True(opened.KeyMatches(opened.Certificates[0]), $"A.{a + 1}: the key is not the first certificate's");
        }

        Assert.Equal(-2, Open(files[3], "1234").Answer);
        Assert.Equal(-2, Open(files[4], "1234").Answer);
        Assert.Equal(-1, Open(files[5], "1234").Answer);
    }

    /// <summary>
    /// The files OpenSSL (3.0.13 and 3.5.9), Windows' own writer (crypt32) and Java's keytool (21,
    /// 21 in its legacy mode, 8) wrote - every era's defaults and every option that changes a
    /// file's shape (data/pkcs12/make-*.sh, make-windows.cs) - each opens to its key (its
    /// certificate's), its certificates (the leaf first, then its issuers, each as written in the
    /// companion .crt), its chain, and the MAC and encryptions OpenSSL's own -info names;
    /// -nomac's file only under HTTPASM_PKCS12_ALLOW_NO_MAC (-5 without), and each wrong password
    /// refused.
    /// </summary>
    [Fact]
    [Requirement("RFC7292-4-p7", "RFC9879-5-1#1")]
    public void OpensFilesEveryWriterMade()
    {
        Platform.RequireLinuxX64();
        const string P = "P12 pass";
        string[] ossl = ["leaf.crt", "int.crt", "ca.crt"];
        (string File, string Password, uint Flags, int Kind, string[] Certificates, int Chain, uint Mac, uint MacHash, uint Encryptions, uint Keys)[] files =
        [
            ("ossl30-default.p12", P, 0, KeyP256, ossl, 3, 1, 3, 0x001, 1),
            ("ossl30-legacy.p12", P, 0, KeyP256, ossl, 3, 1, 1, 0x090, 1),
            ("ossl30-2des-rc2-128.p12", P, 0, KeyP256, ossl, 3, 1, 1, 0x060, 1),
            ("ossl30-descert.p12", P, 0, KeyP256, ossl, 3, 1, 1, 0x010, 1),
            ("ossl30-aes128-aes192.p12", P, 0, KeyP256, ossl, 3, 1, 1, 0x001, 1),
            ("ossl30-pbes2-des3.p12", P, 0, KeyP256, ossl, 3, 1, 4, 0x002, 1),
            ("ossl30-pbes2-des-rc2.p12", P, 0, KeyP256, ossl, 3, 1, 5, 0x00C, 1),
            ("ossl30-unencrypted.p12", P, 0, KeyP256, ossl, 3, 1, 3, 0, 1),
            ("ossl30-nomac.p12", P, 1, KeyP256, ossl, 3, 0, 0, 0x001, 1),
            ("ossl30-noiter.p12", P, 0, KeyP256, ossl, 3, 1, 3, 0x001, 1),
            ("ossl30-empty-password.p12", "", 0, KeyP256, ossl, 3, 1, 3, 0x001, 1),
            ("ossl30-certificates-only.p12", P, 0, 0, ["int.crt", "ca.crt"], 0, 1, 3, 0x001, 0),
            ("ossl30-rsa.p12", P, 0, KeyRsa, ["leaf-rsa.crt", "int.crt", "ca.crt"], 3, 1, 3, 0x001, 1),
            ("ossl35-default.p12", P, 0, KeyP256, ossl, 3, 1, 3, 0x001, 1),
            ("ossl35-pbmac1-sha256.p12", P, 0, KeyP256, ossl, 3, 2, 3, 0x001, 1),
            ("ossl35-pbmac1-sha512.p12", P, 0, KeyP256, ossl, 3, 2, 5, 0x001, 1),
            ("windows-ecdsa.pfx", P, 0, KeyP256, ["windows-ecdsa.crt"], 1, 1, 1, 0x010, 1),
            ("windows-rsa.pfx", P, 0, KeyRsa, ["windows-rsa.crt"], 1, 1, 1, 0x010, 1),
            // (Windows wrote the root's key bag first: the first key is the one loaded, the root's
            // certificate its own and self-issued - a chain of 1 - the leaf after it)
            ("windows-chain.pfx", P, 0, KeyP256, ["windows-root.crt", "windows-ecdsa.crt"], 1, 1, 1, 0x010, 2),
            ("java21.p12", P, 0, KeyP256, ["java21.crt"], 1, 1, 3, 0x001, 1),
            ("java21-legacy.p12", P, 0, KeyP256, ["java21-legacy.crt"], 1, 1, 1, 0x090, 1),
            ("java8.p12", P, 0, KeyP256, ["java8.crt"], 1, 1, 3, 0x001, 1),
        ];
        var failures = new List<string>();
        foreach (var f in files)
        {
            byte[] pfx = File.ReadAllBytes(Fixture(f.File));
            Opened opened = Open(pfx, f.Password, f.Flags);
            byte[][] expected = f.Certificates.Select(c => Pem(File.ReadAllText(Fixture(c)))).ToArray();
            bool certificatesOk = f.Kind == 0
                ? opened.Certificates.Count == expected.Length && expected.All(e => opened.Certificates.Any(c => c.AsSpan().SequenceEqual(e)))
                : opened.Certificates.Count == expected.Length && expected.Zip(opened.Certificates).All(p => p.First.AsSpan().SequenceEqual(p.Second));
            if (opened.Answer != f.Kind || !certificatesOk || (int)opened.Report.Chain != f.Chain || opened.Report.Mac != f.Mac
                || opened.Report.MacHash != f.MacHash || opened.Report.Encryptions != f.Encryptions || opened.Report.Keys != f.Keys
                || (f.Kind > 0 && !opened.KeyMatches(expected[0])))
            {
                failures.Add($"{f.File}: answer {opened.Answer}, {opened.Certificates.Count} certificates ({certificatesOk}), chain {opened.Report.Chain}, "
                    + $"mac {opened.Report.Mac}/{opened.Report.MacHash}, encryptions {opened.Report.Encryptions:X}, keys {opened.Report.Keys}");
            }

            Opened wrong = Open(pfx, "not the password", f.Flags);
            if (f.Mac != 0 && wrong.Answer != -2)
            {
                failures.Add($"{f.File}, the wrong password: {wrong.Answer}");
            }
        }

        if (Open(File.ReadAllBytes(Fixture("ossl30-nomac.p12")), P).Answer != -5)
        {
            failures.Add("ossl30-nomac.p12 without HTTPASM_PKCS12_ALLOW_NO_MAC: not -5");
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));
    }

    // ---- the certificates' order, the bags ------------------------------------------------------

    /// <summary>
    /// The key's certificate first, then its issuers (RFC 5280 7.1's names), then the rest in the
    /// file's order: a chain written backwards; one with an unrelated certificate first; one whose
    /// intermediate is missing (chain 1, the rest after); a key with two certificates of its own
    /// public key, the one whose localKeyId is the key's chosen (and without localKeyIds, the
    /// first); a localKeyId pointing at a certificate of another key (the public key decides); no
    /// key, and key NULL (the file's order, chain 0); a chain of 20 certificates (16 ordered:
    /// HTTPASM_PKCS12_CHAIN_MAX).
    /// </summary>
    [Fact]
    public void OrdersTheKeysChainFirst()
    {
        Platform.RequireLinuxX64();
        var random = new Random(5280);
        List<byte[]> Order(IReadOnlyList<Bag> bags, out int chain, out int answer, bool withKey = true)
        {
            Opened opened = Open(Pkcs12Factory.Make(new PfxSpec([new(bags)], new MacSpec(Iterations: 10), "order"), random), "order", withKey: withKey);
            chain = (int)opened.Report.Chain;
            answer = opened.Answer;
            return opened.Certificates;
        }

        Bag key = new("key", Keys.LeafKey);
        Bag root = new("cert", Keys.Root), intermediate = new("cert", Keys.Intermediate), leaf = new("cert", Keys.Leaf), other = new("cert", Keys.Other);
        Assert.Equal([Keys.Leaf, Keys.Intermediate, Keys.Root], Order([root, intermediate, key, leaf], out int chain, out int answer));
        Assert.Equal((3, KeyP256), (chain, answer));
        Assert.Equal([Keys.Leaf, Keys.Intermediate, Keys.Root, Keys.Other], Order([other, root, leaf, key, intermediate], out chain, out _));
        Assert.Equal(3, chain);
        Assert.Equal([Keys.Leaf, Keys.Root], Order([key, root, leaf], out chain, out _));
        Assert.Equal(1, chain);

        // two certificates of the leaf's key: the localKeyId decides, else the first
        Assert.Equal([Keys.LeafAgain, Keys.Intermediate, Keys.Root, Keys.Leaf],
            Order([new Bag("key", Keys.LeafKey, [2]), new Bag("cert", Keys.Leaf, [1]), root, new Bag("cert", Keys.LeafAgain, [2]), intermediate], out chain, out _));
        Assert.Equal(3, chain);
        Assert.Equal([Keys.Leaf, Keys.Intermediate, Keys.Root, Keys.LeafAgain], Order([key, new Bag("cert", Keys.Leaf), root, new Bag("cert", Keys.LeafAgain), intermediate], out _, out _));

        // a localKeyId that is a prefix of the key's is no match: the whole of it, its length too
        Assert.Equal(Keys.LeafAgain, Order([new Bag("key", Keys.LeafKey, [2, 9]), new Bag("cert", Keys.Leaf, [2]), new Bag("cert", Keys.LeafAgain, [2, 9]),
            intermediate, root], out chain, out _)[0]);
        Assert.Equal(3, chain);
        Assert.Equal([Keys.Leaf, Keys.Other], Order([new Bag("key", Keys.LeafKey, [7]), new Bag("cert", Keys.Other, [7]), leaf], out chain, out _));
        Assert.Equal(1, chain);

        // no key: the file's order
        Assert.Equal([Keys.Root, Keys.Leaf, Keys.Intermediate], Order([root, leaf, intermediate], out chain, out answer));
        Assert.Equal((0, 0), (chain, answer));
        Assert.Equal([Keys.Root, Keys.Leaf, Keys.Intermediate], Order([root, leaf, key, intermediate], out chain, out answer, withKey: false));
        Assert.Equal((0, 0), (chain, answer));

        // a long chain: 16 ordered, the rest after in the file's order
        List<Bag> longChain = [new Bag("key", Keys.LongChainKey)];
        longChain.AddRange(Enumerable.Reverse(Keys.LongChain).Select(c => new Bag("cert", c)));
        List<byte[]> ordered = Order(longChain, out chain, out _);
        Assert.Equal(16, chain);
        Assert.Equal(Keys.LongChain.Take(16), ordered.Take(16));
        Assert.Equal(Enumerable.Reverse(Keys.LongChain.Skip(16).ToArray()), ordered.Skip(16));
    }

    /// <summary>
    /// Every bag a SafeContents holds: a keyBag in the clear (and one inside an encrypted
    /// SafeContents), crlBag, secretBag, an sdsiCertificate's certBag and a bag type of no RFC -
    /// skipped and counted; safeContentsBag followed 1 to 4 levels deep (5 refused); a second key
    /// counted, not loaded; friendlyName and a localKeyId past 64 octets read past. The work areas
    /// of the room are zero afterwards (a keyBag decrypted there in the clear is wiped). With key
    /// NULL a pkcs8ShroudedKeyBag is counted and left encrypted: the answer 0, its decryption's work
    /// never spent (the MAC's alone reported).
    /// </summary>
    [Fact]
    [Requirement("RFC7292-4.2-p3", "RFC7292-D-p20")]
    public void TakesEveryKindOfBag()
    {
        Platform.RequireLinuxX64();
        var random = new Random(4);
        Encryption aes = new(Pbe.Pbes2, Iterations: 10);
        foreach (bool ber in new[] { false, true })
        {
            PfxSpec spec = new(
            [
                new([new Bag("crl"), new Bag("secret"), new Bag("sdsi"), new Bag("unknown"), new Bag("cert", Keys.Leaf, FriendlyName: "the leaf")]),
                new([new Bag("key", Keys.LeafKey, new byte[65]), new Bag("key", Keys.OtherKey)], aes),
            ], new MacSpec(Iterations: 10), "bags", ber);
            Opened opened = Open(Pkcs12Factory.Make(spec, random), "bags");
            Assert.True((KeyP256, 4u, 2u, 1) == (opened.Answer, opened.Report.Skipped, opened.Report.Keys, (int)opened.Report.Chain),
                $"BER {ber}: {opened.Answer}, skipped {opened.Report.Skipped}, keys {opened.Report.Keys}, chain {opened.Report.Chain}");
            Assert.True(opened.KeyMatches(Keys.Leaf));
            Assert.True(opened.WorkAreasZero, "the room's work areas were not wiped");

            for (int depth = 1; depth <= 5; depth++)
            {
                Bag inner = new("cert", Keys.Leaf);
                for (int d = 0; d < depth; d++)
                {
                    inner = new Bag("nested", Nested: [inner]);
                }

                int answer = Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("key", Keys.LeafKey), inner])], new MacSpec(Iterations: 10), "bags", ber), random), "bags").Answer;
                Assert.True(answer == (depth <= 4 ? KeyP256 : -1), $"BER {ber}, nesting {depth}: {answer}");
            }

            Opened counted = Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, Shroud: new Encryption(Pbe.Pbes2, Iterations: 1000)),
                new Bag("cert", Keys.Leaf)])], new MacSpec(Iterations: 10), "bags", ber), random), "bags", withKey: false);
            Assert.True((0, 1u, 10ul, 0u) == (counted.Answer, counted.Report.Keys, counted.Report.Work, counted.Report.Encryptions),
                $"BER {ber}, key NULL: {counted.Answer}, keys {counted.Report.Keys}, work {counted.Report.Work}, encryptions {counted.Report.Encryptions}");
        }
    }

    // ---- refusals --------------------------------------------------------------------------------

    /// <summary>
    /// What the library does not implement answers -4, nothing decrypted: public-key integrity
    /// (signedData) and privacy (envelopedData), RC4 (RFC 7292 C), PBES1 over MD5, PBKDF2's
    /// otherSource salt, a PBES2 cipher of no list here - RC5-CBC-Pad (rc5-CBC-PAD, RFC 8018 B.2.4
    /// and its module's RC5-CBC-Parameters, both OPTIONAL: no writer of PKCS #12 files uses RC5) - and
    /// a PRF of no RFC 8018 list.
    /// </summary>
    [Fact]
    [Requirement("RFC8018-B.2.4-p6", "RFC8018-C-p41")]
    public void RefusesWhatItDoesNotImplement()
    {
        Platform.RequireLinuxX64();
        var random = new Random(3);
        MacSpec mac = new(Iterations: 10);
        Bag cert = new("cert", Keys.Leaf);
        Assert.Equal(-4, Open(Pkcs12Factory.Make(new PfxSpec([new([cert])], mac, "x", SignedData: true), random), "x").Answer);
        Assert.Equal(-4, Open(Pkcs12Factory.Make(new PfxSpec([new([cert], Enveloped: true)], mac, "x"), random), "x").Answer);
        foreach (Encryption e in new Encryption[]
        {
            new(Pbe.P12Rc4With128, Iterations: 10), new(Pbe.Pbes1Md5Des, Iterations: 10), new(Pbe.Pbes2, Iterations: 10, OtherSource: true),
            new(Pbe.Pbes2, Iterations: 10, CipherOid: "1.2.840.113549.3.9"), new(Pbe.Pbes2, Prf: 9, Iterations: 10),
        })
        {
            Opened opened = Open(Pkcs12Factory.Make(new PfxSpec([new([cert], e)], mac, "x"), random), "x");
            Assert.True(opened.Answer == -4, $"{e}: {opened.Answer}");
            Opened shrouded = Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, Shroud: e)])], mac, "x"), random), "x");
            Assert.True(shrouded.Answer == -4 && shrouded.KeyAllZeros, $"{e} as the key's: {shrouded.Answer}");
        }
    }

    /// <summary>
    /// Malformed files answer -1, key all zeros, nothing read past the input: a version other than
    /// 3, octets after the PFX, an EncryptedData's version 2 without unprotectedAttrs; every
    /// truncation of a whole file (each length from 0); every octet of a file changed in turn (the
    /// MAC, or the structure, refuses: -1 or -2, never a key); a password over 512 octets or not
    /// UTF-8 (-1, before the file is read).
    /// </summary>
    [Fact]
    public void RefusesMalformedFiles()
    {
        Platform.RequireLinuxX64();
        var random = new Random(2);
        PfxSpec spec = new([new([new Bag("shrouded", Keys.LeafKey, [1], new Encryption(Pbe.Pbes2, Iterations: 2))]),
            new([new Bag("cert", Keys.Leaf, [1])], new Encryption(Pbe.P12TripleDes, Iterations: 2))], new MacSpec(Iterations: 2), "m");
        byte[] good = Pkcs12Factory.Make(spec, random);
        Assert.Equal(KeyP256, Open(good, "m").Answer);
        Assert.Equal(-1, Open(Pkcs12Factory.Make(spec with { Version = 2 }, random), "m").Answer);
        Assert.Equal(-1, Open([.. good, 0x00], "m").Answer);
        for (int n = 0; n < good.Length; n++)
        {
            Opened cut = Open(good[..n], "m");
            Assert.True(cut.Answer < 0 && cut.KeyAllZeros, $"cut at {n}: {cut.Answer}");
        }

        for (int at = 0; at < good.Length; at++)
        {
            byte[] changed = (byte[])good.Clone();
            changed[at] ^= 0x41;
            Opened opened = Open(changed, "m");
            Assert.True(opened.Answer is -1 or -2 or -4 && opened.KeyAllZeros, $"octet {at} changed: {opened.Answer}");
        }

        Assert.Equal(-1, Open(good, new string('p', 513)).Answer);
        Assert.Equal(-1, Open(good, [0xC3, 0x28]).Answer);
    }

    /// <summary>
    /// Parameters that break their schemes' rules answer -1, each in a file whose MAC verifies (so
    /// the refusal is the parameters'): an IV other than the block's size (AES's 8 and 15 octets,
    /// for the key and for the certificates); a keyLength that is not the cipher's (16 for
    /// AES-256: RFC 8018 B.2's fixed sizes); the legacy MAC's digest algorithm with parameters
    /// that are neither NULL nor absent (an INTEGER); an EncryptedData of version 2 without
    /// unprotectedAttrs, and of version 0 with them (RFC 5652 8's two MUSTs).
    /// </summary>
    [Fact]
    public void RefusesMalformedParameters()
    {
        Platform.RequireLinuxX64();
        var random = new Random(5652);
        MacSpec mac = new(Iterations: 2);
        foreach (Encryption e in new Encryption[] { new(Pbe.Pbes2, Iterations: 2, IvLength: 8), new(Pbe.Pbes2, Iterations: 2, IvLength: 15),
            new(Pbe.Pbes2, Iterations: 2, KeyLength: 16) })
        {
            Assert.True(Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)], e)], mac, "p"), random), "p").Answer == -1, $"{e}");
            Opened key = Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, Shroud: e)])], mac, "p"), random), "p");
            Assert.True(key.Answer == -1 && key.KeyAllZeros, $"{e} as the key's: {key.Answer}");
        }

        Assert.Equal(-1, Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)])], mac with { IntegerParameters = true }, "p"), random), "p").Answer);
        Encryption aes = new(Pbe.Pbes2, Iterations: 2);
        Assert.Equal(-1, Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)], aes, Version: 2)], mac, "p"), random), "p").Answer);
        Assert.Equal(-1, Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)], aes, Unprotected: true)], mac, "p"), random), "p").Answer);
        Assert.Equal(0, Open(Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)], aes, Version: 2, Unprotected: true)], mac, "p"), random), "p").Answer);
    }

    /// <summary>
    /// The work a file may ask for is bounded: a file needing more KDF work than work_max is refused
    /// (-5) before the excess is spent, the work reported no more than the limit; at exactly its
    /// need it opens, the work reported equal to it (the MAC's iterations, the key's 3DES key and IV
    /// blocks, the certificates' PBES2 block); the default limit takes 4,000,000. An empty password's
    /// second form is work too: a file MACed under "no octets" verifies only after the terminator's
    /// form failed, so a limit of one MAC's iterations refuses it (-5) and two open it. And work past
    /// 2^64 - an iteration count times its blocks, or that added to the work done - is refused under
    /// any limit, the largest included, rather than wrapped to a small total (which would let a hostile
    /// file's count through the limit).
    /// </summary>
    [Fact]
    public void BoundsTheWorkAFileAsksFor()
    {
        Platform.RequireLinuxX64();
        var random = new Random(1);
        PfxSpec spec = new([new([new Bag("shrouded", Keys.LeafKey, Shroud: new Encryption(Pbe.P12TripleDes, Iterations: 1000))]),
            new([new Bag("cert", Keys.Leaf)], new Encryption(Pbe.Pbes2, Iterations: 1000))], new MacSpec(Iterations: 1000), "w");
        byte[] pfx = Pkcs12Factory.Make(spec, random);
        const ulong need = 1000 + (3 * 1000) + 1000;            // MAC; 3DES key (2 blocks) and IV; AES-256 under SHA-256 (1 block)
        Opened exact = Open(pfx, "w", workMax: need);
        Assert.Equal((KeyP256, need), (exact.Answer, exact.Report.Work));
        Opened over = Open(pfx, "w", workMax: need - 1);
        Assert.True(over.Answer == -5 && over.Report.Work <= need - 1 && over.KeyAllZeros, $"{over.Answer}, work {over.Report.Work}");
        Assert.Equal(-5, Open(Pkcs12Factory.Make(spec with { Mac = new MacSpec(Iterations: 4_000_001, Forged: true) }, random), "w").Answer);

        // the empty password's second form: its work counted, and bounded, like the first's
        byte[] noOctets = Pkcs12Factory.Make(new PfxSpec([new([new Bag("key", Keys.LeafKey)])], new MacSpec(Hash: 1, Iterations: 100), "", EmptyAsNoOctets: true), random);
        Opened one = Open(noOctets, "", workMax: 100);
        Assert.True(one.Answer == -5 && one.Report.Work == 100 && one.KeyAllZeros, $"one MAC's work: {one.Answer}, work {one.Report.Work}");
        Opened two = Open(noOctets, "", workMax: 200);
        Assert.Equal((KeyP256, 200ul), (two.Answer, two.Report.Work));

        // counts whose work passes 2^64 are refused, never wrapped to a small total the limit would pass -
        // under the default limit and under the largest one: a count of 2^63 - 1 times RC2's 128-octet key
        // under SHA-1 (7 blocks) overflows the product; times AES-256's key under SHA-1 (2 blocks) it is
        // 2^64 - 2, and the MAC's 2 iterations before it make the total 2^64
        foreach ((string what, Encryption e) in new (string, Encryption)[]
        {
            ("the product", new(Pbe.Pbes2, Prf: 1, Cipher: "rc2", KeyLength: 128, Iterations: 2, IterationsWritten: long.MaxValue)),
            ("the total", new(Pbe.Pbes2, Prf: 1, Iterations: 2, IterationsWritten: long.MaxValue)),
        })
        {
            byte[] wraps = Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, Shroud: e)])], new MacSpec(Iterations: 2), "w"), random);
            foreach (ulong limit in new[] { 0ul, ulong.MaxValue })
            {
                Opened wrapped = Open(wraps, "w", workMax: limit);
                Assert.True(wrapped.Answer == -5 && wrapped.Report.Work == 2 && wrapped.KeyAllZeros,
                    $"{what} past 2^64, limit {limit}: {wrapped.Answer}, work {wrapped.Report.Work}");
            }
        }
    }

    /// <summary>A file without MacData reads only under HTTPASM_PKCS12_ALLOW_NO_MAC (-5 otherwise), and
    /// then reports no MAC; a wrong password then shows as a padding refused (-2).</summary>
    [Fact]
    public void RequiresAMacUnlessAllowed()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6);
        byte[] pfx = Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, Shroud: new Encryption(Pbe.Pbes2, Iterations: 10)),
            new Bag("cert", Keys.Leaf)])], null, "n"), random);
        Assert.Equal(-5, Open(pfx, "n").Answer);
        Opened allowed = Open(pfx, "n", flags: 1);
        Assert.Equal((KeyP256, 0u), (allowed.Answer, allowed.Report.Mac));
        Assert.Equal(-2, Open(pfx, "not n", flags: 1).Answer);
    }

    /// <summary>
    /// An empty password opens in both of its BMPString forms - the terminator alone (B.1) and no
    /// octets at all (OpenSSL's NULL password) - whichever the MAC was made under, and the PKCS #12
    /// PBEs then decrypt under the same form.
    /// </summary>
    [Fact]
    public void OpensEitherEmptyPassword()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7);
        foreach (bool noOctets in new[] { false, true })
        {
            PfxSpec spec = new([new([new Bag("shrouded", Keys.LeafKey, Shroud: new Encryption(Pbe.P12TripleDes, Iterations: 10))]),
                new([new Bag("cert", Keys.Leaf)], new Encryption(Pbe.P12Rc2With40, Iterations: 10))], new MacSpec(Hash: 1, Iterations: 10), "", EmptyAsNoOctets: noOctets);
            Opened opened = Open(Pkcs12Factory.Make(spec, random), "");
            Assert.True(opened.Answer == KeyP256 && opened.KeyMatches(Keys.Leaf), $"no octets {noOctets}: {opened.Answer}");
        }
    }

    /// <summary>
    /// The room and the arrays: a capacity under 3 x the file's length is -3 with the capacity
    /// needed; arrays shorter than the certificates are -3 with the count needed (the key zeroed:
    /// all or nothing); a NULL room, NULL arrays with a count (either of the two), and an unknown flag
    /// are -1; a length whose triple would wrap (2^60 and up) is -1 before a single octet is read (the
    /// pointer given is a guard page); a count of 0 takes NULL arrays - a key-only file then opens, a
    /// file with certificates is -3 with their count; and a refusal with key NULL answers as it would
    /// with one (nothing to zero).
    /// </summary>
    [Fact]
    public void ChecksItsRoomAndArrays()
    {
        Platform.RequireLinuxX64();
        var random = new Random(8);
        byte[] pfx = Pkcs12Factory.Make(new PfxSpec([new([new Bag("key", Keys.LeafKey), new Bag("cert", Keys.Leaf), new Bag("cert", Keys.Intermediate),
            new Bag("cert", Keys.Root)])], new MacSpec(Iterations: 10), "r"), random);
        byte[] input = GC.AllocateArray<byte>(pfx.Length, pinned: true);
        pfx.CopyTo(input, 0);
        byte[] room = GC.AllocateArray<byte>(3 * pfx.Length, pinned: true);
        byte[] key = GC.AllocateArray<byte>((int)Native.StructSize(25), pinned: true);
        byte*[] pointers = new byte*[2];
        nuint[] lengths = new nuint[2];
        fixed (byte* i = input, r = room, k = key, pw = "r"u8)
        fixed (byte** cp = pointers)
        fixed (nuint* lp = lengths)
        {
            Pkcs12 p12 = new() { Room = r, Capacity = (nuint)room.Length - 1, Certificates = cp, Lengths = lp, Count = 2 };
            Assert.Equal(-3, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)input.Length, pw, 1));
            Assert.Equal((nuint)(3 * pfx.Length), p12.Capacity);
            Assert.Equal(-3, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)input.Length, pw, 1));
            Assert.Equal((nuint)3, p12.Count);
            Assert.True(key.All(b => b == 0));
            p12 = new() { Room = null, Capacity = (nuint)room.Length, Certificates = cp, Lengths = lp, Count = 2 };
            Assert.Equal(-1, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)input.Length, pw, 1));
            p12 = new() { Room = r, Capacity = (nuint)room.Length, Certificates = null, Lengths = lp, Count = 2 };
            Assert.Equal(-1, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)input.Length, pw, 1));
            p12 = new() { Room = r, Capacity = (nuint)room.Length, Certificates = cp, Lengths = lp, Count = 2, Flags = 2 };
            Assert.Equal(-1, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)input.Length, pw, 1));
            p12 = new() { Room = r, Capacity = (nuint)room.Length, Certificates = cp, Lengths = null, Count = 2 };
            Assert.Equal(-1, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)input.Length, pw, 1));

            // 3 x length past 64 bits: refused on the length alone (the input a guard page: any read faults)
            using (var guard = new GuardedBuffer())
            {
                p12 = new() { Room = r, Capacity = nuint.MaxValue, Certificates = cp, Lengths = lp, Count = 2 };
                Assert.Equal(-1, Native.Pkcs12Load(&p12, (PrivateKey*)k, guard.AtPageEnd([]), (nuint)1 << 60, pw, 1));
            }

            // a count of 0 with NULL arrays: the certificates are only counted
            p12 = new() { Room = r, Capacity = (nuint)room.Length, Certificates = null, Lengths = null, Count = 0 };
            Assert.Equal(-3, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)input.Length, pw, 1));
            Assert.Equal((nuint)3, p12.Count);

            // key NULL and a refusal (the wrong password): the same answer, nothing to zero
            p12 = new() { Room = r, Capacity = (nuint)room.Length, Certificates = cp, Lengths = lp, Count = 2 };
            Assert.Equal(-2, Native.Pkcs12Load(&p12, null, i, (nuint)input.Length, pw, 0));
        }

        byte[] keyOnly = Pkcs12Factory.Make(new PfxSpec([new([new Bag("key", Keys.LeafKey)])], new MacSpec(Iterations: 10), "r"), random);
        byte[] keyOnlyInput = GC.AllocateArray<byte>(keyOnly.Length, pinned: true);
        keyOnly.CopyTo(keyOnlyInput, 0);
        byte[] keyOnlyRoom = GC.AllocateArray<byte>(3 * keyOnly.Length, pinned: true);
        fixed (byte* i = keyOnlyInput, r = keyOnlyRoom, k = key, pw = "r"u8)
        {
            Pkcs12 p12 = new() { Room = r, Capacity = (nuint)keyOnlyRoom.Length, Certificates = null, Lengths = null, Count = 0 };
            Assert.Equal(KeyP256, Native.Pkcs12Load(&p12, (PrivateKey*)k, i, (nuint)keyOnlyInput.Length, pw, 1));
            Assert.Equal((nuint)0, p12.Count);
        }
    }

    // ---- every element mutated -------------------------------------------------------------------

    /// <summary>The object identifiers the sweeps swap in for each one a file holds: every identifier
    /// asn1/pbe.inc numbers (content types, bag types, the certificate type, localKeyId, PBES2, PBKDF2,
    /// PBMAC1, RFC 7292 C's PBEs, PBES1's six, the HMACs, the digests, the ciphers), friendlyName (read
    /// past), and two no table holds.</summary>
    private static readonly string[] Pkcs12Oids =
    [
        "1.2.840.113549.1.7.1", "1.2.840.113549.1.7.2", "1.2.840.113549.1.7.3", "1.2.840.113549.1.7.6",
        "1.2.840.113549.1.12.10.1.1", "1.2.840.113549.1.12.10.1.2", "1.2.840.113549.1.12.10.1.3", "1.2.840.113549.1.12.10.1.4",
        "1.2.840.113549.1.12.10.1.5", "1.2.840.113549.1.12.10.1.6", "1.2.840.113549.1.9.22.1", "1.2.840.113549.1.9.21", "1.2.840.113549.1.9.20",
        "1.2.840.113549.1.5.13", "1.2.840.113549.1.5.12", "1.2.840.113549.1.5.14",
        "1.2.840.113549.1.12.1.1", "1.2.840.113549.1.12.1.2", "1.2.840.113549.1.12.1.3", "1.2.840.113549.1.12.1.4", "1.2.840.113549.1.12.1.5",
        "1.2.840.113549.1.12.1.6", "1.2.840.113549.1.5.1", "1.2.840.113549.1.5.3", "1.2.840.113549.1.5.4", "1.2.840.113549.1.5.6",
        "1.2.840.113549.1.5.10", "1.2.840.113549.1.5.11",
        "1.2.840.113549.2.7", "1.2.840.113549.2.8", "1.2.840.113549.2.9", "1.2.840.113549.2.10", "1.2.840.113549.2.11", "1.2.840.113549.2.12",
        "1.2.840.113549.2.13", "1.3.14.3.2.26", "2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2",
        "2.16.840.1.101.3.4.2.3", "2.16.840.1.101.3.4.2.5", "2.16.840.1.101.3.4.2.6",
        "2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.42", "1.2.840.113549.3.7", "1.2.840.113549.3.2", "1.3.14.3.2.7",
        "1.2.3.4", "2.999.1",
    ];

    /// <summary>
    /// Every element of what the MAC covers, mutated (<see cref="DerMutations"/>: dropped, doubled,
    /// followed by a NULL, retagged, its contents cut, grown or emptied, an INTEGER at its edges, an
    /// OCTET STRING too long or in BER's constructed form, an identifier swapped for each other one the
    /// reader knows), each mutant MACed as it is - so the refusals are the structure's, past a MAC that
    /// verifies: the AuthenticatedSafe of a file with every bag kind (a shrouded key under PBES2, a
    /// certificate chain, a CRL, a secret, an unknown bag, a nested SafeContents) and an encryptedData
    /// (RFC 7292 C's 3DES) holding the certificates; the plaintext of that encryptedData, mutated
    /// before it is encrypted (so the bags a decryption yields meet the same sweep); and the plaintext
    /// of encryptedData under each other scheme (PBES2 with 3DES, DES and RC2, the PKCS #12 PBEs of
    /// RC2, PBES1). Every answer is one the header documents - a kind (the file's key: never another),
    /// 0, -1, -2 (a mutant whose padding no longer holds), -4 or -5 - every refusal leaves the key all
    /// zeros, and nothing is read past the file (each mutant sits before a guard page).
    /// </summary>
    [Fact]
    public void RefusesEveryMalformedElementItsMacCovers()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7292);
        MacSpec mac = new(Iterations: 2);
        Encryption shroud = new(Pbe.Pbes2, Iterations: 2);
        Encryption certificates = new(Pbe.P12TripleDes, Iterations: 2);
        var failures = new List<string>();
        int mutants = 0;

        // the AuthenticatedSafe: every bag kind in the clear, the chain's certificates encrypted, and an
        // EncryptedData of version 2 with unprotectedAttrs (RFC 5652 8: what may follow the EncryptedContentInfo)
        PfxSpec rich = new(
        [
            new([new Bag("shrouded", Keys.LeafKey, [1], shroud, FriendlyName: "k"), new Bag("cert", Keys.Leaf, [1]), new Bag("crl"), new Bag("secret"),
                new Bag("unknown"), new Bag("nested", Nested: [new Bag("sdsi")])]),
            new([new Bag("cert", Keys.Intermediate), new Bag("cert", Keys.Root)], certificates),
            new([new Bag("secret")], new Encryption(Pbe.Pbes2, Iterations: 2), Version: 2, Unprotected: true),
        ], mac, "sweep");
        byte[] authSafe = AuthenticatedSafeOf(rich, random);
        foreach ((string what, byte[] der) in DerMutations.Of(authSafe, Pkcs12Oids))
        {
            Judge($"the AuthenticatedSafe, {what}", Pkcs12Factory.Make(rich with { EditAuthSafe = _ => der }, random));
        }

        // the bags a decryption yields: the encrypted SafeContents' plaintext mutated before it is encrypted,
        // under every scheme (a key in the clear among them, which only an encrypted SafeContents may carry)
        foreach (Encryption e in new Encryption[]
        {
            certificates, new(Pbe.Pbes2, Cipher: "des3", Iterations: 2), new(Pbe.Pbes2, Cipher: "des", Iterations: 2),
            new(Pbe.Pbes2, Cipher: "rc2", Iterations: 2), new(Pbe.P12Rc2With40, Iterations: 2), new(Pbe.Pbes1Sha1Des, Iterations: 2),
        })
        {
            Safe safe = new([new Bag("key", Keys.LeafKey, [2]), new Bag("cert", Keys.Leaf, [2]), new Bag("cert", Keys.Intermediate)], e);
            PfxSpec spec = new([safe], mac, "sweep");
            byte[] plain = SafeContentsOf(safe, spec, random);
            // (the whole sweep under 3DES; the other schemes' plaintexts reach the same parser, so a
            // sample of their mutants - every eighth - proves each decryption hands it over)
            int index = 0;
            foreach ((string what, byte[] der) in DerMutations.Of(plain, Pkcs12Oids))
            {
                if (e == certificates || index++ % 8 == 0)
                {
                    Judge($"{e.Scheme} {e.Cipher}'s plaintext, {what}", Pkcs12Factory.Make(spec with { Safes = [safe with { EditPlain = _ => der }] }, random));
                }
            }
        }

        Assert.True(mutants > 10_000, $"{mutants} mutants");
        Assert.True(failures.Count == 0, $"{failures.Count} of {mutants}: " + string.Join("; ", failures.Take(20)));

        void Judge(string what, byte[] file)
        {
            mutants++;
            (int answer, bool zeros, bool leaf) = OpenGuarded(file, "sweep");
            bool documented = answer is 0 or -1 or -2 or -4 or -5 || (answer == KeyP256 && leaf);
            if (!documented || (answer < 0 && !zeros))
            {
                failures.Add($"{what}: {answer} (key zeros {zeros}, the leaf's {leaf})");
            }
        }
    }

    /// <summary>
    /// Every element of the MacData mutated (it lies outside what the MAC covers: its own parser's
    /// refusals), for RFC 7292's HMAC (SHA-1 and SHA-256, iterations written) and RFC 9879's PBMAC1
    /// (PBKDF2 under HMAC-SHA-1 with a 64-octet key - four blocks, so an iteration count of 2^62
    /// overflows the work's product - and under HMAC-SHA-256); then every element of a whole file
    /// mutated (the PFX's own fields, and the authSafe's, which the MAC then refuses). The same
    /// answers and zeroed key as the structure's sweep.
    /// </summary>
    [Fact]
    public void RefusesEveryMalformedMacData()
    {
        Platform.RequireLinuxX64();
        var random = new Random(9879);
        var failures = new List<string>();
        int mutants = 0;
        foreach (MacSpec mac in new MacSpec[] { new(Hash: 1, Iterations: 2), new(Hash: 3, Iterations: 2), new(true, 3, 2, Prf: 1, KeyLength: 64), new(true, 3, 2) })
        {
            PfxSpec spec = new([new([new Bag("key", Keys.LeafKey), new Bag("cert", Keys.Leaf)])], mac, "mac sweep");
            byte[] macData = MacDataOf(spec, random);
            foreach ((string what, byte[] der) in DerMutations.Of(macData, Pkcs12Oids))
            {
                Judge($"{(mac.Pbmac1 ? "PBMAC1" : "HMAC")} {mac.Prf}/{mac.Hash}, {what}", Pkcs12Factory.Make(spec with { EditMacData = _ => der }, random));
            }
        }

        byte[] whole = Pkcs12Factory.Make(new PfxSpec([new([new Bag("key", Keys.LeafKey), new Bag("cert", Keys.Leaf)])], new MacSpec(Iterations: 2), "mac sweep"), random);
        foreach ((string what, byte[] der) in DerMutations.Of(whole, Pkcs12Oids))
        {
            Judge($"the whole file, {what}", der);
        }

        Assert.True(mutants > 4_000, $"{mutants} mutants");
        Assert.True(failures.Count == 0, $"{failures.Count} of {mutants}: " + string.Join("; ", failures.Take(20)));

        void Judge(string what, byte[] file)
        {
            mutants++;
            (int answer, bool zeros, bool leaf) = OpenGuarded(file, "mac sweep");
            bool documented = answer is 0 or -1 or -2 or -4 or -5 || (answer == KeyP256 && leaf);
            if (!documented || (answer < 0 && !zeros))
            {
                failures.Add($"{what}: {answer} (key zeros {zeros}, the leaf's {leaf})");
            }
        }
    }

    /// <summary>
    /// Every element of an EncryptedPrivateKeyInfo mutated, under every scheme it may name (PBES2 with
    /// AES-256 under HMAC-SHA-256, with 3DES, DES and RC2 - its version given, and absent - RFC 7292
    /// C's four PBEs, PBES1's two), for httpasm_private_key_load_encrypted: the answers its header
    /// documents (the key's kind - the key's own - -1, -2, -4 or -5), the key all zeros on every
    /// refusal, nothing read past the input.
    /// </summary>
    [Fact]
    public void RefusesEveryMalformedEncryptedKey()
    {
        Platform.RequireLinuxX64();
        var random = new Random(5958);
        var failures = new List<string>();
        int mutants = 0;
        foreach (Encryption e in new Encryption[]
        {
            new(Pbe.Pbes2, Iterations: 2), new(Pbe.Pbes2, Cipher: "des3", Iterations: 2), new(Pbe.Pbes2, Cipher: "des", Iterations: 2),
            new(Pbe.Pbes2, Cipher: "rc2", Iterations: 2), new(Pbe.Pbes2, Cipher: "rc2", Iterations: 2, Rc2Version: null, KeyLength: 4),
            new(Pbe.P12TripleDes, Iterations: 2), new(Pbe.P12TwoKeyTripleDes, Iterations: 2), new(Pbe.P12Rc2With128, Iterations: 2),
            new(Pbe.P12Rc2With40, Iterations: 2), new(Pbe.Pbes1Sha1Des, Iterations: 2), new(Pbe.Pbes1Sha1Rc2, Iterations: 2),
        })
        {
            (byte[] algorithm, byte[] ciphertext) = Pkcs12Factory.Encrypt(e, "key sweep", Keys.LeafKey, random);
            foreach ((string what, byte[] der) in DerMutations.Of(Pkcs12Factory.EncryptedPrivateKeyInfo(algorithm, ciphertext), Pkcs12Oids))
            {
                mutants++;
                int answer = LoadEncryptedGuarded(der, "key sweep", out byte[] key);
                bool zeros = key.All(b => b == 0);
                bool documented = answer is -1 or -2 or -4 or -5 || (answer == KeyP256 && new Opened(answer, default, key, []).KeyMatches(Keys.Leaf));
                if (!documented || (answer < 0 && !zeros))
                {
                    failures.Add($"{e.Scheme} {e.Cipher}, {what}: {answer} (key zeros {zeros})");
                }
            }
        }

        Assert.True(mutants > 4_000, $"{mutants} mutants");
        Assert.True(failures.Count == 0, $"{failures.Count} of {mutants}: " + string.Join("; ", failures.Take(20)));
    }

    // ---- encrypted private keys ------------------------------------------------------------------

    /// <summary>
    /// httpasm_private_key_load_encrypted: .NET's encrypted PKCS #8 exports under every
    /// PbeParameters it offers (PBES2 with AES-128, -192 and -256 under SHA-1, -256, -384, -512;
    /// PKCS #12's 3DES), as DER and PEM, decrypt to the key; OpenSSL's `pkcs8 -topk8` files (PBES2
    /// AES-256 under HMAC-SHA512, 3DES, AES-128 in DER, PBE-SHA1-3DES, PBES1's SHA1-RC2 and SHA1-DES)
    /// too; PBE-MD5-DES and scrypt are unsupported (-4); a wrong password is -2 (key zeros); an
    /// unencrypted key loads whatever the password.
    /// </summary>
    [Fact]
    [Requirement("RFC8018-A.2-p4")]
    public void DecryptsEncryptedPrivateKeys()
    {
        Platform.RequireLinuxX64();
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] certificate = new CertificateRequest("CN=k8", ec, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1)).RawData;
        var failures = new List<string>();
        foreach (PbeEncryptionAlgorithm algorithm in new[] { PbeEncryptionAlgorithm.Aes128Cbc, PbeEncryptionAlgorithm.Aes192Cbc, PbeEncryptionAlgorithm.Aes256Cbc })
        {
            foreach (HashAlgorithmName hash in new[] { HashAlgorithmName.SHA1, HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
            {
                var parameters = new PbeParameters(algorithm, hash, 100);
                Check($"{algorithm}/{hash}", ec.ExportEncryptedPkcs8PrivateKey("k8 pass", parameters), certificate);
                Check($"{algorithm}/{hash} PEM", Encoding.ASCII.GetBytes(ec.ExportEncryptedPkcs8PrivateKeyPem("k8 pass", parameters)), certificate);
            }
        }

        Check("3DES PKCS12", ec.ExportEncryptedPkcs8PrivateKey("k8 pass", new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 100)), certificate);

        // a combined file: a certificate's block (larger than 16 KiB of text even) before the key's,
        // passed over without being decoded
        string bigCertificate = "-----BEGIN CERTIFICATE-----\n" + string.Join("\n", Enumerable.Repeat(new string('A', 64), 300)) + "\n-----END CERTIFICATE-----\n";
        string keyPem = ec.ExportEncryptedPkcs8PrivateKeyPem("k8 pass", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100));
        Check("after a certificate's block", Encoding.ASCII.GetBytes(bigCertificate + "explanatory text\n" + keyPem), certificate);
        byte[] leaf = Pem(File.ReadAllText(Fixture("leaf.crt")));
        foreach (string file in new[] { "k8-aes256-sha512.pem", "k8-des3.pem", "k8-aes128.der", "k8-p12-3des.pem", "k8-pbes1-sha1-rc2.pem", "k8-pbes1-sha1-des.pem" })
        {
            Check(file, File.ReadAllBytes(Fixture(file)), leaf, "K8 pass");
        }

        foreach (string file in new[] { "k8-pbes1-md5-des.pem", "k8-scrypt.pem" })
        {
            int answer = LoadEncrypted(File.ReadAllBytes(Fixture(file)), "K8 pass", out _);
            if (answer != -4)
            {
                failures.Add($"{file}: {answer}, not -4");
            }
        }

        int plain = LoadEncrypted(ec.ExportPkcs8PrivateKey(), "anything", out _);
        if (plain != KeyP256)
        {
            failures.Add($"an unencrypted key: {plain}");
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));

        void Check(string name, byte[] file, byte[] cert, string password = "k8 pass")
        {
            int answer = LoadEncrypted(file, password, out byte[] key);
            if (answer != KeyP256 || !new Opened(answer, default, key, []).KeyMatches(cert))
            {
                failures.Add($"{name}: {answer}");
            }

            int wrong = LoadEncrypted(file, password + "!", out byte[] zeroed);
            if (wrong != -2 || zeroed.Any(b => b != 0))
            {
                failures.Add($"{name}, the wrong password: {wrong}");
            }
        }
    }

    /// <summary>
    /// httpasm_private_key_load_encrypted's own refusals, -1 with the key all zeros: an empty input;
    /// text that is neither PEM nor DER; an "ENCRYPTED PRIVATE KEY" block whose DER is no element,
    /// is followed by more octets, is no SEQUENCE, or holds no element; an encryptedData past
    /// HTTPASM_PKCS12_KEY_MAX (16 KiB), primitive and in BER's constructed form (refused before any
    /// work); a password over 512 octets or not UTF-8 (likewise). And a block whose label has the
    /// encrypted key's length but other letters ("ENCRYPTED PRIVATE KEZ") is passed over to the key's
    /// own block, which decrypts.
    /// </summary>
    [Fact]
    public void RefusesMalformedKeyFiles()
    {
        Platform.RequireLinuxX64();
        var random = new Random(5208);
        (byte[] algorithm, byte[] ciphertext) = Pkcs12Factory.Encrypt(new Encryption(Pbe.Pbes2, Iterations: 2), "k", Keys.LeafKey, random);
        byte[] der = Pkcs12Factory.EncryptedPrivateKeyInfo(algorithm, ciphertext);
        Assert.Equal(KeyP256, LoadEncrypted(Encoding.ASCII.GetBytes(Block("ENCRYPTED PRIVATE KEZ", [1, 2, 3]) + Block("ENCRYPTED PRIVATE KEY", der)), "k", out _));
        Assert.Equal(KeyP256, LoadEncrypted(der, "k", out _));
        foreach ((string what, byte[] file) in new (string, byte[])[]
        {
            ("nothing", []), ("text", "not a key file"u8.ToArray()),
            ("no element", Encoding.ASCII.GetBytes(Block("ENCRYPTED PRIVATE KEY", [0xFF]))),
            ("an octet after it", Encoding.ASCII.GetBytes(Block("ENCRYPTED PRIVATE KEY", [.. der, 0x00]))),
            ("an INTEGER", Encoding.ASCII.GetBytes(Block("ENCRYPTED PRIVATE KEY", [0x02, 0x01, 0x00]))),
            ("a SEQUENCE of no element", Encoding.ASCII.GetBytes(Block("ENCRYPTED PRIVATE KEY", [0x30, 0x02, 0xFF, 0xFF]))),
        })
        {
            int answer = LoadEncrypted(file, "k", out byte[] key);
            Assert.True(answer == -1 && key.All(b => b == 0), $"{what}: {answer}");
        }

        // 16,392 octets of ciphertext (whole blocks, past the 16,384 a key may take): as one OCTET STRING,
        // and as BER's constructed one of two segments (gathered into the 16 KiB room: it does not fit)
        byte[] big = new byte[16392];
        foreach ((string what, byte[] file) in new (string, byte[])[]
        {
            ("primitive", Tlv(0x30, [.. algorithm, .. Tlv(0x04, big)])),
            ("constructed", Tlv(0x30, [.. algorithm, .. Tlv(0x24, [.. Tlv(0x04, big[..8196]), .. Tlv(0x04, big[8196..])])])),
        })
        {
            int answer = LoadEncrypted(file, "k", out byte[] key);
            Assert.True(answer == -1 && key.All(b => b == 0), $"a ciphertext past 16 KiB, {what}: {answer}");
        }

        Assert.Equal(-1, LoadEncrypted(der, new string('k', 513), out _));
        byte[] input = GC.AllocateArray<byte>(der.Length, pinned: true);
        der.CopyTo(input, 0);
        byte[] zeroed = GC.AllocateArray<byte>((int)Native.StructSize(25), pinned: true);
        fixed (byte* i = input, k = zeroed, p = new byte[] { 0xC3, 0x28 })
        {
            Assert.Equal(-1, Native.PrivateKeyLoadEncrypted((PrivateKey*)k, i, (nuint)input.Length, p, 2));
        }

        // a PEM block: base64 in lines of 64 (RFC 7468's strict form) between its boundaries
        static string Block(string label, byte[] octets)
        {
            string base64 = Convert.ToBase64String(octets);
            var lines = Enumerable.Range(0, (base64.Length + 63) / 64).Select(n => base64.Substring(n * 64, Math.Min(64, base64.Length - (n * 64))));
            return $"-----BEGIN {label}-----\n{string.Join("\n", lines)}\n-----END {label}-----\n";
        }

        // an element: the tag, DER's length in the fewest octets (up to 65,535), the contents
        static byte[] Tlv(byte tag, byte[] content) => content.Length switch
        {
            < 0x80 => [tag, (byte)content.Length, .. content],
            < 0x100 => [tag, 0x81, (byte)content.Length, .. content],
            _ => [tag, 0x82, (byte)(content.Length >> 8), (byte)content.Length, .. content],
        };
    }

    // ---- the fuzzer's seeds ------------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/pkcs12.c's seeds into the folder HTTPASM_PKCS12_SEEDS names, run
    /// by name only (explicit). Each seed is one octet - the fuzzer's password index (0 "P12 pass", 1
    /// "", 2 "1234", 3 "scheme pass", 4 "K8 pass", 7 a non-ASCII one), plus 8 for
    /// HTTPASM_PKCS12_ALLOW_NO_MAC - then a file: every committed fixture, RFC 9879's six vectors,
    /// and the factory's files of every scheme, MAC, bag, encoding and refusal at one iteration (so
    /// the fuzzer runs thousands a second, not the fixtures' tens).
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_PKCS12_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_PKCS12_SEEDS") ?? throw new InvalidOperationException("HTTPASM_PKCS12_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        var random = new Random(12);
        int n = 0;
        void Seed(int index, byte[] file) => File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"), [(byte)index, .. file]);
        foreach (string file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "data", "pkcs12")))
        {
            string name = Path.GetFileName(file);
            if (name.EndsWith(".p12") || name.EndsWith(".pfx"))
            {
                Seed(name.Contains("empty") ? 1 : name.Contains("nomac") ? 8 : 0, File.ReadAllBytes(file));
            }
            else if (name.StartsWith("k8-"))
            {
                Seed(4, File.ReadAllBytes(file));
            }
        }

        string xml = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "specs", "rfc", "rfc9879.xml"));
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(xml, "<sourcecode type=\"test-vectors\"[^>]*>(.*?)</sourcecode>",
            System.Text.RegularExpressions.RegexOptions.Singleline))
        {
            Seed(2, Convert.FromBase64String(System.Text.RegularExpressions.Regex.Replace(m.Groups[1].Value, "\\s", "")));
        }

        MacSpec mac = new(Iterations: 1);
        Encryption[] schemes =
        [
            new(Pbe.Pbes2, Iterations: 1), new(Pbe.Pbes2, Prf: 7, Cipher: "aes128", Iterations: 1), new(Pbe.Pbes2, Prf: 1, Cipher: "des3", Iterations: 1, PrfAbsent: true),
            new(Pbe.Pbes2, Cipher: "des", Iterations: 1), new(Pbe.Pbes2, Cipher: "rc2", Iterations: 1, Rc2Version: 160, KeyLength: 5), new(Pbe.P12TripleDes, Iterations: 1),
            new(Pbe.P12TwoKeyTripleDes, Iterations: 1), new(Pbe.P12Rc2With128, Iterations: 1), new(Pbe.P12Rc2With40, Iterations: 1), new(Pbe.Pbes1Sha1Des, Iterations: 1),
            new(Pbe.Pbes1Sha1Rc2, Iterations: 1), new(Pbe.P12Rc4With128, Iterations: 1), new(Pbe.Pbes1Md5Des, Iterations: 1), new(Pbe.Pbes2, Iterations: 1, OtherSource: true),
        ];
        foreach (bool ber in new[] { false, true })
        {
            foreach (Encryption e in schemes)
            {
                Seed(3, Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, [1], e)]), new([new Bag("cert", Keys.Leaf, [1]), new Bag("cert", Keys.Intermediate)], e)],
                    mac, "scheme pass", ber), random));
            }

            for (int hash = 1; hash <= 7; hash++)
            {
                Seed(3, Pkcs12Factory.Make(new PfxSpec([new([new Bag("key", Keys.LeafKey), new Bag("cert", Keys.Leaf)])], new MacSpec(Hash: hash, Iterations: 1), "scheme pass", ber), random));
                Seed(3, Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)])], new MacSpec(true, hash, 1, Prf: 8 - hash, KeyLength: 32), "scheme pass", ber), random));
            }

            Seed(3, Pkcs12Factory.Make(new PfxSpec(
            [
                new([new Bag("crl"), new Bag("secret"), new Bag("sdsi"), new Bag("unknown"), new Bag("cert", Keys.Root, FriendlyName: "root"),
                    new Bag("nested", Nested: [new Bag("nested", Nested: [new Bag("cert", Keys.Intermediate)])])]),
                new([new Bag("key", Keys.LeafKey, [7, 7]), new Bag("key", Keys.OtherKey), new Bag("cert", Keys.Leaf, [7, 7])], new Encryption(Pbe.Pbes2, Iterations: 1)),
            ], mac, "scheme pass", ber), random));
            Seed(1, Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, Shroud: new Encryption(Pbe.P12TripleDes, Iterations: 1))])], mac, "", ber, EmptyAsNoOctets: true), random));
            Seed(3 | 8, Pkcs12Factory.Make(new PfxSpec([new([new Bag("key", Keys.LeafKey), new Bag("cert", Keys.Leaf)])], null, "scheme pass", ber), random));
            Seed(7, Pkcs12Factory.Make(new PfxSpec([new([new Bag("shrouded", Keys.LeafKey, Shroud: new Encryption(Pbe.P12TripleDes, Iterations: 1)), new Bag("cert", Keys.Leaf)])],
                mac, "été \U0001F511", ber), random));
            Seed(3, Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)], new Encryption(Pbe.Pbes2, Iterations: 1), Version: 2, Unprotected: true)], mac, "scheme pass", ber), random));
            Seed(3, Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)], Enveloped: true)], mac, "scheme pass", ber), random));
            Seed(3, Pkcs12Factory.Make(new PfxSpec([new([new Bag("cert", Keys.Leaf)])], mac, "scheme pass", ber, SignedData: true), random));
        }

        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Seed(4, ec.ExportEncryptedPkcs8PrivateKey("K8 pass", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA512, 1)));
        Seed(4, Encoding.ASCII.GetBytes(ec.ExportEncryptedPkcs8PrivateKeyPem("K8 pass", new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 1))));
        Assert.True(n > 60, $"{n} seeds");
    }

    // ---- helpers ---------------------------------------------------------------------------------

    /// <summary>HTTPASM_KEY_RSA: httpasm_private_key_load's answer for an RSA key.</summary>
    private const int KeyRsa = 1;

    /// <summary>HTTPASM_KEY_P256.</summary>
    private const int KeyP256 = 3;

    /// <summary>The certificates and keys the factory files carry, made once.</summary>
    private static Pki Keys => LazyPki.Value;

    /// <summary>Made on first use (a 20-certificate chain takes a moment).</summary>
    private static readonly Lazy<Pki> LazyPki = new(Pki.Make);

    /// <summary>A PKI for the factory files: a P-256 root, an intermediate under it, a P-256 leaf
    /// under that with its key, the leaf's key certified again (LeafAgain), an unrelated self-signed
    /// certificate with its key, and a chain of 20 certificates (LongChain, the leaf first) with the
    /// leaf's key.</summary>
    /// <param name="Root">The root's DER.</param>
    /// <param name="Intermediate">The intermediate's.</param>
    /// <param name="Leaf">The leaf's.</param>
    /// <param name="LeafAgain">A second certificate of the leaf's key.</param>
    /// <param name="LeafKey">The leaf's PrivateKeyInfo.</param>
    /// <param name="Other">An unrelated certificate.</param>
    /// <param name="OtherKey">Its key.</param>
    /// <param name="LongChain">20 certificates, each issued by the next.</param>
    /// <param name="LongChainKey">The first's key.</param>
    internal sealed record Pki(byte[] Root, byte[] Intermediate, byte[] Leaf, byte[] LeafAgain, byte[] LeafKey, byte[] Other, byte[] OtherKey,
        byte[][] LongChain, byte[] LongChainKey)
    {
        /// <summary>Makes them.</summary>
        /// <returns>The PKI.</returns>
        public static Pki Make()
        {
            DateTimeOffset from = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), to = new(2126, 1, 1, 0, 0, 0, TimeSpan.Zero);
            using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256), intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256), otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            X509Certificate2 root = Authority("CN=P12 Factory Root", rootKey).CreateSelfSigned(from, to);
            X509Certificate2 intermediate = Authority("CN=P12 Factory Intermediate", intermediateKey).Create(root.SubjectName,
                X509SignatureGenerator.CreateForECDsa(rootKey), from, to, [2]);
            var leafRequest = new CertificateRequest("CN=leaf.p12.example", leafKey, HashAlgorithmName.SHA256);
            X509Certificate2 leaf = leafRequest.Create(intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(intermediateKey), from, to, [3]);
            X509Certificate2 again = leafRequest.Create(intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(intermediateKey), from, to, [4]);
            X509Certificate2 other = new CertificateRequest("CN=other.p12.example", otherKey, HashAlgorithmName.SHA256).CreateSelfSigned(from, to);

            // 20 certificates: the last self-signed, each other issued by the next
            var keys = Enumerable.Range(0, 20).Select(_ => ECDsa.Create(ECCurve.NamedCurves.nistP256)).ToArray();
            var chain = new byte[20][];
            X509Certificate2 issuer = Authority("CN=chain 19", keys[19]).CreateSelfSigned(from, to);
            chain[19] = issuer.RawData;
            for (int n = 18; n >= 0; n--)
            {
                X509Certificate2 next = Authority($"CN=chain {n}", keys[n]).Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(keys[n + 1]), from, to, [(byte)(n + 10)]);
                chain[n] = next.RawData;
                issuer = next;
            }

            byte[] chainKey = keys[0].ExportPkcs8PrivateKey();
            foreach (ECDsa k in keys)
            {
                k.Dispose();
            }

            return new Pki(root.RawData, intermediate.RawData, leaf.RawData, again.RawData, leafKey.ExportPkcs8PrivateKey(), other.RawData,
                otherKey.ExportPkcs8PrivateKey(), chain, chainKey);
        }

        /// <summary>A certificate authority's request: basicConstraints CA, keyCertSign.</summary>
        /// <param name="name">Its subject.</param>
        /// <param name="key">Its key.</param>
        /// <returns>The request.</returns>
        private static CertificateRequest Authority(string name, ECDsa key)
        {
            var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            return request;
        }
    }

    /// <summary>A committed fixture's path (data/pkcs12, copied beside the tests).</summary>
    /// <param name="name">Its file name.</param>
    /// <returns>The path.</returns>
    private static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "data", "pkcs12", name);

    /// <summary>A PEM certificate's DER (its first block).</summary>
    /// <param name="text">The PEM text.</param>
    /// <returns>The DER.</returns>
    private static byte[] Pem(string text) => X509Certificate2.CreateFromPem(text).RawData;

    /// <summary>httpasm_private_key_load_encrypted over a file.</summary>
    /// <param name="file">The key file (DER or PEM).</param>
    /// <param name="password">The password.</param>
    /// <param name="key">The key's octets after the call.</param>
    /// <returns>The answer.</returns>
    private static int LoadEncrypted(byte[] file, string password, out byte[] key)
    {
        byte[] input = GC.AllocateArray<byte>(file.Length, pinned: true);
        file.CopyTo(input, 0);
        key = GC.AllocateArray<byte>((int)Native.StructSize(25), pinned: true);
        Array.Fill(key, (byte)0x5A);
        byte[] pw = Encoding.UTF8.GetBytes(password);
        fixed (byte* i = input, k = key, p = pw)
        {
            return Native.PrivateKeyLoadEncrypted((PrivateKey*)k, i, (nuint)input.Length, p, (nuint)pw.Length);
        }
    }

    /// <summary>The AuthenticatedSafe's DER a spec makes (caught through its edit hook, left unchanged).</summary>
    /// <param name="spec">The file's shape.</param>
    /// <param name="random">Salts and IVs.</param>
    /// <returns>The DER the MAC would cover.</returns>
    private static byte[] AuthenticatedSafeOf(PfxSpec spec, Random random)
    {
        byte[]? caught = null;
        Pkcs12Factory.Make(spec with { EditAuthSafe = der => caught = der }, random);
        return caught!;
    }

    /// <summary>A SafeContents' DER as a spec makes it, before encryption (caught through the safe's edit hook).</summary>
    /// <param name="safe">The safe (the spec's only one).</param>
    /// <param name="spec">The file (its password, for shrouded keys).</param>
    /// <param name="random">Salts and IVs.</param>
    /// <returns>The plaintext DER.</returns>
    private static byte[] SafeContentsOf(Safe safe, PfxSpec spec, Random random)
    {
        byte[]? caught = null;
        Pkcs12Factory.Make(spec with { Safes = [safe with { EditPlain = der => caught = der }] }, random);
        return caught!;
    }

    /// <summary>The MacData's DER a spec makes (caught through its edit hook).</summary>
    /// <param name="spec">The file's shape (with a MAC).</param>
    /// <param name="random">Salts.</param>
    /// <returns>The DER.</returns>
    private static byte[] MacDataOf(PfxSpec spec, Random random)
    {
        byte[]? caught = null;
        Pkcs12Factory.Make(spec with { EditMacData = der => caught = der }, random);
        return caught!;
    }

    /// <summary>
    /// httpasm_pkcs12_load over a file whose last octet sits before a guard page (any read past the
    /// file faults and ends the test process), with room enough and arrays of 32. A file over a page -
    /// a sweep's doubled or grown mutant - goes to a pinned array instead.
    /// </summary>
    /// <param name="file">The file.</param>
    /// <param name="password">The password (UTF-8).</param>
    /// <returns>The answer, whether the key is all zeros after it, and whether the key loaded is the
    /// factory leaf's (false when none was).</returns>
    private static (int Answer, bool KeyZeros, bool Leaf) OpenGuarded(byte[] file, string password)
    {
        using var guard = new GuardedBuffer();
        byte[] spill = GC.AllocateArray<byte>(Math.Max(file.Length, 1), pinned: true);
        file.CopyTo(spill, 0);
        byte[] room = GC.AllocateArray<byte>((3 * file.Length) + 1, pinned: true);
        byte[] key = GC.AllocateArray<byte>((int)Native.StructSize(25), pinned: true);
        Array.Fill(key, (byte)0x5A);
        byte[] pw = Encoding.UTF8.GetBytes(password);
        byte*[] pointers = new byte*[32];
        nuint[] lengths = new nuint[32];
        fixed (byte* s = spill, r = room, k = key, p = pw)
        fixed (byte** cp = pointers)
        fixed (nuint* lp = lengths)
        {
            byte* input = file.Length <= GuardedBuffer.PageSize ? guard.AtPageEnd(file) : s;
            Pkcs12 p12 = new() { Room = r, Capacity = (nuint)room.Length, Certificates = cp, Lengths = lp, Count = 32 };
            int answer = Native.Pkcs12Load(&p12, (PrivateKey*)k, input, (nuint)file.Length, p, (nuint)pw.Length);
            bool leaf = answer > 0 && new Opened(answer, p12, key, []).KeyMatches(Keys.Leaf);
            return (answer, key.All(b => b == 0), leaf);
        }
    }

    /// <summary>httpasm_private_key_load_encrypted over a file whose last octet sits before a guard page
    /// (a pinned array when it is over a page).</summary>
    /// <param name="file">The key file (DER or PEM).</param>
    /// <param name="password">The password.</param>
    /// <param name="key">The key's octets after the call.</param>
    /// <returns>The answer.</returns>
    private static int LoadEncryptedGuarded(byte[] file, string password, out byte[] key)
    {
        using var guard = new GuardedBuffer();
        byte[] spill = GC.AllocateArray<byte>(Math.Max(file.Length, 1), pinned: true);
        file.CopyTo(spill, 0);
        key = GC.AllocateArray<byte>((int)Native.StructSize(25), pinned: true);
        Array.Fill(key, (byte)0x5A);
        byte[] pw = Encoding.UTF8.GetBytes(password);
        fixed (byte* s = spill, k = key, p = pw)
        {
            byte* input = file.Length <= GuardedBuffer.PageSize ? guard.AtPageEnd(file) : s;
            return Native.PrivateKeyLoadEncrypted((PrivateKey*)k, input, (nuint)file.Length, p, (nuint)pw.Length);
        }
    }

    /// <summary>httpasm_pkcs12_kdf's output.</summary>
    /// <param name="hash">The hash id.</param>
    /// <param name="id">The purpose.</param>
    /// <param name="password">The BMPString password.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="iterations">r.</param>
    /// <param name="length">The octets wanted.</param>
    /// <returns>The derived octets (a guard octet past them checked untouched).</returns>
    private static byte[] Kdf(int hash, int id, byte[] password, byte[] salt, long iterations, int length)
    {
        byte[] output = new byte[length + 1];
        output[length] = 0xA5;
        fixed (byte* p = password, s = salt, o = output)
        {
            Assert.Equal(0, Native.Pkcs12Kdf(hash, id, p, (nuint)password.Length, s, (nuint)salt.Length, (ulong)iterations, o, (nuint)length));
        }

        Assert.Equal(0xA5, output[length]);
        return output[..length];
    }

    /// <summary>httpasm_pkcs12_password's output for UTF-8 text.</summary>
    /// <param name="utf8">The text.</param>
    /// <returns>The BMPString octets.</returns>
    private static byte[] Bmp(byte[] utf8)
    {
        byte[] output = new byte[(2 * utf8.Length) + 2];
        long n;
        fixed (byte* o = output, u = utf8)
        {
            n = Native.Pkcs12Password(o, (nuint)output.Length, u, (nuint)utf8.Length);
        }

        Assert.True(n >= 2);
        return output[..(int)n];
    }

    /// <summary>What httpasm_pkcs12_load gave.</summary>
    /// <param name="Answer">Its answer.</param>
    /// <param name="Report">The struct after it.</param>
    /// <param name="Key">The key's octets after it.</param>
    /// <param name="Certificates">The certificates' DER, in the arrays' order.</param>
    /// <param name="Room">The room after the call (null when none was kept).</param>
    /// <param name="FileLength">The file's octets: the room's two work areas follow the first that many.</param>
    internal sealed record Opened(int Answer, Pkcs12 Report, byte[] Key, List<byte[]> Certificates, byte[]? Room = null, int FileLength = 0)
    {
        /// <summary>Whether the key is all zeros (as a refusal leaves it).</summary>
        public bool KeyAllZeros => Key.All(b => b == 0);

        /// <summary>Whether the room's two work areas (after the certificates' first file-length octets) are all
        /// zeros - what the library wipes before it returns, a decrypted SafeContents among them.</summary>
        public bool WorkAreasZero => Room is not null && Room.AsSpan(FileLength, 2 * FileLength).IndexOfAnyExcept((byte)0) < 0;

        /// <summary>Whether the key is a certificate's key pair (httpasm_private_key_matches).</summary>
        /// <param name="certificate">The certificate's DER.</param>
        /// <returns>True when its public key is the key's.</returns>
        public bool KeyMatches(byte[] certificate)
        {
            byte[] keyCopy = GC.AllocateArray<byte>(Key.Length, pinned: true);
            Key.CopyTo(keyCopy, 0);
            byte[] der = GC.AllocateArray<byte>(certificate.Length, pinned: true);
            certificate.CopyTo(der, 0);
            byte[] cert = new byte[Native.StructSize(26)];
            byte[] pub = new byte[Native.StructSize(27)];
            fixed (byte* k = keyCopy, d = der, c = cert, p = pub)
            {
                if (Native.CertificateRead((Certificate*)c, d, (nuint)der.Length) != 0)
                {
                    return false;
                }

                Certificate* read = (Certificate*)c;
                if (Native.PublicKeyRead((PublicKey*)p, read->Spki, read->SpkiLength) <= 0)
                {
                    return false;
                }

                return Native.PrivateKeyMatches((PrivateKey*)k, (PublicKey*)p) == 0;
            }
        }
    }

    /// <summary>httpasm_pkcs12_load over a file, with room enough and arrays of 32.</summary>
    /// <param name="pfx">The file.</param>
    /// <param name="password">The password (UTF-8).</param>
    /// <param name="flags">The struct's flags.</param>
    /// <param name="workMax">Its work limit (0: the default).</param>
    /// <param name="withKey">Whether to ask for the key.</param>
    /// <returns>What it gave.</returns>
    internal static Opened Open(byte[] pfx, string password, uint flags = 0, ulong workMax = 0, bool withKey = true) =>
        Open(pfx, Encoding.UTF8.GetBytes(password), flags, workMax, withKey);

    /// <summary>httpasm_pkcs12_load over a file, with room enough and arrays of 32.</summary>
    /// <param name="pfx">The file.</param>
    /// <param name="password">The password's octets.</param>
    /// <param name="flags">The struct's flags.</param>
    /// <param name="workMax">Its work limit (0: the default).</param>
    /// <param name="withKey">Whether to ask for the key.</param>
    /// <returns>What it gave.</returns>
    internal static Opened Open(byte[] pfx, byte[] password, uint flags = 0, ulong workMax = 0, bool withKey = true)
    {
        byte[] input = GC.AllocateArray<byte>(pfx.Length, pinned: true);
        pfx.CopyTo(input, 0);
        byte[] room = GC.AllocateArray<byte>((3 * pfx.Length) + 1, pinned: true);
        byte[] key = GC.AllocateArray<byte>((int)Native.StructSize(25), pinned: true);
        Array.Fill(key, (byte)0x5A);
        byte*[] pointers = new byte*[32];
        nuint[] lengths = new nuint[32];
        fixed (byte* i = input, r = room, k = key, pw = password)
        fixed (byte** cp = pointers)
        fixed (nuint* lp = lengths)
        {
            Pkcs12 p12 = new()
            {
                Room = r, Capacity = (nuint)room.Length, Certificates = cp, Lengths = lp, Count = 32, Flags = flags, WorkMax = workMax,
            };
            int answer = Native.Pkcs12Load(&p12, withKey ? (PrivateKey*)k : null, i, (nuint)input.Length, pw, (nuint)password.Length);
            var certificates = new List<byte[]>();
            if (answer >= 0)
            {
                for (int c = 0; c < (int)p12.Count; c++)
                {
                    certificates.Add(new ReadOnlySpan<byte>(pointers[c], (int)lengths[c]).ToArray());
                }
            }

            return new Opened(answer, p12, key, certificates, room, pfx.Length);
        }
    }
}
