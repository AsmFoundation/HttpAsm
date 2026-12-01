using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_pbkdf2 (RFC 8018 5.2; M3 step 2): PBES2's key derivation and PKCS #12's PBMAC1, under
/// each of RFC 8018 B.1's PRFs. Held to RFC 6070's and RFC 7914's published derivations, to
/// Project Wycheproof's five PBKDF2 files (RFC 6070's 16,777,216 iterations among them) and its
/// fifteen PBES2 files (the derivation composed with AES-CBC and PKCS #7, both ways), to .NET's
/// Rfc2898DeriveBytes.Pbkdf2 on random passwords, salts, counts and lengths, and - for the three
/// PRFs .NET has not, SHA-224 and the SHA-512/t - to RFC 8018 5.2 written out in C# over
/// <see cref="Sha2Model"/>'s HMAC. The library's iterations are two compressions each on blocks
/// it builds itself, so these tests are what proves those blocks (their padding, the digests'
/// big-endian order, SHA-512/224's half word) right. The suite runs at every tier.
/// </summary>
public sealed unsafe class Pbkdf2Tests
{
    /// <summary>HTTPASM_PRF_HMAC_* by the name Wycheproof's files and .NET use.</summary>
    private static readonly Dictionary<string, (int Prf, int HLen)> Prfs = new()
    {
        ["sha1"] = (1, 20),
        ["sha224"] = (2, 28),
        ["sha256"] = (3, 32),
        ["sha384"] = (4, 48),
        ["sha512"] = (5, 64),
        ["sha512_224"] = (6, 28),
        ["sha512_256"] = (7, 32),
    };

    /// <summary>
    /// RFC 6070's PBKDF2-HMAC-SHA1 test vectors (all but its 16,777,216-iteration one, which
    /// Wycheproof's file carries) and RFC 7914 section 11's two PBKDF2-HMAC-SHA256 ones: one and
    /// many iterations, a derived key longer than one block (25 octets of SHA-1, 64 of SHA-256),
    /// NULs in the password and salt. (Each was computed again with Python's hashlib before it
    /// was written down.)
    /// </summary>
    /// <param name="prf">The PRF's name.</param>
    /// <param name="password">The password, text (\0 for NUL).</param>
    /// <param name="salt">The salt, text.</param>
    /// <param name="iterations">The count.</param>
    /// <param name="dk">The derived key, hex.</param>
    [Theory]
    [InlineData("sha1", "password", "salt", 1, "0c60c80f961f0e71f3a9b524af6012062fe037a6")]
    [InlineData("sha1", "password", "salt", 2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")]
    [InlineData("sha1", "password", "salt", 4096, "4b007901b765489abead49d926f721d065a429c1")]
    [InlineData("sha1", "passwordPASSWORDpassword", "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")]
    [InlineData("sha1", "pass\0word", "sa\0lt", 4096, "56fa6aa75548099dcc37d7f03425e0c3")]
    [InlineData("sha256", "passwd", "salt", 1, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")]
    [InlineData("sha256", "Password", "NaCl", 80000, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d")]
    public void MatchesThePublishedVectors(string prf, string password, string salt, int iterations, string dk)
    {
        Platform.RequireLinuxX64();
        (int result, byte[] derived) = Derive(prf, System.Text.Encoding.ASCII.GetBytes(password), System.Text.Encoding.ASCII.GetBytes(salt),
            (ulong)iterations, dk.Length / 2);
        Assert.Equal(0, result);
        Assert.Equal(dk, Convert.ToHexStringLower(derived));
    }

    /// <summary>
    /// Project Wycheproof's PBKDF2 files for SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512: every
    /// test (all valid derivations: empty and long passwords and salts, counts from 1 to RFC
    /// 6070's 16,777,216, lengths from 1 to 65 octets - one, two and more blocks).
    /// </summary>
    /// <param name="prf">The PRF's name (the file's).</param>
    [Theory]
    [InlineData("sha1")]
    [InlineData("sha224")]
    [InlineData("sha256")]
    [InlineData("sha384")]
    [InlineData("sha512")]
    public void PassesWycheproofsPbkdf2Tests(string prf)
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path($"wycheproof/pbkdf2_hmac{prf}_test.json");
        int count = 0;
        foreach ((_, System.Text.Json.JsonElement test) in Vectors.WycheproofTests(path))
        {
            byte[] password = Convert.FromHexString(test.GetProperty("password").GetString()!);
            byte[] salt = Convert.FromHexString(test.GetProperty("salt").GetString()!);
            ulong iterations = test.GetProperty("iterationCount").GetUInt64();
            int length = test.GetProperty("dkLen").GetInt32();
            (int result, byte[] derived) = Derive(prf, password, salt, iterations, length);
            string id = $"tcId {test.GetProperty("tcId").GetInt32()}: {test.GetProperty("comment").GetString()}";
            Assert.True(result == 0, id);
            Assert.True(test.GetProperty("dk").GetString() == Convert.ToHexStringLower(derived), id);
            count++;
        }

        using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
        Assert.Equal(document.RootElement.GetProperty("numberOfTests").GetInt32(), count);
    }

    /// <summary>
    /// Project Wycheproof's fifteen PBES2 files (RFC 8018 6.2: PBKDF2 under HMAC-SHA-1, -224,
    /// -256, -384 and -512, each with AES-128, -192 and -256 in CBC with PKCS #5 padding - PKCS
    /// #12's encryption since OpenSSL 3.0), 84 tests each, composed from step 2's three calls as
    /// step 5's PKCS#12 will compose them: the key derived by httpasm_pbkdf2 (4,096 iterations,
    /// the AES key's own length - SHA-1 needs two blocks for AES-192 and AES-256), the ciphertext
    /// decrypted by httpasm_aes_cbc_decrypt and unpadded by httpasm_pkcs7_unpad to the message;
    /// then the message padded (RFC 8018 6.1.1 step 4) and encrypted by httpasm_aes_cbc_encrypt
    /// back to the ciphertext. The passwords go in as the files' octets: printable, ASCII, UTF-8,
    /// not UTF-8, and RFC 7292 B.1's BMPString with its terminating NULs - PBES2 takes octets
    /// (formatting a BMPString is PKCS #12's own KDF's business, not PBKDF2's). Every test in the
    /// files is valid; one that was not would fail the first assertion rather than pass as a
    /// refusal nobody checked.
    /// </summary>
    /// <param name="prf">The PRF's name (the file's).</param>
    /// <param name="keyBits">The AES key's size in bits (the file's).</param>
    [Theory]
    [InlineData("sha1", 128)]
    [InlineData("sha1", 192)]
    [InlineData("sha1", 256)]
    [InlineData("sha224", 128)]
    [InlineData("sha224", 192)]
    [InlineData("sha224", 256)]
    [InlineData("sha256", 128)]
    [InlineData("sha256", 192)]
    [InlineData("sha256", 256)]
    [InlineData("sha384", 128)]
    [InlineData("sha384", 192)]
    [InlineData("sha384", 256)]
    [InlineData("sha512", 128)]
    [InlineData("sha512", 192)]
    [InlineData("sha512", 256)]
    public void DecryptsWycheproofsPbes2Tests(string prf, int keyBits)
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path($"wycheproof/pbes2_hmac{prf}_aes_{keyBits}_test.json");
        int count = 0;
        foreach ((_, System.Text.Json.JsonElement test) in Vectors.WycheproofTests(path))
        {
            string id = $"tcId {test.GetProperty("tcId").GetInt32()}: {test.GetProperty("comment").GetString()}";
            Assert.True(test.GetProperty("result").GetString() == "valid", id);
            byte[] password = Convert.FromHexString(test.GetProperty("password").GetString()!);
            byte[] salt = Convert.FromHexString(test.GetProperty("salt").GetString()!);
            ulong iterations = test.GetProperty("iterationCount").GetUInt64();
            byte[] iv = Convert.FromHexString(test.GetProperty("iv").GetString()!);
            byte[] message = Convert.FromHexString(test.GetProperty("msg").GetString()!);
            byte[] ciphertext = Convert.FromHexString(test.GetProperty("ct").GetString()!);

            (int derived, byte[] key) = Derive(prf, password, salt, iterations, keyBits / 8);
            Assert.True(derived == 0, id);
            (int decrypted, byte[] plain) = AesCbcTests.Cbc(key, iv, ciphertext, decrypt: true);
            Assert.True(decrypted == 0, id);
            Assert.True(AesCbcTests.Unpad(plain, 16) == message.Length, id);
            Assert.True(plain.AsSpan(0, message.Length).SequenceEqual(message), id);

            // the other way: PKCS #7's padding of 1 to 16 octets, each the padding's length
            int pad = 16 - (message.Length % 16);
            (int encrypted, byte[] again) = AesCbcTests.Cbc(key, iv, [.. message, .. Enumerable.Repeat((byte)pad, pad)], decrypt: false);
            Assert.True(encrypted == 0, id);
            Assert.True(again.AsSpan().SequenceEqual(ciphertext), id);
            count++;
        }

        using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
        Assert.Equal(document.RootElement.GetProperty("numberOfTests").GetInt32(), count);
    }

    /// <summary>
    /// .NET's Rfc2898DeriveBytes.Pbkdf2 for the four PRFs it has: random passwords of 0 to 300
    /// octets (both sides of each HMAC block, and the digest of a long key), salts of 0 to 100,
    /// counts of 1 to 40, lengths of 1 to 200 (up to several blocks, the last cut short).
    /// </summary>
    /// <param name="prf">The PRF's name.</param>
    [Theory]
    [InlineData("sha1")]
    [InlineData("sha256")]
    [InlineData("sha384")]
    [InlineData("sha512")]
    public void MatchesDotNetOnRandomInputs(string prf)
    {
        Platform.RequireLinuxX64();
        var name = new HashAlgorithmName(prf.ToUpperInvariant());
        var random = new Random(8018 + Prfs[prf].Prf);
        for (int i = 0; i < 300; i++)
        {
            byte[] password = new byte[random.Next(0, 301)];
            byte[] salt = new byte[random.Next(0, 101)];
            random.NextBytes(password);
            random.NextBytes(salt);
            int iterations = random.Next(1, 41);
            int length = random.Next(1, 201);
            (int result, byte[] derived) = Derive(prf, password, salt, (ulong)iterations, length);
            Assert.Equal(0, result);
            Assert.Equal(Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, name, length), derived);
        }
    }

    /// <summary>
    /// The three PRFs .NET has not - SHA-224, SHA-512/224, SHA-512/256 - against RFC 8018 5.2 in
    /// C# over <see cref="Sha2Model"/>'s HMAC: random passwords, salts, counts of 1 to 20 and
    /// lengths of 1 to 100 (SHA-512/224's 28-octet blocks cut where its half words fall).
    /// </summary>
    /// <param name="prf">The PRF's name.</param>
    [Theory]
    [InlineData("sha224")]
    [InlineData("sha512_224")]
    [InlineData("sha512_256")]
    public void MatchesTheModelOnTheTruncatedHashes(string prf)
    {
        Platform.RequireLinuxX64();
        Func<byte[], byte[]> hash = prf switch
        {
            "sha224" => m => Sha2Model.Sha224(m),
            "sha512_224" => m => Sha2Model.Sha512T(224, m),
            _ => m => Sha2Model.Sha512T(256, m),
        };
        int block = prf == "sha224" ? 64 : 128;
        var random = new Random(8018_2 + Prfs[prf].Prf);
        for (int i = 0; i < 120; i++)
        {
            byte[] password = new byte[random.Next(0, 200)];
            byte[] salt = new byte[random.Next(0, 60)];
            random.NextBytes(password);
            random.NextBytes(salt);
            int iterations = random.Next(1, 21);
            int length = random.Next(1, 101);
            (int result, byte[] derived) = Derive(prf, password, salt, (ulong)iterations, length);
            Assert.Equal(0, result);
            Assert.Equal(ModelPbkdf2(k => Sha2Model.Hmac(hash, block, password, k), salt, iterations, length), derived);
        }
    }

    /// <summary>
    /// The refusals, each with nothing written: an unknown PRF (0, 8, -1), 0 iterations, a length
    /// of 0, and a length one past RFC 8018's (2^32 - 1) * hLen for each PRF (the check alone
    /// runs, so the 16-octet buffer is enough: a length at the limit would derive gigabytes).
    /// </summary>
    [Fact]
    public void RefusesWhatRfc8018Refuses()
    {
        Platform.RequireLinuxX64();
        byte[] password = "pw"u8.ToArray(), salt = "salt"u8.ToArray();
        foreach (int prf in new[] { 0, 8, -1 })
        {
            Assert.Equal(-1, Raw(prf, password, salt, 1, 16));
        }

        Assert.Equal(-1, Raw(1, password, salt, 0, 16));
        Assert.Equal(-1, Raw(1, password, salt, 1, 0));
        foreach ((int prf, int hLen) in Prfs.Values)
        {
            Assert.Equal(-1, Raw(prf, password, salt, 1, (nuint)(0xFFFFFFFFul * (ulong)hLen + 1)));
        }
    }

    /// <summary>RFC 8018 5.2 in C#: T_i = U_1 ^ ... ^ U_c, U_1 = PRF(S || INT(i)), U_j =
    /// PRF(U_(j-1)), the blocks concatenated and cut.</summary>
    /// <param name="prf">The PRF keyed by the password (message to MAC).</param>
    /// <param name="salt">The salt.</param>
    /// <param name="iterations">c.</param>
    /// <param name="length">dkLen.</param>
    /// <returns>DK.</returns>
    private static byte[] ModelPbkdf2(Func<byte[], byte[]> prf, byte[] salt, int iterations, int length)
    {
        var dk = new List<byte>();
        for (uint i = 1; dk.Count < length; i++)
        {
            byte[] u = prf([.. salt, (byte)(i >> 24), (byte)(i >> 16), (byte)(i >> 8), (byte)i]);
            byte[] t = (byte[])u.Clone();
            for (int j = 2; j <= iterations; j++)
            {
                u = prf(u);
                for (int k = 0; k < t.Length; k++)
                {
                    t[k] ^= u[k];
                }
            }

            dk.AddRange(t);
        }

        return [.. dk.Take(length)];
    }

    /// <summary>httpasm_pbkdf2 by PRF name into a fresh buffer.</summary>
    /// <param name="prf">The PRF's name.</param>
    /// <param name="password">The password.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="iterations">The count.</param>
    /// <param name="length">The octets.</param>
    /// <returns>The result and the buffer.</returns>
    private static (int Result, byte[] Derived) Derive(string prf, byte[] password, byte[] salt, ulong iterations, int length)
    {
        byte[] derived = new byte[length];
        int result;
        fixed (byte* p = password, s = salt, d = derived)
        {
            result = Native.Pbkdf2(Prfs[prf].Prf, p, (nuint)password.Length, s, (nuint)salt.Length, iterations, d, (nuint)length);
        }

        return (result, derived);
    }

    /// <summary>httpasm_pbkdf2 with any length, into a 16-octet buffer of 0xEE that must stay so
    /// on a refusal.</summary>
    /// <param name="prf">HTTPASM_PRF_HMAC_*, or a refused value.</param>
    /// <param name="password">The password.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="iterations">The count.</param>
    /// <param name="length">The length passed (may far exceed the buffer: refused first).</param>
    /// <returns>The result.</returns>
    private static int Raw(int prf, byte[] password, byte[] salt, ulong iterations, nuint length)
    {
        byte[] buffer = new byte[16];
        buffer.AsSpan().Fill(0xEE);
        int result;
        fixed (byte* p = password, s = salt, b = buffer)
        {
            result = Native.Pbkdf2(prf, p, (nuint)password.Length, s, (nuint)salt.Length, iterations, b, length);
        }

        Assert.True(buffer.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, $"prf {prf}, length {length}: wrote past a refusal");
        return result;
    }
}
