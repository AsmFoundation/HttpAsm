using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 2's AES: AES-192 beside AES-128 and AES-256, the decryption at every key size
/// (httpasm_aes_decrypt_block), raw CBC both ways (httpasm_aes_cbc_encrypt, _decrypt: NIST SP
/// 800-38A 6.2) and PKCS #7's padding checked in constant time (httpasm_pkcs7_unpad: RFC 8018
/// 6.1.1 step 4 and B.2.5, RFC 5652 6.3) - what PBES2 (PKCS #12's encryption since OpenSSL 3.0)
/// decrypts with. Held to FIPS 197's appendices, NIST's AESAVS known-answer files in both
/// directions (ECB and CBC, all three key sizes), Wycheproof's aes_cbc_pkcs5 file and .NET's AES
/// on random keys, IVs and messages. tests/run-linux.sh runs the suite at every tier: AES-NI and
/// the constant-time bitsliced v1, whose decryption is the inverse S-box of specs/circuits.cs.
/// </summary>
public sealed unsafe class AesCbcTests
{
    /// <summary>
    /// FIPS 197 appendix C, all three examples (C.1 AES-128, C.2 AES-192, C.3 AES-256: the key
    /// 00 01 02 ... and the plaintext 00 11 22 ... ff), encrypted and decrypted back, in place too.
    /// </summary>
    /// <param name="key">The key, hex.</param>
    /// <param name="ciphertext">The ciphertext, hex.</param>
    [Theory]
    [InlineData("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a")]
    [InlineData("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191")]
    [InlineData("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089")]
    public void MatchesFips197AppendixCBothWays(string key, string ciphertext)
    {
        Platform.RequireLinuxX64();
        byte[] plaintext = Convert.FromHexString("00112233445566778899aabbccddeeff");
        Assert.Equal(ciphertext, Convert.ToHexStringLower(Block(Convert.FromHexString(key), plaintext, decrypt: false)));
        Assert.Equal(plaintext, Block(Convert.FromHexString(key), Convert.FromHexString(ciphertext), decrypt: true));
    }

    /// <summary>FIPS 197 A.2: AES-192's key schedule, its last round key (w[48..51]) as the
    /// library keeps it, and 12 rounds.</summary>
    [Fact]
    public void ExpandsAnAes192KeyAsFips197AppendixA()
    {
        Platform.RequireLinuxX64();
        byte[] octets = Convert.FromHexString("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
        AesKey k;
        fixed (byte* p = octets)
        {
            Assert.Equal(0, Native.AesInit(&k, p, 24));
        }

        Assert.Equal(12u, k.Rounds);
        Assert.Equal("e98ba06f448c773c8ecc720401002202", Convert.ToHexStringLower(new ReadOnlySpan<byte>(k.RoundKeys + 16 * 12, 16)));
        Assert.True(new ReadOnlySpan<byte>(k.RoundKeys + 16 * 13, 32).IndexOfAnyExcept((byte)0) < 0, "AES-192's two unused slots are not zero");
    }

    /// <summary>
    /// Every record of NIST's AESAVS ECB known-answer files at all three key sizes, both
    /// directions: the ciphertext decrypts to the plaintext, and (AES-192's files, new to the
    /// cipher) the plaintext encrypts to the ciphertext.
    /// </summary>
    /// <param name="file">The response file.</param>
    /// <param name="records">How many records it holds.</param>
    [Theory]
    [InlineData("ECBGFSbox128.rsp", 14)]
    [InlineData("ECBGFSbox192.rsp", 12)]
    [InlineData("ECBGFSbox256.rsp", 10)]
    [InlineData("ECBKeySbox128.rsp", 42)]
    [InlineData("ECBKeySbox192.rsp", 48)]
    [InlineData("ECBKeySbox256.rsp", 32)]
    [InlineData("ECBVarKey128.rsp", 256)]
    [InlineData("ECBVarKey192.rsp", 384)]
    [InlineData("ECBVarKey256.rsp", 512)]
    [InlineData("ECBVarTxt128.rsp", 256)]
    [InlineData("ECBVarTxt192.rsp", 256)]
    [InlineData("ECBVarTxt256.rsp", 256)]
    public void MatchesNistsEcbKnownAnswersBothWays(string file, int records)
    {
        Platform.RequireLinuxX64();
        int count = 0;
        foreach (Dictionary<string, string> record in Vectors.CavpRecords(Vectors.Path("cavp/aes/" + file)))
        {
            byte[] key = Convert.FromHexString(record["KEY"]);
            Assert.Equal(record["PLAINTEXT"], Convert.ToHexStringLower(Block(key, Convert.FromHexString(record["CIPHERTEXT"]), decrypt: true)));
            Assert.Equal(record["CIPHERTEXT"], Convert.ToHexStringLower(Block(key, Convert.FromHexString(record["PLAINTEXT"]), decrypt: false)));
            count++;
        }

        Assert.Equal(records, count);
    }

    /// <summary>
    /// Every record of NIST's AESAVS CBC known-answer files at all three key sizes: each a key, an
    /// IV, a block and its CBC encryption, in both of the file's sections - encrypted by
    /// httpasm_aes_cbc_encrypt and decrypted by httpasm_aes_cbc_decrypt.
    /// </summary>
    /// <param name="file">The response file.</param>
    /// <param name="records">How many records it holds.</param>
    [Theory]
    [InlineData("CBCGFSbox128.rsp", 14)]
    [InlineData("CBCGFSbox192.rsp", 12)]
    [InlineData("CBCGFSbox256.rsp", 10)]
    [InlineData("CBCKeySbox128.rsp", 42)]
    [InlineData("CBCKeySbox192.rsp", 48)]
    [InlineData("CBCKeySbox256.rsp", 32)]
    [InlineData("CBCVarKey128.rsp", 256)]
    [InlineData("CBCVarKey192.rsp", 384)]
    [InlineData("CBCVarKey256.rsp", 512)]
    [InlineData("CBCVarTxt128.rsp", 256)]
    [InlineData("CBCVarTxt192.rsp", 256)]
    [InlineData("CBCVarTxt256.rsp", 256)]
    public void MatchesNistsCbcKnownAnswers(string file, int records)
    {
        Platform.RequireLinuxX64();
        int count = 0;
        foreach (Dictionary<string, string> record in Vectors.CavpRecords(Vectors.Path("cavp/aes/" + file)))
        {
            byte[] key = Convert.FromHexString(record["KEY"]);
            byte[] iv = Convert.FromHexString(record["IV"]);
            (int encrypted, byte[] ciphertext) = Cbc(key, iv, Convert.FromHexString(record["PLAINTEXT"]), decrypt: false);
            (int decrypted, byte[] plaintext) = Cbc(key, iv, Convert.FromHexString(record["CIPHERTEXT"]), decrypt: true);
            Assert.Equal(0, encrypted);
            Assert.Equal(0, decrypted);
            Assert.Equal(record["CIPHERTEXT"], Convert.ToHexStringLower(ciphertext));
            Assert.Equal(record["PLAINTEXT"], Convert.ToHexStringLower(plaintext));
            count++;
        }

        Assert.Equal(records, count);
    }

    /// <summary>
    /// .NET's AES on random keys of all three sizes, random IVs and messages of 0 to 40 blocks (the
    /// lengths around the decryption's eight-block steps among them): single blocks both ways,
    /// raw CBC both ways equal to .NET's (PaddingMode.None), and both again in place (output over
    /// input); then .NET's PKCS #7-padded encryption, decrypted and unpadded, gives the message.
    /// </summary>
    [Fact]
    public void MatchesDotNetOnRandomKeysIvsAndMessages()
    {
        Platform.RequireLinuxX64();
        var random = new Random(38_1);
        for (int i = 0; i < 1500; i++)
        {
            byte[] key = new byte[(random.Next(3) + 2) * 8];        // 16, 24 or 32
            byte[] iv = new byte[16];
            byte[] message = new byte[16 * random.Next(0, 41)];
            random.NextBytes(key);
            random.NextBytes(iv);
            random.NextBytes(message);
            using var aes = Aes.Create();
            aes.Key = key;
            byte[] expected = aes.EncryptCbc(message, iv, PaddingMode.None);
            (int encrypted, byte[] ciphertext) = Cbc(key, iv, message, decrypt: false);
            Assert.Equal(0, encrypted);
            Assert.Equal(expected, ciphertext);
            (int decrypted, byte[] back) = Cbc(key, iv, ciphertext, decrypt: true);
            Assert.Equal(0, decrypted);
            Assert.Equal(message, back);
            Assert.Equal(expected, CbcInPlace(key, iv, message, decrypt: false));
            Assert.Equal(message, CbcInPlace(key, iv, ciphertext, decrypt: true));
            if (message.Length >= 16)
            {
                byte[] block = message[..16];
                Assert.Equal(aes.EncryptEcb(block, PaddingMode.None), Block(key, block, decrypt: false));
                Assert.Equal(aes.DecryptEcb(block, PaddingMode.None), Block(key, block, decrypt: true));
            }

            byte[] content = message.Length == 0 ? [] : message[..random.Next(0, message.Length)];
            byte[] padded = aes.EncryptCbc(content, iv, PaddingMode.PKCS7);
            (int opened, byte[] plain) = Cbc(key, iv, padded, decrypt: true);
            Assert.Equal(0, opened);
            Assert.Equal(content.Length, Unpad(plain, 16));
            Assert.Equal(content, plain[..content.Length]);
        }
    }

    /// <summary>
    /// A length that is no multiple of 16 (1, 15, 17, 31) is refused by both directions with -1,
    /// and nothing is written; 0 is a CBC of no blocks (0, nothing written).
    /// </summary>
    /// <param name="length">The refused or empty length.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(31)]
    [InlineData(0)]
    public void RefusesPartialBlocks(int length)
    {
        Platform.RequireLinuxX64();
        byte[] key = new byte[16], iv = new byte[16], input = new byte[Math.Max(length, 1)];
        foreach (bool decrypt in new[] { false, true })
        {
            byte[] output = new byte[48];
            output.AsSpan().Fill(0xEE);
            int result;
            AesKey k;
            fixed (byte* kp = key, ip = iv, i = input, o = output)
            {
                Assert.Equal(0, Native.AesInit(&k, kp, 16));
                result = decrypt ? Native.AesCbcDecrypt(&k, ip, i, (nuint)length, o) : Native.AesCbcEncrypt(&k, ip, i, (nuint)length, o);
            }

            Assert.Equal(length == 0 ? 0 : -1, result);
            Assert.True(output.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, $"length {length}: wrote past a refusal");
        }
    }

    /// <summary>
    /// httpasm_pkcs7_unpad on every padding a block of 8 or 16 can end with: each valid one (1 to
    /// the block, every octet its count) gives the content's length; every invalid last octet (0,
    /// above the block) and every valid count with one of its other octets wrong is -1; lengths
    /// that are 0 or no multiple of the block, and blocks other than 8 and 16, are -1.
    /// </summary>
    [Fact]
    public void UnpadsEveryPaddingAndRefusesTheRest()
    {
        Platform.RequireLinuxX64();
        foreach (int block in new[] { 8, 16 })
        {
            foreach (int blocks in new[] { 1, 2, 3 })
            {
                int length = block * blocks;
                for (int pad = 0; pad <= 255; pad++)
                {
                    byte[] data = new byte[length];
                    new Random(pad * 31 + block).NextBytes(data);
                    data[^1] = (byte)pad;
                    bool valid = pad >= 1 && pad <= block;
                    if (valid)
                    {
                        data.AsSpan(length - pad).Fill((byte)pad);
                        Assert.Equal(length - pad, Unpad(data, block));
                        for (int wrong = 2; wrong <= pad; wrong++)          // one octet of the padding off
                        {
                            byte[] bad = (byte[])data.Clone();
                            bad[length - wrong] ^= 0x01;
                            Assert.Equal(-1, Unpad(bad, block));
                        }
                    }
                    else
                    {
                        Assert.Equal(-1, Unpad(data, block));
                    }
                }
            }

            Assert.Equal(-1, Unpad([], block));
            Assert.Equal(-1, Unpad(new byte[block + 1], block));
        }

        byte[] sixteen = new byte[16];
        sixteen.AsSpan().Fill(4);
        Assert.Equal(-1, Unpad(sixteen, 4));                            // a block it does not take
        Assert.Equal(-1, Unpad(sixteen, 32));
        Assert.Equal(12, Unpad(sixteen, 16));
    }

    /// <summary>
    /// Project Wycheproof's AES-CBC with PKCS #5 padding: every test decrypted and unpadded; a valid
    /// one gives its message, an invalid one (padding wrong in each of the ways the file tries,
    /// ciphertexts of no whole block) is refused - by the length check or by the unpad.
    /// </summary>
    [Fact]
    public void PassesWycheproofsCbcPkcs5Tests()
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path("wycheproof/aes_cbc_pkcs5_test.json");
        int count = 0;
        foreach ((_, System.Text.Json.JsonElement test) in Vectors.WycheproofTests(path))
        {
            byte[] key = Convert.FromHexString(test.GetProperty("key").GetString()!);
            byte[] iv = Convert.FromHexString(test.GetProperty("iv").GetString()!);
            byte[] message = Convert.FromHexString(test.GetProperty("msg").GetString()!);
            byte[] ciphertext = Convert.FromHexString(test.GetProperty("ct").GetString()!);
            bool valid = test.GetProperty("result").GetString() == "valid";
            string id = $"tcId {test.GetProperty("tcId").GetInt32()}: {test.GetProperty("comment").GetString()}";
            (int decrypted, byte[] plain) = Cbc(key, iv, ciphertext, decrypt: true);
            long content = decrypted == 0 && ciphertext.Length > 0 ? Unpad(plain, 16) : -1;
            if (valid)
            {
                Assert.True(content == message.Length, id);
                Assert.Equal(message, plain[..message.Length]);
            }
            else
            {
                Assert.True(content == -1, id);
            }

            count++;
        }

        using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
        Assert.Equal(document.RootElement.GetProperty("numberOfTests").GetInt32(), count);
    }

    /// <summary>One block through a fresh key, either direction.</summary>
    /// <param name="key">16, 24 or 32 octets.</param>
    /// <param name="input">16 octets.</param>
    /// <param name="decrypt">Decrypt rather than encrypt.</param>
    /// <returns>The output block.</returns>
    private static byte[] Block(byte[] key, byte[] input, bool decrypt)
    {
        byte[] output = new byte[16];
        AesKey k;
        fixed (byte* p = key, i = input, o = output)
        {
            Assert.Equal(0, Native.AesInit(&k, p, (nuint)key.Length));
            if (decrypt)
            {
                Native.AesDecryptBlock(&k, i, o);
            }
            else
            {
                Native.AesEncryptBlock(&k, i, o);
            }
        }

        return output;
    }

    /// <summary>Raw CBC into a separate buffer (internal: <see cref="Pbkdf2Tests"/>' PBES2 test
    /// composes it with the key derivation, as step 5's PKCS#12 will).</summary>
    /// <param name="key">The key: 16, 24 or 32 octets (any other fails the init's assertion).</param>
    /// <param name="iv">16 octets.</param>
    /// <param name="input">The input.</param>
    /// <param name="decrypt">Decrypt rather than encrypt.</param>
    /// <returns>The function's result (0, or -1 for a length of no whole block) and the output.</returns>
    internal static (int Result, byte[] Output) Cbc(byte[] key, byte[] iv, byte[] input, bool decrypt)
    {
        byte[] output = new byte[input.Length];
        int result;
        AesKey k;
        fixed (byte* p = key, v = iv, i = input, o = output)
        {
            Assert.Equal(0, Native.AesInit(&k, p, (nuint)key.Length));
            result = decrypt ? Native.AesCbcDecrypt(&k, v, i, (nuint)input.Length, o) : Native.AesCbcEncrypt(&k, v, i, (nuint)input.Length, o);
        }

        return (result, output);
    }

    /// <summary>Raw CBC in place: the output written over a copy of the input.</summary>
    /// <param name="key">The key.</param>
    /// <param name="iv">16 octets.</param>
    /// <param name="input">The input (not changed: a copy is used).</param>
    /// <param name="decrypt">Decrypt rather than encrypt.</param>
    /// <returns>The output.</returns>
    private static byte[] CbcInPlace(byte[] key, byte[] iv, byte[] input, bool decrypt)
    {
        byte[] buffer = (byte[])input.Clone();
        AesKey k;
        fixed (byte* p = key, v = iv, b = buffer)
        {
            Assert.Equal(0, Native.AesInit(&k, p, (nuint)key.Length));
            Assert.Equal(0, decrypt ? Native.AesCbcDecrypt(&k, v, b, (nuint)buffer.Length, b) : Native.AesCbcEncrypt(&k, v, b, (nuint)buffer.Length, b));
        }

        return buffer;
    }

    /// <summary>httpasm_pkcs7_unpad on a buffer (internal: <see cref="Pbkdf2Tests"/>' PBES2 test
    /// unpads with it).</summary>
    /// <param name="data">The octets.</param>
    /// <param name="block">The block size.</param>
    /// <returns>The function's answer: the content's length, or -1 for padding refused.</returns>
    internal static long Unpad(byte[] data, int block)
    {
        fixed (byte* d = data)
        {
            return Native.Pkcs7Unpad(d, (nuint)data.Length, (nuint)block);
        }
    }
}
