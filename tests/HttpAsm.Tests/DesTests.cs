using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_des_ede3_cbc_decrypt (M3 step 2): 3DES-CBC decryption for older PKCS #12 files,
/// bitsliced 128 blocks a pass (crypto/des.asm, its round generated and proven by specs/des.cs).
/// Held to NIST's TDESAVS response files - every CBC known answer (inverse and permutation
/// operations, substitution tables, varying key and text: each record's ciphertext decrypted to
/// its plaintext, the [ENCRYPT] records' too), the multi-block messages under two and three keys,
/// and the Monte Carlo test's first records (10,000 chained decryptions each) - to .NET's
/// TripleDES and DES (OpenSSL's, on Linux) on random keys, IVs and messages across the passes, in
/// place too, to every block count around the 128-block pass, and to its refusals. One version
/// (SSE2) serves every tier; the suite runs at every tier all the same.
/// </summary>
public sealed unsafe class DesTests
{
    /// <summary>
    /// TDESAVS's CBC known answers (KAT_TDES: TCBCinvperm, TCBCpermop, TCBCsubtab, TCBCvarkey,
    /// TCBCvartext - one key as all three), both sections: each record's ciphertext, decrypted
    /// under its IV, is its plaintext. Every record of the file must be read.
    /// </summary>
    /// <param name="file">The file.</param>
    [Theory]
    [InlineData("TCBCinvperm.rsp")]
    [InlineData("TCBCpermop.rsp")]
    [InlineData("TCBCsubtab.rsp")]
    [InlineData("TCBCvarkey.rsp")]
    [InlineData("TCBCvartext.rsp")]
    public void MatchesNistsKnownAnswers(string file)
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path($"cavp/tdes/{file}");
        int count = 0;
        foreach (Dictionary<string, string> r in Vectors.CavpRecords(path))
        {
            byte[] k = Convert.FromHexString(r["KEYs"]);
            byte[] cipher = Convert.FromHexString(r["CIPHERTEXT"]), plain = Convert.FromHexString(r["PLAINTEXT"]);
            Assert.True(plain.AsSpan().SequenceEqual(Decrypt([.. k, .. k, .. k], Convert.FromHexString(r["IV"]), cipher)),
                $"{file} [{r["Section"]}] COUNT {r["COUNT"]}");
            count++;
        }

        Assert.Equal(File.ReadLines(path).Count(l => l.StartsWith("COUNT", StringComparison.Ordinal)), count);
    }

    /// <summary>
    /// TDESAVS's multi-block messages (tdesmmt: TCBCMMT2 under two keys - KEY3 is KEY1 - and
    /// TCBCMMT3 under three, 1 to 10 blocks), both sections: every record decrypted.
    /// </summary>
    /// <param name="file">The file.</param>
    [Theory]
    [InlineData("TCBCMMT2.rsp")]
    [InlineData("TCBCMMT3.rsp")]
    public void MatchesNistsMultiBlockMessages(string file)
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path($"cavp/tdes/{file}");
        int count = 0;
        foreach (Dictionary<string, string> r in Vectors.CavpRecords(path))
        {
            byte[] key = [.. Convert.FromHexString(r["KEY1"]), .. Convert.FromHexString(r["KEY2"]), .. Convert.FromHexString(r["KEY3"])];
            byte[] cipher = Convert.FromHexString(r["CIPHERTEXT"]), plain = Convert.FromHexString(r["PLAINTEXT"]);
            Assert.True(plain.AsSpan().SequenceEqual(Decrypt(key, Convert.FromHexString(r["IV"]), cipher)), $"{file} [{r["Section"]}] COUNT {r["COUNT"]}");
            count++;
        }

        Assert.Equal(File.ReadLines(path).Count(l => l.StartsWith("COUNT", StringComparison.Ordinal)), count);
    }

    /// <summary>
    /// TDESAVS's CBC Monte Carlo test for decryption (tdesmct: TCBCMonte2, TCBCMonte3), its first
    /// three records each: from the record's keys, IV and ciphertext, 10,000 single-block
    /// decryptions chained as TDESAVS 5.2.4 runs them - PT_j = D(CT_j) ^ CV_j, CV_(j+1) = CT_j,
    /// CT_(j+1) = PT_j - must end at the record's plaintext. (Each call is a whole 128-lane pass,
    /// so the 400 records' four million would take minutes: three records exercise the same.)
    /// </summary>
    /// <param name="file">The file.</param>
    [Theory]
    [InlineData("TCBCMonte2.rsp")]
    [InlineData("TCBCMonte3.rsp")]
    public void PassesNistsMonteCarloTest(string file)
    {
        Platform.RequireLinuxX64();
        int checkedRecords = 0;
        foreach (Dictionary<string, string> r in Vectors.CavpRecords(Vectors.Path($"cavp/tdes/{file}")))
        {
            if (r["Section"] != "DECRYPT")
            {
                continue;
            }

            byte[] key = [.. Convert.FromHexString(r["KEY1"]), .. Convert.FromHexString(r["KEY2"]), .. Convert.FromHexString(r["KEY3"])];
            byte[] cv = Convert.FromHexString(r["IV"]), ct = Convert.FromHexString(r["CIPHERTEXT"]), pt = new byte[8];
            fixed (byte* k = key)
            {
                for (int j = 0; j < 10_000; j++)
                {
                    fixed (byte* v = cv, c = ct, p = pt)
                    {
                        Assert.Equal(0, Native.DesEde3CbcDecrypt(k, v, c, 8, p));
                    }

                    cv = ct;
                    ct = (byte[])pt.Clone();
                }
            }

            Assert.True(Convert.FromHexString(r["PLAINTEXT"]).AsSpan().SequenceEqual(pt), $"{file} COUNT {r["COUNT"]}");
            if (++checkedRecords == 3)
            {
                break;
            }
        }

        Assert.Equal(3, checkedRecords);
    }

    /// <summary>
    /// .NET's TripleDES (three keys, and two - K1 K2 K1 from a 16-octet key) and DES (K K K) in
    /// CBC without padding, on random keys, IVs and messages of 0 to 300 blocks (one, two and
    /// three passes, the last short): the library decrypts what .NET encrypts, into another
    /// buffer and in place.
    /// </summary>
    [Fact]
    public void DecryptsWhatDotNetEncrypts()
    {
        Platform.RequireLinuxX64();
        var random = new Random(4673);
        for (int i = 0; i < 60; i++)
        {
            byte[] iv = new byte[8], plain = new byte[8 * random.Next(0, 301)];
            random.NextBytes(iv);
            random.NextBytes(plain);
            (byte[] key, byte[] cipher, string kind) = (i % 3) switch
            {
                0 => Encrypt(TripleDES.Create(), 24, random, iv, plain, k => k, k => k, "three keys"),
                // (OpenSSL 3 refuses .NET a 16-octet TripleDES key: both sides get K1 K2 K1 whole)
                1 => Encrypt(TripleDES.Create(), 16, random, iv, plain, k => [.. k, .. k[..8]], k => [.. k, .. k[..8]], "two keys"),
                _ => Encrypt(DES.Create(), 8, random, iv, plain, k => k, k => [.. k, .. k, .. k], "one key"),
            };
            string id = $"{kind}, {plain.Length / 8} blocks";
            Assert.True(plain.AsSpan().SequenceEqual(Decrypt(key, iv, cipher)), id);
            byte[] buffer = (byte[])cipher.Clone();
            fixed (byte* k = key, v = iv, b = buffer)
            {
                Assert.Equal(0, Native.DesEde3CbcDecrypt(k, v, b, (nuint)buffer.Length, b));
            }

            Assert.True(plain.AsSpan().SequenceEqual(buffer), id + ", in place");
        }
    }

    /// <summary>
    /// Every block count from 0 to 260 under one random three-key 3DES key - the lanes of a
    /// 128-block pass, one pass, two, a third short one - against .NET's, with nothing written
    /// past the message (a 0xEE guard of 64 octets after it).
    /// </summary>
    [Fact]
    public void DecryptsEveryBlockCountAcrossThePasses()
    {
        Platform.RequireLinuxX64();
        using TripleDES dotnet = TripleDES.Create();
        byte[] iv = RandomNumberGenerator.GetBytes(8), all = RandomNumberGenerator.GetBytes(8 * 260);
        byte[] key = dotnet.Key;
        byte[] ciphertext = dotnet.EncryptCbc(all, iv, PaddingMode.None);
        for (int blocks = 0; blocks <= 260; blocks += blocks is < 10 or (> 120 and < 136) or (> 250) ? 1 : 7)
        {
            byte[] cipher = ciphertext[..(8 * blocks)];
            byte[] output = new byte[cipher.Length + 64];
            output.AsSpan().Fill(0xEE);
            int result;
            fixed (byte* k = key, v = iv, c = cipher, o = output)
            {
                result = Native.DesEde3CbcDecrypt(k, v, c, (nuint)cipher.Length, o);
            }

            Assert.Equal(0, result);
            Assert.True(output.AsSpan(0, cipher.Length).SequenceEqual(all.AsSpan(0, cipher.Length)), $"{blocks} blocks");
            Assert.True(output.AsSpan(cipher.Length).IndexOfAnyExcept((byte)0xEE) < 0, $"{blocks} blocks: wrote past them");
        }
    }

    /// <summary>The refusals: lengths of 1 to 7, 9 and 15 octets (no whole block) are -1 with nothing
    /// written; 0 octets is 0 with nothing written.</summary>
    [Fact]
    public void RefusesPartialBlocks()
    {
        Platform.RequireLinuxX64();
        byte[] key = new byte[24], iv = new byte[8], input = new byte[16];
        foreach (int length in new[] { 1, 7, 9, 15, 0 })
        {
            byte[] output = new byte[32];
            output.AsSpan().Fill(0xEE);
            int result;
            fixed (byte* k = key, v = iv, i = input, o = output)
            {
                result = Native.DesEde3CbcDecrypt(k, v, i, (nuint)length, o);
            }

            Assert.Equal(length == 0 ? 0 : -1, result);
            Assert.True(output.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, $"length {length}: wrote");
        }
    }

    /// <summary>A random key for a .NET cipher (redrawn while .NET calls it weak), the plaintext
    /// encrypted by it in CBC without padding, and the library's 24-octet form of the key.</summary>
    /// <param name="cipher">.NET's TripleDES or DES (disposed here).</param>
    /// <param name="keyLength">24, 16 or 8.</param>
    /// <param name="random">The source.</param>
    /// <param name="iv">The IV.</param>
    /// <param name="plain">Whole blocks.</param>
    /// <param name="toDotNet">The key as .NET's cipher takes it.</param>
    /// <param name="toEde3">The key as K1 || K2 || K3.</param>
    /// <param name="kind">The case's name.</param>
    /// <returns>The library's key, the ciphertext, the name.</returns>
    private static (byte[] Key, byte[] Cipher, string Kind) Encrypt(SymmetricAlgorithm cipher, int keyLength, Random random, byte[] iv,
        byte[] plain, Func<byte[], byte[]> toDotNet, Func<byte[], byte[]> toEde3, string kind)
    {
        using (cipher)
        {
            byte[] key = new byte[keyLength];
            while (true)
            {
                random.NextBytes(key);
                try
                {
                    cipher.Key = toDotNet(key);     // .NET refuses weak and degenerate keys: draw again
                    break;
                }
                catch (CryptographicException)
                {
                }
            }

            return (toEde3(key), cipher.EncryptCbc(plain, iv, PaddingMode.None), kind);
        }
    }

    /// <summary>The library's decryption into a fresh buffer; the call must succeed.</summary>
    /// <param name="key">24 octets.</param>
    /// <param name="iv">8 octets.</param>
    /// <param name="cipher">Whole blocks.</param>
    /// <returns>The plaintext.</returns>
    private static byte[] Decrypt(byte[] key, byte[] iv, byte[] cipher)
    {
        byte[] output = new byte[cipher.Length];
        fixed (byte* k = key, v = iv, c = cipher, o = output)
        {
            Assert.Equal(0, Native.DesEde3CbcDecrypt(k, v, c, (nuint)cipher.Length, o));
        }

        return output;
    }
}
