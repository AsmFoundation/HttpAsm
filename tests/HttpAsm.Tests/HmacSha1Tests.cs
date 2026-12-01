using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// HMAC-SHA-1 (FIPS 198-1, RFC 2104) and HKDF-SHA-1 (RFC 5869) through the C ABI (M3 step 2): the
/// MAC and the PRF that PKCS #12 (RFC 7292 App. B) and PBKDF2 (RFC 8018) fix. Held to RFC 2202's
/// examples, NIST's CAVP HMAC file (its SHA-1 section), Project Wycheproof's HMAC and HKDF files
/// (RFC 5869's own SHA-1 test cases among the latter's), and .NET's HMACSHA1 and HKDF on random
/// keys and messages. Both run on SHA-1's compression, so the suite at every tier
/// (tests/run-linux.sh) runs both of its versions under them. The code is SHA-256's (crypto/hmac.asm
/// writes every hash's HMAC from one macro): these tests prove the SHA-1 instance, with its
/// 20-octet digest that is no multiple of the 16-octet moves the macro's stack copies use, on its
/// own.
/// </summary>
public sealed unsafe class HmacSha1Tests
{
    /// <summary>The .NET copy of httpasm_hmac_sha1_ctx has the library's size, 224 octets (struct
    /// id 45), and 45 is the table's last id: 46 answers 0.</summary>
    [Fact]
    public void StructureMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(224, Unsafe.SizeOf<HmacSha1Context>());
        Assert.Equal((uint)Unsafe.SizeOf<HmacSha1Context>(), Native.StructSize(45));
        Assert.Equal(0u, Native.StructSize(46));                    // past the table
    }

    /// <summary>
    /// RFC 2202's seven HMAC-SHA-1 examples: keys of 20, 4 and 25 octets (under the 64-octet
    /// block) and of 80 (over it: hashed first), messages shorter and longer than a block, and case
    /// 5's MAC whole (its 96-bit truncation is the first 12 octets of the same MAC).
    /// </summary>
    /// <param name="key">The key: hex, or "XX*N" for the octet XX N times.</param>
    /// <param name="message">The message: text, "hex:" and hex, or "XX*N".</param>
    /// <param name="mac">The MAC, in hex.</param>
    [Theory]
    [InlineData("0b*20", "Hi There", "b617318655057264e28bc0b6fb378c8ef146be00")]
    [InlineData("4a656665", "what do ya want for nothing?", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")]
    [InlineData("aa*20", "dd*50", "125d7342b9ac11cd91a39af48aa17b4f63f175d3")]
    [InlineData("0102030405060708090a0b0c0d0e0f10111213141516171819", "cd*50", "4c9007f4026250c6bc8414f9bf50c86c2d7235da")]
    [InlineData("0c*20", "Test With Truncation", "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04")]
    [InlineData("aa*80", "Test Using Larger Than Block-Size Key - Hash Key First", "aa4ae5e15272d00e95705637ce8a3b55ed402112")]
    [InlineData("aa*80", "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", "e8e99d0f45237d786d6bbaa7965c7808bbff1a91")]
    public void MatchesRfc2202(string key, string message, string mac)
    {
        Platform.RequireLinuxX64();
        Assert.Equal(mac, Convert.ToHexStringLower(Mac(HmacTests.Octets(key, text: false), HmacTests.Octets(message, text: true))));
    }

    /// <summary>
    /// NIST's CAVP HMAC file, every SHA-1 record ([L=20]: 300 MACs): keys under, at and over the
    /// 64-octet block, 128-octet messages, tags truncated to 10, 12, 16 and 20 octets.
    /// </summary>
    [Fact]
    public void MatchesNistsHmacVectors()
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path("cavp/hmac/HMAC.rsp");
        int count = 0;
        foreach (Dictionary<string, string> record in Vectors.CavpRecords(path).Where(r => r.GetValueOrDefault("L") == "20"))
        {
            byte[] key = Convert.FromHexString(record["Key"]);
            byte[] message = Convert.FromHexString(record["Msg"]);
            int tag = int.Parse(record["Tlen"], System.Globalization.CultureInfo.InvariantCulture);
            Assert.Equal(int.Parse(record["Klen"], System.Globalization.CultureInfo.InvariantCulture), key.Length);
            Assert.Equal(record["Mac"], Convert.ToHexStringLower(Mac(key, message))[..(2 * tag)]);
            count++;
        }

        Assert.Equal(300, count);
    }

    /// <summary>
    /// Project Wycheproof's HMAC-SHA1 tests: keys of many lengths, empty and long messages, full
    /// and truncated tags, and tags with flipped bits that must not match.
    /// </summary>
    [Fact]
    public void PassesWycheproofsHmacTests()
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path("wycheproof/hmac_sha1_test.json");
        int count = 0;
        foreach ((System.Text.Json.JsonElement group, System.Text.Json.JsonElement test) in Vectors.WycheproofTests(path))
        {
            int tagOctets = group.GetProperty("tagSize").GetInt32() / 8;
            byte[] key = Convert.FromHexString(test.GetProperty("key").GetString()!);
            byte[] message = Convert.FromHexString(test.GetProperty("msg").GetString()!);
            byte[] tag = Convert.FromHexString(test.GetProperty("tag").GetString()!);
            bool valid = test.GetProperty("result").GetString() == "valid";
            byte[] mac = Mac(key, message);
            bool matches = tag.Length == tagOctets && CryptographicOperations.FixedTimeEquals(mac.AsSpan(0, tagOctets), tag);
            Assert.True(matches == valid, $"tcId {test.GetProperty("tcId").GetInt32()}: {test.GetProperty("comment").GetString()}");
            count++;
        }

        Assert.Equal(WycheproofCount(path), count);
    }

    /// <summary>
    /// .NET's HMACSHA1 on random keys of 0 to 200 octets (both sides of the 64-octet block, and
    /// the digest of a long one) and messages to 400 octets fed in random pieces; and a context
    /// copied right after init MACs a second message under the same key, as PBKDF2 uses it.
    /// </summary>
    [Fact]
    public void MatchesDotNetOnRandomKeysAndMessages()
    {
        Platform.RequireLinuxX64();
        var random = new Random(198_11);
        for (int i = 0; i < 2000; i++)
        {
            byte[] key = new byte[random.Next(0, 201)];
            byte[] message = new byte[random.Next(0, 401)];
            byte[] second = new byte[random.Next(0, 200)];
            random.NextBytes(key);
            random.NextBytes(message);
            random.NextBytes(second);
            byte[] one = new byte[20], two = new byte[20];
            HmacSha1Context h;
            fixed (byte* k = key, m = message, s = second, o = one, t = two)
            {
                Native.HmacSha1Init(&h, k, (nuint)key.Length);
                HmacSha1Context reuse = h;      // the key's state, before any message
                int at = 0;
                while (at < message.Length)
                {
                    int piece = Math.Min(message.Length - at, random.Next(0, 100));
                    Native.HmacSha1Update(&h, m + at, (nuint)piece);
                    at += piece;
                }

                Native.HmacSha1Final(&h, o);
                Native.HmacSha1Update(&reuse, s, (nuint)second.Length);
                Native.HmacSha1Final(&reuse, t);
                Assert.True(new ReadOnlySpan<byte>(&h, sizeof(HmacSha1Context)).IndexOfAnyExcept((byte)0) < 0, "final left key state behind");
            }

            Assert.Equal(HMACSHA1.HashData(key, message), one);
            Assert.Equal(HMACSHA1.HashData(key, second), two);
            Assert.Equal(one, Mac(key, message));
        }
    }

    /// <summary>
    /// Project Wycheproof's HKDF-SHA1 tests (RFC 5869's test cases 4 to 7 among them): Extract
    /// then Expand gives the expected octets for every valid test; the invalid ones ask for more
    /// than 255 * 20 octets, which Expand refuses without writing.
    /// </summary>
    [Fact]
    public void PassesWycheproofsHkdfTests()
    {
        Platform.RequireLinuxX64();
        string path = Vectors.Path("wycheproof/hkdf_sha1_test.json");
        int count = 0;
        foreach ((_, System.Text.Json.JsonElement test) in Vectors.WycheproofTests(path))
        {
            byte[] ikm = Convert.FromHexString(test.GetProperty("ikm").GetString()!);
            byte[] salt = Convert.FromHexString(test.GetProperty("salt").GetString()!);
            byte[] info = Convert.FromHexString(test.GetProperty("info").GetString()!);
            int size = test.GetProperty("size").GetInt32();
            bool valid = test.GetProperty("result").GetString() == "valid";
            (int result, byte[] okm) = Hkdf(salt, ikm, info, size);
            if (valid)
            {
                Assert.Equal(0, result);
                Assert.Equal(test.GetProperty("okm").GetString(), Convert.ToHexStringLower(okm));
            }
            else
            {
                Assert.Equal(-1, result);
                Assert.True(okm.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, $"tcId {test.GetProperty("tcId").GetInt32()}: wrote past a refusal");
            }

            count++;
        }

        Assert.Equal(WycheproofCount(path), count);
    }

    /// <summary>
    /// .NET's HKDF over SHA-1 on random salts (empty ones too), keying material, info and lengths
    /// up to the limit, 5,100 octets; 5,101 is refused (-1) and nothing is written.
    /// </summary>
    [Fact]
    public void MatchesDotNetHkdfToItsLimit()
    {
        Platform.RequireLinuxX64();
        var random = new Random(5869_1);
        foreach (int length in new[] { 0, 1, 19, 20, 21, 40, 41, 100, 1000, 5_099, 5_100 })
        {
            byte[] salt = new byte[random.Next(0, 3) == 0 ? 0 : random.Next(1, 200)];
            byte[] ikm = new byte[random.Next(1, 200)];
            byte[] info = new byte[random.Next(0, 160)];
            random.NextBytes(salt);
            random.NextBytes(ikm);
            random.NextBytes(info);
            (int result, byte[] okm) = Hkdf(salt, ikm, info, length);
            Assert.Equal(0, result);
            byte[] expected = length == 0 ? [] : HKDF.DeriveKey(HashAlgorithmName.SHA1, ikm, length, salt, info);   // .NET refuses 0; RFC 5869 does not
            Assert.Equal(expected, okm);
        }

        (int refused, byte[] untouched) = Hkdf([1, 2, 3], [4, 5, 6], [], 5_101);
        Assert.Equal(-1, refused);
        Assert.True(untouched.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, "Expand wrote past its refusal");
    }

    /// <summary>The one-shot MAC.</summary>
    /// <param name="key">The key.</param>
    /// <param name="message">The message.</param>
    /// <returns>The 20-octet MAC.</returns>
    internal static byte[] Mac(byte[] key, byte[] message)
    {
        byte[] mac = new byte[20];
        fixed (byte* k = key, m = message, o = mac)
        {
            Native.HmacSha1(k, (nuint)key.Length, m, (nuint)message.Length, o);
        }

        return mac;
    }

    /// <summary>The number of tests a Wycheproof file says it holds (its numberOfTests), so the
    /// count each test asserts is the file's own.</summary>
    /// <param name="path">The file.</param>
    /// <returns>Its numberOfTests.</returns>
    private static int WycheproofCount(string path)
    {
        using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
        return document.RootElement.GetProperty("numberOfTests").GetInt32();
    }

    /// <summary>Extract, then Expand into a buffer pre-filled with 0xEE (so writes past a refusal show).</summary>
    /// <param name="salt">The salt.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <param name="info">The context.</param>
    /// <param name="length">The octets asked for.</param>
    /// <returns>Expand's result and the buffer.</returns>
    private static (int Result, byte[] Okm) Hkdf(byte[] salt, byte[] ikm, byte[] info, int length)
    {
        byte[] prk = new byte[20];
        byte[] okm = new byte[length];
        okm.AsSpan().Fill(0xEE);
        int result;
        fixed (byte* s = salt, i = ikm, n = info, p = prk, o = okm)
        {
            Native.HkdfSha1Extract(s, (nuint)salt.Length, i, (nuint)ikm.Length, p);
            result = Native.HkdfSha1Expand(p, 20, n, (nuint)info.Length, o, (nuint)length);
        }

        return (result, okm);
    }
}
