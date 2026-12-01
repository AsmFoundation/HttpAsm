using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// SHA-224, SHA-512/224 and SHA-512/256 (FIPS 180-4 6.3, 6.7) and HMAC over each (M3 step 2):
/// RFC 8018 B.1.2's PRFs that PBES2 may carry, so a .pfx under any of them opens. Each is a
/// compression the library already has (SHA-256's, SHA-512's) started from its own H(0) and cut
/// to its digest; these tests prove the starts, the cuts and the finals' handling of a digest that
/// is no multiple of the words they write (28 octets: seven of SHA-256's dwords; three and a half
/// of SHA-512's qwords). Held to NIST's byte-oriented files (ShortMsg, LongMsg, Monte Carlo), to
/// HMAC.rsp's SHA-224 section, to Wycheproof's HMAC files, and to <see cref="Sha2Model"/> (FIPS
/// 180-4 written out in C#, itself checked by <see cref="Sha2ModelTests"/>) on random messages
/// and keys; .NET has none of the three. The suite runs at every tier: both versions of each
/// compression.
/// </summary>
public sealed unsafe class Sha2TruncatedTests
{
    /// <summary>One of the three hashes as the tests drive it.</summary>
    /// <param name="Digest">The digest's octets.</param>
    /// <param name="Block">The block's octets (HMAC's key padding).</param>
    /// <param name="Cavp">NIST's file prefix (SHA224, SHA512_224, SHA512_256).</param>
    /// <param name="OneShot">The library's one-shot hash.</param>
    /// <param name="InPieces">The library's running hash fed in random pieces.</param>
    /// <param name="Model">The model's hash.</param>
    /// <param name="Mac">The library's one-shot HMAC.</param>
    private sealed record Hash(int Digest, int Block, string Cavp, Func<byte[], byte[]> OneShot,
        Func<byte[], Random, byte[]> InPieces, Func<byte[], byte[]> Model, Func<byte[], byte[], byte[]> Mac);

    /// <summary>The three, by name.</summary>
    private static readonly Dictionary<string, Hash> Hashes = new()
    {
        ["sha224"] = new(28, 64, "SHA224", Sha224Once, Sha224Pieces, m => Sha2Model.Sha224(m), HmacSha224Once),
        ["sha512_224"] = new(28, 128, "SHA512_224", Sha512_224Once, (m, r) => Sha512Pieces(m, r, 224),
            m => Sha2Model.Sha512T(224, m), HmacSha512_224Once),
        ["sha512_256"] = new(32, 128, "SHA512_256", Sha512_256Once, (m, r) => Sha512Pieces(m, r, 256),
            m => Sha2Model.Sha512T(256, m), HmacSha512_256Once),
    };

    /// <summary>
    /// Every message of NIST's byte-oriented files for the three: SHA-224's 65 short (0 to 64
    /// octets) and 64 long ones, each SHA-512/t's 129 short (0 to 128) and 128 long ones; each
    /// hashed at once and fed in pieces that cross the blocks.
    /// </summary>
    /// <param name="hash">The hash's name.</param>
    /// <param name="file">The file's suffix (ShortMsg or LongMsg).</param>
    /// <param name="records">The records the file holds.</param>
    [Theory]
    [InlineData("sha224", "ShortMsg", 65)]
    [InlineData("sha224", "LongMsg", 64)]
    [InlineData("sha512_224", "ShortMsg", 129)]
    [InlineData("sha512_224", "LongMsg", 128)]
    [InlineData("sha512_256", "ShortMsg", 129)]
    [InlineData("sha512_256", "LongMsg", 128)]
    public void HashesNistsMessages(string hash, string file, int records)
    {
        Platform.RequireLinuxX64();
        Hash h = Hashes[hash];
        string path = Vectors.Path($"cavp/shabytetestvectors/{h.Cavp}{file}.rsp");
        var random = new Random(180_43);
        int count = 0;
        foreach (Dictionary<string, string> record in Vectors.CavpRecords(path))
        {
            int bits = int.Parse(record["Len"], System.Globalization.CultureInfo.InvariantCulture);
            byte[] message = Convert.FromHexString(record["Msg"])[..(bits / 8)];   // Len 0 carries "Msg = 00"
            Assert.Equal(record["MD"], Convert.ToHexStringLower(h.OneShot(message)));
            Assert.Equal(record["MD"], Convert.ToHexStringLower(h.InPieces(message, random)));
            count++;
        }

        Assert.Equal(records, count);
    }

    /// <summary>
    /// NIST's Monte Carlo test (SHAVS 6.4) for each: 100 checkpoints of 1,000 chained hashes, every
    /// message the three digests before it (84 octets for the 28-octet digests, 96 for
    /// SHA-512/256's).
    /// </summary>
    /// <param name="hash">The hash's name.</param>
    [Theory]
    [InlineData("sha224")]
    [InlineData("sha512_224")]
    [InlineData("sha512_256")]
    public void PassesNistsMonteCarloTest(string hash)
    {
        Platform.RequireLinuxX64();
        Hash h = Hashes[hash];
        Dictionary<string, string>[] records = Vectors.CavpRecords(Vectors.Path($"cavp/shabytetestvectors/{h.Cavp}Monte.rsp")).ToArray();
        byte[] seed = Convert.FromHexString(records[0]["Seed"]);
        var checkpoints = records.Where(r => r.ContainsKey("COUNT")).ToArray();
        Assert.Equal(100, checkpoints.Length);
        foreach (Dictionary<string, string> checkpoint in checkpoints)
        {
            byte[] md0 = seed, md1 = seed, md2 = seed;
            byte[] message = new byte[3 * h.Digest];
            for (int i = 3; i <= 1002; i++)
            {
                md0.CopyTo(message, 0);
                md1.CopyTo(message, h.Digest);
                md2.CopyTo(message, 2 * h.Digest);
                (md0, md1, md2) = (md1, md2, h.OneShot(message));
            }

            seed = md2;
            Assert.Equal(checkpoint["MD"], Convert.ToHexStringLower(seed));
        }
    }

    /// <summary>
    /// Random messages, every length to 400 octets (both sides of each padding boundary) and some
    /// long ones, equal to the model's digest at once and fed in random pieces.
    /// </summary>
    /// <param name="hash">The hash's name.</param>
    [Theory]
    [InlineData("sha224")]
    [InlineData("sha512_224")]
    [InlineData("sha512_256")]
    public void MatchesTheModelOnRandomMessages(string hash)
    {
        Platform.RequireLinuxX64();
        Hash h = Hashes[hash];
        var random = new Random(hash.GetHashCode(StringComparison.Ordinal) & 0xffff);
        foreach (int length in Enumerable.Range(0, 401).Concat([4096, 65_536 + 13]))
        {
            byte[] message = new byte[length];
            random.NextBytes(message);
            byte[] expected = h.Model(message);
            Assert.Equal(expected, h.OneShot(message));
            Assert.Equal(expected, h.InPieces(message, random));
        }
    }

    /// <summary>
    /// Each init starts from its standard's H(0): SHA-224's of FIPS 180-4 5.3.2, SHA-512/t's as
    /// 5.3.6's IV generation function makes them (computed by the model, which also checks them
    /// against the values the standard prints); the context's length and count start at 0.
    /// </summary>
    [Fact]
    public void StartsFromTheStandardsIvs()
    {
        Platform.RequireLinuxX64();
        Sha256Context small;
        new Span<byte>(&small, sizeof(Sha256Context)).Fill(0xEE);
        Native.Sha224Init(&small);
        Assert.Equal(Sha2Model.Sha224Iv, new ReadOnlySpan<uint>(small.State, 8).ToArray());
        Assert.Equal(0ul, small.Length);
        Assert.Equal(0u, small.Buffered);
        foreach (int t in new[] { 224, 256 })
        {
            Sha512Context large;
            new Span<byte>(&large, sizeof(Sha512Context)).Fill(0xEE);
            if (t == 224)
            {
                Native.Sha512_224Init(&large);
            }
            else
            {
                Native.Sha512_256Init(&large);
            }

            Assert.Equal(Sha2Model.Sha512TIv(t), new ReadOnlySpan<ulong>(large.State, 8).ToArray());
            Assert.Equal(0ul, large.Length);
            Assert.Equal(0u, large.Buffered);
        }
    }

    /// <summary>
    /// Each final writes exactly its digest's octets - 28 for SHA-224 and SHA-512/224 (the last
    /// four of SHA-512/224's from the high half of a qword), 32 for SHA-512/256 - and nothing past
    /// them, then wipes the context to zeros.
    /// </summary>
    [Fact]
    public void FinalsWriteTheirDigestAloneAndWipe()
    {
        Platform.RequireLinuxX64();
        byte[] message = "the safe contents' MAC data, longer than one block of either hash: ........................................................................................................"u8.ToArray();
        byte[] out224 = Filled(40), out512_224 = Filled(40), out512_256 = Filled(40);
        Sha256Context small;
        Sha512Context large224, large256;
        fixed (byte* m = message, a = out224, b = out512_224, c = out512_256)
        {
            Native.Sha224Init(&small);
            Native.Sha256Update(&small, m, (nuint)message.Length);
            Native.Sha224Final(&small, a);
            Native.Sha512_224Init(&large224);
            Native.Sha512Update(&large224, m, (nuint)message.Length);
            Native.Sha512_224Final(&large224, b);
            Native.Sha512_256Init(&large256);
            Native.Sha512Update(&large256, m, (nuint)message.Length);
            Native.Sha512_256Final(&large256, c);
            Assert.True(new ReadOnlySpan<byte>(&small, sizeof(Sha256Context)).IndexOfAnyExcept((byte)0) < 0, "SHA-224's final left octets");
            Assert.True(new ReadOnlySpan<byte>(&large224, sizeof(Sha512Context)).IndexOfAnyExcept((byte)0) < 0, "SHA-512/224's final left octets");
            Assert.True(new ReadOnlySpan<byte>(&large256, sizeof(Sha512Context)).IndexOfAnyExcept((byte)0) < 0, "SHA-512/256's final left octets");
        }

        Assert.Equal(Sha2Model.Sha224(message), out224[..28]);
        Assert.Equal(Sha2Model.Sha512T(224, message), out512_224[..28]);
        Assert.Equal(Sha2Model.Sha512T(256, message), out512_256[..32]);
        Assert.True(out224.AsSpan(28).IndexOfAnyExcept((byte)0xEE) < 0, "SHA-224's final wrote past 28 octets");
        Assert.True(out512_224.AsSpan(28).IndexOfAnyExcept((byte)0xEE) < 0, "SHA-512/224's final wrote past 28 octets");
        Assert.True(out512_256.AsSpan(32).IndexOfAnyExcept((byte)0xEE) < 0, "SHA-512/256's final wrote past 32 octets");
    }

    /// <summary>
    /// NIST's CAVP HMAC file, every SHA-224 record ([L=28]: 375 MACs), keys under, at and over the
    /// 64-octet block, tags truncated to 14 to 28 octets.
    /// </summary>
    [Fact]
    public void MatchesNistsHmacSha224Vectors()
    {
        Platform.RequireLinuxX64();
        int count = 0;
        foreach (Dictionary<string, string> record in Vectors.CavpRecords(Vectors.Path("cavp/hmac/HMAC.rsp")).Where(r => r.GetValueOrDefault("L") == "28"))
        {
            byte[] key = Convert.FromHexString(record["Key"]);
            byte[] message = Convert.FromHexString(record["Msg"]);
            int tag = int.Parse(record["Tlen"], System.Globalization.CultureInfo.InvariantCulture);
            Assert.Equal(record["Mac"], Convert.ToHexStringLower(Hashes["sha224"].Mac(key, message))[..(2 * tag)]);
            count++;
        }

        Assert.Equal(375, count);
    }

    /// <summary>
    /// Project Wycheproof's HMAC files for the three (hmac_sha224, hmac_sha512_224,
    /// hmac_sha512_256): keys of many lengths, empty and long messages, full and truncated tags,
    /// flipped bits that must not match - every test's verdict.
    /// </summary>
    /// <param name="hash">The hash's name.</param>
    [Theory]
    [InlineData("sha224")]
    [InlineData("sha512_224")]
    [InlineData("sha512_256")]
    public void PassesWycheproofsHmacTests(string hash)
    {
        Platform.RequireLinuxX64();
        Hash h = Hashes[hash];
        string path = Vectors.Path($"wycheproof/hmac_{hash}_test.json");
        int count = 0;
        foreach ((System.Text.Json.JsonElement group, System.Text.Json.JsonElement test) in Vectors.WycheproofTests(path))
        {
            int tagOctets = group.GetProperty("tagSize").GetInt32() / 8;
            byte[] key = Convert.FromHexString(test.GetProperty("key").GetString()!);
            byte[] message = Convert.FromHexString(test.GetProperty("msg").GetString()!);
            byte[] tag = Convert.FromHexString(test.GetProperty("tag").GetString()!);
            bool valid = test.GetProperty("result").GetString() == "valid";
            byte[] mac = h.Mac(key, message);
            bool matches = tag.Length == tagOctets && CryptographicOperations.FixedTimeEquals(mac.AsSpan(0, tagOctets), tag);
            Assert.True(matches == valid, $"tcId {test.GetProperty("tcId").GetInt32()}: {test.GetProperty("comment").GetString()}");
            count++;
        }

        using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
        Assert.Equal(document.RootElement.GetProperty("numberOfTests").GetInt32(), count);
    }

    /// <summary>
    /// The model's HMAC on random keys of 0 to 300 octets (both sides of each block, and the
    /// digest of a long key) and random messages, for the three; and the running MACs (init,
    /// update in pieces, final) give the same as the one-shot, a context copied after init MACs a
    /// second message, and final wipes.
    /// </summary>
    /// <param name="hash">The hash's name.</param>
    [Theory]
    [InlineData("sha224")]
    [InlineData("sha512_224")]
    [InlineData("sha512_256")]
    public void HmacMatchesTheModel(string hash)
    {
        Platform.RequireLinuxX64();
        Hash h = Hashes[hash];
        var random = new Random(198_2 + h.Digest + h.Block);
        for (int i = 0; i < 500; i++)
        {
            byte[] key = new byte[random.Next(0, 301)];
            byte[] message = new byte[random.Next(0, 400)];
            byte[] second = new byte[random.Next(0, 200)];
            random.NextBytes(key);
            random.NextBytes(message);
            random.NextBytes(second);
            byte[] expected = Sha2Model.Hmac(h.Model, h.Block, key, message);
            Assert.Equal(expected, h.Mac(key, message));
            (byte[] running, byte[] reused) = Running(hash, key, message, second, random);
            Assert.Equal(expected, running);
            Assert.Equal(Sha2Model.Hmac(h.Model, h.Block, key, second), reused);
        }
    }

    /// <summary>A buffer of 0xEE octets (so writes past a digest show).</summary>
    /// <param name="n">Its octets.</param>
    /// <returns>The buffer.</returns>
    private static byte[] Filled(int n)
    {
        byte[] buffer = new byte[n];
        buffer.AsSpan().Fill(0xEE);
        return buffer;
    }

    /// <summary>httpasm_sha224 of a message.</summary>
    /// <param name="message">The message.</param>
    /// <returns>The 28-octet digest.</returns>
    private static byte[] Sha224Once(byte[] message)
    {
        byte[] digest = new byte[28];
        fixed (byte* m = message, d = digest)
        {
            Native.Sha224(m, (nuint)message.Length, d);
        }

        return digest;
    }

    /// <summary>httpasm_sha512_224 of a message.</summary>
    /// <param name="message">The message.</param>
    /// <returns>The 28-octet digest.</returns>
    private static byte[] Sha512_224Once(byte[] message)
    {
        byte[] digest = new byte[28];
        fixed (byte* m = message, d = digest)
        {
            Native.Sha512_224(m, (nuint)message.Length, d);
        }

        return digest;
    }

    /// <summary>httpasm_sha512_256 of a message.</summary>
    /// <param name="message">The message.</param>
    /// <returns>The 32-octet digest.</returns>
    private static byte[] Sha512_256Once(byte[] message)
    {
        byte[] digest = new byte[32];
        fixed (byte* m = message, d = digest)
        {
            Native.Sha512_256(m, (nuint)message.Length, d);
        }

        return digest;
    }

    /// <summary>httpasm_hmac_sha224 of a message under a key.</summary>
    /// <param name="key">The key.</param>
    /// <param name="message">The message.</param>
    /// <returns>The 28-octet MAC.</returns>
    private static byte[] HmacSha224Once(byte[] key, byte[] message)
    {
        byte[] mac = new byte[28];
        fixed (byte* k = key, m = message, o = mac)
        {
            Native.HmacSha224(k, (nuint)key.Length, m, (nuint)message.Length, o);
        }

        return mac;
    }

    /// <summary>httpasm_hmac_sha512_224 of a message under a key.</summary>
    /// <param name="key">The key.</param>
    /// <param name="message">The message.</param>
    /// <returns>The 28-octet MAC.</returns>
    private static byte[] HmacSha512_224Once(byte[] key, byte[] message)
    {
        byte[] mac = new byte[28];
        fixed (byte* k = key, m = message, o = mac)
        {
            Native.HmacSha512_224(k, (nuint)key.Length, m, (nuint)message.Length, o);
        }

        return mac;
    }

    /// <summary>httpasm_hmac_sha512_256 of a message under a key.</summary>
    /// <param name="key">The key.</param>
    /// <param name="message">The message.</param>
    /// <returns>The 32-octet MAC.</returns>
    private static byte[] HmacSha512_256Once(byte[] key, byte[] message)
    {
        byte[] mac = new byte[32];
        fixed (byte* k = key, m = message, o = mac)
        {
            Native.HmacSha512_256(k, (nuint)key.Length, m, (nuint)message.Length, o);
        }

        return mac;
    }

    /// <summary>SHA-224 through init, SHA-256's update in random pieces (empty ones too) and
    /// SHA-224's final.</summary>
    /// <param name="message">The message.</param>
    /// <param name="random">Chooses the pieces.</param>
    /// <returns>The 28-octet digest.</returns>
    private static byte[] Sha224Pieces(byte[] message, Random random)
    {
        byte[] digest = new byte[28];
        Sha256Context h;
        fixed (byte* m = message, d = digest)
        {
            Native.Sha224Init(&h);
            for (int at = 0; at < message.Length;)
            {
                int piece = Math.Min(message.Length - at, random.Next(4) == 0 ? random.Next(0, 300) : random.Next(0, 70));
                Native.Sha256Update(&h, m + at, (nuint)piece);
                at += piece;
            }

            Native.Sha224Final(&h, d);
        }

        return digest;
    }

    /// <summary>SHA-512/t through its init, SHA-512's update in random pieces and its final.</summary>
    /// <param name="message">The message.</param>
    /// <param name="random">Chooses the pieces.</param>
    /// <param name="t">224 or 256.</param>
    /// <returns>The t/8-octet digest.</returns>
    private static byte[] Sha512Pieces(byte[] message, Random random, int t)
    {
        byte[] digest = new byte[t / 8];
        Sha512Context h;
        fixed (byte* m = message, d = digest)
        {
            if (t == 224)
            {
                Native.Sha512_224Init(&h);
            }
            else
            {
                Native.Sha512_256Init(&h);
            }

            for (int at = 0; at < message.Length;)
            {
                int piece = Math.Min(message.Length - at, random.Next(4) == 0 ? random.Next(0, 400) : random.Next(0, 140));
                Native.Sha512Update(&h, m + at, (nuint)piece);
                at += piece;
            }

            if (t == 224)
            {
                Native.Sha512_224Final(&h, d);
            }
            else
            {
                Native.Sha512_256Final(&h, d);
            }
        }

        return digest;
    }

    /// <summary>A running HMAC of one of the three: init under the key, a copy taken (the key's
    /// state), the message fed in random pieces, final; the copy fed the second message and
    /// finished. Checks that the finals wipe both contexts.</summary>
    /// <param name="hash">The hash's name.</param>
    /// <param name="key">The key.</param>
    /// <param name="message">The first message.</param>
    /// <param name="second">The copy's message.</param>
    /// <param name="random">Chooses the pieces.</param>
    /// <returns>The two MACs.</returns>
    private static (byte[] Running, byte[] Reused) Running(string hash, byte[] key, byte[] message, byte[] second, Random random)
    {
        int digest = Hashes[hash].Digest;
        byte[] one = new byte[digest], two = new byte[digest];
        fixed (byte* k = key, m = message, s = second, o = one, t = two)
        {
            if (hash == "sha224")
            {
                HmacSha256Context h;
                Native.HmacSha224Init(&h, k, (nuint)key.Length);
                HmacSha256Context reuse = h;
                for (int at = 0; at < message.Length;)
                {
                    int piece = Math.Min(message.Length - at, random.Next(0, 100));
                    Native.HmacSha224Update(&h, m + at, (nuint)piece);
                    at += piece;
                }

                Native.HmacSha224Final(&h, o);
                Native.HmacSha224Update(&reuse, s, (nuint)second.Length);
                Native.HmacSha224Final(&reuse, t);
                Assert.True(new ReadOnlySpan<byte>(&h, sizeof(HmacSha256Context)).IndexOfAnyExcept((byte)0) < 0, "final left key state behind");
            }
            else
            {
                HmacSha512Context h;
                if (hash == "sha512_224")
                {
                    Native.HmacSha512_224Init(&h, k, (nuint)key.Length);
                }
                else
                {
                    Native.HmacSha512_256Init(&h, k, (nuint)key.Length);
                }

                HmacSha512Context reuse = h;
                for (int at = 0; at < message.Length;)
                {
                    int piece = Math.Min(message.Length - at, random.Next(0, 200));
                    if (hash == "sha512_224")
                    {
                        Native.HmacSha512_224Update(&h, m + at, (nuint)piece);
                    }
                    else
                    {
                        Native.HmacSha512_256Update(&h, m + at, (nuint)piece);
                    }

                    at += piece;
                }

                if (hash == "sha512_224")
                {
                    Native.HmacSha512_224Final(&h, o);
                    Native.HmacSha512_224Update(&reuse, s, (nuint)second.Length);
                    Native.HmacSha512_224Final(&reuse, t);
                }
                else
                {
                    Native.HmacSha512_256Final(&h, o);
                    Native.HmacSha512_256Update(&reuse, s, (nuint)second.Length);
                    Native.HmacSha512_256Final(&reuse, t);
                }

                Assert.True(new ReadOnlySpan<byte>(&h, sizeof(HmacSha512Context)).IndexOfAnyExcept((byte)0) < 0, "final left key state behind");
            }
        }

        return (one, two);
    }
}
