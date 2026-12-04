using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_tls12_prf_sha256 and httpasm_tls12_prf_sha384 (RFC 5246 5; M3 step 2): TLS 1.2's PRF,
/// P_hash(secret, label || seed) over HMAC-SHA256 or HMAC-SHA384, with label and seed passed
/// apart. Held to NIST's SP 800-135 TLS 1.2 vectors (tls.rsp: master secrets from pre-master
/// secrets, key blocks from master secrets), to RFC 5246 5 written out in C# over .NET's HMAC on
/// random secrets (empty, and past the HMAC block), labels, seeds and lengths, to the RFC's
/// "label + seed" being one string however it is split, to output lengths cut anywhere with
/// nothing written past them, and to an output written over its own secret. The functions take
/// eight arguments - two on the stack - so every call here also proves those reads. The suite
/// runs at every CPU tier.
/// </summary>
public sealed unsafe class Tls12PrfTests
{
    /// <summary>
    /// NIST's tls.rsp (SP 800-135's TLS key derivation, CAVS 12.0), the TLS 1.2 sections for
    /// SHA-256 and SHA-384: each record's master secret is PRF(pre-master secret, "master secret",
    /// ClientHello.random || ServerHello.random)[0..48) and its key block PRF(master secret, "key
    /// expansion", server_random || client_random) to the section's key block length (1,024 bits,
    /// so 128 octets: four SHA-256 blocks, three SHA-384 ones the last cut short) - RFC 5246 8.1
    /// and 6.3, the two derivations every TLS 1.2 handshake makes. Every record of the section is
    /// checked, and there must be some.
    /// </summary>
    /// <param name="hash">The section's hash, as tls.rsp names it.</param>
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    public void MatchesNistsTlsVectors(string hash)
    {
        Platform.RequireLinuxX64();
        int count = 0;
        foreach (Dictionary<string, string> r in Vectors.CavpRecords(Vectors.Path("cavp/tls/tls.rsp")))
        {
            if (!r.TryGetValue("Section", out string? section) || section != $"TLS 1.2, {hash}")
            {
                continue;
            }

            byte[] preMaster = Convert.FromHexString(r["pre_master_secret"]);
            byte[] master = Convert.FromHexString(r["master_secret"]);
            byte[] keyBlock = Convert.FromHexString(r["key_block"]);
            Assert.Equal(int.Parse(r["pre-master secret length"]) / 8, preMaster.Length);
            Assert.Equal(int.Parse(r["key block length"]) / 8, keyBlock.Length);
            string id = $"{section} COUNT {r["COUNT"]}";
            byte[] masterSeed = [.. Convert.FromHexString(r["clientHello_random"]), .. Convert.FromHexString(r["serverHello_random"])];
            byte[] keySeed = [.. Convert.FromHexString(r["server_random"]), .. Convert.FromHexString(r["client_random"])];
            Assert.True(master.AsSpan().SequenceEqual(Prf(hash, preMaster, "master secret"u8.ToArray(), masterSeed, master.Length)), id + ": master secret");
            Assert.True(keyBlock.AsSpan().SequenceEqual(Prf(hash, master, "key expansion"u8.ToArray(), keySeed, keyBlock.Length)), id + ": key block");
            count++;
        }

        Assert.True(count > 0, $"tls.rsp has no TLS 1.2 {hash} records");
    }

    /// <summary>
    /// RFC 5246 5 in C# (<see cref="ModelPrf"/> over .NET's HMAC) on 600 random calls: secrets of 0
    /// to 300 octets (an empty key, and keys past the 64- and 128-octet blocks, which HMAC hashes
    /// first), labels of 0 to 40, seeds of 0 to 200, outputs of 0 to 400 octets - every count of
    /// blocks from none to thirteen, cut anywhere within the last.
    /// </summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    public void MatchesTheModelOnRandomInputs(string hash)
    {
        Platform.RequireLinuxX64();
        var random = new Random(hash == "SHA-256" ? 5246 : 5289);
        for (int i = 0; i < 600; i++)
        {
            byte[] secret = new byte[random.Next(0, 301)], label = new byte[random.Next(0, 41)], seed = new byte[random.Next(0, 201)];
            random.NextBytes(secret);
            random.NextBytes(label);
            random.NextBytes(seed);
            int length = random.Next(0, 401);
            Assert.Equal(ModelPrf(hash, secret, [.. label, .. seed], length), Prf(hash, secret, label, seed, length));
        }
    }

    /// <summary>
    /// The RFC's PRF reads one string, label || seed; the functions take its two parts and feed
    /// them in turn to each HMAC. A 70-octet string split at every point from 0 (all seed) to 70
    /// (all label) gives one output, the model's - for a 200-octet output (several A(i), each
    /// HMAC reading both parts again).
    /// </summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    public void ReadsLabelAndSeedAsOneString(string hash)
    {
        Platform.RequireLinuxX64();
        byte[] secret = RandomNumberGenerator.GetBytes(48), joined = RandomNumberGenerator.GetBytes(70);
        byte[] expected = ModelPrf(hash, secret, joined, 200);
        for (int split = 0; split <= joined.Length; split++)
        {
            Assert.Equal(expected, Prf(hash, secret, joined[..split], joined[split..], 200));
        }
    }

    /// <summary>
    /// Every output length from 0 to 3 blocks + 1, into a buffer of 0xEE octets 64 longer: the
    /// first `length` octets are the model's, and every octet after them is still 0xEE - the last
    /// block's copy is cut to what is left. Length 0 writes nothing at all.
    /// </summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    public void WritesExactlyItsLength(string hash)
    {
        Platform.RequireLinuxX64();
        byte[] secret = RandomNumberGenerator.GetBytes(32), label = "key expansion"u8.ToArray(), seed = RandomNumberGenerator.GetBytes(64);
        int digest = hash == "SHA-256" ? 32 : 48;
        byte[] full = ModelPrf(hash, secret, [.. label, .. seed], 3 * digest + 1);
        for (int length = 0; length <= 3 * digest + 1; length++)
        {
            byte[] buffer = new byte[length + 64];
            buffer.AsSpan().Fill(0xEE);
            fixed (byte* s = secret, l = label, d = seed, o = buffer)
            {
                Call(hash, s, (nuint)secret.Length, l, (nuint)label.Length, d, (nuint)seed.Length, o, (nuint)length);
            }

            Assert.True(buffer.AsSpan(0, length).SequenceEqual(full.AsSpan(0, length)), $"length {length}");
            Assert.True(buffer.AsSpan(length).IndexOfAnyExcept((byte)0xEE) < 0, $"length {length}: wrote past it");
        }
    }

    /// <summary>
    /// The output may be the secret's own buffer (the secret keys the HMAC before anything is
    /// written: RFC 5246 8.1's master secret computed over the pre-master secret's memory, the
    /// way an engine reuses it): 48 octets written over a 48-octet secret equal those of a
    /// separate buffer. Also a long output, 10,000 octets (313 SHA-256 blocks, 209 SHA-384 ones),
    /// against the model.
    /// </summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    public void WritesOverItsSecretAndRunsLong(string hash)
    {
        Platform.RequireLinuxX64();
        byte[] secret = RandomNumberGenerator.GetBytes(48), label = "master secret"u8.ToArray(), seed = RandomNumberGenerator.GetBytes(64);
        byte[] separate = Prf(hash, secret, label, seed, 48);
        byte[] inPlace = (byte[])secret.Clone();
        fixed (byte* s = inPlace, l = label, d = seed)
        {
            Call(hash, s, 48, l, (nuint)label.Length, d, (nuint)seed.Length, s, 48);
        }

        Assert.Equal(separate, inPlace);
        Assert.Equal(ModelPrf(hash, secret, [.. label, .. seed], 10_000), Prf(hash, secret, label, seed, 10_000));
    }

    /// <summary>RFC 5246 5 in C#: P_hash(secret, seed) = HMAC(secret, A(1) || seed) ||
    /// HMAC(secret, A(2) || seed) || ..., A(0) = seed, A(i) = HMAC(secret, A(i-1)), cut to
    /// length (the PRF's seed being label || seed).</summary>
    /// <param name="hash">"SHA-256" or "SHA-384": .NET's HMACSHA256 or HMACSHA384.</param>
    /// <param name="secret">The secret.</param>
    /// <param name="labelSeed">label || seed.</param>
    /// <param name="length">The octets wanted.</param>
    /// <returns>The first length octets.</returns>
    internal static byte[] ModelPrf(string hash, byte[] secret, byte[] labelSeed, int length)
    {
        Func<byte[], byte[], byte[]> hmac = hash == "SHA-256" ? HMACSHA256.HashData : HMACSHA384.HashData;
        var output = new List<byte>(length + 48);
        byte[] a = labelSeed;
        while (output.Count < length)
        {
            a = hmac(secret, a);
            output.AddRange(hmac(secret, [.. a, .. labelSeed]));
        }

        return [.. output.Take(length)];
    }

    /// <summary>The library's PRF into a fresh buffer of exactly length octets.</summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    /// <param name="secret">The secret.</param>
    /// <param name="label">The label.</param>
    /// <param name="seed">The seed.</param>
    /// <param name="length">The octets wanted.</param>
    /// <returns>The output.</returns>
    private static byte[] Prf(string hash, byte[] secret, byte[] label, byte[] seed, int length)
    {
        byte[] output = new byte[length];
        fixed (byte* s = secret, l = label, d = seed, o = output)
        {
            Call(hash, s, (nuint)secret.Length, l, (nuint)label.Length, d, (nuint)seed.Length, o, (nuint)length);
        }

        return output;
    }

    /// <summary>One call of the hash's function (an empty array's pointer is null: the
    /// functions must not read a zero-length input).</summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    /// <param name="secret">The secret.</param>
    /// <param name="secretLength">Its octets.</param>
    /// <param name="label">The label.</param>
    /// <param name="labelLength">Its octets.</param>
    /// <param name="seed">The seed.</param>
    /// <param name="seedLength">Its octets.</param>
    /// <param name="output">The output.</param>
    /// <param name="length">Its octets.</param>
    private static void Call(string hash, byte* secret, nuint secretLength, byte* label, nuint labelLength, byte* seed, nuint seedLength,
        byte* output, nuint length)
    {
        if (hash == "SHA-256")
        {
            Native.Tls12PrfSha256(secret, secretLength, label, labelLength, seed, seedLength, output, length);
        }
        else
        {
            Native.Tls12PrfSha384(secret, secretLength, label, labelLength, seed, seedLength, output, length);
        }
    }
}
