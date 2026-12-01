using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// <see cref="Sha2Model"/> held to what it can be checked against before it checks the library
/// (M3 step 2): its SHA-256 and SHA-512 are .NET's on random messages - the same code computes
/// SHA-224 and SHA-512/t with other H(0)s, so this proves the rounds, the padding and the digest's
/// order - its HMAC is .NET's HMACSHA256, its truncated hashes give FIPS 180-4's "abc" examples,
/// and 5.3.6's IV generation function gives the H(0)s 5.3.6.1 and 5.3.6.2 print.
/// </summary>
public sealed class Sha2ModelTests
{
    /// <summary>
    /// The model's SHA-256 and SHA-512 equal .NET's on every length 0-300 (both sides of each
    /// padding boundary: 55/56 and 111/112 octets) and a few long messages.
    /// </summary>
    [Fact]
    public void ModelMatchesDotNet()
    {
        var random = new Random(180_4_2);
        foreach (int length in Enumerable.Range(0, 301).Concat([1000, 4096, 10_000]))
        {
            byte[] message = new byte[length];
            random.NextBytes(message);
            Assert.Equal(SHA256.HashData(message), Sha2Model.Sha256(message));
            Assert.Equal(SHA512.HashData(message), Sha2Model.Sha512(message));
        }
    }

    /// <summary>
    /// The model's HMAC over its SHA-256 equals .NET's HMACSHA256, keys of 0 to 150 octets (both
    /// sides of the 64-octet block: a longer key is hashed first) and random messages.
    /// </summary>
    [Fact]
    public void HmacModelMatchesDotNet()
    {
        var random = new Random(198_1);
        for (int i = 0; i < 300; i++)
        {
            byte[] key = new byte[random.Next(0, 151)];
            byte[] message = new byte[random.Next(0, 300)];
            random.NextBytes(key);
            random.NextBytes(message);
            Assert.Equal(HMACSHA256.HashData(key, message), Sha2Model.Hmac(m => Sha2Model.Sha256(m), 64, key, message));
        }
    }

    /// <summary>
    /// FIPS 180-4's one-block example ("abc") for each truncated hash, the digests NIST's example
    /// files give (Python's hashlib computes the same: they were checked with it before being
    /// written here).
    /// </summary>
    [Fact]
    public void ModelGivesTheStandardsExamples()
    {
        byte[] abc = "abc"u8.ToArray();
        Assert.Equal("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7", Convert.ToHexStringLower(Sha2Model.Sha224(abc)));
        Assert.Equal("4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa", Convert.ToHexStringLower(Sha2Model.Sha512T(224, abc)));
        Assert.Equal("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23", Convert.ToHexStringLower(Sha2Model.Sha512T(256, abc)));
    }

    /// <summary>
    /// FIPS 180-4 5.3.6's IV generation function, computed by the model, gives the H(0)s the
    /// standard prints for SHA-512/224 (5.3.6.1) and SHA-512/256 (5.3.6.2): the constants the
    /// library's assembly carries are the standard's own derivation, not copied numbers alone.
    /// </summary>
    [Fact]
    public void GeneratesTheIvsTheStandardPrints()
    {
        Assert.Equal(
            new ulong[] { 0x8C3D37C819544DA2, 0x73E1996689DCD4D6, 0x1DFAB7AE32FF9C82, 0x679DD514582F9FCF,
                          0x0F6D2B697BD44DA8, 0x77E36F7304C48942, 0x3F9D85A86A1D36C8, 0x1112E6AD91D692A1 },
            Sha2Model.Sha512TIv(224));
        Assert.Equal(
            new ulong[] { 0x22312194FC2BF72C, 0x9F555FA3C84C64C2, 0x2393B86B6F53B151, 0x963877195940EABD,
                          0x96283EE2A88EFFE3, 0xBE5E1E2553863992, 0x2B0199FC2C85B8AA, 0x0EB72DDC81C52CA2 },
            Sha2Model.Sha512TIv(256));
    }
}
