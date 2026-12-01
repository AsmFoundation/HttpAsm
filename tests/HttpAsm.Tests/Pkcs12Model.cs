using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 5's models, written from the RFCs apart from the assembly: RFC 7292 Appendix B's key
/// derivation, B.1's BMPString password, RFC 8018 5.1's PBKDF1, and PBKDF2 and HMAC over the hashes
/// .NET lacks (SHA-224, SHA-512/224, SHA-512/256: <see cref="Sha2Model"/>). Plain and slow on
/// purpose - each step as the text states it (I's blocks added as big integers) - so a mistake in
/// the assembly's in-place arithmetic cannot be repeated here.
/// </summary>
internal static class Pkcs12Model
{
    /// <summary>A hash by HTTPASM_HASH_* id: the function, u (its digest's octets) and v (its block's,
    /// RFC 7292 B.2's table).</summary>
    /// <param name="hash">1 (SHA-1) to 7 (SHA-512/256).</param>
    /// <returns>The hash, u, v.</returns>
    /// <exception cref="ArgumentOutOfRangeException">An id outside 1-7.</exception>
    public static (Func<byte[], byte[]> Hash, int U, int V) HashOf(int hash) => hash switch
    {
        Abi.HashSha1 => (SHA1.HashData, 20, 64),
        Abi.HashSha224 => (m => Sha2Model.Sha224(m), 28, 64),
        Abi.HashSha256 => (SHA256.HashData, 32, 64),
        Abi.HashSha384 => (SHA384.HashData, 48, 128),
        Abi.HashSha512 => (SHA512.HashData, 64, 128),
        Abi.HashSha512_224 => (m => Sha2Model.Sha512T(224, m), 28, 128),
        Abi.HashSha512_256 => (m => Sha2Model.Sha512T(256, m), 32, 128),
        _ => throw new ArgumentOutOfRangeException(nameof(hash), hash, "not a hash id"),
    };

    /// <summary>RFC 7292 Appendix B.2's derivation, step by step.</summary>
    /// <param name="hash">The hash's id (1-7).</param>
    /// <param name="id">The purpose: 1 a key, 2 an IV, 3 a MAC key.</param>
    /// <param name="password">The BMPString password with its terminator (or no octets).</param>
    /// <param name="salt">The salt.</param>
    /// <param name="iterations">r.</param>
    /// <param name="n">The octets wanted.</param>
    /// <returns>The first n octets of A.</returns>
    public static byte[] Kdf(int hash, byte id, byte[] password, byte[] salt, long iterations, int n)
    {
        (Func<byte[], byte[]> h, _, int v) = HashOf(hash);
        byte[] d = Enumerable.Repeat(id, v).ToArray();                    // 1: D, v copies of ID
        byte[] i = [.. Repeat(salt, v), .. Repeat(password, v)];          // 2-4: I = S || P
        var a = new List<byte>();
        while (a.Count < n)                                               // 5-6: c = ceil(n / u) rounds
        {
            byte[] ai = h([.. d, .. i]);                                  // 6A: H^r(D || I)
            for (long r = 1; r < iterations; r++)
            {
                ai = h(ai);
            }

            a.AddRange(ai);
            var b = new BigInteger(Repeat(ai, v).AsSpan(0, v), isUnsigned: true, isBigEndian: true);   // 6B
            BigInteger modulus = BigInteger.One << (8 * v);
            for (int j = 0; j < i.Length; j += v)                         // 6C: I_j = (I_j + B + 1) mod 2^v
            {
                var ij = new BigInteger(i.AsSpan(j, v), isUnsigned: true, isBigEndian: true);
                byte[] sum = ((ij + b + 1) % modulus).ToByteArray(isUnsigned: true, isBigEndian: true);
                Array.Clear(i, j, v);
                sum.CopyTo(i, j + v - sum.Length);
            }
        }

        return a.Take(n).ToArray();                                       // 7-8
    }

    /// <summary>Copies of the octets filling whole v-octet blocks, the last copy cut (B.2 steps 2-3).</summary>
    /// <param name="x">The octets (none: none).</param>
    /// <param name="v">The block's octets.</param>
    /// <returns>ceil(|x| / v) * v octets.</returns>
    public static byte[] Repeat(byte[] x, int v)
    {
        if (x.Length == 0)
        {
            return [];
        }

        byte[] r = new byte[(x.Length + v - 1) / v * v];
        for (int k = 0; k < r.Length; k++)
        {
            r[k] = x[k % x.Length];
        }

        return r;
    }

    /// <summary>B.1's password: the text's UTF-16 code units big-endian, then 00 00.</summary>
    /// <param name="text">The password.</param>
    /// <returns>Its BMPString octets with the terminator.</returns>
    public static byte[] Bmp(string text) => [.. Encoding.BigEndianUnicode.GetBytes(text), 0, 0];

    /// <summary>RFC 8018 5.1's PBKDF1 under SHA-1, cut to 16 octets (PBES1's key and IV).</summary>
    /// <param name="password">The password's octets.</param>
    /// <param name="salt">Eight octets.</param>
    /// <param name="iterations">c.</param>
    /// <returns>T_c's first 16 octets.</returns>
    public static byte[] Pbkdf1(byte[] password, byte[] salt, long iterations)
    {
        byte[] t = SHA1.HashData([.. password, .. salt]);
        for (long k = 1; k < iterations; k++)
        {
            t = SHA1.HashData(t);
        }

        return t[..16];
    }

    /// <summary>HMAC under a hash by id (.NET's where it has one, <see cref="Sha2Model.Hmac"/> else).</summary>
    /// <param name="hash">The hash's id.</param>
    /// <param name="key">The key.</param>
    /// <param name="data">The message.</param>
    /// <returns>The MAC.</returns>
    public static byte[] Hmac(int hash, byte[] key, byte[] data) => hash switch
    {
        Abi.HashSha1 => HMACSHA1.HashData(key, data),
        Abi.HashSha256 => HMACSHA256.HashData(key, data),
        Abi.HashSha384 => HMACSHA384.HashData(key, data),
        Abi.HashSha512 => HMACSHA512.HashData(key, data),
        _ => Sha2Model.Hmac(HashOf(hash).Hash, HashOf(hash).V, key, data),
    };

    /// <summary>RFC 8018 5.2's PBKDF2 under HMAC over a hash by id.</summary>
    /// <param name="hash">The PRF's hash id.</param>
    /// <param name="password">The password's octets.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="iterations">c.</param>
    /// <param name="length">dkLen.</param>
    /// <returns>The derived key.</returns>
    public static byte[] Pbkdf2(int hash, byte[] password, byte[] salt, int iterations, int length)
    {
        var dk = new List<byte>();
        for (int block = 1; dk.Count < length; block++)
        {
            byte[] u = Hmac(hash, password, [.. salt, (byte)(block >> 24), (byte)(block >> 16), (byte)(block >> 8), (byte)block]);
            byte[] t = (byte[])u.Clone();
            for (int k = 1; k < iterations; k++)
            {
                u = Hmac(hash, password, u);
                for (int x = 0; x < t.Length; x++)
                {
                    t[x] ^= u[x];
                }
            }

            dk.AddRange(t);
        }

        return dk.Take(length).ToArray();
    }
}
