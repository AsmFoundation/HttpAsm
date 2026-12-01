using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// A reference SHA-2 written from FIPS 180-4 alone (M3 step 2), independent of the assembly: the
/// truncated hashes .NET does not have - SHA-224 (5.3.2, SHA-256's compression with its own H(0),
/// 28 octets) and SHA-512/224, SHA-512/256 (5.3.6, SHA-512's with H(0)s made by 5.3.6's IV
/// generation function, 28 and 32 octets) - and HMAC over any of them (FIPS 198-1). Slow and plain
/// on purpose: one block at a time, the rounds as the standard writes them, so a test that agrees
/// with it agrees with the document. <see cref="Sha2ModelTests"/> holds the model itself to .NET's
/// SHA-256 and SHA-512 (the same code with their H(0)) and to the IVs FIPS 180-4 prints.
/// </summary>
internal static class Sha2Model
{
    /// <summary>FIPS 180-4 4.2.2: the 64 SHA-256 round constants.</summary>
    private static readonly uint[] K256 =
    [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    /// <summary>FIPS 180-4 4.2.3: the 80 SHA-512 round constants.</summary>
    private static readonly ulong[] K512 =
    [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
        0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
        0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
        0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
        0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
        0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
        0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
        0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
        0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
        0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];

    /// <summary>FIPS 180-4 5.3.3: SHA-256's H(0).</summary>
    internal static readonly uint[] Sha256Iv = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

    /// <summary>FIPS 180-4 5.3.2: SHA-224's H(0) (the second 32 bits of the fractional parts of
    /// the square roots of the 9th to 16th primes).</summary>
    internal static readonly uint[] Sha224Iv = [0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4];

    /// <summary>FIPS 180-4 5.3.5: SHA-512's H(0).</summary>
    internal static readonly ulong[] Sha512Iv =
    [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];

    /// <summary>SHA-224 (FIPS 180-4 6.3): SHA-256's computation from <see cref="Sha224Iv"/>, the
    /// first 28 octets of the result.</summary>
    /// <param name="message">The message.</param>
    /// <returns>The 28-octet digest.</returns>
    public static byte[] Sha224(ReadOnlySpan<byte> message) => Hash256(Sha224Iv, message)[..28];

    /// <summary>SHA-256 by the model (its self-check against .NET).</summary>
    /// <param name="message">The message.</param>
    /// <returns>The 32-octet digest.</returns>
    public static byte[] Sha256(ReadOnlySpan<byte> message) => Hash256(Sha256Iv, message);

    /// <summary>SHA-512 by the model (its self-check against .NET).</summary>
    /// <param name="message">The message.</param>
    /// <returns>The 64-octet digest.</returns>
    public static byte[] Sha512(ReadOnlySpan<byte> message) => Hash512(Sha512Iv, message);

    /// <summary>SHA-512/t (FIPS 180-4 6.7): SHA-512's computation from 5.3.6's H(0) for t, the
    /// first t/8 octets of the result.</summary>
    /// <param name="t">224 or 256 (any multiple of 8 below 512 but 384 is allowed by 5.3.6).</param>
    /// <param name="message">The message.</param>
    /// <returns>The t/8-octet digest.</returns>
    public static byte[] Sha512T(int t, ReadOnlySpan<byte> message) => Hash512(Sha512TIv(t), message)[..(t / 8)];

    /// <summary>FIPS 180-4 5.3.6's IV generation function: SHA-512 with H(0) XORed with
    /// a5a5a5a5a5a5a5a5 in every word, of the ASCII string "SHA-512/t"; its eight words are
    /// SHA-512/t's H(0).</summary>
    /// <param name="t">The digest's length in bits.</param>
    /// <returns>The eight 64-bit words.</returns>
    public static ulong[] Sha512TIv(int t)
    {
        ulong[] modified = Sha512Iv.Select(w => w ^ 0xa5a5a5a5a5a5a5a5).ToArray();
        byte[] name = System.Text.Encoding.ASCII.GetBytes($"SHA-512/{t}");
        byte[] digest = Hash512(modified, name);
        ulong[] iv = new ulong[8];
        for (int i = 0; i < 8; i++)
        {
            iv[i] = BinaryPrimitives.ReadUInt64BigEndian(digest.AsSpan(8 * i));
        }

        return iv;
    }

    /// <summary>HMAC (FIPS 198-1 4) over a hash: H((K0 ^ opad) || H((K0 ^ ipad) || text)), K0 the
    /// key padded to the block, or its digest padded when it is longer than a block.</summary>
    /// <param name="hash">The hash.</param>
    /// <param name="block">Its block in octets (64 or 128).</param>
    /// <param name="key">The key.</param>
    /// <param name="message">The text.</param>
    /// <returns>The MAC, the hash's digest length.</returns>
    public static byte[] Hmac(Func<byte[], byte[]> hash, int block, byte[] key, byte[] message)
    {
        byte[] k0 = new byte[block];
        (key.Length > block ? hash(key) : key).CopyTo(k0, 0);
        byte[] inner = [.. k0.Select(b => (byte)(b ^ 0x36)), .. message];
        byte[] outer = [.. k0.Select(b => (byte)(b ^ 0x5c)), .. hash(inner)];
        return hash(outer);
    }

    /// <summary>SHA-256's computation (FIPS 180-4 5.1.1's padding, 6.2.2's rounds) from any
    /// H(0).</summary>
    /// <param name="iv">The eight initial words.</param>
    /// <param name="message">The message.</param>
    /// <returns>The eight final words, big-endian: 32 octets.</returns>
    private static byte[] Hash256(uint[] iv, ReadOnlySpan<byte> message)
    {
        uint[] h = (uint[])iv.Clone();
        byte[] padded = Pad(message, 64, 8);
        uint[] w = new uint[64];
        for (int at = 0; at < padded.Length; at += 64)
        {
            for (int t = 0; t < 16; t++)
            {
                w[t] = BinaryPrimitives.ReadUInt32BigEndian(padded.AsSpan(at + 4 * t));
            }

            for (int t = 16; t < 64; t++)
            {
                uint s0 = uint.RotateRight(w[t - 15], 7) ^ uint.RotateRight(w[t - 15], 18) ^ (w[t - 15] >> 3);
                uint s1 = uint.RotateRight(w[t - 2], 17) ^ uint.RotateRight(w[t - 2], 19) ^ (w[t - 2] >> 10);
                w[t] = s1 + w[t - 7] + s0 + w[t - 16];
            }

            uint a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int t = 0; t < 64; t++)
            {
                uint t1 = hh + (uint.RotateRight(e, 6) ^ uint.RotateRight(e, 11) ^ uint.RotateRight(e, 25)) + ((e & f) ^ (~e & g)) + K256[t] + w[t];
                uint t2 = (uint.RotateRight(a, 2) ^ uint.RotateRight(a, 13) ^ uint.RotateRight(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
                (hh, g, f, e, d, c, b, a) = (g, f, e, d + t1, c, b, a, t1 + t2);
            }

            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

        byte[] digest = new byte[32];
        for (int i = 0; i < 8; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(digest.AsSpan(4 * i), h[i]);
        }

        return digest;
    }

    /// <summary>SHA-512's computation (FIPS 180-4 5.1.2's padding, 6.4.2's rounds) from any
    /// H(0).</summary>
    /// <param name="iv">The eight initial words.</param>
    /// <param name="message">The message.</param>
    /// <returns>The eight final words, big-endian: 64 octets.</returns>
    private static byte[] Hash512(ulong[] iv, ReadOnlySpan<byte> message)
    {
        ulong[] h = (ulong[])iv.Clone();
        byte[] padded = Pad(message, 128, 16);
        ulong[] w = new ulong[80];
        for (int at = 0; at < padded.Length; at += 128)
        {
            for (int t = 0; t < 16; t++)
            {
                w[t] = BinaryPrimitives.ReadUInt64BigEndian(padded.AsSpan(at + 8 * t));
            }

            for (int t = 16; t < 80; t++)
            {
                ulong s0 = ulong.RotateRight(w[t - 15], 1) ^ ulong.RotateRight(w[t - 15], 8) ^ (w[t - 15] >> 7);
                ulong s1 = ulong.RotateRight(w[t - 2], 19) ^ ulong.RotateRight(w[t - 2], 61) ^ (w[t - 2] >> 6);
                w[t] = s1 + w[t - 7] + s0 + w[t - 16];
            }

            ulong a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int t = 0; t < 80; t++)
            {
                ulong t1 = hh + (ulong.RotateRight(e, 14) ^ ulong.RotateRight(e, 18) ^ ulong.RotateRight(e, 41)) + ((e & f) ^ (~e & g)) + K512[t] + w[t];
                ulong t2 = (ulong.RotateRight(a, 28) ^ ulong.RotateRight(a, 34) ^ ulong.RotateRight(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
                (hh, g, f, e, d, c, b, a) = (g, f, e, d + t1, c, b, a, t1 + t2);
            }

            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

        byte[] digest = new byte[64];
        for (int i = 0; i < 8; i++)
        {
            BinaryPrimitives.WriteUInt64BigEndian(digest.AsSpan(8 * i), h[i]);
        }

        return digest;
    }

    /// <summary>FIPS 180-4 5.1's padding: the message, 0x80, zeros, and the length in bits as
    /// a big-endian integer of <paramref name="lengthOctets"/> octets ending the last block.</summary>
    /// <param name="message">The message.</param>
    /// <param name="block">The block's octets (64 or 128).</param>
    /// <param name="lengthOctets">The length field's octets (8 or 16).</param>
    /// <returns>The padded message, a whole number of blocks.</returns>
    private static byte[] Pad(ReadOnlySpan<byte> message, int block, int lengthOctets)
    {
        int total = (message.Length + 1 + lengthOctets + block - 1) / block * block;
        byte[] padded = new byte[total];
        message.CopyTo(padded);
        padded[message.Length] = 0x80;
        BinaryPrimitives.WriteUInt64BigEndian(padded.AsSpan(total - 8), (ulong)message.Length * 8);   // below 2^61 octets: the high bits are 0
        return padded;
    }
}
