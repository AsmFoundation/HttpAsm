using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_rc2_cbc_decrypt (RFC 2268; M3 step 2): RC2-CBC decryption for older PKCS #12 files.
/// Held to RFC 2268's eight test vectors (read from the pinned RFC: one block each, a key of 1 to
/// 33 octets, 63 to 129 effective bits), to <see cref="Rc2Model"/> - RFC 2268 written out in C#
/// with PITABLE read from the same RFC, itself held to those vectors and to .NET - on random keys
/// of every length and effective size, to .NET's RC2 (OpenSSL's, on Linux) for the sizes it
/// takes (effective bits equal to the key's: PKCS #12's 40 and 128 among them) on random IVs and
/// messages, in place too, to every block count across the eight-block passes, and to its
/// refusals. The suite runs at every CPU tier, so both r-mash versions (SSE2's masked scan,
/// SSSE3's pshufb) meet each test.
/// </summary>
public sealed unsafe class Rc2Tests
{
    /// <summary>
    /// RFC 2268 section 5's eight vectors, as the RFC prints them (a key's hex may run onto a
    /// second line): each ciphertext block decrypted under a zero IV - CBC's first block is
    /// D(C) ^ IV - gives the plaintext; the model encrypts each plaintext to the ciphertext. Eight
    /// must be found.
    /// </summary>
    [Fact]
    public void MatchesRfc2268sVectors()
    {
        Platform.RequireLinuxX64();
        var vectors = Rfc2268Vectors();
        Assert.Equal(8, vectors.Count);
        foreach ((byte[] key, int bits, byte[] plain, byte[] cipher) in vectors)
        {
            string id = $"key {Convert.ToHexStringLower(key)}, {bits} bits";
            Assert.True(plain.AsSpan().SequenceEqual(Decrypt(key, bits, new byte[8], cipher)), id);
            Assert.True(cipher.AsSpan().SequenceEqual(new Rc2Model(key, bits).EncryptBlock(plain)), id + " (the model)");
        }
    }

    /// <summary>
    /// .NET's RC2 (on Linux, OpenSSL 3's legacy cipher) in CBC without padding, for every key
    /// length it takes from 5 to 16 octets (40 to 128 bits - PKCS #12's RC2-40 and RC2-128 at the
    /// ends; .NET's effective bits are always the key's), random keys, IVs and messages of 0 to 40
    /// blocks: the library decrypts what .NET encrypts, into another buffer and in place, and the
    /// model agrees with .NET.
    /// </summary>
    [Fact]
    public void DecryptsWhatDotNetEncrypts()
    {
        Platform.RequireLinuxX64();
        var random = new Random(2268);
        for (int keyLength = 5; keyLength <= 16; keyLength++)
        {
            for (int i = 0; i < 25; i++)
            {
                byte[] key = new byte[keyLength], iv = new byte[8], plain = new byte[8 * random.Next(0, 41)];
                random.NextBytes(key);
                random.NextBytes(iv);
                random.NextBytes(plain);
                using RC2 dotnet = RC2.Create();
                dotnet.KeySize = keyLength * 8;
                dotnet.EffectiveKeySize = keyLength * 8;
                dotnet.Key = key;
                byte[] cipher = dotnet.EncryptCbc(plain, iv, PaddingMode.None);
                string id = $"{keyLength} octets, {plain.Length / 8} blocks";
                Assert.True(plain.AsSpan().SequenceEqual(Decrypt(key, keyLength * 8, iv, cipher)), id);
                Assert.True(plain.AsSpan().SequenceEqual(DecryptInPlace(key, keyLength * 8, iv, cipher)), id + ", in place");
                Assert.True(plain.AsSpan().SequenceEqual(new Rc2Model(key, keyLength * 8).DecryptCbc(iv, cipher)), id + " (the model)");
            }
        }
    }

    /// <summary>
    /// The sizes .NET does not take, against the model: keys of every length from 1 to 128 octets
    /// with effective bits random from 1 to 1,024 (fewer bits than the key has, and more - RFC
    /// 2268's TM masks the first effective octet), and the edges on their own: 1 bit, 1,024
    /// bits, 128-octet keys (no forward expansion loop), effective sizes that are whole octets
    /// and that are not. Random IVs and messages of 1 to 20 blocks.
    /// </summary>
    [Fact]
    public void MatchesTheModelAtEveryKeySize()
    {
        Platform.RequireLinuxX64();
        var random = new Random(2268_2);
        var cases = new List<(int Length, int Bits)>();
        for (int keyLength = 1; keyLength <= 128; keyLength++)
        {
            cases.Add((keyLength, random.Next(1, 1025)));
        }

        cases.AddRange([(1, 1), (1, 1024), (128, 1), (128, 1024), (128, 1023), (16, 129), (5, 40), (16, 128), (8, 63), (33, 129), (2, 9)]);
        foreach ((int keyLength, int bits) in cases)
        {
            byte[] key = new byte[keyLength], iv = new byte[8], cipher = new byte[8 * random.Next(1, 21)];
            random.NextBytes(key);
            random.NextBytes(iv);
            random.NextBytes(cipher);
            Assert.True(new Rc2Model(key, bits).DecryptCbc(iv, cipher).AsSpan().SequenceEqual(Decrypt(key, bits, iv, cipher)),
                $"{keyLength} octets, {bits} bits");
        }
    }

    /// <summary>
    /// Every message length from 0 to 24 blocks under one key: whole passes of eight and the last
    /// pass of one to seven (its other lanes zeros), the chain carried across passes; each against
    /// the model, with nothing written past the message (a 0xEE guard of 64 octets after it).
    /// </summary>
    [Fact]
    public void DecryptsEveryBlockCountAcrossThePasses()
    {
        Platform.RequireLinuxX64();
        byte[] key = RandomNumberGenerator.GetBytes(16), iv = RandomNumberGenerator.GetBytes(8), all = RandomNumberGenerator.GetBytes(8 * 24);
        var model = new Rc2Model(key, 128);
        for (int blocks = 0; blocks <= 24; blocks++)
        {
            byte[] cipher = all[..(8 * blocks)];
            byte[] output = new byte[cipher.Length + 64];
            output.AsSpan().Fill(0xEE);
            int result;
            fixed (byte* k = key, v = iv, c = cipher, o = output)
            {
                result = Native.Rc2CbcDecrypt(k, (nuint)key.Length, 128, v, c, (nuint)cipher.Length, o);
            }

            Assert.Equal(0, result);
            Assert.True(output.AsSpan(0, cipher.Length).SequenceEqual(model.DecryptCbc(iv, cipher)), $"{blocks} blocks");
            Assert.True(output.AsSpan(cipher.Length).IndexOfAnyExcept((byte)0xEE) < 0, $"{blocks} blocks: wrote past them");
        }
    }

    /// <summary>
    /// The refusals, each -1 with nothing written: a key of 0 or 129 octets, 0 or 1,025 effective
    /// bits, a length of 1 to 7 or 9 octets (no whole block); and a length of 0 is 0 with nothing
    /// written (no key expanded).
    /// </summary>
    [Fact]
    public void RefusesWhatRfc2268DoesNotDefine()
    {
        Platform.RequireLinuxX64();
        byte[] key = new byte[129], iv = new byte[8], input = new byte[16];
        foreach ((int keyLength, int bits, int length) in new[]
                 {
                     (0, 64, 8), (129, 64, 8), (16, 0, 8), (16, 1025, 8),
                     (16, 64, 1), (16, 64, 7), (16, 64, 9), (16, 64, 15),
                 })
        {
            Assert.Equal(-1, Raw(key, keyLength, bits, iv, input, length));
        }

        Assert.Equal(0, Raw(key, 16, 64, iv, input, 0));
    }

    /// <summary>The eight vectors of RFC 2268 section 5, from the pinned RFC: each record's key
    /// length, effective bits, key (its hex possibly continued on the next line), plaintext and
    /// ciphertext; the key's length checked against the one printed.</summary>
    /// <returns>(key, effective bits, plaintext, ciphertext) in the RFC's order.</returns>
    private static List<(byte[] Key, int Bits, byte[] Plain, byte[] Cipher)> Rfc2268Vectors()
    {
        string text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "specs", "rfc", "rfc2268.txt")).ReplaceLineEndings("\n");
        int start = text.IndexOf("5. Test vectors", StringComparison.Ordinal), end = text.IndexOf("6. RC2 Algorithm", StringComparison.Ordinal);
        string section = text[start..end];
        var vectors = new List<(byte[], int, byte[], byte[])>();
        foreach (Match m in Regex.Matches(section,
                     @"Key length \(bytes\) = (\d+)\s+Effective key length \(bits\) = (\d+)\s+Key = ([0-9a-f ]+(?:\n +[0-9a-f ]+)?)\n[\s\S]*?Plaintext = ([0-9a-f ]+)\n\s+Ciphertext = ([0-9a-f ]+)\n"))
        {
            static byte[] Hex(string s) => Convert.FromHexString(Regex.Replace(s, @"\s", ""));
            byte[] key = Hex(m.Groups[3].Value);
            Assert.Equal(int.Parse(m.Groups[1].Value), key.Length);
            vectors.Add((key, int.Parse(m.Groups[2].Value), Hex(m.Groups[4].Value), Hex(m.Groups[5].Value)));
        }

        return vectors;
    }

    /// <summary>The library's decryption into a fresh buffer; the call must succeed.</summary>
    /// <param name="key">The key.</param>
    /// <param name="bits">The effective bits.</param>
    /// <param name="iv">8 octets.</param>
    /// <param name="cipher">Whole blocks.</param>
    /// <returns>The plaintext.</returns>
    private static byte[] Decrypt(byte[] key, int bits, byte[] iv, byte[] cipher)
    {
        byte[] output = new byte[cipher.Length];
        fixed (byte* k = key, v = iv, c = cipher, o = output)
        {
            Assert.Equal(0, Native.Rc2CbcDecrypt(k, (nuint)key.Length, (nuint)bits, v, c, (nuint)cipher.Length, o));
        }

        return output;
    }

    /// <summary>The library's decryption over a copy of the ciphertext (in == out).</summary>
    /// <param name="key">The key.</param>
    /// <param name="bits">The effective bits.</param>
    /// <param name="iv">8 octets.</param>
    /// <param name="cipher">Whole blocks (not changed: a copy is decrypted).</param>
    /// <returns>The plaintext.</returns>
    private static byte[] DecryptInPlace(byte[] key, int bits, byte[] iv, byte[] cipher)
    {
        byte[] buffer = (byte[])cipher.Clone();
        fixed (byte* k = key, v = iv, b = buffer)
        {
            Assert.Equal(0, Native.Rc2CbcDecrypt(k, (nuint)key.Length, (nuint)bits, v, b, (nuint)buffer.Length, b));
        }

        return buffer;
    }

    /// <summary>One call with any sizes, the output a 32-octet buffer of 0xEE that must stay so
    /// unless the call succeeds with octets to write.</summary>
    /// <param name="key">At least keyLength octets.</param>
    /// <param name="keyLength">The key length passed.</param>
    /// <param name="bits">The effective bits passed.</param>
    /// <param name="iv">8 octets.</param>
    /// <param name="input">At least length octets.</param>
    /// <param name="length">The length passed.</param>
    /// <returns>The function's answer.</returns>
    private static int Raw(byte[] key, int keyLength, int bits, byte[] iv, byte[] input, int length)
    {
        byte[] output = new byte[32];
        output.AsSpan().Fill(0xEE);
        int result;
        fixed (byte* k = key, v = iv, i = input, o = output)
        {
            result = Native.Rc2CbcDecrypt(k, (nuint)keyLength, (nuint)bits, v, i, (nuint)length, o);
        }

        Assert.True(output.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, $"key {keyLength}, {bits} bits, length {length}: wrote");
        return result;
    }
}

/// <summary>
/// RFC 2268 in C#, as the RFC writes it (its PITABLE read from the pinned RFC's section 2): the
/// key expansion into 64 key words, and the encryption and decryption of one block - the
/// tests' reference for key and effective sizes .NET does not take.
/// </summary>
internal sealed class Rc2Model
{
    /// <summary>PITABLE, read once from specs/rfc/rfc2268.txt (its first table: section 2).</summary>
    private static readonly byte[] Pitable = ReadPitable();

    /// <summary>The expanded key: K[0..63].</summary>
    private readonly ushort[] k = new ushort[64];

    /// <summary>Expands a key (RFC 2268 2).</summary>
    /// <param name="key">1 to 128 octets (T).</param>
    /// <param name="bits">The effective bits, 1 to 1,024 (T1).</param>
    /// <exception cref="ArgumentOutOfRangeException">A size outside those ranges.</exception>
    public Rc2Model(byte[] key, int bits)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(key.Length, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(key.Length, 128);
        ArgumentOutOfRangeException.ThrowIfLessThan(bits, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(bits, 1024);
        byte[] l = new byte[128];
        key.CopyTo(l, 0);
        int t = key.Length, t8 = (bits + 7) / 8, tm = 255 % (1 << (8 + bits - (8 * t8)));
        for (int i = t; i < 128; i++)
        {
            l[i] = Pitable[(l[i - 1] + l[i - t]) & 255];
        }

        l[128 - t8] = Pitable[l[128 - t8] & tm];
        for (int i = 127 - t8; i >= 0; i--)
        {
            l[i] = Pitable[l[i + 1] ^ l[i + t8]];
        }

        for (int i = 0; i < 64; i++)
        {
            k[i] = (ushort)(l[2 * i] | (l[(2 * i) + 1] << 8));
        }
    }

    /// <summary>One block encrypted (RFC 2268 3.5).</summary>
    /// <param name="block">8 octets.</param>
    /// <returns>8 octets.</returns>
    public byte[] EncryptBlock(byte[] block)
    {
        ushort[] r = Words(block);
        int j = 0;
        void Mix()
        {
            int[] s = [1, 2, 3, 5];
            for (int i = 0; i < 4; i++)
            {
                int sum = r[i] + k[j++] + (r[(i + 3) & 3] & r[(i + 2) & 3]) + (~r[(i + 3) & 3] & r[(i + 1) & 3]);
                ushort x = (ushort)sum;
                r[i] = (ushort)((x << s[i]) | (x >> (16 - s[i])));
            }
        }

        void Mash()
        {
            for (int i = 0; i < 4; i++)
            {
                r[i] = (ushort)(r[i] + k[r[(i + 3) & 3] & 63]);
            }
        }

        for (int i = 0; i < 5; i++) { Mix(); }
        Mash();
        for (int i = 0; i < 6; i++) { Mix(); }
        Mash();
        for (int i = 0; i < 5; i++) { Mix(); }
        return Octets(r);
    }

    /// <summary>One block decrypted (RFC 2268 4.5).</summary>
    /// <param name="block">8 octets.</param>
    /// <returns>8 octets.</returns>
    public byte[] DecryptBlock(byte[] block)
    {
        ushort[] r = Words(block);
        int j = 63;
        void RMix()
        {
            int[] s = [1, 2, 3, 5];
            for (int i = 3; i >= 0; i--)
            {
                ushort x = r[i];
                x = (ushort)((x >> s[i]) | (x << (16 - s[i])));
                r[i] = (ushort)(x - k[j--] - (r[(i + 3) & 3] & r[(i + 2) & 3]) - (~r[(i + 3) & 3] & r[(i + 1) & 3]));
            }
        }

        void RMash()
        {
            for (int i = 3; i >= 0; i--)
            {
                r[i] = (ushort)(r[i] - k[r[(i + 3) & 3] & 63]);
            }
        }

        for (int i = 0; i < 5; i++) { RMix(); }
        RMash();
        for (int i = 0; i < 6; i++) { RMix(); }
        RMash();
        for (int i = 0; i < 5; i++) { RMix(); }
        return Octets(r);
    }

    /// <summary>CBC decryption over whole blocks.</summary>
    /// <param name="iv">8 octets.</param>
    /// <param name="cipher">A multiple of 8 octets.</param>
    /// <returns>The plaintext.</returns>
    public byte[] DecryptCbc(byte[] iv, byte[] cipher)
    {
        byte[] plain = new byte[cipher.Length];
        byte[] previous = iv;
        for (int at = 0; at < cipher.Length; at += 8)
        {
            byte[] block = cipher[at..(at + 8)];
            byte[] d = DecryptBlock(block);
            for (int i = 0; i < 8; i++)
            {
                plain[at + i] = (byte)(d[i] ^ previous[i]);
            }

            previous = block;
        }

        return plain;
    }

    /// <summary>A block's octets as RFC 2268's four words, little-endian.</summary>
    /// <param name="block">8 octets.</param>
    /// <returns>R[0..3].</returns>
    private static ushort[] Words(byte[] block) =>
        [(ushort)(block[0] | block[1] << 8), (ushort)(block[2] | block[3] << 8), (ushort)(block[4] | block[5] << 8), (ushort)(block[6] | block[7] << 8)];

    /// <summary>The four words back as 8 octets.</summary>
    /// <param name="r">R[0..3].</param>
    /// <returns>8 octets.</returns>
    private static byte[] Octets(ushort[] r) =>
        [(byte)r[0], (byte)(r[0] >> 8), (byte)r[1], (byte)(r[1] >> 8), (byte)r[2], (byte)(r[2] >> 8), (byte)r[3], (byte)(r[3] >> 8)];

    /// <summary>PITABLE from the RFC's section 2 table (its 16 rows "00:" to "f0:"), checked to be
    /// a permutation of 0-255.</summary>
    /// <returns>The 256 octets.</returns>
    /// <exception cref="InvalidDataException">The table is not found whole, or is no permutation.</exception>
    private static byte[] ReadPitable()
    {
        string text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "specs", "rfc", "rfc2268.txt")).ReplaceLineEndings("\n");
        int start = text.IndexOf("Here is\n   the PITABLE in hexadecimal notation:", StringComparison.Ordinal);
        var values = new List<byte>();
        foreach (Match m in Regex.Matches(text[start..], @"^   [0-9a-f]0: ((?:[0-9a-f]{2} ){15}[0-9a-f]{2})\s*$", RegexOptions.Multiline))
        {
            values.AddRange(Convert.FromHexString(m.Groups[1].Value.Replace(" ", "", StringComparison.Ordinal)));
            if (values.Count == 256)
            {
                break;
            }
        }

        byte[] table = [.. values];
        if (table.Length != 256 || table.Distinct().Count() != 256)
        {
            throw new InvalidDataException("rfc2268.txt: PITABLE not found as a permutation of 256 octets");
        }

        return table;
    }
}
