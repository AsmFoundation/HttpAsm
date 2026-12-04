using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;

namespace HttpAsm.Tests;

/// <summary>
/// TLS 1.2's record layer and key schedule (tls/record12.asm, tls/schedule12.asm; M3 step 9a) through the C ABI: the
/// extended master secret and the key block held to NIST's ACVP vectors for RFC 7627 (an implementation apart from
/// ours, its SHA2-256 and SHA2-384 groups - the engine's two PRF hashes); Finished's verify_data and the key block of
/// every suite held to RFC 5246 written out in C# (<see cref="Tls12PrfTests.ModelPrf"/> over .NET's HMAC); every
/// suite's records held to RFC 5288's and RFC 7905's nonces and 6.2.3.3's additional data written out over .NET's
/// AesGcm and ChaCha20Poly1305, both ways, over random contents, types and sequence numbers, built in place and
/// copied; a peer's explicit nonces of its own choosing taken; and every refusal and limit - the framing bound, the
/// plaintext bound, the tag, the header octets the additional data covers, the keys' last records. The suite runs at
/// every CPU tier, so each AEAD version is held to the same answers.
/// </summary>
public sealed unsafe class Tls12RecordTests
{
    /// <summary>The six suites, as the theories' rows.</summary>
    public static TheoryData<int> Suites => new()
    {
        Abi.TlsEcdheEcdsaAes128GcmSha256, Abi.TlsEcdheRsaAes128GcmSha256, Abi.TlsEcdheEcdsaAes256GcmSha384,
        Abi.TlsEcdheRsaAes256GcmSha384, Abi.TlsEcdheEcdsaChaCha20Poly1305Sha256, Abi.TlsEcdheRsaChaCha20Poly1305Sha256,
    };

    /// <summary>A suite's shape (tls/record12.asm's header): its write key's and fixed IV's octets, whether its AEAD is
    /// AES-GCM (an explicit nonce in each record), and its PRF's hash.</summary>
    /// <param name="suite">The suite.</param>
    /// <returns>The shape.</returns>
    /// <exception cref="ArgumentOutOfRangeException">A suite the engine does not speak.</exception>
    private static (int Key, int Iv, bool Gcm, string Hash) Shape(int suite) => suite switch
    {
        Abi.TlsEcdheEcdsaAes128GcmSha256 or Abi.TlsEcdheRsaAes128GcmSha256 => (16, 4, true, "SHA-256"),
        Abi.TlsEcdheEcdsaAes256GcmSha384 or Abi.TlsEcdheRsaAes256GcmSha384 => (32, 4, true, "SHA-384"),
        Abi.TlsEcdheEcdsaChaCha20Poly1305Sha256 or Abi.TlsEcdheRsaChaCha20Poly1305Sha256 => (32, 12, false, "SHA-256"),
        _ => throw new ArgumentOutOfRangeException(nameof(suite)),
    };

    /// <summary>The library's code of a hash's name.</summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    /// <returns>HTTPASM_HASH_SHA256 or _SHA384.</returns>
    private static int HashCode(string hash) => hash == "SHA-256" ? Abi.HashSha256 : Abi.HashSha384;

    /// <summary>A record key made by the library from a write key and IV.</summary>
    /// <param name="suite">The suite.</param>
    /// <param name="key">The write key.</param>
    /// <param name="iv">The fixed IV.</param>
    /// <returns>The key.</returns>
    private static Tls13RecordKey Key(int suite, byte[] key, byte[] iv)
    {
        Tls13RecordKey made;
        fixed (byte* k = key, v = iv)
        {
            Assert.Equal(0, Native.Tls12RecordKeyInit(&made, suite, k, v));
        }

        return made;
    }

    /// <summary>
    /// RFC 5246 6.2.3.3's record written out in C#: the header (the type, 0x0303, the fragment's length), under AES-GCM
    /// the explicit nonce, the content sealed by .NET's AEAD - nonce RFC 5288 3's salt || explicit, or RFC 7905 2's IV
    /// xored with the sequence number; additional data the sequence number, the type, the version, the length - and
    /// the tag.
    /// </summary>
    /// <param name="suite">The suite.</param>
    /// <param name="key">The write key.</param>
    /// <param name="iv">The fixed IV (4 or 12 octets).</param>
    /// <param name="sequence">The record's sequence number.</param>
    /// <param name="type">Its content type.</param>
    /// <param name="content">The content.</param>
    /// <param name="explicitNonce">AES-GCM's explicit nonce (null: the sequence number, as the library's).</param>
    /// <returns>The record.</returns>
    internal static byte[] ModelSeal(int suite, byte[] key, byte[] iv, ulong sequence, int type, byte[] content, byte[]? explicitNonce = null)
    {
        (_, _, bool gcm, _) = Shape(suite);
        byte[] seq = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(seq, sequence);
        byte[] nonce = new byte[12];
        byte[] carried = gcm ? explicitNonce ?? seq : [];
        if (gcm)
        {
            iv.AsSpan(0, 4).CopyTo(nonce);
            carried.CopyTo(nonce.AsSpan(4));
        }
        else
        {
            for (int i = 0; i < 12; i++)
            {
                nonce[i] = (byte)(iv[i] ^ (i < 4 ? 0 : seq[i - 4]));
            }
        }

        byte[] aad = [.. seq, (byte)type, 3, 3, (byte)(content.Length >> 8), (byte)content.Length];
        byte[] cipher = new byte[content.Length], tag = new byte[16];
        if (gcm)
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, content, cipher, tag, aad);
        }
        else
        {
            using var chacha = new ChaCha20Poly1305(key);
            chacha.Encrypt(nonce, content, cipher, tag, aad);
        }

        int fragment = carried.Length + content.Length + 16;
        return [(byte)type, 3, 3, (byte)(fragment >> 8), (byte)fragment, .. carried, .. cipher, .. tag];
    }

    /// <summary>Seals one record with the key (its sequence number set by the caller) into a buffer of the given room,
    /// the content copied in from elsewhere.</summary>
    /// <param name="key">The key; its sequence number advances on success.</param>
    /// <param name="type">The content type.</param>
    /// <param name="content">The content.</param>
    /// <param name="room">The output's octets (null: exactly the record's).</param>
    /// <returns>The answer and the record (null when refused), with the output whole for a check of what was
    /// written.</returns>
    private static (long Answer, byte[]? Record, byte[] Output) Seal(ref Tls13RecordKey key, int type, byte[] content, int? room = null)
    {
        // (ChaCha20-Poly1305's records carry no explicit nonce; AES-GCM's, and the room for a key no suite made, 8)
        int explicitNonce = key.Suite is Abi.TlsEcdheEcdsaChaCha20Poly1305Sha256 or Abi.TlsEcdheRsaChaCha20Poly1305Sha256 ? 0 : 8;
        byte[] output = new byte[room ?? 5 + explicitNonce + content.Length + 16];
        long n;
        fixed (Tls13RecordKey* k = &key)
        fixed (byte* c = content, o = output)
        {
            n = Native.Tls12Seal(k, type, c, (nuint)content.Length, o, (nuint)output.Length);
        }

        return (n, n < 0 ? null : output[..(int)n], output);
    }

    /// <summary>Opens one record (a copy) with the key.</summary>
    /// <param name="key">The key; its sequence number advances on success.</param>
    /// <param name="record">The record.</param>
    /// <returns>The answer, the plaintext's offset in the record (-1 when *content was not written), the plaintext (on
    /// success) and the record's copy as the opener left it.</returns>
    private static (long Answer, long Offset, byte[] Plaintext, byte[] Copy) Open(ref Tls13RecordKey key, byte[] record)
    {
        byte[] copy = (byte[])record.Clone();
        long n, offset = -1;
        fixed (Tls13RecordKey* k = &key)
        fixed (byte* r = copy)
        {
            byte* content = null;
            n = Native.Tls12Open(k, r, (nuint)copy.Length, &content);
            if (content != null)
            {
                offset = content - r;
            }
        }

        return (n, offset, n >= 0 ? copy[(int)offset..(int)(offset + n)] : [], copy);
    }

    /// <summary>
    /// NIST's ACVP vectors for TLS 1.2's key derivation with the extended master secret (RFC 7627 4; the TLS-v1.2 KDF
    /// RFC7627 sample, tests/tools.sh's pin): every test of the hash's groups - key blocks of 512 and 1,024 bits - its
    /// master secret from the pre-master secret and the session hash, octet for octet; then, for each suite whose PRF is
    /// the group's hash and whose key block the vector's covers, the record keys made from that master secret and the
    /// randoms seal exactly what .NET seals under the vector's own key block parts (client_write_key at 0,
    /// server_write_key after it, then the two IVs: RFC 5246 6.3's order), so the key block is NIST's to the last octet
    /// either direction uses. Every test is checked, and there must be some for each suite.
    /// </summary>
    /// <param name="hash">The group's hash, as ACVP names it.</param>
    [Theory]
    [InlineData("SHA2-256")]
    [InlineData("SHA2-384")]
    [Requirement("RFC7627-4-p8", "RFC5246-6.1-p26#1", "RFC5288-3-p9", "RFC5289-3.2-p4", "RFC5246-6.2.3.3-p4#2")]
    public void MatchesNistsExtendedMasterSecretVectors(string hash)
    {
        Platform.RequireLinuxX64();
        string ours = hash == "SHA2-256" ? "SHA-256" : "SHA-384";
        using JsonDocument document = JsonDocument.Parse(File.ReadAllText(Vectors.Path("acvp/tls12_kdf_rfc7627.json")));
        var checkedSuites = new Dictionary<int, int>();
        int tests = 0;
        foreach (JsonElement group in document.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            if (group.GetProperty("hashAlg").GetString() != hash || group.GetProperty("tlsVersion").GetString() != "v1.2_ems")
            {
                continue;
            }

            foreach (JsonElement test in group.GetProperty("tests").EnumerateArray())
            {
                byte[] preMaster = Convert.FromHexString(test.GetProperty("preMasterSecret").GetString()!);
                byte[] sessionHash = Convert.FromHexString(test.GetProperty("sessionHash").GetString()!);
                byte[] clientRandom = Convert.FromHexString(test.GetProperty("clientRandom").GetString()!);
                byte[] serverRandom = Convert.FromHexString(test.GetProperty("serverRandom").GetString()!);
                byte[] expected = Convert.FromHexString(test.GetProperty("masterSecret").GetString()!);
                byte[] keyBlock = Convert.FromHexString(test.GetProperty("keyBlock").GetString()!);
                string id = $"{hash} group {group.GetProperty("tgId").GetInt32()} test {test.GetProperty("tcId").GetInt32()}";
                byte[] master = new byte[48];
                fixed (byte* p = preMaster, s = sessionHash, m = master)
                {
                    Assert.Equal(0, Native.Tls12MasterSecret(HashCode(ours), p, (nuint)preMaster.Length, s, m));
                }

                Assert.True(expected.AsSpan().SequenceEqual(master), id + ": master secret");
                foreach (int suite in Suites)
                {
                    (int keyLength, int ivLength, _, string prf) = Shape(suite);
                    if (prf != ours || keyBlock.Length < 2 * (keyLength + ivLength))
                    {
                        continue;
                    }

                    Tls13RecordKey client, server;
                    fixed (byte* m = master, c = clientRandom, s = serverRandom)
                    {
                        Assert.Equal(0, Native.Tls12RecordKeys(suite, m, c, s, &client, &server));
                    }

                    byte[] clientKey = keyBlock[..keyLength], serverKey = keyBlock[keyLength..(2 * keyLength)];
                    byte[] clientIv = keyBlock[(2 * keyLength)..(2 * keyLength + ivLength)];
                    byte[] serverIv = keyBlock[(2 * keyLength + ivLength)..(2 * (keyLength + ivLength))];
                    byte[] probe = [.. sessionHash, .. clientRandom];
                    Assert.True(ModelSeal(suite, clientKey, clientIv, 0, Abi.TlsHandshake, probe).AsSpan().SequenceEqual(Seal(ref client, Abi.TlsHandshake, probe).Record),
                        $"{id}, suite 0x{suite:X4}: the client's key");
                    Assert.True(ModelSeal(suite, serverKey, serverIv, 0, Abi.TlsHandshake, probe).AsSpan().SequenceEqual(Seal(ref server, Abi.TlsHandshake, probe).Record),
                        $"{id}, suite 0x{suite:X4}: the server's key");
                    checkedSuites[suite] = checkedSuites.GetValueOrDefault(suite) + 1;
                }

                tests++;
            }
        }

        Assert.True(tests > 0, $"no {hash} test in the vectors");
        foreach (int suite in Suites)
        {
            Assert.True(Shape(suite).Hash != ours || checkedSuites.GetValueOrDefault(suite) > 0, $"no vector covered suite 0x{suite:X4}'s key block");
        }
    }

    /// <summary>
    /// Every suite over random master secrets and randoms: httpasm_tls12_record_keys' keys - the key block RFC 5246 6.3
    /// cuts, under the suite's PRF (SHA-384 for the AES-256-GCM pair: RFC 5289 3.2) - seal 300 records each way exactly
    /// as the C# model seals under the model's key block: types 1 to 255 (the record layer does not judge them),
    /// contents of 0 to 2^14 octets (most short, some at and near the bound), sequence numbers from 0 to near each AEAD's
    /// last; each opens back with the other side's copy of the key to the content at its place (after the header, and
    /// the explicit nonce under AES-GCM), the sequence numbers advancing by one each way.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC5246-6.2.3.3-p4#1", "RFC5246-6.1-p22", "RFC5246-6.1-p26#2", "RFC5288-3-p3", "RFC5288-3-p7#1", "RFC5288-3-p7#2", "RFC5246-6.2.1-p7",
        // (M3 step 9d) AES-GCM's nonce_explicit the record's 64-bit sequence number (the model's default, octet for octet):
        // distinct under a key, as RFC 9325 7.2.1 recommends
        "RFC5288-6.2-p1#1", "RFC9325-7.2.1-3")]
    public void SealsWhatTheModelSeals(int suite)
    {
        Platform.RequireLinuxX64();
        (int keyLength, int ivLength, bool gcm, string prf) = Shape(suite);
        var random = new Random(suite);
        for (int round = 0; round < 3; round++)
        {
            byte[] master = new byte[48], clientRandom = new byte[32], serverRandom = new byte[32];
            random.NextBytes(master);
            random.NextBytes(clientRandom);
            random.NextBytes(serverRandom);
            byte[] block = Tls12PrfTests.ModelPrf(prf, master, [.. "key expansion"u8.ToArray(), .. serverRandom, .. clientRandom], 2 * (keyLength + ivLength));
            byte[][] keys = [block[..keyLength], block[keyLength..(2 * keyLength)]];
            byte[][] ivs = [block[(2 * keyLength)..(2 * keyLength + ivLength)], block[(2 * keyLength + ivLength)..]];
            Tls13RecordKey client, server;
            fixed (byte* m = master, c = clientRandom, s = serverRandom)
            {
                Assert.Equal(0, Native.Tls12RecordKeys(suite, m, c, s, &client, &server));
            }

            Tls13RecordKey[] writers = [client, server], readers = [client, server];
            ulong last = gcm ? (ulong)Abi.TlsGcmRecords - 1 : ulong.MaxValue - 1;
            for (int i = 0; i < 100; i++)
            {
                int side = i & 1;
                int length = (i % 10) switch
                {
                    0 => Abi.TlsPlaintextMax,
                    1 => Abi.TlsPlaintextMax - random.Next(1, 64),
                    2 => 0,
                    _ => random.Next(1, 600),
                };
                byte[] content = new byte[length];
                random.NextBytes(content);
                int type = (i % 7) switch { 0 => random.Next(1, 256), 1 => Abi.TlsAlert, 2 => Abi.TlsApplicationData, _ => Abi.TlsHandshake };
                ulong sequence = (i % 5) switch { 0 => last - (ulong)random.Next(0, 3), 1 => (ulong)random.NextInt64(), _ => (ulong)random.Next(0, 1000) };
                sequence = Math.Min(sequence, last);
                writers[side].Sequence = sequence;
                readers[side].Sequence = sequence;
                byte[] expected = ModelSeal(suite, keys[side], ivs[side], sequence, type, content);
                (long answer, byte[]? record, _) = Seal(ref writers[side], type, content);
                Assert.True(answer == expected.Length && expected.AsSpan().SequenceEqual(record),
                    $"suite 0x{suite:X4}, round {round}, record {i}: sealed {answer} octets, the model {expected.Length}");
                Assert.Equal(sequence + 1, writers[side].Sequence);
                (long opened, long offset, byte[] plaintext, _) = Open(ref readers[side], expected);
                Assert.True(opened == length && plaintext.AsSpan().SequenceEqual(content), $"suite 0x{suite:X4}, record {i}: opened {opened}");
                Assert.Equal(5 + (gcm ? 8 : 0), offset);
                Assert.Equal(sequence + 1, readers[side].Sequence);
            }
        }
    }

    /// <summary>
    /// A record built in place - the content written where the record carries it (out + 5, + 8 more under AES-GCM) -
    /// seals to the same octets as one copied in from elsewhere: the header and the explicit nonce go before the content
    /// and never over it.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    public void SealsInPlace(int suite)
    {
        Platform.RequireLinuxX64();
        (int keyLength, int ivLength, bool gcm, _) = Shape(suite);
        var random = new Random(~suite);
        byte[] key = new byte[keyLength], iv = new byte[ivLength], content = new byte[777];
        random.NextBytes(key);
        random.NextBytes(iv);
        random.NextBytes(content);
        Tls13RecordKey copied = Key(suite, key, iv), placed = Key(suite, key, iv);
        copied.Sequence = placed.Sequence = 41;
        (_, byte[]? expected, _) = Seal(ref copied, Abi.TlsApplicationData, content);
        int at = 5 + (gcm ? 8 : 0);
        byte[] output = new byte[at + content.Length + 16];
        content.CopyTo(output, at);
        long n;
        fixed (byte* o = output)
        {
            n = Native.Tls12Seal(&placed, Abi.TlsApplicationData, o + at, (nuint)content.Length, o, (nuint)output.Length);
        }

        Assert.Equal(output.Length, n);
        Assert.True(expected.AsSpan().SequenceEqual(output));
        Assert.True(ModelSeal(suite, key, iv, 41, Abi.TlsApplicationData, content).AsSpan().SequenceEqual(output));
    }

    /// <summary>
    /// A peer chooses its own explicit nonces (RFC 5288 3: "The nonce_explicit MAY be the 64-bit sequence number" -
    /// a MAY): records whose explicit nonce is random, the same for two records, or all ones open, the nonce read from
    /// the record and the additional data's sequence number this side's own count; and the explicit nonce is covered by
    /// the tag only through the nonce - a record whose explicit octets were changed does not verify.
    /// </summary>
    /// <param name="suite">An AES-GCM suite.</param>
    [Theory]
    [InlineData(Abi.TlsEcdheEcdsaAes128GcmSha256)]
    [InlineData(Abi.TlsEcdheRsaAes256GcmSha384)]
    [Requirement("RFC5288-3-p7#2", "RFC5288-3-p12")]
    public void OpensThePeersOwnExplicitNonces(int suite)
    {
        Platform.RequireLinuxX64();
        (int keyLength, int ivLength, _, _) = Shape(suite);
        var random = new Random(suite + 1);
        byte[] key = new byte[keyLength], iv = new byte[ivLength];
        random.NextBytes(key);
        random.NextBytes(iv);
        Tls13RecordKey reader = Key(suite, key, iv);
        byte[] repeated = new byte[8];
        random.NextBytes(repeated);
        byte[][] nonces = [repeated, repeated, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], new byte[8]];
        for (int i = 0; i < nonces.Length; i++)
        {
            byte[] content = new byte[random.Next(1, 300)];
            random.NextBytes(content);
            byte[] record = ModelSeal(suite, key, iv, (ulong)i, Abi.TlsApplicationData, content, nonces[i]);
            (long n, _, byte[] plaintext, _) = Open(ref reader, record);
            Assert.True(n == content.Length && plaintext.AsSpan().SequenceEqual(content), $"record {i}: {n}");
        }

        byte[] last = ModelSeal(suite, key, iv, 4, Abi.TlsApplicationData, [1, 2, 3], nonces[0]);
        last[5] ^= 1;                                   // the explicit nonce's first octet
        Assert.Equal(-Abi.AlertBadRecordMac, Open(ref reader, last).Answer);
        Assert.Equal(4UL, reader.Sequence);             // (a refused record does not count)
    }

    /// <summary>
    /// What a record's tag covers, each change refused bad_record_mac with the plaintext's place zeroed (no
    /// unauthenticated octet is left) and the sequence number unmoved: a ciphertext octet, a tag octet, the header's
    /// type and either version octet (6.2.3.3's additional data: the record's own version), a record opened at another
    /// sequence number than it was sealed at, one opened under the other direction's key - and *content left unwritten.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC5246-6.2.3.3-p13", "RFC5288-3-p12")]
    public void RefusesEveryChangeTheTagCovers(int suite)
    {
        Platform.RequireLinuxX64();
        (int keyLength, int ivLength, bool gcm, _) = Shape(suite);
        var random = new Random(suite + 2);
        byte[] key = new byte[keyLength], iv = new byte[ivLength], other = new byte[keyLength], content = new byte[100];
        random.NextBytes(key);
        random.NextBytes(iv);
        random.NextBytes(other);
        random.NextBytes(content);
        byte[] record = ModelSeal(suite, key, iv, 7, Abi.TlsHandshake, content);
        int at = 5 + (gcm ? 8 : 0);
        var changes = new List<(string Name, byte[] Record, ulong Sequence, byte[] Key)>
        {
            ("a ciphertext octet", Flip(record, at + 50), 7, key),
            ("a tag octet", Flip(record, record.Length - 1), 7, key),
            ("the type", With(record, 0, Abi.TlsApplicationData), 7, key),
            ("the version's first octet", With(record, 1, 2), 7, key),
            ("the version's second octet", With(record, 2, 1), 7, key),
            ("another sequence number", record, 8, key),
            ("another key", record, 7, other),
        };
        foreach ((string name, byte[] changed, ulong sequence, byte[] k) in changes)
        {
            Tls13RecordKey reader = Key(suite, k, iv);
            reader.Sequence = sequence;
            (long n, long offset, _, byte[] copy) = Open(ref reader, changed);
            Assert.True(n == -Abi.AlertBadRecordMac, $"{name}: {n}");
            Assert.Equal(-1, offset);
            Assert.True(copy.AsSpan(at, content.Length).IndexOfAnyExcept((byte)0) < 0, $"{name}: plaintext left");
            Assert.Equal(sequence, reader.Sequence);
        }

        Tls13RecordKey good = Key(suite, key, iv);
        good.Sequence = 7;
        Assert.Equal(content.Length, Open(ref good, record).Answer);
    }

    /// <summary>A copy of a record with one octet's low bit flipped.</summary>
    /// <param name="record">The record.</param>
    /// <param name="at">The octet.</param>
    /// <returns>The copy.</returns>
    private static byte[] Flip(byte[] record, int at)
    {
        byte[] copy = (byte[])record.Clone();
        copy[at] ^= 1;
        return copy;
    }

    /// <summary>A copy of a record with one octet set.</summary>
    /// <param name="record">The record.</param>
    /// <param name="at">The octet.</param>
    /// <param name="value">Its new value.</param>
    /// <returns>The copy.</returns>
    private static byte[] With(byte[] record, int at, int value)
    {
        byte[] copy = (byte[])record.Clone();
        copy[at] = (byte)value;
        return copy;
    }

    /// <summary>
    /// The opener's other answers, each before any octet is decrypted and with the sequence number unmoved: fewer than
    /// five octets, or a header whose length is not the record's (decode_error); a fragment over 2^14 + 2048 (RFC 5246
    /// 6.2.3: record_overflow), and a fragment of exactly 2^14 + 2048 that gets as far as its plaintext's bound
    /// (record_overflow there: 2^14 octets at most, 6.2.1); a plaintext over the key's lowered limit (RFC 8449's), and
    /// one at it opened; a fragment one octet short of the explicit nonce and the tag (bad_record_mac); a sequence
    /// number about to wrap (6.1: internal_error); a key no suite made (internal_error). And the framing bound holds
    /// whatever a caller set the key's limit to: a fragment over 2^14 + 2048 is record_overflow under a limit of
    /// 65,535 too, never opened.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC5246-6.2.3-p5", "RFC5246-6.2.1-p7", "RFC5246-6.1-p26#2")]
    public void RefusesWhatCannotBeARecord(int suite)
    {
        Platform.RequireLinuxX64();
        (int keyLength, int ivLength, bool gcm, _) = Shape(suite);
        var random = new Random(suite + 3);
        byte[] key = new byte[keyLength], iv = new byte[ivLength];
        random.NextBytes(key);
        random.NextBytes(iv);
        int overhead = (gcm ? 8 : 0) + 16;
        byte[] record = ModelSeal(suite, key, iv, 0, Abi.TlsApplicationData, new byte[50]);

        Assert.Equal(-Abi.AlertDecodeError, Answer(record[..4]));
        Assert.Equal(-Abi.AlertDecodeError, Answer([]));
        Assert.Equal(-Abi.AlertDecodeError, Answer(record[..^1]));
        Assert.Equal(-Abi.AlertDecodeError, Answer([.. record, 0]));
        byte[] huge = new byte[5 + Abi.Tls12CiphertextMax + 1];
        huge[0] = Abi.TlsApplicationData;
        huge[1] = huge[2] = 3;
        BinaryPrimitives.WriteUInt16BigEndian(huge.AsSpan(3), Abi.Tls12CiphertextMax + 1);
        Assert.Equal(-Abi.AlertRecordOverflow, Answer(huge));
        Tls13RecordKey raised = Key(suite, key, iv);
        raised.Limit = ushort.MaxValue;                 // (a caller's limit past the protocol's: the framing bound stands)
        Assert.Equal(-Abi.AlertRecordOverflow, Open(ref raised, huge).Answer);
        BinaryPrimitives.WriteUInt16BigEndian(huge.AsSpan(3), Abi.Tls12CiphertextMax);
        Assert.Equal(-Abi.AlertRecordOverflow, Answer(huge[..^1]));                 // 2^14 + 2048 - overhead > 2^14
        byte[] longest = ModelSeal(suite, key, iv, 0, Abi.TlsApplicationData, new byte[Abi.TlsPlaintextMax]);
        Assert.Equal(Abi.TlsPlaintextMax, Answer(longest));
        Assert.Equal(-Abi.AlertBadRecordMac, Answer([Abi.TlsApplicationData, 3, 3, 0, (byte)(overhead - 1), .. new byte[overhead - 1]]));
        Assert.Equal(-Abi.AlertBadRecordMac, Answer([Abi.TlsApplicationData, 3, 3, 0, (byte)overhead, .. new byte[overhead]]));   // (opened: a bad tag)

        Tls13RecordKey limited = Key(suite, key, iv);
        limited.Limit = 49;
        Assert.Equal(-Abi.AlertRecordOverflow, Open(ref limited, record).Answer);
        Assert.Equal(0UL, limited.Sequence);
        limited.Limit = 50;
        Assert.Equal(50, Open(ref limited, record).Answer);

        Tls13RecordKey wrapping = Key(suite, key, iv);
        wrapping.Sequence = ulong.MaxValue;
        Assert.Equal(-Abi.AlertInternalError, Open(ref wrapping, record).Answer);
        Assert.Equal(ulong.MaxValue, wrapping.Sequence);
        Tls13RecordKey none = default;
        Assert.Equal(-Abi.AlertInternalError, Open(ref none, record).Answer);

        long Answer(byte[] r)
        {
            Tls13RecordKey reader = Key(suite, key, iv);
            long n = Open(ref reader, r).Answer;
            Assert.Equal(n >= 0 ? 1UL : 0UL, reader.Sequence);
            return n;
        }
    }

    /// <summary>
    /// The sealer's refusals, nothing written for each: content type 0 and 256; content over the key's limit (lowered
    /// to 100: 101 octets), and over 2^14 though the limit says more; a record one octet past the capacity (and one
    /// that fits exactly, sealed); a key no suite made - with its zero limit, and with a limit set, its suite's own
    /// refusal. And each AEAD's last record (6.1: sequence numbers do not wrap;
    /// RFC 9325 4.4's 2^24.5 records under one AES-GCM key, which TLS 1.2 cannot replace without renegotiation): the
    /// record before the last seals, the last's number answers -2 and leaves the key as it was.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC9325-4.4-6", "RFC9325-4.4-4#1", "RFC5246-6.2.1-p7")]
    public void RefusesWhatItCannotSeal(int suite)
    {
        Platform.RequireLinuxX64();
        (int keyLength, int ivLength, bool gcm, _) = Shape(suite);
        byte[] key = new byte[keyLength], iv = new byte[ivLength];
        new Random(suite + 4).NextBytes(key);
        Tls13RecordKey sealer = Key(suite, key, iv);
        int overhead = 5 + (gcm ? 8 : 0) + 16;
        Assert.Equal(-1, Refused(0, 10, null));
        Assert.Equal(-1, Refused(256, 10, null));
        sealer.Limit = 100;
        Assert.Equal(-1, Refused(Abi.TlsApplicationData, 101, null));
        Assert.Equal(100 + overhead, Seal(ref sealer, Abi.TlsApplicationData, new byte[100]).Answer);
        sealer.Limit = Abi.TlsPlaintextMax + 1;
        Assert.Equal(-1, Refused(Abi.TlsApplicationData, Abi.TlsPlaintextMax + 1, null));
        Assert.Equal(-1, Refused(Abi.TlsApplicationData, 10, 10 + overhead - 1));
        Assert.Equal(10 + overhead, Seal(ref sealer, Abi.TlsApplicationData, new byte[10], 10 + overhead).Answer);
        Tls13RecordKey none = default;
        Assert.Equal(-1, Seal(ref none, Abi.TlsApplicationData, new byte[10]).Answer);
        none.Limit = (uint)Abi.TlsPlaintextMax;         // (the zero limit's refusal out of the way: the suite's own)
        Assert.Equal(-1, Seal(ref none, Abi.TlsApplicationData, new byte[10]).Answer);

        ulong last = gcm ? (ulong)Abi.TlsGcmRecords : ulong.MaxValue;
        sealer.Sequence = last - 1;
        byte[] content = [1, 2, 3];
        (long answer, byte[]? record, _) = Seal(ref sealer, Abi.TlsApplicationData, content);
        Assert.Equal(3 + overhead, answer);
        Assert.True(ModelSeal(suite, key, iv, last - 1, Abi.TlsApplicationData, content).AsSpan().SequenceEqual(record));
        Assert.Equal(last, sealer.Sequence);
        (answer, _, byte[] output) = Seal(ref sealer, Abi.TlsApplicationData, content);
        Assert.Equal(-2, answer);
        Assert.True(output.AsSpan().IndexOfAnyExcept((byte)0) < 0);
        Assert.Equal(last, sealer.Sequence);

        long Refused(int type, int length, int? room)
        {
            ulong before = sealer.Sequence;
            (long n, _, byte[] written) = Seal(ref sealer, type, new byte[length], room);
            Assert.True(written.AsSpan().IndexOfAnyExcept((byte)0) < 0, "a refused record wrote");
            Assert.Equal(before, sealer.Sequence);
            return n;
        }
    }

    /// <summary>
    /// httpasm_tls12_record_length frames a TLS 1.2 record whatever its type: nothing until the header is whole (0),
    /// then nothing until the fragment is (0), then the record's length - a record of exactly 2^14 + 2048 octets of
    /// fragment framed, one more refused record_overflow at its header (RFC 5246 6.2.3) - and the octets after a record
    /// are not its. Four octets of a header are no verdict whatever the octets after them would say (0, not
    /// record_overflow), and nothing past them is read: at a guard page's edge a fifth octet's read would fault.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-6.2.3-p5")]
    public void FramesTls12Records()
    {
        Platform.RequireLinuxX64();
        foreach (byte type in new byte[] { 20, 21, 22, 23, 24, 0, 255 })
        {
            byte[] input = new byte[5 + Abi.Tls12CiphertextMax + 3];
            input[0] = type;
            BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(3), Abi.Tls12CiphertextMax);
            for (int have = 0; have < 5; have++)
            {
                Assert.Equal(0, Length(input, have));
            }

            Assert.Equal(0, Length(input, 5 + Abi.Tls12CiphertextMax - 1));
            Assert.Equal(5 + Abi.Tls12CiphertextMax, Length(input, 5 + Abi.Tls12CiphertextMax));
            Assert.Equal(5 + Abi.Tls12CiphertextMax, Length(input, input.Length));
            BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(3), Abi.Tls12CiphertextMax + 1);
            Assert.Equal(-Abi.AlertRecordOverflow, Length(input, 5));
            // a header not whole yet is no verdict, whatever its octets past the ones given would say: four octets
            // of an overflowing record's header answer 0, and read nothing past themselves - at a guard page's
            // edge a fifth octet's read faults
            Assert.Equal(0, Length(input, 4));
            using (var guard = new GuardedBuffer())
            {
                Assert.Equal(0, Native.Tls12RecordLength(guard.AtPageEnd(input.AsSpan(0, 4)), 4));
            }

            BinaryPrimitives.WriteUInt16BigEndian(input.AsSpan(3), 0);
            Assert.Equal(5, Length(input, 9));
        }

        static long Length(byte[] input, int have)
        {
            fixed (byte* i = input)
            {
                return Native.Tls12RecordLength(i, (nuint)have);
            }
        }
    }

    /// <summary>
    /// Finished's verify_data (RFC 5246 7.4.9) over random master secrets and transcript hashes, both labels and both
    /// hashes, against the C# PRF: 12 octets - and nothing past them written (the 13th octet of the output stays) - of
    /// PRF(master_secret, "client finished" or "server finished", the hash), the PRF's hash the transcript's (7.4.9's
    /// "the Hash MUST be the Hash used as the basis for the PRF").
    /// </summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    [Requirement("RFC5246-7.4.9-p9#1", "RFC5246-7.4.9-p10#2", "RFC5246-7.4.9-p4")]
    public void WritesFinishedsVerifyData(string hash)
    {
        Platform.RequireLinuxX64();
        var random = new Random(hash.Length * 7 + hash[^1]);
        int hashLength = hash == "SHA-256" ? 32 : 48;
        for (int i = 0; i < 50; i++)
        {
            byte[] master = new byte[48], transcript = new byte[hashLength];
            random.NextBytes(master);
            random.NextBytes(transcript);
            foreach ((int server, string label) in new[] { (0, "client finished"), (1, "server finished"), (-7, "server finished") })
            {
                byte[] output = new byte[13];
                output[12] = 0xA5;
                fixed (byte* m = master, t = transcript, o = output)
                {
                    Assert.Equal(0, Native.Tls12Finished(HashCode(hash), m, server, t, o));
                }

                byte[] expected = Tls12PrfTests.ModelPrf(hash, master, [.. System.Text.Encoding.ASCII.GetBytes(label), .. transcript], 12);
                Assert.True(expected.AsSpan().SequenceEqual(output.AsSpan(0, 12)), $"{hash} {label} {i}");
                Assert.Equal(0xA5, output[12]);
            }
        }
    }

    /// <summary>
    /// The extended master secret over random pre-master secrets (1 to 133 octets: X25519's 32 to P-521's 66, and more)
    /// and session hashes, against the C# PRF: 48 octets of PRF(pre_master_secret, "extended master secret",
    /// session_hash) and nothing past them; written over its own pre-master secret (RFC 7627 4's output may replace its
    /// input) the same.
    /// </summary>
    /// <param name="hash">"SHA-256" or "SHA-384".</param>
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    [Requirement("RFC7627-4-p8")]
    public void DerivesTheExtendedMasterSecret(string hash)
    {
        Platform.RequireLinuxX64();
        var random = new Random(hash.Length * 11 + hash[^1]);
        int hashLength = hash == "SHA-256" ? 32 : 48;
        for (int i = 0; i < 60; i++)
        {
            byte[] preMaster = new byte[random.Next(1, 134)], sessionHash = new byte[hashLength];
            random.NextBytes(preMaster);
            random.NextBytes(sessionHash);
            byte[] expected = Tls12PrfTests.ModelPrf(hash, preMaster, [.. "extended master secret"u8.ToArray(), .. sessionHash], 48);
            byte[] output = new byte[49];
            output[48] = 0x5A;
            fixed (byte* p = preMaster, s = sessionHash, o = output)
            {
                Assert.Equal(0, Native.Tls12MasterSecret(HashCode(hash), p, (nuint)preMaster.Length, s, o));
            }

            Assert.True(expected.AsSpan().SequenceEqual(output.AsSpan(0, 48)), $"{hash} {i}");
            Assert.Equal(0x5A, output[48]);
            if (preMaster.Length >= 48)
            {
                fixed (byte* p = preMaster, s = sessionHash)
                {
                    Assert.Equal(0, Native.Tls12MasterSecret(HashCode(hash), p, (nuint)preMaster.Length, s, p));
                }

                Assert.True(expected.AsSpan().SequenceEqual(preMaster.AsSpan(0, 48)), $"{hash} {i}: in place");
            }
        }
    }

    /// <summary>
    /// What the key schedule refuses, nothing written: a hash other than SHA-256 and SHA-384 (SHA-1, SHA-224, SHA-512,
    /// 0) for the master secret and Finished; a suite the engine does not speak for the record keys and a record key -
    /// TLS 1.3's three, a CBC suite, 0 - both keys then all zeros, which seal and open refuse.
    /// </summary>
    [Fact]
    public void RefusesWhatItDoesNotSpeak()
    {
        Platform.RequireLinuxX64();
        byte[] secret = new byte[48], hash = new byte[64], output = new byte[48];
        output.AsSpan().Fill(0xA5);
        foreach (int other in new[] { 0, 1, Abi.HashSha224, 5, Abi.HashSha512_256 })
        {
            fixed (byte* s = secret, h = hash, o = output)
            {
                Assert.Equal(-1, Native.Tls12MasterSecret(other, s, 48, h, o));
                Assert.Equal(-1, Native.Tls12Finished(other, s, 1, h, o));
            }

            Assert.True(output.AsSpan().IndexOfAnyExcept((byte)0xA5) < 0, $"hash {other} wrote");
        }

        byte[] random = new byte[32], key = new byte[32], iv = new byte[12];
        foreach (int other in new[] { Abi.TlsAes128GcmSha256, Abi.TlsAes256GcmSha384, Abi.TlsChaCha20Poly1305Sha256, 0xC023, 0xC02A, 0 })
        {
            Tls13RecordKey client, server, single;
            new Span<byte>(&client, sizeof(Tls13RecordKey)).Fill(0xA5);
            new Span<byte>(&server, sizeof(Tls13RecordKey)).Fill(0xA5);
            new Span<byte>(&single, sizeof(Tls13RecordKey)).Fill(0xA5);
            fixed (byte* m = secret, r = random, k = key, v = iv)
            {
                Assert.Equal(-1, Native.Tls12RecordKeys(other, m, r, r, &client, &server));
                Assert.Equal(-1, Native.Tls12RecordKeyInit(&single, other, k, v));
            }

            Assert.True(new Span<byte>(&client, sizeof(Tls13RecordKey)).IndexOfAnyExcept((byte)0) < 0, $"suite 0x{other:X4}: the client's key");
            Assert.True(new Span<byte>(&server, sizeof(Tls13RecordKey)).IndexOfAnyExcept((byte)0) < 0, $"suite 0x{other:X4}: the server's key");
            Assert.True(new Span<byte>(&single, sizeof(Tls13RecordKey)).IndexOfAnyExcept((byte)0) < 0, $"suite 0x{other:X4}: init's key");
        }
    }

    /// <summary>
    /// (Explicit) Writes tests/fuzz/seeds/tls12_record's inputs into HTTPASM_TLS12_SEEDS (the folder): for each suite, a
    /// record that verifies - sealed by the C# model under the fuzzer's client key (tests/fuzz/tls12_record.c: the
    /// master secret's octets 0x00..0x2F, the client random's 0x40..0x5F, the server random's 0x60..0x7F) at sequence 0
    /// - as application data, a handshake message and an alert; the longest plaintext (2^14) under an AES-GCM suite and
    /// a ChaCha20-Poly1305 one; a record over a lowered limit; a sequence number at AES-GCM's last record and at
    /// ChaCha20-Poly1305's; a framing of 2^14 + 2048 octets. Each input's header is the fuzzer's: the suite (its top bit
    /// set: the sequence number below 2^16), the sequence number, the type, the limit, the octet a forgery changes.
    /// Nothing random: writing the seeds again changes no committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_TLS12_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_TLS12_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_TLS12_SEEDS: the seeds' folder (tests/fuzz/seeds/tls12_record)");
        Directory.CreateDirectory(folder);
        byte[] master = [.. Enumerable.Range(0, 48).Select(i => (byte)i)];
        byte[] clientRandom = [.. Enumerable.Range(0x40, 32).Select(i => (byte)i)];
        byte[] serverRandom = [.. Enumerable.Range(0x60, 32).Select(i => (byte)i)];
        int[] suites = [.. Suites.Select(row => (int)row.Data)];

        // the client's write key and IV, the C# model's key block (RFC 5246 6.3: client_write_key first)
        (byte[] Key, byte[] Iv) ClientKey(int suite)
        {
            (int keyLength, int ivLength, _, string prf) = Shape(suite);
            byte[] block = Tls12PrfTests.ModelPrf(prf, master, [.. "key expansion"u8.ToArray(), .. serverRandom, .. clientRandom], 2 * (keyLength + ivLength));
            return (block[..keyLength], block[(2 * keyLength)..(2 * keyLength + ivLength)]);
        }

        void Seed(string name, int suiteIndex, bool nearZero, ulong sequence, int type, int limit, int forge, byte[] rest)
        {
            byte[] header = new byte[12];
            header[0] = (byte)(suiteIndex | (nearZero ? 0x80 : 0));
            BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(1), sequence);
            header[9] = (byte)type;
            header[10] = (byte)limit;
            header[11] = (byte)forge;
            File.WriteAllBytes(Path.Combine(folder, name + ".bin"), [.. header, .. rest]);
        }

        for (int s = 0; s < suites.Length; s++)
        {
            (byte[] key, byte[] iv) = ClientKey(suites[s]);
            // the fuzzer's key is the library's, from the same octets: a seed's record must open under it, or the
            // mutations would start from records that never verify
            Tls13RecordKey library, unused;
            fixed (byte* m = master, c = clientRandom, r = serverRandom)
            {
                Assert.Equal(0, Native.Tls12RecordKeys(suites[s], m, c, r, &library, &unused));
            }

            Assert.Equal(1, Open(ref library, ModelSeal(suites[s], key, iv, 0, Abi.TlsAlert, [1])).Answer);
            Seed($"suite{s}-data", s, true, 0, Abi.TlsApplicationData, 0, 3,
                ModelSeal(suites[s], key, iv, 0, Abi.TlsApplicationData, "GET / HTTP/1.1\r\nHost: example\r\n\r\n"u8.ToArray()));
            Seed($"suite{s}-finished", s, true, 0, Abi.TlsHandshake, 0, 0,
                ModelSeal(suites[s], key, iv, 0, Abi.TlsHandshake, [20, 0, 0, 12, .. new byte[12]]));
            Seed($"suite{s}-alert", s, true, 0, Abi.TlsAlert, 0, 40, ModelSeal(suites[s], key, iv, 0, Abi.TlsAlert, [1, 0]));
        }

        (byte[] gcmKey, byte[] gcmIv) = ClientKey(suites[0]);
        Seed("gcm-longest", 0, true, 0, Abi.TlsApplicationData, 0, 200,
            ModelSeal(suites[0], gcmKey, gcmIv, 0, Abi.TlsApplicationData, new byte[Abi.TlsPlaintextMax]));
        (byte[] chachaKey, byte[] chachaIv) = ClientKey(suites[4]);
        Seed("chacha-longest", 4, true, 0, Abi.TlsApplicationData, 0, 9,
            ModelSeal(suites[4], chachaKey, chachaIv, 0, Abi.TlsApplicationData, new byte[Abi.TlsPlaintextMax]));
        Seed("limited", 1, true, 0, Abi.TlsApplicationData, 0x80 | 3, 7, new byte[400]);
        Seed("gcm-last", 2, false, (ulong)Abi.TlsGcmRecords - 1, Abi.TlsApplicationData, 0, 5, new byte[30]);
        Seed("chacha-last", 5, false, ulong.MaxValue - 1, Abi.TlsApplicationData, 0, 5, new byte[30]);
        byte[] framed = new byte[5 + Abi.Tls12CiphertextMax];
        framed[0] = Abi.TlsApplicationData;
        framed[1] = framed[2] = 3;
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(3), Abi.Tls12CiphertextMax);
        Seed("framed-longest", 3, true, 0, Abi.TlsApplicationData, 0, 1, framed);
    }

    /// <summary>
    /// A record key's layout as the engine reads it: the suite's code, the limit 2^14 (RFC 5246 6.2.1: TLS 1.2 counts the
    /// plaintext, where TLS 1.3's key counts TLSInnerPlaintext's 2^14 + 1), the sequence 0, AES-GCM's 4-octet salt with
    /// the rest of the IV zero - the IV handed over in a 12-octet buffer whose octets past the salt are set, of which
    /// the key takes the salt's four alone - ChaCha20-Poly1305's 12-octet IV, and its raw key at the AEAD's start.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    public void LaysTheKeyOutAsTheEngineReadsIt(int suite)
    {
        Platform.RequireLinuxX64();
        (int keyLength, int ivLength, bool gcm, _) = Shape(suite);
        byte[] key = new byte[keyLength], iv = new byte[12];
        var random = new Random(suite + 5);
        random.NextBytes(key);
        random.NextBytes(iv);
        // the IV handed over in a 12-octet buffer whatever the suite, its octets past AES-GCM's 4-octet salt set: a
        // key that took 12 octets of an AES-GCM IV (the write_iv's room is the salt's alone) would show them
        iv.AsSpan(4).Fill(0xA5);
        Tls13RecordKey made = Key(suite, key, iv);
        Assert.Equal((uint)suite, made.Suite);
        Assert.Equal((uint)Abi.TlsPlaintextMax, made.Limit);
        Assert.Equal(0UL, made.Sequence);
        byte[] madeIv = new ReadOnlySpan<byte>(made.Iv, 12).ToArray();
        Assert.Equal(gcm ? [.. iv[..4], .. new byte[8]] : iv, madeIv);
        if (!gcm)
        {
            Assert.Equal(key, new ReadOnlySpan<byte>(&made.Aead, 32).ToArray());
        }
    }
}
