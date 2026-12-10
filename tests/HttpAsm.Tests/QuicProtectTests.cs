using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// QUIC's packet protection through the C ABI (M4 step 2: httpasm_quic_initial_secrets,
/// _key_init, _key_update, _hp_mask(s), _seal, _unprotect, _open, _retry_tag/_verify,
/// _reset_token(_equal), _token_seal/_open; M4 step 10: _seals, a burst at a time against the
/// single form): RFC 9001's and RFC 9369's Appendix A read from the
/// pinned XML (the keys, the client's and the server's Initial packets byte for byte both ways,
/// the Retry, the ChaCha20-Poly1305 short header packet and its key update's secret); a C#
/// model built on .NET's HKDF, AES, AesGcm and ChaCha20Poly1305 for random packets of every
/// header form, packet-number length and suite; every octet of a protected packet altered; the
/// AEAD limits' counts; the tokens' rules. tests/run-linux.sh runs the suite at every CPU tier,
/// so the header protection's versions (AES-NI's eight lanes, v1's bitsliced cipher) each answer.
/// </summary>
public sealed unsafe class QuicProtectTests
{
    /// <summary>TLS_AES_128_GCM_SHA256.</summary>
    internal const int Aes128 = 0x1301;

    /// <summary>TLS_AES_256_GCM_SHA384.</summary>
    internal const int Aes256 = 0x1302;

    /// <summary>TLS_CHACHA20_POLY1305_SHA256.</summary>
    internal const int ChaCha = 0x1303;

    /// <summary>QUIC version 2's number (RFC 9369 3.1).</summary>
    private const uint V2 = 0x6b3343cf;

    /// <summary>The documents' versions: RFC 9001 is version 1's, RFC 9369 version 2's.</summary>
    /// <returns>(RFC, version) pairs.</returns>
    public static TheoryData<int, uint> Versions() => new() { { 9001, 1 }, { 9369, V2 } };

    /// <summary>The three suites.</summary>
    /// <returns>Each suite's code.</returns>
    public static TheoryData<int> Suites() => [Aes128, Aes256, ChaCha];

    /// <summary>
    /// The ABI: httpasm_quic_key registered as struct id 83 (1,568 octets, the C# mirror's
    /// size). The table's end is QuicFrameTests.StructuresMatchTheLibrary's to check since M4
    /// step 4a added ids 84 to 86.
    /// </summary>
    [Fact]
    public void StructureMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(1568u, Native.StructSize(83));
        Assert.Equal((uint)sizeof(QuicKey), Native.StructSize(83));
    }

    /// <summary>
    /// Appendix A.1's keys: the Initial secrets from the client's DCID 0x8394c8f03e515708 under
    /// the version's salt, and each side's key, IV and header protection key from them under
    /// the version's labels (RFC9001-5.2-8: TLS 1.3's HKDF-Expand-Label for Initial packets;
    /// RFC9369-3-1: version 2 is version 1 with its own constants).
    /// </summary>
    /// <param name="rfc">9001 or 9369.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    [Requirement("RFC9001-5.2-8")]
    [Requirement("RFC9369-3-1")]
    public void DerivesTheInitialKeys(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        List<string> keys = QuicVectors.Artworks(rfc, "keys");
        Dictionary<string, byte[]> client = QuicVectors.Assignments(keys[1]);
        Dictionary<string, byte[]> server = QuicVectors.Assignments(keys[2]);
        (byte[] clientSecret, byte[] serverSecret) = InitialSecrets(version, Dcid);
        Assert.Equal(Hex(client["client_initial_secret"]), Hex(clientSecret));
        Assert.Equal(Hex(server["server_initial_secret"]), Hex(serverSecret));
        foreach ((byte[] secret, Dictionary<string, byte[]> expected) in new[] { (clientSecret, client), (serverSecret, server) })
        {
            QuicKey k = NewKey(version, Aes128, secret);
            Assert.Equal(Hex(expected["key"]), Hex(new ReadOnlySpan<byte>(k.Aead.Aes.RoundKeys, 16)));
            Assert.Equal(Hex(expected["iv"]), Hex(new ReadOnlySpan<byte>(k.Iv, 12)));
            Assert.Equal(Hex(expected["hp"]), Hex(new ReadOnlySpan<byte>(k.Hp.RoundKeys, 16)));
            Assert.Equal(((uint)Aes128, version, 0UL, 0UL), (k.Suite, k.Version, k.Sealed, k.Forged));
        }
    }

    /// <summary>
    /// Appendix A.2: the client's Initial packet - the CRYPTO frame padded to 1,162 octets under
    /// the header with packet number 2 - sealed byte for byte into the published packet, and that
    /// packet unprotected (packet number 2, from none received) and opened back to the payload.
    /// </summary>
    /// <param name="rfc">9001 or 9369.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    [Requirement("RFC9369-3-1")]
    public void ProtectsTheClientInitial(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        List<string> a2 = QuicVectors.Artworks(rfc, "sample-client-initial");
        byte[] payload = new byte[1162];
        QuicVectors.Hex(a2[0]).CopyTo(payload, 0);             // the CRYPTO frame, then PADDING (zeros)
        byte[] header = QuicVectors.Hex(a2[1]);
        Dictionary<string, byte[]> steps = QuicVectors.Assignments(a2[2]);
        byte[] expected = QuicVectors.Hex(a2[3]);
        (byte[] clientSecret, _) = InitialSecrets(version, Dcid);
        RoundTrip(version, Aes128, clientSecret, header, payload, pn: 2, expected, steps["sample"], steps["mask"]);
    }

    /// <summary>
    /// Appendix A.3: the server's Initial packet (an ACK and a CRYPTO frame, no padding, a
    /// two-octet packet number 1) sealed byte for byte and opened back.
    /// </summary>
    /// <param name="rfc">9001 or 9369.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void ProtectsTheServerInitial(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        List<string> a3 = QuicVectors.Artworks(rfc, "server-initial");
        byte[] payload = QuicVectors.Hex(a3[0]);
        byte[] header = QuicVectors.Hex(a3[1]);
        Dictionary<string, byte[]> steps = QuicVectors.Assignments(a3[2]);
        byte[] expected = QuicVectors.Hex(a3[3]);
        (_, byte[] serverSecret) = InitialSecrets(version, Dcid);
        RoundTrip(version, Aes128, serverSecret, header, payload, pn: 1, expected, steps["sample"], steps["mask"]);
    }

    /// <summary>
    /// Appendix A.5: the ChaCha20-Poly1305 short header packet - the key, IV and header
    /// protection key from the given secret, the PING packet number 654360564 in three octets
    /// sealed into the 21-octet published packet, unprotected after 654360563 and opened back to
    /// its one-octet payload - and the key update's secret, "ku" (version 2's "quicv2 ku").
    /// </summary>
    /// <param name="rfc">9001 or 9369.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void ProtectsTheChaCha20ShortHeaderPacket(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        List<string> a5 = QuicVectors.Artworks(rfc, "chacha20-poly1305-short-header-packet");
        Dictionary<string, byte[]> keys = QuicVectors.Assignments(a5[0]);
        Dictionary<string, byte[]> packet = QuicVectors.Assignments(a5[1]);
        Dictionary<string, byte[]> masking = QuicVectors.Assignments(a5[2]);
        byte[] expected = QuicVectors.Assignments(a5[3])["packet"];
        Assert.Contains("654360564", a5[1]);

        QuicKey k = NewKey(version, ChaCha, keys["secret"]);
        Assert.Equal(Hex(keys["key"]), Hex(new ReadOnlySpan<byte>(k.Aead.Aes.RoundKeys, 32)));
        Assert.Equal(Hex(keys["iv"]), Hex(new ReadOnlySpan<byte>(k.Iv, 12)));
        Assert.Equal(Hex(keys["hp"]), Hex(new ReadOnlySpan<byte>(k.Hp.RoundKeys, 32)));

        RoundTrip(version, ChaCha, keys["secret"], packet["unprotected header"], packet["payload plaintext"], pn: 654360564, expected,
            masking["sample"], masking["mask"], largest: 654360563);

        // The key update's secret: HKDF-Expand-Label(secret, "quic ku" / "quicv2 ku", "", 32)
        QuicKey next;
        byte[] nextSecret = new byte[32];
        fixed (byte* s = keys["secret"], n = nextSecret)
        {
            Assert.Equal(0, Native.QuicKeyUpdate(&k, s, n, &next));
        }

        Assert.Equal(Hex(keys["ku"]), Hex(nextSecret));
    }

    /// <summary>
    /// Appendix A.4: the Retry packet's tag verifies for the client's DCID, is the one
    /// httpasm_quic_retry_tag computes over the rest, and fails for another DCID, another version
    /// and any single bit flipped anywhere in the packet.
    /// </summary>
    /// <param name="rfc">9001 or 9369.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void VerifiesTheRetry(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        byte[] retry = QuicVectors.Hex(QuicVectors.Artworks(rfc, "retry")[0]);
        Assert.Equal(0, RetryVerify(version, Dcid, retry));
        byte[] tag = new byte[16];
        fixed (byte* o = Dcid, r = retry, t = tag)
        {
            Assert.Equal(0, Native.QuicRetryTag(version, o, (nuint)Dcid.Length, r, (nuint)(retry.Length - 16), t));
        }

        Assert.Equal(Hex(retry.AsSpan(retry.Length - 16)), Hex(tag));
        Assert.Equal(-1, RetryVerify(version == 1 ? V2 : 1, Dcid, retry));
        byte[] other = (byte[])Dcid.Clone();
        other[0] ^= 1;
        Assert.Equal(-1, RetryVerify(version, other, retry));
        for (int bit = 0; bit < retry.Length * 8; bit += 3)
        {
            byte[] altered = (byte[])retry.Clone();
            altered[bit / 8] ^= (byte)(1 << (bit % 8));
            Assert.Equal(-1, RetryVerify(version, Dcid, altered));
        }
    }

    /// <summary>
    /// Random packets under every suite and both versions - long and short headers, packet
    /// numbers of 1 to 4 octets, payloads from the fewest a sample allows to a full datagram's -
    /// sealed by the library and by the C# model (.NET's AEADs and AES, a C# ChaCha20 block, the
    /// header protection of RFC 9001 5.4.1) octet for octet, then unprotected and opened back.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    public void SealsAsTheModelDoes(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(suite);
        foreach (uint version in new[] { 1u, V2 })
        {
            for (int i = 0; i < 300; i++)
            {
                byte[] secret = RandomBytes(random, suite == Aes256 ? 48 : 32);
                int pnLength = random.Next(1, 5);
                bool longHeader = random.Next(2) == 0;
                int headerBefore = longHeader ? random.Next(7, 60) : random.Next(1, 22);
                byte[] header = RandomBytes(random, headerBefore + pnLength);
                header[0] = (byte)((longHeader ? 0xC0 : 0x40) | (header[0] & 0x3C) | (pnLength - 1));
                ulong pn = (ulong)random.NextInt64(1L << (8 * pnLength - 1)) + (ulong)random.NextInt64(1L << 30);
                PutPn(header, headerBefore, pnLength, pn);
                byte[] payload = RandomBytes(random, Math.Max(4 - pnLength, random.Next(0, 1400)));
                byte[] modelPacket = ModelSeal(version, suite, secret, header, payload, pn);
                RoundTrip(version, suite, secret, header, payload, pn, modelPacket, null, null, largest: (long)pn - 1 - random.Next(0, 3));
            }
        }
    }

    /// <summary>
    /// The burst form equals the single form: masks of every count from 0 to 20 samples, and 24,
    /// 25, 40, 64 and 65, at assorted strides, every suite, each equal to its own
    /// httpasm_quic_hp_mask and to the model's AES-ECB or ChaCha20 mask. The counts cross every
    /// edge the versions have: AES-NI's passes of eight and each lane of a last pass (1 to 7
    /// left); ChaCha20's vertical steps of four (SSE) and eight (AVX2), each partial step of three
    /// or more, and the one or two left for the horizontal pair after a step or alone.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    public void MasksBurstsAsOneAtATime(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(54 + suite);
        byte[] secret = RandomBytes(random, suite == Aes256 ? 48 : 32);
        QuicKey k = NewKey(1, suite, secret);
        (_, _, byte[] hp) = ModelKeys(1, suite, secret);
        foreach (int count in Enumerable.Range(0, 21).Concat([24, 25, 40, 64, 65]))
        {
            foreach (int stride in new[] { 16, 17, 21, 1200, 1252 })
            {
                byte[] samples = RandomBytes(random, Math.Max(1, (count - 1) * stride + 16));
                byte[] masks = new byte[count * 5 + 1];
                masks[^1] = 0x5A;                                // the octet after the last mask
                fixed (byte* s = samples, m = masks)
                {
                    Native.QuicHpMasks(&k, s, (nuint)stride, (nuint)count, m);
                }

                Assert.Equal(0x5A, masks[^1]);
                for (int i = 0; i < count; i++)
                {
                    byte[] sample = samples.AsSpan(i * stride, 16).ToArray();
                    byte[] one = new byte[5];
                    fixed (byte* s = sample, m = one)
                    {
                        Native.QuicHpMask(&k, s, m);
                    }

                    Assert.Equal(Hex(ModelMask(suite, hp, sample)), Hex(one));
                    Assert.Equal(Hex(one), Hex(masks.AsSpan(i * 5, 5)));
                }
            }
        }
    }

    /// <summary>
    /// (M4 step 10) The ABI: httpasm_quic_seal_item registered as struct id 96 (24 octets, the C# mirror's size); M4
    /// step 11's id follows it (97: XdpFrameTests.ViewMatchesTheLibrary, which checks that 98 answers 0).
    /// </summary>
    [Fact]
    public void SealItemMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(24u, Native.StructSize(96));
        Assert.Equal((uint)sizeof(QuicSealItem), Native.StructSize(96));
        Assert.NotEqual(0u, Native.StructSize(97));
    }

    /// <summary>
    /// (M4 step 10) The burst form of sealing equals the single form: httpasm_quic_seals over bursts of every count from
    /// 0 to 20 and of 63, 64, 65 and 130 (each side of a masks pass of 64, and two passes and a part), every suite, both
    /// versions - packets of either header form, numbers of 1 to 4 octets, payloads from the fewest a sample allows to a
    /// full datagram's, at uneven places in one buffer with random octets between them - leaves every octet as
    /// httpasm_quic_seal leaves it one packet at a time (so as the model does: <see cref="SealsAsTheModelDoes"/>), the
    /// octets between the packets as they were, and the key's sealed count as many packets on.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    public void SealsBurstsAsOneAtATime(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(910 + suite);
        foreach (uint version in new[] { 1u, V2 })
        {
            byte[] secret = RandomBytes(random, suite == Aes256 ? 48 : 32);
            foreach (int count in Enumerable.Range(0, 21).Concat([63, 64, 65, 130]))
            {
                var layout = new List<(int Offset, int Header, int Payload, ulong Pn)>();
                int at = random.Next(0, 9);
                byte[] buffer = new byte[count * (60 + 4 + 1400 + 16 + 9) + 16];
                random.NextBytes(buffer);
                for (int i = 0; i < count; i++)
                {
                    int pnLength = random.Next(1, 5);
                    bool longHeader = random.Next(4) == 0;
                    int before = longHeader ? random.Next(7, 60) : random.Next(1, 22);
                    int payload = Math.Max(4 - pnLength, random.Next(0, 1400));
                    ulong pn = (ulong)random.NextInt64(1L << 40);
                    buffer[at] = (byte)((longHeader ? 0xC0 : 0x40) | (buffer[at] & 0x3C) | (pnLength - 1));
                    PutPn(buffer, at + before, pnLength, pn);
                    layout.Add((at, before + pnLength, payload, pn));
                    at += before + pnLength + payload + 16 + random.Next(0, 9);
                }

                byte[] single = (byte[])buffer.Clone();
                QuicKey one = NewKey(version, suite, secret);
                QuicKey burst = NewKey(version, suite, secret);
                var items = new QuicSealItem[Math.Max(count, 1)];
                fixed (byte* s = single, b = buffer)
                fixed (QuicSealItem* it = items)
                {
                    for (int i = 0; i < count; i++)
                    {
                        (int offset, int header, int payload, ulong pn) = layout[i];
                        Assert.Equal(header + payload + 16, Native.QuicSeal(&one, s + offset, (nuint)header, (nuint)payload, pn));
                        it[i] = new QuicSealItem { Packet = b + offset, HeaderLength = (uint)header, PayloadLength = (uint)payload, Pn = pn };
                    }

                    Assert.Equal(0, Native.QuicSeals(&burst, it, (nuint)count));
                }

                Assert.Equal(Hex(single), Hex(buffer));
                Assert.Equal((ulong)count, burst.Sealed);
                Assert.Equal(one.Sealed, burst.Sealed);
            }
        }
    }

    /// <summary>
    /// (M4 step 10) A burst with one item that httpasm_quic_seal would refuse - its header too short for its first
    /// octet and number, or its number's and payload's octets under 4 (no sample) - is refused whole with -1, wherever
    /// the item stands in it: no packet changed, the key's count as it was. (A caller's records of a burst then never
    /// disagree with what went out sealed.)
    /// </summary>
    [Fact]
    public void RefusesABurstWithAnItemOneSealWouldRefuse()
    {
        Platform.RequireLinuxX64();
        var random = new Random(911);
        foreach (int bad in new[] { 0, 2, 4 })
        {
            foreach (bool noSample in new[] { false, true })
            {
                QuicKey k = NewKey(1, Aes128, new byte[32]);
                byte[] buffer = RandomBytes(random, 5 * 64);
                var items = new QuicSealItem[5];
                fixed (byte* b = buffer)
                fixed (QuicSealItem* it = items)
                {
                    for (int i = 0; i < 5; i++)
                    {
                        b[i * 64] = 0x41;                    // a short header, a 2-octet number
                        it[i] = new QuicSealItem { Packet = b + (i * 64), HeaderLength = 10, PayloadLength = 20, Pn = (ulong)i };
                    }

                    if (noSample)
                    {
                        it[bad].PayloadLength = 1;           // 2 + 1 octets from the number's start: no sample
                    }
                    else
                    {
                        it[bad].HeaderLength = 2;            // the first octet and 1 of the number's 2
                    }

                    byte[] before = buffer.ToArray();
                    Assert.Equal(-1, Native.QuicSeals(&k, it, 5));
                    Assert.Equal(Hex(before), Hex(buffer));
                    Assert.Equal(0UL, k.Sealed);
                }
            }
        }
    }

    /// <summary>
    /// (M4 step 10) AES-GCM's limit holds for a burst as a whole (RFC9001-6.6-4#2): a key 3 packets short of 2^23 seals
    /// no burst of 4 (-2, nothing changed), seals one of 3 to the limit exactly, then refuses even one more; an empty
    /// burst is no packet and passes even then. ChaCha20-Poly1305's limit lies past the number space: it seals on.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#2")]
    public void StopsABurstAtTheConfidentialityLimit()
    {
        Platform.RequireLinuxX64();
        foreach (int suite in new[] { Aes128, Aes256 })
        {
            QuicKey k = NewKey(1, suite, new byte[suite == Aes256 ? 48 : 32]);
            k.Sealed = (1UL << 23) - 3;
            byte[] buffer = new byte[4 * 28];
            var items = new QuicSealItem[4];
            fixed (byte* b = buffer)
            fixed (QuicSealItem* it = items)
            {
                for (int i = 0; i < 4; i++)
                {
                    b[i * 28] = 0x40;
                    it[i] = new QuicSealItem { Packet = b + (i * 28), HeaderLength = 2, PayloadLength = 10, Pn = (ulong)i };
                }

                byte[] before = buffer.ToArray();
                Assert.Equal(-2, Native.QuicSeals(&k, it, 4));
                Assert.Equal(Hex(before), Hex(buffer));
                Assert.Equal((1UL << 23) - 3, k.Sealed);
                Assert.Equal(0, Native.QuicSeals(&k, it, 3));
                Assert.Equal(1UL << 23, k.Sealed);
                Assert.Equal(-2, Native.QuicSeals(&k, it + 3, 1));
                Assert.Equal(0, Native.QuicSeals(&k, it, 0));
                Assert.Equal(1UL << 23, k.Sealed);
            }
        }

        QuicKey c = NewKey(1, ChaCha, new byte[32]);
        c.Sealed = 1UL << 40;
        byte[] chacha = new byte[3 * 28];
        var chachaItems = new QuicSealItem[3];
        fixed (byte* b = chacha)
        fixed (QuicSealItem* it = chachaItems)
        {
            for (int i = 0; i < 3; i++)
            {
                b[i * 28] = 0x40;
                it[i] = new QuicSealItem { Packet = b + (i * 28), HeaderLength = 2, PayloadLength = 10, Pn = (ulong)i };
            }

            Assert.Equal(0, Native.QuicSeals(&c, it, 3));
            Assert.Equal((1UL << 40) + 3, c.Sealed);
        }
    }

    /// <summary>
    /// (M4 step 10e) The length-oblivious pair equals the step-by-step one: random packets of every suite and both versions
    /// - either header form, the number's offset from 1 to 80 (a long header's AAD crossing one to five 16-octet blocks as
    /// the number's length moves), numbers of 1 to 4 octets, payloads from the fewest a sample allows to 1,500 octets with
    /// every length up to 300 and those around each multiple of 256 - sealed, then opened both ways from copies:
    /// httpasm_quic_unprotect_ct and httpasm_quic_open_ct leave the same unmasked header, the same number and its length,
    /// and the same plaintext - at pn_offset + 4 rather than at the header's end - of the same length; the number's length
    /// less one octets after the payload zeros again (the decryption ran over the longest number's region, turning the
    /// zeros the move left there into keystream), the tag's last 13 octets (past that region) and the octets after the
    /// packet (a coalesced datagram's next packet) untouched; no forgery counted.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC9001-9.5-1")]
    public void OpensWithNothingFollowingTheNumbersLength(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(950 + suite);
        IEnumerable<int> payloads = Enumerable.Range(0, 301)
            .Concat(new[] { 256, 512, 768, 1024, 1280 }.SelectMany(m => Enumerable.Range(m - 5, 11)))
            .Concat(Enumerable.Range(0, 40).Select(_ => random.Next(0, 1501)));
        foreach (uint version in new[] { 1u, V2 })
        {
            byte[] secret = RandomBytes(random, suite == Aes256 ? 48 : 32);
            QuicKey sealer = NewKey(version, suite, secret);
            QuicKey reference = NewKey(version, suite, secret);
            QuicKey oblivious = NewKey(version, suite, secret);
            foreach (int wanted in payloads)
            {
                int pnLength = random.Next(1, 5);
                bool longHeader = random.Next(3) == 0;
                int pnOffset = longHeader ? random.Next(7, 81) : random.Next(1, 22);
                int payload = Math.Max(wanted, 4 - pnLength);
                int total = pnOffset + pnLength + payload + 16;
                byte[] packet = RandomBytes(random, total + 16);                 // 16 octets past it: the next packet
                packet[0] = (byte)((longHeader ? 0xC0 : 0x40) | (packet[0] & 0x3C) | (pnLength - 1));
                ulong pn = (ulong)random.NextInt64(1L << 30) + 300;
                PutPn(packet, pnOffset, pnLength, pn);
                fixed (byte* p = packet)
                {
                    sealer.Sealed = 0;
                    Assert.Equal(total, Native.QuicSeal(&sealer, p, (nuint)(pnOffset + pnLength), (nuint)payload, pn));
                }

                byte[] a = (byte[])packet.Clone(), b = (byte[])packet.Clone();
                long largest = (long)pn - 1 - random.Next(0, 3);
                ulong pnA = 0, pnB = 0;
                uint lengthB = 0;
                long hl, plA, plB;
                int ub;
                fixed (byte* pa = a, pb = b)
                {
                    hl = Native.QuicUnprotect(&reference, pa, (nuint)total, (nuint)pnOffset, largest, &pnA);
                    plA = Native.QuicOpen(&reference, pa, (nuint)hl, (nuint)total, pnA);
                    ub = Native.QuicUnprotectCt(&oblivious, pb, (nuint)total, (nuint)pnOffset, largest, &pnB, &lengthB);
                    plB = Native.QuicOpenCt(&oblivious, pb, (nuint)total, (nuint)pnOffset, lengthB, pnB);
                }

                string what = $"suite {suite:x}, v{version:x}, offset {pnOffset}, number {pnLength}, payload {payload}";
                Assert.Equal(pnOffset + pnLength, hl);
                Assert.Equal(payload, plA);
                Assert.True(ub == 0, what);
                Assert.Equal((pn, (uint)pnLength), (pnB, lengthB));
                Assert.True(plB == payload, $"{what}: {plB}");
                Assert.Equal(Hex(a.AsSpan(0, (int)hl)), Hex(b.AsSpan(0, (int)hl)));
                Assert.True(Hex(a.AsSpan((int)hl, payload)) == Hex(b.AsSpan(pnOffset + 4, payload)), what);
                // the s octets after the payload (zeros the counter mode turned into keystream) zeroed again, and the
                // tag's last 13 octets - past the region the move writes - untouched
                Assert.True(b.AsSpan(pnOffset + 4 + payload, total - 13 - (pnOffset + 4 + payload)).ToArray().All(x => x == 0), what);
                Assert.Equal(Hex(packet.AsSpan(total - 13, 13)), Hex(b.AsSpan(total - 13, 13)));
                Assert.Equal(Hex(packet.AsSpan(total)), Hex(b.AsSpan(total)));
                Assert.Equal(0UL, oblivious.Forged);
            }
        }
    }

    /// <summary>
    /// (M4 step 10e) What does not verify is refused, length-oblivious, as httpasm_quic_open refuses it: a packet with one
    /// bit flipped anywhere past its header - payload or tag - or in its protected number-length bits (the receiver then
    /// reads another length: other associated data, another split) opens to -1; the region from pn_offset + 4 to the
    /// packet's last 13 octets is zeros (no unauthenticated plaintext stays), the octets past the packet are untouched, and
    /// the key's forged count grows by one each time.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC9001-9.5-1")]
    public void RefusesWithNothingFollowingTheNumbersLength(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(960 + suite);
        byte[] secret = RandomBytes(random, suite == Aes256 ? 48 : 32);
        QuicKey sealer = NewKey(1, suite, secret);
        QuicKey opener = NewKey(1, suite, secret);
        ulong forged = 0;
        for (int i = 0; i < 400; i++)
        {
            int pnLength = random.Next(1, 5);
            int pnOffset = random.Next(1, 40);
            int payload = Math.Max(random.Next(0, 600), 4 - pnLength);
            int total = pnOffset + pnLength + payload + 16;
            byte[] packet = RandomBytes(random, total + 16);
            packet[0] = (byte)(0x40 | (packet[0] & 0x3C) | (pnLength - 1));
            ulong pn = (ulong)random.NextInt64(1L << 20) + 300;
            PutPn(packet, pnOffset, pnLength, pn);
            fixed (byte* p = packet)
            {
                sealer.Sealed = 0;
                Assert.Equal(total, Native.QuicSeal(&sealer, p, (nuint)(pnOffset + pnLength), (nuint)payload, pn));
            }

            bool headerBit = i % 4 == 0;
            if (headerBit)
            {
                packet[0] ^= (byte)(1 << random.Next(0, 2));                    // the number's length, under its mask
            }
            else
            {
                int at = random.Next(pnOffset + pnLength, total);
                packet[at] ^= (byte)(1 << random.Next(0, 8));
            }

            byte[] after = packet.AsSpan(total).ToArray();
            ulong got = 0;
            uint gotLength = 0;
            long opened;
            fixed (byte* p = packet)
            {
                Assert.Equal(0, Native.QuicUnprotectCt(&opener, p, (nuint)total, (nuint)pnOffset, (long)pn - 1, &got, &gotLength));
                opened = Native.QuicOpenCt(&opener, p, (nuint)total, (nuint)pnOffset, gotLength, got);
            }

            Assert.Equal(-1, opened);
            forged++;
            Assert.Equal(forged, opener.Forged);
            Assert.True(packet.AsSpan(pnOffset + 4, total - 13 - (pnOffset + 4)).ToArray().All(x => x == 0), $"packet {i}");
            Assert.Equal(Hex(after), Hex(packet.AsSpan(total)));
        }
    }

    /// <summary>
    /// (M4 step 10e) The length-oblivious open owes nothing to the stack's leftovers. The move's last blocks go through a
    /// buffer on its frame whose octets past the ciphertext must be zeros - they become the octets after the moved
    /// ciphertext, which the tag's last blocks hash - so a stack left full of 0xA5 by managed recursion right before
    /// httpasm_quic_open_ct, where the open's frames then sit, must open every packet as a clean one does. (Mutation
    /// testing's M10, the buffer's zeroing removed, survived every other test: the stack there held zeros that earlier
    /// calls' wipes left.) Every suite; numbers of 2 to 4 octets, so s is at least 1; payloads of 0 to 80 octets, every
    /// share of the last blocks.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC9001-9.5-1")]
    public void OpensWhateverTheStackHeld(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(980 + suite);
        byte[] secret = RandomBytes(random, suite == Aes256 ? 48 : 32);
        QuicKey sealer = NewKey(1, suite, secret);
        QuicKey opener = NewKey(1, suite, secret);
        const int pnOffset = 9;
        for (int pnLength = 2; pnLength <= 4; pnLength++)
        {
            for (int wanted = 0; wanted <= 80; wanted++)
            {
                int payload = Math.Max(wanted, 4 - pnLength);
                int total = pnOffset + pnLength + payload + 16;
                byte[] packet = RandomBytes(random, total);
                packet[0] = (byte)(0x40 | (packet[0] & 0x3C) | (pnLength - 1));
                ulong pn = (ulong)random.NextInt64(1L << 20) + 300;
                PutPn(packet, pnOffset, pnLength, pn);
                byte[] plain = (byte[])packet.Clone();
                long opened;
                int dirt;
                fixed (byte* p = packet)
                {
                    sealer.Sealed = 0;
                    Assert.Equal(total, Native.QuicSeal(&sealer, p, (nuint)(pnOffset + pnLength), (nuint)payload, pn));
                    ulong got = 0;
                    uint length = 0;
                    Assert.Equal(0, Native.QuicUnprotectCt(&opener, p, (nuint)total, pnOffset, (long)pn - 1, &got, &length));
                    dirt = DirtyTheStack(16);                    // no other call between it and the open
                    opened = Native.QuicOpenCt(&opener, p, (nuint)total, pnOffset, length, got);
                }

                Assert.NotEqual(0, dirt);
                string what = $"suite {suite:x}, number {pnLength}, payload {payload}";
                Assert.True(opened == payload, $"{what}: {opened}");
                Assert.True(Hex(plain.AsSpan(pnOffset + pnLength, payload)) == Hex(packet.AsSpan(pnOffset + 4, payload)), what);
            }
        }
    }

    /// <summary>
    /// Fills a KiB of stack a level, depth + 1 levels deep, with 0xA5 - the leftovers a native call made right after it
    /// finds in its frames - and returns a sum of octets it wrote, so the fills cannot be optimized away.
    /// </summary>
    /// <param name="depth">The levels below this one.</param>
    /// <returns>The sum (never 0).</returns>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static int DirtyTheStack(int depth)
    {
        Span<byte> junk = stackalloc byte[1024];
        junk.Fill(0xA5);
        int sum = junk[depth] + junk[1023 - depth];
        return depth > 0 ? sum + DirtyTheStack(depth - 1) : sum;
    }

    /// <summary>
    /// (M4 step 10e) The length-oblivious open takes ciphertexts at Poly1305's extremes: ChaCha20-Poly1305 packets whose
    /// ciphertext is all zeros or all ones - each plaintext the keystream or its complement, made by httpasm_chacha20 from
    /// counter 1 under the packet's nonce, so the seal writes exactly that - for every count of 16-octet blocks from 0 to
    /// 94 (the verifier's AVX2 pass at v3 from 12 of them), with the number's four lengths in turn. All ones gives the
    /// verifier's lanes the largest limbs a block can (26 bits set in each, the top limb with the block's 2^128 beside
    /// them), the case cp_blocks_avx2's bounds - every lane's sums below 2^64, every limb below vpmuludq's 32 bits - are
    /// about; all zeros the smallest. Random texts, which every other test uses, almost never come near either. Each packet
    /// opens to its payload with the plaintext sealed, no forgery counted.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-9.5-1")]
    public void OpensChaCha20CiphertextsOfAllZerosAndAllOnes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(990);
        byte[] secret = RandomBytes(random, 32);
        QuicKey sealer = NewKey(1, ChaCha, secret);
        QuicKey opener = NewKey(1, ChaCha, secret);
        const int pnOffset = 9;
        foreach (byte fill in new byte[] { 0x00, 0xFF })
        {
            for (int blocks = 0; blocks < 95; blocks++)
            {
                int pnLength = 1 + (blocks % 4);
                int payload = Math.Max((16 * blocks) + (blocks % 16), 4 - pnLength);   // every remainder in turn
                int total = pnOffset + pnLength + payload + 16;
                byte[] packet = new byte[total];
                packet[0] = (byte)(0x40 | (pnLength - 1));
                for (int i = 1; i < pnOffset; i++)
                {
                    packet[i] = (byte)(0x30 + i);
                }

                ulong pn = 300 + (ulong)blocks;
                PutPn(packet, pnOffset, pnLength, pn);

                // The AEAD's nonce (RFC 9001 5.3: the IV xored with the number, left-padded) and its keystream from
                // block 1 (RFC 8439 2.8): the plaintext that seals to the chosen ciphertext.
                byte[] nonce = new byte[12];
                for (int i = 0; i < 12; i++)
                {
                    nonce[i] = sealer.Iv[i];
                }

                for (int i = 0; i < 8; i++)
                {
                    nonce[11 - i] ^= (byte)(pn >> (8 * i));
                }

                byte[] keystream = new byte[payload];
                fixed (byte* n = nonce, ks = keystream)
                {
                    QuicKey* k = &sealer;
                    Native.ChaCha20((byte*)&k->Aead, 1, n, ks, (nuint)payload, ks);
                }

                for (int i = 0; i < payload; i++)
                {
                    packet[pnOffset + pnLength + i] = (byte)(fill ^ keystream[i]);
                }

                byte[] plain = (byte[])packet.Clone();
                string what = $"fill {fill:x2}, number {pnLength}, payload {payload}";
                long opened;
                fixed (byte* p = packet)
                {
                    sealer.Sealed = 0;
                    Assert.Equal(total, Native.QuicSeal(&sealer, p, (nuint)(pnOffset + pnLength), (nuint)payload, pn));
                    Assert.True(packet.AsSpan(pnOffset + pnLength, payload).ToArray().All(x => x == fill), $"{what}: sealed");
                    ulong got = 0;
                    uint length = 0;
                    Assert.Equal(0, Native.QuicUnprotectCt(&opener, p, (nuint)total, pnOffset, (long)pn - 1, &got, &length));
                    opened = Native.QuicOpenCt(&opener, p, (nuint)total, pnOffset, length, got);
                }

                Assert.True(opened == payload, $"{what}: {opened}");
                Assert.True(Hex(plain.AsSpan(pnOffset + pnLength, payload)) == Hex(packet.AsSpan(pnOffset + 4, payload)), what);
                Assert.Equal(0UL, opener.Forged);
            }
        }
    }

    /// <summary>
    /// (M4 step 10e) httpasm_quic_unprotect_ct unmasks as httpasm_quic_unprotect does - the same first octet, the same
    /// number octets, the same full number - and gives the number's length besides; a packet too short for the sample is
    /// refused by both, nothing changed (RFC9001-5.4.2-3), and by httpasm_quic_open_ct too - called on it directly with
    /// each number length, it answers -1 without touching the packet or counting a forgery.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-5.4.2-3")]
    public void UnprotectsAsTheStepByStepCallWithTheLengthKept()
    {
        Platform.RequireLinuxX64();
        var random = new Random(970);
        foreach (int suite in new[] { Aes128, ChaCha })
        {
            QuicKey k = NewKey(1, suite, RandomBytes(random, 32));
            for (int i = 0; i < 300; i++)
            {
                int pnOffset = random.Next(1, 30);
                int total = pnOffset + random.Next(0, 60);
                byte[] packet = RandomBytes(random, total + 8);
                byte[] a = (byte[])packet.Clone(), b = (byte[])packet.Clone();
                long largest = random.NextInt64(-1, 1L << 30);
                ulong pnA = 0, pnB = 0;
                uint length = 0;
                long hl;
                int ub;
                fixed (byte* pa = a, pb = b)
                {
                    hl = Native.QuicUnprotect(&k, pa, (nuint)total, (nuint)pnOffset, largest, &pnA);
                    ub = Native.QuicUnprotectCt(&k, pb, (nuint)total, (nuint)pnOffset, largest, &pnB, &length);
                }

                if (total < pnOffset + 20)
                {
                    Assert.Equal((-1L, -1), (hl, ub));
                    Assert.Equal(Hex(packet), Hex(b));
                    ulong forged = k.Forged;
                    for (uint pnLength = 1; pnLength <= 4; pnLength++)
                    {
                        fixed (byte* pb = b)
                        {
                            Assert.Equal(-1L, Native.QuicOpenCt(&k, pb, (nuint)total, (nuint)pnOffset, pnLength, 0));
                        }
                    }

                    Assert.Equal(Hex(packet), Hex(b));
                    Assert.Equal(forged, k.Forged);
                    continue;
                }

                Assert.Equal(0, ub);
                Assert.Equal(hl - pnOffset, (long)length);
                Assert.Equal(pnA, pnB);
                Assert.Equal(Hex(a), Hex(b));
            }
        }
    }

    /// <summary>
    /// A packet too short to hold the sample (fewer than 20 octets from the packet number's
    /// start) is refused with nothing changed (RFC9001-5.4.2-3: "MUST discard"); and sealing
    /// refuses a packet number and payload under 4 octets together, which would leave none.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-5.4.2-3")]
    public void RefusesPacketsWithoutASample()
    {
        Platform.RequireLinuxX64();
        QuicKey k = NewKey(1, Aes128, new byte[32]);
        byte[] packet = Enumerable.Range(0, 64).Select(i => (byte)i).ToArray();
        for (int offset = 1; offset < 40; offset++)
        {
            for (int length = 0; length < offset + 20 && length <= packet.Length; length++)
            {
                byte[] copy = (byte[])packet.Clone();
                ulong pn = 77;
                fixed (byte* p = copy)
                {
                    Assert.Equal(-1, Native.QuicUnprotect(&k, p, (nuint)length, (nuint)offset, -1, &pn));
                }

                Assert.Equal(packet, copy);
                Assert.Equal(77UL, pn);
            }
        }

        for (int pnLength = 1; pnLength <= 4; pnLength++)
        {
            byte[] header = new byte[1 + pnLength];
            header[0] = (byte)(0x40 | (pnLength - 1));
            byte[] buffer = new byte[header.Length + 4 + 16];
            header.CopyTo(buffer, 0);
            byte[] before = (byte[])buffer.Clone();
            fixed (byte* p = buffer)
            {
                if (pnLength < 4)
                {
                    // the number's and the payload's octets one short of 4 (a 4-octet number
                    // always has its sample)
                    Assert.Equal(-1, Native.QuicSeal(&k, p, (nuint)header.Length, (nuint)(3 - pnLength), 5));
                }

                Assert.Equal(-1, Native.QuicSeal(&k, p, (nuint)pnLength, 8, 5));
            }

            Assert.Equal(before, buffer);
        }
    }

    /// <summary>
    /// A packet with no room for its 16-octet tag after the header is refused before any AEAD
    /// runs: -1, nothing written, and the forged count untouched - it is not a packet that failed
    /// authentication but one that could not be authenticated at all (one octet short, and
    /// none at all).
    /// </summary>
    [Fact]
    public void RefusesAPacketWithoutRoomForItsTag()
    {
        Platform.RequireLinuxX64();
        QuicKey k = NewKey(1, Aes128, new byte[32]);
        byte[] packet = Enumerable.Range(0, 40).Select(i => (byte)i).ToArray();
        foreach (int length in new[] { 10 + 15, 10, 3 })
        {
            byte[] copy = (byte[])packet.Clone();
            fixed (byte* p = copy)
            {
                Assert.Equal(-1, Native.QuicOpen(&k, p, 10, (nuint)length, 7));
            }

            Assert.Equal(packet, copy);
            Assert.Equal(0UL, k.Forged);
        }
    }

    /// <summary>
    /// Every octet of a protected packet altered - the header's, the payload's, the tag's - and
    /// the packet fails: unprotecting it then opening it answers -1 (or a different packet
    /// number, whose nonce fails just the same), the payload is left zeros, and the key's forged
    /// count grows once per failure (RFC9001-6.6-6#1: endpoints count the packets that fail
    /// authentication).
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    [Requirement("RFC9001-6.6-6#1")]
    public void RefusesEveryAlteredOctet(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(66 + suite);
        byte[] secret = RandomBytes(random, suite == Aes256 ? 48 : 32);
        byte[] header = [0x41, 1, 2, 3, 4, 5, 6, 7, 8, 0x12, 0x34];
        byte[] payload = RandomBytes(random, 40);
        byte[] sealedPacket = Seal(1, suite, secret, header, payload, 0x1234);
        QuicKey reader = NewKey(1, suite, secret);
        ulong failures = 0;
        for (int at = 0; at < sealedPacket.Length; at++)
        {
            byte[] altered = (byte[])sealedPacket.Clone();
            altered[at] ^= (byte)(1 << (at % 8));
            ulong pn;
            fixed (byte* p = altered)
            {
                long headerLength = Native.QuicUnprotect(&reader, p, (nuint)altered.Length, 9, 0x1200, &pn);
                Assert.True(headerLength > 0);
                Assert.Equal(-1, Native.QuicOpen(&reader, p, (nuint)headerLength, (nuint)altered.Length, pn));
                failures++;
                Assert.All(altered.AsSpan((int)headerLength, altered.Length - (int)headerLength - 16).ToArray(), b => Assert.Equal(0, b));
            }

            Assert.Equal(failures, reader.Forged);
        }
    }

    /// <summary>
    /// The AEAD limits (RFC 9001 6.6): an AES-GCM key counts its packets (RFC9001-6.6-4#1) and
    /// refuses the one past 2^23 with -2, nothing written (RFC9001-6.6-4#2: stop using the key);
    /// ChaCha20-Poly1305's limit lies past the packet number space, so it seals on.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#1")]
    [Requirement("RFC9001-6.6-4#2")]
    public void StopsAtTheConfidentialityLimit()
    {
        Platform.RequireLinuxX64();
        foreach (int suite in new[] { Aes128, Aes256 })
        {
            QuicKey k = NewKey(1, suite, new byte[suite == Aes256 ? 48 : 32]);
            byte[] buffer = new byte[2 + 10 + 16];
            buffer[0] = 0x40;
            k.Sealed = (1UL << 23) - 1;
            fixed (byte* p = buffer)
            {
                Assert.Equal(buffer.Length, Native.QuicSeal(&k, p, 2, 10, 1));
                Assert.Equal(1UL << 23, k.Sealed);
                byte[] before = buffer.ToArray();
                Assert.Equal(-2, Native.QuicSeal(&k, p, 2, 10, 2));
                Assert.Equal(before, buffer.ToArray());
                Assert.Equal(1UL << 23, k.Sealed);
            }
        }

        QuicKey c = NewKey(1, ChaCha, new byte[32]);
        c.Sealed = 1UL << 40;
        byte[] chacha = new byte[2 + 10 + 16];
        chacha[0] = 0x40;
        fixed (byte* p = chacha)
        {
            Assert.Equal(chacha.Length, Native.QuicSeal(&c, p, 2, 10, 1));
        }
    }

    /// <summary>
    /// The key update (RFC 9001 6.1): the next secret is HKDF-Expand-Label(secret, "quic ku" -
    /// "quicv2 ku" -, "", Hash.length) by the model; the next key's AEAD key and IV come from it;
    /// its header protection key is the current one's (never updated); its sealed count starts
    /// at 0 and its forged count carries the current one's on; and what one generation seals,
    /// only that generation opens.
    /// </summary>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(Suites))]
    public void UpdatesKeysAsRfc9001Says(int suite)
    {
        Platform.RequireLinuxX64();
        var random = new Random(61 + suite);
        int hashLength = suite == Aes256 ? 48 : 32;
        foreach (uint version in new[] { 1u, V2 })
        {
            byte[] secret = RandomBytes(random, hashLength);
            QuicKey current = NewKey(version, suite, secret);
            current.Sealed = 12345;
            current.Forged = 678;
            QuicKey next;
            byte[] nextSecret = new byte[hashLength];
            fixed (byte* s = secret, n = nextSecret)
            {
                Assert.Equal(0, Native.QuicKeyUpdate(&current, s, n, &next));
            }

            byte[] expectedSecret = ExpandLabel(suite, secret, version == 1 ? "quic ku" : "quicv2 ku", hashLength);
            Assert.Equal(Hex(expectedSecret), Hex(nextSecret));
            QuicKey fresh = NewKey(version, suite, nextSecret);
            Assert.Equal(Hex(new ReadOnlySpan<byte>(fresh.Iv, 12)), Hex(new ReadOnlySpan<byte>(next.Iv, 12)));
            Assert.Equal(Hex(new ReadOnlySpan<byte>(&fresh.Aead, sizeof(AesGcmKey))), Hex(new ReadOnlySpan<byte>(&next.Aead, sizeof(AesGcmKey))));
            Assert.Equal(Hex(new ReadOnlySpan<byte>(&current.Hp, sizeof(AesKey))), Hex(new ReadOnlySpan<byte>(&next.Hp, sizeof(AesKey))));
            Assert.Equal(((uint)suite, version, 0UL, 678UL), (next.Suite, next.Version, next.Sealed, next.Forged));

            byte[] header = [0x40, 9, 9, 9, 9, 9, 9, 9, 9, 0x01];
            byte[] payload = RandomBytes(random, 30);
            byte[] packet = new byte[header.Length + payload.Length + 16];
            header.CopyTo(packet, 0);
            payload.CopyTo(packet, header.Length);
            fixed (byte* p = packet)
            {
                Assert.Equal(packet.Length, Native.QuicSeal(&next, p, (nuint)header.Length, (nuint)payload.Length, 1));
                ulong pn;
                long headerLength = Native.QuicUnprotect(&current, p, (nuint)packet.Length, 9, 0, &pn);
                Assert.Equal(header.Length, headerLength);
                Assert.Equal(-1, Native.QuicOpen(&current, p, (nuint)headerLength, (nuint)packet.Length, pn));
            }
        }
    }

    /// <summary>
    /// A key update from a key the library could not have made - an unknown suite (CCM's 0x1304,
    /// which this library does not offer, or 0), or an unknown version - is refused with -1 and
    /// writes nothing: the next secret and the next key keep the 0xEE they were filled with, so
    /// a caller that ignores the answer has no half-made key to seal with.
    /// </summary>
    [Fact]
    public void RefusesToUpdateAKeyItCouldNotHaveMade()
    {
        Platform.RequireLinuxX64();
        byte[] secret = new byte[48];
        QuicKey made = NewKey(1, Aes128, new byte[32]);
        foreach ((uint version, uint suite) in new[] { (1u, 0x1304u), (1u, 0u), (3u, (uint)Aes128), (0u, (uint)ChaCha), (0xff00001du, (uint)Aes256) })
        {
            QuicKey current = made;
            current.Version = version;
            current.Suite = suite;
            QuicKey next;
            new Span<byte>(&next, sizeof(QuicKey)).Fill(0xEE);
            byte[] nextSecret = new byte[48];
            nextSecret.AsSpan().Fill(0xEE);
            fixed (byte* s = secret, n = nextSecret)
            {
                Assert.Equal(-1, Native.QuicKeyUpdate(&current, s, n, &next));
            }

            Assert.All(nextSecret, b => Assert.Equal(0xEE, b));
            Assert.All(new ReadOnlySpan<byte>(&next, sizeof(QuicKey)).ToArray(), b => Assert.Equal(0xEE, b));
        }
    }

    /// <summary>
    /// The Retry Integrity Tag against a model - .NET's AES-GCM under the version's fixed key and
    /// nonce, read from RFC 9001 5.8's prose and RFC 9369 3.3.3's artwork, over the Retry
    /// Pseudo-Packet (RFC 9001 5.8: ODCID Length, ODCID, the Retry packet) - for every ODCID
    /// length from 0 to 20 and packets from 0 octets to the largest the 4,096-octet pseudo-packet
    /// holds; each tag verifies, and with one bit flipped does not. Then the refusals, which
    /// write no tag: a packet one octet past that limit, an ODCID of 21 octets (RFC 9000 17.2: a
    /// connection ID is at most 20), and versions other than 1 and 2 (draft 29's, a greased
    /// one); and a Retry shorter than its own tag, which nothing verifies, beside the shortest
    /// that does - a packet that is only its tag.
    /// </summary>
    [Fact]
    public void TagsRetriesAsTheModelDoesUpToItsLimits()
    {
        Platform.RequireLinuxX64();
        var random = new Random(58);
        foreach (uint version in new[] { 1u, V2 })
        {
            for (int odcidLength = 0; odcidLength <= 20; odcidLength++)
            {
                byte[] odcid = RandomBytes(random, odcidLength);
                int top = 4096 - 1 - odcidLength;               // the pseudo-packet's 4,096 octets
                foreach (int length in new[] { 0, 1, 15, 16, 17, random.Next(18, top), top })
                {
                    byte[] retry = RandomBytes(random, length);
                    byte[] tag = RetryTag(version, odcid, retry, out int answer);
                    Assert.Equal(0, answer);
                    Assert.Equal(Hex(ModelRetryTag(version, odcid, retry)), Hex(tag));
                    byte[] whole = [.. retry, .. tag];
                    Assert.Equal(0, RetryVerify(version, odcid, whole));
                    whole[length + random.Next(16)] ^= (byte)(1 << random.Next(8));
                    Assert.Equal(-1, RetryVerify(version, odcid, whole));
                }

                byte[] over = RandomBytes(random, top + 1);
                Assert.All(RetryTag(version, odcid, over, out int refused), b => Assert.Equal(0xEE, b));
                Assert.Equal(-1, refused);
                Assert.Equal(-1, RetryVerify(version, odcid, [.. over, .. new byte[16]]));
            }

            byte[] wide = RandomBytes(random, 21);
            byte[] packet = RandomBytes(random, 40);
            Assert.All(RetryTag(version, wide, packet, out int wideAnswer), b => Assert.Equal(0xEE, b));
            Assert.Equal(-1, wideAnswer);
            Assert.Equal(-1, RetryVerify(version, wide, [.. packet, .. ModelRetryTag(version, wide, packet)]));

            // A packet that is only its tag: an empty Retry, verified; anything shorter is not.
            byte[] odcid8 = RandomBytes(random, 8);
            Assert.Equal(0, RetryVerify(version, odcid8, ModelRetryTag(version, odcid8, [])));
            foreach (int shorter in new[] { 0, 1, 15 })
            {
                Assert.Equal(-1, RetryVerify(version, odcid8, RandomBytes(random, shorter)));
            }
        }

        foreach (uint unknown in new[] { 0u, 3u, 0xff00001du, 0x0a0a0a0au })
        {
            byte[] odcid = RandomBytes(random, 8);
            byte[] packet = RandomBytes(random, 40);
            Assert.All(RetryTag(unknown, odcid, packet, out int answer), b => Assert.Equal(0xEE, b));
            Assert.Equal(-1, answer);
            Assert.Equal(-1, RetryVerify(unknown, odcid, [.. packet, .. ModelRetryTag(1, odcid, packet)]));
        }
    }

    /// <summary>
    /// A refused Retry stays refused right after a valid one. httpasm_quic_retry_verify must
    /// answer -1 for whatever httpasm_quic_retry_tag refuses before it compares anything: were it
    /// to compare the received tag with its tag slot regardless, that slot - a call earlier, at
    /// the same stack depth - still holds the valid tag, which is exactly what a replayed packet
    /// carries, and a Retry under an unknown version or with a 21-octet ODCID would verify
    /// (mutation M4 step 2: R7, the refusal's jump removed, survived every other test, whose
    /// stale slots held other octets).
    /// </summary>
    /// <remarks>
    /// The four calls run back to back with the answers asserted only afterwards: any call
    /// between them (an assertion's) reuses the stack region the library's frame had and
    /// overwrites the stale tag, and the hazard then no longer shows - this test's first form,
    /// one assertion per call, let R7 survive for that reason.
    /// </remarks>
    [Fact]
    public void RefusesARefusedRetryEvenRightAfterAValidOne()
    {
        Platform.RequireLinuxX64();
        var random = new Random(59);
        byte[] odcid = RandomBytes(random, 8);
        byte[] packet = RandomBytes(random, 40);
        byte[] whole = [.. packet, .. ModelRetryTag(1, odcid, packet)];
        byte[] wide = [.. odcid, .. RandomBytes(random, 13)];
        int[] answers = new int[4];
        for (int i = 0; i < 100; i++)
        {
            fixed (byte* o = odcid, w = wide, p = whole)
            {
                answers[0] = Native.QuicRetryVerify(1, o, 8, p, (nuint)whole.Length);
                answers[1] = Native.QuicRetryVerify(3, o, 8, p, (nuint)whole.Length);      // version 3: refused before any tag
                answers[2] = Native.QuicRetryVerify(1, o, 8, p, (nuint)whole.Length);
                answers[3] = Native.QuicRetryVerify(1, w, 21, p, (nuint)whole.Length);     // 21 octets: likewise
            }

            Assert.Equal([0, -1, 0, -1], answers);
        }
    }

    /// <summary>Unknown versions and suites are refused, the key left all zeros; so are CIDs over 20 octets. (M4 step 12a)
    /// A suite whose AEAD has no header protection here - CCM's, CCM_8's - makes no QUIC key (RFC 9001 5.4.1-8: a suite is
    /// used with QUIC only once a header protection algorithm is specified for its AEAD).</summary>
    [Fact]
    [Requirement("RFC9001-5.4.1-8")]
    public void RefusesUnknownVersionsAndSuites()
    {
        Platform.RequireLinuxX64();
        byte[] secret = new byte[48];
        foreach ((uint version, int suite) in new[] { (0u, Aes128), (2u, Aes128), (0xff00001du, Aes128), (1u, 0x1304), (1u, 0), (V2, 0x1305) })
        {
            QuicKey k;
            new Span<byte>(&k, sizeof(QuicKey)).Fill(0xEE);
            fixed (byte* s = secret)
            {
                Assert.Equal(-1, Native.QuicKeyInit(&k, version, suite, s));
            }

            Assert.All(new ReadOnlySpan<byte>(&k, sizeof(QuicKey)).ToArray(), b => Assert.Equal(0, b));
        }

        byte[] client = new byte[32];
        byte[] server = new byte[32];
        fixed (byte* d = new byte[21], c = client, s = server)
        {
            Assert.Equal(-1, Native.QuicInitialSecrets(1, d, 21, c, s));
            Assert.Equal(-1, Native.QuicInitialSecrets(3, d, 8, c, s));
            Assert.Equal(0, Native.QuicInitialSecrets(V2, d, 20, c, s));
            Assert.Equal(0, Native.QuicInitialSecrets(1, d, 0, c, s));
        }
    }

    /// <summary>
    /// Stateless reset tokens (RFC 9000 10.3.2): the first 16 octets of HMAC-SHA-256 over the CID
    /// under the static key - .NET's HMAC agrees - so nobody without the key can make one
    /// (RFC9000-10.3.2-1: "difficult to guess"); and the comparison answers 1 only for equal
    /// tokens, whichever octet differs (RFC9000-10.3.1-4: no leak of the token's value; its
    /// constant time is the constant-time check's).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3.2-1")]
    [Requirement("RFC9000-10.3.1-4")]
    public void MakesAndComparesResetTokens()
    {
        Platform.RequireLinuxX64();
        var random = new Random(1032);
        for (int i = 0; i < 200; i++)
        {
            byte[] key = RandomBytes(random, random.Next(1, 80));
            byte[] cid = RandomBytes(random, random.Next(0, 21));
            byte[] token = new byte[16];
            fixed (byte* k = key, c = cid, t = token)
            {
                Native.QuicResetToken(k, (nuint)key.Length, c, (nuint)cid.Length, t);
            }

            Assert.Equal(Hex(HMACSHA256.HashData(key, cid).AsSpan(0, 16)), Hex(token));
        }

        byte[] a = RandomBytes(random, 16);
        fixed (byte* x = a)
        {
            Assert.Equal(1, Native.QuicResetTokenEqual(x, x));
            for (int octet = 0; octet < 16; octet++)
            {
                for (int bit = 0; bit < 8; bit++)
                {
                    byte[] b = (byte[])a.Clone();
                    b[octet] ^= (byte)(1 << bit);
                    fixed (byte* y = b)
                    {
                        Assert.Equal(0, Native.QuicResetTokenEqual(x, y));
                    }
                }
            }
        }
    }

    /// <summary>
    /// Address-validation tokens: the nonce, the content encrypted with the client's address as
    /// associated data, the tag - .NET's AesGcm agrees octet for octet - so a token is hard to
    /// guess (RFC9000-8.1.4-1) and covered by integrity protection (RFC9000-8.1.4-2): it opens
    /// from its own address only, and any octet altered, another key or another address fails
    /// with the content left zeros; too small a buffer writes nothing.
    /// (M4 step 12a) So a NEW_TOKEN token proves the client's address unchanged (RFC 9000 8.1.4-4#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1.4-1")]
    [Requirement("RFC9000-8.1.4-2")]
    [Requirement("RFC9000-8.1.4-4#1")]
    public void SealsAddressTokensOnlyTheirAddressOpens()
    {
        Platform.RequireLinuxX64();
        var random = new Random(814);
        byte[] keyOctets = RandomBytes(random, 16);
        AesGcmKey key = MakeGcmKey(keyOctets);
        AesGcmKey otherKey = MakeGcmKey(RandomBytes(random, 16));
        for (int i = 0; i < 100; i++)
        {
            byte[] nonce = RandomBytes(random, 12);
            byte[] address = RandomBytes(random, random.Next(4, 28));
            byte[] content = RandomBytes(random, random.Next(0, 60));
            byte[] token = new byte[content.Length + 28];
            fixed (byte* n = nonce, a = address, c = content, t = token)
            {
                Assert.Equal(-1, Native.QuicTokenSeal(&key, n, a, (nuint)address.Length, c, (nuint)content.Length, t, (nuint)token.Length - 1));
                Assert.All(token, b => Assert.Equal(0, b));
                Assert.Equal(token.Length, Native.QuicTokenSeal(&key, n, a, (nuint)address.Length, c, (nuint)content.Length, t, (nuint)token.Length));
            }

            byte[] model = new byte[token.Length];
            nonce.CopyTo(model, 0);
            using (var gcm = new AesGcm(keyOctets, 16))
            {
                gcm.Encrypt(nonce, content, model.AsSpan(12, content.Length), model.AsSpan(12 + content.Length, 16), address);
            }

            Assert.Equal(Hex(model), Hex(token));
            Assert.Equal(content.Length, TokenOpen(ref key, address, (byte[])token.Clone(), out byte[] opened));
            Assert.Equal(Hex(content), Hex(opened.AsSpan(12, content.Length)));

            byte[] elsewhere = (byte[])address.Clone();
            elsewhere[random.Next(elsewhere.Length)] ^= 0x10;
            Assert.Equal(-1, TokenOpen(ref key, elsewhere, (byte[])token.Clone(), out byte[] refused));
            Assert.All(refused.AsSpan(12, content.Length).ToArray(), b => Assert.Equal(0, b));
            Assert.Equal(-1, TokenOpen(ref otherKey, address, (byte[])token.Clone(), out _));
            byte[] altered = (byte[])token.Clone();
            altered[random.Next(altered.Length)] ^= 0x01;
            Assert.Equal(-1, TokenOpen(ref key, address, altered, out _));
        }

        Assert.Equal(-1, TokenOpen(ref key, [1, 2, 3, 4], new byte[27], out _));
    }

    /// <summary>
    /// Writes tests/fuzz/quic_protect.c's seeds into the folder HTTPASM_QUIC_PROTECT_SEEDS names
    /// (explicit: run once, the files committed): for each suite, version, packet-number length
    /// and a short and a long header's offset, an input whose packet the fuzzer's fixed keys open
    /// - the secret 0x00, 0x01, ... as the fuzzer makes them - so its mutations start from
    /// packets that verify and reach past the tag. An input is octet 0 (the suite in its value
    /// mod 3, the version in bit 2), octet 1 (the packet number's offset, its length - 1 in the
    /// top two bits), the receiver's largest number (8 octets, little-endian: the number before
    /// the packet's), then the protected packet. Nothing random: writing them again changes no
    /// committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_QUIC_PROTECT_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_QUIC_PROTECT_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_QUIC_PROTECT_SEEDS: the seeds' folder (tests/fuzz/seeds/quic_protect)");
        Directory.CreateDirectory(folder);
        int[] suites = [Aes128, Aes256, ChaCha];
        for (int s = 0; s < 3; s++)
        {
            foreach ((uint version, int v) in new[] { (1u, 0), (V2, 1) })
            {
                // octet 0: a value whose remainder by 3 is the suite and whose bit 2 is the version
                byte selector = (byte)Enumerable.Range(0, 256).First(x => x % 3 == s && ((x >> 2) & 1) == v);
                byte[] secret = [.. Enumerable.Range(0, suites[s] == Aes256 ? 48 : 32).Select(i => (byte)i)];
                for (int pnLength = 1; pnLength <= 4; pnLength++)
                {
                    foreach (int offset in new[] { 9, 26 })
                    {
                        bool longHeader = offset > 9;
                        ulong pn = 0x1234567u >> (8 * (4 - pnLength));
                        byte[] header = new byte[offset + pnLength];
                        header[0] = (byte)((longHeader ? 0xC0 : 0x40) | (pnLength - 1));
                        for (int i = 1; i < offset; i++)
                        {
                            header[i] = (byte)(0x10 + i);
                        }

                        PutPn(header, offset, pnLength, pn);
                        byte[] payload = [.. Enumerable.Range(0, 24 + 8 * pnLength).Select(i => (byte)(i * 7))];
                        byte[] packet = Seal(version, suites[s], secret, header, payload, pn);
                        byte[] input = new byte[10 + packet.Length];
                        input[0] = selector;
                        input[1] = (byte)(offset | ((pnLength - 1) << 6));
                        BinaryPrimitives.WriteInt64LittleEndian(input.AsSpan(2), (long)pn - 1);
                        packet.CopyTo(input, 10);
                        File.WriteAllBytes(Path.Combine(folder, $"s{s}-v{v + 1}-pn{pnLength}-{(longHeader ? "long" : "short")}.bin"), input);
                    }
                }
            }
        }
    }

    /// <summary>The client's first Destination Connection ID of both appendices.</summary>
    private static readonly byte[] Dcid = Convert.FromHexString("8394c8f03e515708");

    /// <summary>
    /// Seals header + payload with a key made from secret and holds the packet to expected (and,
    /// when given, its sample and mask to the published ones); then unprotects the packet (its
    /// number starting header.Length - pnLength in) from `largest` and opens it back to payload.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The traffic secret.</param>
    /// <param name="header">The unprotected header, the packet number's octets last.</param>
    /// <param name="payload">The payload.</param>
    /// <param name="pn">The full packet number.</param>
    /// <param name="expected">The protected packet expected.</param>
    /// <param name="sample">The published sample, or null.</param>
    /// <param name="mask">The published mask, or null.</param>
    /// <param name="largest">The receiver's largest processed number.</param>
    private static void RoundTrip(uint version, int suite, byte[] secret, byte[] header, byte[] payload, ulong pn, byte[] expected,
        byte[]? sample, byte[]? mask, long largest = -1)
    {
        byte[] packet = Seal(version, suite, secret, header, payload, pn);
        Assert.Equal(Hex(expected), Hex(packet));
        int pnLength = (header[0] & 3) + 1;
        int pnOffset = header.Length - pnLength;
        if (sample is not null)
        {
            Assert.Equal(Hex(sample), Hex(packet.AsSpan(pnOffset + 4, 16)));
            QuicKey k = NewKey(version, suite, secret);
            byte[] got = new byte[5];
            fixed (byte* s = sample, m = got)
            {
                Native.QuicHpMask(&k, s, m);
            }

            Assert.Equal(Hex(mask!), Hex(got));
        }

        QuicKey reader = NewKey(version, suite, secret);
        ulong recovered;
        fixed (byte* p = packet)
        {
            long headerLength = Native.QuicUnprotect(&reader, p, (nuint)packet.Length, (nuint)pnOffset, largest, &recovered);
            Assert.Equal(header.Length, headerLength);
            Assert.Equal(pn, recovered);
            Assert.Equal(Hex(header), Hex(new ReadOnlySpan<byte>(p, header.Length)));
            Assert.Equal(payload.Length, Native.QuicOpen(&reader, p, (nuint)headerLength, (nuint)packet.Length, recovered));
        }

        Assert.Equal(Hex(payload), Hex(packet.AsSpan(header.Length, payload.Length)));
        Assert.Equal(0UL, reader.Forged);
    }

    /// <summary>Seals header + payload through the library with a key made from secret.</summary>
    /// <param name="version">The version.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The traffic secret.</param>
    /// <param name="header">The unprotected header.</param>
    /// <param name="payload">The payload.</param>
    /// <param name="pn">The full packet number.</param>
    /// <returns>The protected packet.</returns>
    private static byte[] Seal(uint version, int suite, byte[] secret, byte[] header, byte[] payload, ulong pn)
    {
        QuicKey k = NewKey(version, suite, secret);
        byte[] packet = new byte[header.Length + payload.Length + 16];
        header.CopyTo(packet, 0);
        payload.CopyTo(packet, header.Length);
        fixed (byte* p = packet)
        {
            Assert.Equal(packet.Length, Native.QuicSeal(&k, p, (nuint)header.Length, (nuint)payload.Length, pn));
        }

        Assert.Equal(1UL, k.Sealed);
        return packet;
    }

    /// <summary>
    /// The model's protected packet (RFC 9001 5.3, 5.4.1): the AEAD over the payload with the
    /// header as associated data and the nonce IV ^ pn, then the mask from the sample 4 octets
    /// after the number's start over the first octet's low bits and the number's octets.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The traffic secret.</param>
    /// <param name="header">The unprotected header.</param>
    /// <param name="payload">The payload.</param>
    /// <param name="pn">The full packet number.</param>
    /// <returns>The protected packet.</returns>
    private static byte[] ModelSeal(uint version, int suite, byte[] secret, byte[] header, byte[] payload, ulong pn)
    {
        (byte[] key, byte[] iv, byte[] hp) = ModelKeys(version, suite, secret);
        byte[] nonce = (byte[])iv.Clone();
        for (int i = 0; i < 8; i++)
        {
            nonce[4 + i] ^= (byte)(pn >> (56 - 8 * i));
        }

        byte[] packet = new byte[header.Length + payload.Length + 16];
        header.CopyTo(packet, 0);
        Span<byte> ciphertext = packet.AsSpan(header.Length, payload.Length);
        Span<byte> tag = packet.AsSpan(header.Length + payload.Length, 16);
        if (suite == ChaCha)
        {
            using var aead = new ChaCha20Poly1305(key);
            aead.Encrypt(nonce, payload, ciphertext, tag, header);
        }
        else
        {
            using var aead = new AesGcm(key, 16);
            aead.Encrypt(nonce, payload, ciphertext, tag, header);
        }

        int pnLength = (header[0] & 3) + 1;
        int pnOffset = header.Length - pnLength;
        byte[] mask = ModelMask(suite, hp, packet.AsSpan(pnOffset + 4, 16).ToArray());
        packet[0] ^= (byte)(mask[0] & ((packet[0] & 0x80) != 0 ? 0x0F : 0x1F));
        for (int i = 0; i < pnLength; i++)
        {
            packet[pnOffset + i] ^= mask[1 + i];
        }

        return packet;
    }

    /// <summary>The model's mask (RFC 9001 5.4.3, 5.4.4): AES-ECB of the sample, or ChaCha20 keyed by it over five zeros.</summary>
    /// <param name="suite">The suite.</param>
    /// <param name="hp">The header protection key.</param>
    /// <param name="sample">16 octets.</param>
    /// <returns>5 octets.</returns>
    internal static byte[] ModelMask(int suite, byte[] hp, byte[] sample)
    {
        if (suite == ChaCha)
        {
            uint counter = BinaryPrimitives.ReadUInt32LittleEndian(sample);
            return ChaCha20Block(hp, counter, sample.AsSpan(4, 12))[..5];
        }

        using Aes aes = Aes.Create();
        aes.Key = hp;
        return aes.EncryptEcb(sample, PaddingMode.None)[..5];
    }

    /// <summary>RFC 8439 2.3's block function, written out in C#: the keystream block for key, counter and nonce.</summary>
    /// <param name="key">32 octets.</param>
    /// <param name="counter">The block counter.</param>
    /// <param name="nonce">12 octets.</param>
    /// <returns>64 octets.</returns>
    private static byte[] ChaCha20Block(byte[] key, uint counter, ReadOnlySpan<byte> nonce)
    {
        uint[] state = new uint[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++)
        {
            state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(4 * i));
        }

        state[12] = counter;
        for (int i = 0; i < 3; i++)
        {
            state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[(4 * i)..]);
        }

        uint[] x = (uint[])state.Clone();
        static void Quarter(uint[] s, int a, int b, int c, int d)
        {
            s[a] += s[b]; s[d] = uint.RotateLeft(s[d] ^ s[a], 16);
            s[c] += s[d]; s[b] = uint.RotateLeft(s[b] ^ s[c], 12);
            s[a] += s[b]; s[d] = uint.RotateLeft(s[d] ^ s[a], 8);
            s[c] += s[d]; s[b] = uint.RotateLeft(s[b] ^ s[c], 7);
        }

        for (int round = 0; round < 10; round++)
        {
            Quarter(x, 0, 4, 8, 12);
            Quarter(x, 1, 5, 9, 13);
            Quarter(x, 2, 6, 10, 14);
            Quarter(x, 3, 7, 11, 15);
            Quarter(x, 0, 5, 10, 15);
            Quarter(x, 1, 6, 11, 12);
            Quarter(x, 2, 7, 8, 13);
            Quarter(x, 3, 4, 9, 14);
        }

        byte[] block = new byte[64];
        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(4 * i), x[i] + state[i]);
        }

        return block;
    }

    /// <summary>The model's key, IV and header protection key from a secret (RFC 9001 5.1), by .NET's HKDF.</summary>
    /// <param name="version">1 or 2's number: its labels.</param>
    /// <param name="suite">The suite: its hash and key length.</param>
    /// <param name="secret">The secret.</param>
    /// <returns>The three.</returns>
    internal static (byte[] Key, byte[] Iv, byte[] Hp) ModelKeys(uint version, int suite, byte[] secret)
    {
        string prefix = version == 1 ? "quic " : "quicv2 ";
        int keyLength = suite == Aes128 ? 16 : 32;
        return (ExpandLabel(suite, secret, prefix + "key", keyLength), ExpandLabel(suite, secret, prefix + "iv", 12),
            ExpandLabel(suite, secret, prefix + "hp", keyLength));
    }

    /// <summary>TLS 1.3's HKDF-Expand-Label (RFC 9846 7.1) with an empty context, by .NET's HKDF.</summary>
    /// <param name="suite">The suite: SHA-384 for AES-256-GCM, else SHA-256.</param>
    /// <param name="secret">The secret.</param>
    /// <param name="label">The label without "tls13 ".</param>
    /// <param name="length">The output's length.</param>
    /// <returns>The output.</returns>
    internal static byte[] ExpandLabel(int suite, byte[] secret, string label, int length)
    {
        byte[] full = Encoding.ASCII.GetBytes("tls13 " + label);
        byte[] info = new byte[2 + 1 + full.Length + 1];
        BinaryPrimitives.WriteUInt16BigEndian(info, (ushort)length);
        info[2] = (byte)full.Length;
        full.CopyTo(info, 3);
        return HKDF.Expand(suite == Aes256 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256, secret, length, info);
    }

    /// <summary>The library's Initial secrets for a version and DCID.</summary>
    /// <param name="version">The version.</param>
    /// <param name="dcid">The client's first DCID.</param>
    /// <returns>The client's and the server's secrets.</returns>
    private static (byte[] Client, byte[] Server) InitialSecrets(uint version, byte[] dcid)
    {
        byte[] client = new byte[32];
        byte[] server = new byte[32];
        fixed (byte* d = dcid, c = client, s = server)
        {
            Assert.Equal(0, Native.QuicInitialSecrets(version, d, (nuint)dcid.Length, c, s));
        }

        return (client, server);
    }

    /// <summary>A key made by the library, checked to have been made.</summary>
    /// <param name="version">The version.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The secret.</param>
    /// <returns>The key.</returns>
    private static QuicKey NewKey(uint version, int suite, byte[] secret)
    {
        QuicKey k;
        fixed (byte* s = secret)
        {
            Assert.Equal(0, Native.QuicKeyInit(&k, version, suite, s));
        }

        return k;
    }

    /// <summary>An AES-GCM key made by the library.</summary>
    /// <param name="key">16 octets.</param>
    /// <returns>The key.</returns>
    private static AesGcmKey MakeGcmKey(byte[] key)
    {
        AesGcmKey k;
        fixed (byte* p = key)
        {
            Assert.Equal(0, Native.AesGcmInit(&k, p, (nuint)key.Length));
        }

        return k;
    }

    /// <summary>Opens a token in a copy, returning the library's answer and the octets after.</summary>
    /// <param name="key">The token key.</param>
    /// <param name="address">The presenting address.</param>
    /// <param name="token">The token (consumed).</param>
    /// <param name="after">The token's octets after the call.</param>
    /// <returns>The content's length or -1.</returns>
    private static long TokenOpen(ref AesGcmKey key, byte[] address, byte[] token, out byte[] after)
    {
        long answer;
        fixed (AesGcmKey* k = &key)
        fixed (byte* a = address, t = token)
        {
            answer = Native.QuicTokenOpen(k, a, (nuint)address.Length, t, (nuint)token.Length);
        }

        after = token;
        return answer;
    }

    /// <summary>The library's verdict on a Retry packet.</summary>
    /// <param name="version">The version.</param>
    /// <param name="odcid">The client's first DCID.</param>
    /// <param name="retry">The packet, its tag last.</param>
    /// <returns>0 or -1.</returns>
    private static int RetryVerify(uint version, byte[] odcid, byte[] retry)
    {
        fixed (byte* o = odcid, r = retry)
        {
            return Native.QuicRetryVerify(version, o, (nuint)odcid.Length, r, (nuint)retry.Length);
        }
    }

    /// <summary>
    /// The library's Retry Integrity Tag, into a buffer filled with 0xEE first, so that a refusal
    /// shows whether anything was written.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="odcid">The client's first DCID.</param>
    /// <param name="retry">The Retry packet without its tag.</param>
    /// <param name="answer">httpasm_quic_retry_tag's answer, 0 or -1.</param>
    /// <returns>The 16-octet buffer as the call left it.</returns>
    private static byte[] RetryTag(uint version, byte[] odcid, byte[] retry, out int answer)
    {
        byte[] tag = new byte[16];
        tag.AsSpan().Fill(0xEE);
        fixed (byte* o = odcid, r = retry, t = tag)
        {
            answer = Native.QuicRetryTag(version, o, (nuint)odcid.Length, r, (nuint)retry.Length, t);
        }

        return tag;
    }

    /// <summary>
    /// RFC 9001 5.8's Retry Integrity Tag by the model: AES-128-GCM under the version's fixed key
    /// and nonce (<see cref="RetryKeyAndNonce"/>), with no plaintext and the Retry
    /// Pseudo-Packet - ODCID Length, ODCID, the Retry packet - as the associated data.
    /// </summary>
    /// <param name="version">1 or 2.</param>
    /// <param name="odcid">The client's first DCID.</param>
    /// <param name="retry">The Retry packet without its tag.</param>
    /// <returns>The 16-octet tag.</returns>
    private static byte[] ModelRetryTag(uint version, byte[] odcid, byte[] retry)
    {
        (byte[] key, byte[] nonce) = RetryKeyAndNonce(version);
        byte[] pseudo = [(byte)odcid.Length, .. odcid, .. retry];
        byte[] tag = new byte[16];
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(nonce, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, tag, pseudo);
        return tag;
    }

    /// <summary>
    /// The Retry Integrity Tag's fixed key and nonce, read from the documents rather than typed:
    /// version 1's from RFC 9001 5.8's two list items ("The secret key, K, is 128 bits equal to
    /// 0x..."), version 2's from RFC 9369 3.3.3's artwork ("key = 0x...", "nonce = 0x...").
    /// </summary>
    /// <param name="version">1, or anything else for version 2.</param>
    /// <returns>The 16-octet key and the 12-octet nonce.</returns>
    private static (byte[] Key, byte[] Nonce) RetryKeyAndNonce(uint version)
    {
        string keyText, nonceText;
        if (version == 1)
        {
            keyText = QuicVectors.Paragraph(9001, "section-5.8-3.1");
            nonceText = QuicVectors.Paragraph(9001, "section-5.8-3.2");
        }
        else
        {
            string artwork = QuicVectors.Artworks(9369, "retry-integrity-tag")[0];
            keyText = artwork.Split('\n').Single(l => l.TrimStart().StartsWith("key =", StringComparison.Ordinal));
            nonceText = artwork.Split('\n').Single(l => l.TrimStart().StartsWith("nonce =", StringComparison.Ordinal));
        }

        byte[] key = AfterHexPrefix(keyText);
        byte[] nonce = AfterHexPrefix(nonceText);
        Assert.Equal((16, 12), (key.Length, nonce.Length));
        return (key, nonce);
    }

    /// <summary>The hex digits after the first "0x" of a text, as octets.</summary>
    /// <param name="text">A sentence or a line holding one 0x-prefixed number.</param>
    /// <returns>Its octets.</returns>
    private static byte[] AfterHexPrefix(string text)
    {
        int at = text.IndexOf("0x", StringComparison.Ordinal);
        Assert.True(at >= 0, $"no 0x number in: {text}");
        string digits = new([.. text[(at + 2)..].TakeWhile(Uri.IsHexDigit)]);
        return Convert.FromHexString(digits);
    }

    /// <summary>Writes pn's low pnLength octets big-endian at header[offset].</summary>
    /// <param name="header">The header.</param>
    /// <param name="offset">Where the number starts.</param>
    /// <param name="pnLength">1 to 4.</param>
    /// <param name="pn">The full number.</param>
    private static void PutPn(byte[] header, int offset, int pnLength, ulong pn)
    {
        for (int i = 0; i < pnLength; i++)
        {
            header[offset + i] = (byte)(pn >> (8 * (pnLength - 1 - i)));
        }
    }

    /// <summary>Random octets.</summary>
    /// <param name="random">The source.</param>
    /// <param name="length">How many.</param>
    /// <returns>The octets.</returns>
    private static byte[] RandomBytes(Random random, int length)
    {
        byte[] octets = new byte[length];
        random.NextBytes(octets);
        return octets;
    }

    /// <summary>Lowercase hex, for readable assertion failures.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>Their hex.</returns>
    private static string Hex(ReadOnlySpan<byte> octets) => Convert.ToHexStringLower(octets);
}
