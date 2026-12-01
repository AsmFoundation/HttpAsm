using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace HttpAsm.Tests;

/// <summary>
/// HPKE (M2 step 4f4, RFC 9180; crypto/hpke.asm): every one of the CFRG's 128 vectors (the
/// key pairs DeriveKeyPair makes, enc, each context's key, base_nonce and exporter_secret, 257
/// sealed and opened messages per AEAD vector, the exports); a reference written apart from the
/// library (<see cref="HpkeReference"/>), held to the same vectors, against which every suite
/// and mode is run (5 KEMs x 3 KDFs x 4 AEADs x 4 modes: DHKEM(P-384) and HKDF-SHA384, which
/// the vectors lack, among them); the drawn ephemeral key; and every refusal - the parameters
/// 5.1.2 and the ABI refuse, keys 7.1.4 refuses, Seal and Open out of their roles, past their
/// sequence or with a tag that fails, Export past 255 Nh, DeriveKeyPair's limits.
/// </summary>
public sealed unsafe class HpkeTests
{
    /// <summary>The KEMs, KDFs, AEADs and modes the library has.</summary>
    private static readonly ushort[] Kems = [0x0010, 0x0011, 0x0012, 0x0020, 0x0021];

    /// <summary>The KDFs (HKDF-SHA256, -SHA384, -SHA512).</summary>
    private static readonly ushort[] Kdfs = [1, 2, 3];

    /// <summary>The AEADs (AES-128-GCM, AES-256-GCM, ChaCha20Poly1305, export-only).</summary>
    private static readonly ushort[] Aeads = [1, 2, 3, 0xFFFF];

    /// <summary>The parameters' and the context's layouts are the library's (struct sizes 40
    /// and 41): 136 and 1160 octets.</summary>
    [Fact]
    public void ReportsItsLayouts()
    {
        Assert.Equal((uint)sizeof(HpkeParams), Native.StructSize(40));
        Assert.Equal((uint)sizeof(HpkeContext), Native.StructSize(41));
        Assert.Equal(136, sizeof(HpkeParams));
        Assert.Equal(1160, sizeof(HpkeContext));
    }

    /// <summary>A vector's hex field, or empty when the vector has none.</summary>
    /// <param name="v">The vector.</param>
    /// <param name="name">The field.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Hex(JsonElement v, string name) =>
        v.TryGetProperty(name, out JsonElement e) ? Convert.FromHexString(e.GetString()!) : [];

    /// <summary>A vector's suite and mode.</summary>
    /// <param name="v">The vector.</param>
    /// <returns>The suite.</returns>
    private static HpkeSuite SuiteOf(JsonElement v) => new((ushort)v.GetProperty("kem_id").GetInt32(), (ushort)v.GetProperty("kdf_id").GetInt32(),
        (ushort)v.GetProperty("aead_id").GetInt32(), (byte)v.GetProperty("mode").GetInt32());

    /// <summary>A field's octets or null when it is empty (the PSK inputs and the sender's keys of
    /// modes without them).</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>Them, or null.</returns>
    private static byte[]? OrNull(byte[] octets) => octets.Length == 0 ? null : octets;

    /// <summary>
    /// The CFRG's vectors (RFC 9180 A; tests/tools.sh pins the file): for each of the 128, the key
    /// pairs DeriveKeyPair makes of ikmR, ikmE and ikmS; the sender's setup from ikmE gives enc,
    /// key, base_nonce and exporter_secret octet for octet, and the recipient's from enc and skRm
    /// the same secrets; each of the 257 messages of an AEAD vector seals to its ciphertext at its
    /// sequence number and opens back; each export gives its value from either side.
    /// </summary>
    [Fact]
    [Requirement("RFC9180-4-11#1", "RFC9180-4-11#2", "RFC9180-4.1-7", "RFC9180-5.1-4#1", "RFC9180-5.2-6#1", "RFC9180-7.1.2-2",
        "RFC9180-7.1.2-3#2")]
    public void MatchesTheCfrgVectors()
    {
        Platform.RequireLinuxX64();
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(Vectors.Path("cfrg/hpke-test-vectors.json")));
        int setups = 0, messages = 0, exports = 0;
        foreach (JsonElement v in document.RootElement.EnumerateArray())
        {
            HpkeSuite suite = SuiteOf(v);
            string name = $"{suite.Kem:x4}/{suite.Kdf}/{suite.Aead:x4} mode {suite.Mode}";
            foreach ((string ikm, string sk, string pk) in new[] { ("ikmR", "skRm", "pkRm"), ("ikmE", "skEm", "pkEm"), ("ikmS", "skSm", "pkSm") })
            {
                if (Hex(v, ikm).Length == 0)
                {
                    continue;                                           // (ikmS: the auth modes only)
                }

                (int derived, byte[] s, byte[] p) = HpkeSession.DeriveKeyPair(suite.Kem, Hex(v, ikm));
                Assert.True(derived == 0, $"{name}: DeriveKeyPair({ikm})");
                Assert.True(s.AsSpan().SequenceEqual(Hex(v, sk)) && p.AsSpan().SequenceEqual(Hex(v, pk)), $"{name}: {sk}, {pk}");
            }

            byte[] info = Hex(v, "info");
            byte[]? psk = OrNull(Hex(v, "psk"));
            byte[]? pskId = OrNull(Hex(v, "psk_id"));
            using var sender = new HpkeSession();
            (long n, byte[] enc) = sender.Sender(suite, Hex(v, "pkRm"), info, psk, pskId, OrNull(Hex(v, "skSm")), Hex(v, "ikmE"));
            Assert.True(n == Hex(v, "enc").Length && enc.AsSpan().SequenceEqual(Hex(v, "enc")), $"{name}: enc ({n})");
            Assert.True(sender.Key.AsSpan().SequenceEqual(Hex(v, "key")), $"{name}: key");
            Assert.True(sender.ExporterSecret.AsSpan().SequenceEqual(Hex(v, "exporter_secret")), $"{name}: exporter_secret");
            if (suite.Aead != 0xFFFF)
            {
                Assert.True(sender.BaseNonce.AsSpan().SequenceEqual(Hex(v, "base_nonce")), $"{name}: base_nonce");
            }

            using var receiver = new HpkeSession();
            Assert.True(receiver.Receiver(suite, enc, Hex(v, "skRm"), info, psk, pskId, OrNull(Hex(v, "pkSm"))) == 0, $"{name}: the recipient");
            Assert.True(receiver.Key.AsSpan().SequenceEqual(sender.Key) && receiver.ExporterSecret.AsSpan().SequenceEqual(sender.ExporterSecret), $"{name}: the recipient's secrets");
            setups++;

            ulong sequence = 0;
            foreach (JsonElement e in v.GetProperty("encryptions").EnumerateArray())
            {
                byte[] aad = Hex(e, "aad"), pt = Hex(e, "pt"), ct = Hex(e, "ct");
                (long sealedLength, byte[] sealedOctets) = sender.Seal(aad, pt);
                Assert.True(sealedLength == ct.Length && sealedOctets.AsSpan().SequenceEqual(ct), $"{name}: message {sequence} sealed");
                (long openedLength, byte[] opened) = receiver.Open(aad, ct);
                Assert.True(openedLength == pt.Length && opened.AsSpan().SequenceEqual(pt), $"{name}: message {sequence} opened");
                sequence++;
                messages++;
            }

            Assert.Equal(sequence, sender.Context->Sequence);
            Assert.Equal(sequence, receiver.Context->Sequence);
            foreach (JsonElement e in v.GetProperty("exports").EnumerateArray())
            {
                byte[] value = Hex(e, "exported_value");
                Assert.True(sender.Export(Hex(e, "exporter_context"), value.Length) is (0, byte[] s) && s.AsSpan().SequenceEqual(value), $"{name}: the sender's export");
                Assert.True(receiver.Export(Hex(e, "exporter_context"), value.Length) is (0, byte[] r) && r.AsSpan().SequenceEqual(value), $"{name}: the recipient's export");
                exports++;
            }
        }

        Assert.Equal(128, setups);
        Assert.Equal(96 * 257, messages);
        Assert.Equal(128 * 3, exports);
    }

    /// <summary>
    /// The reference (<see cref="HpkeReference"/>) is held to the same vectors before it judges
    /// the library: its DeriveKeyPair, Encap (AuthEncap) from ikmE, Decap, KeySchedule (key,
    /// base_nonce, exporter_secret, and the vector's shared_secret), each message's nonce and
    /// ciphertext, and the exports.
    /// </summary>
    [Fact]
    public void TheReferenceMatchesTheCfrgVectors()
    {
        Platform.RequireLinuxX64();
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(Vectors.Path("cfrg/hpke-test-vectors.json")));
        int checkedVectors = 0;
        foreach (JsonElement v in document.RootElement.EnumerateArray())
        {
            HpkeSuite suite = SuiteOf(v);
            HpkeReference.Kem kem = HpkeReference.Kems[suite.Kem];
            (byte[] skR, byte[] pkR) = HpkeReference.DeriveKeyPair(kem, Hex(v, "ikmR"));
            Assert.Equal(Hex(v, "skRm"), skR);
            Assert.Equal(Hex(v, "pkRm"), pkR);
            byte[]? skS = OrNull(Hex(v, "skSm"));
            (byte[] shared, byte[] enc) = HpkeReference.Encap(kem, pkR, Hex(v, "ikmE"), skS)!.Value;
            Assert.Equal(Hex(v, "shared_secret"), shared);
            Assert.Equal(Hex(v, "enc"), enc);
            Assert.Equal(shared, HpkeReference.Decap(kem, enc, skR, OrNull(Hex(v, "pkSm"))));
            HpkeReference.Context c = HpkeReference.KeySchedule(suite.Kem, suite.Kdf, suite.Aead, suite.Mode, shared, Hex(v, "info"), Hex(v, "psk"), Hex(v, "psk_id"));
            Assert.Equal(Hex(v, "key"), c.Key);
            Assert.Equal(Hex(v, "exporter_secret"), c.ExporterSecret);
            ulong sequence = 0;
            foreach (JsonElement e in v.GetProperty("encryptions").EnumerateArray())
            {
                Assert.Equal(Hex(e, "nonce"), HpkeReference.Nonce(c.BaseNonce, sequence));
                Assert.Equal(Hex(e, "ct"), HpkeReference.Seal(suite.Aead, c, sequence, Hex(e, "aad"), Hex(e, "pt")));
                sequence++;
            }

            foreach (JsonElement e in v.GetProperty("exports").EnumerateArray())
            {
                Assert.Equal(Hex(e, "exported_value"), HpkeReference.Export(suite.Kem, suite.Kdf, suite.Aead, c, Hex(e, "exporter_context"), e.GetProperty("L").GetInt32()));
            }

            checkedVectors++;
        }

        Assert.Equal(128, checkedVectors);
    }

    /// <summary>
    /// Every suite and mode the library has - 5 KEMs, 3 KDFs, 4 AEADs, 4 modes: 240, DHKEM(P-384)
    /// and HKDF-SHA384 among them, which the CFRG's vectors lack - against the reference, on
    /// random keys and inputs: both DeriveKeyPairs agree; the library's sender (its ephemeral key
    /// from an ikm) makes the reference's enc and secrets; the library's recipient the same; three
    /// messages (0, 1 and 300 octets) sealed by the library open by the reference at their
    /// sequence numbers, and a fourth sealed by the reference opens by the library after them;
    /// exports of 1, Nh and 255 Nh octets agree from both sides, and 255 Nh + 1 is refused.
    /// </summary>
    [Fact]
    [Requirement("RFC9180-4-11#1", "RFC9180-4.1-7", "RFC9180-5.3-1", "RFC9180-7.1.5-2#1")]
    public void MatchesTheReferenceInEverySuite()
    {
        Platform.RequireLinuxX64();
        int suites = 0;
        foreach (ushort kemId in Kems)
        {
            HpkeReference.Kem kem = HpkeReference.Kems[kemId];
            foreach (ushort kdf in Kdfs)
            {
                foreach (ushort aead in Aeads)
                {
                    for (byte mode = 0; mode <= 3; mode++)
                    {
                        var suite = new HpkeSuite(kemId, kdf, aead, mode);
                        string name = $"{kemId:x4}/{kdf}/{aead:x4} mode {mode}";
                        byte[] ikmR = RandomNumberGenerator.GetBytes(kem.Nsk), ikmE = RandomNumberGenerator.GetBytes(kem.Nsk + mode);
                        (byte[] skR, byte[] pkR) = HpkeReference.DeriveKeyPair(kem, ikmR);
                        (int answer, byte[] librarySk, byte[] libraryPk) = HpkeSession.DeriveKeyPair(kemId, ikmR);
                        Assert.True(answer == 0 && librarySk.AsSpan().SequenceEqual(skR) && libraryPk.AsSpan().SequenceEqual(pkR), $"{name}: DeriveKeyPair");
                        byte[]? skS = null, pkS = null;
                        if ((mode & 2) != 0)
                        {
                            (skS, pkS) = HpkeReference.DeriveKeyPair(kem, RandomNumberGenerator.GetBytes(kem.Nsk));
                        }

                        byte[]? psk = (mode & 1) != 0 ? RandomNumberGenerator.GetBytes(32 + mode * 7) : null;
                        byte[]? pskId = (mode & 1) != 0 ? RandomNumberGenerator.GetBytes(1 + mode) : null;
                        byte[] info = RandomNumberGenerator.GetBytes(mode * 37);

                        using var sender = new HpkeSession();
                        (long n, byte[] enc) = sender.Sender(suite, pkR, info, psk, pskId, skS, ikmE);
                        Assert.True(n == kem.Npk, $"{name}: the sender ({n})");
                        (byte[] shared, byte[] referenceEnc) = HpkeReference.Encap(kem, pkR, ikmE, skS)!.Value;
                        Assert.True(enc.AsSpan().SequenceEqual(referenceEnc), $"{name}: enc");
                        HpkeReference.Context c = HpkeReference.KeySchedule(kemId, kdf, aead, mode, shared, info, psk ?? [], pskId ?? []);
                        Assert.True(sender.Key.AsSpan().SequenceEqual(c.Key) && sender.ExporterSecret.AsSpan().SequenceEqual(c.ExporterSecret), $"{name}: the sender's secrets");
                        using var receiver = new HpkeSession();
                        Assert.True(receiver.Receiver(suite, enc, skR, info, psk, pskId, pkS) == 0, $"{name}: the recipient");
                        Assert.True(receiver.Key.AsSpan().SequenceEqual(c.Key) && receiver.ExporterSecret.AsSpan().SequenceEqual(c.ExporterSecret), $"{name}: the recipient's secrets");
                        Assert.Equal(c.BaseNonce.Length == 0 ? new byte[12] : c.BaseNonce, sender.BaseNonce);

                        if (aead != 0xFFFF)
                        {
                            ulong sequence = 0;
                            foreach (int length in new[] { 0, 1, 300 })
                            {
                                byte[] aad = RandomNumberGenerator.GetBytes(length % 17);
                                byte[] pt = RandomNumberGenerator.GetBytes(length);
                                (long sealedLength, byte[] ct) = sender.Seal(aad, pt);
                                Assert.True(sealedLength == length + 16, $"{name}: seal {length}");
                                Assert.True(HpkeReference.Open(aead, c, sequence, aad, ct) is byte[] back && back.AsSpan().SequenceEqual(pt), $"{name}: the reference opens {length}");
                                Assert.True(receiver.Open(aad, ct) is (long m, byte[] o) && m == length && o.AsSpan().SequenceEqual(pt), $"{name}: we open {length}");
                                sequence++;
                            }

                            byte[] last = RandomNumberGenerator.GetBytes(57);
                            Assert.True(receiver.Open([7], HpkeReference.Seal(aead, c, sequence, [7], last)) is (57, byte[] opened) && opened.AsSpan().SequenceEqual(last), $"{name}: the reference's message");
                        }

                        int nh = HpkeReference.Nh(HpkeReference.KdfHash(kdf));
                        byte[] exporterContext = RandomNumberGenerator.GetBytes(mode * 11);
                        foreach (int length in new[] { 1, nh, 255 * nh })
                        {
                            byte[] expected = HpkeReference.Export(kemId, kdf, aead, c, exporterContext, length);
                            Assert.True(sender.Export(exporterContext, length) is (0, byte[] s) && s.AsSpan().SequenceEqual(expected), $"{name}: the sender's export of {length}");
                            Assert.True(receiver.Export(exporterContext, length) is (0, byte[] r) && r.AsSpan().SequenceEqual(expected), $"{name}: the recipient's export of {length}");
                        }

                        Assert.Equal(-1, sender.Export(exporterContext, 255 * nh + 1).Answer);
                        suites++;
                    }
                }
            }
        }

        Assert.Equal(240, suites);
    }

    /// <summary>
    /// Without an ikm the sender draws its ephemeral key's Nsk octets from the random source
    /// (7.1.3's GenerateKeyPair through DeriveKeyPair): one draw of Nsk octets for each KEM, the
    /// recipient decapsulates it and opens what it sealed, and two setups never share an enc. A
    /// random source that fails is -3, the context wiped.
    /// </summary>
    [Fact]
    [Requirement("RFC9180-9.2.3-2")]
    public void DrawsItsEphemeralKeyFromItsRandomSource()
    {
        Platform.RequireLinuxX64();
        foreach (ushort kemId in Kems)
        {
            HpkeReference.Kem kem = HpkeReference.Kems[kemId];
            var suite = new HpkeSuite(kemId, 1, 1, 0);
            (byte[] skR, byte[] pkR) = HpkeReference.DeriveKeyPair(kem, RandomNumberGenerator.GetBytes(kem.Nsk));
            using var random = new HpkeRandom();
            using var sender = new HpkeSession();
            (long n, byte[] enc) = sender.Sender(suite, pkR, random: random);
            Assert.Equal(kem.Npk, n);
            Assert.Equal(1ul, random.Calls);
            Assert.Equal((ulong)kem.Nsk, random.LastLength);
            using var receiver = new HpkeSession();
            Assert.Equal(0, receiver.Receiver(suite, enc, skR));
            (long sealedLength, byte[] ct) = sender.Seal([], "drawn"u8.ToArray());
            Assert.Equal(21, sealedLength);
            Assert.True(receiver.Open([], ct) is (5, byte[] pt) && pt.AsSpan().SequenceEqual("drawn"u8));
            using var again = new HpkeSession();
            Assert.False(again.Sender(suite, pkR, random: random).Enc.AsSpan().SequenceEqual(enc));

            random.Fails = true;
            using var failed = new HpkeSession();
            failed.Context->Role = 1;                                   // (a context set up before)
            Assert.Equal(-3, failed.Sender(suite, pkR, random: random).Answer);
            Assert.True(failed.Octets.All(o => o == 0), $"{kemId:x4}: the context after -3");
        }
    }

    /// <summary>The parameters of a valid setup for a refusal test to break one at a time.</summary>
    /// <param name="kemId">kem_id.</param>
    /// <returns>The KEM, the recipient's keys and the sender's.</returns>
    private static (HpkeReference.Kem Kem, byte[] SkR, byte[] PkR, byte[] SkS, byte[] PkS) Keys(ushort kemId)
    {
        HpkeReference.Kem kem = HpkeReference.Kems[kemId];
        (byte[] skR, byte[] pkR) = HpkeReference.DeriveKeyPair(kem, RandomNumberGenerator.GetBytes(kem.Nsk));
        (byte[] skS, byte[] pkS) = HpkeReference.DeriveKeyPair(kem, RandomNumberGenerator.GetBytes(kem.Nsk));
        return (kem, skR, pkR, skS, pkS);
    }

    /// <summary>
    /// What the setups refuse of their parameters (-1, the context wiped): an unknown kem, kdf or
    /// aead (0 among them), a mode past 3, each reserved field; a length without its pointer
    /// (info, psk, psk_id, peer, key, ikm); 5.1.2's VerifyPSKInputs - a psk without its psk_id and
    /// the other way, PSK inputs in a mode without them, none in a mode that needs them - and a
    /// PSK of 31 octets in psk and auth_psk modes (5.1.2-3, 5.1.4-3: 32 is taken in both); the sender: a pkR of another length, an auth mode without
    /// skS or with one of another length, a key in a mode that takes none, an ikm under Nsk
    /// octets (Nsk is taken), neither an ikm nor a random source, enc NULL with its room claimed;
    /// the recipient: an skR of another length, an ikm, an auth mode without pkS, a pkS in a mode
    /// that takes none. enc's room under Npk is -2 and leaves the context as it was.
    /// </summary>
    [Fact]
    [Requirement("RFC9180-5.1-4#1", "RFC9180-5.1-4#2", "RFC9180-5.1.2-3#1", "RFC9180-9.5-1#1", "RFC9180-7.1.3-1#1",
        "RFC9180-5.1.4-3#1")]
    public void RefusesParametersRfc9180Refuses()
    {
        Platform.RequireLinuxX64();
        (HpkeReference.Kem kem, byte[] skR, byte[] pkR, byte[] skS, byte[] pkS) = Keys(0x0020);
        byte[] ikm = RandomNumberGenerator.GetBytes(32);
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        byte[] pskId = [1, 2, 3];
        var basic = new HpkeSuite(0x0020, 1, 1, 0);
        var pskMode = basic with { Mode = 1 };
        var auth = basic with { Mode = 2 };
        foreach ((string what, Func<HpkeSession, long> setup) in new (string, Func<HpkeSession, long>)[]
        {
            ("kem 0x0013", s => s.Sender(basic with { Kem = 0x0013 }, pkR, ikm: ikm).Answer),
            ("kem 0", s => s.Sender(basic with { Kem = 0 }, pkR, ikm: ikm).Answer),
            ("kdf 0", s => s.Sender(basic with { Kdf = 0 }, pkR, ikm: ikm).Answer),
            ("kdf 4", s => s.Sender(basic with { Kdf = 4 }, pkR, ikm: ikm).Answer),
            ("aead 0", s => s.Sender(basic with { Aead = 0 }, pkR, ikm: ikm).Answer),
            ("aead 4", s => s.Sender(basic with { Aead = 4 }, pkR, ikm: ikm).Answer),
            ("mode 4", s => s.Sender(basic with { Mode = 4 }, pkR, ikm: ikm).Answer),
            ("reserved0", s => s.Sender(basic, pkR, ikm: ikm, edit: h => ((HpkeParams*)h)->Reserved0 = 1).Answer),
            ("reserved[0]", s => s.Sender(basic, pkR, ikm: ikm, edit: h => ((HpkeParams*)h)->Reserved[0] = 1).Answer),
            ("reserved[1]", s => s.Sender(basic, pkR, ikm: ikm, edit: h => ((HpkeParams*)h)->Reserved[1] = 1UL << 63).Answer),
            ("info's length alone", s => s.Sender(basic, pkR, ikm: ikm, edit: h => ((HpkeParams*)h)->InfoLength = 1).Answer),
            ("psk's length alone", s => s.Sender(pskMode, pkR, pskId: pskId, ikm: ikm, edit: h => ((HpkeParams*)h)->PskLength = 32).Answer),
            ("psk_id's length alone", s => s.Sender(pskMode, pkR, psk: psk, ikm: ikm, edit: h => ((HpkeParams*)h)->PskIdLength = 3).Answer),
            ("peer's length alone", s => s.Sender(basic, null, ikm: ikm, edit: h => ((HpkeParams*)h)->PeerLength = 32).Answer),
            ("key's length alone", s => s.Sender(auth, pkR, ikm: ikm, edit: h => ((HpkeParams*)h)->KeyLength = 32).Answer),
            ("ikm's length alone", s => s.Sender(basic, pkR, edit: h => ((HpkeParams*)h)->IkmLength = 32).Answer),
            ("a psk without its psk_id", s => s.Sender(pskMode, pkR, psk: psk, ikm: ikm).Answer),
            ("a psk_id without its psk", s => s.Sender(pskMode, pkR, pskId: pskId, ikm: ikm).Answer),
            ("PSK inputs in base mode", s => s.Sender(basic, pkR, psk: psk, pskId: pskId, ikm: ikm).Answer),
            ("PSK inputs in auth mode", s => s.Sender(auth, pkR, psk: psk, pskId: pskId, skS: skS, ikm: ikm).Answer),
            ("no PSK in psk mode", s => s.Sender(pskMode, pkR, ikm: ikm).Answer),
            ("no PSK in auth_psk mode", s => s.Sender(basic with { Mode = 3 }, pkR, skS: skS, ikm: ikm).Answer),
            ("a PSK of 31 octets", s => s.Sender(pskMode, pkR, psk: psk[..31], pskId: pskId, ikm: ikm).Answer),
            ("a PSK of 31 octets in auth_psk mode", s => s.Sender(basic with { Mode = 3 }, pkR, psk: psk[..31], pskId: pskId, skS: skS, ikm: ikm).Answer),
            ("a pkR of 31 octets", s => s.Sender(basic, pkR[..31], ikm: ikm).Answer),
            ("a pkR of 33 octets", s => s.Sender(basic, [.. pkR, 0], ikm: ikm).Answer),
            ("auth without skS", s => s.Sender(auth, pkR, ikm: ikm).Answer),
            ("auth with an skS of 31 octets", s => s.Sender(auth, pkR, skS: skS[..31], ikm: ikm).Answer),
            ("base with a key", s => s.Sender(basic, pkR, skS: skS, ikm: ikm).Answer),
            ("an ikm of 31 octets", s => s.Sender(basic, pkR, ikm: ikm[..31]).Answer),
            ("no ikm, no random source", s => s.Sender(basic, pkR).Answer),
            ("enc NULL", s => s.Sender(basic, pkR, ikm: ikm, noEnc: true).Answer),
            ("a recipient's skR of 31 octets", s => s.Receiver(basic, pkS, skR[..31])),
            ("a recipient given an ikm", s => s.Receiver(basic, pkS, skR, edit: h => { ((HpkeParams*)h)->Ikm = (byte*)1; ((HpkeParams*)h)->IkmLength = 32; })),
            ("a recipient in auth mode without pkS", s => s.Receiver(auth, pkS, skR)),
            ("a recipient in base mode given pkS", s => s.Receiver(basic, pkS, skR, pkS: pkS)),
            ("a recipient's PSK of 31 octets", s => s.Receiver(pskMode, pkS, skR, psk: psk[..31], pskId: pskId)),
            ("a recipient's PSK of 31 octets in auth_psk mode", s => s.Receiver(basic with { Mode = 3 }, pkS, skR, psk: psk[..31], pskId: pskId, pkS: pkS)),
        })
        {
            using var session = new HpkeSession();
            session.Context->Role = 1;                                  // (a context set up before)
            Assert.True(setup(session) == -1, $"{what}: {setup(session)}");
            Assert.True(session.Octets.All(o => o == 0), $"{what}: the context after -1");
        }

        // the edges taken: a PSK of 32 octets in either mode that has one, an ikm of Nsk
        using (var session = new HpkeSession())
        {
            Assert.Equal(32, session.Sender(pskMode, pkR, psk: psk, pskId: pskId, ikm: ikm).Answer);
        }

        using (var session = new HpkeSession())
        {
            Assert.Equal(32, session.Sender(basic with { Mode = 3 }, pkR, psk: psk, pskId: pskId, skS: skS, ikm: ikm).Answer);
        }

        // enc's room one short: -2, the context as it was
        using (var session = new HpkeSession())
        {
            session.Context->Role = 2;
            session.Context->Sequence = 7;
            byte[] before = session.Octets;
            Assert.Equal(-2, session.Sender(basic, pkR, ikm: ikm, capacity: 31).Answer);
            Assert.Equal(before, session.Octets);
        }
    }

    /// <summary>
    /// The keys 7.1.4 refuses (-1, the context wiped): an X25519 or X448 pkR of small order (the
    /// zero u: an all-zero DH output) at the sender, the same enc and pkS at the recipient; a NIST
    /// pkR or enc off its curve, compressed, or with a coordinate past p; an enc of another length
    /// or NULL; an skR or skS out of range (0, and all ones: n and over).
    /// </summary>
    [Fact]
    [Requirement("RFC9180-7.1.4-1#1", "RFC9180-7.1.4-1#2", "RFC9180-7.1.4-1#3", "RFC9180-7.1.4-2#1", "RFC9180-7.1.4-3#1",
        "RFC9180-7.1.4-3#2", "RFC9180-7.1.2-4", "RFC9180-4.1-10", "RFC9180-5.1-3", "RFC9180-7.1.1-3", "RFC9180-7.1.4-2#2")]
    public void RefusesKeysThatDoNotValidate()
    {
        Platform.RequireLinuxX64();
        foreach (ushort kemId in Kems)
        {
            (HpkeReference.Kem kem, byte[] skR, byte[] pkR, byte[] skS, byte[] pkS) = Keys(kemId);
            var basic = new HpkeSuite(kemId, 1, 1, 0);
            var auth = basic with { Mode = 2 };
            byte[] ikm = RandomNumberGenerator.GetBytes(kem.Nsk);
            var bad = new List<(string, byte[])>();
            if (kem.Mask == 0)
            {
                bad.Add(("the zero u", new byte[kem.Npk]));
                byte[] one = new byte[kem.Npk];
                one[0] = 1;
                bad.Add(("u = 1", one));
            }
            else
            {
                byte[] offCurve = [.. pkR];
                offCurve[^1] ^= 1;
                bad.Add(("a point off the curve", offCurve));
                byte[] compressed = [.. pkR];
                compressed[0] = 0x02;
                bad.Add(("a compressed form", compressed));
                byte[] past = [.. pkR];
                past.AsSpan(1, (kem.Npk - 1) / 2).Fill(0xFF);
                bad.Add(("an x past p", past));
            }

            foreach ((string what, byte[] key) in bad)
            {
                string name = $"{kemId:x4}: {what}";
                using var sender = new HpkeSession();
                Assert.True(sender.Sender(basic, key, ikm: ikm).Answer == -1, $"{name} as pkR");
                Assert.True(sender.Octets.All(o => o == 0), $"{name}: the sender's context");
                using var receiver = new HpkeSession();
                Assert.True(receiver.Receiver(basic, key, skR) == -1, $"{name} as enc");
                Assert.True(receiver.Octets.All(o => o == 0), $"{name}: the recipient's context");
                (long n, byte[] enc) = new HpkeSession().Sender(auth, pkR, skS: skS, ikm: ikm);
                Assert.Equal(kem.Npk, n);
                using var authReceiver = new HpkeSession();
                Assert.True(authReceiver.Receiver(auth, enc, skR, pkS: key) == -1, $"{name} as pkS");
            }

            // enc of another length, or NULL with its length
            using (var receiver = new HpkeSession())
            {
                Assert.Equal(-1, receiver.Receiver(basic, pkS[..^1], skR));
                Assert.Equal(-1, receiver.Receiver(basic, [.. pkS, 0], skR));
                Assert.Equal(-1, receiver.Receiver(basic, null, skR, encLength: kem.Npk));
            }

            // private keys out of range: a NIST scalar of 0 or of all ones (n and over; P-521's
            // first octet past 01); X448's and X25519's are clamped into range (any octets are a key)
            if (kem.Mask != 0)
            {
                foreach (byte[] key in new[] { new byte[kem.Nsk], Enumerable.Repeat((byte)0xFF, kem.Nsk).ToArray() })
                {
                    using var receiver = new HpkeSession();
                    Assert.Equal(-1, receiver.Receiver(basic, pkS, key));
                    using var sender = new HpkeSession();
                    Assert.Equal(-1, sender.Sender(auth, pkR, skS: key, ikm: ikm).Answer);
                }
            }
        }
    }

    /// <summary>
    /// Seal and Open by their rules (5.2): the wrong role (a recipient's context never seals, a
    /// sender's never opens), an export-only context, one never set up, a sequence at 2^64 - 1
    /// (2^64 - 2 is the last taken), lengths without their pointers, no out (seal; open's when it
    /// has octets to write - none for an empty plaintext), a ciphertext under 16 octets, a
    /// plaintext one octet past the AEAD's limit, each -1 with the sequence kept; a tag that fails
    /// is -1 with the output zeroed and the sequence kept
    /// (the untouched message opens next); in place (out = in) both ways.
    /// </summary>
    [Fact]
    [Requirement("RFC9180-5.2-6#2", "RFC9180-5.2-13#1", "RFC9180-5.2-13#2", "RFC9180-5.2-14", "RFC9180-9.7.1-1#1")]
    public void SealsAndOpensByTheirRules()
    {
        Platform.RequireLinuxX64();
        foreach (ushort aead in new ushort[] { 1, 2, 3 })
        {
            (HpkeReference.Kem kem, byte[] skR, byte[] pkR, _, _) = Keys(0x0010);
            var suite = new HpkeSuite(0x0010, 2, aead, 0);
            using var sender = new HpkeSession();
            (_, byte[] enc) = sender.Sender(suite, pkR, ikm: RandomNumberGenerator.GetBytes(32));
            using var receiver = new HpkeSession();
            Assert.Equal(0, receiver.Receiver(suite, enc, skR));

            Assert.Equal(-1, receiver.Seal([], [1]).Answer);
            Assert.Equal(-1, sender.Open([], new byte[17]).Answer);
            using (var none = new HpkeSession())
            {
                Assert.Equal(-1, none.Seal([], [1]).Answer);
                Assert.Equal(-1, none.Open([], new byte[17]).Answer);
            }

            // pointers: a length without its octets; no out
            fixed (byte* p = new byte[64])
            {
                Assert.Equal(-1, Native.HpkeSeal(sender.Context, null, 1, p, 1, p));
                Assert.Equal(-1, Native.HpkeSeal(sender.Context, p, 1, null, 1, p));
                Assert.Equal(-1, Native.HpkeSeal(sender.Context, p, 1, p, 1, null));
                Assert.Equal(-1, Native.HpkeSeal(sender.Context, p, 0, p, 0, null));
                Assert.Equal(-1, Native.HpkeOpen(receiver.Context, null, 1, p, 17, p));
                Assert.Equal(-1, Native.HpkeOpen(receiver.Context, p, 1, null, 17, p));
                Assert.Equal(-1, Native.HpkeOpen(receiver.Context, p, 0, p, 17, null));
                Assert.Equal(-1, Native.HpkeOpen(receiver.Context, p, 0, p, 15, p));
            }

            // a length one past the AEAD's limit (AES-GCM's 2^36 - 32 octets, ChaCha20Poly1305's
            // 2^38 - 64): the AEAD refuses it before reading a byte, so a short buffer is safe
            ulong limit = aead == 3 ? 0x3FFFFFFFC0UL : 0xFFFFFFFE0UL;
            fixed (byte* p = new byte[64])
            {
                Assert.Equal(-1, Native.HpkeSeal(sender.Context, null, 0, p, (nuint)(limit + 1), p));
            }

            Assert.Equal(0ul, sender.Context->Sequence);
            Assert.Equal(0ul, receiver.Context->Sequence);

            // an empty plaintext: open with no out at all
            (long emptyLength, byte[] empty) = sender.Seal([9], []);
            Assert.Equal(16, emptyLength);
            fixed (byte* a = new byte[] { 9 }, c = empty)
            {
                Assert.Equal(0, Native.HpkeOpen(receiver.Context, a, 1, c, 16, null));
            }

            // a tag that fails: zeros out, the sequence kept; the message itself opens after
            (_, byte[] ct) = sender.Seal([1, 2], "a message"u8.ToArray());
            byte[] tampered = [.. ct];
            tampered[^1] ^= 0x80;
            (long failed, byte[] zeros) = receiver.Open([1, 2], tampered);
            Assert.Equal(-1, failed);
            Assert.True(zeros.All(o => o == 0));
            Assert.Equal(1ul, receiver.Context->Sequence);
            Assert.Equal(-1, receiver.Open([1, 3], ct).Answer);           // the aad is bound too
            Assert.True(receiver.Open([1, 2], ct) is (9, byte[] pt) && pt.AsSpan().SequenceEqual("a message"u8));

            // in place: out = in
            byte[] buffer = new byte[40];
            "in place"u8.CopyTo(buffer);
            fixed (byte* b = buffer)
            {
                Assert.Equal(24, Native.HpkeSeal(sender.Context, null, 0, b, 8, b));
                Assert.Equal(8, Native.HpkeOpen(receiver.Context, null, 0, b, 24, b));
            }

            Assert.True(buffer.AsSpan(0, 8).SequenceEqual("in place"u8));

            // the sequence's end: 2^64 - 2 is the last message, both ways
            sender.Context->Sequence = ulong.MaxValue - 1;
            receiver.Context->Sequence = ulong.MaxValue - 1;
            (long lastLength, byte[] lastCt) = sender.Seal([], [5]);
            Assert.Equal(17, lastLength);
            Assert.Equal(ulong.MaxValue, sender.Context->Sequence);
            Assert.Equal(-1, sender.Seal([], [5]).Answer);
            Assert.True(receiver.Open([], lastCt) is (1, byte[] five) && five[0] == 5);
            Assert.Equal(-1, receiver.Open([], lastCt).Answer);
            Assert.Equal(ulong.MaxValue, receiver.Context->Sequence);
        }

        // export-only: neither seals nor opens
        (_, byte[] skR2, byte[] pkR2, _, _) = Keys(0x0020);
        var exportOnly = new HpkeSuite(0x0020, 1, 0xFFFF, 0);
        using var exporter = new HpkeSession();
        (_, byte[] enc2) = exporter.Sender(exportOnly, pkR2, ikm: RandomNumberGenerator.GetBytes(32));
        using var exportReceiver = new HpkeSession();
        Assert.Equal(0, exportReceiver.Receiver(exportOnly, enc2, skR2));
        Assert.Equal(-1, exporter.Seal([], [1]).Answer);
        Assert.Equal(-1, exportReceiver.Open([], new byte[17]).Answer);
        Assert.Equal(0u, exporter.Context->KeyLength);
    }

    /// <summary>
    /// Export by its rules (5.3): a context never set up (or wiped) is -1; L up to 255 Nh is
    /// taken and one more refused (HKDF's bound) for each KDF; an exporter context's length
    /// without its pointer is -1; no out for octets is -1, and none for 0 octets is taken; an
    /// empty exporter context (NULL with 0) is the reference's "".
    /// </summary>
    [Fact]
    [Requirement("RFC9180-5.3-1")]
    public void ExportsByItsRules()
    {
        Platform.RequireLinuxX64();
        foreach (ushort kdf in Kdfs)
        {
            (HpkeReference.Kem kem, byte[] skR, byte[] pkR, _, _) = Keys(0x0021);
            var suite = new HpkeSuite(0x0021, kdf, 0xFFFF, 0);
            byte[] ikm = RandomNumberGenerator.GetBytes(56);
            using var sender = new HpkeSession();
            (_, byte[] enc) = sender.Sender(suite, pkR, ikm: ikm);
            int nh = HpkeReference.Nh(HpkeReference.KdfHash(kdf));
            Assert.Equal(0, sender.Export([], 255 * nh).Answer);
            Assert.Equal(-1, sender.Export([], 255 * nh + 1).Answer);
            (byte[] shared, _) = HpkeReference.Encap(kem, pkR, ikm, null)!.Value;
            HpkeReference.Context c = HpkeReference.KeySchedule(0x0021, kdf, 0xFFFF, 0, shared, [], [], []);
            Assert.Equal(HpkeReference.Export(0x0021, kdf, 0xFFFF, c, [], 42), sender.Export([], 42).Output);
            byte[] o = new byte[8];
            fixed (byte* p = o)
            {
                Assert.Equal(-1, Native.HpkeExport(sender.Context, null, 1, p, 8));
                Assert.Equal(-1, Native.HpkeExport(sender.Context, p, 0, null, 8));
                Assert.Equal(0, Native.HpkeExport(sender.Context, p, 0, null, 0));
            }
        }

        using var none = new HpkeSession();
        Assert.Equal(-1, none.Export([], 1).Answer);
        none.Context->Role = 3;                                         // (no role of HPKE's)
        Assert.Equal(-1, none.Export([], 1).Answer);
    }

    /// <summary>
    /// DeriveKeyPair by its rules (7.1.3): an unknown kem, an ikm NULL or shorter than Nsk, and
    /// either output NULL are -1; an ikm of Nsk octets (and longer) is taken; the same ikm makes
    /// the same pair, another a different one.
    /// </summary>
    [Fact]
    [Requirement("RFC9180-4-2.1.2.2", "RFC9180-7.1.3-1#1", "RFC9180-7.1.3-1#2")]
    public void DerivesKeyPairsByItsRules()
    {
        Platform.RequireLinuxX64();
        foreach (ushort kemId in Kems)
        {
            HpkeReference.Kem kem = HpkeReference.Kems[kemId];
            byte[] ikm = RandomNumberGenerator.GetBytes(kem.Nsk + 5);
            Assert.Equal(-1, HpkeSession.DeriveKeyPair(kemId, ikm[..(kem.Nsk - 1)]).Answer);
            Assert.Equal(-1, HpkeSession.DeriveKeyPair(kemId, null).Answer);
            (int a, byte[] sk, byte[] pk) = HpkeSession.DeriveKeyPair(kemId, ikm[..kem.Nsk]);
            Assert.Equal(0, a);
            Assert.Equal(HpkeReference.DeriveKeyPair(kem, ikm[..kem.Nsk]).Pk, pk);
            Assert.Equal(sk, HpkeSession.DeriveKeyPair(kemId, ikm[..kem.Nsk]).Sk);
            Assert.NotEqual(pk, HpkeSession.DeriveKeyPair(kemId, ikm).Pk);
            fixed (byte* i = ikm, s = new byte[66], p = new byte[133])
            {
                Assert.Equal(-1, Native.HpkeDeriveKeyPair(kemId, i, (nuint)kem.Nsk, null, p));
                Assert.Equal(-1, Native.HpkeDeriveKeyPair(kemId, i, (nuint)kem.Nsk, s, null));
            }
        }

        Assert.Equal(-1, HpkeSession.DeriveKeyPair(0x0013, new byte[66]).Answer);
        Assert.Equal(-1, HpkeSession.DeriveKeyPair(0, new byte[66]).Answer);
    }

    /// <summary>httpasm_hpke_wipe zeroes a context whole: after it nothing seals, opens or
    /// exports with it.</summary>
    [Fact]
    public void WipesAContext()
    {
        Platform.RequireLinuxX64();
        (_, byte[] skR, byte[] pkR, _, _) = Keys(0x0012);
        var suite = new HpkeSuite(0x0012, 3, 2, 0);
        using var sender = new HpkeSession();
        (_, byte[] enc) = sender.Sender(suite, pkR, ikm: RandomNumberGenerator.GetBytes(66));
        using var receiver = new HpkeSession();
        Assert.Equal(0, receiver.Receiver(suite, enc, skR));
        Native.HpkeWipe(sender.Context);
        Native.HpkeWipe(receiver.Context);
        Assert.True(sender.Octets.All(o => o == 0) && receiver.Octets.All(o => o == 0));
        Assert.Equal(-1, sender.Seal([], [1]).Answer);
        Assert.Equal(-1, receiver.Open([], new byte[17]).Answer);
        Assert.Equal(-1, sender.Export([], 1).Answer);
    }
}
