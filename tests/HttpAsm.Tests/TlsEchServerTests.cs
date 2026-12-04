using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Encrypted Client Hello's server side (RFC 9849, M2 step 4f5: tls/ech.asm, the server engine's
/// ECH step, tls/config.asm's ECH keys, crypto/hpke.asm's public key), a shared-mode server,
/// against the tests' client written apart from the engine (<see cref="TlsTestClient"/> with a
/// <see cref="TlsEchOffer"/>: HPKE by <see cref="HpkeReference"/>, ECH's encodings and
/// confirmations by <see cref="EchReference"/>): the ECHConfig maker held to the reference's
/// encoding and to every refusal it documents; a configuration's keys and retry list checked by
/// init; ECH accepted under every DHKEM, KDF and AEAD, confirmed in the ServerHello (and in a
/// HelloRetryRequest), the inner hello answered (its name, its PSK, its 0-RTT); ECH rejected
/// (an unknown config_id, another key, a suite the config does not list, a payload or enc that
/// does not open, GREASE) with the outer hello answered and retry_configs sent; every rule
/// RFC 9849 5.1, 7, 7.1 and 7.1.1 makes a server enforce, by its alert.
/// </summary>
public sealed unsafe class TlsEchServerTests
{
    /// <summary>The server's credential.</summary>
    private static readonly TlsInteropTests.Credential P256 = TlsInteropTests.Make("p256");

    /// <summary>The name the inner hello asks for (what ECH hides).</summary>
    private const string Secret = "secret.example";

    /// <summary>The configs' public_name (what the outer hello names).</summary>
    private const string Public = "public.example";

    /// <summary>The five DHKEMs (RFC 9180 7.1).</summary>
    private static readonly ushort[] Kems = [0x0010, 0x0011, 0x0012, 0x0020, 0x0021];

    /// <summary>A server holding a ring's keys (or none), P-256's credential.</summary>
    /// <param name="ring">The ECH keys and retry list, or null for a server without ECH.</param>
    /// <param name="groups">The server's groups (null: the library's).</param>
    /// <param name="maxMessage">max_message (0: the default).</param>
    /// <param name="also">More configuration (a ticket world's, an SNI callback), or null.</param>
    /// <param name="random">The server's random source (null: random octets).</param>
    /// <param name="beforeStart">An edit after config init, before server_init (an output_min
    /// that lies), or null.</param>
    /// <param name="memoryLength">The connection memory's octets (0: config init's).</param>
    /// <returns>The server (its ConfigAnswer 0 unless the ring is refused).</returns>
    private static TlsServerHarness Server(EchKeyRing? ring, ushort[]? groups = null, uint maxMessage = 0, ConfigSetter? also = null,
        RandomScript? random = null, ConfigSetter? beforeStart = null, nuint memoryLength = 0) =>
        new(P256.Key, [P256.Certificate], random: random, groups: groups, maxMessage: maxMessage, beforeStart: beforeStart, memoryLength: memoryLength,
            configure: c =>
            {
                ring?.Install(c);
                also?.Invoke(c);
            });

    /// <summary>A test client asking for <see cref="Secret"/>, offering ECH to a key.</summary>
    /// <param name="key">The key (null: no ECH).</param>
    /// <returns>The client.</returns>
    private static TlsTestClient Client(EchKey? key) => new() { ServerName = Secret, Ech = key is null ? null : new TlsEchOffer(key) };

    /// <summary>An extensions block's entries in a message body (EncryptedExtensions': its
    /// uint16 length, then the block).</summary>
    /// <param name="body">The body.</param>
    /// <returns>Each extension's type and data, in order.</returns>
    private static List<(ushort Type, byte[] Data)> Block(byte[] body)
    {
        var entries = new List<(ushort Type, byte[] Data)>();
        int at = 2;
        while (at < body.Length)
        {
            int n = (body[at + 2] << 8) | body[at + 3];
            entries.Add(((ushort)((body[at] << 8) | body[at + 1]), body[(at + 4)..(at + 4 + n)]));
            at += 4 + n;
        }

        return entries;
    }

    /// <summary>A ClientHello record with one extension type taken out (a hello no builder
    /// makes: a second hello without the first's encrypted_client_hello).</summary>
    /// <param name="record">The hello's record.</param>
    /// <param name="type">The extension type.</param>
    /// <returns>The record without it.</returns>
    private static byte[] Without(byte[] record, ushort type)
    {
        EchReference.Hello hello = EchReference.ReadHello(record[9..], out _);
        hello.Extensions.RemoveAll(e => e.Type == type);
        return TlsTestClient.Plain(22, TlsTestClient.Message(1, EchReference.WriteHello(hello)));
    }

    /// <summary>Asserts the ECH a completed handshake was rejected in: the client's confirmation
    /// failed (or it offered GREASE), the server answered the outer hello (its name), reports
    /// rejected with no retry configs of its own, and sent the ring's list as retry_configs.</summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client.</param>
    /// <param name="ring">The ring (its retry list).</param>
    /// <param name="offered">Whether the client offered real ECH (false: GREASE).</param>
    private static void AssertRejected(TlsServerHarness server, TlsTestClient client, EchKeyRing ring, bool offered = true)
    {
        Assert.Equal(offered ? false : null, client.EchAccepted);
        (int state, byte[]? retry) = server.Ech();
        Assert.Equal(TlsEngine.EchRejected, state);
        Assert.Null(retry);
        Assert.Equal(Public, server.ServerName());
        byte[] list = new ReadOnlySpan<byte>(ring.Retry!.Pointer, ring.Retry.Length).ToArray();
        Assert.Equal(list, Block(client.EncryptedExtensions).Single(e => e.Type == TlsEngine.EchVersion).Data);
    }

    /// <summary>Asserts a completed handshake accepted ECH: the client's confirmation held, the
    /// server answered the inner hello (its name), reports accepted, sent no retry_configs, and
    /// data flows under the keys both sides derived from the inner transcript.</summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client.</param>
    private static void AssertAccepted(TlsServerHarness server, TlsTestClient client)
    {
        Assert.True(client.EchAccepted);
        (int state, byte[]? retry) = server.Ech();
        Assert.Equal(TlsEngine.EchAccepted, state);
        Assert.Null(retry);
        Assert.Equal(Secret, server.ServerName());
        Assert.DoesNotContain(Block(client.EncryptedExtensions), e => e.Type == TlsEngine.EchVersion);
        var data = server.ReceiveAll(client.SealData("inner"u8.ToArray()));
        Assert.Equal("inner"u8.ToArray(), data.Single(r => r.Event.Kind == TlsEngine.EventData).Data);
    }

    /// <summary>Every DHKEM with every KDF and AEAD (5 x 3 x 3).</summary>
    /// <returns>(kem, kdf, aead).</returns>
    public static TheoryData<ushort, ushort, ushort> EverySuite()
    {
        var data = new TheoryData<ushort, ushort, ushort>();
        foreach (ushort kem in Kems)
        {
            for (ushort kdf = 1; kdf <= 3; kdf++)
            {
                for (ushort aead = 1; aead <= 3; aead++)
                {
                    data.Add(kem, kdf, aead);
                }
            }
        }

        return data;
    }

    /// <summary>
    /// ECH accepted under each DHKEM, KDF and AEAD: the server opens the outer hello's payload
    /// with the key its config_id names (SetupBaseR, "tls ech" || 0 || ECHConfig as info, the
    /// outer hello with its payload zeroed as AAD), rebuilds ClientHelloInner from the outer
    /// hello's referenced extensions, answers it - its name, its key share - and confirms in the
    /// ServerHello's random, which the client checks against its own computation over the inner
    /// transcript; the connection's keys are the inner transcript's (data flows). Before the
    /// hello the state is undecided.
    /// </summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="kdf">kdf_id.</param>
    /// <param name="aead">aead_id.</param>
    [Theory]
    [MemberData(nameof(EverySuite))]
    [Requirement("RFC9849-7.2-1", "RFC9849-7.1-4#2", "RFC9849-9-1", "RFC9849-5-6.4.1", "RFC9849-5.1-6#3")]
    public void AcceptsUnderEverySuite(ushort kem, ushort kdf, ushort aead)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make(kem: kem, suites: [(kdf, aead)]);
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring);
        Assert.Equal(0, server.ConfigAnswer);
        Assert.Equal((-1, (byte[]?)null), server.Ech());
        using TlsTestClient client = Client(key);
        TlsServerRulesTests.Complete(server, client);
        AssertAccepted(server, client);
    }

    /// <summary>
    /// ECH rejected - the outer hello answered, retry_configs sent in EncryptedExtensions (the
    /// ring's ECHConfigList, as configured), the state reported - for each way a first hello's
    /// payload fails to open with the server's keys: a config_id no key names, another key under
    /// the right config_id, a suite the config does not list, a payload or an enc changed in
    /// flight, and a GREASE extension (6.2.1's: random config_id, enc and payload). None of them
    /// is an error: the server cannot tell them from GREASE (7.1).
    /// </summary>
    /// <param name="how">The case.</param>
    [Theory]
    [InlineData("config_id")]
    [InlineData("another key")]
    [InlineData("suite")]
    [InlineData("payload")]
    [InlineData("enc")]
    [InlineData("grease")]
    [Requirement("RFC9849-7.1-13", "RFC9849-7.1-14.2.1#1", "RFC9849-5-7", "RFC9849-7.1-4#2")]
    public void RejectsAndSendsRetryConfigs(string how)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring);
        using TlsTestClient client = Client(how == "another key" ? EchKey.Make() : how == "grease" ? null : key);
        switch (how)
        {
            case "config_id":
                client.Ech!.ConfigId = 8;
                break;
            case "suite":
                client.Ech!.Kdf = 2;                // the config lists (1, 1) alone
                break;
            case "payload":
                client.Ech!.PayloadEdit = (_, p) =>
                {
                    p[^1] ^= 1;
                    return p;
                };
                break;
            case "enc":
                // another valid X25519 public key in its place (the AAD keeps it: only the key
                // differs, and the shared secret with it)
                client.Ech!.ExtensionEdit = (_, d) =>
                {
                    HpkeReference.Kem kem = HpkeReference.Kems[0x0020];
                    HpkeReference.DeriveKeyPair(kem, RandomNumberGenerator.GetBytes(32)).Pk.CopyTo(d, 8);
                    return d;
                };
                break;
            case "grease":
                client.ServerName = Public;
                client.Extra.Add((TlsEngine.EchVersion, EchReference.Outer(1, 1, 0x99, RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(232))));
                break;
        }

        TlsServerRulesTests.Complete(server, client);
        AssertRejected(server, client, ring, offered: how != "grease");
    }

    /// <summary>
    /// (M3 step 9) A server with ECH keys that negotiates TLS 1.2 performs no ECH: a TLS 1.2 hello carrying an outer
    /// encrypted_client_hello for a config it does not hold (another config_id) is answered in TLS 1.2 - its
    /// ServerHello's random ending in RFC 9846 4.2.3's DOWNGRD\x01, never RFC 9849 7.2's acceptance confirmation, which
    /// is TLS 1.3's (7.2-5: "MUST NOT perform this operation if it negotiated TLS 1.2 or below"), no
    /// encrypted_client_hello in it (TLS 1.2's ServerHello has none to carry) - and the handshake completes as any
    /// TLS 1.2 one.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-7.2-5")]
    public void ConfirmsNothingInTls12()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make(configId: 7);
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring);
        Assert.Equal(0, server.ConfigAnswer);
        using var client = new Tls12TestClient();
        // ECHClientHello { outer (0), HKDF-SHA256 with AES-128-GCM, config_id 8 (not the server's), enc, payload }
        byte[] outer = [0, 0, 1, 0, 1, 8, .. TlsTestClient.V16(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)),
            .. TlsTestClient.V16(System.Security.Cryptography.RandomNumberGenerator.GetBytes(100))];
        client.Extra.Add((0xFE0D, outer));
        Tls12ServerTests.Complete(server, client);
        Assert.Equal(0x0303, server.Version());
        Assert.Equal("DOWNGRD\u0001"u8.ToArray(), client.ServerRandom[24..]);
        Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 0xFE0D);
    }

    /// <summary>
    /// (M3 step 9) An ECH whose inner hello offers TLS 1.2 alone (supported_versions 0x0303, which a client offering
    /// ECH must never send: RFC 9849 6.1-3.1.1, ECH being TLS 1.3's) is refused illegal_parameter where the inner hello
    /// is opened (7.1's check of its versions), before anything is accepted: with TLS 1.2 on by default since M3 step
    /// 9, no TLS 1.2 handshake follows an ECH this server opened.
    /// </summary>
    [Fact]
    public void RefusesTls12BehindAnAcceptedEch()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring);
        using TlsTestClient client = Client(key);
        client.Versions = [0x0303];
        TlsServerHarness.Received r = server.Receive(client.Hello());
        Assert.True(r.Answer == -1 && r.Event.Alert == 47, $"answer {r.Answer}, alert {r.Event.Alert}");
    }

    /// <summary>
    /// A server without ECH keys plays no ECH role: an outer hello's extension is ignored (the
    /// outer hello answered, no retry_configs - it has none to send - and the state "none"), and
    /// so is an inner hello's, which a server with keys refuses (the next test). A server with
    /// keys reports "none" for a hello without the extension and sends no retry_configs to it.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-7.1-13")]
    public void PlaysNoRoleWithoutKeysOrWithoutTheExtension()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using (TlsServerHarness server = Server(null))
        using (TlsTestClient client = Client(key))
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.False(client.EchAccepted);
            Assert.Equal((TlsEngine.EchNone, (byte[]?)null), server.Ech());
            Assert.Equal(Public, server.ServerName());
            Assert.DoesNotContain(Block(client.EncryptedExtensions), e => e.Type == TlsEngine.EchVersion);
        }

        using (TlsServerHarness server = Server(null))
        using (TlsTestClient client = Client(null))
        {
            client.Extra.Add((TlsEngine.EchVersion, [1]));
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal((TlsEngine.EchNone, (byte[]?)null), server.Ech());
        }

        using EchKeyRing ring = EchKeyRing.Of(key);
        using (TlsServerHarness server = Server(ring))
        using (TlsTestClient client = Client(null))
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal((TlsEngine.EchNone, (byte[]?)null), server.Ech());
            Assert.Equal(Secret, server.ServerName());
            Assert.DoesNotContain(Block(client.EncryptedExtensions), e => e.Type == TlsEngine.EchVersion);
            // the outputs are optional: NULL for both answers the state alone
            Assert.Equal(TlsEngine.EchNone, Native.Tls13Ech(server.ConnectionPointer, null, null));
        }
    }

    /// <summary>
    /// The extension's syntax and type in a hello off the network (RFC 9849 5, 7): type inner
    /// from the network (a shared-mode server never receives one: illegal_parameter), a type
    /// that is neither outer nor inner (illegal_parameter), and an extension that does not read
    /// (decode_error: no type, an outer one cut short, an empty payload, octets after the
    /// payload, an enc past the extension, an inner one with octets after its type); and
    /// ech_outer_extensions in a hello (5.1: only EncodedClientHelloInner may carry it).
    /// </summary>
    /// <param name="data">The extension's data (hex; "fd00:" first: ech_outer_extensions').</param>
    /// <param name="alert">The alert.</param>
    [Theory]
    [InlineData("01", 47)]
    [InlineData("02", 47)]
    [InlineData("ff", 47)]
    [InlineData("", 50)]
    [InlineData("00", 50)]
    [InlineData("0000010001070000", 50)]
    [InlineData("00000100010700000000", 50)]
    [InlineData("0000010001070001aa0000", 50)]
    [InlineData("000001000107000000010000", 50)]
    [InlineData("0000010001070020000001ab", 50)]
    [InlineData("0100", 50)]
    [InlineData("fd00:04000a000d", 47)]
    [Requirement("RFC9849-7-5", "RFC9849-7-3", "RFC9849-5.1-7")]
    public void RefusesTheExtensionsTypeAndSyntax(string data, int alert)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring);
        using TlsTestClient client = Client(null);
        ushort type = data.StartsWith("fd00:", StringComparison.Ordinal) ? (ushort)0xFD00 : TlsEngine.EchVersion;
        client.Extra.Add((type, Convert.FromHexString(data.Replace("fd00:", "", StringComparison.Ordinal))));
        TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), (uint)alert, data);
        Assert.Equal(-1, server.Ech().State);
    }

    /// <summary>
    /// EncodedClientHelloInner that 5.1 makes the server refuse, decrypted and then refused by
    /// its alert: a non-zero padding octet, a legacy_session_id not empty, ech_outer_extensions
    /// naming encrypted_client_hello, naming an extension the outer hello lacks, naming two in
    /// another order than the outer's, naming one twice, a list of no types, of an odd octet
    /// count, longer than its extension, an extension of no list (illegal_parameter); and a body
    /// that does not read: cut short inside its random, ending before cipher_suites, cipher_suites
    /// past the body, no extensions' length after the compression methods, an extension's header
    /// or its data past its block, the block past the body, a cipher_suites list of an odd length
    /// (decode_error, the last by the inner hello's reader).
    /// </summary>
    /// <param name="how">The case.</param>
    /// <param name="alert">The alert.</param>
    [Theory]
    [InlineData("padding", 47)]
    [InlineData("session id", 47)]
    [InlineData("references encrypted_client_hello", 47)]
    [InlineData("references a missing extension", 47)]
    [InlineData("references out of order", 47)]
    [InlineData("references one twice", 47)]
    [InlineData("an empty list", 47)]
    [InlineData("an odd list", 47)]
    [InlineData("a list past its extension", 47)]
    [InlineData("no list", 47)]
    [InlineData("cut short", 50)]
    [InlineData("no cipher_suites", 50)]
    [InlineData("cipher_suites past the body", 50)]
    [InlineData("no extensions' length", 50)]
    [InlineData("an extension's header past its block", 50)]
    [InlineData("an extension past its block", 50)]
    [InlineData("the block past the body", 50)]
    [InlineData("odd suites", 50)]
    [Requirement("RFC9849-5.1-3", "RFC9849-5.1-9", "RFC9849-5.1-10", "RFC9849-5.1-6#1", "RFC9849-5.1-6#2", "RFC9849-5.1-6#3",
        "RFC9849-5.1-13")]
    public void RefusesWhatTheEncodedInnerHelloBreaks(string how, int alert)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring);
        using TlsTestClient client = Client(key);
        TlsEchOffer offer = client.Ech!;
        byte[] Padded(EchReference.Hello h, List<(ushort Type, byte[] Data)> extensions, byte[]? session = null) =>
            [.. EchReference.WriteHello(h with { SessionId = session ?? [], Extensions = extensions }), .. new byte[24]];
        List<(ushort Type, byte[] Data)> Referencing(EchReference.Hello h, byte[] list) =>
            [.. h.Extensions.Where(e => e.Type is not (10 or 13 or 43)), (0xFD00, list)];
        switch (how)
        {
            case "padding":
                offer.Encode = h =>
                {
                    byte[] e = EchReference.EncodeInner(h, offer.Compress, 32);
                    e[^1] = 1;
                    return e;
                };
                break;
            case "session id":
                offer.Encode = h => Padded(h, Referencing(h, [6, 0, 10, 0, 13, 0, 43]), [7]);
                break;
            case "references encrypted_client_hello":
                offer.Compress = [TlsEngine.EchVersion];
                break;
            case "references a missing extension":
                offer.OuterEdit = (_, l) => l.RemoveAll(e => e.Type == 13);
                break;
            case "references out of order":
                offer.OuterEdit = (_, l) =>
                {
                    int groups = l.FindIndex(e => e.Type == 10);
                    int schemes = l.FindIndex(e => e.Type == 13);
                    (l[groups], l[schemes]) = (l[schemes], l[groups]);
                };
                break;
            case "references one twice":
                offer.Encode = h => Padded(h, Referencing(h, [4, 0, 10, 0, 10]));
                break;
            case "an empty list":
                offer.Encode = h => Padded(h, Referencing(h, [0]));
                break;
            case "an odd list":
                offer.Encode = h => Padded(h, Referencing(h, [3, 0, 10, 0]));
                break;
            case "a list past its extension":
                offer.Encode = h => Padded(h, Referencing(h, [6, 0, 10, 0, 13]));
                break;
            case "no list":
                offer.Encode = h => Padded(h, Referencing(h, []));
                break;
            case "cut short":
                offer.Encode = h => EchReference.EncodeInner(h, offer.Compress, 32)[..30];
                break;
            case "no cipher_suites":
                // legacy_version, random and the empty session id: the body's 35 octets end there
                offer.Encode = h => [3, 3, .. h.Random, 0];
                break;
            case "cipher_suites past the body":
                offer.Encode = h => [3, 3, .. h.Random, 0, 0, 4, 0x13];
                break;
            case "no extensions' length":
                offer.Encode = h => [3, 3, .. h.Random, 0, .. TlsTestClient.V16(h.Suites), 1, 0];
                break;
            case "an extension's header past its block":
                // a block of 2 octets: a type, no length
                offer.Encode = h => [3, 3, .. h.Random, 0, .. TlsTestClient.V16(h.Suites), 1, 0, 0, 2, 0, 10, .. new byte[16]];
                break;
            case "an extension past its block":
                // the block holds 8 octets; its one extension claims 50
                offer.Encode = h => [3, 3, .. h.Random, 0, .. TlsTestClient.V16(h.Suites), 1, 0, 0, 8, 0, 10, 0, 50, 0, 2, 0, 0x1d, .. new byte[16]];
                break;
            case "the block past the body":
                offer.Encode = h => [3, 3, .. h.Random, 0, .. TlsTestClient.V16(h.Suites), 1, 0, 0x10, 0, 0, 10, 0, 2, 0, 0x1d];
                break;
            case "odd suites":
                offer.Encode = h => Padded(h with { Suites = [0x13] }, Referencing(h, [6, 0, 10, 0, 13, 0, 43]));
                break;
        }

        TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), (uint)alert, how);
    }

    /// <summary>
    /// ClientHelloInner's own rules (7.1), checked once it is rebuilt: its encrypted_client_hello
    /// of type inner present (absent, or of type outer: illegal_parameter), and no TLS 1.2 or
    /// older offered (illegal_parameter; no supported_versions at all offers TLS 1.2 alone). A
    /// GREASE version beside TLS 1.3 is no older version: accepted.
    /// </summary>
    /// <param name="how">The case.</param>
    /// <param name="alert">The alert (0: accepted).</param>
    [Theory]
    [InlineData("no encrypted_client_hello", 47)]
    [InlineData("an outer encrypted_client_hello", 47)]
    [InlineData("TLS 1.2 offered", 47)]
    [InlineData("SSL 3.0 offered", 47)]
    [InlineData("no supported_versions", 47)]
    [InlineData("a GREASE version", 0)]
    [Requirement("RFC9849-7.1-11", "RFC9849-6.1-3.1.1", "RFC9849-6.1-3.4.1", "RFC9849-5-1")]
    public void HoldsTheInnerHelloToItsRules(string how, int alert)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring);
        using TlsTestClient client = Client(key);
        switch (how)
        {
            case "no encrypted_client_hello":
                client.Omit.Add(TlsEngine.EchVersion);
                break;
            case "an outer encrypted_client_hello":
                client.Omit.Add(TlsEngine.EchVersion);
                client.Extra.Add((TlsEngine.EchVersion, EchReference.Outer(1, 1, 7, new byte[32], new byte[48])));
                break;
            case "TLS 1.2 offered":
                client.Versions = [0x0304, 0x0303];
                break;
            case "SSL 3.0 offered":
                client.Versions = [0x0300, 0x0304];
                break;
            case "no supported_versions":
                client.Omit.Add(43);
                client.Ech!.Compress = [10, 13];
                break;
            case "a GREASE version":
                client.Versions = [0x7A7A, 0x0304];
                break;
        }

        if (alert == 0)
        {
            TlsServerRulesTests.Complete(server, client);
            AssertAccepted(server, client);
            return;
        }

        TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), (uint)alert, how);
    }

    /// <summary>
    /// ECH through a HelloRetryRequest (the client shares X25519; the server takes P-256 alone):
    /// accepted at the first hello, the retry carries encrypted_client_hello with the
    /// confirmation over message_hash(ClientHelloInner1) and the retry (7.2.1), which the client
    /// checks; the second outer hello's payload, sealed under the same context with enc empty
    /// (6.1.5), opens under the context the first set up; the ServerHello confirms over the
    /// whole inner transcript. Rejected at the first hello, the retry carries 8 octets that are
    /// no confirmation (7.1's MAY: the retry looks as an accepting one does), which the client
    /// takes for a rejection (6.1.4); the second hello (the first's extension copied) is
    /// answered as the outer hello it is, with retry_configs.
    /// </summary>
    /// <param name="accepted">Whether the first hello's ECH is one the server opens.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9849-5-11", "RFC9849-7.1.1-7", "RFC9849-6.1.1-4#2", "RFC9849-7.1-14.1.1")]
    public void GoesThroughAHelloRetryRequest(bool accepted)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring, groups: [TlsEngine.Secp256r1]);
        using TlsTestClient client = Client(key);
        if (!accepted)
        {
            client.Ech!.ConfigId = 8;
        }

        TlsServerRulesTests.Complete(server, client);
        Assert.True(client.Retried);
        Assert.Equal(8, client.RetryEch?.Length);           // the extension either way
        Assert.Equal(2, client.OuterHellos.Count);
        EchReference.Hello second = EchReference.ReadHello(client.OuterHellos[1][4..], out _);
        byte[] ech = second.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data;
        if (accepted)
        {
            Assert.Equal([0, 0], ech[6..8]);        // enc empty in the second
            AssertAccepted(server, client);
            return;
        }

        EchReference.Hello first = EchReference.ReadHello(client.OuterHellos[0][4..], out _);
        Assert.Equal(first.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data, ech);
        AssertRejected(server, client, ring);
    }

    /// <summary>
    /// A HelloRetryRequest answering an outer hello the server rejected - real ECH it cannot
    /// open, or GREASE - carries encrypted_client_hello with 8 octets drawn from the random
    /// source before anything else of the handshake (7.1's MAY, 10.10.4: an observer sees the
    /// extension whether ECH was accepted or not; the C header's draw order): the retry's octets
    /// are the draw's, the client takes them for a confirmation that fails (6.1.4) and the outer
    /// handshake completes with retry_configs, the ServerHello's random drawn next. The draw
    /// refused, no retry goes: internal_error in the clear, and the client never retried.
    /// </summary>
    /// <param name="offered">Whether the client offers real ECH (false: GREASE).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9849-7.1-14.1.1")]
    public void DrawsARejectingRetrysExtension(bool offered)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        TlsTestClient Rejected()
        {
            // real ECH to a config_id the server lacks, or a GREASE extension (6.2.1's shape)
            TlsTestClient c = Client(offered ? key : null);
            if (offered)
            {
                c.Ech!.ConfigId = 8;
            }
            else
            {
                c.ServerName = Public;
                c.Extra.Add((TlsEngine.EchVersion, EchReference.Outer(1, 1, 0x99, RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(232))));
            }

            return c;
        }

        byte[] drawn = RandomNumberGenerator.GetBytes(8);
        var script = new RandomScript().Then(drawn);
        using (TlsServerHarness server = Server(ring, groups: [TlsEngine.Secp256r1], random: script))
        using (TlsTestClient client = Rejected())
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.True(client.Retried);
            Assert.Equal(drawn, client.RetryEch);
            Assert.Equal([8, 32], script.Lengths[..2]);
            Assert.Empty(script.Failures);
            AssertRejected(server, client, ring, offered);
        }

        using (TlsServerHarness server = Server(ring, groups: [TlsEngine.Secp256r1], random: new RandomScript { FailAt = 1 }))
        using (TlsTestClient client = Rejected())
        {
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"answer {r.Answer}, alert {r.Event.Alert}");
            client.Take(server.TakeOutput());
            Assert.True(client.Alerts.Count == 1 && client.Alerts[0] == (2, 80), $"alerts {string.Join(",", client.Alerts)}");
            Assert.False(client.Retried);
        }
    }

    /// <summary>
    /// An output_min that lies (edited after init: the output span exactly the octets given)
    /// meets the engine's room check at EncryptedExtensions' retry_configs, which go in a put of
    /// their own after the rest of the message (the configuration's list, never copied into the
    /// step's frame): one octet short of them, the handshake fails with internal_error under the
    /// handshake key, the open flight record dropped (the client reads the alert and nothing of
    /// the flight). The sizes from a handshake whose output is whole: what precedes the flight's
    /// first protected record, the message, a record's 22 octets and the reserve's 64.
    /// </summary>
    [Fact]
    public void KeepsInsideItsSpansAtTheRetryConfigs()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        int hello;
        int ee;
        nuint memory;
        nuint outputMin;
        using (TlsServerHarness server = Server(ring))
        using (TlsTestClient client = Client(key))
        {
            client.Ech!.ConfigId = 8;                       // rejected: retry_configs go
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            byte[] output = server.TakeOutput();
            hello = TlsTestServer.Records(output).TakeWhile(r => r.Type != 23).Sum(r => 5 + r.Content.Length);
            client.Take(output);
            ee = 4 + client.EncryptedExtensions.Length;
            memory = server.Config.Memory;
            outputMin = server.Config.OutputMin;
        }

        int octets = hello + ee + 22 + 64 - 1;
        nuint length = memory - outputMin + (nuint)octets;      // the spans as init laid them, the output edited
        using (TlsServerHarness server = Server(ring, memoryLength: length, beforeStart: c =>
        {
            c->OutputMin = (nuint)octets;
            c->Memory = length;
        }))
        using (TlsTestClient client = Client(key))
        {
            client.Ech!.ConfigId = 8;
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"answer {r.Answer}, alert {r.Event.Alert}");
            client.Take(server.TakeOutput());
            Assert.True(client.Alerts.Count == 1 && client.Alerts[0] == (2, 80), $"alerts {string.Join(",", client.Alerts)}");
            Assert.Empty(client.EncryptedExtensions);
            Assert.False(client.ServerFinished);
        }
    }

    /// <summary>
    /// A second hello after a HelloRetryRequest that accepted ECH (7.1.1): without the extension,
    /// missing_extension; another cipher suite, another config_id, or an enc that is not empty,
    /// illegal_parameter; a payload that does not open under the first's context, decrypt_error.
    /// </summary>
    /// <param name="how">The case.</param>
    /// <param name="alert">The alert.</param>
    [Theory]
    [InlineData("no extension", 109)]
    [InlineData("another suite", 47)]
    [InlineData("another config_id", 47)]
    [InlineData("an enc", 47)]
    [InlineData("a payload", 51)]
    [Requirement("RFC9849-7.1.1-2#1", "RFC9849-7.1.1-2#2", "RFC9849-7.1.1-5", "RFC9849-6.1.1-4#2")]
    public void RefusesASecondHelloThatLeavesTheFirstsEch(string how, int alert)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness server = Server(ring, groups: [TlsEngine.Secp256r1]);
        using TlsTestClient client = Client(key);
        TlsServerHarness.Received r = server.Receive(client.Hello());
        Assert.True(r.Answer > 0);
        client.Take(server.TakeOutput());
        Assert.True(client.Retried && client.EchAccepted == true);
        TlsEchOffer offer = client.Ech!;
        switch (how)
        {
            case "another suite":
                offer.ExtensionEdit = (_, d) =>
                {
                    d[4] = 3;                       // aead_id 3
                    return d;
                };
                break;
            case "another config_id":
                offer.ExtensionEdit = (_, d) =>
                {
                    d[5] ^= 1;
                    return d;
                };
                break;
            case "an enc":
                offer.ExtensionEdit = (_, d) => [.. d[..6], 0, 32, .. RandomNumberGenerator.GetBytes(32), .. d[8..]];
                break;
            case "a payload":
                offer.PayloadEdit = (_, p) =>
                {
                    p[0] ^= 0x80;
                    return p;
                };
                break;
        }

        byte[] second = client.Hello();
        if (how == "no extension")
        {
            second = Without(second, TlsEngine.EchVersion);
        }

        TlsServerRulesTests.Refused(server, client, server.Receive(second), (uint)alert, how);
    }

    /// <summary>
    /// Every key naming the hello's config_id is a candidate, tried in the configuration's order
    /// (7.1): the first's KEM refuses the client's enc (another KEM: its length), the next does
    /// not list the client's suite, the next does not open the payload (another key pair under
    /// the same config_id), the last opens it. Configs sharing a key pair and config_id under
    /// distinct public names are not refused for it (7.1's MUST: their infos differ, so the one
    /// the client used opens). Sixteen keys, the most a configuration holds, the client's the
    /// last.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-7.1-10#2", "RFC9849-4.1-1")]
    public void TriesEveryKeyNamingTheConfigId()
    {
        Platform.RequireLinuxX64();
        EchKey p256 = EchKey.Make(configId: 7, kem: 0x0010);
        EchKey otherSuite = EchKey.Make(configId: 7, suites: [(2, 2)]);
        EchKey otherPair = EchKey.Make(configId: 7);
        EchKey mine = EchKey.Make(configId: 7);
        using (EchKeyRing ring = EchKeyRing.Of(p256, otherSuite, otherPair, mine))
        using (TlsServerHarness server = Server(ring))
        using (TlsTestClient client = Client(mine))
        {
            TlsServerRulesTests.Complete(server, client);
            AssertAccepted(server, client);
        }

        // one key pair and config_id published under two names: the second config's info opens
        EchReference.Config fields = mine.Fields with { PublicName = "other.example" };
        var renamed = new EchKey(EchReference.Encode(fields), mine.PrivateKey, fields);
        using (EchKeyRing ring = EchKeyRing.Of(mine, renamed))
        using (TlsServerHarness server = Server(ring))
        using (TlsTestClient client = Client(renamed))
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.True(client.EchAccepted);
            Assert.Equal(TlsEngine.EchAccepted, server.Ech().State);
        }

        EchKey[] sixteen = [.. Enumerable.Range(0, 16).Select(i => EchKey.Make(configId: (byte)(i + 1)))];
        using (EchKeyRing ring = EchKeyRing.Of(sixteen))
        using (TlsServerHarness server = Server(ring))
        using (TlsTestClient client = Client(sixteen[15]))
        {
            Assert.Equal(0, server.ConfigAnswer);
            TlsServerRulesTests.Complete(server, client);
            AssertAccepted(server, client);
        }
    }

    /// <summary>
    /// The outer hello's server_name is not held to the config's public_name (7.1's MAY, not
    /// taken: a server publishing one key under several names would refuse its own clients), and
    /// the SNI callback sees the name of the hello the server answers: the inner one's when ECH is
    /// accepted, the outer one's when rejected.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-7.1-10#1", "RFC9849-7.1-10#2")]
    public void AnswersTheNameOfTheHelloItAnswers()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using var sni = new SniScript();
        using (TlsServerHarness server = Server(ring, also: c => sni.Install(c)))
        using (TlsTestClient client = Client(key))
        {
            client.Ech!.OuterName = "unrelated.example";
            TlsServerRulesTests.Complete(server, client);
            AssertAccepted(server, client);
        }

        using (TlsServerHarness server = Server(ring, also: c => sni.Install(c)))
        using (TlsTestClient client = Client(key))
        {
            client.Ech!.ConfigId = 9;
            TlsServerRulesTests.Complete(server, client);
            AssertRejected(server, client, ring);
        }

        Assert.Equal([Secret, Public], sni.Names);
    }

    /// <summary>
    /// A session resumed and 0-RTT accepted inside ECH: the first connection's ticket (issued for
    /// the inner hello's name) offered by the second's inner hello, its early data sealed under
    /// the inner hello's early secret, the outer hello carrying a GREASE pre_shared_key and
    /// early_data (6.1, 6.1.2); the server opens the inner, resumes it, takes the early data.
    /// Rejected (a config_id the server lacks), the outer hello's GREASE PSK resumes nothing: a
    /// full handshake, the early data skipped.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-6.1-7.6.1#1", "RFC9849-6.1-7.6.1#2", "RFC9849-6.1-7.6.1#3", "RFC9849-6.1-7.7.1", "RFC9849-6.1.2-1")]
    public void ResumesAndTakesEarlyDataInsideEch()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using var world = new TlsTickets();
        TlsServerHarness Ticketed() => Server(ring, also: world.ServerSettings(maxEarlyData: 1024));
        byte[] ticket, psk;
        uint ageAdd;
        using (TlsServerHarness server = Ticketed())
        using (TlsTestClient client = Client(key))
        {
            client.Suites = [0x1301];
            TlsServerRulesTests.Complete(server, client);
            client.Take(server.TakeOutput());
            Assert.True(client.EchAccepted);
            Assert.NotEmpty(client.Tickets);
            ticket = client.Tickets[0][12..(12 + TlsEngine.TicketLength)];
            psk = client.TicketPsk(client.Tickets[0]);
            ageAdd = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(client.Tickets[0].AsSpan(4));
        }

        world.Server.Now += 2000;
        foreach (bool accepted in new[] { true, false })
        {
            using TlsServerHarness server = Ticketed();
            using TlsTestClient client = Client(key);
            client.Suites = [0x1301];
            client.OfferEarlyData = true;
            client.Psks.Add((ticket, unchecked(2000u + ageAdd), psk));
            if (!accepted)
            {
                client.Ech!.ConfigId = 8;
            }

            var answers = server.ReceiveAll([.. client.Hello(), .. client.EarlySeal(23, "early bird"u8.ToArray())]);
            EchReference.Hello outer = EchReference.ReadHello(client.OuterHellos[0][4..], out _);
            Assert.Equal([TlsEngine.EchVersion, 41], outer.Extensions.TakeLast(2).Select(e => e.Type));
            Assert.Contains(outer.Extensions, e => e.Type == 42);
            Assert.Contains(outer.Extensions, e => e.Type == 45);
            byte[] grease = outer.Extensions.Single(e => e.Type == 41).Data;
            Assert.Equal(ticket.Length, (grease[2] << 8) | grease[3]);        // the identity's length kept,
            Assert.False(grease.AsSpan(4, ticket.Length).SequenceEqual(ticket));  // its octets not the ticket
            client.Take(server.TakeOutput());
            Assert.True(client.ServerFinished);
            Assert.Equal(accepted, client.EchAccepted);
            Assert.Equal(accepted, client.EarlyAccepted);
            Assert.Equal(accepted ? 0 : null, client.SelectedIdentity);
            Assert.Equal(accepted, answers.Any(a => a.Event.Kind == TlsEngine.EventEarlyData && a.Data.SequenceEqual("early bird"u8.ToArray())));
            var last = server.ReceiveAll(client.Finished());
            Assert.Equal(TlsEngine.EventConnected, last[^1].Event.Kind);
            // (rejected: the outer hello's early_data offered 0-RTT, which the full handshake refused)
            Assert.Equal(accepted ? TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted : TlsEngine.EventEarlyRejected, last[^1].Event.Flags);
            Assert.Equal(accepted ? TlsEngine.EchAccepted : TlsEngine.EchRejected, server.Ech().State);
        }
    }

    /// <summary>A maker's inputs in native memory (the suites as host-order uint16 pairs).</summary>
    private sealed class MakerInput : IDisposable
    {
        /// <summary>The copies the parameters point at.</summary>
        private readonly List<NativeOctets> held = [];

        /// <summary>The parameters (a test edits them before <see cref="Make"/>).</summary>
        public TlsEchConfigParams Params;

        /// <summary>Copies the inputs and points the parameters at them.</summary>
        /// <param name="configId">config_id.</param>
        /// <param name="kem">kem_id.</param>
        /// <param name="suites">The suites.</param>
        /// <param name="key">The private key, or null.</param>
        /// <param name="name">public_name's octets, or null.</param>
        /// <param name="extensions">The extensions' octets, or null.</param>
        /// <param name="maximum">maximum_name_length.</param>
        public MakerInput(byte configId, ushort kem, (ushort Kdf, ushort Aead)[] suites, byte[]? key, byte[]? name, byte[]? extensions, byte maximum)
        {
            ushort[] pairs = [.. suites.SelectMany(s => new[] { s.Kdf, s.Aead })];
            Params.ConfigId = configId;
            Params.MaximumNameLength = maximum;
            Params.Kem = kem;
            Params.SuiteCount = (uint)suites.Length;
            Params.Suites = pairs.Length == 0 ? null : (ushort*)Hold(MemoryMarshal.AsBytes(pairs.AsSpan()));
            Params.Key = key is null ? null : Hold(key);
            Params.KeyLength = key is null ? 0 : (nuint)key.Length;
            Params.PublicName = name is null ? null : Hold(name);
            Params.PublicNameLength = name is null ? 0 : (nuint)name.Length;
            Params.Extensions = extensions is null ? null : Hold(extensions);
            Params.ExtensionsLength = extensions is null ? 0 : (nuint)extensions.Length;
        }

        /// <summary>Copies octets for the parameters to point at.</summary>
        /// <param name="octets">The octets.</param>
        /// <returns>The copy.</returns>
        private byte* Hold(ReadOnlySpan<byte> octets)
        {
            var copy = new NativeOctets(octets);
            held.Add(copy);
            return copy.Pointer;
        }

        /// <summary>httpasm_tls_ech_config_make into a buffer of a capacity.</summary>
        /// <param name="output">The buffer (as long as the capacity at least).</param>
        /// <param name="capacity">The capacity given.</param>
        /// <returns>The answer.</returns>
        public long Make(byte[] output, int capacity)
        {
            fixed (byte* o = output)
            fixed (TlsEchConfigParams* p = &Params)
            {
                return Native.TlsEchConfigMake(o, (nuint)capacity, p);
            }
        }

        /// <summary>Frees the copies.</summary>
        public void Dispose()
        {
            foreach (NativeOctets h in held)
            {
                h.Dispose();
            }
        }
    }

    /// <summary>
    /// httpasm_tls_ech_config_make matches the reference's encoding for each DHKEM (the public key
    /// derived from the private one, which httpasm_hpke_public_key gives alike): config_id, kem,
    /// the key, every suite in order, maximum_name_length, public_name and the extensions as
    /// given; none given (NULL, 0) is an empty block. A capacity one octet short answers -2 and
    /// writes nothing; the exact capacity is enough.
    /// </summary>
    /// <param name="kem">kem_id.</param>
    [Theory]
    [InlineData((ushort)0x0010)]
    [InlineData((ushort)0x0011)]
    [InlineData((ushort)0x0012)]
    [InlineData((ushort)0x0020)]
    [InlineData((ushort)0x0021)]
    [Requirement("RFC9849-4.2-1#1", "RFC9849-4.2-1#2", "RFC9849-6.2.2-1")]
    public void MakesTheConfigTheReferenceEncodes(ushort kem)
    {
        Platform.RequireLinuxX64();
        HpkeReference.Kem k = HpkeReference.Kems[kem];
        (byte[] sk, byte[] pk) = HpkeReference.DeriveKeyPair(k, RandomNumberGenerator.GetBytes(64));
        byte[] derived = new byte[k.Npk];
        fixed (byte* s = sk, d = derived)
        {
            Assert.Equal(0, Native.HpkePublicKey(kem, s, d));
        }

        Assert.Equal(pk, derived);
        (ushort, ushort)[] suites = [(1, 1), (2, 2), (3, 3), (1, 3)];
        (ushort Type, byte[] Data)[] extensions = [(0x0A0A, [1, 2, 3]), (0x1A1A, [])];
        byte[] block = [.. extensions.SelectMany(e => (byte[])[.. TlsTestClient.U16(e.Type), .. TlsTestClient.V16(e.Data)])];
        foreach (bool withExtensions in new[] { true, false })
        {
            var fields = new EchReference.Config(0x42, kem, pk, suites, 40, Public, withExtensions ? extensions : []);
            byte[] expected = EchReference.Encode(fields);
            using var input = new MakerInput(0x42, kem, suites, sk, Encoding.ASCII.GetBytes(Public), withExtensions ? block : null, 40);
            byte[] output = new byte[expected.Length + 8];
            Array.Fill(output, (byte)0xA5);
            Assert.Equal(-2, input.Make(output, expected.Length - 1));
            Assert.All(output, o => Assert.Equal(0xA5, o));
            Assert.Equal(expected.Length, input.Make(output, expected.Length));
            Assert.Equal(expected, output[..expected.Length]);
            Assert.Equal(fields with { Suites = suites, Extensions = withExtensions ? extensions : [] }, EchReference.ReadConfig(expected), new ConfigComparer());
        }
    }

    /// <summary>Compares ECHConfig fields by value (the records hold arrays).</summary>
    private sealed class ConfigComparer : IEqualityComparer<EchReference.Config>
    {
        /// <summary>Whether two configs' fields are equal octet for octet.</summary>
        /// <param name="x">One.</param>
        /// <param name="y">The other.</param>
        /// <returns>Whether they are equal.</returns>
        public bool Equals(EchReference.Config? x, EchReference.Config? y) =>
            x is not null && y is not null && x.ConfigId == y.ConfigId && x.Kem == y.Kem && x.PublicKey.SequenceEqual(y.PublicKey)
            && x.Suites.SequenceEqual(y.Suites) && x.MaximumNameLength == y.MaximumNameLength && x.PublicName == y.PublicName
            && x.Extensions.Length == y.Extensions.Length
            && x.Extensions.Zip(y.Extensions).All(p => p.First.Type == p.Second.Type && p.First.Data.SequenceEqual(p.Second.Data));

        /// <summary>A hash of the fields that are not arrays.</summary>
        /// <param name="obj">The config.</param>
        /// <returns>The hash.</returns>
        public int GetHashCode(EchReference.Config obj) => HashCode.Combine(obj.ConfigId, obj.Kem, obj.PublicName);
    }

    /// <summary>Names the maker takes and refuses (RFC 9849 6.1.7: preferred name syntax, the last
    /// label no IPv4 literal; 1 to 253 octets).</summary>
    /// <returns>(the name, whether it is taken).</returns>
    public static TheoryData<string, bool> Names() => new()
    {
        { "localhost", true },
        { "a-b.example", true },
        { "123.example", true },
        { "example.0xg", true },
        { "example.x0", true },
        { "example.0b", true },
        { "EXAMPLE.Com", true },
        { new string('a', 63) + ".example", true },
        { string.Join('.', new string('a', 63), new string('b', 63), new string('c', 63), new string('d', 61)), true },
        { string.Join('.', new string('a', 63), new string('b', 63), new string('c', 63), new string('d', 62)), false },
        { new string('a', 64) + ".example", false },
        { "", false },
        { ".example", false },
        { "example.", false },
        { "a..b", false },
        { "_dmarc.example", false },
        { "exa mple.com", false },
        { "exa:mple.com", false },
        { "exämple.com", false },
        { "-a.example", false },
        { "a-.example", false },
        { "a.-b", false },
        { "a.b-", false },
        { "1.2.3.4", false },
        { "example.123", false },
        { "example.07", false },
        { "7", false },
        { "0x", false },
        { "example.0x", false },
        { "example.0X1f", false },
        { "example.0xABC", false },
    };

    /// <summary>
    /// The maker's public_name rule (6.1.7, applied by the client to each config it is given and
    /// by the maker to each it writes): a host name in preferred name syntax - labels of letters,
    /// digits and hyphens, 1 to 63 octets, not beginning or ending with a hyphen - whose last
    /// label is not all digits nor "0x" with hex digits (an IPv4 literal); 1 to 253 octets.
    /// </summary>
    /// <param name="name">The name.</param>
    /// <param name="taken">Whether the maker takes it.</param>
    [Theory]
    [MemberData(nameof(Names))]
    [Requirement("RFC9849-6.1.7-5#2", "RFC9849-6.1.7-7", "RFC9849-6.1.7-3#2")]
    public void HoldsThePublicNameToItsSyntax(string name, bool taken)
    {
        Platform.RequireLinuxX64();
        (byte[] sk, _) = HpkeReference.DeriveKeyPair(HpkeReference.Kems[0x0020], RandomNumberGenerator.GetBytes(32));
        using var input = new MakerInput(1, 0x0020, [(1, 1)], sk, Encoding.UTF8.GetBytes(name), null, 0);
        byte[] output = new byte[512];
        long answer = input.Make(output, output.Length);
        Assert.True(taken ? answer > 0 : answer == -1, $"{name}: {answer}");
    }

    /// <summary>
    /// The maker's refusals (-1, nothing written): a reserved field set, a KEM it lacks, a key of
    /// another length, no key, a NIST key out of range (0, the order), no suites, more than
    /// 16,383, a suite list without its pointer, a KDF or AEAD out of range (export-only too: ECH
    /// seals), no public_name, extensions that do not read (cut short, an entry past them, a
    /// length without its pointer), a type twice (4.2), contents past 2^16 - 1 octets.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-4.2-1#2", "RFC9849-6.1-1#1")]
    public void RefusesWhatAConfigCannotBe()
    {
        Platform.RequireLinuxX64();
        (byte[] sk, _) = HpkeReference.DeriveKeyPair(HpkeReference.Kems[0x0020], RandomNumberGenerator.GetBytes(32));
        byte[] p256Order = Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
        byte[] name = Encoding.ASCII.GetBytes(Public);
        var cases = new List<(string What, MakerInput Input, Action<MakerInput>? Edit)>
        {
            ("reserved[0]", new(1, 0x0020, [(1, 1)], sk, name, null, 0), m => m.Params.Reserved[0] = 1),
            ("reserved[1]", new(1, 0x0020, [(1, 1)], sk, name, null, 0), m => m.Params.Reserved[1] = 1),
            ("kem 0", new(1, 0, [(1, 1)], sk, name, null, 0), null),
            ("kem 0x0013", new(1, 0x0013, [(1, 1)], sk, name, null, 0), null),
            ("a key a octet short", new(1, 0x0020, [(1, 1)], sk[..31], name, null, 0), null),
            ("a key a octet long", new(1, 0x0020, [(1, 1)], [.. sk, 0], name, null, 0), null),
            ("no key", new(1, 0x0020, [(1, 1)], null, name, null, 0), m => m.Params.KeyLength = 32),
            ("a P-256 key of 0", new(1, 0x0010, [(1, 1)], new byte[32], name, null, 0), null),
            ("a P-256 key of n", new(1, 0x0010, [(1, 1)], p256Order, name, null, 0), null),
            ("no suites", new(1, 0x0020, [], sk, name, null, 0), null),
            ("16,384 suites", new(1, 0x0020, [.. Enumerable.Repeat<(ushort, ushort)>((1, 1), 16384)], sk, name, null, 0), null),
            ("a count without suites", new(1, 0x0020, [(1, 1)], sk, name, null, 0), m => m.Params.Suites = null),
            ("kdf 0", new(1, 0x0020, [(1, 1), (0, 1)], sk, name, null, 0), null),
            ("kdf 4", new(1, 0x0020, [(4, 1)], sk, name, null, 0), null),
            ("aead 0", new(1, 0x0020, [(1, 0)], sk, name, null, 0), null),
            ("aead 4", new(1, 0x0020, [(1, 4)], sk, name, null, 0), null),
            ("export-only", new(1, 0x0020, [(1, 0xFFFF)], sk, name, null, 0), null),
            ("no name", new(1, 0x0020, [(1, 1)], sk, null, null, 0), m => m.Params.PublicNameLength = 14),
            ("an extension cut short", new(1, 0x0020, [(1, 1)], sk, name, [0x0A, 0x0A, 0], 0), null),
            ("an extension past them", new(1, 0x0020, [(1, 1)], sk, name, [0x0A, 0x0A, 0, 5, 1], 0), null),
            ("a length without extensions", new(1, 0x0020, [(1, 1)], sk, name, null, 0), m => m.Params.ExtensionsLength = 4),
            ("a type twice", new(1, 0x0020, [(1, 1)], sk, name, [0x0A, 0x0A, 0, 0, 0x0B, 0x0B, 0, 1, 7, 0x0A, 0x0A, 0, 0], 0), null),
            ("extensions past 2^16 - 1", new(1, 0x0020, [(1, 1)], sk, name, [0x0A, 0x0A, 0xFF, 0xFC, .. new byte[0xFFFC]], 0), null),
            ("contents past 2^16 - 1", new(1, 0x0020, [.. Enumerable.Repeat<(ushort, ushort)>((1, 1), 16373)], sk, "a"u8.ToArray(), null, 0), null),
        };
        foreach ((string what, MakerInput input, Action<MakerInput>? edit) in cases)
        {
            using (input)
            {
                edit?.Invoke(input);
                byte[] output = new byte[1 << 17];
                Assert.True(input.Make(output, output.Length) == -1, what);
                Assert.True(output.All(o => o == 0), $"{what}: written");
            }
        }

        // the edge taken: contents of 2^16 - 4 octets (16,372 suites, a one-octet name, an X25519
        // key: 44 + 4 x 16,372), one suite more being the refusal above
        using var most = new MakerInput(1, 0x0020, [.. Enumerable.Repeat<(ushort, ushort)>((1, 1), 16372)], sk, "a"u8.ToArray(), null, 0);
        Assert.Equal(4 + 65532, most.Make(new byte[1 << 17], 1 << 17));
    }

    /// <summary>httpasm_hpke_public_key's refusals: a KEM it lacks, a NIST private key out of
    /// range (0, the order).</summary>
    [Fact]
    public void RefusesAPublicKeyItCannotDerive()
    {
        Platform.RequireLinuxX64();
        byte[] output = new byte[133];
        byte[] zero = new byte[66];
        byte[] p384Order = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973");
        fixed (byte* o = output, z = zero, n = p384Order)
        {
            Assert.Equal(-1, Native.HpkePublicKey(0x0013, z, o));
            Assert.Equal(-1, Native.HpkePublicKey(0x0010, z, o));
            Assert.Equal(-1, Native.HpkePublicKey(0x0011, n, o));
            Assert.Equal(-1, Native.HpkePublicKey(0x0012, z, o));
        }
    }

    /// <summary>
    /// What server config init refuses in the ECH fields (-1): keys without a retry list, a
    /// retry list (or its pointer) without keys, a key array without a count, a count without
    /// the array, more than 16 keys; a retry list without its pointer, under 6 octets, over 4,096,
    /// whose length is not its octets', with a config past it or a config's header cut short; a
    /// key's config missing, past max_message (with "tls ech" || 0), not one ECHConfig (3
    /// octets, cut short, octets after it, contents that do not read in each way
    /// <see cref="EchReference.Malformed"/> lists), one a client would ignore (another version, a
    /// KEM we lack, no suite of ours, a public_name 6.1.7 refuses, a mandatory extension); a
    /// private key of another length, missing, out of range, or not the config's public key's
    /// half. A GREASE (optional) extension is taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-8.1-1#1", "RFC9849-4-4.2.1", "RFC9849-4-8.4.1", "RFC9849-4.2-2#1", "RFC9849-4.2-2#2")]
    public void InitRefusesEchFieldsThatCannotServe()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        byte[] list = EchReference.List(key.Config);
        EchKey p256 = EchKey.Make(kem: 0x0010);
        EchReference.Config f = key.Fields;
        byte[] Config(EchReference.Config fields) => EchReference.Encode(fields);
        var cases = new List<(string What, Func<EchKeyRing> Ring, Action<EchKeyRing, nint>? Edit, uint MaxMessage)>
        {
            ("keys without a retry list", () => new([(key.Config, key.PrivateKey)], null), null, 0),
            ("a retry list without keys", () => new([], list), null, 0),
            ("a key array without a count", () => new([], null), (r, c) => ((TlsServerConfig*)c)->EchKeys = r.Keys, 0),
            ("a retry pointer without keys", () => new([], null), (r, c) => ((TlsServerConfig*)c)->EchRetry = (byte*)r.Keys, 0),
            ("a count without the array", () => EchKeyRing.Of(key), (r, c) => ((TlsServerConfig*)c)->EchKeys = null, 0),
            ("17 keys", () => EchKeyRing.Of(key), (r, c) => ((TlsServerConfig*)c)->EchKeyCount = 17, 0),
            ("a retry length without the list", () => EchKeyRing.Of(key), (r, c) => ((TlsServerConfig*)c)->EchRetry = null, 0),
            ("a retry list of 5 octets", () => new([(key.Config, key.PrivateKey)], [0, 3, 0xFE, 0x0D, 0]), null, 0),
            ("a retry list over 4,096 octets", () => new([(key.Config, key.PrivateKey)], EchReference.List([.. Enumerable.Repeat(key.Config, 4096 / key.Config.Length + 1).SelectMany(c => c)])), null, 0),
            ("a retry list's length not its octets'", () => new([(key.Config, key.PrivateKey)], [.. list, 0]), null, 0),
            ("a retry config past the list", () => new([(key.Config, key.PrivateKey)], [0, 6, 0xFE, 0x0D, 0, 9, 1, 2]), null, 0),
            ("a retry config's header cut short", () => new([(key.Config, key.PrivateKey)], [0, 6, 0xFE, 0x0D, 0, 0, 0xFE, 0x0D]), null, 0),
            ("a key without its config", () => EchKeyRing.Of(key), (r, c) => r.Keys[0].Config = null, 0),
            ("a config of 3 octets", () => new([([0xFE, 0x0D, 0], key.PrivateKey)], list), null, 0),
            ("a config past max_message", () => EchKeyRing.Of(EchKey.Make(extensions: [(0x0A0A, new byte[520])])), null, 512),
            ("a config cut short", () => new([(key.Config[..^1], key.PrivateKey)], list), null, 0),
            ("octets after the config", () => new([([.. key.Config, 0], key.PrivateKey)], list), null, 0),
            ("another version", () => new([([0xFE, 0x0C, .. key.Config[2..]], key.PrivateKey)], list), null, 0),
            ("a KEM we lack", () => new([(Config(f with { Kem = 0x0099 }), key.PrivateKey)], list), null, 0),
            ("no suite of ours", () => new([(Config(f with { Suites = [(1, 0xFFFF), (4, 1)] }), key.PrivateKey)], list), null, 0),
            ("a public_name refused", () => new([(Config(f with { PublicName = "10.0.0.1" }), key.PrivateKey)], list), null, 0),
            ("a mandatory extension", () => new([(Config(f with { Extensions = [(0x8A8A, [])] }), key.PrivateKey)], list), null, 0),
            ("a private key a octet short", () => new([(key.Config, key.PrivateKey[..31])], list), null, 0),
            ("no private key", () => EchKeyRing.Of(key), (r, c) => r.Keys[0].Key = null, 0),
            ("a P-256 private key out of range", () => new([(p256.Config, Enumerable.Repeat((byte)0xFF, 32).ToArray())], list), null, 0),
            ("another key's private half", () => new([(key.Config, EchKey.Make().PrivateKey)], list), null, 0),
        };
        // every way a 0xfe0d config's contents fail to read (the reader's every refusal)
        cases.AddRange(EchReference.Malformed().Select(m =>
            ((string, Func<EchKeyRing>, Action<EchKeyRing, nint>?, uint))($"a config with {m.What}", () => new([(m.Config, key.PrivateKey)], list), null, 0u)));
        foreach ((string what, Func<EchKeyRing> make, Action<EchKeyRing, nint>? edit, uint maxMessage) in cases)
        {
            using EchKeyRing ring = make();
            using TlsServerHarness server = Server(ring, maxMessage: maxMessage, also: c => edit?.Invoke(ring, (nint)c));
            Assert.True(server.ConfigAnswer == -1, $"{what}: {server.ConfigAnswer}");
        }

        // a GREASE extension (optional: the high bit clear) and a P-256 key are taken
        EchKey greased = EchKey.Make(extensions: [(0x0A0A, [1, 2])]);
        using (EchKeyRing ring = EchKeyRing.Of(greased, p256))
        using (TlsServerHarness server = Server(ring))
        {
            Assert.Equal(0, server.ConfigAnswer);
        }
    }

    /// <summary>
    /// What ECH keys add to a configuration's sizes: the output by EncryptedExtensions'
    /// retry_configs (4 + the list), the records they may take at the smallest record size a
    /// client may ask for (22 octets of framing per 63 of content), and the HelloRetryRequest's
    /// confirmation (12), output_min rounded to 64; the connection memory by that and the ECH span
    /// (the HPKE context, 1,168 octets with its rounding, and two max_message areas: the payload
    /// and the inner hello rebuilt), exactly.
    /// </summary>
    [Fact]
    public void SizesTheConnectionForEch()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using TlsServerHarness plain = Server(null);
        using TlsServerHarness keyed = Server(ring);
        long output = (long)(keyed.Config.OutputMin - plain.Config.OutputMin);
        long least = 4 + ring.Retry!.Length + 12;
        long most = least + (22 * (((4 + ring.Retry.Length + 62) / 63) + 1)) + 63;
        Assert.True(output >= least && output <= most && keyed.Config.OutputMin % 64 == 0, $"output_min grew {output}: {least} to {most}");
        Assert.Equal(output + (2 * (long)plain.Config.MaxMessage) + 1168, (long)(keyed.Config.Memory - plain.Config.Memory));
    }
}
