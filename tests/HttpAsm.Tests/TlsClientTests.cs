using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's client (M2 step 4d, tls/client.asm): its configuration's checks and defaults, the
/// ClientHello it queues (every field and extension, the draws in their documented order), and
/// whole handshakes with the engine's own server (tls/server.asm, 4c) in every group, with every
/// kind of server key and every suite, a HelloRetryRequest both ways (a group named, a cookie
/// alone is the scripted server's: TlsClientRulesTests), client authentication with every kind
/// of client key and declined, post-handshake authentication, KeyUpdates asked by each side,
/// application data and close_notify each way.
/// </summary>
public sealed class TlsClientTests
{
    /// <summary>The library's group order (tls/config.asm's cf_groups).</summary>
    private static readonly ushort[] LibraryGroups =
        [0x11EC, 0x001D, 0x0017, 0x001E, 0x0018, 0x0019, 0x11EB, 0x11ED, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];

    /// <summary>The 11 schemes the client offers, in the CertificateRequest's order
    /// (tls/sign.asm's ha_tls_request).</summary>
    private static readonly ushort[] OfferedSchemes = [0x0403, 0x0807, 0x0503, 0x0808, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B];

    /// <summary>The server credentials made so far, by kind (each made once for the class).</summary>
    private static readonly Dictionary<string, TlsInteropTests.Credential> Credentials = [];

    /// <summary>A credential of a kind, made on first use (.NET's for the NIST curves and RSA,
    /// openssl's for RSASSA-PSS and EdDSA).</summary>
    /// <param name="kind">"p256", "p384", "p521", "rsa2048", "rsa-pss", "ed25519" or "ed448".</param>
    /// <returns>The key and its self-signed certificate.</returns>
    internal static TlsInteropTests.Credential Credential(string kind)
    {
        lock (Credentials)
        {
            if (!Credentials.TryGetValue(kind, out TlsInteropTests.Credential? c))
            {
                c = kind is "p256" or "p384" or "p521" or "rsa2048" ? TlsInteropTests.Make(kind) : TlsOpenSslCliTests.Make(kind);
                Credentials[kind] = c;
            }

            return c;
        }
    }

    /// <summary>
    /// A configuration with nothing given gets the library's defaults: the 13 groups in its order,
    /// the three suites, two shares (X25519MLKEM768 and x25519), max_message 16,384, no
    /// certificate (null, length 0, no schemes: init writes them all, whatever they held), and
    /// memory for two max_message spans and output_min, which holds the largest second hello
    /// (a cookie of 4,096 octets) and a flight. One group means one share by default.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.8-10#2", "RFC9846-4.3.8-10#3")]
    public unsafe void FillsItsDefaults()
    {
        Platform.RequireLinuxX64();
        using var client = new TlsClientHarness();
        Assert.Equal(0, client.ConfigAnswer);
        Assert.Equal(0, client.InitAnswer);
        TlsClientConfig c = client.Config;
        Assert.Equal((uint)LibraryGroups.Length, c.GroupCount);
        for (int i = 0; i < LibraryGroups.Length; i++)
        {
            Assert.Equal(LibraryGroups[i], c.Groups[i]);
        }

        Assert.Equal(3u, c.SuiteCount);
        Assert.Equal([(ushort)0x1301, (ushort)0x1302, (ushort)0x1303], new[] { c.Suites[0], c.Suites[1], c.Suites[2] });
        Assert.Equal(2u, c.ShareCount);
        Assert.Equal(16384u, c.MaxMessage);
        Assert.True(c.Certificate == null);
        Assert.Equal(0u, c.CertificateLength);
        Assert.Equal(0ul, c.Schemes);
        Assert.True(c.OutputMin >= 4096 + 1665 + 200, $"output_min {c.OutputMin}");
        Assert.Equal(c.OutputMin + 2 * 16384, c.Memory);
        Assert.Equal(0u, c.OutputMin % 64);
        using var one = new TlsClientHarness(groups: [0x001D]);
        Assert.Equal(1u, one.Config.ShareCount);
    }

    /// <summary>
    /// Every refusal of httpasm_tls13_client_config_init: no random source, a key without a chain
    /// and a chain without a key (-1), groups and suites over their bounds or unknown, a group
    /// given twice (RFC 9846 4.3.7: supported_groups never holds one twice), a share_count over 4
    /// or over the groups, an unknown flag (the server's among them: a flag of
    /// one role given to the other is refused, not misread), a max_message under 512 or too small
    /// for the shares' private parts (SecP384r1MLKEM1024's 3,216 octets, whether it is shared or
    /// only a retry could name it), a chain that does not parse or whose leaf is not the key's
    /// (-2), and a buffer too small for the Certificate message (-3, the length needed reported).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.7-6#1")]
    public unsafe void RefusesWhatItMust()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential p256 = Credential("p256");
        TlsInteropTests.Credential other = Credential("p384");
        static int Answer(TlsClientHarness h)
        {
            using (h)
            {
                return h.ConfigAnswer;
            }
        }

        Assert.Equal(-1, Answer(new TlsClientHarness(beforeStart: null, groups: [0x1234])));
        Assert.Equal(-1, Answer(new TlsClientHarness(groups: [0x001D, 0x0017, 0x001D])));               // a group twice
        Assert.Equal(-1, Answer(new TlsClientHarness(groups: [0x0104, 0x0104])));
        Assert.Equal(0, Answer(new TlsClientHarness(groups: [0x001D, 0x0017, 0x0104])));
        Assert.Equal(-1, Answer(new TlsClientHarness(suites: [0x1304])));
        Assert.Equal(-1, Answer(new TlsClientHarness(suites: [0x1301, 0x1302, 0x1303, 0x1301, 0x1302])));
        Assert.Equal(-1, Answer(new TlsClientHarness(groups: [.. Enumerable.Repeat((ushort)0x001D, 17)])));
        Assert.Equal(-1, Answer(new TlsClientHarness(shareCount: 5)));
        Assert.Equal(-1, Answer(new TlsClientHarness(groups: [0x001D, 0x0017], shareCount: 3)));
        Assert.Equal(-1, Answer(new TlsClientHarness(flags: TlsEngine.ClientAuthRequest)));
        Assert.Equal(-1, Answer(new TlsClientHarness(flags: TlsEngine.ServerGroupOrder)));
        Assert.Equal(-1, Answer(new TlsClientHarness(flags: 32)));                                    // (16: ticket_request, 4e)
        Assert.Equal(-1, Answer(new TlsClientHarness(maxMessage: 511)));
        Assert.Equal(-1, Answer(new TlsClientHarness(groups: [0x11ED, 0x001D], shareCount: 1, maxMessage: 3215)));
        Assert.Equal(-1, Answer(new TlsClientHarness(groups: [0x001D, 0x11ED], shareCount: 1, maxMessage: 3215)));
        Assert.Equal(0, Answer(new TlsClientHarness(groups: [0x001D, 0x11ED], shareCount: 1, maxMessage: 3216)));
        Assert.Equal(-1, Answer(new TlsClientHarness(groups: [0x11EC, 0x11EB], shareCount: 2, maxMessage: 4863)));
        Assert.Equal(0, Answer(new TlsClientHarness(groups: [0x11EC, 0x11EB], shareCount: 2, maxMessage: 4864)));
        Assert.Equal(-1, Answer(new TlsClientHarness(chain: [p256.Certificate], forceChain: true)));     // a chain alone
        Assert.Equal(-1, Answer(new TlsClientHarness(keyFile: p256.Key)));                              // a key alone
        Assert.Equal(-2, Answer(new TlsClientHarness(keyFile: p256.Key, chain: [other.Certificate])));   // not its leaf
        Assert.Equal(-2, Answer(new TlsClientHarness(keyFile: p256.Key, chain: [[0x30, 0x03, 0x02, 0x01, 0x01]])));
        // no random source: the harness always sets one, so this one is cleared by hand
        var config = new TlsClientConfig();
        Assert.Equal(-1, TlsClientHarness.InitConfig(&config, [], null, 0));
        // a buffer one octet short
        using (var good = new TlsClientHarness(keyFile: p256.Key, chain: [p256.Certificate]))
        {
            Assert.Equal(0, good.ConfigAnswer);
            nuint needed = good.Config.CertificateLength;
            TlsClientConfig small = good.Config;
            small.Certificate = null;
            byte[] buffer = new byte[(int)needed - 1];
            fixed (byte* b = buffer)
            {
                Assert.Equal(-3, TlsClientHarness.InitConfig(&small, [p256.Certificate], b, needed - 1));
            }

            Assert.Equal(needed, small.CertificateLength);
            Assert.Equal(8u + (nuint)p256.Certificate.Length + 5, needed);
            Assert.Equal(1ul << 6, good.Config.Schemes);                // ecdsa_secp256r1_sha256's bit
        }
    }

    /// <summary>
    /// The ClientHello, read by the library's own reader and walked field by field: one plaintext
    /// handshake record of legacy_record_version 0x0301 (RFC 9846 5.1's SHOULD for an initial
    /// hello: old servers read it as the client's highest version); legacy_version 0x0303; the random and the 32-octet legacy_session_id
    /// the first two draws (32 and 32 octets: the documented order); our suites in order, then (M3
    /// step 9: TLS 1.2 offered beside 1.3) each one's two TLS 1.2 twins of the same AEAD and PRF
    /// hash, ECDHE_RSA's before ECDHE_ECDSA's - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 the first
    /// TLS 1.2 proposal (RFC 9325 4.2.1) and every one an ECDHE AEAD suite (RFC 9325 4.2's
    /// recommended four and RFC 7905's two; no RC4, CBC, static RSA or anything under 128 bits);
    /// compression null alone; supported_versions TLS 1.3 then 1.2 (nothing older: RFC 8996);
    /// supported_groups our list (the
    /// ECDHE, hybrid and FFDHE groups in one extension, in the library's order of preference: RFC
    /// 7919 3, 6.1);
    /// key_share one entry per configured share in the list's order, each its group's length,
    /// its private parts drawn after the session id (ML-KEM's 64-octet seed then X25519's 32 for
    /// X25519MLKEM768; 32 for x25519); signature_algorithms the 11 schemes, then TLS 1.2's
    /// rsa_pkcs1_sha256/384/512 (SHA-256 among them, no MD5 or SHA-1: RFC 9155 2); after
    /// record_size_limit, TLS 1.2's own extensions - ec_point_formats listing uncompressed alone
    /// (RFC 8422 5.1.2's octets, RFC 9325 4.2.1), extended_master_secret (RFC 7627 5.2: every
    /// hello), an empty renegotiation_info (RFC 5746 3.4, RFC 9325 3.5), an empty session_ticket
    /// asking for a ticket (RFC 5077 3.2); post_handshake_auth only when configured;
    /// psk_key_exchange_modes always, psk_dhe_ke alone (4e: a server sends tickets only to a
    /// client that lists a mode, and the engine resumes in that one). The server_name and ALPN
    /// extensions are absent (M2 step 4f). The connection is before its ServerHello (progress 0).
    /// </summary>
    /// <param name="postAuth">Whether post_handshake_auth is configured.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9846-4.2.2-7.2.1#1", "RFC9846-4.2.2-7.6.1#3", "RFC9846-4.2.2-7.10.1#1", "RFC9846-4.3.1-2#1",
        "RFC9846-4.3.8-8#2", "RFC9846-4.3.8-10#2", "RFC9846-4.3.8-10#3", "RFC9846-4.3.9-1", "RFC7919-2-p2", "RFC7919-3-p2#1",
        "RFC7919-3-p2#2", "RFC7919-6.1-p1", "RFC9846-4.2.2-7.6.1#2", "RFC9846-4.2.2-7.6.1#4", "RFC9846-4.3.1-2#2",
        "RFC9846-4.3.3-1#2", "RFC9846-4.3.3-2#2", "RFC9846-4.3.8-8#3", "RFC9846-4.3.8-10#1", "RFC9846-9.2-3", "RFC9846-9.2-4.1.1",
        "RFC9846-9.2-4.2.1", "RFC9846-9.2-4.3.1", "RFC9846-9.2-4.4.1", "RFC9846-5.1-9#1", "RFC9846-5.1-8.4.1#2")]
    [Requirement("RFC7627-5.2-p2", "RFC5746-3.4-p2#1", "RFC8422-4-p2#1", "RFC8422-5.1-p12#1", "RFC8422-5.1.2-p5",
        "RFC9325-4.2.1-3#3", "RFC9325-3.5-4#1", "RFC9325-4.2.1-1#1", "RFC9325-4.5-6#4", "RFC9155-2-1#1", "RFC9155-2-1#2",
        "RFC8996-4-3#1", "RFC8996-5-2#1", "RFC5288-4-p1#2", "RFC5246-7.4.1.4.1-p17",
        // (M3 step 9d) the hello's TLS 1.2 side, field by field: the record version, the client_version, null compression
        // alone, the extensions it asks with (groups and point formats beside the ECC suites, the schemes - never
        // anonymous -, renegotiation_info without the SCSV), no suite of a key exchange RFC 10015 retires, nothing below
        // TLS 1.2
        "RFC5246-E.1-p10", "RFC5246-7.4.1.2-p17", "RFC5246-7.4.1.2-p21#3", "RFC5246-7.4.1.2-p22", "RFC8422-5.1-p3", "RFC8422-5.1.2-p2#3",
        "RFC9325-4.2.1-3#1", "RFC5246-7.4.1.4.1-p9", "RFC5246-7.4.1.4.1-p11#2", "RFC5746-3.4-p2#2", "RFC10015-2-1#1", "RFC10015-2-2#1",
        "RFC10015-3-1#1", "RFC10015-4-1#1", "RFC9852-4-4#2")]
    public unsafe void SendsItsClientHello(bool postAuth)
    {
        Platform.RequireLinuxX64();
        using var client = new TlsClientHarness(flags: postAuth ? TlsEngine.ClientPostAuth : 0);
        Assert.Equal(0, client.InitAnswer);
        Assert.Equal(0, client.Progress());
        Assert.Equal([32, 32, 64, 32, 32], client.Random.Lengths);
        byte[] record = client.TakeOutput();
        Assert.Equal(22, record[0]);
        Assert.Equal(0x0301, BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(1)));    // the initial hello's (5.1)
        Assert.Equal(record.Length - 5, BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(3)));
        byte[] message = record[5..];
        Assert.Equal(1, message[0]);
        Assert.Equal(message.Length - 4, (message[1] << 16) | (message[2] << 8) | message[3]);
        TlsHello hello;
        fixed (byte* m = message)
        {
            Assert.Equal(0, Native.Tls13HelloRead(&hello, 1, m + 4, (nuint)(message.Length - 4)));
        }

        Assert.Equal(0x0303, hello.LegacyVersion);
        Assert.Equal(32, hello.SessionIdLength);
        // the three TLS 1.3 suites, then each one's TLS 1.2 twins (M3 step 9), ECDHE_RSA's first
        Assert.Equal(18u, hello.CipherSuitesLength);
        int suitesAt = 4 + 2 + 32 + 1 + 32;
        Assert.Equal([0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B, 0xC030, 0xC02C, 0xCCA8, 0xCCA9],
            Enumerable.Range(0, 9).Select(i => BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(suitesAt + 2 + 2 * i))).ToArray());
        var extensions = Extensions(message);
        // (4f: record_size_limit after signature_algorithms, 2^14 + 1; no server_name without the
        // options' name, no ALPN without the configuration's list; M3 step 9: TLS 1.2's
        // ec_point_formats, extended_master_secret, renegotiation_info and session_ticket after it)
        Assert.Equal([43, 10, 51, 13, 28, 11, 23, 0xFF01, 35, .. (postAuth ? new ushort[] { 49 } : []), 45],
            extensions.Select(e => e.Type).ToArray());
        Assert.Equal([0x40, 0x01], extensions[4].Data);
        Assert.Equal([1, 0], extensions[5].Data);                       // uncompressed alone
        Assert.Empty(extensions[6].Data);
        Assert.Equal([0], extensions[7].Data);                          // renegotiated_connection empty
        Assert.Empty(extensions[8].Data);                               // asking for a ticket
        Assert.Equal([1, 1], extensions[^1].Data);
        Assert.Equal([4, 0x03, 0x04, 0x03, 0x03], extensions[0].Data);
        byte[] groups = [.. extensions[1].Data.Skip(2)];
        Assert.Equal(LibraryGroups, Enumerable.Range(0, groups.Length / 2).Select(i => BinaryPrimitives.ReadUInt16BigEndian(groups.AsSpan(2 * i))).ToArray());
        // key_share: X25519MLKEM768 (ek 1184 + X25519 32) then x25519 (32)
        byte[] shares = extensions[2].Data;
        Assert.Equal(shares.Length - 2, BinaryPrimitives.ReadUInt16BigEndian(shares));
        Assert.Equal(0x11EC, BinaryPrimitives.ReadUInt16BigEndian(shares.AsSpan(2)));
        Assert.Equal(1216, BinaryPrimitives.ReadUInt16BigEndian(shares.AsSpan(4)));
        Assert.Equal(0x001D, BinaryPrimitives.ReadUInt16BigEndian(shares.AsSpan(6 + 1216)));
        Assert.Equal(32, BinaryPrimitives.ReadUInt16BigEndian(shares.AsSpan(8 + 1216)));
        Assert.Equal(2 + 4 + 1216 + 4 + 32, shares.Length);
        byte[] schemes = [.. extensions[3].Data.Skip(2)];
        Assert.Equal([.. OfferedSchemes, 0x0401, 0x0501, 0x0601],
            Enumerable.Range(0, schemes.Length / 2).Select(i => BinaryPrimitives.ReadUInt16BigEndian(schemes.AsSpan(2 * i))).ToArray());
        if (postAuth)
        {
            Assert.Empty(extensions[9].Data);
        }
    }

    /// <summary>
    /// (M3 step 9) A configuration of HTTPASM_TLS_TLS13_ONLY speaks TLS 1.3 alone: its hello is M2's - the three
    /// suites without TLS 1.2 twins, supported_versions TLS 1.3 alone, the 11 schemes without TLS 1.2's PKCS#1 v1.5
    /// ones, none of TLS 1.2's extensions (ec_point_formats, extended_master_secret, renegotiation_info,
    /// session_ticket: RFC 8422 4's MUST NOT without an ECC suite offered).
    /// </summary>
    [Fact]
    [Requirement("RFC8422-4-p3")]
    public unsafe void SpeaksTls13AloneWhenConfiguredSo()
    {
        Platform.RequireLinuxX64();
        using var client = new TlsClientHarness(flags: TlsEngine.Tls13Only);
        Assert.Equal(0, client.InitAnswer);
        byte[] message = client.TakeOutput()[5..];
        TlsHello hello;
        fixed (byte* m = message)
        {
            Assert.Equal(0, Native.Tls13HelloRead(&hello, 1, m + 4, (nuint)(message.Length - 4)));
        }

        Assert.Equal(6u, hello.CipherSuitesLength);
        var extensions = Extensions(message);
        Assert.Equal([43, 10, 51, 13, 28, 45], extensions.Select(e => e.Type).ToArray());
        Assert.Equal([2, 0x03, 0x04], extensions[0].Data);
        byte[] schemes = [.. extensions[3].Data.Skip(2)];
        Assert.Equal(OfferedSchemes, Enumerable.Range(0, schemes.Length / 2).Select(i => BinaryPrimitives.ReadUInt16BigEndian(schemes.AsSpan(2 * i))).ToArray());
    }

    /// <summary>A ClientHello's extensions, in their order.</summary>
    /// <param name="message">The ClientHello, its header included.</param>
    /// <returns>Each extension's type and data.</returns>
    internal static List<(ushort Type, byte[] Data)> Extensions(byte[] message)
    {
        int at = 4 + 2 + 32;
        at += 1 + message[at];
        at += 2 + BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at));
        at += 1 + message[at];
        int end = at + 2 + BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at));
        at += 2;
        var list = new List<(ushort, byte[])>();
        while (at < end)
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at));
            int length = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at + 2));
            list.Add((type, message[(at + 4)..(at + 4 + length)]));
            at += 4 + length;
        }

        Assert.Equal(end, message.Length);
        return list;
    }

    /// <summary>Every group of the engine, as a client's only share and the server's only group:
    /// the 13 (the five FFDHE groups among them), each with a P-256 server and AES-128-GCM.</summary>
    /// <returns>The groups.</returns>
    public static TheoryData<ushort> AllGroups() => [.. LibraryGroups];

    /// <summary>
    /// A handshake with the engine's server in each group (our one share and its one group): both
    /// sides connected with the same suite, group and scheme; the server's chain kept for the
    /// caller (its one certificate, octet for octet); application data both ways; a KeyUpdate
    /// asked by each side, data after each; close_notify each way.
    /// </summary>
    /// <param name="group">The group.</param>
    [Theory]
    [MemberData(nameof(AllGroups))]
    [Requirement("RFC9846-4.3.8.1-3", "RFC9846-4.3.8.2-5", "RFC9846-4.5.2-17", "RFC9846-4.5.3-2#1", "RFC7919-3-p4",
        "RFC9846-4.7.3-1#2", "RFC9846-9.3-4.1.1")]
    public void ConnectsInEveryGroup(ushort group)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential server = Credential("p256");
        using var s = new TlsServerHarness(server.Key, [server.Certificate], groups: [group]);
        using var c = new TlsClientHarness(groups: [group], suites: [0x1301]);
        Assert.Equal(0, c.InitAnswer);
        Converse(c, s, group, 0x1301, 0x0403);
        Assert.Equal([server.Certificate], c.PeerChain());
    }

    /// <summary>Every kind of server key with each suite's hash: the scheme the server signs with
    /// (the client offers all 11; the server picks by the client's order among its key's).</summary>
    /// <returns>The kinds, the suites and the scheme expected.</returns>
    public static TheoryData<string, ushort, ushort> ServerKeys() => new()
    {
        { "p256", 0x1301, 0x0403 },
        { "p384", 0x1302, 0x0503 },
        { "p521", 0x1303, 0x0603 },
        { "ed25519", 0x1302, 0x0807 },
        { "ed448", 0x1301, 0x0808 },
        { "rsa2048", 0x1303, 0x0804 },
        { "rsa-pss", 0x1302, 0x0809 },
    };

    /// <summary>
    /// A server of each key kind (the CertificateVerify the client verifies: ECDSA's DER on each
    /// curve, Ed25519, Ed448, RSA-PSS rsae and pss) under each suite (SHA-384's transcript taken
    /// from the hello's second context): connected, then the same conversation.
    /// </summary>
    /// <param name="kind">The server key's kind.</param>
    /// <param name="suite">The one suite both offer.</param>
    /// <param name="scheme">The scheme the server must sign with.</param>
    [Theory]
    [MemberData(nameof(ServerKeys))]
    [Requirement("RFC9846-4.5.2-14", "RFC9846-4.5.2-16#1", "RFC9846-4.5.2-17", "RFC9846-9.1-2.1.1#1", "RFC9846-9.1-2.1.1#2",
        "RFC9846-9.1-2.2.1#1")]
    public void VerifiesEveryKindOfServerKey(string kind, ushort suite, ushort scheme)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential server = Credential(kind);
        using var s = new TlsServerHarness(server.Key, [server.Certificate], suites: [suite]);
        using var c = new TlsClientHarness(suites: [suite]);
        Converse(c, s, 0x11EC, suite, scheme);
    }

    /// <summary>
    /// The server's group order names a group we sent no share for (HTTPASM_TLS_SERVER_GROUP_ORDER,
    /// its first group secp384r1; our shares X25519MLKEM768 and x25519): a HelloRetryRequest, our
    /// change_cipher_spec then a second hello with one share, of secp384r1 (drawn after the first
    /// hello's: 48 octets), the same random and session id, in a record of version 0x0303 where
    /// the first hello's said 0x0301 (RFC 9846 5.1); then connected in secp384r1, and the whole
    /// conversation. Our progress stays 0 until the real ServerHello.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.2.4-4", "RFC9846-4.3.8-15#3", "RFC9846-4.3.8-19#4", "RFC9846-4.2.4-6#3", "RFC9846-5.1-9#2",
        "RFC9846-5.1-9#1")]
    public void RetriesForTheServersGroup()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential server = Credential("p256");
        using var s = new TlsServerHarness(server.Key, [server.Certificate], groups: [0x0018, 0x001D], flags: TlsEngine.ServerGroupOrder);
        using var c = new TlsClientHarness();
        byte[] first = c.TakeOutput();
        Assert.True(s.Receive(first).Answer > 0);
        byte[] retry = s.TakeOutput();
        var seen = c.ReceiveAll(retry);
        Assert.All(seen, r => Assert.True(r.Answer > 0, $"alert {r.Event.Alert}"));
        Assert.Equal(0, c.Progress());
        Assert.Equal(0x0018u, c.Negotiated().Group);
        Assert.Equal([32, 32, 64, 32, 32, 48], c.Random.Lengths);
        byte[] second = c.TakeOutput();
        Assert.Equal(20, second[0]);                                    // our change_cipher_spec first
        Assert.Equal([20, 3, 3, 0, 1, 1], second[..6]);
        Assert.Equal([22, 3, 3], second[6..9]);                         // the second hello's record: 0x0303 (5.1's MUST)
        Assert.Equal([22, 3, 1], first[..3]);                           // the first's 0x0301 (5.1's SHOULD)
        byte[] hello = second[(6 + 5)..];
        var extensions = Extensions(hello);
        byte[] shares = extensions.Single(e => e.Type == 51).Data;
        Assert.Equal(0x0018, BinaryPrimitives.ReadUInt16BigEndian(shares.AsSpan(2)));
        Assert.Equal(2 + 4 + 97, shares.Length);
        Assert.Equal(first[(5 + 6)..(5 + 6 + 32 + 33)], hello[6..(6 + 32 + 33)]);   // random and session id
        foreach (var r in s.ReceiveAll(second))
        {
            Assert.True(r.Answer > 0, $"the server took the second hello: alert {r.Event.Alert}");
        }

        TlsPump.Seen rest = PumpFrom(c, s);
        Assert.True(rest.ClientSaw(TlsEngine.EventConnected), $"client alert {rest.ClientAlert}, server alert {rest.ServerAlert}");
        Assert.Equal((2, 0x1301u, 0x0018u, 0x0403u), c.Negotiated());
        Assert.Equal(s.Negotiated(), c.Negotiated());
        Talk(c, s);
    }

    /// <summary>
    /// Client authentication with every kind of client key: the server requires a certificate
    /// (HTTPASM_TLS_CLIENT_AUTH_REQUIRE), our CertificateRequest-chosen scheme is the request's
    /// first our key makes, our Certificate carries our chain octet for octet and our
    /// CertificateVerify verifies (the server keeps the chain: one entry, ours); the CV's draw
    /// (a salt or a hedge) follows the shares' (none for EdDSA).
    /// </summary>
    /// <param name="kind">Our key's kind.</param>
    [Theory]
    [MemberData(nameof(TlsClientAuthTests.Kinds), MemberType = typeof(TlsClientAuthTests))]
    [Requirement("RFC9846-4.5.1-3#1", "RFC9846-4.5.2-1#2", "RFC9846-4.5.2-15", "RFC9846-4.5.2-16#1", "RFC9846-4.4.2-1#1",
        "RFC9846-4.3.3-7.10.1#1")]
    public void AuthenticatesWithEveryKindOfKey(string kind)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential server = Credential("p256");
        TlsInteropTests.Credential ours = Credential(kind);
        using var s = new TlsServerHarness(server.Key, [server.Certificate], flags: TlsEngine.ClientAuthRequire);
        using var c = new TlsClientHarness(keyFile: ours.Key, chain: [ours.Certificate]);
        Assert.Equal(0, c.ConfigAnswer);
        TlsPump.Seen seen = TlsPump.Run(c, s);
        Assert.True(seen.ClientSaw(TlsEngine.EventConnected), $"{kind}: client alert {seen.ClientAlert}, server alert {seen.ServerAlert}");
        Assert.True(seen.ServerSaw(TlsEngine.EventConnected), $"{kind}: server alert {seen.ServerAlert}");
        Assert.Equal([ours.Certificate], s.PeerChain());
        int cv = kind switch { "p256" => 32, "p384" => 48, "p521" => 66, "rsa2048" or "rsa-pss" => 32, _ => 0 };
        Assert.Equal(cv == 0 ? 5 : 6, c.Random.Lengths.Count);
        if (cv != 0)
        {
            Assert.Equal(cv, c.Random.Lengths[^1]);
        }

        Talk(c, s);
    }

    /// <summary>
    /// Without a key we decline: an empty Certificate and no CertificateVerify (4.5.1-3#2), which a
    /// server that only requests takes (its chain then 0 entries) and one that requires refuses
    /// with certificate_required, the alert we then report as the server's.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1-3#2", "RFC9846-4.5.1-3#3")]
    public void DeclinesWithoutAKey()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential server = Credential("p256");
        using (var s = new TlsServerHarness(server.Key, [server.Certificate], flags: TlsEngine.ClientAuthRequest))
        using (var c = new TlsClientHarness())
        {
            TlsPump.Seen seen = TlsPump.Run(c, s);
            Assert.True(seen.ServerSaw(TlsEngine.EventConnected), $"server alert {seen.ServerAlert}");
            Assert.Equal(0, s.PeerCount());
            Talk(c, s);
        }

        using (var s = new TlsServerHarness(server.Key, [server.Certificate], flags: TlsEngine.ClientAuthRequire))
        using (var c = new TlsClientHarness())
        {
            TlsPump.Seen seen = TlsPump.Run(c, s);
            Assert.Equal(116u, seen.ServerAlert);
            Assert.Equal(116u, seen.ClientAlert);
            Assert.True(seen.Client.Single(r => r.Event.Kind == TlsEngine.EventFailed).Event.Flags == TlsEngine.EventPeer);
        }
    }

    /// <summary>
    /// Post-handshake authentication: with HTTPASM_TLS_CLIENT_POST_AUTH we offer it, the server's
    /// request after the handshake is answered with our certificate (the server reports
    /// AUTHENTICATED and keeps our chain), a second request too, and one after a KeyUpdate (its
    /// Finished under our next application secret); data still flows. Without the flag the server
    /// may not ask (its call answers -1), and a client never asks (our call answers -1).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.6-1#1", "RFC9846-4.7.2-1#2")]
    public void AnswersPostHandshakeRequests()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential server = Credential("p256");
        TlsInteropTests.Credential ours = Credential("ed25519");
        using (var s = new TlsServerHarness(server.Key, [server.Certificate], flags: TlsEngine.ClientAuthRequest))
        using (var c = new TlsClientHarness(keyFile: ours.Key, chain: [ours.Certificate], flags: TlsEngine.ClientPostAuth))
        {
            Assert.True(TlsPump.Run(c, s).ClientSaw(TlsEngine.EventConnected));
            Assert.Equal(-1, c.RequestCertificate());
            for (int round = 0; round < 3; round++)
            {
                if (round == 2)
                {
                    Assert.Equal(0, c.KeyUpdate(false));
                    Assert.True(TlsPump.Run(c, s).Server.All(r => r.Answer > 0));
                }

                Assert.Equal(0, s.RequestCertificate());
                TlsPump.Seen seen = TlsPump.Run(c, s);
                Assert.True(seen.ServerSaw(TlsEngine.EventAuthenticated), $"round {round}: server alert {seen.ServerAlert}");
                Assert.Equal([ours.Certificate], s.PeerChain());
            }

            Talk(c, s);
        }

        using (var s = new TlsServerHarness(server.Key, [server.Certificate], flags: TlsEngine.ClientAuthRequest))
        using (var c = new TlsClientHarness())
        {
            Assert.True(TlsPump.Run(c, s).ClientSaw(TlsEngine.EventConnected));
            Assert.Equal(-1, s.RequestCertificate());
        }
    }

    /// <summary>
    /// A post-handshake request when we offered post_handshake_auth but have no key: declined (an
    /// empty Certificate echoing the context, our Finished), which the server reports as
    /// AUTHENTICATED with 0 entries.
    /// </summary>
    [Fact]
    public void DeclinesAPostHandshakeRequestWithoutAKey()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential server = Credential("p256");
        using var s = new TlsServerHarness(server.Key, [server.Certificate], flags: TlsEngine.ClientAuthRequest);
        using var c = new TlsClientHarness(flags: TlsEngine.ClientPostAuth);
        Assert.True(TlsPump.Run(c, s).ClientSaw(TlsEngine.EventConnected));
        Assert.Equal(0, s.RequestCertificate());
        Assert.True(TlsPump.Run(c, s).ServerSaw(TlsEngine.EventAuthenticated));
        Assert.Equal(0, s.PeerCount());
    }

    /// <summary>Pumps a client's hello to the server and both ways from there, then the
    /// conversation, asserting the handshake's outcome on both sides.</summary>
    /// <param name="c">The client (its hello queued).</param>
    /// <param name="s">The server.</param>
    /// <param name="group">The group both must report.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="scheme">The server's CertificateVerify's scheme.</param>
    private static void Converse(TlsClientHarness c, TlsServerHarness s, ushort group, ushort suite, ushort scheme)
    {
        TlsPump.Seen seen = TlsPump.Run(c, s);
        Assert.True(seen.ClientSaw(TlsEngine.EventConnected), $"client alert {seen.ClientAlert}, server alert {seen.ServerAlert}");
        Assert.True(seen.ServerSaw(TlsEngine.EventConnected), $"server alert {seen.ServerAlert}");
        Assert.Equal((2, (uint)suite, (uint)group, (uint)scheme), c.Negotiated());
        Assert.Equal(s.Negotiated(), c.Negotiated());
        Assert.Equal(1, c.PeerCount());
        Talk(c, s);
    }

    /// <summary>Pumps from where a test left the two (no new hello).</summary>
    /// <param name="c">The client.</param>
    /// <param name="s">The server.</param>
    /// <returns>What the pump saw.</returns>
    private static TlsPump.Seen PumpFrom(TlsClientHarness c, TlsServerHarness s) => TlsPump.Run(c, s);

    /// <summary>The conversation after a handshake: data each way (several records' worth from
    /// the client), a KeyUpdate asked by each side with data after it, close_notify each way.</summary>
    /// <param name="c">The client, connected.</param>
    /// <param name="s">The server, connected.</param>
    private static void Talk(TlsClientHarness c, TlsServerHarness s)
    {
        // more than the output span holds: send takes what fits (fewer octets than given, the
        // documented answer), the pump drains it, and the rest follows
        byte[] up = RandomNumberGenerator.GetBytes(40000);
        var received = new List<byte>();
        int sent = 0;
        while (sent < up.Length)
        {
            long taken = c.Send(up.AsSpan(sent));
            Assert.True(taken > 0, $"send took {taken} at {sent}");
            sent += (int)taken;
            received.AddRange(TlsPump.Run(c, s).ServerData);
        }

        Assert.Equal(up, received.ToArray());
        byte[] down = RandomNumberGenerator.GetBytes(300);
        Assert.Equal(down.Length, s.Send(down));
        TlsPump.Seen seen = TlsPump.Run(c, s);
        Assert.Equal(down, seen.ClientData);
        // our KeyUpdate asking the server's, then data each way under the new keys
        Assert.Equal(0, c.KeyUpdate(true));
        Assert.Equal(10, c.Send(new byte[10]));
        TlsPump.Run(c, s);
        Assert.Equal(5, s.Send(new byte[5]));                           // (its KeyUpdate goes first)
        seen = TlsPump.Run(c, s);
        Assert.Equal(new byte[5], seen.ClientData);
        // the server's, asking ours
        Assert.Equal(0, s.KeyUpdate(true));
        TlsPump.Run(c, s);
        Assert.Equal(7, c.Send(new byte[7]));
        seen = TlsPump.Run(c, s);
        Assert.Equal(new byte[7], seen.ServerData);
        Assert.True(seen.Server.All(r => r.Answer > 0) && seen.Client.All(r => r.Answer > 0));
        // close_notify each way
        Assert.Equal(0, c.Close());
        seen = TlsPump.Run(c, s);
        Assert.True(seen.ServerSaw(TlsEngine.EventClosed));
        Assert.Equal(0, s.Close());
        seen = TlsPump.Run(c, s);
        Assert.True(seen.ClientSaw(TlsEngine.EventClosed));
    }
}
