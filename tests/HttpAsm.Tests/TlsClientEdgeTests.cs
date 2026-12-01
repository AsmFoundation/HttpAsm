using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's client (M2 step 4d) at its edges: a configuration edited after init (its bounds
/// checked again by client_init, a group the engine lacks met with internal_error at init and
/// mid-handshake, an output_min that lies met by the engine's room checks at every point it writes,
/// nothing written past the spans); the random source failing at each draw in turn, ECDH scalars
/// drawn out of range, and the cookie-only retry rebuilding every group's share from the private
/// parts kept; every group's checks of the server's share; the scheme chosen for a request by the
/// requester's order; the malformed messages after the handshake; and a key that makes no TLS 1.3
/// signature, refused by the configuration. Against the tests' scripted server
/// (<see cref="TlsTestServer"/>) and the 4c server engine (<see cref="TlsServerHarness"/>).
/// </summary>
public sealed unsafe class TlsClientEdgeTests
{
    /// <summary>The default max_message (HTTPASM_TLS_MESSAGE_DEFAULT): the spans' size.</summary>
    private const int MaxMessage = 16384;

    /// <summary>The share's draws in a group, in the engine's order (tls/kex.asm's header): the
    /// ECDH scalar or X25519/X448's, FFDHE's exponent (RFC 7919's advised length), ML-KEM's seed d
    /// || z (64 octets); the hybrids' halves in their shares' order.</summary>
    /// <param name="group">The group.</param>
    /// <returns>Each draw's octets.</returns>
    private static int[] ShareDraws(ushort group) => group switch
    {
        TlsEngine.X25519 => [32],
        TlsEngine.X448 => [56],
        TlsEngine.Secp256r1 => [32],
        TlsEngine.Secp384r1 => [48],
        TlsEngine.Secp521r1 => [66],
        TlsEngine.Ffdhe2048 => [29],
        TlsEngine.X25519MlKem768 => [64, 32],       // ML-KEM's seed, then the X25519 scalar
        TlsEngine.Secp256r1MlKem768 => [32, 64],    // the P-256 scalar, then the seed
        _ => [48, 64],                              // SecP384r1MLKEM1024: the P-384 scalar, then the seed
    };

    /// <summary>Every group whose share code is its own (the five FFDHE groups share one:
    /// ffdhe2048 stands for them).</summary>
    /// <returns>The groups.</returns>
    public static TheoryData<ushort> Groups() => new()
    {
        TlsEngine.X25519, TlsEngine.X448, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1, TlsEngine.Ffdhe2048,
        TlsEngine.X25519MlKem768, TlsEngine.Secp256r1MlKem768, TlsEngine.Secp384r1MlKem1024,
    };

    /// <summary>The configuration's output_min and memory edited to leave the connection an
    /// output span of exactly <paramref name="octets"/> (the reassembly and peer-chain spans keep
    /// the default max_message each): the C header's footgun, whose cost must stay inside the
    /// spans. Use with <c>memoryLength: Length(octets)</c>.</summary>
    /// <param name="octets">The output span's octets.</param>
    /// <returns>The edit.</returns>
    private static ClientConfigSetter Output(int octets) => c =>
    {
        c->OutputMin = (nuint)octets;
        c->Memory = (nuint)(2 * MaxMessage + octets);
    };

    /// <summary>The memory length that goes with <see cref="Output"/>.</summary>
    /// <param name="octets">The output span's octets.</param>
    /// <returns>The length.</returns>
    private static nuint Length(int octets) => (nuint)(2 * MaxMessage + octets);

    /// <summary>
    /// A configuration edited after init is checked again where it bounds memory: client_init
    /// refuses (-1, nothing written: the connection stays zeroed, no hello queued) a memory raised
    /// past the length given, 0 or 17 groups, 0 or 5 suites, 0 or 5 shares, more shares than
    /// groups, a max_message under the first hello's private parts (the defaults' X25519MLKEM768
    /// and x25519: 2,464 octets) or under one group's (SecP384r1MLKEM1024's 3,216, any of which a
    /// retry may name), an output_min that carries the spans' sum past 2^64, and a max_message
    /// raised so the spans pass the length. An edit inside the bounds (one share of the two)
    /// starts, its hello carrying one share.
    /// </summary>
    [Fact]
    public void RefusesAConfigurationEditedPastItsBounds()
    {
        Platform.RequireLinuxX64();
        var cases = new (string What, ClientConfigSetter Edit, ushort[]? Groups, uint Shares)[]
        {
            ("memory raised past the length", c => c->Memory += 16, null, 0),
            ("no groups", c => c->GroupCount = 0, null, 0),
            ("17 groups", c => c->GroupCount = 17, null, 0),
            ("no suites", c => c->SuiteCount = 0, null, 0),
            ("5 suites", c => c->SuiteCount = 5, null, 0),
            ("no shares", c => c->ShareCount = 0, null, 0),
            ("5 shares", c => c->ShareCount = 5, null, 0),
            ("more shares than groups", c => c->ShareCount = 2, [TlsEngine.X25519], 1),
            ("max_message under the first hello's private parts", c => c->MaxMessage = 2000, null, 0),
            ("max_message under one group's", c => c->MaxMessage = 1000, [TlsEngine.X25519, TlsEngine.Secp384r1MlKem1024], 1),
            ("output_min carried past 2^64", c => c->OutputMin = nuint.MaxValue, null, 0),
            ("the spans past the length", c => c->MaxMessage += 16, null, 0),
        };
        foreach ((string what, ClientConfigSetter edit, ushort[]? groups, uint shares) in cases)
        {
            using var client = new TlsClientHarness(groups: groups, shareCount: shares, beforeStart: edit);
            Assert.Equal(0, client.ConfigAnswer);
            Assert.True(client.InitAnswer == -1, $"{what}: init answered {client.InitAnswer}");
            Assert.True(client.Queued == 0 && client.Progress() == 0, $"{what}: the connection was written");
        }

        using var inside = new TlsClientHarness(beforeStart: c => c->ShareCount = 1);
        Assert.Equal(0, inside.InitAnswer);
        byte[] hello = inside.TakeOutput()[5..];
        Assert.NotNull(TlsTestServer.ShareOf(hello, TlsEngine.X25519MlKem768));
        Assert.Null(TlsTestServer.ShareOf(hello, TlsEngine.X25519));
    }

    /// <summary>
    /// A group edited after init to one the engine lacks (0x1234): client_init's bounds hold (its
    /// size is 0), and the hello's share for it is internal_error (init -1, the connection failed,
    /// nothing queued). Edited after the connection started, the ServerHello naming it finds it
    /// among "our" shares and the key exchange answers internal_error: the alert goes to the
    /// server in the clear, nothing past the spans.
    /// </summary>
    [Fact]
    public void RefusesAGroupTheEngineLacks()
    {
        Platform.RequireLinuxX64();
        using (var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, beforeStart: c => c->Groups[0] = 0x1234))
        {
            Assert.Equal(-1, client.InitAnswer);
            Assert.Equal(0, client.Queued);
            Assert.Equal(-1, client.Progress());
        }

        using var server = new TlsTestServer { ShareGroup = 0x1234 };
        using var started = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1);
        byte[] flight = server.Answer(started.TakeOutput());
        started.EditConfig(c => c->Groups[0] = 0x1234);
        TlsServerHarness.Received r = started.Receive(flight);
        Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"answer {r.Answer}, alert {r.Event.Alert}");
        Assert.Equal(TlsTestClient.Plain(21, [2, 80]), started.TakeOutput());
    }

    /// <summary>
    /// The random source failing at each draw of client_init in turn - the client random, the
    /// legacy_session_id, each private part of the share (both halves of a hybrid's) - fails the
    /// connection at that draw (init -1), no later draw made, nothing queued (no peer heard from
    /// it: no alert either), every later call answering internal_error, and the private parts
    /// drawn before it forgotten (RFC 9846 6). Past the last draw init starts.
    /// </summary>
    /// <param name="group">The group shared alone.</param>
    [Theory]
    [MemberData(nameof(Groups))]
    public void FailsAtEachDrawOfItsHello(ushort group)
    {
        Platform.RequireLinuxX64();
        int[] draws = [32, 32, .. ShareDraws(group)];
        for (int k = 1; k <= draws.Length; k++)
        {
            var script = new RandomScript { FailAt = k };
            using var client = new TlsClientHarness(random: script, groups: [group], shareCount: 1);
            string what = $"{group:X4}: draw {k} of {draws.Length} refused";
            Assert.True(client.InitAnswer == -1, $"{what}: init answered {client.InitAnswer}");
            Assert.Equal(draws[..k], script.Lengths);
            Assert.Equal(0, client.Queued);
            Assert.Equal(-1, client.Progress());
            // the shares' private parts drawn before the refused draw went with the failure (RFC
            // 9846 6: a failed connection forgets its secrets): the peer span, where client_init
            // keeps them until a ServerHello, is zeros (white-box: right after the reassembly span)
            int span = (int)client.Config.MaxMessage;
            int kept = Array.FindIndex(client.MemoryOctets(), span, span, o => o != 0);
            Assert.True(kept < 0, $"{what}: a private part kept at {kept}");
            TlsServerHarness.Received r = client.Receive(TlsTestClient.Plain(21, [1, 0]));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"{what}: then {r.Answer}, alert {r.Event.Alert}");
        }

        var past = new RandomScript { FailAt = draws.Length + 1 };
        using var whole = new TlsClientHarness(random: past, groups: [group], shareCount: 1);
        Assert.Equal(0, whole.InitAnswer);
        Assert.Equal(draws, past.Lengths);
    }

    /// <summary>
    /// The draws after the hello: a retry's share (secp256r1, named by the retry) refused fails
    /// the handshake with internal_error in the clear, the change_cipher_spec queued before the
    /// second hello still there before the alert; our CertificateVerify's hedge (a P-256 client
    /// key, under a CertificateRequest) refused at the server's Finished fails it under our
    /// handshake key, the open flight record (our Certificate) dropped unsent; the same hedge in a
    /// post-handshake answer fails the connection under our application key.
    /// </summary>
    [Fact]
    public void FailsAtTheDrawsAfterItsHello()
    {
        Platform.RequireLinuxX64();
        var script = new RandomScript { FailAt = 4 };
        using (var server = new TlsTestServer { Retry = true, RetryGroup = TlsEngine.Secp256r1 })
        using (var client = new TlsClientHarness(random: script, groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1))
        {
            TlsServerHarness.Received r = client.Receive(server.Answer(client.TakeOutput()));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"the retry's share: {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal([32, 32, 32, 32], script.Lengths);
            Assert.Equal([.. TlsTestClient.Plain(20, [1]), .. TlsTestClient.Plain(21, [2, 80])], client.TakeOutput());
        }

        TlsInteropTests.Credential p256 = TlsClientTests.Credential("p256");
        var hedge = new RandomScript { FailAt = 4 };
        using (var server = new TlsTestServer { Request = true })
        using (var client = new TlsClientHarness(keyFile: p256.Key, chain: [p256.Certificate], random: hedge, groups: [TlsEngine.X25519], shareCount: 1))
        {
            var answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            Assert.True(answers[^1].Answer == -1 && answers[^1].Event.Alert == 80, $"the hedge: alert {answers[^1].Event.Alert}");
            Assert.Equal([32, 32, 32, 32], hedge.Lengths);
            server.Take(client.TakeOutput());
            Assert.Equal([(byte)80], server.Alerts);
            Assert.Null(server.ClientCertificate);
        }

        var post = new RandomScript { FailAt = 4 };
        using (var server = new TlsTestServer())
        using (var client = new TlsClientHarness(keyFile: p256.Key, chain: [p256.Certificate], random: post, groups: [TlsEngine.X25519],
            shareCount: 1, flags: TlsEngine.ClientPostAuth))
        {
            Connect(client, server);
            TlsServerHarness.Received r = client.Receive(server.PostRequest(RandomNumberGenerator.GetBytes(16)));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"the post-handshake hedge: {r.Answer}, alert {r.Event.Alert}");
            server.Take(client.TakeOutput());
            Assert.Equal([(byte)80], server.Alerts);
        }
    }

    /// <summary>Runs a client and the scripted server through a handshake (the client's hello,
    /// the server's flight, the client's flight), asserting it completed.</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    private static void Connect(TlsClientHarness client, TlsTestServer server)
    {
        var answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
        Assert.Contains(answers, r => r.Event.Kind == TlsEngine.EventConnected);
        server.Take(client.TakeOutput());
        Assert.True(server.ClientFinished);
    }

    /// <summary>
    /// An ECDH scalar drawn out of range (all ones: n or more, P-521's after its 521-bit mask) is
    /// drawn again, and the handshake with the 4c server completes on the next one: in each NIST
    /// curve's own group and in both hybrids that carry one. Eight out of range in a row and
    /// client_init stops drawing: internal_error (init -1), no ninth draw, nothing queued.
    /// </summary>
    /// <param name="group">The group.</param>
    /// <param name="size">The scalar's octets.</param>
    [Theory]
    [InlineData(TlsEngine.Secp256r1, 32)]
    [InlineData(TlsEngine.Secp384r1, 48)]
    [InlineData(TlsEngine.Secp521r1, 66)]
    [InlineData(TlsEngine.Secp256r1MlKem768, 32)]
    [InlineData(TlsEngine.Secp384r1MlKem1024, 48)]
    public void DrawsScalarsAgainWhileOutOfRange(ushort group, int size)
    {
        Platform.RequireLinuxX64();
        byte[] high = Enumerable.Repeat((byte)0xFF, size).ToArray();
        TlsInteropTests.Credential p256 = TlsClientTests.Credential("p256");
        var once = new RandomScript().Then(RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32), high);
        using (var client = new TlsClientHarness(random: once, groups: [group], shareCount: 1))
        using (var server = new TlsServerHarness(p256.Key, [p256.Certificate], groups: [group]))
        {
            Assert.Equal(0, client.InitAnswer);
            Assert.Equal(new[] { 32, 32, size, size }, once.Lengths.Take(4));
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientSaw(TlsEngine.EventConnected) && seen.ServerSaw(TlsEngine.EventConnected),
                $"client alert {seen.ClientAlert}, server alert {seen.ServerAlert}");
        }

        var always = new RandomScript { Fallback = false }.Then([RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32),
            .. Enumerable.Repeat(high, 8)]);
        using (var client = new TlsClientHarness(random: always, groups: [group], shareCount: 1))
        {
            Assert.Equal(-1, client.InitAnswer);
            Assert.Equal([32, 32, .. Enumerable.Repeat(size, 8)], always.Lengths);
            Assert.Equal(0, always.Left);
            Assert.Equal(0, client.Queued);
        }
    }

    /// <summary>
    /// A retry with a cookie alone (4.3.2: no group named) gets a second hello carrying the first
    /// hello's share again, octet for octet, rebuilt from the private parts kept in the peer-chain
    /// span (nothing drawn): in every group whose share code is its own - X448 and FFDHE from
    /// their scalars, the NIST curves' points recomputed from theirs, ML-KEM's encapsulation key
    /// copied out of the decapsulation key where FIPS 203 puts it (the hybrids' both halves).
    /// </summary>
    /// <param name="group">The group shared alone.</param>
    [Theory]
    [MemberData(nameof(Groups))]
    [Requirement("RFC9846-4.2.2-1#2")]
    public void RebuildsItsShareForACookieAlone(ushort group)
    {
        Platform.RequireLinuxX64();
        var script = new RandomScript();
        using var server = new TlsTestServer { Retry = true, RetryCookie = [1, 2, 3, 4] };
        using var client = new TlsClientHarness(random: script, groups: [group], shareCount: 1);
        byte[] first = client.TakeOutput();
        int drawn = script.Lengths.Count;
        var answers = client.ReceiveAll(server.Answer(first));
        Assert.All(answers, r => Assert.True(r.Answer > 0, $"{group:X4}: alert {r.Event.Alert}"));
        var records = TlsTestServer.Records(client.TakeOutput());
        Assert.Equal(20, records[0].Type);                  // change_cipher_spec before the second hello
        byte[] second = records.Single(r => r.Type == 22).Content;
        byte[]? before = TlsTestServer.ShareOf(first[5..], group);
        Assert.NotNull(before);
        Assert.Equal(before, TlsTestServer.ShareOf(second, group));
        Assert.Equal(drawn, script.Lengths.Count);
    }

    /// <summary>Every group's refusals of the server's share: a length other than the group's
    /// (illegal_parameter), and the values the group itself refuses - X448's all-zero secret (RFC
    /// 9846 7.4.2), a NIST point off its curve (4.3.8.2: the ECDH halves of the hybrids too), an
    /// FFDHE value outside 1 &lt; Y &lt; p - 1 (RFC 7919 5.1).</summary>
    private static readonly (string Name, ushort Group, Func<byte[], byte[]> Edit)[] BadShares =
    [
        ("x448 of 55 octets", TlsEngine.X448, b => b[..55]),
        ("x448 of zeros", TlsEngine.X448, _ => new byte[56]),
        ("secp256r1 of 64 octets", TlsEngine.Secp256r1, b => b[..64]),
        ("secp384r1 of 96 octets", TlsEngine.Secp384r1, b => b[..96]),
        ("secp384r1 off the curve", TlsEngine.Secp384r1, b => [.. b[..^1], (byte)(b[^1] ^ 1)]),
        ("secp521r1 of 132 octets", TlsEngine.Secp521r1, b => b[..132]),
        ("secp521r1 off the curve", TlsEngine.Secp521r1, b => [.. b[..^1], (byte)(b[^1] ^ 1)]),
        ("ffdhe2048 of 255 octets", TlsEngine.Ffdhe2048, b => b[..255]),
        ("ffdhe2048's Y = 1", TlsEngine.Ffdhe2048, _ => [.. new byte[255], 1]),
        ("X25519MLKEM768 of 1,119 octets", TlsEngine.X25519MlKem768, _ => new byte[1119]),
        ("SecP256r1MLKEM768 of 1,152 octets", TlsEngine.Secp256r1MlKem768, _ => new byte[1152]),
        ("SecP256r1MLKEM768 with its point off the curve", TlsEngine.Secp256r1MlKem768, _ => [4, .. new byte[64], .. new byte[1088]]),
        ("SecP384r1MLKEM1024 of 1,664 octets", TlsEngine.Secp384r1MlKem1024, _ => new byte[1664]),
        ("SecP384r1MLKEM1024 with its point off the curve", TlsEngine.Secp384r1MlKem1024, _ => [4, .. new byte[96], .. new byte[1568]]),
    ];

    /// <summary>The bad shares' names, the theory's data.</summary>
    /// <returns>The names.</returns>
    public static TheoryData<string> BadShareNames() => [.. BadShares.Select(s => s.Name)];

    /// <summary>
    /// The server's share in our group, wrong for it, is illegal_parameter at the ServerHello,
    /// sent to the server in the clear (no keys yet), and our private parts are wiped all the
    /// same.
    /// </summary>
    /// <param name="name">The case (its group and edit in <see cref="BadShares"/>).</param>
    [Theory]
    [MemberData(nameof(BadShareNames))]
    [Requirement("RFC9846-4.3.8-19#3", "RFC9846-4.3.8-19#5", "RFC10024-4.2-5#1")]
    public void RefusesEachGroupsBadShare(string name)
    {
        Platform.RequireLinuxX64();
        (_, ushort group, Func<byte[], byte[]> edit) = BadShares.Single(s => s.Name == name);
        using var server = new TlsTestServer { Group = group, ShareEdit = edit };
        using var client = new TlsClientHarness(groups: [group], shareCount: 1);
        TlsServerHarness.Received r = client.Receive(server.Answer(client.TakeOutput()));
        Assert.True(r.Answer == -1 && r.Event.Alert == 47, $"{name}: answer {r.Answer}, alert {r.Event.Alert}");
        Assert.Equal(TlsTestClient.Plain(21, [2, 47]), client.TakeOutput());
    }

    /// <summary>
    /// The scheme for a CertificateRequest is the requester's first one our key makes (4.4.2's
    /// order): a list of rsa_pkcs1_sha256 (no TLS 1.3 signature: skipped) and ed25519 (not our
    /// P-384 key's) has none, and we decline with an empty Certificate (4.5.1-3#2); a list of
    /// rsa_pkcs1_sha256 then ecdsa_secp384r1_sha384 gets the latter. Both handshakes complete.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1-3#2", "RFC9846-4.5.1.2-9")]
    public void ChoosesItsSchemeByTheRequestsOrder()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential p384 = TlsClientTests.Credential("p384");
        foreach ((ushort[] schemes, ushort? chosen) in new (ushort[], ushort?)[] { ([0x0401, 0x0807], null), ([0x0401, 0x0503], 0x0503) })
        {
            byte[] list = TlsTestClient.V16([.. schemes.SelectMany(TlsTestClient.U16)]);
            using var server = new TlsTestServer { Request = true, RequestExtensions = [(13, list)] };
            using var client = new TlsClientHarness(keyFile: p384.Key, chain: [p384.Certificate], groups: [TlsEngine.X25519], shareCount: 1);
            Connect(client, server);
            if (chosen is null)
            {
                Assert.Equal(TlsTestClient.Message(11, [0, 0, 0, 0]), server.ClientCertificate);
                Assert.Null(server.ClientVerify);
            }
            else
            {
                Assert.Equal(TlsTestClient.U16(chosen.Value), server.ClientVerify![4..6]);
            }
        }
    }

    /// <summary>
    /// What comes after the handshake malformed is decode_error, under our application key: a
    /// post-handshake CertificateRequest whose extensions announce 5 octets with none there, and a
    /// NewSessionTicket of 4 octets.
    /// </summary>
    [Fact]
    public void RefusesMalformedMessagesAfterTheHandshake()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, byte[] message) in new[]
        {
            ("a post-handshake request cut", TlsTestClient.Message(13, [0, 0, 5])),
            ("a NewSessionTicket cut", TlsTestClient.Message(4, [0, 0, 0, 1])),
        })
        {
            using var server = new TlsTestServer();
            using var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientPostAuth);
            Connect(client, server);
            TlsServerHarness.Received r = client.Receive(server.Seal(22, message));
            Assert.True(r.Answer == -1 && r.Event.Alert == 50, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
            server.Take(client.TakeOutput());
            Assert.Equal([(byte)50], server.Alerts);
        }
    }

    /// <summary>A client key that makes no TLS 1.3 signature (an RSASSA-PSS key whose minimum
    /// salt, 64 octets, passes SHA-256's: TLS's salt is the hash's length, 4.3.3) is refused by
    /// the configuration (-1): it could never answer a CertificateRequest.</summary>
    [Fact]
    public void RefusesAKeyThatMakesNoSignature()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential pss = TlsClientTests.Credential("rsa-pss-sha256-salt64");
        using var client = new TlsClientHarness(keyFile: pss.Key, chain: [pss.Certificate]);
        Assert.Equal(-1, client.ConfigAnswer);
    }

    /// <summary>
    /// An output_min that lies (edited after init: the output span exactly the octets given) is
    /// met by the engine's own room checks, inside the spans, at every point the handshake writes:
    /// the first hello (init -1, the connection failed, nothing queued); the change_cipher_spec
    /// after a retry and before our flight; the second hello; and each put of our flight (our
    /// Certificate's header and list, our CertificateVerify's header and signature, our Finished;
    /// and a declining client's empty Certificate). Each fails with internal_error, the alert in
    /// the reserve (in the clear before the ServerHello's keys, under our handshake key after,
    /// the open flight record dropped). The sizes: each record wants its octets and the reserve's
    /// 64 after what is queued (a protected one 22 more: its header, type and tag); the hello is
    /// left queued where a later point is meant (a test's way of filling the span), and the
    /// scripted server is given a copy.
    /// </summary>
    [Fact]
    public void KeepsInsideItsSpansWhenOutputMinLies()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ed = TlsClientTests.Credential("ed25519");
        ushort[] groups = [TlsEngine.X25519, TlsEngine.Secp256r1];
        int hello;
        nuint certificate;
        using (var reference = new TlsClientHarness(keyFile: ed.Key, chain: [ed.Certificate], groups: groups, shareCount: 1))
        {
            hello = reference.Queued;
            certificate = reference.Config.CertificateLength;
        }

        // the first hello: one octet short of its record and the reserve
        using (var client = new TlsClientHarness(groups: groups, shareCount: 1, beforeStart: Output(hello + 63), memoryLength: Length(hello + 63)))
        {
            Assert.Equal(-1, client.InitAnswer);
            Assert.Equal(0, client.Queued);
            Assert.Equal(-1, client.Progress());
        }

        // the change_cipher_spec after a retry (the first hello left queued): 5 octets free of its 6
        using (var server = new TlsTestServer { Retry = true, RetryGroup = TlsEngine.Secp256r1 })
        using (var client = new TlsClientHarness(groups: groups, shareCount: 1, beforeStart: Output(hello + 64 + 5), memoryLength: Length(hello + 64 + 5)))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsServerHarness.Received r = client.Receive(server.Answer(client.Peek()));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"the change_cipher_spec after the retry: {r.Answer}, alert {r.Event.Alert}");
            Assert.EndsWith(Convert.ToHexString(TlsTestClient.Plain(21, [2, 80])), Convert.ToHexString(client.TakeOutput()), StringComparison.Ordinal);
        }

        // the second hello: a cookie of 200 octets makes it 206 octets longer than the first
        using (var server = new TlsTestServer { Retry = true, RetryCookie = new byte[200] })
        using (var client = new TlsClientHarness(groups: groups, shareCount: 1, beforeStart: Output(hello + 64 + 100), memoryLength: Length(hello + 64 + 100)))
        {
            TlsServerHarness.Received r = client.Receive(server.Answer(client.TakeOutput()));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"the second hello: {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal([.. TlsTestClient.Plain(20, [1]), .. TlsTestClient.Plain(21, [2, 80])], client.TakeOutput());
        }

        // the change_cipher_spec before our flight (the hello queued)
        using (var server = new TlsTestServer())
        using (var client = new TlsClientHarness(groups: groups, shareCount: 1, beforeStart: Output(hello + 64 + 5), memoryLength: Length(hello + 64 + 5)))
        {
            var answers = client.ReceiveAll(server.Answer(client.Peek()));
            Assert.True(answers[^1].Answer == -1 && answers[^1].Event.Alert == 80, $"the change_cipher_spec before the flight: alert {answers[^1].Event.Alert}");
            server.Take(client.TakeOutput()[hello..]);
            Assert.Equal([(byte)80], server.Alerts);
        }

        // each put of our flight, one octet short: an Ed25519 key's (its signature 64 octets)
        // answering a request, then a declining client's empty Certificate
        int[] puts = [5, (int)certificate - 5, 8, 64, 4 + 32];
        string[] names = ["our Certificate's header", "our certificate_list", "our CertificateVerify's header", "the signature", "our Finished"];
        int before = 0;
        for (int i = 0; i < puts.Length; i++)
        {
            int octets = hello + 6 + before + puts[i] + 22 + 64 - 1;
            FlightFails(ed, groups, octets, true, names[i]);
            before += puts[i];
        }

        FlightFails(null, groups, hello + 6 + 5 + 22 + 64 - 1, true, "the declining Certificate's header");
    }

    /// <summary>A client with an output span of <paramref name="octets"/> (its hello left queued,
    /// the scripted server given a copy) fails in its flight with internal_error under its
    /// handshake key, read by the server; nothing of the flight reaches the server.</summary>
    /// <param name="key">Our key and certificate, or null (we decline).</param>
    /// <param name="groups">Our groups (one share, the first's).</param>
    /// <param name="octets">The output span's octets.</param>
    /// <param name="request">Whether the server asks for our certificate.</param>
    /// <param name="what">The point, for the messages.</param>
    private static void FlightFails(TlsInteropTests.Credential? key, ushort[] groups, int octets, bool request, string what)
    {
        using var server = new TlsTestServer { Request = request };
        using var client = new TlsClientHarness(keyFile: key?.Key, chain: key is null ? null : [key.Certificate], groups: groups, shareCount: 1,
            beforeStart: Output(octets), memoryLength: Length(octets));
        Assert.True(client.InitAnswer == 0, $"{what}: init answered {client.InitAnswer}");
        byte[] hello = client.Peek();
        var answers = client.ReceiveAll(server.Answer(hello));
        Assert.True(answers[^1].Answer == -1 && answers[^1].Event.Alert == 80, $"{what}: alert {answers[^1].Event.Alert}");
        server.Take(client.TakeOutput()[hello.Length..]);
        Assert.Equal([(byte)80], server.Alerts);
        Assert.False(server.ClientFinished, what);
    }

    /// <summary>floor(2^24.5): AES-GCM's records under one key (HTTPASM_TLS_GCM_RECORDS, RFC 9846 5.5).</summary>
    private const ulong GcmRecords = 23726566;

    /// <summary>
    /// A post-handshake answer under AES-GCM whose records could pass the write key's limit goes
    /// after a KeyUpdate of ours (the server takes one before an answer begins, 4.7.2): two
    /// records short of the limit (where send leaves a key), the server reads our KeyUpdate, then
    /// the answer under the next key (its first record), its Finished verified; three short, the
    /// answer fits and goes under the same key. Two short with no room for the KeyUpdate (our
    /// own data left queued), the answer is internal_error. The sequence numbers are set in the
    /// connection rather than reached by 23 million records (checked first to hold the records
    /// sent so far).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-5.5-1#1")]
    public void UpdatesItsKeyBeforeAnAnswerCouldPassAesGcmsLimit()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ed = TlsClientTests.Credential("ed25519");
        foreach ((ulong shortBy, bool updated) in new[] { (2ul, true), (3ul, false) })
        {
            using var server = new TlsTestServer();
            using var client = new TlsClientHarness(keyFile: ed.Key, chain: [ed.Certificate], groups: [TlsEngine.X25519], shareCount: 1,
                flags: TlsEngine.ClientPostAuth);
            Connect(client, server);
            Assert.Equal(0ul, client.WriteSequence);                // our application key's: nothing sealed yet
            client.WriteSequence = GcmRecords - shortBy;
            server.SetReadSequence(GcmRecords - shortBy);
            Assert.True(client.Receive(server.PostRequest([1, 2])).Answer > 0);
            byte[] answer = client.TakeOutput();
            Assert.Equal(updated ? 2 : 1, TlsTestServer.Records(answer).Count);
            server.Take(answer);
            Assert.True(server.ClientFinished, $"{shortBy} short: the answer's Finished");
            Assert.Equal(updated ? 1ul : GcmRecords - shortBy + 1, client.WriteSequence);
        }

        using (var server = new TlsTestServer())
        using (var client = new TlsClientHarness(keyFile: ed.Key, chain: [ed.Certificate], groups: [TlsEngine.X25519], shareCount: 1,
            flags: TlsEngine.ClientPostAuth))
        {
            Connect(client, server);
            int span = (int)client.Config.OutputMin;
            int data = span - 90 - 22;                              // 90 free: the KeyUpdate wants 27 and the reserve's 64
            Assert.Equal(data, client.Send(new byte[data]));
            client.WriteSequence = GcmRecords - 2;
            TlsServerHarness.Received r = client.Receive(server.PostRequest([1, 2]));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"no room for the KeyUpdate: {r.Answer}, alert {r.Event.Alert}");
        }

        // ChaCha20-Poly1305 has no such limit a connection reaches: no KeyUpdate however far its
        // key's sequence went (against the 4c server engine, which asks after the handshake)
        TlsInteropTests.Credential p256 = TlsClientTests.Credential("p256");
        using (var server = new TlsServerHarness(p256.Key, [p256.Certificate], flags: TlsEngine.ClientAuthRequest))
        using (var client = new TlsClientHarness(keyFile: ed.Key, chain: [ed.Certificate], groups: [TlsEngine.X25519], shareCount: 1,
            suites: [0x1303], flags: TlsEngine.ClientPostAuth))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientSaw(TlsEngine.EventConnected) && seen.ServerSaw(TlsEngine.EventConnected));
            client.WriteSequence = GcmRecords;                      // past AES-GCM's: nothing to ChaCha20
            Assert.Equal(0, server.RequestCertificate());
            byte[] request = server.TakeOutput();
            Assert.True(client.Receive(request).Answer > 0);
            byte[] answer = client.TakeOutput();
            Assert.Single(TlsTestServer.Records(answer));            // the answer alone: no KeyUpdate
            Assert.Equal(GcmRecords + 1, client.WriteSequence);
        }
    }

    /// <summary>
    /// A post-handshake request's answer meets a full output the same way: the caller's own
    /// application data left queued so that each put of the answer (our Certificate's header, the
    /// request's context, our certificate_list, our CertificateVerify's header and signature, our
    /// Finished; a declining client's header, context and empty list) finds one octet less than it
    /// wants, each failing the connection with internal_error under our application key, read by
    /// the server, nothing of the answer sent.
    /// </summary>
    [Fact]
    public void AnswersRequestsOnlyWithinTheOutputLeft()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ed = TlsClientTests.Credential("ed25519");
        byte[] context = RandomNumberGenerator.GetBytes(16);
        nuint certificate;
        using (var reference = new TlsClientHarness(keyFile: ed.Key, chain: [ed.Certificate]))
        {
            certificate = reference.Config.CertificateLength;
        }

        var cases = new List<(string What, bool Key, int Before, int Put)>();
        int[] puts = [5, 16, (int)certificate - 5, 8, 64, 4 + 32];
        string[] names = ["the header", "the context", "the certificate_list", "the CertificateVerify's header", "the signature", "the Finished"];
        int at = 0;
        for (int i = 0; i < puts.Length; i++)
        {
            cases.Add(($"answering: {names[i]}", true, at, puts[i]));
            at += puts[i];
        }

        cases.Add(("declining: the header", false, 0, 5));
        cases.Add(("declining: the context", false, 5, 16));
        cases.Add(("declining: the empty list", false, 21, 3));
        cases.Add(("declining: the Finished", false, 24, 36));
        foreach ((string what, bool withKey, int before, int put) in cases)
        {
            using var server = new TlsTestServer();
            using var client = new TlsClientHarness(keyFile: withKey ? ed.Key : null, chain: withKey ? [ed.Certificate] : null,
                groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientPostAuth);
            Connect(client, server);
            int span = (int)client.Config.OutputMin;
            int free = before + put + 22 + 64 - 1;              // what the answer finds, one short
            int data = span - free - 22;                        // our record's content that leaves it so
            Assert.Equal(data, client.Send(new byte[data]));
            TlsServerHarness.Received r = client.Receive(server.PostRequest(context));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
            server.Take(client.TakeOutput());
            Assert.Equal([(byte)80], server.Alerts);
        }
    }
}
