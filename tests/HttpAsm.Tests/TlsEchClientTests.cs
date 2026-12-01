using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Encrypted Client Hello's client side (RFC 9849, M2 step 4f5: tls/client.asm's ECH steps,
/// tls/ech.asm's ha_tls_ech_choose, ha_tls_ech_outer and ha_tls_ech_grease, tls/config.asm's
/// sizes, tls/engine.asm's ha_tls_out_split), against the tests' own shared-mode server
/// (<see cref="TlsTestServer"/> with an <see cref="EchKey"/>: HPKE by <see cref="HpkeReference"/>,
/// the decoding and confirmations by <see cref="EchReference"/>) and against the engine's own
/// server: the config chosen from a list, ClientHelloOuter and EncodedClientHelloInner as 6.1 and
/// 5.1 build them, the outer hello sealed so the server opens it, acceptance and rejection settled
/// by the confirmations (through a HelloRetryRequest too), ech_required with the retry configs
/// handed to the caller, GREASE, 0-RTT inside ECH, and every rule a client holds a server to, by
/// its alert.
/// </summary>
public sealed unsafe class TlsEchClientTests
{
    /// <summary>The name the inner hello asks for.</summary>
    private const string Secret = "secret.example";

    /// <summary>The configs' public_name.</summary>
    private const string Public = "public.example";

    /// <summary>The five DHKEMs (RFC 9180 7.1).</summary>
    private static readonly ushort[] Kems = [0x0010, 0x0011, 0x0012, 0x0020, 0x0021];

    /// <summary>What one run against the scripted server ended with.</summary>
    /// <param name="Client">The client.</param>
    /// <param name="Answers">Its receive answers, in order.</param>
    /// <param name="Server">The scripted server.</param>
    /// <param name="Held">Native memory the client's configuration points at (its protocols), or
    /// null: freed with the run.</param>
    private sealed record Outcome(TlsClientHarness Client, List<TlsServerHarness.Received> Answers, TlsTestServer Server, IDisposable? Held)
        : IDisposable
    {
        /// <summary>The client's failure alert, or null.</summary>
        public uint? Alert => Answers.Where(r => r.Answer < 0).Select(r => (uint?)r.Event.Alert).FirstOrDefault();

        /// <summary>Whether the client reported CONNECTED.</summary>
        public bool Connected => Answers.Any(r => r.Event.Kind == TlsEngine.EventConnected);

        /// <summary>The first outer hello the server took (its parts).</summary>
        public EchReference.Hello Outer => EchReference.ReadHello(Server.Hellos[0][4..], out _);

        /// <summary>Releases both sides (the client before what its configuration points at).</summary>
        public void Dispose()
        {
            Client.Dispose();
            Server.Dispose();
            Held?.Dispose();
        }
    }

    /// <summary>
    /// Runs the engine's client, offering ECH (or GREASE), against the scripted server: its hello
    /// answered, the server's records fed, the client's output given back, until neither side has
    /// more. The client: x25519 and secp256r1 (x25519's share), AES-128-GCM and AES-256-GCM, the
    /// name <see cref="Secret"/>, a configuration keeping the ECH span.
    /// </summary>
    /// <param name="knob">What the server does (its ECH key among it).</param>
    /// <param name="list">The client's ech_configs (null: none).</param>
    /// <param name="optionsFlags">The options' flags (<see cref="TlsEngine.GreaseEch"/>).</param>
    /// <param name="alpn">The client's protocols (a ProtocolNameList's contents; null: none).</param>
    /// <param name="random">The client's random source (null: random).</param>
    /// <param name="maxMessage">The client's max_message (0: the default).</param>
    /// <returns>What happened.</returns>
    private static Outcome Run(Action<TlsTestServer> knob, byte[]? list, uint optionsFlags = 0, byte[]? alpn = null, RandomScript? random = null,
        uint maxMessage = 0)
    {
        var server = new TlsTestServer();
        knob(server);
        NativeOctets? protocols = alpn is null ? null : new NativeOctets(alpn);
        var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: [0x1301, 0x1302],
            flags: TlsEngine.ClientEch, serverName: Secret, echConfigs: list, resumeFlags: optionsFlags, random: random, maxMessage: maxMessage,
            configure: protocols is null ? null : c =>
            {
                c->Alpn = protocols.Pointer;
                c->AlpnLength = (uint)protocols.Length;
            });
        Assert.True(client.ConfigAnswer == 0 && client.InitAnswer == 0, $"config init {client.ConfigAnswer}, client_init {client.InitAnswer}");
        var answers = new List<TlsServerHarness.Received>();
        byte[] flight = server.Answer(client.TakeOutput());
        for (int round = 0; round < 6 && flight.Length > 0; round++)
        {
            answers.AddRange(client.ReceiveAll(flight));
            byte[] back = client.TakeOutput();
            if (back.Length == 0)
            {
                break;
            }

            server.Take(back);
            flight = server.TakeOutput();
        }

        return new Outcome(client, answers, server, protocols);
    }

    /// <summary>Every DHKEM with the three suites pairing each KDF with an AEAD.</summary>
    /// <returns>(kem, kdf, aead).</returns>
    public static TheoryData<ushort, ushort, ushort> KemsAndSuites()
    {
        var data = new TheoryData<ushort, ushort, ushort>();
        foreach (ushort kem in Kems)
        {
            data.Add(kem, 1, 1);
            data.Add(kem, 2, 2);
            data.Add(kem, 3, 3);
        }

        return data;
    }

    /// <summary>
    /// ECH accepted under each DHKEM and suite: the client seals its inner hello to the config's
    /// key (SetupBaseS, "tls ech" || 0 || ECHConfig as info, the outer hello with the payload
    /// zeroed as AAD), the tests' server opens and decodes it - only under the config's own
    /// config_id (7.1's first method: the client never ignores configuration identifiers, 10.4) -
    /// answers the inner hello (its name) and confirms; the client checks the confirmation,
    /// connects, reports accepted with no retry configs, and reports the inner name.
    /// </summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="kdf">kdf_id.</param>
    /// <param name="aead">aead_id.</param>
    [Theory]
    [MemberData(nameof(KemsAndSuites))]
    [Requirement("RFC9849-6.1-1#1", "RFC9849-6.1-3.4.1", "RFC9849-5-1", "RFC9849-9-1", "RFC9849-10.4-2")]
    public void IsAcceptedUnderEverySuite(ushort kem, ushort kdf, ushort aead)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make(kem: kem, suites: [(kdf, aead)]);
        using Outcome run = Run(s => s.EchKey = key, EchReference.List(key.Config));
        Assert.True(run.Connected, $"alert {run.Alert}, server alerts {string.Join(",", run.Server.Alerts)}");
        Assert.True(run.Server.EchAccepted);
        Assert.Equal((TlsEngine.EchAccepted, (byte[]?)null), run.Client.Ech());
        Assert.Equal(Secret, run.Client.ServerName());
        byte[] ech = run.Outer.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data;
        Assert.Equal([0, 0, (byte)kdf, 0, (byte)aead, key.Fields.ConfigId], ech[..6]);
    }

    /// <summary>
    /// The hellos as RFC 9849 builds them (6.1, 5.1, 6.1.3), checked against the reference:
    /// ClientHelloOuter names the public_name (10.5's values of the public name), carries no ALPN
    /// (10.5: the protocols treated as sensitive) and no inner name, keeps the inner's
    /// legacy_session_id and cipher_suites (6.1's MAY: any field but the random), has a random of
    /// its own (6.1's MUST), and carries supported_versions, supported_groups, key_share and
    /// signature_algorithms in the inner's order (values independent of the true name, 10.5),
    /// copied from the inner hello so that they always match the ones they stand in for when
    /// compressed (10.5's SHOULD NOT compress what only sometimes matches); ClientHelloInner (as
    /// the server rebuilt it) names the real server, offers ALPN (10.5: the name's values go
    /// inside), and carries encrypted_client_hello of type inner; EncodedClientHelloInner is
    /// octet for octet what the reference encodes - an empty legacy_session_id, those four
    /// replaced by ech_outer_extensions, the name's padding to maximum_name_length (none when the
    /// name is longer: max(0, M - D)) and the total to a multiple of 32.
    /// </summary>
    /// <param name="maximumNameLength">The config's maximum_name_length (the name has 14 octets).</param>
    [Theory]
    [InlineData((byte)40)]
    [InlineData((byte)14)]
    [InlineData((byte)5)]
    [Requirement("RFC9849-6.1-7.1.1", "RFC9849-6.1-7.2.1#1", "RFC9849-6.1-7.2.1#2", "RFC9849-6.1-7.3.1", "RFC9849-6.1-7.4.1#2",
        "RFC9849-6.1-7.5.1", "RFC9849-6.1-3.3.1", "RFC9849-5.1-4", "RFC9849-5.1-6#1", "RFC9849-5.1-6#2", "RFC9849-5.1-6#3", "RFC9849-5.1-7",
        "RFC9849-6.1.3-3", "RFC9849-6.1.3-5", "RFC9849-10.5-1#1", "RFC9849-10.5-2#1", "RFC9849-10.11-1", "RFC9849-6.1-7.4.1#1",
        "RFC9849-10.5-1#2", "RFC9849-10.5-2#2", "RFC9849-10.5-3", "RFC9849-10.5-4#1", "RFC9849-10.5-4#2", "RFC9849-10.5-4#3")]
    public void BuildsTheOuterHelloAndTheEncodingTheRfcDescribes(byte maximumNameLength)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make(maximumNameLength: maximumNameLength);
        using Outcome run = Run(s => s.EchKey = key, EchReference.List(key.Config), alpn: Protocols.List("h2", "http/1.1"));
        Assert.True(run.Connected, $"alert {run.Alert}");
        EchReference.Hello outer = run.Outer;
        EchReference.Hello inner = EchReference.ReadHello(run.Server.EchInners[0][4..], out _);
        Assert.Equal([0, .. TlsTestClient.V16([0, .. TlsTestClient.V16(Encoding.ASCII.GetBytes(Public))])],
            [0, .. outer.Extensions.Single(e => e.Type == 0).Data]);
        Assert.Equal(Encoding.ASCII.GetBytes(Secret), inner.Extensions.Single(e => e.Type == 0).Data[5..]);
        Assert.DoesNotContain(outer.Extensions, e => e.Type == 16);
        Assert.Contains(inner.Extensions, e => e.Type == 16);
        Assert.Equal([1], inner.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data);
        Assert.Equal(inner.SessionId, outer.SessionId);
        Assert.Equal(32, outer.SessionId.Length);
        Assert.Equal(inner.Suites, outer.Suites);
        Assert.NotEqual(inner.Random, outer.Random);
        ushort[] run4 = [43, 10, 51, 13];
        Assert.Equal(run4, outer.Extensions.Where(e => run4.Contains(e.Type)).Select(e => e.Type));
        foreach (ushort type in run4)
        {
            Assert.Equal(inner.Extensions.Single(e => e.Type == type).Data, outer.Extensions.Single(e => e.Type == type).Data);
        }

        Assert.Equal(EchReference.EncodeInner(inner, run4, maximumNameLength), run.Server.EchEncoded[0]);
        Assert.Equal(0, run.Server.EchEncoded[0].Length % 32);
    }

    /// <summary>
    /// ECH rejected - by a server whose key rotated, or one holding another config - the client
    /// completes the outer handshake (the server's Finished verified: its key proven; its own
    /// Finished sent, which the server verifies), then fails with ech_required (121), which
    /// reaches the server under the client's application key (M2 step 6: 6.1.6's "when the
    /// handshake completes"); it reports
    /// rejected with the server's retry configs (none sent: NULL, ECH disabled), and the server's
    /// chain stays for the caller to check against the public_name (6.1.7).
    /// </summary>
    /// <param name="rotated">Whether the server holds the key but rejects (else another key).</param>
    /// <param name="retry">Whether it sends retry configs.</param>
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [Requirement("RFC9849-5-14", "RFC9849-6.1.6-2#4", "RFC9849-6.1.6-1#1", "RFC9849-6.1.6-8", "RFC9849-6.1.7-4#1",
        "RFC9849-6.1.6-3", "RFC9849-6.1.6-6")]
    public void FailsWithEchRequiredWhenRejected(bool rotated, bool retry)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        EchKey current = rotated ? key : EchKey.Make(configId: 9);
        byte[] list = EchReference.List(current.Config);
        using Outcome run = Run(s =>
        {
            s.EchKey = current;
            s.EchReject = rotated;
            s.EchRetry = retry ? list : null;
        }, EchReference.List(key.Config));
        Assert.False(run.Connected);
        Assert.Equal(121u, run.Alert);
        Assert.True(run.Server.ClientFinished);
        Assert.Contains((byte)121, run.Server.Alerts);
        Assert.False(run.Server.EchAccepted);
        (int state, byte[]? got) = run.Client.Ech();
        Assert.Equal(TlsEngine.EchRejected, state);
        Assert.Equal(retry ? list : null, got);
        Assert.Single(run.Client.PeerChain());
    }

    /// <summary>
    /// A rejected handshake that fails before the server's Finished verifies (a forged Finished:
    /// decrypt_error) hands over no retry configs, though EncryptedExtensions brought some: 6.1.6
    /// forbids using a failed handshake's (whoever forged the Finished could have sent them too).
    /// The state still says rejected, and the failure is the failure's own alert, never
    /// ech_required - the one answer that tells the caller the server's rejection was
    /// authenticated, so a failed handshake is no signal to disable ECH (6.1.6).
    /// </summary>
    [Fact]
    [Requirement("RFC9849-6.1.6-1#1", "RFC9849-6.1.6-1#2", "RFC9849-6.1.6-1#3")]
    public void HandsOverNoRetryConfigsFromAFailedHandshake()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        EchKey current = EchKey.Make(configId: 9);
        using Outcome run = Run(s =>
        {
            s.EchKey = current;
            s.EchRetry = EchReference.List(current.Config);
            s.CorruptFinished = true;
        }, EchReference.List(key.Config));
        Assert.Equal(51u, run.Alert);
        Assert.Equal((TlsEngine.EchRejected, (byte[]?)null), run.Client.Ech());
    }

    /// <summary>
    /// Through a HelloRetryRequest (the server takes P-256 alone; the client shared X25519):
    /// accepted, the retry's confirmation checked, the second outer hello sealed under the same
    /// context with enc empty (6.1.5) and carrying the second inner hello's updated key_share
    /// (P-256's), which its EncodedClientHelloInner compresses as the reference does (6.1.5's
    /// MAY), the ServerHello confirming over the whole inner transcript; rejected at the first
    /// hello, the retry has no extension - or 8 random octets in it (RFC 9849 7.1's MAY for a
    /// rejecting server), which are no confirmation (6.1.4: rejected) - and the second hello
    /// carries the first's encrypted_client_hello unchanged (RFC 8446 4.1.2's same hello), the
    /// outer handshake ending in ech_required.
    /// </summary>
    /// <param name="accepted">Whether the server opens the first hello.</param>
    /// <param name="noise">Whether a rejecting server's retry carries 8 random octets.</param>
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [Requirement("RFC9849-6.1.5-4.3.1#1", "RFC9849-6.1.5-4.3.1#2", "RFC9849-6.1.1-4#2", "RFC9849-6.1-7.2.1#1", "RFC9849-6.1.5-4.3.1#3")]
    public void GoesThroughAHelloRetryRequest(bool accepted, bool noise)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        EchKey held = accepted ? key : EchKey.Make(configId: 9);
        using Outcome run = Run(s =>
        {
            s.EchKey = held;
            s.Retry = true;
            s.RetryGroup = TlsEngine.Secp256r1;
            s.Group = TlsEngine.Secp256r1;
            s.EchRetry = EchReference.List(held.Config);
            s.EchRetryExtension = noise ? RandomNumberGenerator.GetBytes(8) : null;
        }, EchReference.List(key.Config));
        Assert.Equal(2, run.Server.Hellos.Count);
        byte[] first = run.Outer.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data;
        byte[] second = EchReference.ReadHello(run.Server.Hellos[1][4..], out _).Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data;
        if (accepted)
        {
            Assert.True(run.Connected, $"alert {run.Alert}");
            Assert.Equal(TlsEngine.EchAccepted, run.Client.Ech().State);
            Assert.Equal(first[..6], second[..6]);          // the same suite and config_id
            Assert.Equal([0, 0], second[6..8]);             // enc empty
            Assert.Equal(2, run.Server.EchInners.Count);

            // the second outer hello copies the second inner's updated key_share (P-256's now,
            // not the first hello's X25519 one), and the second encoding compresses it with the
            // other three, as the reference encodes that inner hello
            EchReference.Hello outer2 = EchReference.ReadHello(run.Server.Hellos[1][4..], out _);
            EchReference.Hello inner2 = EchReference.ReadHello(run.Server.EchInners[1][4..], out _);
            byte[] share2 = outer2.Extensions.Single(e => e.Type == 51).Data;
            Assert.Equal(inner2.Extensions.Single(e => e.Type == 51).Data, share2);
            Assert.NotEqual(run.Outer.Extensions.Single(e => e.Type == 51).Data, share2);
            Assert.Equal(TlsEngine.Secp256r1, (ushort)((share2[2] << 8) | share2[3]));
            Assert.Equal(EchReference.EncodeInner(inner2, [43, 10, 51, 13], 32), run.Server.EchEncoded[1]);
            return;
        }

        Assert.Equal(first, second);
        Assert.Equal(121u, run.Alert);
        Assert.Equal(TlsEngine.EchRejected, run.Client.Ech().State);
    }

    /// <summary>The rules the client holds the server to, each with its alert (6.1.4, 6.1.5,
    /// 6.1.6, 6.1.2, 5, 6.2.1).</summary>
    private static readonly (string Name, Func<EchKey, Action<TlsTestServer>> Knob, bool Grease, uint Alert)[] Rules =
    [
        ("a retry's encrypted_client_hello of 7 octets", k => s =>
        {
            s.EchKey = k;
            s.Retry = true;
            s.RetryGroup = TlsEngine.Secp256r1;
            s.EchRetryExtension = new byte[7];
        }, false, 50),
        ("a retry accepting, the ServerHello not confirming", k => s =>
        {
            s.EchKey = k;
            s.Retry = true;
            s.RetryGroup = TlsEngine.Secp256r1;
            s.Group = TlsEngine.Secp256r1;
            s.EchConfirmationEdit = c =>
            {
                c[0] ^= 1;
                return c;
            };
        }, false, 47),
        ("accepted, retry_configs in EncryptedExtensions", k => s =>
        {
            s.EchKey = k;
            s.EncryptedExtensions.Add((TlsEngine.EchVersion, EchReference.List(k.Config)));
        }, false, 110),
        ("rejected, retry_configs that do not read", k => s =>
        {
            s.EchKey = k;
            s.EchReject = true;
            s.EchRetry = [0, 6, 0xFE, 0x0D, 0, 9, 1, 2];
        }, false, 50),
        ("rejected, retry_configs whose length is not the extension's", k => s =>
        {
            s.EchKey = k;
            s.EchReject = true;
            s.EchRetry = [0, 7, 0xFE, 0x0D, 0, 2, 1, 2];
        }, false, 50),
        ("rejected, retry_configs ending inside a config's header", k => s =>
        {
            s.EchKey = k;
            s.EchReject = true;
            s.EchRetry = [0, 6, 0xFE, 0x0D, 0, 0, 0xFE, 0x0D];
        }, false, 50),
        ("rejected, a ServerHello taking a PSK", k => s =>
        {
            s.EchKey = k;
            s.EchReject = true;
            s.HelloExtra.Add((41, [0, 0]));
        }, false, 47),
        ("a ServerHello with encrypted_client_hello", k => s =>
        {
            s.EchKey = k;
            s.HelloExtra.Add((TlsEngine.EchVersion, new byte[8]));
        }, false, 47),
        ("GREASE, a retry's encrypted_client_hello of 9 octets", _ => s =>
        {
            s.Retry = true;
            s.RetryGroup = TlsEngine.Secp256r1;
            s.EchRetryExtension = new byte[9];
        }, true, 50),
        ("GREASE, retry_configs that do not read", _ => s => s.EncryptedExtensions.Add((TlsEngine.EchVersion, [0, 3, 1, 2, 3])), true, 50),
    ];

    /// <summary>The rules' names, the theory's data.</summary>
    /// <returns>Each rule's name.</returns>
    public static TheoryData<string> RuleNames() => [.. Rules.Select(r => r.Name)];

    /// <summary>
    /// Each rule a client holds a server to: a retry's extension of another length than 8
    /// (decode_error, 6.1.4 - GREASE's too, 6.2.1), a ServerHello after an accepting retry that
    /// does not confirm (illegal_parameter, 6.1.5), retry_configs after acceptance
    /// (unsupported_extension, 5), retry_configs that do not read (decode_error, 6.1.6: a config
    /// past the list, the list's length not the extension's, the list ending inside a config's
    /// header - GREASE's too), a ServerHello taking a PSK when ECH was rejected (illegal_parameter, 6.1.2), and
    /// encrypted_client_hello in a ServerHello (illegal_parameter: RFC 8446 4.2's rule for an
    /// extension the client knows in a message not specified for it - ECH's are ClientHello,
    /// HelloRetryRequest and EncryptedExtensions).
    /// </summary>
    /// <param name="name">The rule.</param>
    [Theory]
    [MemberData(nameof(RuleNames))]
    [Requirement("RFC9849-6.1.4-4", "RFC9849-6.1.5-5", "RFC9849-5-9", "RFC9849-6.1.6-2#1", "RFC9849-6.1.6-2#2", "RFC9849-6.1.2-3",
        "RFC9849-6.2.1-4#1")]
    public void HoldsTheServerToTheRules(string name)
    {
        Platform.RequireLinuxX64();
        (string _, Func<EchKey, Action<TlsTestServer>> knob, bool grease, uint alert) = Rules.Single(r => r.Name == name);
        EchKey key = EchKey.Make();
        using Outcome run = Run(knob(key), grease ? null : EchReference.List(key.Config), grease ? TlsEngine.GreaseEch : 0);
        Assert.True(run.Alert == alert, $"{name}: alert {run.Alert}, connected {run.Connected}");
        Assert.Contains((byte)alert, run.Server.Alerts);
    }

    /// <summary>
    /// GREASE (6.2): asked for, or a list with no config the client can use (6.1), the hello
    /// carries an outer encrypted_client_hello no server can open - HKDF-SHA256 with one of
    /// RFC 9180's AEADs (drawn: GreasesEveryAead), a random config_id, enc a valid X25519 key, a
    /// payload a multiple of 32 and the tag long - and is otherwise the real hello (the real
    /// name). A server with keys rejects
    /// it and sends retry configs, which GREASE ignores (6.2.1: not kept); a retry's extension is
    /// read and ignored, and the second hello repeats the first's extension whole (6.2.1). The
    /// state is "none".
    /// </summary>
    /// <param name="how">"flag" (GREASE asked for), "unusable" (a list of nothing usable).</param>
    /// <param name="retry">Whether the server asks for a second hello.</param>
    [Theory]
    [InlineData("flag", false)]
    [InlineData("flag", true)]
    [InlineData("unusable", false)]
    [InlineData("unusable", true)]
    [Requirement("RFC9849-6.2.1-1", "RFC9849-6.1-1#2", "RFC9849-6.2.1-4#2", "RFC9849-6.2.1-5")]
    public void SendsGrease(string how, bool retry)
    {
        Platform.RequireLinuxX64();
        EchKey server = EchKey.Make();
        EchReference.Config unusable = EchKey.Make().Fields with { Kem = 0x0099 };
        byte[]? list = how == "unusable" ? EchReference.List(EchReference.Encode(unusable)) : null;
        using Outcome run = Run(s =>
        {
            s.EchKey = server;
            s.EchRetry = EchReference.List(server.Config);
            if (retry)
            {
                s.Retry = true;
                s.RetryGroup = TlsEngine.Secp256r1;
                s.Group = TlsEngine.Secp256r1;
                s.EchRetryExtension = RandomNumberGenerator.GetBytes(8);
            }
        }, list, how == "flag" ? TlsEngine.GreaseEch : 0);
        Assert.True(run.Connected, $"alert {run.Alert}");
        Assert.Equal((TlsEngine.EchNone, (byte[]?)null), run.Client.Ech());
        Assert.False(run.Server.EchAccepted);
        EchReference.Hello hello = run.Outer;
        Assert.Equal(Encoding.ASCII.GetBytes(Secret), hello.Extensions.Single(e => e.Type == 0).Data[5..]);
        byte[] ech = hello.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data;
        Assert.Equal([0, 0, 1, 0], ech[..4]);                              // outer, HKDF-SHA256
        Assert.InRange(ech[4], 1, 3);                                       // an AEAD of RFC 9180's
        Assert.Equal([0, 32], ech[6..8]);
        int payload = (ech[40] << 8) | ech[41];
        Assert.Equal(payload, ech.Length - 42);
        Assert.Equal(16, payload % 32);
        Assert.DoesNotContain(hello.Extensions, e => e.Type == 41);          // (no PSK offered)
        if (retry)
        {
            Assert.Equal(ech, EchReference.ReadHello(run.Server.Hellos[1][4..], out _).Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data);
        }
    }

    /// <summary>
    /// GREASE's suite varies (RFC 9849 6.2.1: "The selection SHOULD vary, so that all plausible
    /// configurations are exercised"; until M2 step 6 it was HKDF-SHA256 with AES-128-GCM
    /// always): HKDF-SHA256 with the AEAD its selector octet - drawn beside the config_id - picks,
    /// (selector * 3) >> 8 among AES-128-GCM, AES-256-GCM and ChaCha20Poly1305. The selectors at
    /// each end of the three ranges (0 and 85, 86 and 170, 171 and 255, scripted) give 1, 2 and
    /// 3; the config_id is the pair's first octet as drawn; the payload's length does not depend
    /// on the AEAD. Each hello is held constant only within its connection (a second hello repeats
    /// the first's whole: SendsGrease), never across them (6.2.1's MAY not taken).
    /// </summary>
    /// <param name="selector">The selector octet drawn.</param>
    /// <param name="aead">The aead_id it must pick.</param>
    [Theory]
    [InlineData(0, 1)]
    [InlineData(85, 1)]
    [InlineData(86, 2)]
    [InlineData(170, 2)]
    [InlineData(171, 3)]
    [InlineData(255, 3)]
    [Requirement("RFC9849-6.2.1-2.2.1#1")]
    public void GreasesEveryAead(byte selector, byte aead)
    {
        Platform.RequireLinuxX64();
        var script = new RandomScript().Then(RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32),
            [0x5A, selector]);
        using var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret,
            resumeFlags: TlsEngine.GreaseEch, random: script);
        Assert.Equal(0, client.InitAnswer);
        Assert.Empty(script.Failures);
        Assert.Equal(0, script.Left);
        byte[] first = client.TakeOutput();
        EchReference.Hello hello = EchReference.ReadHello(first[(5 + 4)..], out _);
        byte[] ech = hello.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data;
        Assert.Equal([0, 0, 1, 0, aead, 0x5A, 0, 32], ech[..8]);
        Assert.Equal(16, ((ech[40] << 8) | ech[41]) % 32);
    }

    /// <summary>
    /// The config chosen from a list (4, 4.2, 6.1, 6.1.7): the first a client may use, the others
    /// skipped - another version (0xfe0c), a KEM it lacks, no suite of its own (export-only, an
    /// unknown KDF), a public_name 6.1.7 rejects (an IPv4 literal), a mandatory extension it does
    /// not know, one whose HPKE info ("tls ech" || 0 || ECHConfig) would not fit the client's area
    /// for it (max_message octets: a 16 KiB optional extension) - and the one after them sealed to
    /// (its config_id on the wire, its server accepting), though another usable one follows it
    /// (read all the same, M2 step 6f: the list is taken whole, the chosen config's fields read
    /// again after the rest).
    /// </summary>
    [Fact]
    [Requirement("RFC9849-4-4.2.1", "RFC9849-4-8.4.1", "RFC9849-4.2-2#1", "RFC9849-4.2-2#2", "RFC9849-6.1.7-5#1", "RFC9849-6.1.7-5#2",
        "RFC9849-6.1.7-7", "RFC9849-6.1-1#1")]
    public void ChoosesTheFirstConfigItCanUse()
    {
        Platform.RequireLinuxX64();
        EchKey good = EchKey.Make(configId: 9);
        EchReference.Config f = EchKey.Make(configId: 3).Fields;
        byte[] version = [0xFE, 0x0C, .. EchReference.Encode(f)[2..]];
        byte[] list = EchReference.List(version,
            EchReference.Encode(f with { Kem = 0x0099 }),
            EchReference.Encode(f with { Suites = [(1, 0xFFFF), (4, 1)] }),
            EchReference.Encode(f with { PublicName = "192.168.0.1" }),
            EchReference.Encode(f with { Extensions = [(0x8A8A, [])] }),
            EchReference.Encode(f with { Extensions = [(0x0A0A, new byte[16_400])] }),
            good.Config,
            EchKey.Make(configId: 11).Config);
        using Outcome run = Run(s => s.EchKey = good, list);
        Assert.True(run.Connected, $"alert {run.Alert}");
        Assert.Equal(9, run.Outer.Extensions.Single(e => e.Type == TlsEngine.EchVersion).Data[5]);
        Assert.Equal(TlsEngine.EchAccepted, run.Client.Ech().State);
    }

    /// <summary>
    /// What client_init refuses (-3, nothing written) in the ECH options: a list or GREASE on a
    /// configuration without HTTPASM_TLS_CLIENT_ECH (its memory keeps no ECH span), a length
    /// without its list, and a list that does not read (its length not the rest, under 6 octets,
    /// a config past it, the list ending inside a config's header, a 0xfe0d config whose
    /// contents do not read - cut short, and each way <see cref="EchReference.Malformed"/>
    /// lists - alone, or after a config the client could use: a list is refused whole, whatever
    /// comes first). And what config init refuses (-1): HTTPASM_TLS_CLIENT_ECH with a max_message under
    /// the inner hello and its spare 1,024 octets (512; and 8,192, which a configuration without
    /// ECH takes).
    /// </summary>
    [Fact]
    public void RefusesEchOptionsItCannotHonor()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        byte[] list = EchReference.List(key.Config);
        var cases = new List<(string What, uint Flags, byte[]? List, uint OptionFlags, ClientOptionsSetter? Edit)>
        {
            ("a list without the configuration's flag", 0, list, 0, null),
            ("GREASE without the configuration's flag", 0, null, TlsEngine.GreaseEch, null),
            ("a length without its list", TlsEngine.ClientEch, null, 0, o => o->EchConfigsLength = 6),
            ("a list's length not its rest", TlsEngine.ClientEch, [.. list, 0], 0, null),
            ("a list of 5 octets", TlsEngine.ClientEch, [0, 3, 0xFE, 0x0D, 0], 0, null),
            ("a config past the list", TlsEngine.ClientEch, [0, 6, 0xFE, 0x0D, 0, 9, 1, 2], 0, null),
            ("a config's contents cut short", TlsEngine.ClientEch, EchReference.List(key.Config[..^1]) is var cut ? [.. cut[..2], 0xFE, 0x0D, (byte)((key.Config.Length - 4) >> 8), (byte)(key.Config.Length - 4), .. key.Config[4..^1]] : null, 0, null),
            // a config of another version (skipped, framed only), then 2 octets: no config's header
            ("a list ending inside a config's header", TlsEngine.ClientEch, EchReference.List([0xFE, 0x0C, 0, 0], [0xFE, 0x0D]), 0, null),
        };
        // every way a 0xfe0d config's contents fail to read (the reader's every refusal), alone
        // in the list, and after a config the client could use (M2 step 6f: the list is read
        // whole before one is chosen - the tls_session fuzzer found a usable first config taken
        // with a broken one after it)
        cases.AddRange(EchReference.Malformed().Select(m => ($"a config with {m.What}", TlsEngine.ClientEch, (byte[]?)EchReference.List(m.Config), 0u, (ClientOptionsSetter?)null)));
        cases.AddRange(EchReference.Malformed().Select(m => ($"a usable config, then one with {m.What}", TlsEngine.ClientEch,
            (byte[]?)EchReference.List(key.Config, m.Config), 0u, (ClientOptionsSetter?)null)));
        cases.Add(("a usable config, then one past the list", TlsEngine.ClientEch, EchReference.List(key.Config, [0xFE, 0x0D, 0, 9, 1, 2]), 0, null));
        foreach ((string what, uint flags, byte[]? l, uint optionFlags, ClientOptionsSetter? edit) in cases)
        {
            using var client = new TlsClientHarness(flags: flags, serverName: Secret, echConfigs: l, resumeFlags: optionFlags, optionsSetter: edit);
            Assert.True(client.ConfigAnswer == 0 && client.InitAnswer == -3, $"{what}: {client.ConfigAnswer}/{client.InitAnswer}");
            Assert.Equal(-1, client.Ech().State);
        }

        using var small = new TlsClientHarness(flags: TlsEngine.ClientEch, maxMessage: 512);
        Assert.Equal(-1, small.ConfigAnswer);

        // a max_message that holds the hello (its ticket's and cookie's 4,096 octets each) but not
        // the inner hello's spare 1,024 octets: refused with ECH alone
        using var plain = new TlsClientHarness(maxMessage: 8192);
        Assert.Equal(0, plain.ConfigAnswer);
        using var tight = new TlsClientHarness(flags: TlsEngine.ClientEch, maxMessage: 8192);
        Assert.Equal(-1, tight.ConfigAnswer);
    }

    /// <summary>
    /// What ECH adds to a client configuration's sizes: the memory by the ECH span (its head,
    /// 1,936 octets, and three max_message areas) and the output's growth; output_min by the outer
    /// hello's room (twice the inner and 1,024, and its records' headers).
    /// </summary>
    [Fact]
    public void SizesTheConnectionForEch()
    {
        Platform.RequireLinuxX64();
        using var plain = new TlsClientHarness();
        using var keyed = new TlsClientHarness(flags: TlsEngine.ClientEch);
        long output = (long)(keyed.Config.OutputMin - plain.Config.OutputMin);
        Assert.True(output > 0 && keyed.Config.OutputMin % 64 == 0, $"output_min grew {output}");
        Assert.Equal(output + (3 * (long)plain.Config.MaxMessage) + 1936, (long)(keyed.Config.Memory - plain.Config.Memory));
    }

    /// <summary>
    /// The random source's draws for an ECH client's first hello, in order (the C header's
    /// order): the client random, the legacy_session_id, the share's private parts, then the
    /// outer random and the HPKE ikm (Nsk); a GREASE client's: the share's, then the config_id
    /// with the AEAD's selector (2: M2 step 6), the scalar and the payload. Each refused in turn
    /// fails client_init (internal_error, nothing queued).
    /// </summary>
    /// <param name="grease">Whether the client sends GREASE instead.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DrawsInItsOrderAndFailsAtEachDraw(bool grease)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        byte[]? list = grease ? null : EchReference.List(key.Config);
        uint optionFlags = grease ? TlsEngine.GreaseEch : 0;
        int[] lengths;
        using (var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret,
            echConfigs: list, resumeFlags: optionFlags))
        {
            Assert.Equal(0, client.InitAnswer);
            lengths = [.. client.Random.Lengths];
        }

        Assert.Equal([32, 32, 32], lengths[..3]);
        if (grease)
        {
            Assert.Equal([2, 32], lengths[3..5]);
            Assert.Equal(6, lengths.Length);
            Assert.Equal(16, lengths[5] % 32);
        }
        else
        {
            Assert.Equal([32, 32], lengths[3..]);
        }

        for (int at = 1; at <= lengths.Length; at++)
        {
            using var failing = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret,
                echConfigs: list, resumeFlags: optionFlags, random: new RandomScript { FailAt = at });
            Assert.True(failing.InitAnswer == -1, $"draw {at}: {failing.InitAnswer}");
            Assert.Empty(failing.TakeOutput());
        }
    }

    /// <summary>A server of the engine holding an ECH ring, P-256's credential.</summary>
    /// <param name="ring">The keys.</param>
    /// <param name="also">More configuration, or null.</param>
    /// <returns>The server.</returns>
    private static TlsServerHarness EngineServer(EchKeyRing ring, ConfigSetter? also = null) =>
        new(TlsClientTests.Credential("p256").Key, [TlsClientTests.Credential("p256").Certificate], configure: c =>
        {
            ring.Install(c);
            also?.Invoke(c);
        });

    /// <summary>
    /// The engine's client against the engine's server: accepted, both report it, the server
    /// answered the inner name; rejected (the server holds another key), the client ends with
    /// ech_required, which the server reports as the client's alert, and holds the server's retry
    /// configs octet for octet. Each directly and through a HelloRetryRequest (the server takes
    /// P-256 alone; the client shares X25519): accepted, the retry's confirmation; rejected, the
    /// server's 8 random octets in its place (7.1's MAY), which the client takes for no
    /// confirmation.
    /// </summary>
    /// <param name="accepted">Whether the server holds the client's config's key.</param>
    /// <param name="retry">Whether the server asks for a second hello.</param>
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [Requirement("RFC9849-7.2-1", "RFC9849-5-14", "RFC9849-7.1-14.2.1#1", "RFC9849-7.1-14.1.1")]
    public void SpeaksEchWithTheEnginesServer(bool accepted, bool retry)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        EchKey held = accepted ? key : EchKey.Make(configId: 9);
        using EchKeyRing ring = EchKeyRing.Of(held);
        using TlsServerHarness server = EngineServer(ring, retry ? c =>
        {
            c->Groups[0] = TlsEngine.Secp256r1;
            c->GroupCount = 1;
        } : null);
        using var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret,
            echConfigs: EchReference.List(key.Config));
        Assert.Equal(0, client.InitAnswer);
        // (with retry, a HelloRetryRequest is the only way on: the client's one share is X25519's)
        TlsPump.Seen seen = TlsPump.Run(client, server);
        if (accepted)
        {
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(TlsEngine.EchAccepted, client.Ech().State);
            Assert.Equal(TlsEngine.EchAccepted, server.Ech().State);
            Assert.Equal(Secret, server.ServerName());
            return;
        }

        Assert.Equal(121u, seen.ClientAlert);
        Assert.Equal(121u, seen.ServerAlert);
        Assert.Equal(TlsEngine.EchRejected, server.Ech().State);
        Assert.Equal(Public, server.ServerName());
        (int state, byte[]? configs) = client.Ech();
        Assert.Equal(TlsEngine.EchRejected, state);
        Assert.Equal(EchReference.List(held.Config), configs);
    }

    /// <summary>
    /// ECH rejected (RFC 9849 6.1.6, 6.1.7): the client completes the outer handshake before it
    /// aborts - asked for a certificate, it sends an empty Certificate though it holds a key and
    /// chain (no client certificate goes to a server authenticated for the public name alone), no
    /// CertificateVerify, and its Finished, which the scripted server verifies - and then
    /// ech_required, which the server reads under the client's application key. The same client
    /// with ECH accepted answers the request with its certificate and CertificateVerify.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-6.1.7-2.2.1")]
    public void DeclinesACertificateWhenEchIsRejected()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential own = TlsClientTests.Credential("p384");
        foreach (bool accepted in new[] { false, true })
        {
            EchKey key = EchKey.Make();
            using var server = new TlsTestServer { EchKey = key, EchReject = !accepted, Request = true };
            using var client = new TlsClientHarness(own.Key, [own.Certificate], groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1,
                suites: [0x1301, 0x1302], flags: TlsEngine.ClientEch, serverName: Secret, echConfigs: EchReference.List(key.Config));
            Assert.True(client.ConfigAnswer == 0 && client.InitAnswer == 0, $"config init {client.ConfigAnswer}, client_init {client.InitAnswer}");
            var answers = new List<TlsServerHarness.Received>();
            byte[] flight = server.Answer(client.TakeOutput());
            for (int round = 0; round < 6 && flight.Length > 0; round++)
            {
                answers.AddRange(client.ReceiveAll(flight));
                byte[] back = client.TakeOutput();
                if (back.Length == 0)
                {
                    break;
                }

                server.Take(back);
                flight = server.TakeOutput();
            }

            Assert.True(server.ClientFinished, $"accepted {accepted}: the client's Finished");
            if (accepted)
            {
                Assert.Contains(answers, a => a.Event.Kind == TlsEngine.EventConnected);
                Assert.NotNull(server.ClientVerify);
                Assert.Equal(own.Certificate, server.ClientCertificate![(4 + 1 + 3 + 3)..(4 + 1 + 3 + 3 + own.Certificate.Length)]);
                continue;
            }

            Assert.Equal(121u, answers.Where(r => r.Answer < 0).Select(r => r.Event.Alert).First());
            Assert.DoesNotContain(answers, a => a.Event.Kind == TlsEngine.EventConnected);
            Assert.Equal([11, 0, 0, 4, 0, 0, 0, 0], server.ClientCertificate);    // an empty context and certificate_list
            Assert.Null(server.ClientVerify);
            Assert.Equal([121], server.Alerts);
            Assert.Equal(TlsEngine.EchRejected, client.Ech().State);
        }
    }

    /// <summary>
    /// The key log names the handshake by the hello it used (RFC 9850 2.1): with ECH accepted,
    /// by the inner hello's random - which the network never saw: both sides log the same
    /// random, and it is not the outer hello's on the wire - and with ECH rejected, by the outer
    /// hello's ("Otherwise, the Random field from the Outer ClientHello MUST be used"; M2 step 6
    /// found the client logging its inner random then), on both sides. Every line each side
    /// logged carries it.
    /// </summary>
    /// <param name="accepted">Whether the server holds the client's config's key.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9850-2.1-1#1")]
    public void LogsTheRandomOfTheHelloItsHandshakeUsed(bool accepted)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        EchKey held = accepted ? key : EchKey.Make(configId: 9);
        using EchKeyRing ring = EchKeyRing.Of(held);
        using var serverLog = new KeyLogBook();
        using var clientLog = new KeyLogBook();
        using TlsServerHarness server = EngineServer(ring, c => serverLog.Install(c));
        using var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret,
            echConfigs: EchReference.List(key.Config), configure: c => clientLog.Install(c));
        Assert.Equal(0, client.InitAnswer);
        byte[] first = client.TakeOutput();
        byte[] outer = first[(5 + 4 + 2)..(5 + 4 + 2 + 32)];               // the outer hello's random, as sent
        var answers = server.ReceiveAll(first);
        Assert.All(answers, r => Assert.True(r.Answer > 0, $"the server took the hello: alert {r.Event.Alert}"));
        TlsPump.Run(client, server);
        Assert.Equal(accepted ? TlsEngine.EchAccepted : TlsEngine.EchRejected, server.Ech().State);
        Assert.NotEmpty(clientLog.Lines);
        Assert.NotEmpty(serverLog.Lines);
        byte[] named = clientLog.Lines[0].Random;
        Assert.All(clientLog.Lines, l => Assert.Equal(named, l.Random));
        Assert.All(serverLog.Lines, l => Assert.Equal(named, l.Random));
        if (accepted)
        {
            Assert.NotEqual(outer, named);                                  // the inner hello's: never on the wire
        }
        else
        {
            Assert.Equal(outer, named);
        }
    }

    /// <summary>
    /// httpasm_tls13_wipe reaches every octet a connection holds, its ECH span among them (M2
    /// step 6 found the wipe passing that span over: it holds the HPKE context's secrets and the
    /// inner hello, the true server name in it). After an ECH handshake between the engines -
    /// accepted, and rejected - the client's memory held the secret name before the wipe (the
    /// inner hello in its span), and after it both connections and every octet of their memory -
    /// the reassembly, peer-chain, ECH and output spans - are zeros.
    /// </summary>
    /// <param name="accepted">Whether the server holds the client's config's key.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WipesTheEchSpanWithTheRest(bool accepted)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        EchKey held = accepted ? key : EchKey.Make(configId: 9);
        using EchKeyRing ring = EchKeyRing.Of(held);
        using TlsServerHarness server = EngineServer(ring, null);
        using var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret,
            echConfigs: EchReference.List(key.Config));
        Assert.Equal(0, client.InitAnswer);
        TlsPump.Run(client, server);
        Assert.Equal(accepted ? TlsEngine.EchAccepted : TlsEngine.EchRejected, server.Ech().State);
        byte[] name = Encoding.ASCII.GetBytes(Secret);
        Assert.True(client.MemoryOctets().AsSpan().IndexOf(name) >= 0, "the client's memory never held its inner hello");
        if (accepted)
        {
            Assert.True(server.MemoryOctets().AsSpan().IndexOf(name) >= 0, "the server's memory never held the inner hello");
        }

        foreach ((string who, (byte[] connection, byte[] memory)) in new[] { ("the server", server.WipeAndRead()), ("the client", client.WipeAndRead()) })
        {
            Assert.True(Array.FindIndex(connection, o => o != 0) < 0, $"{who}: a connection octet survived the wipe");
            int left = Array.FindIndex(memory, o => o != 0);
            Assert.True(left < 0, $"{who}: memory octet {left} of {memory.Length} survived the wipe");
        }
    }

    /// <summary>
    /// 0-RTT inside ECH between the engine's client and server: the first connection (ECH
    /// accepted) gives a session; the second offers it with early data in its inner hello, the
    /// outer carrying a GREASE pre_shared_key and early_data (6.1, 6.1.2); the server opens the
    /// inner hello, resumes, takes the early data keyed from the inner hello; both report
    /// RESUMED and EARLY_ACCEPTED, and ECH accepted.
    /// </summary>
    /// <exception cref="InvalidOperationException">The first connection saved no session (a
    /// failure of the test's premise, reported as such).</exception>
    [Fact]
    [Requirement("RFC9849-6.1-7.6.1#1", "RFC9849-6.1-7.6.1#3", "RFC9849-6.1-7.7.1", "RFC9849-6.1.2-1")]
    public void ResumesWithEarlyDataInsideEch()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using var world = new TlsTickets();
        byte[] list = EchReference.List(key.Config);
        byte[] session;
        using (TlsServerHarness server = EngineServer(ring, world.ServerSettings(maxEarlyData: 1024)))
        using (var client = new TlsClientHarness(flags: TlsEngine.ClientEch, serverName: Secret, echConfigs: list, configure: world.ClientSettings()))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientSaw(TlsEngine.EventTicket) && client.Ech().State == TlsEngine.EchAccepted, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            session = client.SessionSave(0) ?? throw new InvalidOperationException("no session");
        }

        world.Server.Now += 1000;
        world.Client.Now += 1000;
        using (TlsServerHarness server = EngineServer(ring, world.ServerSettings(maxEarlyData: 1024)))
        using (var client = new TlsClientHarness(flags: TlsEngine.ClientEch, serverName: Secret, echConfigs: list, configure: world.ClientSettings(),
            session: session, resumeFlags: TlsEngine.ResumeEarlyData))
        {
            Assert.Equal(0, client.InitAnswer);
            EchReference.Hello outer = EchReference.ReadHello(client.Peek()[9..], out _);
            Assert.Equal([TlsEngine.EchVersion, 41], outer.Extensions.TakeLast(2).Select(e => e.Type));
            Assert.Contains(outer.Extensions, e => e.Type == 42);
            Assert.Contains(outer.Extensions, e => e.Type == 45);
            var early = new List<TlsServerHarness.Received>(server.ReceiveAll(client.TakeOutput()));
            Assert.Equal(12, client.Send("early inside"u8));
            early.AddRange(server.ReceiveAll(client.TakeOutput()));
            Assert.Equal("early inside"u8.ToArray(), early.Where(r => r.Event.Kind == TlsEngine.EventEarlyData).SelectMany(r => r.Data).ToArray());
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, seen.ClientConnected);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, seen.ServerConnected);
            Assert.Equal(TlsEngine.EchAccepted, client.Ech().State);
            Assert.Equal(TlsEngine.EchAccepted, server.Ech().State);
        }
    }

    /// <summary>
    /// A client offering a PSK inside ECH (a session from an earlier ECH connection) puts a
    /// GREASE pre_shared_key in the outer hello (6.1.2): after the hello's draws, the outer random
    /// and the ikm, its identity with its age (the ticket's octets and 4) and its binder (the
    /// session's hash's length) are drawn. Each of those two draws refused fails client_init
    /// (-1: internal_error, nothing queued).
    /// </summary>
    /// <exception cref="InvalidOperationException">The first connection saved no session (a
    /// failure of the test's premise, reported as such).</exception>
    [Fact]
    [Requirement("RFC9849-6.1.2-1")]
    public void DrawsTheGreasePskAndFailsAtItsDraws()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        using var world = new TlsTickets();
        byte[] list = EchReference.List(key.Config);
        byte[] session;
        using (TlsServerHarness server = EngineServer(ring, world.ServerSettings()))
        using (var client = new TlsClientHarness(flags: TlsEngine.ClientEch, serverName: Secret, echConfigs: list, configure: world.ClientSettings()))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientSaw(TlsEngine.EventTicket), $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            session = client.SessionSave(0) ?? throw new InvalidOperationException("no session");
        }

        int ticket = BitConverter.ToUInt16(session, TlsSession.TicketLength);
        int binder = session[TlsSession.Suite] == 0x02 ? 48 : 32;      // (0x1302: SHA-384's)
        TlsClientHarness Resuming(RandomScript? random) => new(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientEch,
            serverName: Secret, echConfigs: list, configure: world.ClientSettings(), session: session, random: random);
        using (TlsClientHarness client = Resuming(null))
        {
            Assert.Equal(0, client.InitAnswer);
            Assert.Equal([32, 32, 32, 32, 32, ticket + 4, binder], client.Random.Lengths);
        }

        for (int at = 6; at <= 7; at++)
        {
            using TlsClientHarness failing = Resuming(new RandomScript { FailAt = at });
            Assert.True(failing.InitAnswer == -1, $"draw {at}: {failing.InitAnswer}");
            Assert.Equal(0, failing.Queued);
        }
    }

    /// <summary>
    /// An output_min that lies (edited after init: the output span exactly the octets given)
    /// meets the outer hello's own room check (the inner hello is built in the ECH span; the
    /// outer goes where its records go): the first, one octet short of its record and the
    /// reserve, fails client_init (-1, nothing queued); the second - after a retry whose
    /// 200-octet cookie makes it longer than the first (the cookie in the outer hello and in the
    /// encoded inner one) - fails the handshake with internal_error in the clear, after the
    /// change_cipher_spec queued before it.
    /// </summary>
    [Fact]
    public void KeepsInsideItsSpansWhenOutputMinLies()
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        byte[] list = EchReference.List(key.Config);
        int hello;
        nuint memory = 0;
        nuint outputMin = 0;
        TlsClientHarness Client(int octets)
        {
            // octets 0: the configuration as init made it; else the output span edited to them
            // (the spans as init laid them: reassembly, peer chain, the ECH span)
            nuint length = octets == 0 ? 0 : memory - outputMin + (nuint)octets;
            return new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret,
                echConfigs: list, memoryLength: length, beforeStart: octets == 0 ? null : c =>
                {
                    c->OutputMin = (nuint)octets;
                    c->Memory = length;
                });
        }

        using (TlsClientHarness reference = Client(0))
        {
            hello = reference.Queued;
            memory = reference.Config.Memory;
            outputMin = reference.Config.OutputMin;
        }

        using (TlsClientHarness client = Client(hello + 63))
        {
            Assert.Equal(-1, client.InitAnswer);
            Assert.Equal(0, client.Queued);
            Assert.Equal(-1, client.Progress());
        }

        using (var server = new TlsTestServer { EchKey = key, Retry = true, RetryCookie = new byte[200] })
        using (TlsClientHarness client = Client(hello + 64 + 100))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsServerHarness.Received r = client.Receive(server.Answer(client.TakeOutput()));
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"the second hello: {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal([.. TlsTestClient.Plain(20, [1]), .. TlsTestClient.Plain(21, [2, 80])], client.TakeOutput());
        }
    }

    /// <summary>
    /// A hello past 2^14 octets goes in records of 2^14 and one of the rest (RFC 9846 5.1: a
    /// handshake message may span records, nothing between them; ha_tls_out_split): an inner
    /// hello with 10,000 octets of ALPN, asked again with a 4,000-octet cookie, makes a second
    /// outer hello of about 18.5 KiB (the cookie in the outer hello and in the encoded inner one,
    /// the ALPN in the encoded one) - and GREASE hellos of about 21 and 25 KiB (the payload as
    /// long as an inner hello's, repeated by the second). The tests' server gathers each hello
    /// from its records, opens the real one (accepted), and the handshake completes. (max_message
    /// 32 KiB: the default does not hold such an inner hello and its spare 1,024 octets.)
    /// </summary>
    /// <param name="grease">Whether the client sends GREASE instead.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9846-5.1-2", "RFC9846-5.1-3.1.1#2", "RFC9846-5.1-8.6.1#1")]
    public void SplitsAHelloPastOneRecord(bool grease)
    {
        Platform.RequireLinuxX64();
        EchKey key = EchKey.Make();
        // 40 protocols of 249 octets: a ProtocolNameList's contents of 10,000 octets
        byte[] alpn = [.. Enumerable.Range(0, 40).SelectMany(i => (byte[])[249, .. Enumerable.Repeat((byte)('A' + i), 249)])];
        using Outcome run = Run(s =>
        {
            s.EchKey = key;
            s.Retry = true;
            s.RetryCookie = new byte[4000];
        }, grease ? null : EchReference.List(key.Config), grease ? TlsEngine.GreaseEch : 0, alpn, maxMessage: 32768);
        Assert.True(run.Connected, $"alert {run.Alert}");
        Assert.Equal(grease ? TlsEngine.EchNone : TlsEngine.EchAccepted, run.Client.Ech().State);
        // each hello's records: 2^14 octets each but the last, which ends it
        int at = 0;
        var counts = new List<int>();
        foreach (byte[] hello in run.Server.Hellos)
        {
            int sum = 0;
            int records = 0;
            while (sum < hello.Length)
            {
                int r = run.Server.HelloRecords[at++];
                Assert.True(r == 16384 || sum + r == hello.Length, $"a record of {r} octets in a hello of {hello.Length}");
                sum += r;
                records++;
            }

            Assert.Equal(hello.Length, sum);
            counts.Add(records);
        }

        Assert.Equal(run.Server.HelloRecords.Count, at);
        int[] expected = grease ? [2, 2] : [1, 2];      // (GREASE: the first past 2^14 too)
        Assert.Equal(expected, counts);
    }

    /// <summary>
    /// A config whose public key HPKE's Encap refuses cannot protect a hello: an X25519 key of all
    /// zeros (RFC 9180 7.1.4: the shared secret would be the all-zero value, which DH must
    /// refuse) and a P-256 point off the curve (7.1.4's public key validation). The config reads
    /// and is usable as written (RFC 9849 4 says nothing of the key's value), so client_init
    /// draws the hello's randomness and the ikm, then fails (-1: the connection failed with
    /// internal_error, nothing queued) rather than send a hello that would hide nothing.
    /// </summary>
    /// <param name="kem">kem_id.</param>
    [Theory]
    [InlineData((ushort)0x0020)]
    [InlineData((ushort)0x0010)]
    public void RefusesToSealToAKeyHpkeRefuses(ushort kem)
    {
        Platform.RequireLinuxX64();
        EchReference.Config f = EchKey.Make(kem: kem).Fields;
        // X25519: all zeros; P-256: (1, 1), uncompressed, which is not on the curve
        byte[] bad = kem == 0x0020 ? new byte[32] : [0x04, .. new byte[31], 1, .. new byte[31], 1];
        byte[] list = EchReference.List(EchReference.Encode(f with { PublicKey = bad }));
        using var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1, flags: TlsEngine.ClientEch, serverName: Secret, echConfigs: list);
        Assert.Equal(-1, client.InitAnswer);
        Assert.Equal(0, client.Queued);
        Assert.Equal(-1, client.Progress());
        Assert.Equal([32, 32, 32, 32, 32], client.Random.Lengths);      // (both KEMs' Nsk: 32)
    }
}
