using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M2 step 4f's first part, the engine's own client and server and the tests' scripted peers
/// (written apart from the engine): the server name (RFC 6066 3) offered, kept, reported, handed
/// to the SNI callback, which switches configurations or refuses with its alert; the application
/// protocol (RFC 7301) chosen by the server's preference, held to what was offered, refused with
/// no_application_protocol; the client's record_size_limit (RFC 8449) sent and obeyed; tickets and
/// sessions bound to the name and the protocol (a resumption under the same name alone, 0-RTT under
/// the same protocol alone); the options client_init refuses; and the key log (RFC 9850).
/// </summary>
public sealed unsafe class TlsNamesTests
{
    /// <summary>A server credential (P-256).</summary>
    private static readonly TlsInteropTests.Credential P256 = TlsClientTests.Credential("p256");

    /// <summary>Another (P-384), for a configuration the SNI callback switches to.</summary>
    private static readonly TlsInteropTests.Credential P384 = TlsClientTests.Credential("p384");

    /// <summary>The one group both sides use unless a test says otherwise.</summary>
    private static readonly ushort[] X25519 = [TlsEngine.X25519];

    /// <summary>An extensions block's entries (a message body: its uint16 length, then the block).</summary>
    /// <param name="body">The body (EncryptedExtensions').</param>
    /// <returns>Each extension's type and data, in order.</returns>
    private static List<(ushort Type, byte[] Data)> Block(byte[] body)
    {
        var list = new List<(ushort, byte[])>();
        int end = 2 + BinaryPrimitives.ReadUInt16BigEndian(body);
        for (int at = 2; at < end;)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(at + 2));
            list.Add((BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(at)), body[(at + 4)..(at + 4 + length)]));
            at += 4 + length;
        }

        return list;
    }

    /// <summary>The ClientHello a client queued first (its first record's message).</summary>
    /// <param name="client">The client, its hello not taken yet.</param>
    /// <returns>The message, header included.</returns>
    private static byte[] HelloOf(TlsClientHarness client)
    {
        byte[] output = client.Peek();
        Assert.Equal(22, output[0]);
        return output[5..(5 + BinaryPrimitives.ReadUInt16BigEndian(output.AsSpan(3)))];
    }

    /// <summary>A server name extension's data (RFC 6066 3) with one host_name.</summary>
    /// <param name="name">The name's octets.</param>
    /// <returns>The ServerNameList with its length.</returns>
    private static byte[] ServerNameData(byte[] name) =>
        [(byte)((name.Length + 3) >> 8), (byte)(name.Length + 3), 0, (byte)(name.Length >> 8), (byte)name.Length, .. name];

    /// <summary>A client configuration setter that sets the protocols after another setter.</summary>
    /// <param name="first">The setter before (null: none).</param>
    /// <param name="list">The protocols' native copy (null: none).</param>
    /// <returns>The setter.</returns>
    private static ClientConfigSetter ClientWith(ClientConfigSetter? first, NativeOctets? list) => c =>
    {
        first?.Invoke(c);
        if (list is not null)
        {
            c->Alpn = list.Pointer;
            c->AlpnLength = (uint)list.Length;
        }
    };

    /// <summary>A server configuration setter that sets the protocols after another setter.</summary>
    /// <param name="first">The setter before (null: none).</param>
    /// <param name="list">The protocols' native copy (null: none).</param>
    /// <returns>The setter.</returns>
    private static ConfigSetter ServerWith(ConfigSetter? first, NativeOctets? list) => c =>
    {
        first?.Invoke(c);
        if (list is not null)
        {
            c->Alpn = list.Pointer;
            c->AlpnLength = (uint)list.Length;
        }
    };

    /// <summary>
    /// The server name end to end: the client's hello carries it first, one host_name as given
    /// (case kept: the name is the caller's); the server keeps it as the hello carried it, hands it
    /// to the SNI callback (the name's octets and length, the configuration the connection started
    /// with) and acknowledges it with an empty server_name in EncryptedExtensions, which the client
    /// takes; both report it. A client without a name sends no server_name: the callback is still
    /// asked (NULL and 0), and neither side reports a name. Before its hello a server reports none.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p2#1", "RFC6066-3-p2#2", "RFC6066-3-p12", "RFC6066-3-p13#2", "RFC6066-3-p13#3", "RFC6066-3-p9#2",
        "RFC9846-9.2-8#1", "RFC9846-4.5.1.2-6.1.1#2")]
    public void OffersKeepsAndReportsTheServerName()
    {
        Platform.RequireLinuxX64();
        using var sni = new SniScript();
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: c => sni.Install(c)))
        using (var client = new TlsClientHarness(groups: X25519, serverName: "Example.COM"))
        {
            Assert.Equal(0, client.InitAnswer);
            Assert.Null(server.ServerName());
            Assert.Equal("Example.COM", client.ServerName());
            List<(ushort Type, byte[] Data)> extensions = TlsClientTests.Extensions(HelloOf(client));
            Assert.Equal(0, extensions[0].Type);
            Assert.Equal(ServerNameData("Example.COM"u8.ToArray()), extensions[0].Data);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(["Example.COM"], sni.Names);
            Assert.Equal("Example.COM", server.ServerName());
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: c => sni.Install(c)))
        using (var client = new TlsClientHarness(groups: X25519))
        {
            Assert.DoesNotContain(TlsClientTests.Extensions(HelloOf(client)), e => e.Type == 0);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(["Example.COM", null], sni.Names);
            Assert.Null(server.ServerName());
            Assert.Null(client.ServerName());
        }

        // the acknowledgment, read by the tests' own client: an empty server_name in
        // EncryptedExtensions; none when the hello named none
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519))
        {
            using var client = new TlsTestClient { ServerName = "www.example" };
            TlsServerRulesTests.Complete(server, client);
            Assert.Contains(Block(client.EncryptedExtensions), e => e.Type == 0 && e.Data.Length == 0);
            Assert.Equal("www.example", server.ServerName());
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519))
        {
            using var client = new TlsTestClient { ServerName = null };
            TlsServerRulesTests.Complete(server, client);
            Assert.DoesNotContain(Block(client.EncryptedExtensions), e => e.Type == 0);
        }
    }

    /// <summary>
    /// The SNI callback chooses the configuration: a name it maps to another configuration (a P-384
    /// key and certificate) is served by that one whole - the client receives its certificate and
    /// verifies its P-384 signature - and a name it leaves alone by the configuration the connection
    /// started with (P-256). A configuration asking for a client certificate, switched to, asks
    /// for it (the span every SNI configuration keeps for one is there). The connection's memory is
    /// sized for the larger configuration, as the C header tells callers to.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p13#1", "RFC9846-4.5.1.2-6.1.1#1")]
    public void ServesTheConfigurationTheCallbackChooses()
    {
        Platform.RequireLinuxX64();
        using var other = new TlsServerHarness(P384.Key, [P384.Certificate], groups: X25519);
        using var asking = new TlsServerHarness(P384.Key, [P384.Certificate], groups: X25519, flags: TlsEngine.ClientAuthRequire);
        nuint memory = (nuint)(2 * 16384) + Math.Max(other.Config.OutputMin, asking.Config.OutputMin) + 4096;
        using var sni = new SniScript
        {
            Decide = name => name switch
            {
                "other.example" => (0, (nint)other.ConfigPointer),
                "asking.example" => (0, (nint)asking.ConfigPointer),
                _ => (0, 0),
            },
        };
        foreach ((string name, byte[] leaf, bool authenticate) in new[]
        {
            ("first.example", P256.Certificate, false),
            ("other.example", P384.Certificate, false),
            ("asking.example", P384.Certificate, true),
        })
        {
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: c => sni.Install(c), memoryLength: memory);
            TlsInteropTests.Credential mine = TlsClientTests.Credential("p521");
            using var client = new TlsClientHarness(authenticate ? mine.Key : null, authenticate ? [mine.Certificate] : null, groups: X25519, serverName: name);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"{name}: alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(leaf, client.PeerChain()[0]);
            Assert.Equal(authenticate ? 1 : -1, server.PeerCount());
        }
    }

    /// <summary>
    /// The versions of TLS are those of the configuration that serves the name, whatever the one speaks that the connection
    /// started with: TLS 1.3 to a hello that offers it, 1.2 to one that does not, or where the name's configuration speaks 1.2
    /// alone, and protocol_version where the two have none in common. A hello that offers both and is answered in 1.2 is not told
    /// of a downgrade (our client would end the handshake: RFC 9846 4.2.3), for that configuration speaks nothing higher.
    /// </summary>
    /// <remarks>Until 2026-12-31 the version was settled under the first configuration, before the name was asked for: one of TLS 1.2 alone
    /// for some name answered in 1.3.</remarks>
    [Fact]
    [Requirement("RFC6066-3-p13#1", "RFC9846-4.3.1-4#2", "RFC9846-E.2-1#1", "RFC9846-E.2-1#2", "RFC9846-E.2-1#3")]
    public void SpeaksTheVersionsOfTheConfigurationChosen()
    {
        Platform.RequireLinuxX64();
        (string Name, uint Flags)[] speaks = [("both", 0), ("1.2", TlsEngine.Tls12Only), ("1.3", TlsEngine.Tls13Only)];
        var seen = new StringBuilder();
        var expected = new StringBuilder();
        foreach ((string first, uint firstFlags) in speaks)
        {
            foreach ((string name, uint flags) in speaks)
            {
                using var chosen = new TlsServerHarness(P384.Key, [P384.Certificate], groups: X25519, flags: flags);
                nuint memory = (nuint)(2 * 16384) + chosen.Config.OutputMin + 4096;
                foreach (string offered in new[] { "both", "1.2", "1.3" })
                {
                    using var sni = new SniScript { Decide = _ => (0, (nint)chosen.ConfigPointer) };
                    using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, flags: firstFlags, configure: c => sni.Install(c), memoryLength: memory);
                    string answer;
                    if (offered == "1.2")
                    {
                        using var client = new Tls12TestClient { ServerName = "x.example" };
                        TlsServerHarness.Received r = server.Receive(client.Hello());
                        answer = r.Answer < 0 ? $"alert {r.Event.Alert}" : $"{server.Version():x4}";
                    }
                    else
                    {
                        // (Its groups name the certificate's curve: TLS 1.2 has no other word for whether a client takes such a key, RFC 8422 5.1.)
                        using var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp384r1], flags: offered == "1.3" ? TlsEngine.Tls13Only : 0, serverName: "x.example");
                        TlsPump.Seen run = TlsPump.Run(client, server);
                        Assert.Equal(run.ClientConnected is null, run.ServerConnected is null);
                        answer = run.ServerConnected is null ? $"alert {run.ServerAlert}" : $"{server.Version():x4}";
                        if (run.ServerConnected is not null)
                        {
                            Assert.Equal(P384.Certificate, client.PeerChain()[0]);
                        }
                    }

                    Assert.Equal(["x.example"], sni.Names);
                    string what = $"from {first} to {name}, offered {offered}: ";
                    seen.Append(what).Append(answer).Append('\n');
                    expected.Append(what).Append((name, offered) switch
                    {
                        ("both" or "1.3", "both" or "1.3") => "0304",
                        ("both" or "1.2", "1.2") or ("1.2", "both") => "0303",
                        _ => "alert 70",
                    }).Append('\n');
                }
            }
        }

        Assert.Equal(expected.ToString(), seen.ToString());

        // The name is asked for first: a hello of TLS 1.1 to a name that nobody serves hears of the name.
        using (var nobody = new SniScript { Decide = _ => (112, 0) })
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: c => nobody.Install(c)))
        using (var client = new Tls12TestClient { ServerName = "nobody.example", LegacyVersion = 0x0302 })
        {
            Tls12ServerTests.Refused(server, client, server.Receive(client.Hello()), 112, "a name before a version");
        }
    }

    /// <summary>
    /// The callback's refusals: an alert it answers ends the handshake with that alert, fatal (RFC
    /// 6066 3: unrecognized_name for a name the server does not serve, never as a warning; RFC 9846
    /// 9.2: missing_extension for a server that requires a name and got none); an answer that is
    /// not an alert (negative, past 255) ends it with internal_error; so do configurations the
    /// connection cannot take - none, one never initialized, one whose lists are past their bounds,
    /// one whose max_message passes the reassembly span, one whose output_min passes the output span,
    /// one asking for a client certificate when the connection started without the span for one.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p7#2", "RFC6066-3-p7#3", "RFC9846-9.2-8#2", "RFC9846-9.2-8#3")]
    public void EndsTheHandshakeAsTheCallbackSays()
    {
        Platform.RequireLinuxX64();
        using var bigMessage = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, maxMessage: 65536);
        using var bigFlight = new TlsServerHarness(P256.Key, [P256.Certificate, P384.Certificate, P384.Certificate, P384.Certificate], groups: X25519);
        using var raw = new NativeOctets(new byte[sizeof(TlsServerConfig)]);
        using var lists = new NativeOctets(new ReadOnlySpan<byte>(bigMessage.ConfigPointer, sizeof(TlsServerConfig)));
        ((TlsServerConfig*)lists.Pointer)->MaxMessage = 16384;
        ((TlsServerConfig*)lists.Pointer)->GroupCount = 17;
        using var suites = new NativeOctets(new ReadOnlySpan<byte>(lists.Pointer, sizeof(TlsServerConfig)));
        ((TlsServerConfig*)suites.Pointer)->GroupCount = 1;
        ((TlsServerConfig*)suites.Pointer)->SuiteCount = 5;
        foreach ((string what, string? name, (int Answer, nint Config) decision, uint alert) in new (string, string?, (int, nint), uint)[]
        {
            ("unrecognized_name", "nobody.example", (112, 0), 112),
            ("missing_extension without a name", null, (109, 0), 109),
            ("access_denied", "x.example", (49, 0), 49),
            ("a negative answer", "x.example", (-1, 0), 80),
            ("an answer past 255", "x.example", (256, 0), 80),
            ("no configuration", "x.example", (0, SniScript.NullConfig), 80),
            ("a configuration never initialized", "x.example", (0, (nint)raw.Pointer), 80),
            ("17 groups", "x.example", (0, (nint)lists.Pointer), 80),
            ("5 suites", "x.example", (0, (nint)suites.Pointer), 80),
            ("a larger max_message", "x.example", (0, (nint)bigMessage.ConfigPointer), 80),
            ("a larger flight", "x.example", (0, (nint)bigFlight.ConfigPointer), 80),
        })
        {
            using var sni = new SniScript { Decide = _ => decision };
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: c => sni.Install(c));
            using var client = new TlsClientHarness(groups: X25519, serverName: name);
            byte[] hello = client.TakeOutput();
            TlsServerHarness.Received r = server.Receive(hello);
            Assert.True(r.Answer == -1 && r.Event.Alert == alert, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
            // the alert goes out in the clear (no key yet), fatal: level 2
            Assert.Equal(new byte[] { 21, 3, 3, 0, 2, 2, (byte)alert }, server.TakeOutput());
            TlsServerHarness.Received c = client.Receive([21, 3, 3, 0, 2, 2, (byte)alert]);
            Assert.True(c.Answer == -1 && c.Event.Alert == alert && c.Event.Flags == TlsEngine.EventPeer, $"{what}: the client's view");
        }

        // a configuration asking for a client certificate, chosen for a connection started without
        // the peer-chain span: the callback was put on the configuration after server_init (a
        // caller editing the configuration its live connections read), so init, seeing none,
        // kept no span for a certificate; the switch refuses rather than ask for one it has no
        // room to gather
        using var asking = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, flags: TlsEngine.ClientAuthRequire);
        using (var late = new SniScript { Decide = _ => (0, (nint)asking.ConfigPointer) })
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519))
        using (var client = new TlsClientHarness(groups: X25519, serverName: "x.example"))
        {
            late.Install(server.ConfigPointer);
            TlsServerHarness.Received r = server.Receive(client.TakeOutput());
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"no peer-chain span: answer {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal(["x.example"], late.Names);
            Assert.Equal(new byte[] { 21, 3, 3, 0, 2, 2, 80 }, server.TakeOutput());
        }
    }

    /// <summary>
    /// The host names a server takes: one of 255 octets (no DNS name is so long, but the vector's
    /// syntax allows it, and 6066 3 lets a server treat names as opaque) goes to the callback whole;
    /// 256 octets, or a NUL octet anywhere (a callback reading the name as a C string would read
    /// another name), is illegal_parameter; two host_names, the reader's (6066 3: one name of each
    /// type), illegal_parameter too.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p7#1", "RFC6066-11.1-p3")]
    public void TakesTheHostNamesItCanKeep()
    {
        Platform.RequireLinuxX64();
        string longest = string.Concat(Enumerable.Repeat("a", 255));
        foreach ((string what, byte[] data, uint? alert) in new (string, byte[], uint?)[]
        {
            ("255 octets", ServerNameData(Encoding.ASCII.GetBytes(longest)), null),
            ("256 octets", ServerNameData(Encoding.ASCII.GetBytes(longest + "a")), 47),
            ("a NUL octet", ServerNameData("bad\0.example"u8.ToArray()), 47),
            ("a NUL octet last", ServerNameData("bad.example\0"u8.ToArray()), 47),
            ("two host_names", [0, 10, 0, 0, 3, (byte)'a', (byte)'.', (byte)'b', 0, 0, 1, (byte)'c'], 47),
        })
        {
            using var sni = new SniScript();
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: c => sni.Install(c));
            using var client = new TlsTestClient { ServerName = null };
            client.Extra.Add((0, data));
            TlsServerHarness.Received r = server.Receive(client.Hello());
            if (alert is null)
            {
                Assert.True(r.Answer > 0, $"{what}: alert {r.Event.Alert}");
                Assert.Equal([longest], sni.Names);
                Assert.Equal(longest, server.ServerName());
            }
            else
            {
                Assert.True(r.Answer == -1 && r.Event.Alert == alert, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
                Assert.Empty(sni.Names);
            }
        }
    }

    /// <summary>
    /// A second ClientHello after a HelloRetryRequest keeps the first's server_name (RFC 9846 4.1.2:
    /// the same hello but what the retry asked for; the configuration was chosen by the first):
    /// another name, a name dropped, a name added are each illegal_parameter; the same name
    /// completes, the callback asked once.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.2.2-1#2")]
    public void HoldsASecondHelloToTheFirstsName()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, string? first, string? second, bool good) in new (string, string?, string?, bool)[]
        {
            ("the same name", "a.example", "a.example", true),
            ("another name", "a.example", "b.example", false),
            ("the name dropped", "a.example", null, false),
            ("a name added", null, "a.example", false),
            ("a NUL in the same name", "a.example", "a\0example", false),
            ("a name that is too long", "a.example", new string('a', 256), false),
            ("a name that is too long, and none before", null, new string('a', 256), false),
        })
        {
            using var sni = new SniScript();
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: [TlsEngine.Secp256r1, TlsEngine.X25519],
                flags: TlsEngine.ServerGroupOrder, configure: c => sni.Install(c));
            using var client = new TlsTestClient { ServerName = first, ShareGroups = [TlsEngine.X25519] };
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer > 0, $"{what}: the first hello");
            client.Take(server.TakeOutput());
            Assert.True(client.Retried, $"{what}: no retry");
            client.ServerName = second;
            r = server.Receive(client.Hello());
            if (good)
            {
                Assert.True(r.Answer > 0, $"{what}: alert {r.Event.Alert}");
            }
            else
            {
                Assert.True(r.Answer == -1 && r.Event.Alert == 47, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
            }

            Assert.Single(sni.Names);
        }
    }

    /// <summary>
    /// What a client offers: server_name first, then TLS 1.3's extensions, the configuration's
    /// protocols (its list exactly, our order) and record_size_limit of 2^14 + 1 - TLS 1.3's whole
    /// records, the most a value may say (RFC 8449 4) - in every hello, and the same in a second
    /// hello after a retry.
    /// </summary>
    [Fact]
    [Requirement("RFC8449-4-p9", "RFC8449-4-p6#1", "RFC8449-4-p10#1", "RFC7301-3.1-p1", "RFC7301-3.1-p3", "RFC7301-3.1-p6#1", "RFC7301-3.1-p6#2",
        "RFC6066-1.1-p13")]
    public void OffersItsNameProtocolsAndRecordSizeLimit()
    {
        Platform.RequireLinuxX64();
        using var list = new NativeOctets(Protocols.List("h2", "http/1.1"));
        using var client = new TlsClientHarness(groups: X25519, serverName: "a.example", configure: ClientWith(null, list));
        Assert.Equal(0, client.InitAnswer);
        List<(ushort Type, byte[] Data)> extensions = TlsClientTests.Extensions(HelloOf(client));
        Assert.Equal(0, extensions[0].Type);
        Assert.Equal(Protocols.Extension("h2", "http/1.1"), extensions.Single(e => e.Type == 16).Data);
        Assert.Equal([0x40, 0x01], extensions.Single(e => e.Type == 28).Data);
        Assert.DoesNotContain(extensions, e => e.Type == 1);           // no max_fragment_length

        // a resumption offers the same (6066 1.1: the same extensions as a full handshake)
        using var world = new TlsTickets();
        using var s = new NativeOctets(Protocols.List("h2"));
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: ServerWith(world.ServerSettings(), s)))
        using (var first = new TlsClientHarness(groups: X25519, serverName: "a.example", configure: ClientWith(world.ClientSettings(), list)))
        {
            TlsPump.Seen seen = TlsPump.Run(first, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            using var again = new TlsClientHarness(groups: X25519, serverName: "a.example", configure: ClientWith(world.ClientSettings(), list),
                session: first.Sessions[0]);
            List<(ushort Type, byte[] Data)> resumed = TlsClientTests.Extensions(HelloOf(again));
            foreach (ushort type in new ushort[] { 0, 16, 28 })
            {
                Assert.Equal(extensions.Single(e => e.Type == type).Data, resumed.Single(e => e.Type == type).Data);
            }
        }
    }

    /// <summary>
    /// The names client_init takes as server_name (RFC 6066 3: a DNS host name in ASCII, no
    /// trailing dot, no IP address): letters, digits, hyphens and underscores in labels of 1 to 63
    /// octets, 253 octets at most, a last label not all digits; every other name is -3 with nothing
    /// written, and so is a length without a pointer.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p12")]
    public void TakesOnlyHostNamesAsServerNames()
    {
        Platform.RequireLinuxX64();
        string label63 = string.Concat(Enumerable.Repeat("a", 63));
        string name253 = string.Join('.', label63, label63, label63, string.Concat(Enumerable.Repeat("b", 61)));
        Assert.Equal(253, name253.Length);
        foreach (string good in new[] { "localhost", "a", "A.Example", "xn--bcher-kva.example", "_service.example", "a-b.example", "1.2.3.example",
            "123.example", "x1", label63, name253 })
        {
            using var client = new TlsClientHarness(groups: X25519, serverName: good);
            Assert.True(client.InitAnswer == 0, $"{good}: {client.InitAnswer}");
            Assert.Equal(good, client.ServerName());
        }

        foreach (string bad in new[] { "", ".", "a.", "a.example.", ".a", "a..b", label63 + "a.example", name253 + "c", "1.2.3.4", "example.123", "::1", "[::1]",
            "a b.example", "a\0b", "a/b", "a@b", "a:443", "a\x7F.example", "a\tb" })
        {
            using var client = new TlsClientHarness(groups: X25519, serverName: bad);
            Assert.True(client.InitAnswer == -3, $"\"{bad}\": {client.InitAnswer}");
            Assert.Null(client.ServerName());
            Assert.Empty(client.Peek());
        }

        // octets ASCII has no letter for (UTF-8's é, a lone 0x80, 0xFF), given raw: -3 as well
        foreach (byte[] raw in new[] { "é.example"u8.ToArray(), [0x80, (byte)'.', (byte)'x'], [(byte)'a', 0xFF] })
        {
            using var native = new NativeOctets(raw);
            using var client = new TlsClientHarness(groups: X25519, optionsSetter: o =>
            {
                o->ServerName = native.Pointer;
                o->ServerNameLength = (nuint)raw.Length;
            });
            Assert.True(client.InitAnswer == -3, $"{Convert.ToHexString(raw)}: {client.InitAnswer}");
        }
    }

    /// <summary>
    /// The options client_init refuses (-3, nothing written): a reserved field set (a later
    /// library's option this one would not honor), a flag it does not know, a session length
    /// without a session, a name length without a name. Options with nothing in them start as NULL
    /// options do.
    /// </summary>
    [Fact]
    public void RefusesOptionsItDoesNotKnow()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, ClientOptionsSetter edit) in new (string, ClientOptionsSetter)[]
        {
            ("reserved0", o => o->Reserved0 = 1),
            ("reserved", o => o->Reserved = 1UL << 63),
            ("an ech_configs length without them", o => o->EchConfigsLength = 5),
            ("flag 4", o => o->Flags = 4),
            ("flag 2^31", o => o->Flags = 1u << 31),
            ("a session length without a session", o => o->SessionLength = 5),
            ("a name length without a name", o => o->ServerNameLength = 3),
        })
        {
            using var client = new TlsClientHarness(groups: X25519, optionsSetter: edit);
            Assert.True(client.InitAnswer == -3, $"{what}: {client.InitAnswer}");
            Assert.Empty(client.Peek());
        }

        using var empty = new TlsClientHarness(groups: X25519, optionsSetter: _ => { });
        Assert.Equal(0, empty.InitAnswer);
        Assert.DoesNotContain(TlsClientTests.Extensions(HelloOf(empty)), e => e.Type == 0);
    }

    /// <summary>
    /// A server's record_size_limit bounds every record the client protects under the handshake's
    /// keys (RFC 8449 4): with a limit of 64 the client's Finished, its application data (300
    /// octets: five records, the fullest 63 octets of content) and its records after a KeyUpdate
    /// each carry 64 octets of TLSInnerPlaintext at most (80 of fragment with the tag), and the
    /// server reads them all; 2^14 + 1 bounds nothing below TLS 1.3's own 2^14 (records then as
    /// large as the output span lets a send seal).
    /// </summary>
    [Fact]
    [Requirement("RFC8449-4-p4", "RFC8449-4-p7", "RFC9846-5.1-6#2")]
    public void KeepsItsRecordsWithinTheServersLimit()
    {
        Platform.RequireLinuxX64();
        foreach ((int limit, int expected) in new[] { (64, 80), (16385, 16384 + 1 + 16) })
        {
            using var server = new TlsTestServer();
            server.EncryptedExtensions.Add((28, [(byte)(limit >> 8), (byte)limit]));
            using var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: [0x1301]);
            byte[] flight = server.Answer(client.TakeOutput());
            List<TlsServerHarness.Received> answers = client.ReceiveAll(flight);
            Assert.Contains(answers, r => r.Event.Kind == TlsEngine.EventConnected);
            byte[] finished = client.TakeOutput();
            server.Take(finished);
            Assert.True(server.ClientFinished, $"limit {limit}: the client's Finished");
            // the data in as many calls as the output takes (send takes what fits: the rest after a
            // drain), a KeyUpdate, then more under the next key
            byte[] data = RandomNumberGenerator.GetBytes(limit == 64 ? 300 : 20000);
            var after = new List<byte>();
            for (int sent = 0; sent < data.Length;)
            {
                long took = client.Send(data.AsSpan(sent));
                Assert.True(took > 0, $"limit {limit}: send answered {took}");
                sent += (int)took;
                after.AddRange(client.TakeOutput());
            }

            Assert.Equal(0, client.KeyUpdate(false));
            Assert.Equal(100, client.Send(data.AsSpan(0, 100)));
            after.AddRange(client.TakeOutput());
            List<(byte Type, byte[] Content)> records = TlsTestServer.Records([.. finished, .. after]);
            Assert.All(records.Where(r => r.Type == 23), r => Assert.True(r.Content.Length <= expected, $"limit {limit}: a fragment of {r.Content.Length}"));
            // 64: records of 63 octets of content fill the limit exactly; 2^14 + 1: records past the
            // small limit's 80 (their size is then the output span's: send seals what fits)
            Assert.True(limit == 64 ? records.Any(r => r.Type == 23 && r.Content.Length == expected) : records.Any(r => r.Type == 23 && r.Content.Length > 80),
                $"limit {limit}: {string.Join(',', records.Select(r => $"{r.Type}:{r.Content.Length}"))}");
            server.Take([.. after]);
            Assert.Equal([.. data, .. data[..100]], server.Data.ToArray());
        }
    }

    /// <summary>
    /// 0-RTT goes under the session's handshake's record limit (RFC 8449 4: records keep the limits
    /// of the handshake that made their keys): a session whose server said 64 (the field edited
    /// white-box into a session of the engine's own server) has the client's early records carry
    /// 64 octets of TLSInnerPlaintext at most - the server takes them all - while this handshake's
    /// own records (its EncryptedExtensions said 2^14 + 1) go whole again.
    /// </summary>
    [Fact]
    [Requirement("RFC8449-4-p4")]
    public void KeepsEarlyDataWithinItsSessionsLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session;
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: world.ServerSettings(maxEarlyData: 4096)))
        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings()))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            session = client.Sessions[0];
            Assert.Equal(16385, BitConverter.ToUInt16(session, TlsSession.Limit));
        }

        BitConverter.TryWriteBytes(session.AsSpan(TlsSession.Limit), (ushort)64);
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: world.ServerSettings(maxEarlyData: 4096)))
        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), session: session, resumeFlags: TlsEngine.ResumeEarlyData))
        {
            byte[] early = RandomNumberGenerator.GetBytes(1000);
            Assert.Equal(early.Length, client.Send(early));
            byte[] first = client.TakeOutput();
            List<(byte Type, byte[] Content)> records = TlsTestServer.Records(first);
            Assert.Equal(1000 / 63 + 1, records.Count(r => r.Type == 23));
            Assert.All(records.Where(r => r.Type == 23), r => Assert.True(r.Content.Length <= 80, $"an early fragment of {r.Content.Length}"));
            List<TlsServerHarness.Received> taken = server.ReceiveAll(first);
            Assert.Equal(early, taken.Where(r => r.Event.Kind == TlsEngine.EventEarlyData).SelectMany(r => r.Data).ToArray());
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, seen.ClientConnected);
            byte[] data = RandomNumberGenerator.GetBytes(2000);
            Assert.Equal(data.Length, client.Send(data));
            Assert.Contains(TlsTestServer.Records(client.Peek()), r => r.Type == 23 && r.Content.Length == data.Length + 1 + 16);
        }
    }

    /// <summary>
    /// The protocol: the server's first the client also offers (its preference: the client lists
    /// http/1.1 first, the server h2), reported the same on both sides and sent as one name in
    /// EncryptedExtensions; none in common is no_application_protocol from the server, fatal; the
    /// server's list alone, or the client's alone, negotiates none (a server with no list leaves
    /// the client's unanswered).
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.2-p1#1", "RFC7301-3.2-p1#2", "RFC7301-3.1-p7#1", "RFC7301-3.1-p7#2", "RFC7301-3.1-p7#3", "RFC7301-3.2-p3#1",
        "RFC7301-3.2-p3#2")]
    public void NegotiatesTheServersFirstSharedProtocol()
    {
        Platform.RequireLinuxX64();
        foreach ((string[]? serverList, string[]? clientList, string? chosen, uint? alert) in new (string[]?, string[]?, string?, uint?)[]
        {
            (["h2", "http/1.1"], ["http/1.1", "h2"], "h2", null),
            (["http/1.1"], ["h3", "h2", "http/1.1"], "http/1.1", null),
            (["h2"], ["http/1.1"], null, 120),
            (null, ["h2"], null, null),
            (["h2"], null, null, null),
        })
        {
            using NativeOctets? s = serverList is null ? null : new NativeOctets(Protocols.List(serverList));
            using NativeOctets? c = clientList is null ? null : new NativeOctets(Protocols.List(clientList));
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: ServerWith(null, s));
            using var client = new TlsClientHarness(groups: X25519, configure: ClientWith(null, c));
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            string what = $"{string.Join(',', serverList ?? [])} / {string.Join(',', clientList ?? [])}";
            if (alert is not null)
            {
                Assert.True(seen.ServerAlert == alert, $"{what}: server alert {seen.ServerAlert}");
                Assert.True(seen.ClientAlert == alert, $"{what}: client alert {seen.ClientAlert}");
                continue;
            }

            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"{what}: alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(chosen, server.Alpn());
            Assert.Equal(chosen, client.Alpn());
        }

        // the answer as the tests' own client reads it: one name
        using var list = new NativeOctets(Protocols.List("h2", "http/1.1"));
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: ServerWith(null, list)))
        {
            using var client = new TlsTestClient();
            client.Extra.Add((16, Protocols.Extension("http/1.1", "h2")));
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(Protocols.Extension("h2"), Block(client.EncryptedExtensions).Single(e => e.Type == 16).Data);
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519))
        {
            using var client = new TlsTestClient();
            client.Extra.Add((16, Protocols.Extension("h2")));
            TlsServerRulesTests.Complete(server, client);
            Assert.DoesNotContain(Block(client.EncryptedExtensions), e => e.Type == 16);
            Assert.Null(server.Alpn());
        }
    }

    /// <summary>
    /// The client holds a server's protocol to what it offered: a name not in its list is
    /// illegal_parameter (the server may only choose among the offered), two names or none
    /// decode_error (RFC 7301 3.1: exactly one), an empty name decode_error; the one it offered
    /// completes and is reported.
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.1-p7#3")]
    public void HoldsTheServersProtocolToItsOffer()
    {
        Platform.RequireLinuxX64();
        using var list = new NativeOctets(Protocols.List("h2", "http/1.1"));
        foreach ((string what, byte[] data, uint? alert) in new (string, byte[], uint?)[]
        {
            ("h2", Protocols.Extension("h2"), null),
            ("http/1.1", Protocols.Extension("http/1.1"), null),
            ("h3, not offered", Protocols.Extension("h3"), 47),
            ("h2 and http/1.1", Protocols.Extension("h2", "http/1.1"), 50),
            ("an empty list", [0, 0], 50),
            ("an empty name", [0, 1, 0], 50),
            ("h2 cut short", [0, 3, 3, (byte)'h', (byte)'2'], 50),
        })
        {
            using var server = new TlsTestServer();
            server.EncryptedExtensions.Add((16, data));
            using var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: [0x1301],
                configure: ClientWith(null, list));
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            if (alert is null)
            {
                Assert.True(answers.Any(r => r.Event.Kind == TlsEngine.EventConnected), $"{what}: {string.Join(',', answers.Select(r => r.Event.Alert))}");
                Assert.Equal(what, client.Alpn());
            }
            else
            {
                Assert.True(answers.Any(r => r.Answer == -1 && r.Event.Alert == alert), $"{what}: {string.Join(',', answers.Select(r => r.Event.Alert))}");
            }
        }
    }

    /// <summary>
    /// The protocol lists both configurations refuse (-1): no list but a length, a list but no
    /// length, under 2 octets, an empty name anywhere, a name running past the list, more than
    /// 65,535 octets; a client's list so long its ClientHello would not fit one record. Reserved
    /// fields set are refused too (a later library's settings this one would not honor), and (7c)
    /// staples without their lengths (the half of a setting) - init never reads the pointer then.
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.1-p6#1")]
    public void RefusesProtocolListsItCannotSend()
    {
        Platform.RequireLinuxX64();
        byte[] huge = Protocols.List([.. Enumerable.Repeat(new string('p', 254), 257)]);   // 65,535: the most
        Assert.Equal(65535, huge.Length);
        foreach ((string what, byte[]? list, int length, int expected) in new (string, byte[]?, int, int)[]
        {
            ("h2", Protocols.List("h2"), -1, 0),
            ("a length without a list", null, 3, -1),
            ("a list without a length", Protocols.List("h2"), 0, -1),
            ("one octet", [1], -1, -1),
            ("an empty name", [0], -1, -1),
            ("an empty name last", [.. Protocols.List("h2"), 0], -1, -1),
            ("a name past the list", [3, (byte)'h', (byte)'2'], -1, -1),
            ("65,536 octets", [.. huge, 0], -1, -1),
        })
        {
            using var native = list is null ? null : new NativeOctets(list);
            int n = length >= 0 ? length : list!.Length;
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: c =>
            {
                c->Alpn = native is null ? null : native.Pointer;
                c->AlpnLength = (uint)n;
            });
            Assert.True(server.ConfigAnswer == expected, $"server, {what}: {server.ConfigAnswer}");
            using var client = new TlsClientHarness(groups: X25519, configure: c =>
            {
                c->Alpn = native is null ? null : native.Pointer;
                c->AlpnLength = (uint)n;
            });
            Assert.True(client.ConfigAnswer == expected, $"client, {what}: {client.ConfigAnswer}");
        }

        // the largest list a server may hold, which no client could send whole
        using (var native = new NativeOctets(huge))
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: ServerWith(null, native)))
        using (var client = new TlsClientHarness(groups: X25519, configure: ClientWith(null, native)))
        {
            Assert.Equal(0, server.ConfigAnswer);
            Assert.Equal(-1, client.ConfigAnswer);
        }

        // a client's list that still fits one record beside 4 shares, the longest ticket and cookie
        using (var native = new NativeOctets(Protocols.List([.. Enumerable.Repeat(new string('q', 99), 20)])))
        using (var client = new TlsClientHarness(groups: X25519, configure: ClientWith(null, native)))
        {
            Assert.Equal(0, client.ConfigAnswer);
        }

        foreach ((string what, ConfigSetter edit) in new (string, ConfigSetter)[]
        {
            ("(7c) staples without their lengths", c => c->Ocsp = (byte**)8),
            ("ech_keys without a count", c => c->EchKeys = (TlsEchKey*)8),
        })
        {
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: edit);
            Assert.True(server.ConfigAnswer == -1, $"server, {what}");
        }

        using (var client = new TlsClientHarness(groups: X25519, configure: c => c->Reserved5[3] = 1))
        {
            Assert.Equal(-1, client.ConfigAnswer);
        }
    }

    /// <summary>
    /// A ticket is taken under its own server_name alone (RFC 6066 3: a server MUST NOT resume
    /// under another name), a name's case not counting (DNS names compare so): a session got under
    /// "a.example" resumes under "A.EXAMPLE", and the server reports the resumption's own name
    /// (RFC 9846 4.7.1-6). The client refuses to offer a session under another name (-2: 4.7.1-5),
    /// or under none; forced past that check (the session's name hash edited to the new name's),
    /// the server passes the ticket over and completes a full handshake.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p14#1", "RFC6066-3-p14#2", "RFC6066-3-p14#3", "RFC6066-1.1-p14", "RFC9846-4.7.1-5#1", "RFC9846-4.7.1-5#2",
        "RFC9846-4.7.1-6", "RFC9846-4.3.11-6")]
    public void ResumesUnderItsOwnNameAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session;
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: world.ServerSettings()))
        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), serverName: "a.example"))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            session = client.Sessions[0];
            Assert.Equal(SHA256.HashData("a.example"u8), session[TlsSession.ServerName..(TlsSession.ServerName + 32)]);
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: world.ServerSettings()))
        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), serverName: "A.EXAMPLE", session: session))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed, seen.ClientConnected);
            Assert.Equal("A.EXAMPLE", server.ServerName());
            Assert.Equal("A.EXAMPLE", client.ServerName());
        }

        foreach (string? other in new[] { "b.example", null, "a.example.org" })
        {
            using var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), serverName: other, session: session);
            Assert.True(client.InitAnswer == -2, $"{other ?? "no name"}: {client.InitAnswer}");
        }

        byte[] forged = [.. session];
        SHA256.HashData("b.example"u8).CopyTo(forged.AsSpan(TlsSession.ServerName));
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: world.ServerSettings()))
        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), serverName: "b.example", session: forged))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ClientConnected);
            Assert.Equal(0u, seen.ServerConnected);
            Assert.Equal(0, server.Resumed().Answer);
        }

        // a session got without a name resumes only without one
        byte[] nameless;
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: world.ServerSettings()))
        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings()))
        {
            TlsPump.Run(client, server);
            nameless = client.Sessions[0];
            Assert.Equal(new byte[32], nameless[TlsSession.ServerName..(TlsSession.ServerName + 32)]);
        }

        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), serverName: "a.example", session: nameless))
        {
            Assert.Equal(-2, client.InitAnswer);
        }
    }

    /// <summary>
    /// What a ticket and a session record of the name and the protocol (white-box): the server's
    /// state handed to its store carries SHA-256 of the name lowered and SHA-256 of the protocol's
    /// name, as .NET computes them; the client's session the same two and the server's
    /// record_size_limit (2^14 + 1: ours, answered).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-6")]
    public void BindsTicketsAndSessionsToTheNameAndTheProtocol()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using var store = new TicketStore();
        using var list = new NativeOctets(Protocols.List("h2"));
        using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519,
            configure: ServerWith(world.ServerSettings(keys: false, also: store.Settings), list));
        using var client = new TlsClientHarness(groups: X25519, configure: ClientWith(world.ClientSettings(), list), serverName: "Mixed.Example");
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
        byte[] name = SHA256.HashData("mixed.example"u8);
        byte[] protocol = SHA256.HashData("h2"u8);
        TicketState state = store.Stored[0];
        Assert.Equal(name, new ReadOnlySpan<byte>(state.ServerName, 32).ToArray());
        Assert.Equal(protocol, new ReadOnlySpan<byte>(state.Alpn, 32).ToArray());
        Assert.Equal(new byte[16], new ReadOnlySpan<byte>(state.QuicContext, 16).ToArray());   // (a TCP ticket's: zero)
        byte[] session = client.Sessions[0];
        Assert.Equal(name, session[TlsSession.ServerName..(TlsSession.ServerName + 32)]);
        Assert.Equal(protocol, session[TlsSession.Alpn..(TlsSession.Alpn + 32)]);
        Assert.Equal(16385, BitConverter.ToUInt16(session, TlsSession.Limit));
    }

    /// <summary>
    /// 0-RTT and the protocol (RFC 9846 4.3.10): a ticket issued under h2 takes 0-RTT when the
    /// resumption chooses h2 again; when it chooses http/1.1 (the server's preference changed) the
    /// server rejects the 0-RTT and completes the resumption (the client reports EARLY_REJECTED);
    /// a client whose list no longer holds the session's protocol does not offer 0-RTT at all
    /// (its send refuses early data), nor does a client with no list at all, which still resumes;
    /// a session got with no protocol is offered 0-RTT.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-10#2", "RFC9846-4.3.10-14", "RFC9846-4.3.10-13")]
    public void TakesEarlyDataUnderTheTicketsProtocolAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using var h2 = new NativeOctets(Protocols.List("h2"));
        using var both = new NativeOctets(Protocols.List("h2", "http/1.1"));
        using var http11First = new NativeOctets(Protocols.List("http/1.1", "h2"));
        using var http11 = new NativeOctets(Protocols.List("http/1.1"));
        byte[] session;
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: ServerWith(world.ServerSettings(maxEarlyData: 1024), h2)))
        using (var client = new TlsClientHarness(groups: X25519, configure: ClientWith(world.ClientSettings(), both)))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            session = client.Sessions[0];
        }

        foreach ((string what, NativeOctets serverList, NativeOctets clientList, bool offered, uint flags, string chosen) in new (string, NativeOctets, NativeOctets, bool, uint, string)[]
        {
            ("h2 again", h2, both, true, TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, "h2"),
            ("http/1.1 chosen", http11First, both, true, TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, "http/1.1"),
            ("h2 not offered", http11First, http11, false, TlsEngine.EventResumed, "http/1.1"),
        })
        {
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: ServerWith(world.ServerSettings(maxEarlyData: 1024), serverList));
            using var client = new TlsClientHarness(groups: X25519, configure: ClientWith(world.ClientSettings(), clientList), session: session,
                resumeFlags: TlsEngine.ResumeEarlyData);
            Assert.Equal(0, client.InitAnswer);
            Assert.Equal(offered, TlsClientTests.Extensions(HelloOf(client)).Any(e => e.Type == 42));
            Assert.True(client.Send("early"u8) == (offered ? 5 : -1), what);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == flags, $"{what}: client {seen.ClientConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(chosen, client.Alpn());
            Assert.Equal(chosen, server.Alpn());
            Assert.Equal(flags == (TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted) ? "early"u8.ToArray() : [], seen.ServerEarlyData);
        }

        // a session of no protocol: 0-RTT offered (the server, choosing h2, then rejects it)
        byte[] none = [.. session];
        new Span<byte>(none, TlsSession.Alpn, 32).Clear();
        using (var client = new TlsClientHarness(groups: X25519, configure: ClientWith(world.ClientSettings(), both), session: none,
            resumeFlags: TlsEngine.ResumeEarlyData))
        {
            Assert.Contains(TlsClientTests.Extensions(HelloOf(client)), e => e.Type == 42);
        }

        // a client offering no protocols at all, its session got under h2: no 0-RTT either (the
        // server can then choose no protocol, so never the session's: init passes the session's
        // early data over rather than look for h2 in a list there is none of), the session still
        // offered and resumed, under no protocol on either side
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, configure: ServerWith(world.ServerSettings(maxEarlyData: 1024), h2)))
        using (var client = new TlsClientHarness(groups: X25519, configure: world.ClientSettings(), session: session, resumeFlags: TlsEngine.ResumeEarlyData))
        {
            Assert.Equal(0, client.InitAnswer);
            Assert.DoesNotContain(TlsClientTests.Extensions(HelloOf(client)), e => e.Type == 42);
            Assert.Equal(-1, client.Send("early"u8));
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == TlsEngine.EventResumed, $"no protocols: client {seen.ClientConnected}, alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Null(client.Alpn());
            Assert.Null(server.Alpn());
        }
    }

    /// <summary>
    /// httpasm_tls13_exporter (M2 step 6, RFC 9846 7.5): once connected, both sides export the
    /// same octets for a label and context, and those are TLS-Exporter over the connection's own
    /// exporter_master_secret - the EXPORTER_SECRET each side logged (RFC 9850), computed here by
    /// .NET's HKDF (HKDF-Expand-Label(Derive-Secret(secret, label, ""), "exporter",
    /// Hash(context), length)): under both hashes, for 1, Hash.length and 255 Hash.length
    /// octets; no context and an empty one give one value (7.5); another label or context gives
    /// another. -1 with nothing written: before the handshake completed, for a label of no
    /// octets or of 250, past 255 Hash.length octets, and after a failure (which forgot the
    /// secret).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-7.5-4#1")]
    public void ExportsWhatBothSidesAgreeOn()
    {
        Platform.RequireLinuxX64();
        byte[] label = "EXPORTER-Channel-Binding"u8.ToArray();
        byte[] context = [1, 2, 3];
        foreach (ushort suite in new ushort[] { 0x1301, 0x1302 })
        {
            using var serverLog = new KeyLogBook();
            using var clientLog = new KeyLogBook();
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, suites: [suite], configure: c => serverLog.Install(c));
            using var client = new TlsClientHarness(groups: X25519, suites: [suite], configure: c => clientLog.Install(c));
            (int early, byte[] untouched) = client.Export(label, context, 32);
            Assert.True(early == -1 && untouched.All(o => o == 0xA5), "before the handshake completed");
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            HashAlgorithmName hash = suite == 0x1302 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
            int hashLength = suite == 0x1302 ? 48 : 32;
            byte[] secret = serverLog.Secret("EXPORTER_SECRET")!;
            Assert.Equal(secret, clientLog.Secret("EXPORTER_SECRET"));
            foreach (int length in new[] { 1, hashLength, 255 * hashLength })
            {
                (int a, byte[] ours) = server.Export(label, context, length);
                (int b, byte[] theirs) = client.Export(label, context, length);
                Assert.Equal((0, 0), (a, b));
                Assert.Equal(Exporter(hash, secret, label, context, length), ours);
                Assert.Equal(ours, theirs);
            }

            Assert.Equal(server.Export(label, null, 32).Output, server.Export(label, [], 32).Output);
            Assert.Equal(Exporter(hash, secret, label, [], 32), client.Export(label, null, 32).Output);
            Assert.NotEqual(server.Export(label, context, 32).Output, server.Export("EXPORTER-other"u8.ToArray(), context, 32).Output);
            Assert.NotEqual(server.Export(label, context, 32).Output, server.Export(label, [1, 2, 4], 32).Output);
            foreach ((string what, byte[] l, int n) in new (string, byte[], int)[]
            {
                ("a label of no octets", [], 32),
                ("a label of 250 octets", new byte[250], 32),
                ("255 Hash.length + 1 octets", label, 255 * hashLength + 1),
            })
            {
                (int answer, byte[] output) = server.Export(l, context, n);
                Assert.True(answer == -1 && output.All(o => o == 0xA5), $"{what}: {answer}");
            }

            // failed: the secret is gone, and the call says so
            TlsServerHarness.Received r = server.Receive(TlsTestClient.Plain(21, [2, 40]));
            Assert.Equal(-1, r.Answer);
            (int failed, byte[] none) = server.Export(label, context, 32);
            Assert.True(failed == -1 && none.All(o => o == 0xA5), "after a failure");
        }

        // TLS-Exporter (7.5) by .NET's HKDF: Derive-Secret(secret, label, "") then
        // HKDF-Expand-Label(that, "exporter", Hash(context), length)
        static byte[] Exporter(HashAlgorithmName hash, byte[] secret, byte[] label, byte[] context, int length)
        {
            byte[] empty = hash == HashAlgorithmName.SHA384 ? SHA384.HashData([]) : SHA256.HashData([]);
            byte[] derived = ExpandLabel(hash, secret, label, empty, secret.Length);
            byte[] hashed = hash == HashAlgorithmName.SHA384 ? SHA384.HashData(context) : SHA256.HashData(context);
            return ExpandLabel(hash, derived, "exporter"u8.ToArray(), hashed, length);
        }

        // HKDF-Expand-Label (7.1): HkdfLabel = length, "tls13 " + label, context
        static byte[] ExpandLabel(HashAlgorithmName hash, byte[] secret, byte[] label, byte[] context, int length)
        {
            byte[] full = [.. "tls13 "u8, .. label];
            byte[] info = [(byte)(length >> 8), (byte)length, (byte)full.Length, .. full, (byte)context.Length, .. context];
            return HKDF.Expand(hash, secret, length, info);
        }
    }

    /// <summary>
    /// The key log (RFC 9850): both sides log CLIENT_HANDSHAKE_TRAFFIC_SECRET,
    /// SERVER_HANDSHAKE_TRAFFIC_SECRET, CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0 and
    /// EXPORTER_SECRET, in that order, each with the ClientHello's random (no ECH: the hello's own,
    /// 2.1) and the same secret on both sides, of the suite's hash's length; with 0-RTT the client
    /// logs CLIENT_EARLY_TRAFFIC_SECRET first and the server too when it accepts - not when it
    /// rejects (2.1: a server that rejects early data does not log it). A configuration without a
    /// key log logs nothing (the engine runs the same).
    /// </summary>
    [Fact]
    [Requirement("RFC9850-2.1-1#2")]
    public void LogsEverySecretAsItIsMade()
    {
        Platform.RequireLinuxX64();
        string[] handshake = ["CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET"];
        using var world = new TlsTickets();
        byte[] session;
        foreach (ushort suite in new ushort[] { 0x1301, 0x1302 })
        {
            using var serverLog = new KeyLogBook();
            using var clientLog = new KeyLogBook();
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, suites: [suite],
                configure: c => { world.ServerSettings(maxEarlyData: 1024)(c); serverLog.Install(c); });
            using var client = new TlsClientHarness(groups: X25519, suites: [suite], configure: c => { world.ClientSettings()(c); clientLog.Install(c); });
            byte[] random = HelloOf(client)[6..38];
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(handshake, serverLog.Lines.Select(l => l.Label).ToArray());
            Assert.Equal(handshake, clientLog.Lines.Select(l => l.Label).ToArray());
            int length = suite == 0x1302 ? 48 : 32;
            for (int i = 0; i < handshake.Length; i++)
            {
                Assert.Equal(random, serverLog.Lines[i].Random);
                Assert.Equal(random, clientLog.Lines[i].Random);
                Assert.Equal(length, serverLog.Lines[i].Secret.Length);
                Assert.Equal(serverLog.Lines[i].Secret, clientLog.Lines[i].Secret);
            }

            session = client.Sessions[0];
            if (suite != 0x1301)
            {
                continue;
            }

            // 0-RTT accepted: both log the early secret first
            using var serverLog2 = new KeyLogBook();
            using var clientLog2 = new KeyLogBook();
            using var server2 = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, suites: [suite],
                configure: c => { world.ServerSettings(maxEarlyData: 1024)(c); serverLog2.Install(c); });
            using var client2 = new TlsClientHarness(groups: X25519, suites: [suite], configure: c => { world.ClientSettings()(c); clientLog2.Install(c); },
                session: session, resumeFlags: TlsEngine.ResumeEarlyData);
            Assert.Equal(["CLIENT_EARLY_TRAFFIC_SECRET"], clientLog2.Lines.Select(l => l.Label).ToArray());
            Assert.Equal(5, client2.Send("early"u8));
            seen = TlsPump.Run(client2, server2);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, seen.ClientConnected);
            Assert.Equal(["CLIENT_EARLY_TRAFFIC_SECRET", .. handshake], serverLog2.Lines.Select(l => l.Label).ToArray());
            Assert.Equal(["CLIENT_EARLY_TRAFFIC_SECRET", .. handshake], clientLog2.Lines.Select(l => l.Label).ToArray());
            Assert.Equal(serverLog2.Secret("CLIENT_EARLY_TRAFFIC_SECRET"), clientLog2.Secret("CLIENT_EARLY_TRAFFIC_SECRET"));

            // 0-RTT rejected (no early data allowed now): the client logged it, the server does not
            using var serverLog3 = new KeyLogBook();
            using var clientLog3 = new KeyLogBook();
            using var server3 = new TlsServerHarness(P256.Key, [P256.Certificate], groups: X25519, suites: [suite],
                configure: c => { world.ServerSettings()(c); serverLog3.Install(c); });
            using var client3 = new TlsClientHarness(groups: X25519, suites: [suite], configure: c => { world.ClientSettings()(c); clientLog3.Install(c); },
                session: client2.Sessions[0], resumeFlags: TlsEngine.ResumeEarlyData);
            Assert.Equal(5, client3.Send("early"u8));
            seen = TlsPump.Run(client3, server3);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyRejected, seen.ClientConnected);
            Assert.Equal(handshake, serverLog3.Lines.Select(l => l.Label).ToArray());
            Assert.Equal(["CLIENT_EARLY_TRAFFIC_SECRET", .. handshake], clientLog3.Lines.Select(l => l.Label).ToArray());
        }
    }
}
