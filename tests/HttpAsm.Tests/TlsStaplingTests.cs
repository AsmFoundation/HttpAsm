using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using static HttpAsm.Tests.Ocsps;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// OCSP stapling in the engines (M3 step 7c: RFC 6066 8 as RFC 9846 4.5.1.1 carries it in TLS 1.3). A configuration's
/// HTTPASM_TLS_STATUS_REQUEST asks the peer for its certificates' status - a client's ClientHello offers status_request,
/// a server's CertificateRequests carry it empty - and judges what the peer staples in its CertificateEntries with the
/// validation (tls/verify.asm: each response evidence for the certificate its CertID names, 7b's rules); a
/// configuration's ocsp (one response a chain certificate) is stapled to a peer that asks, in the stapled twin init
/// built. The end entity's own staple must be the response whose word its status took (RFC 6066 8's "satisfactory"),
/// or the handshake ends bad_certificate_status_response (113); a revocation is certificate_revoked (44); a status no
/// staple or CRL determines is certificate_unknown (46) unless soft. Both engines run in this process
/// (<see cref="TlsPump"/>) over <see cref="ValidationPki"/>'s certificates and responses its CAs sign.
/// </summary>
public sealed unsafe class TlsStaplingTests
{
    /// <summary>certificate_revoked (RFC 9846 6.2).</summary>
    private const uint CertificateRevoked = 44;

    /// <summary>certificate_unknown.</summary>
    private const uint CertificateUnknown = 46;

    /// <summary>bad_certificate_status_response (RFC 6066 8).</summary>
    private const uint Unsatisfactory = TlsEngine.BadCertificateStatusResponse;

    /// <summary>The PKI every test here shares (made once: keys are slow to make).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>A time before <see cref="Pki.Now"/>: a stale response's window ends there.</summary>
    private static readonly DateTimeOffset Early = new(2026, 2, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>A time after <see cref="Pki.Now"/>: a response not yet valid starts there.</summary>
    private static readonly DateTimeOffset Later = new(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>The CA's good response about the server's leaf (current at <see cref="Pki.Now"/>).</summary>
    /// <returns>Its DER.</returns>
    private static byte[] LeafGood() => Response(World.Ca, Single(World.ServerLeaf, World.Ca));

    /// <summary>The root's good response about the CA.</summary>
    /// <returns>Its DER.</returns>
    private static byte[] CaGood() => Response(World.Root, Single(World.Ca, World.Root));

    /// <summary>
    /// The init buffer's octets past the Certificate message's (the harnesses' certificateExtra) for a chain with these
    /// staples and a credential: the credential's message (4f3), the stapled twin and the credential's stapled twin
    /// (ha_tls_config_variant's layout) - none for what is not made.
    /// </summary>
    /// <param name="chain">The chain init is given.</param>
    /// <param name="staples">Its responses, one a certificate (null: none).</param>
    /// <param name="credential">The credential's octets (0: none).</param>
    /// <returns>The octets.</returns>
    internal static int Extra(byte[][] chain, IReadOnlyList<byte[]?> staples, int credential = 0)
    {
        int plain = 8 + chain.Sum(c => c.Length + 5);
        int stapled = staples.Sum(s => s is null ? 0 : 8 + s.Length);
        int withCredential = credential == 0 ? 0 : plain + 4 + credential;
        int twin = stapled == 0 ? 0 : plain + stapled;
        int credentialTwin = credential == 0 || stapled == 0 ? 0 : withCredential + stapled;
        return withCredential + twin + credentialTwin;
    }

    /// <summary>A validating client asking for staples: the root trusted, the end entity alone judged (the server
    /// staples its leaf's), hard - more fields by <paramref name="more"/>.</summary>
    /// <param name="clock">The clock.</param>
    /// <param name="trust">The store.</param>
    /// <param name="revocation">The revocation flags (default the end entity alone).</param>
    /// <param name="more">More fields (CRLs ...).</param>
    /// <param name="flags">More configuration flags beside HTTPASM_TLS_STATUS_REQUEST.</param>
    /// <returns>The client.</returns>
    private static TlsClientHarness AskingClient(TlsClock clock, NativeTrust trust, uint revocation = EndEntity,
        ClientConfigSetter? more = null, uint flags = 0) =>
        World.Client(trust, clock, "www.example.com", flags: TlsEngine.StatusRequest | flags, configureMore: c =>
        {
            c->Revocation = revocation;
            more?.Invoke(c);
        });

    /// <summary>A server stapling these responses to its [leaf, CA] chain.</summary>
    /// <param name="staples">The responses (the leaf's, the CA's; null: none).</param>
    /// <param name="more">More fields.</param>
    /// <param name="flags">The configuration's flags.</param>
    /// <returns>The server (its staples kept alive by the caller's <see cref="NativeStaples"/>).</returns>
    private static TlsServerHarness StaplingServer(NativeStaples staples, ConfigSetter? more = null, uint flags = 0) =>
        World.Server(World.ServerChain, flags: flags, certificateExtra: Extra(World.ServerChain, staples.Responses), configureMore: c =>
        {
            staples.Set(c);
            more?.Invoke(c);
        });

    /// <summary>Asserts a pump's outcome: completed VERIFIED, or ended by the client with an alert the server saw.</summary>
    /// <param name="seen">The pump's answers.</param>
    /// <param name="client">The client.</param>
    /// <param name="alert">The alert, or 0 for a completed, verified handshake.</param>
    /// <param name="what">The case, for messages.</param>
    private static void Outcome(TlsPump.Seen seen, TlsClientHarness client, uint alert, string what)
    {
        if (alert == 0)
        {
            Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"{what}: client {seen.ClientConnected} / alert {seen.ClientAlert}");
            Assert.Equal(1, client.Verified().Answer);
        }
        else
        {
            Assert.True(seen.ClientConnected is null && seen.ClientAlert == alert && seen.ServerAlert == alert,
                $"{what}: client alert {seen.ClientAlert}, server saw {seen.ServerAlert}, expected {alert}");
            Assert.Equal(0, client.Verified().Answer);
        }
    }

    /// <summary>
    /// The server's staple judged as its client asked (the end entity alone, hard, no CRL): its leaf's good response
    /// completes the handshake VERIFIED - the client kept it as the server sent it, in the leaf's entry alone; a
    /// revocation (keyCompromise) and a hold end it certificate_revoked; a staple that is not satisfactory ends it
    /// bad_certificate_status_response - unknown, stale, not yet valid, signed by a key not the issuer's, or about
    /// another certificate (RFC 6066 8: the client MUST check it and abort; RFC 9846 4.5.1.1: the server's body a
    /// CertificateStatus in the leaf's CertificateEntry).
    /// </summary>
    /// <param name="staple">The case.</param>
    /// <param name="alert">The alert the client ends with, 0 when the handshake completes.</param>
    /// <exception cref="ArgumentOutOfRangeException">A case this test does not know (a typo in its data).</exception>
    [Theory]
    [InlineData("good", 0u)]
    [InlineData("revoked", CertificateRevoked)]
    [InlineData("hold", CertificateRevoked)]
    [InlineData("unknown", Unsatisfactory)]
    [InlineData("stale", Unsatisfactory)]
    [InlineData("not yet valid", Unsatisfactory)]
    [InlineData("forged", Unsatisfactory)]
    [InlineData("another certificate's", Unsatisfactory)]
    [Requirement("RFC6066-8-p17", "RFC9846-4.5.1.1-1", "RFC6066-8-p10#1", "RFC6066-8-p2#1", "RFC6066-8-p2#2", "RFC9919-7.3-7")]
    public void JudgesTheServersStaple(string staple, uint alert)
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        OcspSingleSpec single = Single(World.ServerLeaf, World.Ca);
        byte[] response = staple switch
        {
            "good" => LeafGood(),
            "revoked" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusRevoked, 1)),
            "hold" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusRevoked, 6)),
            "unknown" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusUnknown)),
            "stale" => Response(World.Ca, single with { ThisUpdate = Early.AddDays(-7), NextUpdate = Early }),
            "not yet valid" => Response(World.Ca, single with { ThisUpdate = Later }),
            "forged" => OcspFactory.Make(Shape(World.Ca, single) with { Key = World.OtherRoot.Key }),
            "another certificate's" => Response(World.Ca, Single(World.ClientLeaf, World.Ca)),
            _ => throw new ArgumentOutOfRangeException(nameof(staple)),
        };
        using var staples = new NativeStaples([response, null]);
        using TlsServerHarness server = StaplingServer(staples);
        Assert.Equal(0, server.ConfigAnswer);
        using TlsClientHarness client = AskingClient(clock, trust);
        Assert.Equal(0, client.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Outcome(seen, client, alert, staple);
        if (alert == 0)
        {
            // the path result names the response whose word the end entity's status took: the leaf's staple, the first
            Assert.Equal(0, client.Verified().Result.Path.Ocsp);
        }

        // what came: the leaf's entry carried the staple, the CA's none
        List<byte[]?> came = client.PeerStaples();
        Assert.Equal(2, came.Count);
        Assert.Equal(response, came[0]);
        Assert.Null(came[1]);
    }

    /// <summary>
    /// The CRLs beside a staple: an authentic CRL's listing of the leaf revokes after its good staple (7a/7b's rule: a
    /// permanent revocation stated anywhere authentic outweighs a good) - certificate_revoked; an unknown staple stays
    /// unsatisfactory whatever the CRLs say (RFC 6066 8's check is of the staple itself); every certificate judged, the
    /// CA's status from the root's CRL and the leaf's from its staple completes VERIFIED.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p17")]
    public void JudgesTheStapleBesideTheCrls()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        byte[] unknown = Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusUnknown));
        foreach ((string what, byte[] staple, byte[][] crls, uint flags, uint alert) in new[]
        {
            ("a listing after a good", LeafGood(), new[] { Crl(World.Ca, [Entry(World.ServerLeaf, 1)]), Crl(World.Root) }, EndEntity, CertificateRevoked),
            ("unknown beside covering CRLs", unknown, [Crl(World.Ca), Crl(World.Root)], EndEntity, Unsatisfactory),
            ("the CA by its CRL, the leaf by its staple", LeafGood(), [Crl(World.Root)], 0u, 0u),
        })
        {
            using var store = new NativeCrlStore(crls);
            using var staples = new NativeStaples([staple, null]);
            using TlsServerHarness server = StaplingServer(staples);
            using TlsClientHarness client = AskingClient(clock, trust, flags, c => c->Crls = store.Store);
            Outcome(TlsPump.Run(client, server), client, alert, what);
        }
    }

    /// <summary>
    /// (M3 step 9c) The same judgment over TLS 1.2, where the staple comes in RFC 6066 8's own CertificateStatus message
    /// after the server's Certificate (its ServerHello answering our status_request; <see cref="Tls12TestServer"/>):
    /// the leaf's good response completes the handshake VERIFIED, kept as sent in the leaf's entry
    /// (httpasm_tls13_peer_staples finds it as TLS 1.3's), the CA's none; revoked and hold end it certificate_revoked,
    /// an unsatisfactory response bad_certificate_status_response (RFC 6066 8: the client MUST check it and abort);
    /// no CertificateStatus at all - a ServerKeyExchange right after the Certificate, which 8 lets a server send - is a
    /// leaf without a staple, judged hard as TLS 1.3's (certificate_unknown).
    /// </summary>
    /// <param name="staple">The case ("none": no CertificateStatus).</param>
    /// <param name="alert">The alert the client ends with, 0 when the handshake completes.</param>
    /// <exception cref="ArgumentOutOfRangeException">A case this test does not know (a typo in its data).</exception>
    [Theory]
    [InlineData("good", 0u)]
    [InlineData("revoked", CertificateRevoked)]
    [InlineData("hold", CertificateRevoked)]
    [InlineData("unknown", Unsatisfactory)]
    [InlineData("stale", Unsatisfactory)]
    [InlineData("forged", Unsatisfactory)]
    [InlineData("another certificate's", Unsatisfactory)]
    [InlineData("none", CertificateUnknown)]
    [Requirement("RFC6066-8-p17", "RFC6066-8-p15", "RFC6066-8-p10#1", "RFC6066-8-p2#1",
        // (M3 step 9d) a revoked certificate distrusted over TLS 1.2 (RFC 9325 7.5's strategy: OCSP, stapled or fetched,
        // and CRLs - this the stapled one)
        "RFC9325-7.5-2.1")]
    public void JudgesTheServersStapleOverTls12(string staple, uint alert)
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        OcspSingleSpec single = Single(World.ServerLeaf, World.Ca);
        byte[]? response = staple switch
        {
            "good" => LeafGood(),
            "revoked" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusRevoked, 1)),
            "hold" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusRevoked, 6)),
            "unknown" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusUnknown)),
            "stale" => Response(World.Ca, single with { ThisUpdate = Early.AddDays(-7), NextUpdate = Early }),
            "forged" => OcspFactory.Make(Shape(World.Ca, single) with { Key = World.OtherRoot.Key }),
            "another certificate's" => Response(World.Ca, Single(World.ClientLeaf, World.Ca)),
            "none" => null,
            _ => throw new ArgumentOutOfRangeException(nameof(staple)),
        };
        using TlsClientHarness client = AskingClient(clock, trust);
        Assert.Equal(0, client.InitAnswer);
        using var server = Tls12Server(response);
        server.Take(client.TakeOutput());
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Flight());
        if (alert != 0)
        {
            Assert.True(Tls12ClientTests.Alert(answers) == alert, $"{staple}: alert {Tls12ClientTests.Alert(answers)}, expected {alert}");
            server.Take(client.TakeOutput());
            Assert.Contains(((byte)2, (byte)alert), server.Alerts);
            Assert.Equal(0, client.Verified().Answer);
            return;
        }

        Assert.True(answers.All(a => a.Answer > 0), $"{staple}: alert {Tls12ClientTests.Alert(answers)}");
        server.Take(client.TakeOutput());
        Assert.Equal(TlsEngine.EventVerified, Tls12ClientTests.Connected(client.ReceiveAll(server.Finish())));
        Assert.Equal(1, client.Verified().Answer);
        List<byte[]?> came = client.PeerStaples();
        Assert.Equal(2, came.Count);
        Assert.Equal(response, came[0]);
        Assert.Null(came[1]);
    }

    /// <summary>
    /// (M3 step 9c) A TLS 1.2 CertificateStatus held to RFC 6066 8's syntax before anything is judged: status_type
    /// ocsp alone (we asked for it alone: illegal_parameter), an OCSPResponse of an octet at least filling the body
    /// (decode_error: empty, cut short, an octet past it, a length field cut); one after a ServerHello that did not
    /// answer status_request is out of place (unexpected_message, for a client judging softly: see the case), and so is
    /// a ServerHelloDone where an announced status's CertificateStatus, or the ServerKeyExchange, must come.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p10#1")]
    public void HoldsATls12CertificateStatusToItsSyntax()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        byte[] good = LeafGood();
        static Func<byte[], byte[]?> OnStatus(Func<byte[], byte[]> edit) => m => m[0] == 22 ? edit(m) : m;
        // (the last case judges softly: hard, the leaf - unstapled once the ServerHello did not answer - would end the
        // handshake certificate_unknown at its Certificate, before the CertificateStatus came)
        foreach ((string what, Action<Tls12TestServer> knob, uint alert, uint revocation) in new (string, Action<Tls12TestServer>, uint, uint)[]
        {
            ("status_type 2", s => s.StatusType = 2, 47, EndEntity),
            ("an empty response", s => s.Staple = [], 50, EndEntity),
            ("an octet past the response", s => s.Edit = OnStatus(m => TlsTestClient.Message(22, [.. m[4..], 0])), 50, EndEntity),
            ("the response cut short", s => s.Edit = OnStatus(m => TlsTestClient.Message(22, m[4..^1])), 50, EndEntity),
            ("a length field cut", s => s.Edit = OnStatus(_ => TlsTestClient.Message(22, [1, 0, 0])), 50, EndEntity),
            ("not announced", s => s.StatusRequest = false, 10, EndEntity | Soft),
            // (announced: a CertificateStatus or the ServerKeyExchange must follow the Certificate - not its
            // ServerHelloDone)
            ("a ServerHelloDone after the Certificate", s => { s.Staple = null; s.Edit = m => m[0] == 12 ? null : m; }, 10, EndEntity),
        })
        {
            using TlsClientHarness client = AskingClient(clock, trust, revocation);
            using var server = Tls12Server(good);
            knob(server);
            server.Take(client.TakeOutput());
            uint? got = Tls12ClientTests.Alert(client.ReceiveAll(server.Flight()));
            Assert.True(got == alert, $"{what}: alert {got}, expected {alert}");
            server.Take(client.TakeOutput());
            Assert.Contains(((byte)2, (byte)alert), server.Alerts);
        }
    }

    /// <summary>
    /// (M3 step 9c) An announced status that never comes, judged softly over TLS 1.2: the ServerKeyExchange right after
    /// the Certificate (RFC 6066 8-p15 lets a server send no CertificateStatus), the chain validated without a staple -
    /// soft judgment takes the undetermined status - and the handshake completes VERIFIED.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p15")]
    public void TakesNoStapleSoftlyOverTls12()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using TlsClientHarness client = AskingClient(clock, trust, EndEntity | Soft);
        using var server = Tls12Server(null);
        server.Take(client.TakeOutput());
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Flight());
        Assert.True(answers.All(a => a.Answer > 0), $"alert {Tls12ClientTests.Alert(answers)}");
        server.Take(client.TakeOutput());
        Assert.Equal(TlsEngine.EventVerified, Tls12ClientTests.Connected(client.ReceiveAll(server.Finish())));
        Assert.Equal(1, client.Verified().Answer);
    }

    /// <summary>
    /// (M3 step 9c) A TLS 1.2 CertificateStatus that cannot join the chain kept in the peer-chain span (the leaf's
    /// entry takes it as TLS 1.3's status_request: the span is max_message's 16,384 octets): a chain of about 12,000
    /// octets in TLS 1.3's entry form, then a response of 6,000 - each message within max_message, the two together
    /// past it - refused illegal_parameter, as a message over max_message is.
    /// </summary>
    [Fact]
    public void RefusesAStatusPastThePeerSpan()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using TlsClientHarness client = AskingClient(clock, trust);
        int form = World.ServerChain.Sum(c => c.Length + 5);               // (each entry: its uint24 length, DER, 2)
        int copies = (12_000 - form) / (World.Ca.Der.Length + 5);
        using var server = Tls12Server(RandomNumberGenerator.GetBytes(6000));
        server.Chain = [.. World.ServerChain, .. Enumerable.Repeat(World.Ca.Der, copies)];
        server.Take(client.TakeOutput());
        Assert.Equal(47u, Tls12ClientTests.Alert(client.ReceiveAll(server.Flight())));
    }

    /// <summary>A TLS 1.2 server of the tests' own sending the server's chain, signing its ServerKeyExchange with the
    /// leaf's P-256 key (ecdsa_secp256r1_sha256), answering status_request and stapling a response (null: no
    /// CertificateStatus).</summary>
    /// <param name="response">The leaf's response, or null.</param>
    /// <returns>The server.</returns>
    private static Tls12TestServer Tls12Server(byte[]? response) => new("p256")
    {
        Chain = World.ServerChain,
        Signer = (0x0403, content => World.ServerLeaf.Key.SignData(content, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)),
        StatusRequest = true,
        Staple = response,
    };

    /// <summary>
    /// A client that asked and got no staple (a server MAY send none: RFC 6066 8) judges by what else it has: nothing,
    /// hard - certificate_unknown (a status undetermined, no staple to blame: RFC 6066 11.6's "abort the handshake", the
    /// client not querying a responder itself); soft - VERIFIED; covering CRLs - VERIFIED.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p15", "RFC6066-11.6-p1")]
    public void JudgesWithoutAStaple()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var crls = new NativeCrlStore([Crl(World.Ca), Crl(World.Root)]);
        foreach ((string what, uint flags, bool withCrls, uint alert) in new[]
        {
            ("hard, nothing", EndEntity, false, CertificateUnknown),
            ("soft, nothing", EndEntity | Soft, false, 0u),
            ("covering CRLs", 0u, true, 0u),
        })
        {
            using TlsServerHarness server = World.Server(World.ServerChain);
            using TlsClientHarness client = AskingClient(clock, trust, flags, c => c->Crls = withCrls ? crls.Store : null);
            Outcome(TlsPump.Run(client, server), client, alert, what);
            Assert.All(client.PeerStaples(), Assert.Null);
            if (alert == 0)
            {
                // judged, and no response's word taken (soft passed it undetermined; the CRL determined it)
                Assert.True(client.Verified().Result.Path.Ocsp == -1, $"{what}: ocsp {client.Verified().Result.Path.Ocsp}");
            }
        }
    }

    /// <summary>
    /// Each certificate's own staple (RFC 9846 4.5.1.1: in the CertificateEntry of the certificate it is about): every
    /// certificate judged, hard, no CRL - the leaf's and the CA's staples determine both, VERIFIED; the CA's missing
    /// leaves it undetermined, certificate_unknown (not the leaf's staple's fault: 113 is for the end entity's own);
    /// the CA's revoked ends it certificate_revoked; the CA's alone, the end entity alone judged, certificate_unknown
    /// (no staple of the end entity's own: nothing to call unsatisfactory).
    /// </summary>
    [Fact]
    public void JudgesEachCertificatesStaple()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        byte[] caRevoked = Response(World.Root, Single(World.Ca, World.Root, StatusRevoked, 2));
        foreach ((string what, byte[]? leaf, byte[]? ca, uint flags, uint alert) in new[]
        {
            ("both", LeafGood(), CaGood(), 0u, 0u),
            ("the leaf's alone", LeafGood(), null, 0u, CertificateUnknown),
            ("the CA's revoked", LeafGood(), caRevoked, 0u, CertificateRevoked),
            ("the CA's alone, the end entity judged", null, CaGood(), EndEntity, CertificateUnknown),
        })
        {
            using var staples = new NativeStaples([leaf, ca]);
            using TlsServerHarness server = StaplingServer(staples);
            using TlsClientHarness client = AskingClient(clock, trust, flags);
            Outcome(TlsPump.Run(client, server), client, alert, what);
            if (alert == 0)
            {
                // the leaf's staple (the first of the two) gave the end entity's status
                Assert.Equal(0, client.Verified().Result.Path.Ocsp);
            }

            List<byte[]?> came = client.PeerStaples();
            Assert.Equal(leaf, came[0]);
            Assert.Equal(ca, came[1]);
        }
    }

    /// <summary>
    /// A server staples only for a client that asked (RFC 6066 8: MUST NOT send unless the hello asked): a client
    /// without HTTPASM_TLS_STATUS_REQUEST completes VERIFIED, its revocation not judged, and nothing came stapled (a
    /// staple it never asked for would end the handshake unsupported_extension: TlsClientRulesTests). A client asking a
    /// server with no responses gets none, as above.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p16", "RFC9919-7.3-7", "RFC9849-10.7-2#2")]
    public void StaplesForAClientThatAsks()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var staples = new NativeStaples([LeafGood(), CaGood()]);
        using TlsServerHarness server = StaplingServer(staples);
        using TlsClientHarness client = World.Client(trust, clock, "www.example.com");
        Outcome(TlsPump.Run(client, server), client, 0, "not asked");
        Assert.All(client.PeerStaples(), Assert.Null);
        Assert.Equal(-2, client.Verified().Result.Path.Ocsp);        // no revocation asked: the status not judged
    }

    /// <summary>
    /// A validating server asking for its clients' staples (RFC 9846 4.5.1.1-3: an empty status_request in its
    /// CertificateRequest) judges a client's: its leaf's good staple completes VERIFIED (the client's body a
    /// CertificateStatus); revoked ends it certificate_revoked, unknown bad_certificate_status_response; a client
    /// without responses staples none - certificate_unknown, hard; a client with responses answering a server that did
    /// not ask staples none either (the server, not judging revocation, completes VERIFIED).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.1-3#1", "RFC9846-4.5.1.1-3#2")]
    public void JudgesAClientsStaple()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        byte[] good = Response(World.Ca, Single(World.ClientLeaf, World.Ca));
        byte[] revoked = Response(World.Ca, Single(World.ClientLeaf, World.Ca, StatusRevoked, 1));
        byte[] unknown = Response(World.Ca, Single(World.ClientLeaf, World.Ca, StatusUnknown));
        foreach ((string what, byte[]? staple, bool asks, uint alert) in new[]
        {
            ("good", good, true, 0u),
            ("revoked", revoked, true, CertificateRevoked),
            ("unknown", unknown, true, Unsatisfactory),
            ("none", null, true, CertificateUnknown),
            ("not asked", good, false, 0u),
        })
        {
            using var staples = new NativeStaples([staple, null]);
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | (asks ? TlsEngine.StatusRequest : 0),
                trust: trust, clock: clock, configureMore: c => c->Revocation = asks ? EndEntity : 0);
            using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain,
                certificateExtra: Extra(World.ClientChain, staples.Responses), configureMore: staples.Set);
            Assert.Equal(0, client.ConfigAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            if (alert == 0)
            {
                Assert.True(seen.ServerConnected == TlsEngine.EventVerified, $"{what}: server {seen.ServerConnected} / alert {seen.ServerAlert}");
            }
            else
            {
                Assert.True(seen.ServerAlert == alert && seen.ClientAlert == alert, $"{what}: server alert {seen.ServerAlert}, client saw {seen.ClientAlert}");
            }

            List<byte[]?> came = server.PeerStaples();
            Assert.Equal(asks ? staple : null, came[0]);
        }
    }

    /// <summary>
    /// Each Certificate a connection takes is judged anew (ha_tls_peer_leaf clears the leaf's staple mark first): a
    /// scripted client - its answers ours to shape - staples its leaf's good response in the handshake (VERIFIED, the
    /// staple the end entity's word: path.ocsp 0), then answers a post-handshake request without one, its leaf's
    /// status left to the CA's covering CRL: AUTHENTICATED with VERIFIED (path.ocsp -1), the handshake's staple
    /// holding nothing over a Certificate that stapled none (else bad_certificate_status_response).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.1-3#2")]
    public void JudgesEachCertificateOfAConnectionAnew()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var crls = new NativeCrlStore([Crl(World.Ca), Crl(World.Root)]);
        byte[] good = Response(World.Ca, Single(World.ClientLeaf, World.Ca));
        using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | TlsEngine.StatusRequest, trust: trust,
            clock: clock, configureMore: c =>
            {
                c->Revocation = EndEntity;
                c->Crls = crls.Store;
            });
        using var client = new TlsTestClient();
        client.Extra.Add((49, []));                                             // post_handshake_auth
        client.ClientChain = World.ClientChain;
        client.ClientKey = TlsTestClient.ClientSigner("p256", World.ClientLeaf.Key.ExportPkcs8PrivateKey());
        client.LeafExtensions = [0, 5, .. TlsTestClient.V16([1, .. TlsTestClient.U24(good.Length), .. good])];
        TlsServerRulesTests.Complete(server, client);
        (int answer, ChainResult result) = server.Verified();
        Assert.Equal(1, answer);
        Assert.Equal(0, result.Path.Ocsp);
        Assert.Equal(good, server.PeerStaples()[0]);

        // the post-handshake answer: the same chain, nothing stapled
        client.LeafExtensions = null;
        Assert.Equal(0, server.RequestCertificate());
        client.Take(server.TakeOutput());
        TlsServerHarness.Received r = server.ReceiveAll(client.PostAnswer()).Last();
        Assert.True(r.Event.Kind == TlsEngine.EventAuthenticated && r.Event.Flags == TlsEngine.EventVerified,
            $"the second Certificate: event {r.Event.Kind}, alert {r.Event.Alert}, flags {r.Event.Flags}");
        (answer, result) = server.Verified();
        Assert.Equal(1, answer);
        Assert.Equal(-1, result.Path.Ocsp);
        Assert.All(server.PeerStaples(), Assert.Null);
    }

    /// <summary>
    /// The staple in each shape a handshake takes: after a HelloRetryRequest (the server's one group, secp256r1, which
    /// the client's first hello shares no key for: the second ClientHello asks again, and the one Certificate staples);
    /// compressed (RFC 8879: the stapled twin's CompressedCertificate, made at init in slots 6 to 8, decoded by the
    /// client); in a post-handshake authentication (the request carries status_request, the client's answer staples, the
    /// server's AUTHENTICATED carries VERIFIED); and a resumption, which sends no Certificate - the session's verdict
    /// stands (peer_verified 2) with nothing stapled.
    /// </summary>
    [Fact]
    public void StaplesInEveryHandshakeShape()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        byte[] good = LeafGood();
        using var staples = new NativeStaples([good, null]);

        // a retry
        using (TlsServerHarness server = StaplingServer(staples, c => { c->Groups[0] = TlsEngine.Secp256r1; c->GroupCount = 1; }))
        using (TlsClientHarness client = AskingClient(clock, trust))
        {
            Outcome(TlsPump.Run(client, server), client, 0, "after a retry");
            Assert.Equal((uint)TlsEngine.Secp256r1, client.Negotiated().Group);
            Assert.Equal(good, client.PeerStaples()[0]);
        }

        // compressed: the encoders' room is generous (init's -3 otherwise)
        using (TlsServerHarness server = World.Server(World.ServerChain, certificateExtra: 1 << 18, configureMore: c =>
               {
                   staples.Set(c);
                   c->Compression = TlsEngine.CompressAll;
               }))
        using (TlsClientHarness client = AskingClient(clock, trust, more: c => c->Compression = TlsEngine.CompressAll))
        {
            Assert.Equal(0, server.ConfigAnswer);
            TlsServerConfig compressed = server.Config;
            for (int slot = 6; slot < 9; slot++)
            {
                Assert.True(compressed.CompressedLengths[slot] > 0, $"slot {slot}: the stapled twin compressed");
            }

            Outcome(TlsPump.Run(client, server), client, 0, "compressed");
            Assert.Equal(good, client.PeerStaples()[0]);
        }

        // post-handshake authentication: the client's own staple, asked for by the request
        byte[] clientGood = Response(World.Ca, Single(World.ClientLeaf, World.Ca));
        using (var clientStaples = new NativeStaples([clientGood, null]))
        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthPost | TlsEngine.StatusRequest, trust: trust,
                   clock: clock, configureMore: c => c->Revocation = EndEntity))
        using (TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain,
                   flags: TlsEngine.ClientPostAuth, certificateExtra: Extra(World.ClientChain, clientStaples.Responses), configureMore: clientStaples.Set))
        {
            Assert.NotNull(TlsPump.Run(client, server).ServerConnected);
            Assert.Equal(0, server.RequestCertificate());
            TlsPump.Seen seen = TlsPump.Run(client, server);
            TlsServerHarness.Received authenticated = seen.Server.Single(r => r.Event.Kind == TlsEngine.EventAuthenticated);
            Assert.Equal(TlsEngine.EventVerified, authenticated.Event.Flags);
            Assert.Equal(clientGood, server.PeerStaples()[0]);
        }

        // a resumption: no Certificate, nothing stapled; the session's verdict stands (the world's clocks at the PKI's
        // time: their own start is the certificates' last instant)
        using var world = new TlsTickets();
        world.Server.Now = World.Now;
        world.Client.Now = World.Now;
        byte[] session;
        using (TlsServerHarness server = StaplingServer(staples, world.ServerSettings()))
        using (TlsClientHarness client = AskingClient(clock, trust, more: world.ClientSettings()))
        {
            Outcome(TlsPump.Run(client, server), client, 0, "the first handshake");
            Assert.True(client.Sessions.Count > 0, "no ticket");
            session = client.Sessions[0];
        }

        using (TlsServerHarness server = StaplingServer(staples, world.ServerSettings()))
        using (TlsClientHarness client = World.Client(trust, clock, "www.example.com", session: session, flags: TlsEngine.StatusRequest,
                   configureMore: c =>
                   {
                       c->Revocation = EndEntity;
                       world.ClientSettings()(c);
                   }))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is { } flags && (flags & TlsEngine.EventResumed) != 0, $"resumed: {seen.ClientConnected} / {seen.ClientAlert}");
            Assert.Equal(2, client.Verified().Answer);
            Assert.Empty(client.PeerStaples());
        }
    }

    /// <summary>
    /// What the server answers, per ClientHello (a scripted client's, so the hello is ours to shape): a status_request
    /// naming ocsp - with an empty responder_id_list and no request_extensions, as our client sends it, or naming a
    /// responder and carrying a nonce, which the server, querying no responder, does not use (RFC 6066 8's SHOULDs are a
    /// querying server's) - gets the staple in the leaf's entry, the CA's entry too when it has one; another status_type
    /// gets none; status_request_v2 alone gets none and is otherwise passed over (RFC 9846 4.5.1.1-2: never acted on, and
    /// processed); a malformed status_request ends the handshake decode_error. (RFC 6066 8's SHOULDs about choosing a
    /// responder by the list and forwarding request_extensions are deferred in specs/deferred-m2.tsv as an option: this
    /// test shows the choice made instead.)
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.1-2#1", "RFC9846-4.5.1.1-2#2")]
    public void AnswersAnOcspStatusRequestAlone()
    {
        Platform.RequireLinuxX64();
        byte[] leaf = LeafGood(), ca = CaGood();
        using var staples = new NativeStaples([leaf, ca]);
        byte[] nonceExtensions = [0x30, 0x13, 0x30, 0x11, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02, 0x04, 0x04, 0x04, 0x02, 0xAB, 0xCD];
        foreach ((string what, (ushort Type, byte[] Data)[] extra, bool stapled, uint alert) in new[]
        {
            ("ocsp, as our client asks", new (ushort, byte[])[] { (5, [1, 0, 0, 0, 0]) }, true, 0u),
            ("ocsp naming a responder, with a nonce", [(5, [1, 0, 5, 0, 3, 0xA1, 0x01, 0x00, (byte)(nonceExtensions.Length >> 8), (byte)nonceExtensions.Length, .. nonceExtensions])], true, 0u),
            ("another status_type", [(5, [2, 0x99, 0x88])], false, 0u),
            ("status_request_v2 alone", [(17, [0, 7, 2, 0, 4, 0, 0, 0, 0])], false, 0u),
            ("both", [(17, [0, 7, 2, 0, 4, 0, 0, 0, 0]), (5, [1, 0, 0, 0, 0])], true, 0u),
            ("a responder list past the data", [(5, [1, 0, 5, 0, 0])], false, 50u),
        })
        {
            using TlsServerHarness server = StaplingServer(staples);
            using var scripted = new TlsTestClient();
            scripted.Extra.AddRange(extra);
            TlsServerHarness.Received r = server.Receive(scripted.Hello());
            if (alert != 0)
            {
                Assert.True(r.Event.Kind == TlsEngine.EventFailed && r.Event.Alert == alert, $"{what}: {r.Event.Kind} {r.Event.Alert}");
                continue;
            }

            scripted.Take(server.TakeOutput());
            byte[]?[] expected = stapled ? [leaf, ca] : [null, null];
            Assert.Equal(expected, EntryStaples(scripted.CertificateMessage));
        }
    }

    /// <summary>
    /// Our client's ClientHello asks as RFC 6066 8 has it: status_request (5) with a CertificateStatusRequest naming ocsp,
    /// an empty responder_id_list and no request_extensions - 01 0000 0000 - and only with the flag. Init sizes the
    /// hello with the offer's 9 octets: the longest protocol list a client's hello still sends in one record (found by
    /// a search over the list's length) is 9 octets shorter with the flag - the list one octet past it refused (-1).
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p2#1", "RFC6066-8-p2#2")]
    public void AsksWithAnOcspStatusRequest()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using (TlsClientHarness client = AskingClient(clock, trust))
        {
            Assert.Equal([1, 0, 0, 0, 0], HelloExtension(client.TakeOutput(), 5));
        }

        using (TlsClientHarness client = World.Client(trust, clock, "www.example.com"))
        {
            Assert.Null(HelloExtension(client.TakeOutput(), 5));
        }

        // the longest protocol list init takes, without the flag and with it (a validating client both: the flag
        // needs the store, which sizes no hello)
        int Longest(uint flags)
        {
            int Init(int octets)
            {
                using var list = new NativeOctets(ProtocolList(octets));
                using TlsClientHarness c = World.Client(trust, clock, "www.example.com", flags: flags, configureMore: k =>
                {
                    k->Alpn = list.Pointer;
                    k->AlpnLength = (uint)octets;
                });
                return c.ConfigAnswer;
            }

            int good = 1000, bad = 16384;
            Assert.True(Init(good) == 0 && Init(bad) == -1, $"flags {flags}: the search's bounds");
            while (bad - good > 1)
            {
                int middle = (good + bad) / 2;
                if (Init(middle) == 0)
                {
                    good = middle;
                }
                else
                {
                    bad = middle;
                }
            }

            return good;
        }

        Assert.Equal(Longest(0) - 9, Longest(TlsEngine.StatusRequest));
    }

    /// <summary>A ProtocolNameList's contents of exactly <paramref name="octets"/> octets: names of 254 octets while
    /// more than 256 are left (each name its length octet, then 1 to 255 octets: what a 255-octet entry leaves is 2
    /// at least, a name of its own), then one name of the rest.</summary>
    /// <param name="octets">The list's octets (2 at least).</param>
    /// <returns>The list.</returns>
    internal static byte[] ProtocolList(int octets)
    {
        var list = new List<byte>();
        int left = octets;
        while (left > 0)
        {
            int name = left <= 256 ? left - 1 : 254;
            list.Add((byte)name);
            list.AddRange(Enumerable.Repeat((byte)'p', name));
            left -= name + 1;
        }

        return [.. list];
    }

    /// <summary>
    /// The server's choice is each hello's: after a HelloRetryRequest (the server's one group, secp256r1, which the first
    /// hello shares no key for), a second ClientHello that drops status_request gets the plain Certificate, never a staple
    /// it did not ask for (RFC 6066 8), and one that adds it gets the stapled twin - a scripted client's hellos, as a
    /// client of ours never changes its ask (the server checks what the retry concerns: the name, the session id, the
    /// suite, early data; it answers each hello's status_request as it chooses each hello's protocol).
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p16")]
    public void ChoosesTheStapleForEachHello()
    {
        Platform.RequireLinuxX64();
        byte[] leaf = LeafGood(), ca = CaGood();
        using var staples = new NativeStaples([leaf, ca]);
        byte[] ask = [1, 0, 0, 0, 0];
        foreach ((string what, bool first, bool second) in new[] { ("dropped by the second hello", true, false), ("added by the second hello", false, true) })
        {
            using TlsServerHarness server = StaplingServer(staples, c =>
            {
                c->Groups[0] = TlsEngine.Secp256r1;
                c->GroupCount = 1;
            });
            using var scripted = new TlsTestClient();
            if (first)
            {
                scripted.Extra.Add((5, ask));
            }

            TlsServerHarness.Received r = server.Receive(scripted.Hello());
            Assert.True(r.Answer > 0, $"{what}: the first hello, alert {r.Event.Alert}");
            scripted.Take(server.TakeOutput());
            Assert.True(scripted.Retried, $"{what}: no HelloRetryRequest");
            scripted.Extra.Clear();
            if (second)
            {
                scripted.Extra.Add((5, ask));
            }

            r = server.Receive(scripted.Hello());
            Assert.True(r.Answer > 0, $"{what}: the second hello, alert {r.Event.Alert}");
            scripted.Take(server.TakeOutput());
            byte[]?[] expected = second ? [leaf, ca] : [null, null];
            Assert.Equal(expected, EntryStaples(scripted.CertificateMessage));
        }
    }

    /// <summary>
    /// A client's choice is each request's: against a scripted server (its requests ours to shape), a post-handshake
    /// CertificateRequest carrying status_request gets our Certificate with the leaf's staple, the next one without it
    /// the plain Certificate (RFC 9846 4.5.1.1-3: a client's staple answers a request that asked; an unasked one is
    /// unsupported_extension to a server), and a third asking again the staple again - each answer whole (its Finished
    /// verified by the server).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.1-3#2")]
    public void ChoosesTheStapleForEachRequest()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        byte[] good = Response(World.Ca, Single(World.ClientLeaf, World.Ca));
        using var staples = new NativeStaples([good, null]);
        using var server = new TlsTestServer();
        using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain,
            flags: TlsEngine.ClientPostAuth, certificateExtra: Extra(World.ClientChain, staples.Responses), configureMore: staples.Set);
        Assert.Equal(0, client.ConfigAnswer);
        var answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
        Assert.Contains(answers, a => a.Event.Kind == TlsEngine.EventConnected);
        server.Take(client.TakeOutput());
        Assert.True(server.ClientFinished, "the handshake's Finished");
        foreach ((string what, bool asks) in new[] { ("asking", true), ("not asking", false), ("asking again", true) })
        {
            List<(ushort Type, byte[] Data)>? extensions = asks ? [(5, [])] : null;
            TlsServerHarness.Received r = client.Receive(server.PostRequest(RandomNumberGenerator.GetBytes(8), extensions));
            Assert.True(r.Answer > 0, $"{what}: the request, alert {r.Event.Alert}");
            server.Take(client.TakeOutput());
            Assert.True(server.ClientFinished, $"{what}: the answer's Finished");
            byte[]?[] expected = asks ? [good, null] : [null, null];
            Assert.Equal(expected, EntryStaples(server.ClientCertificate!));
        }
    }

    /// <summary>
    /// The configuration's staples as init builds and checks them. The stapled twin follows the Certificate message
    /// (.stapled the octets it adds: each response's 8 and its own) and is exactly the message with each certificate's
    /// status_request in its entry; output_min counts it and its records' overhead. Refused: -2 for a staple not to send - one that does not read
    /// as an OCSPResponse, an error status (tryLater), no octets with a pointer, octets without one, past
    /// HTTPASM_TLS_STAPLE_MAX; -1 for the fields apart - responses without lengths or lengths without responses, a client
    /// without a key that staples, HTTPASM_TLS_STATUS_REQUEST without a trust store (either role) - while revocation
    /// flags with the flag and no CRL store are taken; -3 for a buffer short of the twin, the octets needed reported.
    /// </summary>
    [Fact]
    public void BuildsTheStapledMessages()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        byte[] leaf = LeafGood(), ca = CaGood();
        using var staples = new NativeStaples([leaf, ca]);
        using TlsServerHarness plain = World.Server(World.ServerChain);
        using TlsServerHarness server = StaplingServer(staples);
        Assert.Equal(0, server.ConfigAnswer);
        TlsServerConfig c = server.Config;
        Assert.Equal((ulong)(8 + leaf.Length + 8 + ca.Length), c.Stapled);
        Assert.Equal(plain.Config.CertificateLength, c.CertificateLength);
        // output_min counts the twin and its records' overhead: a record of 63 octets of content each (the smallest a
        // client's record_size_limit of 64 makes) costs 22 more (header, type, tag) - the flight's s more octets
        // ending floor(s/63) to ceil(s/63) more records -, and each sum is rounded up to 64, the difference of the two
        // roundings within 63 either way. (s varies run to run: an ECDSA signature's DER is 70 to 72 octets, and the
        // suite of 2026-12-03 met a rounding that put the growth under the bound without them.)
        ulong grown = (ulong)(c.OutputMin - plain.Config.OutputMin), stapled = c.Stapled;
        ulong low = stapled + (stapled / 63 * 22) - 63, high = stapled + ((stapled + 62) / 63 * 22) + 63;
        Assert.True(grown >= low && grown <= high && grown % 64 == 0, $"output_min grew {grown} for {stapled} stapled octets ({low} to {high})");
        byte[] twin = new ReadOnlySpan<byte>(c.Certificate + c.CertificateLength, (int)(c.CertificateLength + (nuint)c.Stapled)).ToArray();
        Assert.Equal(StapledMessage(World.ServerChain, [leaf, ca]), twin);

        // refused staples (-2)
        foreach ((string what, byte[]? response, nuint length) in new (string, byte[]?, nuint)[]
        {
            ("no OCSPResponse", [0x30, 0x03, 0x0A, 0x01, 0x00], 5),
            ("tryLater", [0x30, 0x03, 0x0A, 0x01, 0x03], 5),
            ("no octets", [0x30], 0),
            ("octets without a response", null, 5),
        })
        {
            using var bad = new NativeStaples([response, null]);
            if (response is null)
            {
                bad.Lengths[0] = length;
            }
            else if (length == 0)
            {
                bad.Lengths[0] = 0;
            }

            using TlsServerHarness refused = World.Server(World.ServerChain, certificateExtra: 1 << 16, configureMore: bad.Set);
            Assert.True(refused.ConfigAnswer == -2, $"{what}: {refused.ConfigAnswer}");
        }

        // the bound: a response of HTTPASM_TLS_STAPLE_MAX octets is taken, one more is not
        foreach ((int octets, int answer) in new[] { (TlsEngine.StapleMax, 0), (TlsEngine.StapleMax + 1, -2) })
        {
            byte[] big = Padded(octets);
            using var sized = new NativeStaples([big, null]);
            using TlsServerHarness s = World.Server(World.ServerChain, certificateExtra: Extra(World.ServerChain, sized.Responses), configureMore: sized.Set);
            Assert.True(s.ConfigAnswer == answer, $"{octets} octets: {s.ConfigAnswer}");
        }

        // the fields apart (-1), and what is taken
        using (TlsServerHarness s = World.Server(World.ServerChain, configureMore: c2 => c2->Ocsp = staples.Pointers))
        {
            Assert.Equal(-1, s.ConfigAnswer);
        }

        using (TlsServerHarness s = World.Server(World.ServerChain, configureMore: c2 => c2->OcspLengths = staples.Lengths))
        {
            Assert.Equal(-1, s.ConfigAnswer);
        }

        using (TlsClientHarness anonymous = World.Client(trust, clock, "www.example.com", configureMore: staples.Set))
        {
            Assert.Equal(-1, anonymous.ConfigAnswer);
        }

        using (TlsClientHarness unvalidating = World.Client(null, clock, "www.example.com", flags: TlsEngine.StatusRequest))
        {
            Assert.Equal(-1, unvalidating.ConfigAnswer);
        }

        using (TlsServerHarness s = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | TlsEngine.StatusRequest))
        {
            Assert.Equal(-1, s.ConfigAnswer);
        }

        using (TlsClientHarness soft = World.Client(trust, clock, "www.example.com", flags: TlsEngine.StatusRequest, configureMore: c2 => c2->Revocation = Soft))
        {
            Assert.Equal(0, soft.ConfigAnswer);
        }

        // a buffer short of the twin: -3, the octets needed reported (the room's pass measures the twin too)
        using (TlsServerHarness shortOf = World.Server(World.ServerChain, certificateExtra: Extra(World.ServerChain, staples.Responses) - 1,
                   configureMore: staples.Set))
        {
            Assert.Equal(-3, shortOf.ConfigAnswer);
            Assert.Equal(c.CertificateLength + c.CertificateLength + (nuint)c.Stapled, shortOf.Config.CertificateLength);
        }
    }

    /// <summary>
    /// A stapled message's body is a uint24 as every Certificate's is (RFC 9846 4.5.1): a chain whose Certificate
    /// message's body ends short of 2^24 - 1 by less than the leaf's staple adds (its 8 octets and the response) has the
    /// staple refused (-2), while one whose twin's body is 2^24 - 1 exactly is taken (its .stapled the staple's octets);
    /// with a delegated credential, the credential's stapled twin likewise - the credential's message and the stapled
    /// twin each within the bound, the two together one octet past it refused, exactly at it taken. The chain's second
    /// certificate makes the length: a self-signed certificate of about 16 MiB (a private extension's value; RSA-signed,
    /// so its octets are exact), which init reads as any other.
    /// </summary>
    [Fact]
    public void RefusesStapledMessagesPastAUint24()
    {
        Platform.RequireLinuxX64();
        byte[] staple = LeafGood();
        int stapleOctets = 8 + staple.Length;                               // the leaf's status_request
        const int Body = 0xFFFFFF;                                           // the largest body a Certificate has
        // a plain message's body: its context's octet, its list's three, each entry's five and DER
        static int BodyOf(byte[] leaf, int second) => 1 + 3 + (5 + leaf.Length) + (5 + second);
        foreach ((string what, int past, int answer) in new[] { ("one octet past", 1, -2), ("exactly at the bound", 0, 0) })
        {
            int second = Body - stapleOctets + past - BodyOf(World.ServerLeaf.Der, 0);
            byte[][] chain = [World.ServerLeaf.Der, CertificateOf(second)];
            Assert.Equal(Body - stapleOctets + past, BodyOf(chain[0], chain[1].Length));
            using var staples = new NativeStaples([staple, null]);
            using TlsServerHarness server = World.Server(chain, certificateExtra: Extra(chain, staples.Responses), configureMore: staples.Set);
            Assert.True(server.ConfigAnswer == answer, $"the stapled twin {what}: {server.ConfigAnswer}");
            if (answer == 0)
            {
                Assert.Equal((ulong)stapleOctets, server.Config.Stapled);
            }
        }

        // the credential's stapled twin: its message (the credential's extension in the leaf's entry) and the stapled
        // twin both fit, the two together do not, or exactly do
        using var clock = new TlsClock(World.Now);
        using Cert leaf = World.Ca.IssueLeaf("CN=www.example.com", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth),
            new X509Extension("1.3.6.1.4.1.44363.44", [0x05, 0x00], false), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature));
        var credential = new TlsInteropTests.Credential(leaf.Key.ExportPkcs8PrivateKey(), leaf.Der);
        (byte[] dcKey, byte[] spki) = Delegation.Key("p256");
        uint validTime = (uint)(Pki.Now - Pki.From.ToUnixTimeSeconds() + (3 * 86400));
        (long made, byte[] dc) = Delegation.Make(credential, spki, 0x0403, 0x0403, validTime);
        Assert.True(made > 0, $"no credential: {made}");
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        int dcOctets = 4 + dc.Length;                                        // its delegated_credential
        byte[] leafStaple = Response(World.Ca, Single(leaf, World.Ca));
        int leafStapleOctets = 8 + leafStaple.Length;
        foreach ((string what, int past, int answer) in new[] { ("one octet past", 1, -2), ("exactly at the bound", 0, 0) })
        {
            int second = Body - dcOctets - leafStapleOctets + past - BodyOf(leaf.Der, 0);
            byte[][] chain = [leaf.Der, CertificateOf(second)];
            int body = BodyOf(chain[0], chain[1].Length);
            Assert.True(body + dcOctets <= Body && body + leafStapleOctets <= Body && body + dcOctets + leafStapleOctets == Body + past,
                $"{what}: the bodies {body + dcOctets}, {body + leafStapleOctets}, {body + dcOctets + leafStapleOctets}");
            using var staples = new NativeStaples([leafStaple, null]);
            using var server = new TlsServerHarness(credential.Key, chain, certificateExtra: Extra(chain, staples.Responses, dc.Length),
                configure: c =>
                {
                    Delegation.Server(native, key, clock)(c);
                    staples.Set(c);
                });
            Assert.True(server.ConfigAnswer == answer, $"the credential's stapled twin {what}: {server.ConfigAnswer}");
        }
    }

    /// <summary>
    /// A self-signed certificate of exactly <paramref name="octets"/> octets of DER, to fill a chain to a length: an
    /// RSA-2048 key (its PKCS #1 v1.5 signature always 256 octets), a fixed serial, and a private extension whose value
    /// fills the rest - the DER's length the value's plus a constant while every length field keeps its form (three
    /// octets: 65,536 to 2^24 - 1).
    /// </summary>
    /// <param name="octets">The DER's octets (70,000 to 2^24 - 1).</param>
    /// <returns>The certificate's DER.</returns>
    internal static byte[] CertificateOf(int octets)
    {
        using RSA rsa = RSA.Create(2048);
        byte[] Make(int value)
        {
            var request = new CertificateRequest("CN=Validation Filler", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.44363.1000", new byte[value], false));
            using X509Certificate2 c = request.Create(request.SubjectName, X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
                Pki.From, Pki.To, [0x7C, 0x01]);
            return c.RawData;
        }

        int constant = Make(70_000).Length - 70_000;
        byte[] der = Make(octets - constant);
        Assert.Equal(octets, der.Length);
        return der;
    }

    /// <summary>
    /// A staple beside a delegated credential (RFC 9345): init builds the credential's stapled twin (variant 3) after the
    /// stapled one - the leaf's entry carrying delegated_credential, then status_request; the CA's entry none - and sends
    /// it to a client that asks for both, which takes the credential and judges the staple (the end entity alone, hard):
    /// VERIFIED. The leaf's two extensions share its entry's extensions&lt;0..2^16-1&gt;: a staple that fits beside the
    /// credential exactly is taken, one octet more is init's -2.
    /// </summary>
    [Fact]
    public void StaplesBesideADelegatedCredential()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using Cert leaf = World.Ca.IssueLeaf("CN=www.example.com", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth),
            new System.Security.Cryptography.X509Certificates.X509Extension("1.3.6.1.4.1.44363.44", [0x05, 0x00], false),
            Pki.KeyUsage(System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DigitalSignature));
        var credential = new TlsInteropTests.Credential(leaf.Key.ExportPkcs8PrivateKey(), leaf.Der);
        (byte[] dcKey, byte[] spki) = Delegation.Key("p256");
        // valid_time counts from the leaf's notBefore: the credential expires three days after the clock's time
        uint validTime = (uint)(Pki.Now - Pki.From.ToUnixTimeSeconds() + (3 * 86400));
        (long made, byte[] dc) = Delegation.Make(credential, spki, 0x0403, 0x0403, validTime);
        Assert.True(made > 0, $"no credential: {made}");
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        byte[] staple = Response(World.Ca, Single(leaf, World.Ca));
        byte[][] chain = [leaf.Der, World.Ca.Der];
        using var staples = new NativeStaples([staple, null]);
        using var server = new TlsServerHarness(credential.Key, chain, certificateExtra: Extra(chain, staples.Responses, dc.Length),
            configure: c =>
            {
                Delegation.Server(native, key, clock)(c);
                staples.Set(c);
            });
        Assert.Equal(0, server.ConfigAnswer);
        // the four messages in variant order: plain, the credential's, the stapled twin, the credential's stapled twin
        TlsServerConfig config = server.Config;
        nuint plain = config.CertificateLength, withCredential = plain + 4 + (nuint)dc.Length, stapled = (nuint)config.Stapled;
        byte* fourth = config.Certificate + plain + withCredential + plain + stapled;
        byte[] leafEntry =
        [
            .. TlsTestClient.U24(leaf.Der.Length), .. leaf.Der,
            .. TlsTestClient.V16([.. Delegation.Entry(dc), 0, 5, .. TlsTestClient.V16([1, .. TlsTestClient.U24(staple.Length), .. staple])]),
        ];
        byte[] caEntry = [.. TlsTestClient.U24(World.Ca.Der.Length), .. World.Ca.Der, 0, 0];
        byte[] expected = TlsTestClient.Message(11, [0, .. TlsTestClient.U24(leafEntry.Length + caEntry.Length), .. leafEntry, .. caEntry]);
        Assert.Equal(expected, new ReadOnlySpan<byte>(fourth, (int)(withCredential + stapled)).ToArray());

        using TlsClientHarness client = World.Client(trust, clock, "www.example.com",
            flags: TlsEngine.ClientDelegatedCredentials | TlsEngine.StatusRequest, configureMore: c => c->Revocation = EndEntity);
        Outcome(TlsPump.Run(client, server), client, 0, "beside a credential");
        Assert.Equal(staple, client.PeerStaples()[0]);

        // the leaf's entry's bound, shared with the credential
        foreach ((int octets, int answer) in new[] { (65535 - 12 - dc.Length, 0), (65535 - 12 - dc.Length + 1, -2) })
        {
            byte[] big = Padded(octets);
            using var sized = new NativeStaples([big, null]);
            using var s = new TlsServerHarness(credential.Key, chain, certificateExtra: Extra(chain, sized.Responses, dc.Length), configure: c =>
            {
                Delegation.Server(native, key, clock)(c);
                sized.Set(c);
            });
            Assert.True(s.ConfigAnswer == answer, $"{octets} octets beside {dc.Length}: {s.ConfigAnswer}");
        }
    }

    /// <summary>
    /// An end entity whose status nobody asks leaves its staple nobody's question: even a staple saying revoked ends
    /// nothing, and the handshake completes VERIFIED (the path result's -2, where a judged leaf would answer -1 or an
    /// index). Two such end entities: one exempt by noRevAvail (RFC 9608 4: no revocation information is ever
    /// published for it), and one the store trusts as itself (chain.asm's chain of one: a self-signed certificate the
    /// store holds is an anchor, trusted as given - RFC 5280 6.1.1 (d) - so its revocation is the store's to decide,
    /// by removing it) - its own responses, good, revoked or unknown, signed by its own key, all passed over.
    /// </summary>
    [Fact]
    public void LeavesAnUnjudgedLeafsStapleAlone()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using Cert exempt = World.Ca.IssueLeaf("CN=www.example.com", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth),
            new System.Security.Cryptography.X509Certificates.X509Extension("2.5.29.56", [0x05, 0x00], false));
        byte[] revoked = Response(World.Ca, Single(exempt, World.Ca, StatusRevoked, 1));
        byte[][] chain = [exempt.Der, World.Ca.Der];
        using var staples = new NativeStaples([revoked, null]);
        using TlsServerHarness server = World.Server(chain, leaf: exempt, certificateExtra: Extra(chain, staples.Responses), configureMore: staples.Set);
        using TlsClientHarness client = AskingClient(clock, trust);
        Outcome(TlsPump.Run(client, server), client, 0, "an exempt leaf");
        Assert.Equal(revoked, client.PeerStaples()[0]);
        Assert.Equal(-2, client.Verified().Result.Path.Ocsp);

        // trusted as itself: the client's store holds the server's self-signed certificate
        using Cert self = Pki.SelfSigned("CN=www.example.com", [World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth)]);
        using var pinned = new NativeTrust(self.Der);
        foreach ((string what, byte[] response) in new[]
        {
            ("good", Response(self, Single(self, self))),
            ("revoked", Response(self, Single(self, self, StatusRevoked, 1))),
            ("unknown", Response(self, Single(self, self, StatusUnknown))),
        })
        {
            byte[][] alone = [self.Der];
            using var own = new NativeStaples([response]);
            using TlsServerHarness selfServer = World.Server(alone, leaf: self, certificateExtra: Extra(alone, own.Responses), configureMore: own.Set);
            using TlsClientHarness pinning = AskingClient(clock, pinned);
            Outcome(TlsPump.Run(pinning, selfServer), pinning, 0, $"trusted as itself, {what}");
            Assert.Equal(response, pinning.PeerStaples()[0]);
            Assert.True(pinning.Verified().Result.Path.Ocsp == -2, $"trusted as itself, {what}: ocsp {pinning.Verified().Result.Path.Ocsp}");
        }
    }

    /// <summary>The stapled twin of a chain's Certificate message, written here apart from config.asm: the header, the
    /// empty context, the list, each entry its cert_data and, for a certificate with a response, status_request carrying
    /// a CertificateStatus (ocsp, the uint24 length, the response).</summary>
    /// <param name="chain">The chain.</param>
    /// <param name="responses">Its responses (null: none).</param>
    /// <returns>The message.</returns>
    private static byte[] StapledMessage(byte[][] chain, byte[]?[] responses)
    {
        var list = new List<byte>();
        for (int i = 0; i < chain.Length; i++)
        {
            list.AddRange(TlsTestClient.U24(chain[i].Length));
            list.AddRange(chain[i]);
            byte[] extensions = responses[i] is { } r ? [0, 5, .. TlsTestClient.V16([1, .. TlsTestClient.U24(r.Length), .. r])] : [];
            list.AddRange(TlsTestClient.V16(extensions));
        }

        byte[] body = [0, .. TlsTestClient.U24(list.Count), .. list];
        return TlsTestClient.Message(11, body);
    }

    /// <summary>A successful OCSPResponse of exactly so many octets: the CA's good response about the leaf, padded by a
    /// non-critical response extension of an unknown identifier whose value is sized to land on the count.</summary>
    /// <param name="octets">The response's octets.</param>
    /// <returns>Its DER.</returns>
    /// <exception cref="InvalidOperationException">No padding lands on the count (never: each size is reached).</exception>
    private static byte[] Padded(int octets)
    {
        // the response grows an octet an octet of padding while no enclosing length changes form (all two-octet ones
        // here, under 65,536): measured, the padding is moved by the difference, and checked - again and again, since
        // an ECDSA signature's DER is an octet or two longer or shorter from one signing to the next
        byte[] Make(int pad) => OcspFactory.Make(Shape(World.Ca, Single(World.ServerLeaf, World.Ca)) with
        {
            Extensions = [new("1.3.6.1.4.1.99999.7", false, [0x04, 0x83, (byte)(pad >> 16), (byte)(pad >> 8), (byte)pad, .. new byte[pad]])],
        });
        int padding = octets - 2000;
        for (int attempt = 0; attempt < 64; attempt++)
        {
            byte[] response = Make(padding);
            if (response.Length == octets)
            {
                return response;
            }

            padding += octets - response.Length;
        }

        throw new InvalidOperationException($"no padding makes {octets} octets");
    }

    /// <summary>Each entry's stapled response in a whole Certificate message (type 11), null for an entry without one.</summary>
    /// <param name="message">The message.</param>
    /// <returns>One element an entry.</returns>
    private static List<byte[]?> EntryStaples(byte[] message)
    {
        var staples = new List<byte[]?>();
        int at = 4 + 1 + message[4];                         // the header, the context
        int end = at + 3 + ((message[at] << 16) | (message[at + 1] << 8) | message[at + 2]);
        at += 3;
        while (at < end)
        {
            at += 3 + ((message[at] << 16) | (message[at + 1] << 8) | message[at + 2]);
            int extensionsEnd = at + 2 + ((message[at] << 8) | message[at + 1]);
            at += 2;
            byte[]? staple = null;
            while (at < extensionsEnd)
            {
                int type = (message[at] << 8) | message[at + 1], n = (message[at + 2] << 8) | message[at + 3];
                if (type == 5)
                {
                    staple = message[(at + 4 + 4)..(at + 4 + n)];
                }

                at += 4 + n;
            }

            staples.Add(staple);
        }

        return staples;
    }

    /// <summary>An extension's data in the ClientHello a client's first output carries (a record, then the handshake
    /// message), or null when it has none of that type.</summary>
    /// <param name="output">The client's first output.</param>
    /// <param name="type">The extension's type.</param>
    /// <returns>Its data, or null.</returns>
    internal static byte[]? HelloExtension(byte[] output, int type)
    {
        int at = 5 + 4 + 2 + 32;                             // the record's header, the message's, version, random
        at += 1 + output[at];                                // legacy_session_id
        at += 2 + ((output[at] << 8) | output[at + 1]);       // cipher_suites
        at += 1 + output[at];                                // legacy_compression_methods
        int end = at + 2 + ((output[at] << 8) | output[at + 1]);
        at += 2;
        while (at < end)
        {
            int t = (output[at] << 8) | output[at + 1], n = (output[at + 2] << 8) | output[at + 3];
            if (t == type)
            {
                return output[(at + 4)..(at + 4 + n)];
            }

            at += 4 + n;
        }

        return null;
    }
}

/// <summary>
/// (M3 7c) A configuration's staples in native memory - one OCSPResponse a chain certificate, null for one with none: the
/// ocsp and ocsp_lengths arrays init reads (and copies: they need outlive only the init).
/// </summary>
internal sealed unsafe class NativeStaples : IDisposable
{
    /// <summary>The responses' copies (null for none).</summary>
    private readonly byte*[] copies;

    /// <summary>Copies the responses.</summary>
    /// <param name="responses">One a chain certificate, the leaf's first; null for one without.</param>
    public NativeStaples(IReadOnlyList<byte[]?> responses)
    {
        Responses = responses;
        copies = new byte*[responses.Count];
        Pointers = (byte**)NativeMemory.AllocZeroed((nuint)Math.Max(1, responses.Count), (nuint)sizeof(byte*));
        Lengths = (nuint*)NativeMemory.AllocZeroed((nuint)Math.Max(1, responses.Count), (nuint)sizeof(nuint));
        for (int i = 0; i < responses.Count; i++)
        {
            if (responses[i] is not { } response)
            {
                continue;
            }

            copies[i] = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, response.Length));
            response.CopyTo(new Span<byte>(copies[i], response.Length));
            Pointers[i] = copies[i];
            Lengths[i] = (nuint)response.Length;
        }
    }

    /// <summary>The responses as given.</summary>
    public IReadOnlyList<byte[]?> Responses { get; }

    /// <summary>The configuration's ocsp: the pointers (null entries for none).</summary>
    public byte** Pointers { get; }

    /// <summary>The configuration's ocsp_lengths.</summary>
    public nuint* Lengths { get; }

    /// <summary>Sets a server configuration's two fields to these staples.</summary>
    /// <param name="c">The configuration.</param>
    public void Set(TlsServerConfig* c)
    {
        c->Ocsp = Pointers;
        c->OcspLengths = Lengths;
    }

    /// <summary>Sets a client configuration's two fields to these staples.</summary>
    /// <param name="c">The configuration.</param>
    public void Set(TlsClientConfig* c)
    {
        c->Ocsp = Pointers;
        c->OcspLengths = Lengths;
    }

    /// <summary>Frees the copies and the arrays.</summary>
    public void Dispose()
    {
        foreach (byte* copy in copies)
        {
            NativeMemory.Free(copy);
        }

        NativeMemory.Free(Pointers);
        NativeMemory.Free(Lengths);
    }
}

/// <summary>(M3 7c) Reads what a peer stapled, from the certificate_list a connection keeps.</summary>
internal static unsafe class TlsStaples
{
    /// <summary>
    /// Each entry's OCSPResponse: its status_request's CertificateStatus past status_type and the uint24 length (the
    /// shape xc_status checked), null for an entry without one - walked by the library's own entry reader
    /// (httpasm_tls13_certificate_entry) over httpasm_tls13_peer_certificates' list.
    /// </summary>
    /// <param name="connection">The connection.</param>
    /// <returns>One element an entry, the leaf's first; empty before the peer's Certificate.</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk.</exception>
    public static List<byte[]?> Read(TlsConnection* connection)
    {
        byte* list;
        nuint length;
        var staples = new List<byte[]?>();
        if (Native.Tls13PeerCertificates(connection, &list, &length) <= 0)
        {
            return staples;
        }

        nuint at = 0;
        while (at < length)
        {
            byte* cert;
            nuint n;
            TlsExtensions extensions;
            long next = Native.Tls13CertificateEntry(list, length, at, &cert, &n, &extensions);
            if (next <= (long)at)
            {
                throw new InvalidDataException($"the kept list does not walk at {at}: {next}");
            }

            const int statusRequest = 2;   // HTTPASM_TLS_EXT_STATUS_REQUEST's index
            if ((extensions.Present & (1ul << statusRequest)) == 0)
            {
                staples.Add(null);
            }
            else
            {
                byte* data = (byte*)extensions.Data[statusRequest];
                int octets = extensions.Length[statusRequest];
                staples.Add(new ReadOnlySpan<byte>(data + 4, octets - 4).ToArray());
            }

            at = (nuint)next;
        }

        return staples;
    }
}
