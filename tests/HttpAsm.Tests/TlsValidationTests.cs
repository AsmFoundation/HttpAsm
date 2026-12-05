using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The engines validating the peer's chain (M3 step 6f, tls/verify.asm): a configuration with a
/// trust store makes the client judge the server's certificate_list - a path to an anchor under
/// serverAuth at the clock's time, its end entity the connection's reference identity (the
/// options' identity, else the server_name) - and the server judge a client's under clientAuth;
/// each failure ends the handshake with its reason's alert (RFC 9846 6.2), which the peer sees as
/// the peer's; sessions and tickets carry the validation over to a resumption, and only so; the
/// configurations' and the options' fields are refused when they are apart. Both engines run in
/// this process (<see cref="TlsPump"/>) over <see cref="ValidationPki"/>'s certificates.
/// </summary>
public sealed unsafe class TlsValidationTests
{
    /// <summary>bad_certificate (RFC 9846 6.2).</summary>
    private const uint BadCertificate = 42;

    /// <summary>unsupported_certificate.</summary>
    private const uint UnsupportedCertificate = 43;

    /// <summary>certificate_expired.</summary>
    private const uint CertificateExpired = 45;

    /// <summary>certificate_unknown.</summary>
    private const uint CertificateUnknown = 46;

    /// <summary>unknown_ca.</summary>
    private const uint UnknownCa = 48;

    /// <summary>internal_error.</summary>
    private const uint InternalError = 80;

    /// <summary>The PKI every test here shares (made once: keys are slow to make).</summary>
    private static readonly ValidationPki World = new();

    // ---- the client validating the server's chain --------------------------------------------------------

    /// <summary>
    /// A client with a trust store validates the server's chain and holds it to its server_name:
    /// the handshake completes, CONNECTED's flags carry VERIFIED, and httpasm_tls13_peer_verified
    /// answers 1 with the path built - the received indices [0, 1] from the end entity up, the
    /// anchor the store's root, one validation - while the server, which asked for no
    /// certificate, reports nothing validated (0, its result zeroed). A NULL result is allowed.
    /// Without a store the same handshake completes with no VERIFIED flag and an answer of 0.
    /// </summary>
    [Fact]
    [Requirement("RFC9525-6.6-1", "RFC9110-4.3.4-1", "RFC9525-6.2-4#1")]
    public void ValidatesTheServersChainForItsName()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using (TlsServerHarness server = World.Server(World.ServerChain))
        using (TlsClientHarness client = World.Client(trust, clock, serverName: "www.example.com"))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
            Assert.Equal(0u, seen.ServerConnected);
            (int answer, ChainResult result) = client.Verified();
            Assert.Equal(1, answer);
            Assert.Equal(0, result.Path.Error);
            Assert.Equal(2u, result.Length);
            Assert.Equal([0u, 1u], new ReadOnlySpan<uint>(result.Order, 2).ToArray());
            Assert.True(result.Anchor != null);
            Assert.Equal(1u, result.Validations);
            Assert.Equal(1, client.VerifiedAlone());
            (answer, result) = server.Verified();
            Assert.Equal(0, answer);
            Assert.Equal(default, result);
        }

        using (TlsServerHarness server = World.Server(World.ServerChain))
        using (TlsClientHarness client = World.Client(null, clock, serverName: "www.example.com"))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ClientConnected);
            Assert.Equal(0, client.Verified().Answer);
        }
    }

    /// <summary>
    /// Each reason a server's chain fails ends the handshake at the server's Certificate with its
    /// alert (RFC 9846 6.2; tls/verify.asm's table): no path to the store's anchors - unknown_ca;
    /// a certificate outside its validity at the clock's time, either side of it -
    /// certificate_expired; an end entity naming another host or address - bad_certificate (RFC
    /// 9525 6.6); an extKeyUsage without serverAuth, an unknown critical extension, a keyUsage
    /// without digitalSignature (RFC 9846 4.5.1.2) - unsupported_certificate; an issuer that is no CA, a signature that does not verify -
    /// bad_certificate; a leaf signed under md5WithRSAEncryption or ecdsa-with-SHA1 -
    /// bad_certificate, as RFC 9846 4.5.1.3-4 names for MD5 (MUST) and SHA-1 (RECOMMENDED); a list
    /// longer than chain_max - certificate_unknown. And (6g) the name is judged first, before any
    /// path is searched, as OpenSSL's verify_chain and Go's Verify judge it: a chain for another
    /// name under no anchor of the store is bad_certificate, not unknown_ca, and an end entity whose
    /// extensions do not read is bad_certificate before the search reads it. The server sees the same alert
    /// as the peer's, the client's validation answers 0, and nothing of the connection's goes on.
    /// </summary>
    /// <param name="reason">The case (the switch below makes it).</param>
    /// <param name="alert">The alert it ends with.</param>
    [Theory]
    [InlineData("untrusted", UnknownCa)]
    [InlineData("expired", CertificateExpired)]
    [InlineData("not yet valid", CertificateExpired)]
    [InlineData("another name", BadCertificate)]
    [InlineData("another address", BadCertificate)]
    [InlineData("client purpose", UnsupportedCertificate)]
    [InlineData("unknown critical", UnsupportedCertificate)]
    [InlineData("key usage", UnsupportedCertificate)]
    [InlineData("issuer not a CA", BadCertificate)]
    [InlineData("signature", BadCertificate)]
    [InlineData("md5", BadCertificate)]
    [InlineData("sha1", BadCertificate)]
    [InlineData("longer than chain_max", CertificateUnknown)]
    [InlineData("untrusted, another name", BadCertificate)]
    [InlineData("extensions that do not read", BadCertificate)]
    [Requirement("RFC9846-4.5.1.3-4#1", "RFC9846-4.5.1.3-4#2", "RFC9525-6.6-3#1", "RFC9846-4.5.1.2-2.2.1#2",
        "RFC5280-4.2.1.12-p9#1", "RFC5280-4.2.1.12-p9#2", "RFC5280-4.2.1.12-p9#3", "RFC9525-6.6-2")]
    public void EndsTheHandshakeWithEachReasonsAlert(string reason, uint alert)
    {
        Platform.RequireLinuxX64();
        ulong now = reason switch
        {
            "expired" => World.Now + ((ulong)TimeSpan.FromDays(400).TotalMilliseconds),
            "not yet valid" => (ulong)Pki.From.ToUnixTimeMilliseconds() - (ulong)TimeSpan.FromDays(1).TotalMilliseconds,
            _ => World.Now,
        };
        using var clock = new TlsClock(now);
        using var trust = new NativeTrust(reason is "untrusted" or "untrusted, another name" ? World.OtherRoot.Der : World.Root.Der);
        using var other = reason switch
        {
            "client purpose" => World.Ca.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ClientAuth)),
            "unknown critical" => World.Ca.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth), Pki.Unknown(true)),
            "key usage" => World.Ca.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth),
                Pki.KeyUsage(System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyAgreement)),
            "issuer not a CA" => World.NotCa.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth)),
            // a subjectAltName whose GeneralName is a primitive [0] (an otherName is constructed):
            // the certificate reads - the engine's entry check (ha_tls_peer_leaf) passes it - and
            // its extensions do not, which the name check meets first
            "extensions that do not read" => World.Ca.IssueLeaf("CN=leaf",
                new System.Security.Cryptography.X509Certificates.X509Extension(new Oid("2.5.29.17"), [0x30, 0x05, 0x80, 0x03, 0x61, 0x62, 0x63], false),
                Pki.ExtendedKeyUsage(ValidationPki.ServerAuth)),
            _ => null,
        };
        byte[][] chain = other is null ? World.ServerChain : [other.Der, reason == "issuer not a CA" ? World.NotCa.Der : World.Ca.Der];
        if (reason == "signature")
        {
            byte[] leaf = (byte[])chain[0].Clone();
            leaf[^1] ^= 0x01;                       // the signature's last octet: the certificate still reads
            chain = [leaf, chain[1]];
        }
        else if (reason is "md5" or "sha1")
        {
            // the leaf's signature under md5WithRSAEncryption (NULL parameters) or ecdsa-with-SHA1
            // (none): refused before any arithmetic, whatever the octets
            byte[] algorithm = reason == "md5"
                ? [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04, 0x05, 0x00]
                : [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
            chain = [Pki.WithAlgorithm(chain[0], algorithm), chain[1]];
        }

        using (TlsServerHarness server = World.Server(chain, other))
        using (TlsClientHarness client = World.Client(trust, clock,
            serverName: reason is "another name" or "untrusted, another name" ? "other.example.com" : "www.example.com",
            identity: reason == "another address" ? "192.0.2.9" : null, chainMax: reason == "longer than chain_max" ? 1u : 0u))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Null(seen.ClientConnected);
            Assert.Equal(alert, seen.ClientAlert);
            Assert.Equal(alert, seen.ServerAlert);
            Assert.Equal(TlsEngine.EventPeer, seen.Server.First(r => r.Event.Kind == TlsEngine.EventFailed).Event.Flags);
            Assert.Equal(0, client.Verified().Answer);
        }
    }

    /// <summary>
    /// Each rule of RFC 5280 6.1 a CA above the server breaks ends the handshake with its alert, as
    /// tls/verify.asm's table maps the path's error: a pathLenConstraint of 0 above a second CA
    /// (PATH_LENGTH), a CA whose keyUsage lacks keyCertSign (KEY_USAGE), an end entity outside a
    /// CA's permitted dNSNames (NAME) - bad_certificate; a registeredID under a registeredID
    /// constraint, a form the library cannot compare (NAME_FORM) - unsupported_certificate; a path
    /// of 34 certificates, past HTTPASM_PATH_MAX's 32, cut by the search (LENGTH: no path within
    /// the bound) - unknown_ca. The server sees each as the peer's alert.
    /// </summary>
    /// <param name="rule">The case (the switch below makes its chain).</param>
    /// <param name="alert">The alert it ends with.</param>
    [Theory]
    [InlineData("path length", BadCertificate)]
    [InlineData("issuing key usage", BadCertificate)]
    [InlineData("name constraints", BadCertificate)]
    [InlineData("name form", UnsupportedCertificate)]
    [InlineData("past 32 certificates", UnknownCa)]
    public void EndsTheHandshakeForEachRuleOfThePath(string rule, uint alert)
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        var made = new List<Cert>();
        try
        {
            Cert Keep(Cert c)
            {
                made.Add(c);
                return c;
            }

            var serverAuth = Pki.ExtendedKeyUsage(ValidationPki.ServerAuth);
            List<Cert> cas = [];
            switch (rule)
            {
                case "path length":
                    cas.Add(Keep(World.Root.Issue("CN=CA 1", Pki.CaExtensions(0))));
                    cas.Add(Keep(cas[0].IssueCa("CN=CA 2")));
                    break;
                case "issuing key usage":
                    cas.Add(Keep(World.Root.Issue("CN=CA", [Pki.BasicConstraints(true),
                        Pki.KeyUsage(System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DigitalSignature)])));
                    break;
                case "name constraints":
                    cas.Add(Keep(World.Root.IssueCa("CN=CA", Pki.NameConstraints([Gn.Dns("example.org")]))));
                    break;
                case "name form":
                    cas.Add(Keep(World.Root.IssueCa("CN=CA", Pki.NameConstraints([Gn.Registered("1.2.3.4")]))));
                    break;
                default:                                                // past 32: 33 CAs under the root
                    cas.Add(Keep(World.Root.IssueCa("CN=CA 1")));
                    for (int i = 2; i <= 33; i++)
                    {
                        cas.Add(Keep(cas[^1].IssueCa($"CN=CA {i}")));
                    }

                    break;
            }

            var names = rule == "name form"
                ? Pki.SubjectAltName(Gn.Dns("www.example.com"), Gn.Registered("1.2.3.5"))
                : World.Names;
            Cert leaf = Keep(cas[^1].IssueLeaf("CN=leaf", names, serverAuth));
            byte[][] chain = [leaf.Der, .. Enumerable.Reverse(cas).Select(c => c.Der)];
            using TlsServerHarness server = World.Server(chain, leaf);
            using TlsClientHarness client = World.Client(trust, clock, "www.example.com", chainMax: rule == "past 32 certificates" ? 64u : 0u);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(alert, seen.ClientAlert);
            Assert.Equal(alert, seen.ServerAlert);
        }
        finally
        {
            foreach (Cert c in made)
            {
                c.Dispose();
            }
        }
    }

    /// <summary>
    /// A path is valid whatever algorithms sign its keys (RFC 9846 4.5.1.3-6: a key for one
    /// signature algorithm may be signed using another): a P-384 root signing the P-256 CA under
    /// ecdsa-with-SHA256 - no TLS 1.3 scheme - validates, and the server's CertificateVerify under
    /// its P-256 key is verified as ever.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.3-6")]
    public void TakesKeysSignedUnderOtherAlgorithms()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using Cert root = Pki.RootOn(ECCurve.NamedCurves.nistP384, "CN=P-384 Root");
        using Cert ca = root.IssueCa("CN=P-256 CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth));
        using var trust = new NativeTrust(root.Der);
        using TlsServerHarness server = World.Server([leaf.Der, ca.Der], leaf);
        using TlsClientHarness client = World.Client(trust, clock, "www.example.com");
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
    }

    /// <summary>
    /// The reference identity is the options' identity when given - an IPv4 address, an IPv6
    /// address bare or in brackets (no server_name: RFC 6066 3 sends none for an address), a name
    /// in any case or absolute, a name under the leaf's wildcard - and the end entity is held to it
    /// rather than to the server_name sent: an identity naming another service fails even beside
    /// the right server_name, and the right identity passes beside another server_name. Names
    /// the leaf does not hold - its wildcard's apex, two labels below it, another address - end
    /// the handshake with bad_certificate.
    /// </summary>
    /// <param name="identity">The options' identity.</param>
    /// <param name="serverName">The options' server_name, or null.</param>
    /// <param name="alert">0 for a validated connection, else the client's alert.</param>
    [Theory]
    [InlineData("192.0.2.1", null, 0u)]
    [InlineData("[2001:db8::1]", null, 0u)]
    [InlineData("2001:DB8:0:0:0:0:0:1", null, 0u)]
    [InlineData("WWW.Example.COM.", null, 0u)]
    [InlineData("x.api.example.com", null, 0u)]
    [InlineData("www.example.com", "other.example.com", 0u)]
    [InlineData("api.example.com", null, BadCertificate)]
    [InlineData("a.b.api.example.com", null, BadCertificate)]
    [InlineData("192.0.2.2", null, BadCertificate)]
    [InlineData("other.example.com", "www.example.com", BadCertificate)]
    [Requirement("RFC9525-6.1.1-1#1", "RFC9525-6.2-3.2", "RFC9110-4.3.4-2#2", "RFC5280-6.2-p2#3", "RFC9525-6.1.1-1#2",
        "RFC9525-6.1.1-7")]
    public void HoldsTheServerToTheReferenceIdentity(string identity, string? serverName, uint alert)
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using TlsServerHarness server = World.Server(World.ServerChain);
        using TlsClientHarness client = World.Client(trust, clock, serverName: serverName, identity: identity);
        Assert.Equal(0, client.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        if (alert == 0)
        {
            Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
            Assert.Equal(1, client.Verified().Answer);
        }
        else
        {
            Assert.Equal(alert, seen.ClientAlert);
            Assert.Equal(alert, seen.ServerAlert);
        }
    }

    /// <summary>
    /// client_init refuses options that leave a validating connection without a reference identity
    /// (-3, nothing written: no draw, nothing queued): a store and no options, or options with
    /// neither an identity nor a server_name; an identity that is no reference identity (an
    /// underscore, a U-label, an all-digit last label, a bracketed IPv4 address, 256 octets), a
    /// pointer without octets or octets without a pointer; a server_name the hello could carry
    /// (ha_tls_host_name_check takes underscores) that no certificate may name; and an identity
    /// on a configuration without a store - nothing would hold the server to it. A configuration
    /// edited after init past what its memory holds - a chain_max past HTTPASM_CHAIN_MAX, or a
    /// store set where init sized no room - is refused with -1.
    /// </summary>
    [Fact]
    [Requirement("RFC9525-6.6-3#3")]
    public void RefusesOptionsThatNameNoReference()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);

        int Answer(NativeTrust? store, string? serverName, string? identity, ClientOptionsSetter? edit = null, ClientConfigSetter? beforeStart = null,
            bool noOptions = false)
        {
            using TlsClientHarness client = World.Client(store, clock, serverName, identity, edit: edit, beforeStart: beforeStart, noOptions: noOptions);
            if (client.InitAnswer != 0)
            {
                Assert.Equal(0, client.Queued);
                Assert.Empty(client.Random.Lengths);
            }

            return client.InitAnswer;
        }

        Assert.Equal(-3, Answer(trust, null, null, noOptions: true));
        Assert.Equal(-3, Answer(trust, null, null, edit: o => { }));
        Assert.Equal(-3, Answer(trust, null, "a_b.example.com"));
        Assert.Equal(-3, Answer(trust, null, "bücher.example"));
        Assert.Equal(-3, Answer(trust, null, "8.8.8.8."));
        Assert.Equal(-3, Answer(trust, null, "[192.0.2.1]"));
        Assert.Equal(-3, Answer(trust, null, new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 64)));
        Assert.Equal(-3, Answer(trust, "www.example.com", "www.example.com", edit: o => o->IdentityLength = 0));
        Assert.Equal(-3, Answer(trust, "www.example.com", null, edit: o => o->IdentityLength = 3));
        Assert.Equal(-3, Answer(trust, "a_b.example.com", null));
        Assert.Equal(-3, Answer(null, "www.example.com", "www.example.com"));
        Assert.Equal(0, Answer(null, "a_b.example.com", null));                                 // no store: the name is only sent
        Assert.Equal(0, Answer(trust, "a_b.example.com", "www.example.com"));                   // the identity is the reference
        Assert.Equal(0, Answer(trust, null, new string('a', 63) + "." + new string('b', 63) + "." + new string('c', 63) + "." + new string('d', 61)));
        Assert.Equal(-1, Answer(trust, "www.example.com", null, beforeStart: c => c->ChainMax = 65));
        Assert.Equal(-1, Answer(null, "www.example.com", null, beforeStart: c => c->Trust = trust.Store));
    }

    /// <summary>
    /// A configuration's validation fields are refused when they are apart (init's -1, either
    /// role): a store without a clock; a server's store without client authentication's flags;
    /// chain_max past HTTPASM_CHAIN_MAX; a verify_flags bit outside the five a configuration
    /// takes (httpasm_path_options' four and M3 6g's STRICT: DEPTH, 32, asks a field no
    /// configuration has, and 64 is no flag); policies that are not OBJECT IDENTIFIERs, a pointer
    /// without octets, octets without a pointer; and any of those fields without a store.
    /// Accepted, the memory grows by the room exactly - 464 + 32 n + httpasm_chain_work(n)
    /// rounded to 64, for n the bound (16 by default, 1, 64) - every flag it takes together is
    /// taken, and a server with _POST alone takes a store.
    /// </summary>
    [Fact]
    public void RefusesValidationFieldsApart()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var oid = new NativeOctets([0x06, 0x03, 0x2A, 0x03, 0x04]);         // 1.2.3.4
        using var integer = new NativeOctets([0x02, 0x01, 0x05]);
        ulong plain;
        using (TlsClientHarness client = World.Client(null, clock, "www.example.com"))
        {
            plain = client.Config.Memory;
        }

        int Client(ClientConfigSetter edit)
        {
            using TlsClientHarness client = World.Client(null, clock, "www.example.com", configureMore: edit);
            return client.ConfigAnswer;
        }

        Assert.Equal(-1, Client(c => { c->Trust = trust.Store; c->Time = null; }));
        Assert.Equal(-1, Client(c => { c->Trust = trust.Store; c->ChainMax = 65; }));
        Assert.Equal(-1, Client(c => { c->Trust = trust.Store; c->VerifyFlags = 32; }));
        Assert.Equal(-1, Client(c => { c->Trust = trust.Store; c->VerifyFlags = 64; }));
        Assert.Equal(-1, Client(c => { c->Trust = trust.Store; c->Policies = oid.Pointer; }));
        Assert.Equal(-1, Client(c => { c->Trust = trust.Store; c->PoliciesLength = 5; }));
        Assert.Equal(-1, Client(c => { c->Trust = trust.Store; c->Policies = integer.Pointer; c->PoliciesLength = 3; }));
        Assert.Equal(-1, Client(c => c->ChainMax = 4));
        Assert.Equal(-1, Client(c => c->VerifyFlags = 1));
        Assert.Equal(-1, Client(c => { c->Policies = oid.Pointer; c->PoliciesLength = 5; }));
        foreach ((uint bound, int n) in new[] { (0u, 16), (1u, 1), (64u, 64) })
        {
            using TlsClientHarness client = World.Client(trust, clock, "www.example.com", chainMax: bound);
            Assert.Equal(0, client.ConfigAnswer);
            Assert.Equal(plain + Room(n), client.Config.Memory);
        }

        using (TlsClientHarness client = World.Client(trust, clock, "www.example.com",
            configureMore: c => { c->VerifyFlags = 31; c->Policies = oid.Pointer; c->PoliciesLength = 5; }))
        {
            Assert.Equal(0, client.ConfigAnswer);
        }

        int Server(uint flags, ConfigSetter edit)
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: flags, configureMore: edit);
            return server.ConfigAnswer;
        }

        Assert.Equal(-1, Server(0, c => { c->Trust = trust.Store; c->Time = &TlsClock.Read; c->TimeContext = clock.Cell; }));
        Assert.Equal(-1, Server(TlsEngine.ClientAuthRequire, c => c->Trust = trust.Store));
        Assert.Equal(-1, Server(TlsEngine.ClientAuthRequire, c => c->ChainMax = 2));
        Assert.Equal(0, Server(TlsEngine.ClientAuthPost, c => { c->Trust = trust.Store; c->Time = &TlsClock.Read; c->TimeContext = clock.Cell; }));
        ulong before;
        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequest))
        {
            before = server.Config.Memory;
        }

        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequest, trust: trust, clock: clock))
        {
            Assert.Equal(0, server.ConfigAnswer);
            Assert.Equal(before + Room(TlsEngine.ChainDefault), server.Config.Memory);
        }

        // edited after init past what a connection's memory may hold: server_init refuses it (the
        // harness throws when the connection does not start)
        Assert.Throws<InvalidOperationException>(() => World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequest, trust: trust,
            clock: clock, beforeStart: c => c->ChainMax = 65));
    }

    // ---- resumption ------------------------------------------------------------------------------------------

    /// <summary>
    /// A validating client's sessions carry the validation: the flag HTTPASM_TLS_TICKET_VERIFIED and
    /// the reference identity's hash, SHA-256 of its kind (1, a name) and its canonical octets
    /// (lowered, the absolute name's dot left out). Resumed by a validating client for the same
    /// identity, the handshake reports RESUMED and VERIFIED and peer_verified answers 2 (no path:
    /// the result zeroed). A validating client refuses (-2, nothing written) a session no engine
    /// validated, the validated one with its flag cleared though its identity's hash still
    /// matches, and the validated one offered for another reference identity under the same
    /// server_name; a client without a store resumes it as any session, still reporting the
    /// validation behind it.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-5#1")]
    public void ResumesOnlySessionsItValidated()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.Client.Now = World.Now;
        world.Server.Now = World.Now;
        using var trust = new NativeTrust(World.Root.Der);
        byte[] validated, plain;
        using (TlsServerHarness server = World.Server(World.ServerChain, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(trust, world.Client, "www.example.com", identity: "WWW.example.com.", configureMore: world.ClientSettings()))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
            validated = client.Sessions[0];
        }

        using (TlsServerHarness server = World.Server(World.ServerChain, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(null, world.Client, "www.example.com", configureMore: world.ClientSettings()))
        {
            TlsPump.Run(client, server);
            plain = client.Sessions[0];
        }

        Assert.Equal(TlsEngine.TicketVerified, validated[TlsSession.Flags] & TlsEngine.TicketVerified);
        Assert.Equal(SHA256.HashData([1, .. "www.example.com"u8]), validated[TlsSession.Identity..(TlsSession.Identity + 32)]);
        Assert.Equal(0, plain[TlsSession.Flags] & TlsEngine.TicketVerified);
        Assert.Equal(new byte[32], plain[TlsSession.Identity..(TlsSession.Identity + 32)]);

        using (TlsServerHarness server = World.Server(World.ServerChain, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(trust, world.Client, "www.example.com", configureMore: world.ClientSettings(), session: validated))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, seen.ClientConnected);
            (int answer, ChainResult result) = client.Verified();
            Assert.Equal(2, answer);
            Assert.Equal(default, result);
        }

        using (TlsClientHarness client = World.Client(trust, world.Client, "www.example.com", configureMore: world.ClientSettings(), session: plain))
        {
            Assert.Equal(-2, client.InitAnswer);
            Assert.Empty(client.Random.Lengths);
        }

        // the validated session with its flag cleared and its hash kept (a session is the
        // caller's octets, kept wherever the caller keeps them): the flag, not the hash alone,
        // says an engine validated the chain behind it - refused though the hash matches
        byte[] cleared = [.. validated];
        cleared[TlsSession.Flags] &= unchecked((byte)~TlsEngine.TicketVerified);
        using (TlsClientHarness client = World.Client(trust, world.Client, "www.example.com", configureMore: world.ClientSettings(), session: cleared))
        {
            Assert.Equal(-2, client.InitAnswer);
            Assert.Empty(client.Random.Lengths);
        }

        using (TlsClientHarness client = World.Client(trust, world.Client, "www.example.com", identity: "192.0.2.1",
            configureMore: world.ClientSettings(), session: validated))
        {
            Assert.Equal(-2, client.InitAnswer);
        }

        using (TlsServerHarness server = World.Server(World.ServerChain, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(null, world.Client, "www.example.com", configureMore: world.ClientSettings(), session: validated))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, seen.ClientConnected);
            Assert.Equal(2, client.Verified().Answer);
        }
    }

    // ---- the server validating a client's chain ----------------------------------------------------------------

    /// <summary>
    /// A server with a store and client authentication validates the client's chain under
    /// clientAuth: a valid one completes the handshake with VERIFIED on the server's side (the path
    /// [0, 1] to the root) and none on the client's (no store there); a chain of another root ends
    /// it with unknown_ca, a leaf whose extKeyUsage holds serverAuth alone with
    /// unsupported_certificate - each the client's to see. A client that declines under _REQUEST is
    /// not validated: the server connects without VERIFIED and answers 0.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.3-3#2")]
    public void ValidatesClientChains()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock))
        using (TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventVerified, seen.ServerConnected);
            Assert.Equal(0u, seen.ClientConnected);
            (int answer, ChainResult result) = server.Verified();
            Assert.Equal(1, answer);
            Assert.Equal([0u, 1u], new ReadOnlySpan<uint>(result.Order, (int)result.Length).ToArray());
        }

        using var foreign = World.OtherRoot.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ClientAuth));
        using var serverOnly = World.Ca.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ServerAuth));
        foreach ((Cert leaf, byte[][] chain, uint alert) in new[]
        {
            (foreign, new[] { foreign.Der }, UnknownCa),
            (serverOnly, new[] { serverOnly.Der, World.Ca.Der }, UnsupportedCertificate),
        })
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock);
            using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: leaf, chain: chain);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(alert, seen.ServerAlert);
            Assert.Equal(alert, seen.ClientAlert);
            Assert.Equal(0, server.Verified().Answer);
        }

        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequest, trust: trust, clock: clock))
        using (TlsClientHarness client = World.Client(null, clock, "www.example.com"))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(0u, seen.ServerConnected);
            Assert.Equal(0, server.Verified().Answer);
        }
    }

    /// <summary>
    /// A validating server's tickets carry the client's validation, and it takes a ticket with a
    /// client certificate behind it only so: resumed with its own ticket, the handshake reports
    /// RESUMED and VERIFIED and peer_verified answers 2; a ticket a server without a store issued
    /// under the same keys - a certificate nobody judged behind it - is passed over (a full
    /// handshake, the client's chain validated anew: 1). A ticket with no certificate behind it
    /// (the client declined a _REQUEST) is taken under _REQUEST: RESUMED, nothing validated (0).
    /// </summary>
    [Fact]
    public void ResumesClientTicketsOnlyWhenValidated()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.Client.Now = World.Now;
        world.Server.Now = World.Now;
        using var trust = new NativeTrust(World.Root.Der);

        byte[] Session(NativeTrust? store)
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: store, configureMore: world.ServerSettings());
            using TlsClientHarness client = World.Client(null, world.Client, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain,
                configureMore: world.ClientSettings());
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(store is null ? 0u : TlsEngine.EventVerified, seen.ServerConnected);
            return client.Sessions[0];
        }

        byte[] validated = Session(trust), unjudged = Session(null);

        // a ticket with no certificate behind it (the client declined a _REQUEST) is taken by a
        // validating server that does not require one: nothing was left unjudged
        byte[] declined;
        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequest, trust: trust, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(null, world.Client, "www.example.com", configureMore: world.ClientSettings()))
        {
            Assert.Equal(0u, TlsPump.Run(client, server).ServerConnected);
            declined = client.Sessions[0];
        }

        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequest, trust: trust, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(null, world.Client, "www.example.com", configureMore: world.ClientSettings(), session: declined))
        {
            Assert.Equal(TlsEngine.EventResumed, TlsPump.Run(client, server).ServerConnected);
            Assert.Equal(0, server.Verified().Answer);
        }
        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(null, world.Client, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain,
            configureMore: world.ClientSettings(), session: validated))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, seen.ServerConnected);
            Assert.Equal(2, server.Verified().Answer);
        }

        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = World.Client(null, world.Client, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain,
            configureMore: world.ClientSettings(), session: unjudged))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(TlsEngine.EventVerified, seen.ServerConnected);
            Assert.Equal(1, server.Verified().Answer);
        }
    }

    /// <summary>
    /// A post-handshake answer is validated as the handshake's would be (_POST and a store): a
    /// valid chain ends the exchange with AUTHENTICATED carrying VERIFIED and peer_verified 1; a
    /// declined answer (an empty Certificate) with AUTHENTICATED alone, the verdict cleared to 0;
    /// a chain of another root ends the connection with unknown_ca.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.2-1#1")]
    public void ValidatesPostHandshakeAnswers()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var foreign = World.OtherRoot.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ClientAuth));
        using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthPost, trust: trust, clock: clock);
        using var client = new TlsTestClient();
        client.Extra.Add((49, []));                                         // post_handshake_auth
        TlsServerRulesTests.Complete(server, client);

        TlsServerHarness.Received Answer(byte[][] chain, Cert? key)
        {
            client.ClientChain = [.. chain];
            client.ClientKey = key is null ? default : TlsTestClient.ClientSigner("p256", key.Key.ExportPkcs8PrivateKey());
            Assert.Equal(0, server.RequestCertificate());
            client.Take(server.TakeOutput());
            return server.ReceiveAll(client.PostAnswer()).Last();
        }

        TlsServerHarness.Received r = Answer(World.ClientChain, World.ClientLeaf);
        Assert.Equal((TlsEngine.EventAuthenticated, TlsEngine.EventVerified), (r.Event.Kind, r.Event.Flags));
        Assert.Equal(1, server.Verified().Answer);
        r = Answer([], null);
        Assert.Equal((TlsEngine.EventAuthenticated, 0u), (r.Event.Kind, r.Event.Flags));
        Assert.Equal(0, server.Verified().Answer);
        r = Answer([foreign.Der], foreign);
        Assert.Equal((TlsEngine.EventFailed, UnknownCa), (r.Event.Kind, r.Event.Alert));
    }

    /// <summary>
    /// The configuration's verify_flags and policies reach the validation: with
    /// initial-explicit-policy and the user set {1.2.3.4}, a chain whose CA and end entity assert
    /// 1.2.3.4 is valid, and the chain without policies fails - bad_certificate (POLICY); with the
    /// user set {1.2.3.5}, the chain asserting 1.2.3.4 alone fails as well (the set is held, not
    /// any-policy).
    /// </summary>
    [Fact]
    public void HoldsTheChainToTheConfiguredPolicy()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var policy = new NativeOctets([0x06, 0x03, 0x2A, 0x03, 0x04]);
        using var ca = World.Root.IssueCa("CN=Policy CA", Pki.Policies("1.2.3.4"));
        using var leaf = ca.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth), Pki.Policies("1.2.3.4"));
        using var otherPolicy = new NativeOctets([0x06, 0x03, 0x2A, 0x03, 0x05]);                // 1.2.3.5
        (Cert? Key, byte[][] Chain, uint? Alert, NativeOctets Set)[] cases =
        [
            (leaf, [leaf.Der, ca.Der], null, policy), (null, World.ServerChain, BadCertificate, policy),
            (leaf, [leaf.Der, ca.Der], BadCertificate, otherPolicy),
        ];
        foreach ((Cert? key, byte[][] chain, uint? alert, NativeOctets set) in cases)
        {
            using TlsServerHarness server = World.Server(chain, key);
            using TlsClientHarness client = World.Client(trust, clock, "www.example.com",
                configureMore: c => { c->VerifyFlags = 1; c->Policies = set.Pointer; c->PoliciesLength = (nuint)set.Length; });
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(alert, seen.ClientAlert);
            Assert.Equal(alert is null ? TlsEngine.EventVerified : null, seen.ClientConnected);
        }
    }

    /// <summary>
    /// With Encrypted Client Hello (RFC 9849 6.1.7): rejected - the server holds another key - the
    /// outer handshake authenticates the client-facing server for the offered config's public_name,
    /// as a DNS reference identity: a certificate naming public.example validates (peer_verified
    /// 1), and the client still ends with ech_required, as a rejected handshake must; one naming
    /// the inner name alone ends it with bad_certificate instead ("the appropriate alert").
    /// Accepted, the inner server_name is the reference: a certificate naming secret.example
    /// connects VERIFIED, one naming the public name alone fails with bad_certificate.
    /// </summary>
    /// <param name="accepted">Whether the server holds the client's config's key.</param>
    /// <param name="named">The one name the server's certificate holds.</param>
    /// <param name="alert">The client's alert, or 0 for a connection.</param>
    [Theory]
    [InlineData(false, "public.example", TlsEngine.AlertEchRequired)]
    [InlineData(false, "secret.example", BadCertificate)]
    [InlineData(true, "secret.example", 0u)]
    [InlineData(true, "public.example", BadCertificate)]
    [Requirement("RFC9849-6.1.7-2.1.1#1", "RFC9849-6.1.7-2.1.1#2", "RFC9849-6.1.7-3#1")]
    public void HoldsARejectedEchHandshakeToThePublicName(bool accepted, string named, uint alert)
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using Cert leaf = World.Ca.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns(named)), Pki.ExtendedKeyUsage(ValidationPki.ServerAuth));
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(accepted ? key : EchKey.Make(configId: 9));
        using TlsServerHarness server = World.Server([leaf.Der, World.Ca.Der], leaf, configureMore: ring.Install);
        using TlsClientHarness client = World.Client(trust, clock, "secret.example", flags: TlsEngine.ClientEch,
            echConfigs: EchReference.List(key.Config));
        Assert.Equal(0, client.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        if (alert == 0)
        {
            Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
            Assert.Equal(TlsEngine.EchAccepted, client.Ech().State);
            return;
        }

        Assert.Equal(alert, seen.ClientAlert);
        Assert.Equal(alert, seen.ServerAlert);
        Assert.Equal(alert == TlsEngine.AlertEchRequired ? 1 : 0, client.Verified().Answer);
    }

    /// <summary>
    /// An SNI callback's configuration validates only within the room the started configuration
    /// made: a started configuration without a store has none, so switching to one with a store
    /// ends the handshake with internal_error; a room whose bound (2; 8) is under the switched-to
    /// configuration's chain_max (4; 0, its default 16), likewise, refused at the hello; a room
    /// large enough (4; the default's 16) serves it, a switched-to bound smaller than the room (1)
    /// bounding the list (certificate_unknown for the client's two), the client's chain
    /// validated under the switched configuration's store - one the started configuration does not
    /// even hold (VERIFIED, peer_verified 1).
    /// </summary>
    [Fact]
    public void SwitchesOnlyWithinTheRoomItMade()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var other = new NativeTrust(World.OtherRoot.Der);
        using TlsServerHarness switched = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock,
            configureMore: c => c->ChainMax = 4);
        Assert.Equal(0, switched.ConfigAnswer);
        // the switched-to configuration's default bound (chain_max 0: 16) against rooms of 8 and 16;
        // a switched-to bound of 1 inside a room of 16: the smaller is the list's bound
        using TlsServerHarness defaulted = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock);
        using TlsServerHarness single = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock,
            configureMore: c => c->ChainMax = 1);
        (NativeTrust? Started, uint Bound, uint? Alert, TlsServerHarness To)[] cases =
        [
            (null, 0u, InternalError, switched), (other, 2u, InternalError, switched), (other, 4u, null, switched),
            (other, 8u, InternalError, defaulted), (other, 0u, null, defaulted), (other, 0u, CertificateUnknown, single),
        ];
        foreach ((NativeTrust? started, uint bound, uint? alert, TlsServerHarness to) in cases)
        {
            using var script = new SniScript { Decide = _ => (0, (nint)to.ConfigPointer) };
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: started, clock: clock,
                configureMore: c =>
                {
                    script.Install(c);
                    if (started is not null)
                    {
                        c->ChainMax = bound;
                    }
                });
            using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Equal(alert, seen.ServerAlert);
            Assert.Equal(alert, seen.ClientAlert);
            Assert.Equal(alert is null ? TlsEngine.EventVerified : null, seen.ServerConnected);
            Assert.Equal(alert is null ? 1 : 0, server.Verified().Answer);
            // a switch refused fails at the hello: the client never saw the server's flight (a
            // validation that found no room would fail later, after the client's own Finished)
            Assert.True(alert != InternalError || seen.ClientConnected is null, "the switch was refused late");
        }
    }

    /// <summary>httpasm_chain_verify as a configuration's search (httpasm_chain_verify_fn): the context unused.</summary>
    /// <param name="context">The configuration's verify_context.</param>
    /// <param name="result">The result.</param>
    /// <param name="store">The trust store.</param>
    /// <param name="certificates">The received list.</param>
    /// <param name="lengths">Its lengths.</param>
    /// <param name="count">Its count.</param>
    /// <param name="options">The options.</param>
    /// <param name="work">The work room.</param>
    /// <param name="workSize">Its octets.</param>
    /// <returns>httpasm_chain_verify's answer.</returns>
    [UnmanagedCallersOnly]
    private static int PlainSearch(void* context, ChainResult* result, TrustStore* store, byte** certificates, nuint* lengths, nuint count,
        PathOptions* options, void* work, nuint workSize) =>
        Native.ChainVerify(result, store, certificates, lengths, count, options, work, workSize);

    /// <summary>
    /// (7d3) An SNI callback's configuration searches only within the room the started configuration made: a search's
    /// verify_room no larger than the started one's (or none: httpasm_chain_work's, within the room the bound keeps) serves
    /// it - VERIFIED; one asking more than the started configuration made - a larger verify_room, or any when the started
    /// one had no search - ends the handshake internal_error at the hello.
    /// </summary>
    [Fact]
    public void SwitchesOnlyToASearchItsRoomHolds()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        nuint room = Native.ChainWork(TlsEngine.ChainDefault) + 8192;
        (nuint Started, nuint To, uint? Alert)[] cases =
        [
            (room, room, null), (room, room - 4096, null), (room, 0, null), (room, room + 64, InternalError), (0, 4096, InternalError),
        ];
        foreach ((nuint startedRoom, nuint toRoom, uint? alert) in cases)
        {
            using TlsServerHarness to = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock,
                configureMore: c =>
                {
                    c->Verify = &PlainSearch;
                    c->VerifyRoom = toRoom;
                });
            Assert.Equal(0, to.ConfigAnswer);
            using var script = new SniScript { Decide = _ => (0, (nint)to.ConfigPointer) };
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock,
                configureMore: c =>
                {
                    script.Install(c);
                    if (startedRoom != 0)
                    {
                        c->Verify = &PlainSearch;
                        c->VerifyRoom = startedRoom;
                    }
                });
            using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerAlert == alert, $"started {startedRoom}, to {toRoom}: alert {seen.ServerAlert}");
            Assert.Equal(alert is null ? TlsEngine.EventVerified : null, seen.ServerConnected);
        }
    }

    /// <summary>What <see cref="ForgingSearch"/> answers: the verify_context it is given points at one.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Forged
    {
        /// <summary>The search's answer.</summary>
        public int Answer;

        /// <summary>result->path.error it writes.</summary>
        public int Error;
    }

    /// <summary>
    /// A search of the caller's that judges nothing (httpasm_chain_verify_fn's shape): it fills its whole work room with 0xA5 -
    /// nothing httpasm_chain_verify would leave there (its slots, the end entity's extensions) remains for the engine to find:
    /// an engine that read the room would follow a pointer of 0xA5s and fault - writes a result of its context's verdict (the
    /// end entity's index, no anchor, no path, path.ocsp -2: no status judged) and answers its context's answer.
    /// </summary>
    /// <param name="context">A <see cref="Forged"/>.</param>
    /// <param name="result">The result.</param>
    /// <param name="store">The trust store (unused).</param>
    /// <param name="certificates">The received list (unused).</param>
    /// <param name="lengths">Its lengths (unused).</param>
    /// <param name="count">Its count (unused).</param>
    /// <param name="options">The options (unused).</param>
    /// <param name="work">The work room, filled.</param>
    /// <param name="workSize">Its octets.</param>
    /// <returns>The context's answer.</returns>
    [UnmanagedCallersOnly]
    private static int ForgingSearch(void* context, ChainResult* result, TrustStore* store, byte** certificates, nuint* lengths, nuint count,
        PathOptions* options, void* work, nuint workSize)
    {
        var forged = (Forged*)context;
        NativeMemory.Fill(work, workSize, 0xA5);
        *result = default;
        result->Path.Error = forged->Error;
        result->Path.Ocsp = -2;
        return forged->Answer;
    }

    /// <summary>
    /// (7d3) After a configuration's search the engine trusts its answer and result alone, never its work room: a search that
    /// answers 0 over a room it filled with 0xA5 leaves the end entity's keyUsage to the engine's own reading - a client's (read
    /// for its name before the search) and a server's (read after it): VERIFIED for leaves that may sign,
    /// unsupported_certificate for a keyUsage without digitalSignature, bad_certificate for a client leaf whose extensions do
    /// not read; any other answer (-2, 5) and a -1 whose error is NONE (0), past the alert table (24) or negative ends the
    /// handshake internal_error - a search's own failure is never a verdict; a -1 with UNTRUSTED is unknown_ca, as
    /// httpasm_chain_verify's.
    /// </summary>
    [Fact]
    public void JudgesTheEndEntityItselfAfterACallersSearch()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        var keyAgreement = Pki.KeyUsage(System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyAgreement);
        using Cert agreeing = World.Ca.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth), keyAgreement);
        using Cert agreeingClient = World.Ca.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ClientAuth), keyAgreement);
        // a subjectAltName whose GeneralName is a primitive [0]: the certificate reads (ha_tls_peer_leaf passes it), its
        // extensions do not
        using Cert unreadClient = World.Ca.IssueLeaf("CN=client",
            new System.Security.Cryptography.X509Certificates.X509Extension(new Oid("2.5.29.17"), [0x30, 0x05, 0x80, 0x03, 0x61, 0x62, 0x63], false),
            Pki.ExtendedKeyUsage(ValidationPki.ClientAuth));
        var forged = (Forged*)NativeMemory.AllocZeroed((nuint)sizeof(Forged));
        try
        {
            // the client's side: the server's chain, judged by the forging search
            (string What, Cert? Leaf, int Answer, int Error, uint? Alert)[] clientCases =
            [
                ("0", null, 0, 0, null),
                ("0 over a keyUsage without digitalSignature", agreeing, 0, 0, UnsupportedCertificate),
                ("-2", null, -2, 0, InternalError),
                ("5", null, 5, 0, InternalError),
                ("-1 without an error", null, -1, 0, InternalError),
                ("-1 past the alert table", null, -1, 24, InternalError),
                ("-1 with a negative error", null, -1, -5, InternalError),
                ("-1 UNTRUSTED", null, -1, 20, UnknownCa),
            ];
            foreach ((string what, Cert? leaf, int answer, int error, uint? alert) in clientCases)
            {
                *forged = new Forged { Answer = answer, Error = error };
                using TlsServerHarness server = World.Server(leaf is null ? World.ServerChain : [leaf.Der, World.Ca.Der], leaf);
                using TlsClientHarness client = World.Client(trust, clock, "www.example.com", configureMore: c =>
                {
                    c->Verify = &ForgingSearch;
                    c->VerifyContext = forged;
                });
                Assert.True(client.InitAnswer == 0, $"{what}: client_init {client.InitAnswer}");
                TlsPump.Seen seen = TlsPump.Run(client, server);
                Assert.True(seen.ClientConnected == (alert is null ? (uint?)TlsEngine.EventVerified : null) && seen.ClientAlert == alert,
                    $"{what}: client {seen.ClientConnected} / alert {seen.ClientAlert}");
                Assert.Equal(alert is null ? 1 : 0, client.Verified().Answer);
            }

            // the server's side: a client's chain, judged by the forging search answering 0
            (string What, Cert Leaf, uint? Alert)[] serverCases =
            [
                ("a client leaf that may sign", World.ClientLeaf, null),
                ("a keyUsage without digitalSignature", agreeingClient, UnsupportedCertificate),
                ("extensions that do not read", unreadClient, BadCertificate),
            ];
            foreach ((string what, Cert leaf, uint? alert) in serverCases)
            {
                *forged = new Forged { Answer = 0 };
                using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock,
                    configureMore: c =>
                    {
                        c->Verify = &ForgingSearch;
                        c->VerifyContext = forged;
                    });
                Assert.True(server.ConfigAnswer == 0, $"{what}: init {server.ConfigAnswer}");
                using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: leaf, chain: [leaf.Der, World.Ca.Der]);
                TlsPump.Seen seen = TlsPump.Run(client, server);
                Assert.True(seen.ServerConnected == (alert is null ? (uint?)TlsEngine.EventVerified : null) && seen.ServerAlert == alert,
                    $"{what}: server {seen.ServerConnected} / alert {seen.ServerAlert}");
                Assert.Equal(alert is null ? 1 : 0, server.Verified().Answer);
            }
        }
        finally
        {
            NativeMemory.Free(forged);
        }
    }

    /// <summary>
    /// The HTTP client over TLS (httpasm_client_connect_tls) validates as the engine does, its
    /// options naming the reference: a configuration with a store connects to our HTTPS server for
    /// www.example.com and serves a request; for another name the connect fails with our
    /// bad_certificate's code (-(HTTPASM_ERROR_TLS_ALERT + 42)); for the server's address as the
    /// identity, with no server_name, it connects; with neither, the options are refused (-EINVAL).
    /// </summary>
    [Fact]
    public void ValidatesThroughTheHttpsClient()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var server = new HttpsConfig(World.ServerLeaf.Key.ExportPkcs8PrivateKey(), World.ServerChain, ["http/1.1"]);
        using var http = new TestServer(HttpsServerTests.Echo, tls: server);
        using var config = new HttpsClientConfig(["http/1.1"], configure: c =>
        {
            c->Trust = trust.Store;
            c->Time = &TlsClock.Read;               // the tests' time, not the machine's: the PKI's validity is fixed
            c->TimeContext = clock.Cell;
        });
        (AsmClient? client, int error) = AsmClient.ConnectTls(http.Port, config, serverName: "www.example.com");
        Assert.Equal(0, error);
        Assert.NotNull(client);
        using (client)
        {
            Assert.Equal(0, client.Send("GET", "/?n=10").Result);
        }

        Assert.Equal(-(0x1000 + (int)BadCertificate), AsmClient.ConnectTls(http.Port, config, serverName: "other.example.com").Error);
        (client, error) = AsmClient.ConnectTls(http.Port, config, serverName: null, identity: "192.0.2.1");
        Assert.Equal(0, error);
        client!.Dispose();
        Assert.Equal(-22, AsmClient.ConnectTls(http.Port, config, serverName: null).Error);
    }

    /// <summary>
    /// An end entity whose keyUsage allows digitalSignature - alone, or beside keyEncipherment -
    /// validates (RFC 9846 4.5.1.2: the bit is what a signing key needs; the refusal of a
    /// keyUsage without it is EndsTheHandshakeWithEachReasonsAlert's).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.2-2.2.1#2")]
    public void TakesALeafWhoseKeyMaySign()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        foreach (var usage in new[]
        {
            System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DigitalSignature,
            System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DigitalSignature |
                System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyEncipherment,
        })
        {
            using Cert leaf = World.Ca.IssueLeaf("CN=leaf", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth), Pki.KeyUsage(usage));
            using TlsServerHarness server = World.Server([leaf.Der, World.Ca.Der], leaf);
            using TlsClientHarness client = World.Client(trust, clock, "www.example.com");
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
        }
    }

    /// <summary>
    /// The received chain is read entry by entry, each CertificateEntry's extensions passed over
    /// (RFC 9846 4.4.2): a server whose leaf may delegate (RFC 9345 4.2: DelegationUsage and
    /// keyUsage's digitalSignature, issued under the same CA) sends its credential in the leaf's
    /// entry, and the validating client still finds the CA's certificate after it - the handshake
    /// completes VERIFIED over the path [0, 1], the credential taken (its key signed the
    /// CertificateVerify). Every other chain here has empty entry extensions: a walk that stepped
    /// over an extensions block's length alone would read the CA's certificate out of the
    /// credential's octets and find no path, and only this test would see it.
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.1-1")]
    public void ValidatesAChainWhoseEntriesCarryExtensions()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using Cert leaf = World.Ca.IssueLeaf("CN=www.example.com", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth),
            Pki.KeyUsage(System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DigitalSignature),
            new System.Security.Cryptography.X509Certificates.X509Extension(new Oid("1.3.6.1.4.1.44363.44"), [0x05, 0x00], false));
        (byte[] dcKey, byte[] spki) = Delegation.Key("p256");
        (long notBefore, _) = Delegation.Validity(leaf.Der);

        // valid_time counts from the leaf's notBefore: the credential expires a day after the
        // clocks' reading (both ends judge it by their clock; 9345 4.1.3 allows seven days ahead)
        uint validTime = (uint)((long)(World.Now / 1000) - notBefore + 86400);
        (long made, byte[] dc) = Delegation.Make(new TlsInteropTests.Credential(leaf.Key.ExportPkcs8PrivateKey(), leaf.Der), spki,
            Delegation.SchemeOf("p256"), Delegation.SchemeOf("p256"), validTime);
        Assert.True(made > 0, $"the credential: {made}");
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        byte[][] chain = [leaf.Der, World.Ca.Der];
        using TlsServerHarness server = World.Server(chain, leaf, clock: clock, configureMore: Delegation.Server(native, key, null),
            certificateExtra: Delegation.Extra(chain, dc));
        Assert.Equal(0, server.ConfigAnswer);
        using TlsClientHarness client = World.Client(trust, clock, "www.example.com", flags: TlsEngine.ClientDelegatedCredentials);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
        Assert.Equal(dc, client.PeerDelegated());
        (int answer, ChainResult result) = client.Verified();
        Assert.Equal(1, answer);
        Assert.Equal(2u, result.Length);
        Assert.Equal([0u, 1u], new ReadOnlySpan<uint>(result.Order, 2).ToArray());
    }

    /// <summary>
    /// HTTPASM_PATH_STRICT in a configuration's verify_flags (M3 6g) holds the peer's chain to RFC
    /// 5280's profile: this file's PKI carries no key identifiers - its CA no
    /// subjectKeyIdentifier, its certificates no authorityKeyIdentifier - so a client asking for
    /// the profile ends the handshake bad_certificate (HTTPASM_PATH_ERROR_PROFILE; the server sees
    /// it as the peer's), while one that does not validates the same chain; a chain that keeps the
    /// profile - key identifiers in place - validates under it.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.1-p2#1", "RFC5280-4.2.1.2-p2#1")]
    public void HoldsTheChainToTheProfileWhenAsked()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using (var trust = new NativeTrust(World.Root.Der))
        using (TlsServerHarness server = World.Server(World.ServerChain))
        using (TlsClientHarness client = World.Client(trust, clock, "www.example.com", configureMore: c => c->VerifyFlags = 16))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.Null(seen.ClientConnected);
            Assert.Equal(BadCertificate, seen.ClientAlert);
            Assert.Equal(BadCertificate, seen.ServerAlert);
        }

        using (var trust = new NativeTrust(World.Root.Der))
        using (TlsServerHarness server = World.Server(World.ServerChain))
        using (TlsClientHarness client = World.Client(trust, clock, "www.example.com"))
        {
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
        }

        byte[] rootId = [.. Enumerable.Repeat((byte)0x11, 20)], caId = [.. Enumerable.Repeat((byte)0x22, 20)];
        var ca = System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyCertSign
            | System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.CrlSign;
        using Cert root = Pki.SelfSigned("CN=Strict Root",
            [new System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(true, false, 0, true), Pki.KeyUsage(ca), Pki.SubjectKeyId(rootId)]);
        using Cert intermediate = root.Issue("CN=Strict CA",
            [new System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(true, false, 0, true), Pki.KeyUsage(ca), Pki.SubjectKeyId(caId),
                Pki.AuthorityKeyId(rootId)]);
        using Cert leaf = intermediate.IssueLeaf("CN=www.example.com", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth), Pki.AuthorityKeyId(caId));
        using (var trust = new NativeTrust(root.Der))
        using (TlsServerHarness server = World.Server([leaf.Der, intermediate.Der], leaf))
        using (TlsClientHarness client = World.Client(trust, clock, "www.example.com", configureMore: c => c->VerifyFlags = 16))
        {
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
        }
    }

    /// <summary>
    /// What the engine cannot judge ends the handshake with internal_error at the server's
    /// Certificate, the server seeing it as the peer's: a clock that reads nothing then (0, the
    /// clock's "unreadable"), and a store set in a configuration after the connection started
    /// without one - its memory holds no room to validate in (the C header: a configuration stays
    /// as init left it while connections use it; the engine holds that line rather than validate
    /// nothing).
    /// </summary>
    [Fact]
    public void FailsWhatItCannotJudge()
    {
        Platform.RequireLinuxX64();
        using var trust = new NativeTrust(World.Root.Der);
        foreach (bool clockless in new[] { true, false })
        {
            using var clock = new TlsClock(World.Now);
            using TlsServerHarness server = World.Server(World.ServerChain);
            using TlsClientHarness client = World.Client(clockless ? trust : null, clock, "www.example.com");
            server.ReceiveAll(client.TakeOutput());
            byte[] flight = server.TakeOutput();
            if (clockless)
            {
                clock.Now = 0;
            }
            else
            {
                client.EditConfig(c => c->Trust = trust.Store);
            }

            TlsServerHarness.Received failed = client.ReceiveAll(flight).Last();
            Assert.Equal((TlsEngine.EventFailed, InternalError), (failed.Event.Kind, failed.Event.Alert));
            TlsServerHarness.Received seen = server.ReceiveAll(client.TakeOutput()).Last();
            Assert.Equal((TlsEngine.EventFailed, InternalError, TlsEngine.EventPeer), (seen.Event.Kind, seen.Event.Alert, seen.Event.Flags));
        }
    }

    /// <summary>The validation room's octets for a bound (tls/verify.asm's ha_tls_verify_room).</summary>
    /// <param name="n">The bound.</param>
    /// <returns>464 + 32 n + httpasm_chain_work(n), rounded up to 64: the head (the reference, its hash, the chain's
    /// result and - M3 8b - the CT judgment's result and the leaf entry's SCT list), the certificates' pointers and
    /// lengths and (M3 7c) the stapled responses', 16 octets each an entry.</returns>
    private static ulong Room(int n) => (464 + (32 * (ulong)n) + Native.ChainWork((nuint)n) + 63) & ~63ul;
}

/// <summary>
/// A trust store in native memory (httpasm_trust_store_init over a room of the size
/// httpasm_trust_store_room gives), its anchors added from DER: what a configuration's trust field
/// points at. It must outlive every configuration and connection that uses it.
/// </summary>
internal sealed unsafe class NativeTrust : IDisposable
{
    /// <summary>The store's room.</summary>
    private readonly byte* room;

    /// <summary>The store.</summary>
    public TrustStore* Store { get; }

    /// <summary>Makes the store.</summary>
    /// <param name="anchors">Its anchors' DER.</param>
    /// <exception cref="InvalidOperationException">The library refuses the room or an anchor.</exception>
    public NativeTrust(params byte[][] anchors)
    {
        nuint size = Native.TrustStoreRoom((nuint)anchors.Length, (nuint)anchors.Sum(a => a.Length));
        room = (byte*)NativeMemory.Alloc(size);
        Store = (TrustStore*)NativeMemory.AllocZeroed((nuint)sizeof(TrustStore));
        if (Native.TrustStoreInit(Store, room, size) != 0)
        {
            Dispose();
            throw new InvalidOperationException("the store's room is refused");
        }

        foreach (byte[] anchor in anchors)
        {
            fixed (byte* a = anchor)
            {
                if (Native.TrustStoreAdd(Store, a, (nuint)anchor.Length) != 1)
                {
                    Dispose();
                    throw new InvalidOperationException("an anchor is refused");
                }
            }
        }
    }

    /// <summary>Frees the store and its room.</summary>
    public void Dispose()
    {
        NativeMemory.Free(Store);
        NativeMemory.Free(room);
    }
}

/// <summary>
/// The validation tests' PKI (made once): a root and a CA under it; a server's leaf under the CA
/// for www.example.com, *.api.example.com, 192.0.2.1 and 2001:db8::1 with serverAuth; a client's
/// leaf with clientAuth; another root no store here trusts; a certificate under the root that is
/// no CA. Every validity spans <see cref="Pki.From"/> to <see cref="Pki.To"/>; <see cref="Now"/>
/// lies inside it.
/// </summary>
internal sealed unsafe class ValidationPki
{
    /// <summary>id-kp-serverAuth.</summary>
    public const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    /// <summary>id-kp-clientAuth.</summary>
    public const string ClientAuth = "1.3.6.1.5.5.7.3.2";

    /// <summary>The clocks' reading inside every validity (ms): <see cref="Pki.Now"/>.</summary>
    public ulong Now { get; } = (ulong)Pki.Now * 1000;

    /// <summary>The root every store here holds.</summary>
    public Cert Root { get; } = Pki.Root("CN=Validation Root");

    /// <summary>Another root, no store's.</summary>
    public Cert OtherRoot { get; } = Pki.Root("CN=Validation Other Root");

    /// <summary>The intermediate CA.</summary>
    public Cert Ca { get; }

    /// <summary>A certificate under the root that is no CA (basicConstraints cA false).</summary>
    public Cert NotCa { get; }

    /// <summary>The server's leaf.</summary>
    public Cert ServerLeaf { get; }

    /// <summary>The client's leaf.</summary>
    public Cert ClientLeaf { get; }

    /// <summary>The server's names (subjectAltName).</summary>
    public System.Security.Cryptography.X509Certificates.X509Extension Names { get; } =
        Pki.SubjectAltName(Gn.Dns("www.example.com"), Gn.Dns("*.api.example.com"), Gn.Ip("192.0.2.1"), Gn.Ip("2001:db8::1"));

    /// <summary>The server's chain as it sends it: [leaf, CA].</summary>
    public byte[][] ServerChain => [ServerLeaf.Der, Ca.Der];

    /// <summary>The client's chain: [leaf, CA].</summary>
    public byte[][] ClientChain => [ClientLeaf.Der, Ca.Der];

    /// <summary>Makes the PKI.</summary>
    public ValidationPki()
    {
        Ca = Root.IssueCa("CN=Validation CA");
        NotCa = Root.Issue("CN=Validation Not A CA", [Pki.BasicConstraints(false)]);
        ServerLeaf = Ca.IssueLeaf("CN=www.example.com", Names, Pki.ExtendedKeyUsage(ServerAuth));
        ClientLeaf = Ca.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ClientAuth));
    }

    /// <summary>
    /// A server connection of the engine sending a chain, signing with its leaf's key: optionally
    /// validating clients (a store, client authentication's flags, a clock).
    /// </summary>
    /// <param name="chain">The chain sent.</param>
    /// <param name="leaf">The leaf whose key signs (null: <see cref="ServerLeaf"/>).</param>
    /// <param name="flags">The configuration's flags.</param>
    /// <param name="trust">A store for clients' chains, or null.</param>
    /// <param name="clock">The clock with the store (null: none set here).</param>
    /// <param name="configureMore">More "in" fields (the tickets' world, a refusal's edit).</param>
    /// <param name="beforeStart">Edits the configuration after init, before server_init.</param>
    /// <param name="certificateExtra">The init buffer's octets past the Certificate message's (a
    /// delegated credential's second message: <see cref="Delegation.Extra"/>); too few and init
    /// refuses the configuration.</param>
    /// <returns>The server (its ConfigAnswer says whether init took the configuration).</returns>
    public TlsServerHarness Server(byte[][] chain, Cert? leaf = null, uint flags = 0, NativeTrust? trust = null, TlsClock? clock = null,
        ConfigSetter? configureMore = null, ConfigSetter? beforeStart = null, int certificateExtra = 0) =>
        new((leaf ?? ServerLeaf).Key.ExportPkcs8PrivateKey(), chain, flags: flags, beforeStart: beforeStart, certificateExtra: certificateExtra, configure: c =>
        {
            configureMore?.Invoke(c);
            if (trust is not null)
            {
                c->Trust = trust.Store;
            }

            if (clock is not null)
            {
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
            }
        });

    /// <summary>
    /// A client connection of the engine, validating when given a store: the clock set, the
    /// options' server_name and identity (the identity a native copy freed right after
    /// client_init: the connection must keep its own).
    /// </summary>
    /// <param name="trust">The store, or null: no validation.</param>
    /// <param name="clock">The configuration's clock.</param>
    /// <param name="serverName">The options' server_name, or null.</param>
    /// <param name="identity">The options' identity (ASCII or UTF-8), or null.</param>
    /// <param name="chainMax">The configuration's chain_max.</param>
    /// <param name="key">Our leaf for client authentication (its key), or null.</param>
    /// <param name="chain">Our chain with it.</param>
    /// <param name="session">A session to offer, or null.</param>
    /// <param name="configureMore">More "in" fields before init (after the store and clock).</param>
    /// <param name="edit">Edits the options before client_init reads them.</param>
    /// <param name="beforeStart">Edits the configuration after init, before client_init.</param>
    /// <param name="noOptions">Gives client_init NULL options.</param>
    /// <param name="flags">The configuration's flags (<see cref="TlsEngine.ClientEch"/> with <paramref name="echConfigs"/>).</param>
    /// <param name="echConfigs">The options' ECHConfigList, or null.</param>
    /// <param name="certificateExtra">(M3 7c) The init buffer's octets past our Certificate message's: our stapled
    /// twin's (<see cref="TlsStaplingTests"/>); too few and init refuses the configuration (-3).</param>
    /// <returns>The client.</returns>
    public TlsClientHarness Client(NativeTrust? trust, TlsClock clock, string? serverName, string? identity = null, uint chainMax = 0,
        Cert? key = null, byte[][]? chain = null, byte[]? session = null, ClientConfigSetter? configureMore = null, ClientOptionsSetter? edit = null,
        ClientConfigSetter? beforeStart = null, bool noOptions = false, uint flags = 0, byte[]? echConfigs = null, int certificateExtra = 0)
    {
        using NativeOctets? reference = identity is null ? null : new NativeOctets(Encoding.UTF8.GetBytes(identity));
        ClientOptionsSetter? options = null;
        if (!noOptions && (identity is not null || edit is not null || serverName is not null))
        {
            options = o =>
            {
                if (reference is not null)
                {
                    o->Identity = reference.Pointer;
                    o->IdentityLength = (nuint)reference.Length;
                }

                edit?.Invoke(o);
            };
        }

        return new TlsClientHarness(key?.Key.ExportPkcs8PrivateKey(), chain, serverName: noOptions ? null : serverName, optionsSetter: options,
            session: session, beforeStart: beforeStart, flags: flags, echConfigs: echConfigs, certificateExtra: certificateExtra, configure: c =>
            {
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
                if (trust is not null)
                {
                    c->Trust = trust.Store;
                    c->ChainMax = chainMax;
                }

                configureMore?.Invoke(c);
            });
    }
}
