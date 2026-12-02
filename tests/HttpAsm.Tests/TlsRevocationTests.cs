using Xunit;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// The engines judging revocation (M3 step 7a, tls/verify.asm): a configuration with a trust store and a CRL store
/// (crls) makes the engine judge each certificate of the peer's path by RFC 5280 6.3 as it validates the chain -
/// a revoked certificate ends the handshake with certificate_revoked, one whose status no CRL determines with
/// certificate_unknown unless the configuration's revocation flags say soft, and HTTPASM_REVOCATION_END_ENTITY
/// judges the end entity alone. The configuration's fields are refused when they are apart. Both engines run in
/// this process (<see cref="TlsPump"/>) over <see cref="ValidationPki"/>'s certificates and CRLs its CAs sign.
/// </summary>
public sealed unsafe class TlsRevocationTests
{
    /// <summary>certificate_revoked (RFC 9846 6.2).</summary>
    private const uint CertificateRevoked = 44;

    /// <summary>certificate_unknown.</summary>
    private const uint CertificateUnknown = 46;

    /// <summary>The PKI every test here shares (made once: keys are slow to make).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>
    /// The configuration's revocation fields are refused when apart (init's -1): flags without a CRL store, a CRL
    /// store without a trust store, a flag not HTTPASM_REVOCATION_END_ENTITY or _SOFT, reserved6 set - for a client
    /// and a server alike; a trust store with a CRL store and both flags is taken.
    /// </summary>
    [Fact]
    public void RefusesRevocationFieldsApart()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var crls = new NativeCrlStore([Crl(World.Ca), Crl(World.Root)]);
        int Client(ClientConfigSetter edit, bool validating = true)
        {
            using TlsClientHarness client = World.Client(validating ? trust : null, clock, "www.example.com", configureMore: edit);
            return client.ConfigAnswer;
        }

        Assert.Equal(-1, Client(c => c->Revocation = Soft));
        Assert.Equal(-1, Client(c => c->Crls = crls.Store, validating: false));
        Assert.Equal(-1, Client(c => { c->Crls = crls.Store; c->Revocation = 4; }));
        Assert.Equal(-1, Client(c => { c->Crls = crls.Store; c->Reserved6 = 1; }));
        Assert.Equal(-1, Client(c => c->Reserved6 = 1, validating: false));
        Assert.Equal(0, Client(c => { c->Crls = crls.Store; c->Revocation = EndEntity | Soft; }));
        int Server(ConfigSetter edit, bool validating = true)
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire,
                trust: validating ? trust : null, clock: clock, configureMore: edit);
            return server.ConfigAnswer;
        }

        Assert.Equal(-1, Server(c => c->Revocation = EndEntity));
        Assert.Equal(-1, Server(c => c->Crls = crls.Store, validating: false));
        Assert.Equal(-1, Server(c => { c->Crls = crls.Store; c->Revocation = 8; }));
        Assert.Equal(0, Server(c => { c->Crls = crls.Store; c->Revocation = Soft; }));
    }

    /// <summary>
    /// A validating client with CRLs ends the handshake at the server's Certificate for the server's revoked leaf
    /// (certificate_revoked), for its revoked CA (certificate_revoked), and for a CA whose status no CRL determines
    /// (certificate_unknown) - which soft takes, and which the end entity alone does not ask; the server sees each
    /// alert as the peer's. With every status determined UNREVOKED the handshake completes VERIFIED.
    /// </summary>
    /// <param name="reason">The case.</param>
    /// <param name="flags">The configuration's revocation flags.</param>
    /// <param name="alert">The alert it ends with, or 0 when the handshake completes.</param>
    /// <exception cref="ArgumentOutOfRangeException">A case this test does not know (a typo in its data).</exception>
    [Theory]
    [InlineData("leaf revoked", 0u, CertificateRevoked)]
    [InlineData("ca revoked", 0u, CertificateRevoked)]
    [InlineData("ca revoked", EndEntity, 0u)]
    [InlineData("no crl for the ca", 0u, CertificateUnknown)]
    [InlineData("no crl for the ca", Soft, 0u)]
    [InlineData("no crl for the ca", EndEntity, 0u)]
    [InlineData("every status determined", 0u, 0u)]
    public void JudgesTheServersChainByItsCrls(string reason, uint flags, uint alert)
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        byte[][] crls = reason switch
        {
            "leaf revoked" => [Crl(World.Ca, [Entry(World.ServerLeaf, 1)]), Crl(World.Root)],
            "ca revoked" => [Crl(World.Ca), Crl(World.Root, [Entry(World.Ca, 2)])],
            "no crl for the ca" => [Crl(World.Ca)],
            "every status determined" => [Crl(World.Ca), Crl(World.Root)],
            _ => throw new ArgumentOutOfRangeException(nameof(reason)),
        };
        using var store = new NativeCrlStore(crls);
        using TlsServerHarness server = World.Server(World.ServerChain);
        using TlsClientHarness client = World.Client(trust, clock, "www.example.com",
            configureMore: c => { c->Crls = store.Store; c->Revocation = flags; });
        Assert.Equal(0, client.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        if (alert == 0)
        {
            Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
            Assert.Equal(1, client.Verified().Answer);
        }
        else
        {
            Assert.Null(seen.ClientConnected);
            Assert.Equal(alert, seen.ClientAlert);
            Assert.Equal(alert, seen.ServerAlert);
            Assert.Equal(0, client.Verified().Answer);
        }
    }

    /// <summary>A validating server with CRLs judges a client's chain likewise: the client's revoked leaf ends the
    /// handshake with certificate_revoked, its clean one completes VERIFIED.</summary>
    [Fact]
    public void JudgesClientChainsByTheirCrls()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var revoked = new NativeCrlStore([Crl(World.Ca, [Entry(World.ClientLeaf, 1)]), Crl(World.Root)]);
        using var clean = new NativeCrlStore([Crl(World.Ca), Crl(World.Root)]);
        foreach ((NativeCrlStore store, uint alert) in new[] { (revoked, CertificateRevoked), (clean, 0u) })
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock,
                configureMore: c => c->Crls = store.Store);
            using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            if (alert == 0)
            {
                Assert.Equal(TlsEngine.EventVerified, seen.ServerConnected);
            }
            else
            {
                Assert.Equal(alert, seen.ServerAlert);
                Assert.Equal(alert, seen.ClientAlert);
                Assert.Equal(0, server.Verified().Answer);
            }
        }
    }
}
