using System.Net;
using System.Net.Security;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1) The upstream client's TLS members at the C ABI: what httpasm_upstream_create refuses of the TLS
/// settings, a connection whose engine refuses to start, and a server that chooses a protocol the client does not
/// speak - the cases HttpAsmHandler never makes (it always sends a name or an identity, and offers http/1.1 alone).
/// The handler's tests (<see cref="HttpClientTlsTests"/>) carry the rest.
/// </summary>
public sealed unsafe class UpstreamTlsTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EPROTO.</summary>
    private const int Eproto = -71;

    /// <summary>
    /// create refuses TLS settings that do not agree, before anything runs: a TLS member without a configuration, a
    /// configuration (or options) no member uses, a configuration init never filled, options carrying a session or
    /// asking for early data (each connection shakes hands in full), a member kind it does not know, (C3a step 4) TLS with
    /// H2C - HTTP/2 over TLS alone - under a configuration that does not offer h2, and an H2C member, in the clear,
    /// makes a configuration unused; and takes a TLS member with its configuration, with or without options.
    /// </summary>
    [Fact]
    public void RefusesTlsSettingsThatDoNotAgree()
    {
        Platform.RequireLinuxX64();
        using var config = new HttpsClientConfig(["http/1.1"]);
        TlsClientConfig unfilled = default;
        TlsClientOptions plain = default;
        TlsClientOptions early = new() { Flags = TlsEngine.ResumeEarlyData };
        var session = new byte[] { 1, 2, 3 };
        fixed (byte* s = session)
        {
            TlsClientOptions resumed = new() { Session = s, SessionLength = (nuint)session.Length };
            Assert.Equal(Einval, Create(UpstreamAbi.MemberTls, null, null));
            Assert.Equal(Einval, Create(UpstreamAbi.MemberPlain, config.Pointer, null));
            Assert.Equal(Einval, Create(UpstreamAbi.MemberPlain, null, &plain));
            Assert.Equal(Einval, Create(UpstreamAbi.MemberTls, &unfilled, null));
            Assert.Equal(Einval, Create(UpstreamAbi.MemberTls, config.Pointer, &resumed));
            Assert.Equal(Einval, Create(UpstreamAbi.MemberTls, config.Pointer, &early));
            Assert.Equal(Einval, Create(4, null, null));                                   // (C3a: 2 is H2C, plain)
            Assert.Equal(Einval, Create(UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer, null)); // no h2 offered
            Assert.Equal(Einval, Create(UpstreamAbi.MemberH2c, config.Pointer, null));    // a configuration no member uses
            Assert.Equal(0, Create(UpstreamAbi.MemberTls, config.Pointer, null));
            Assert.Equal(0, Create(UpstreamAbi.MemberTls, config.Pointer, &plain));
        }
    }

    /// <summary>
    /// A configuration with a trust store and no options: every connection has no reference identity, so the engine
    /// refuses to start it (client_init's -3) - the request fails with -EINVAL, nothing sent.
    /// </summary>
    [Fact]
    public void FailsAConnectionTheEngineCannotStart()
    {
        Platform.RequireLinuxX64();
        int error;
        var store = Native.TrustStoreLoadSystem(&error);
        Assert.True(store is not null, $"no system trust store: {error}");
        try
        {
            using var config = new HttpsClientConfig(["http/1.1"], configure: c => c->Trust = store);
            using var origin = new RawUpstream((socket, _) => RawUpstream.WaitForClose(socket));
            using var engine = new PostEngine(1);
            var upstream = Upstream(origin.Port, config.Pointer, null);
            try
            {
                Assert.Equal(0, engine.Post(upstream, "GET", "/"));
                var done = Assert.Single(engine.Wait(1));
                Assert.Equal(Einval, done.Error);
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }
        finally
        {
            Native.TrustStoreFree(store);
        }
    }

    /// <summary>
    /// A server that chooses another protocol than http/1.1 among those a configuration offered - one of eight octets
    /// ("spdy/3.1", the same length as "http/1.1") or of two ("h3", the length of "h2") - fails the request with
    /// -EPROTO once the handshake ends, nothing sent; one that chooses http/1.1 is answered. (Until C3a step 4 a server choosing "h2" failed it too; HTTP/2 over
    /// TLS is UpstreamH2TlsTests' now.) No trust store: any certificate is taken.
    /// </summary>
    /// <param name="offered">The configuration's protocols, in order.</param>
    /// <param name="chosen">The one protocol the origin takes.</param>
    /// <param name="expected">done()'s error: 0 (answered) or -EPROTO.</param>
    [Theory]
    [InlineData(new[] { "spdy/3.1", "http/1.1" }, "spdy/3.1", Eproto)]
    [InlineData(new[] { "h3", "http/1.1" }, "h3", Eproto)]
    [InlineData(new[] { "h2", "http/1.1" }, "http/1.1", 0)]
    public void SpeaksHttp11OverTlsAndRefusesUnknownProtocols(string[] offered, string chosen, int expected)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var config = new HttpsClientConfig(offered);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            while (TlsOrigin.ReadHead(c.Stream) is { } head)
            {
                TlsOrigin.ReadBody(c.Stream, head);
                TlsOrigin.Answer(c.Stream, "spoken"u8.ToArray());
            }
        }, alpn: [new SslApplicationProtocol(chosen)]);
        using var engine = new PostEngine(1);
        var upstream = Upstream(origin.Port, config.Pointer, null);
        try
        {
            Assert.Equal(0, engine.Post(upstream, "GET", "/"));
            var done = Assert.Single(engine.Wait(1));
            Assert.Equal(expected, done.Error);
            if (expected == 0)
                Assert.Equal("spoken", done.Body);
            // A refused protocol ends the client's side right after its Finished, before the origin's thread has
            // recorded its own handshake's end (the coverage gate's slower build met that order): wait for the record.
            Assert.True(SpinWait.SpinUntil(() => !origin.Protocols.IsEmpty || !origin.HandshakeFailures.IsEmpty, 10_000),
                "the origin's handshake never ended");
            Assert.Equal([chosen], origin.Protocols);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>create with one member on 127.0.0.1:9 of the kind given and the TLS settings given; a created upstream
    /// is destroyed at once.</summary>
    /// <param name="flags">The member's kind.</param>
    /// <param name="config">The configuration, or null.</param>
    /// <param name="options">The options, or null.</param>
    /// <returns>0 when created, else create's error.</returns>
    private static int Create(uint flags, TlsClientConfig* config, TlsClientOptions* options)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(9), Flags = flags };
        var settings = new UpstreamOptions { Members = &member, MemberCount = 1, Tls = config, TlsOptions = options };
        int error = 0;
        var upstream = Native.UpstreamCreate(&settings, &error);
        if (upstream == 0)
            return error;
        Native.UpstreamDestroy(upstream);
        return 0;
    }

    /// <summary>An upstream of one TLS member on 127.0.0.1.</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="options">The options, or null.</param>
    /// <returns>The upstream (the caller destroys it).</returns>
    /// <exception cref="InvalidOperationException">create refused.</exception>
    private static nint Upstream(int port, TlsClientConfig* config, TlsClientOptions* options)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port), Flags = UpstreamAbi.MemberTls };
        var settings = new UpstreamOptions { Members = &member, MemberCount = 1, Tls = config, TlsOptions = options };
        int error = 0;
        var upstream = Native.UpstreamCreate(&settings, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }
}
