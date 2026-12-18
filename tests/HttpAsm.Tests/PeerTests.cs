using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// Phase G's two driver additions for a gateway (docs/DESIGN.md section 7, step G2): the client's address on every
/// exchange (httpasm_exchange_peer, kept from accept4), and the options' tls_select, which chooses each connection's
/// TLS configuration by that address before its handshake - what lets a gateway ask only some networks for a client
/// certificate. Since 2026-12-18 (the owner's "one address type everywhere") both carry an httpasm_address, either
/// family whole: an IPv6 client is reported and asked about, where the IPv4 form left it out. Every test runs on both
/// backends (tests/run-linux.sh).
/// </summary>
public sealed class PeerTests
{
    /// <summary>127.0.0.1 in network byte order, for the server options' Address4.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EOPNOTSUPP: a phase G call on an exchange over QUIC, not served yet.</summary>
    internal const int Eopnotsupp = -95;

    /// <summary>
    /// Each request of an HTTP/1.1 connection reports the client's address and its own port, as the client's
    /// socket sees them; a NULL out (2026-12-18: two NULL outputs were allowed before) is refused with -EINVAL.
    /// </summary>
    [Fact]
    public void ReportsTheClientsAddressAndPort()
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<(int Result, IPEndPoint Peer, int Bare)>();
        using var server = new TestServer(x =>
        {
            (int result, IPEndPoint peer) = Peer(x.Pointer);
            seen.Enqueue((result, peer, PeerWithoutOutput(x.Pointer)));
            x.Respond(200, "ok");
        }, workers: 1);
        using var c = new RawConnection(server.Port);

        for (int i = 0; i < 2; i++)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(200, c.ReadResponse().Status);
        }

        Assert.Equal(2, seen.Count);
        foreach ((int result, IPEndPoint peer, int bare) in seen)
        {
            Assert.Equal(0, result);
            Assert.Equal(new IPEndPoint(IPAddress.Loopback, c.LocalPort), peer);
            Assert.Equal(Einval, bare);
        }
    }

    /// <summary>
    /// Every stream of one HTTP/2 connection (h2c with prior knowledge) reports the same client: the
    /// connection's, not a stream's own.
    /// </summary>
    [Fact]
    public async Task ReportsOneClientForEveryStream()
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<IPEndPoint>();
        using var server = new TestServer(x =>
        {
            (int result, IPEndPoint peer) = Peer(x.Pointer);
            Assert.Equal(0, result);
            seen.Enqueue(peer);
            x.Respond(200, "ok");
        }, workers: 1);
        using var client = new HttpClient
        {
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };

        HttpResponseMessage[] answers = await Task.WhenAll(Enumerable.Range(0, 8)
            .Select(_ => client.GetAsync(server.Address, TestContext.Current.CancellationToken)));
        foreach (HttpResponseMessage answer in answers)
        {
            Assert.Equal(HttpVersion.Version20, answer.Version);
            answer.Dispose();
        }

        Assert.Equal(8, seen.Count);
        Assert.Single(seen.Distinct());
        Assert.Equal(IPAddress.Loopback, seen.First().Address);
        Assert.NotEqual(0, seen.First().Port);
    }

    /// <summary>
    /// A client bound to another loopback address (127.100.200.255: octets of every width) is reported as that
    /// address, the httpasm_address's octets in network byte order - the first four the address, the other twelve and
    /// the scope zero - with family 2 (AF_INET).
    /// </summary>
    [Fact]
    public unsafe void ReportsAnyClientAddressInNetworkByteOrder()
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<(int Result, ushort Family, uint ScopeId, byte[] Octets)>();
        using var server = new TestServer(x =>
        {
            HttpAsmAddress peer = Sentinel();
            int result = Native.ExchangePeer(x.Pointer, &peer);
            seen.Enqueue((result, peer.Family, peer.ScopeId, new ReadOnlySpan<byte>(peer.Address, 16).ToArray()));
            x.Respond(200, "ok");
        }, workers: 1);
        using var c = new RawConnection(server.Port, local: IPAddress.Parse("127.100.200.255"));

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        (int result, ushort family, uint scope, byte[] octets) = Assert.Single(seen);
        Assert.Equal((0, (ushort)2, 0u), (result, family, scope));
        Assert.Equal([127, 100, 200, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], octets);
    }

    /// <summary>A NULL exchange is refused with -EINVAL, and nothing is written; so is a NULL out with no exchange
    /// either.</summary>
    [Fact]
    public unsafe void RefusesANullExchange()
    {
        Platform.RequireLinuxX64();
        HttpAsmAddress peer = Sentinel();
        Assert.Equal(Einval, Native.ExchangePeer(0, &peer));
        Assert.True(IsSentinel(peer), "a refused call wrote its output");
        Assert.Equal(Einval, Native.ExchangePeer(0, null));
    }

    /// <summary>
    /// A tls_select on a cleartext server is refused at creation (-EINVAL): it would never be asked, and a program
    /// that meant to gate clients by certificate would serve them all in the clear.
    /// </summary>
    [Fact]
    public unsafe void RefusesATlsSelectWithoutTls()
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions
        {
            Handler = (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&NeverCalled,
            Address4 = Loopback,                            // (M4 step 6a's name for phase G's bind_address)
            TlsSelect = TlsChooser.Function,
        };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        Native.ServerDestroy(server);
        Assert.Equal(0, server);
        Assert.Equal(Einval, error);
    }

    /// <summary>
    /// tls_select chooses each new connection's configuration by its client's address before the handshake: the
    /// connection that it gives the RSA configuration shows the RSA certificate, one it gives NULL gets the server's
    /// own (P-256). It is asked once per connection, with the address and port the exchange then reports.
    /// </summary>
    [Fact]
    public async Task TlsSelectChoosesTheConfigurationByAddress()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig p256 = HttpsServerTests.Config("p256", ["http/1.1"]);
        using HttpsConfig rsa = HttpsServerTests.Config("rsa2048", ["http/1.1"]);
        using var chooser = new TlsChooser { Choice = rsa.Pointer };
        var peers = new ConcurrentQueue<IPEndPoint>();
        using var server = new TestServer(x =>
        {
            (_, IPEndPoint peer) = Peer(x.Pointer);
            peers.Enqueue(peer);
            x.Respond(200, "ok");
        }, workers: 1, tls: p256, tlsSelect: TlsChooser.Function, tlsSelectContext: chooser.Context);

        Assert.Equal("RSA", await ServerKeyAlgorithm(server));
        Assert.Single(chooser.Calls);
        Assert.Equal(IPAddress.Loopback, chooser.Calls.Single().Address);
        Assert.Equal(peers.Single(), chooser.Calls.Single());

        chooser.Choice = 0;                                             // NULL: the server's own configuration
        Assert.Equal("ECC", await ServerKeyAlgorithm(server));
        Assert.Equal(2, chooser.Calls.Count);
    }

    /// <summary>
    /// (2026-12-18, one address type everywhere: -EAFNOSUPPORT and the address 0 before.) An IPv6 client - M4's IPv6
    /// listener, IPV6_V6ONLY, so never an IPv4-mapped one - is reported whole: family 10 (AF_INET6), ::1, its own port,
    /// scope 0 (loopback is no link-local address).
    /// </summary>
    [Fact]
    public unsafe void ReportsAnIpv6ClientsAddress()
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<(int Result, ushort Family, uint ScopeId, IPEndPoint Peer)>();
        using var server = new TestServer(x =>
        {
            HttpAsmAddress peer = Sentinel();
            int result = Native.ExchangePeer(x.Pointer, &peer);
            seen.Enqueue((result, peer.Family, peer.ScopeId, result == 0 ? peer.ToEndPoint() : new IPEndPoint(IPAddress.None, 0)));
            x.Respond(200, "ok");
        }, workers: 1, edit: OnlyIpv6Loopback);
        using var c = new RawConnection(server.Port, remote: IPAddress.IPv6Loopback);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);

        (int result, ushort family, uint scope, IPEndPoint endpoint) = Assert.Single(seen);
        Assert.Equal((0, (ushort)10, 0u), (result, family, scope));
        Assert.Equal(new IPEndPoint(IPAddress.IPv6Loopback, c.LocalPort), endpoint);
    }

    /// <summary>
    /// (2026-12-18, one address type everywhere: an IPv6 client went unasked before, served by the server's own
    /// configuration.) tls_select is asked for an IPv6 client too, with its address: a chooser that gives it RSA is
    /// heard over [::1].
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AsksTlsSelectForAnIpv6Client()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig p256 = HttpsServerTests.Config("p256", ["http/1.1"]);
        using HttpsConfig rsa = HttpsServerTests.Config("rsa2048", ["http/1.1"]);
        using var chooser = new TlsChooser { Choice = rsa.Pointer };
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, tls: p256, edit: OnlyIpv6Loopback,
            tlsSelect: TlsChooser.Function, tlsSelectContext: chooser.Context);

        Assert.Equal("RSA", await ServerKeyAlgorithm(new Uri($"https://[::1]:{server.Port}/")));
        Assert.Equal(IPAddress.IPv6Loopback, Assert.Single(chooser.Calls).Address);
    }

    /// <summary>
    /// (The merge, as above: phase G was written before M4's QUIC.) An exchange over QUIC - an HTTP/3 request - is not
    /// served yet: httpasm_exchange_peer answers -EOPNOTSUPP and writes nothing, rather than read a QUIC connection as a
    /// TCP one.
    /// </summary>
    [Fact]
    public unsafe void RefusesThePeerOverQuic()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        var seen = new ConcurrentQueue<(int Result, bool Untouched)>();
        using var server = new TestServer(x =>
        {
            // A sentinel: a refusal must leave the output as it was.
            HttpAsmAddress peer = Sentinel();
            int result = Native.ExchangePeer(x.Pointer, &peer);
            seen.Enqueue((result, IsSentinel(peer)));
            x.Respond(200, "ok");
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);

        ClientResult answer = client.Send("GET", "/");
        Assert.Equal((0, 200), (answer.Result, answer.Status));
        Assert.Equal((Eopnotsupp, true), Assert.Single(seen));
    }

    /// <summary>Listens on ::1 alone (no IPv4 address, IPv6's loopback): an IPv6-only server.</summary>
    /// <param name="o">The options.</param>
    internal static unsafe void OnlyIpv6Loopback(ref ServerOptions o)
    {
        o.Address4 = 0;
        o.Address6[15] = 1;
    }

    /// <summary>One request on a new HTTPS connection, returning the server certificate's key algorithm.</summary>
    /// <param name="server">The HTTPS server.</param>
    /// <returns>"RSA" or "ECC" (the certificate's public key's friendly group).</returns>
    private static Task<string> ServerKeyAlgorithm(TestServer server) => ServerKeyAlgorithm(server.Address);

    /// <summary>One request on a new HTTPS connection to an address, returning the server certificate's key
    /// algorithm.</summary>
    /// <param name="address">The HTTPS server's address (https://127.0.0.1:port/, or https://[::1]:port/).</param>
    /// <returns>"RSA" or "ECC" (the certificate's public key's friendly group).</returns>
    private static async Task<string> ServerKeyAlgorithm(Uri address)
    {
        string algorithm = "";
        using var client = new HttpClient(new SocketsHttpHandler
        {
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    algorithm = certificate is X509Certificate2 c && c.GetRSAPublicKey() is not null ? "RSA" : "ECC";
                    return true;
                },
            },
        });
        using HttpResponseMessage answer = await client.GetAsync(address, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        return algorithm;
    }

    /// <summary>httpasm_exchange_peer into an address.</summary>
    /// <param name="exchange">The exchange (in its handler).</param>
    /// <returns>Its result, and the address as .NET's (IPAddress.None:0 when it refused).</returns>
    private static unsafe (int Result, IPEndPoint Peer) Peer(nint exchange)
    {
        HttpAsmAddress peer = default;
        int result = Native.ExchangePeer(exchange, &peer);
        return (result, result == 0 ? peer.ToEndPoint() : new IPEndPoint(IPAddress.None, 0));
    }

    /// <summary>httpasm_exchange_peer with no output (NULL).</summary>
    /// <param name="exchange">The exchange (in its handler).</param>
    /// <returns>Its result: -EINVAL.</returns>
    private static unsafe int PeerWithoutOutput(nint exchange) => Native.ExchangePeer(exchange, null);

    /// <summary>An address of 0xFF octets throughout (family 0xFFFF, which no call writes), to see a refusal write
    /// nothing.</summary>
    /// <returns>The sentinel.</returns>
    private static unsafe HttpAsmAddress Sentinel()
    {
        HttpAsmAddress peer = default;
        new Span<byte>(&peer, sizeof(HttpAsmAddress)).Fill(0xFF);
        return peer;
    }

    /// <summary>Whether an address is still <see cref="Sentinel"/>'s, every octet 0xFF.</summary>
    /// <param name="peer">The address.</param>
    /// <returns>True when no octet changed.</returns>
    private static unsafe bool IsSentinel(HttpAsmAddress peer) =>
        !new ReadOnlySpan<byte>(&peer, sizeof(HttpAsmAddress)).ContainsAnyExcept((byte)0xFF);

    /// <summary>A handler for servers that are never started.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="exchange">Unused.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void NeverCalled(nint context, nint exchange)
    {
    }
}

/// <summary>
/// An httpasm_tls_select_fn for the tests: records each call's client, and returns <see cref="Choice"/> (a
/// configuration's pointer, or 0 for the server's own). Reachable from its context pointer until disposed.
/// </summary>
internal sealed unsafe class TlsChooser : IDisposable
{
    /// <summary>Keeps this object reachable from the context pointer.</summary>
    private GCHandle self;

    /// <summary>Creates the chooser and its context pointer.</summary>
    public TlsChooser() => self = GCHandle.Alloc(this);

    /// <summary>The function, for httpasm_server_options.tls_select (2026-12-18: the client by an httpasm_address).</summary>
    public static nint Function => (nint)(delegate* unmanaged[Cdecl]<nint, HttpAsmAddress*, nint>)&Select;

    /// <summary>The context pointer, for httpasm_server_options.tls_select_context.</summary>
    public nint Context => GCHandle.ToIntPtr(self);

    /// <summary>What the next calls return.</summary>
    public nint Choice { get; set; }

    /// <summary>Each call's client, in order.</summary>
    public ConcurrentQueue<IPEndPoint> Calls { get; } = new();

    /// <summary>Frees the context. Every server that used it must be gone.</summary>
    public void Dispose()
    {
        if (self.IsAllocated)
        {
            self.Free();
        }
    }

    /// <summary>The native callback: records, then returns the choice.</summary>
    /// <param name="context">The chooser's GCHandle.</param>
    /// <param name="peer">The client's address, valid during the call only.</param>
    /// <returns>The configuration to use, or 0.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static nint Select(nint context, HttpAsmAddress* peer)
    {
        var chooser = (TlsChooser)GCHandle.FromIntPtr(context).Target!;
        chooser.Calls.Enqueue(peer->ToEndPoint());
        return chooser.Choice;
    }
}
