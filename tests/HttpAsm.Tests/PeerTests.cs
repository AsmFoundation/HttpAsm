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
/// certificate. Every test runs on both backends (tests/run-linux.sh).
/// </summary>
public sealed class PeerTests
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EAFNOSUPPORT: an IPv6 client's address asked of the IPv4 form.</summary>
    private const int Eafnosupport = -97;

    /// <summary>-EOPNOTSUPP: a phase G call on an exchange over QUIC, not served yet.</summary>
    internal const int Eopnotsupp = -95;

    /// <summary>
    /// Each request of an HTTP/1.1 connection reports the client's address and its own port, as the client's
    /// socket sees them; NULL outputs are allowed and write nothing.
    /// </summary>
    [Fact]
    public void ReportsTheClientsAddressAndPort()
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<(int Result, uint Address, ushort Port, int Bare)>();
        using var server = new TestServer(x =>
        {
            (int result, uint address, ushort port) = Peer(x.Pointer);
            seen.Enqueue((result, address, port, PeerWithoutOutputs(x.Pointer)));
            x.Respond(200, "ok");
        }, workers: 1);
        using var c = new RawConnection(server.Port);

        for (int i = 0; i < 2; i++)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(200, c.ReadResponse().Status);
        }

        Assert.Equal(2, seen.Count);
        foreach ((int result, uint address, ushort port, int bare) in seen)
        {
            Assert.Equal(0, result);
            Assert.Equal(Loopback, address);
            Assert.Equal(c.LocalPort, port);
            Assert.Equal(0, bare);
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
        var seen = new ConcurrentQueue<(uint Address, ushort Port)>();
        using var server = new TestServer(x =>
        {
            (int result, uint address, ushort port) = Peer(x.Pointer);
            Assert.Equal(0, result);
            seen.Enqueue((address, port));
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
        Assert.Equal(Loopback, seen.First().Address);
        Assert.NotEqual(0, seen.First().Port);
    }

    /// <summary>
    /// A client bound to another loopback address (127.100.200.255: octets of every width) is reported as that
    /// address, in network byte order, so its first octet is the low byte.
    /// </summary>
    [Fact]
    public void ReportsAnyClientAddressInNetworkByteOrder()
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<uint>();
        using var server = new TestServer(x =>
        {
            seen.Enqueue(Peer(x.Pointer).Address);
            x.Respond(200, "ok");
        }, workers: 1);
        using var c = new RawConnection(server.Port, local: IPAddress.Parse("127.100.200.255"));

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        Assert.Equal(127u | (100u << 8) | (200u << 16) | (255u << 24), Assert.Single(seen));
    }

    /// <summary>A NULL exchange is refused with -EINVAL, and nothing is written.</summary>
    [Fact]
    public unsafe void RefusesANullExchange()
    {
        Platform.RequireLinuxX64();
        uint address = 7;
        ushort port = 7;
        Assert.Equal(Einval, Native.ExchangePeer(0, &address, &port));
        Assert.Equal(7u, address);
        Assert.Equal((ushort)7, port);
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
        var peers = new ConcurrentQueue<(uint Address, ushort Port)>();
        using var server = new TestServer(x =>
        {
            (_, uint address, ushort port) = Peer(x.Pointer);
            peers.Enqueue((address, port));
            x.Respond(200, "ok");
        }, workers: 1, tls: p256, tlsSelect: TlsChooser.Function, tlsSelectContext: chooser.Context);

        Assert.Equal("RSA", await ServerKeyAlgorithm(server));
        Assert.Single(chooser.Calls);
        Assert.Equal(Loopback, chooser.Calls.Single().Address);
        Assert.Equal(peers.Single(), chooser.Calls.Single());

        chooser.Choice = 0;                                             // NULL: the server's own configuration
        Assert.Equal("ECC", await ServerKeyAlgorithm(server));
        Assert.Equal(2, chooser.Calls.Count);
    }

    /// <summary>
    /// (The merge of phase G into M5's branch, 2026-12-12: phase G was written before M4's IPv6 listener.) An IPv6
    /// client has no address the IPv4 form can hold: httpasm_exchange_peer answers -EAFNOSUPPORT with the address 0
    /// and the client's own port, so a caller deciding by address never reads 0.0.0.0 for it. (The listener is
    /// IPV6_V6ONLY: no IPv4 client reaches it as an IPv4-mapped address.)
    /// </summary>
    [Fact]
    public void ReportsNoIpv4AddressForAnIpv6Client()
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<(int Result, uint Address, ushort Port)>();
        using var server = new TestServer(x =>
        {
            seen.Enqueue(Peer(x.Pointer));
            x.Respond(200, "ok");
        }, workers: 1, edit: OnlyIpv6Loopback);
        using var c = new RawConnection(server.Port, remote: IPAddress.IPv6Loopback);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);

        (int result, uint address, ushort port) = Assert.Single(seen);
        Assert.Equal(Eafnosupport, result);
        Assert.Equal(0u, address);
        Assert.Equal(c.LocalPort, port);
    }

    /// <summary>
    /// (The merge, as above) tls_select is never asked for an IPv6 client, whose address its IPv4 form cannot hold: the
    /// server's own configuration (P-256) serves it even with a chooser that would give every client RSA.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task DoesNotAskTlsSelectForAnIpv6Client()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig p256 = HttpsServerTests.Config("p256", ["http/1.1"]);
        using HttpsConfig rsa = HttpsServerTests.Config("rsa2048", ["http/1.1"]);
        using var chooser = new TlsChooser { Choice = rsa.Pointer };
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, tls: p256, edit: OnlyIpv6Loopback,
            tlsSelect: TlsChooser.Function, tlsSelectContext: chooser.Context);

        Assert.Equal("ECC", await ServerKeyAlgorithm(new Uri($"https://[::1]:{server.Port}/")));
        Assert.Empty(chooser.Calls);
    }

    /// <summary>
    /// (The merge, as above: phase G was written before M4's QUIC.) An exchange over QUIC - an HTTP/3 request - is not
    /// served yet: httpasm_exchange_peer answers -EOPNOTSUPP and writes neither output, rather than read a QUIC
    /// connection as a TCP one.
    /// </summary>
    [Fact]
    public unsafe void RefusesThePeerOverQuic()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        var seen = new ConcurrentQueue<(int Result, uint Address, ushort Port)>();
        using var server = new TestServer(x =>
        {
            // Sentinels: a refusal must leave both outputs as they were.
            uint address = 0xFFFFFFFF;
            ushort port = 0xFFFF;
            int result = Native.ExchangePeer(x.Pointer, &address, &port);
            seen.Enqueue((result, address, port));
            x.Respond(200, "ok");
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);

        ClientResult answer = client.Send("GET", "/");
        Assert.Equal((0, 200), (answer.Result, answer.Status));
        Assert.Equal((Eopnotsupp, 0xFFFFFFFFu, (ushort)0xFFFF), Assert.Single(seen));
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

    /// <summary>httpasm_exchange_peer with both outputs.</summary>
    /// <param name="exchange">The exchange (in its handler).</param>
    /// <returns>Its result, the address (network byte order) and the port.</returns>
    private static unsafe (int Result, uint Address, ushort Port) Peer(nint exchange)
    {
        uint address = 0;
        ushort port = 0;
        int result = Native.ExchangePeer(exchange, &address, &port);
        return (result, address, port);
    }

    /// <summary>httpasm_exchange_peer with neither output (both NULL).</summary>
    /// <param name="exchange">The exchange (in its handler).</param>
    /// <returns>Its result.</returns>
    private static unsafe int PeerWithoutOutputs(nint exchange) => Native.ExchangePeer(exchange, null, null);

    /// <summary>A handler for servers that are never started.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="exchange">Unused.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void NeverCalled(nint context, nint exchange)
    {
    }
}

/// <summary>
/// An httpasm_tls_select_fn for the tests: records each call's address and port, and returns <see cref="Choice"/>
/// (a configuration's pointer, or 0 for the server's own). Reachable from its context pointer until disposed.
/// </summary>
internal sealed unsafe class TlsChooser : IDisposable
{
    /// <summary>Keeps this object reachable from the context pointer.</summary>
    private GCHandle self;

    /// <summary>Creates the chooser and its context pointer.</summary>
    public TlsChooser() => self = GCHandle.Alloc(this);

    /// <summary>The function, for httpasm_server_options.tls_select.</summary>
    public static nint Function => (nint)(delegate* unmanaged[Cdecl]<nint, uint, ushort, nint>)&Select;

    /// <summary>The context pointer, for httpasm_server_options.tls_select_context.</summary>
    public nint Context => GCHandle.ToIntPtr(self);

    /// <summary>What the next calls return.</summary>
    public nint Choice { get; set; }

    /// <summary>Each call's address (network byte order) and port, in order.</summary>
    public ConcurrentQueue<(uint Address, ushort Port)> Calls { get; } = new();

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
    /// <param name="address">The client's IPv4 address, network byte order.</param>
    /// <param name="port">Its port, host byte order.</param>
    /// <returns>The configuration to use, or 0.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static nint Select(nint context, uint address, ushort port)
    {
        var chooser = (TlsChooser)GCHandle.FromIntPtr(context).Target!;
        chooser.Calls.Enqueue((address, port));
        return chooser.Choice;
    }
}
