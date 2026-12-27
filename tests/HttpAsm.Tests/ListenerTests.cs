using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The server's listeners since M4 step 6a: one per address family per worker, on one port - IPv4 on the options'
/// address4, IPv6 (IPV6_V6ONLY) on address6 - by httpasm.h's HTTPASM_SERVER_IPV4 rule (the flags when set; else each
/// family whose address is set; else both on their unspecified addresses). Every case of the rule is checked by
/// connecting over each family (the families httpasm_server_listening reports, and no other, answer); HTTP/1.1,
/// HTTP/2 with prior knowledge and HTTPS are served over IPv6 end to end; both families share one port, chosen by the
/// kernel for the first and bound by the other, across a restart; unknown flags and an address no interface holds are
/// refused. (A kernel without IPv6 is tests/native/fallback's: a seccomp filter refusing socket(AF_INET6); a descriptor
/// exhaustion over both families, faults.c's; a fork's copies of both listeners, forks.c's.)
/// </summary>
public sealed class ListenerTests
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback4 = 0x0100007F;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EADDRNOTAVAIL: an address no interface of this machine holds.</summary>
    private const int Eaddrnotavail = -99;

    /// <summary>HTTP/2 without TLS, with prior knowledge (as <see cref="Http2Tests"/> asks of HttpClient).</summary>
    static ListenerTests() => AppContext.SetSwitch("System.Net.Http.SocketsHttpHandler.Http2UnencryptedSupport", true);

    /// <summary>
    /// The rule's every case: an IPv4 address alone listens on IPv4 alone (a server told 127.0.0.1 never listens on every
    /// IPv6 interface), an IPv6 address alone on IPv6 alone, both addresses on both, neither on both (0.0.0.0 and ::); a
    /// flag decides over the addresses - IPv6's alone on :: though address4 names IPv4's loopback, IPv4's alone on
    /// 0.0.0.0, both on both. Each family the server reports answers a connection on its loopback address, and the other
    /// refuses it: the IPv6 listener takes no IPv4 (IPV6_V6ONLY - a dual-stack socket on :: would).
    /// </summary>
    /// <param name="name">The case.</param>
    /// <param name="address4">The options' address4 (network order).</param>
    /// <param name="loopback6">The options' address6 is ::1 (else all zero: ::).</param>
    /// <param name="flags">The family flags.</param>
    /// <param name="ipv4">IPv4 must listen.</param>
    /// <param name="ipv6">IPv6 must listen.</param>
    [Theory]
    [InlineData("an IPv4 address", Loopback4, false, (ushort)0, true, false)]
    [InlineData("an IPv6 address", 0u, true, (ushort)0, false, true)]
    [InlineData("both addresses", Loopback4, true, (ushort)0, true, true)]
    [InlineData("neither address: both, unspecified", 0u, false, (ushort)0, true, true)]
    [InlineData("the IPv6 flag over an IPv4 address", Loopback4, false, ServerIo.Ipv6, false, true)]
    [InlineData("the IPv4 flag, unspecified", 0u, false, ServerIo.Ipv4, true, false)]
    [InlineData("both flags, unspecified", 0u, false, (ushort)(ServerIo.Ipv4 | ServerIo.Ipv6), true, true)]
    public unsafe void ListensOnTheFamiliesTheRuleNames(string name, uint address4, bool loopback6, ushort flags, bool ipv4, bool ipv6)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(Answer, flags: flags, edit: (ref ServerOptions o) =>
        {
            o.Address4 = address4;
            if (loopback6)
            {
                o.Address6[15] = 1;
            }
        });
        uint expected = (ipv4 ? ServerIo.Ipv4 : 0u) | (ipv6 ? ServerIo.Ipv6 : 0u);
        Assert.True(expected == server.Listening, $"{name}: listening {server.Listening}, expected {expected}");
        Assert.True(ipv4 == Answers(IPAddress.Loopback, server.Port), $"{name}: IPv4 {(ipv4 ? "refused" : "answered")}");
        Assert.True(ipv6 == Answers(IPAddress.IPv6Loopback, server.Port), $"{name}: IPv6 {(ipv6 ? "refused" : "answered")}");
    }

    /// <summary>
    /// HTTP/1.1 over IPv6: HttpClient's GET and POST to http://[::1]:port/ answered, the request's fields as over IPv4.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesHttp11OverIpv6()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(HttpsServerTests.Echo, edit: OnlyIpv6Loopback);
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        var at = new Uri($"http://[::1]:{server.Port}/");
        using HttpResponseMessage get = await client.GetAsync(new Uri(at, "?n=3000"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, get.StatusCode);
        Assert.Equal("1.1", get.Headers.GetValues("X-Version").Single());
        Assert.Equal(HttpsServerTests.Pattern(3000), await get.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        byte[] body = HttpsServerTests.Pattern(100_000);
        using HttpResponseMessage post = await client.PostAsync(at, new ByteArrayContent(body), TestContext.Current.CancellationToken);
        Assert.Equal(body, await post.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// HTTP/2 over IPv6, with prior knowledge (RFC 9113 3.3): sixteen requests at once on one connection, each answered
    /// as HTTP/2.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesHttp2OverIpv6()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(HttpsServerTests.Echo, edit: OnlyIpv6Loopback);
        using var client = new HttpClient(new SocketsHttpHandler { EnableMultipleHttp2Connections = false })
        {
            Timeout = TimeSpan.FromSeconds(20),
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        var at = new Uri($"http://[::1]:{server.Port}/");
        HttpResponseMessage[] answers = await Task.WhenAll(Enumerable.Range(0, 16)
            .Select(i => client.GetAsync(new Uri(at, $"?n={i * 500}"), TestContext.Current.CancellationToken)));
        for (int i = 0; i < answers.Length; i++)
        {
            using HttpResponseMessage r = answers[i];
            Assert.Equal(HttpVersion.Version20, r.Version);
            Assert.Equal(HttpsServerTests.Pattern(i * 500), await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>
    /// HTTPS over IPv6: TLS 1.3 with ALPN choosing HTTP/2 and HTTP/1.1, each answered over the encrypted connection
    /// (the handler sees the connection's TLS state).
    /// </summary>
    /// <param name="http2">HttpClient asks for HTTP/2 (else HTTP/1.1).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ServesHttpsOverIpv6(bool http2)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(HttpsServerTests.Echo, tls: config, edit: OnlyIpv6Loopback);
        using HttpClient client = HttpsServerTests.Client(http2 ? HttpVersion.Version20 : HttpVersion.Version11);
        using HttpResponseMessage r = await client.GetAsync(new Uri($"https://[::1]:{server.Port}/?n=7000"), TestContext.Current.CancellationToken);
        Assert.Equal(http2 ? HttpVersion.Version20 : HttpVersion.Version11, r.Version);
        Assert.Equal("tls", r.Headers.GetValues("X-Tls").Single());
        Assert.Equal(HttpsServerTests.Pattern(7000), await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// Both families share one port: with port 0 the first worker's IPv4 listener takes the kernel's choice and every
    /// other listener - IPv6's, the other workers' - binds it; requests over either family are answered by four workers
    /// (each family's SO_REUSEPORT group spreads its connections); a stop leaves nothing listening (reported 0, both
    /// families refusing), and a restart listens on both again on the same port.
    /// </summary>
    [Fact]
    public unsafe void SharesOnePortAcrossFamiliesAndRestarts()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(Answer, workers: 4, edit: (ref ServerOptions o) => o.Address6[15] = 1);
        int port = server.Port;
        Assert.NotEqual(0, port);
        Assert.Equal((uint)(ServerIo.Ipv4 | ServerIo.Ipv6), server.Listening);
        for (int i = 0; i < 16; i++)
        {
            Assert.True(Answers((i & 1) == 0 ? IPAddress.Loopback : IPAddress.IPv6Loopback, port), $"request {i}");
        }

        server.Stop();
        Assert.Equal(0u, server.Listening);
        Assert.False(Answers(IPAddress.Loopback, port));
        Assert.False(Answers(IPAddress.IPv6Loopback, port));
        Assert.Equal(0, server.Start());
        Assert.Equal(port, (int)Native.ServerPort(server.Pointer));
        Assert.Equal((uint)(ServerIo.Ipv4 | ServerIo.Ipv6), server.Listening);
        Assert.True(Answers(IPAddress.Loopback, port));
        Assert.True(Answers(IPAddress.IPv6Loopback, port));
    }

    /// <summary>
    /// (M5's client, C5) Two servers of one user told the same port. Over TCP alone both start, and new connections go to either: what httpasm.h and the guide warn of. With QUIC the second one's start fails with -EADDRINUSE, for it looks
    /// at the port's UDP side first.
    /// </summary>
    /// <param name="quic">Both speak HTTP/3 beside.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SharesItsPortWithASecondServerOverTcpAlone(bool quic)
    {
        Platform.RequireLinuxX64();
        using var config = new QuicServerConfig(protocols: ["h3"]);
        TestServer.OptionsEdit both = quic ? config.Options() : (ref ServerOptions _) => { };
        using var first = new TestServer(x => x.Respond(200, "first"), workers: 1, edit: both);
        TestServer Second() => new(x => x.Respond(200, "second"), workers: 1, edit: (ref ServerOptions o) =>
        {
            both(ref o);
            o.Port = (ushort)first.Port;
        });
        if (quic)
        {
            Assert.Contains("httpasm_server_start: -98", Assert.Throws<InvalidOperationException>(Second).Message);     // -EADDRINUSE
            return;
        }

        using TestServer second = Second();
        Assert.Equal(first.Port, second.Port);
        // The kernel chooses by a hash of both addresses, the client's port in it: two hundred connections do not all go one way.
        HashSet<string> answered = [];
        for (int i = 0; i < 200 && answered.Count < 2; i++)
        {
            using var c = new RawConnection(first.Port);
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            answered.Add(c.ReadResponse().Text);
        }

        Assert.Equal(["first", "second"], answered.Order(StringComparer.Ordinal));
    }

    /// <summary>
    /// A flag this library does not know makes create fail with -EINVAL - silently ignored, it would leave a caller built
    /// against a later header believing the server does what it never will. The three TCP flags pass. (M4 step 6b:
    /// 0x0008 is HTTPASM_SERVER_QUIC_RETRY now, refused without a QUIC configuration for the same reason -
    /// QuicServerTests.RefusesQuicOptionsWithoutAConfiguration - so the first unknown flag here is 0x0010.)
    /// </summary>
    /// <param name="flags">The flags.</param>
    /// <param name="known">Every flag is known.</param>
    [Theory]
    [InlineData((ushort)0x0007, true)]
    [InlineData((ushort)0x0010, false)]
    [InlineData((ushort)0x8000, false)]
    [InlineData((ushort)0x0102, false)]
    public unsafe void RefusesFlagsItDoesNotKnow(ushort flags, bool known)
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions { Handler = 1, Workers = 1, Address4 = Loopback4, Flags = flags };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        try
        {
            Assert.Equal(known, server != 0);
            Assert.Equal(known ? 0 : Einval, error);
        }
        finally
        {
            Native.ServerDestroy(server);                   // never started; NULL does nothing
        }
    }

    /// <summary>
    /// An address no interface of this machine holds fails the start with -EADDRNOTAVAIL, IPv4's (TEST-NET-1's
    /// 192.0.2.1, RFC 5737) and IPv6's (the documentation prefix's 2001:db8::1, and 2001:db8:: - its last eight octets
    /// zero, so an address judged by them alone would read as unset; RFC 3849) alike, and nothing is left listening
    /// (reported 0). The port stays 0, the kernel never asked: the family the address named was the only one tried - a
    /// rule that took the other family too would have bound its listener first and learned a port.
    /// </summary>
    /// <param name="address">The address.</param>
    [Theory]
    [InlineData("192.0.2.1")]
    [InlineData("2001:db8::1")]
    [InlineData("2001:db8::")]
    public unsafe void FailsOnAnAddressNoInterfaceHolds(string address)
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions { Handler = 1, Workers = 2 };
        IPAddress parsed = IPAddress.Parse(address);
        if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] octets = parsed.GetAddressBytes();
            for (int i = 0; i < 16; i++)
            {
                options.Address6[i] = octets[i];
            }
        }
        else
        {
            options.Address4 = BitConverter.ToUInt32(parsed.GetAddressBytes());
        }

        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        Assert.NotEqual(0, server);
        try
        {
            Assert.Equal(Eaddrnotavail, Native.ServerStart(server));
            Assert.Equal(0u, Native.ServerListening(server));
            Assert.Equal(0, (int)Native.ServerPort(server));
        }
        finally
        {
            Native.ServerDestroy(server);
        }
    }

    /// <summary>
    /// The listeners are bound to the addresses the options name, as the kernel's own table of listening sockets shows
    /// (/proc/net/tcp and /proc/net/tcp6: each worker's listener on 127.0.0.1 and on ::1 at the server's port, none on a
    /// wildcard) - what a loopback client cannot tell, ::1 and :: both answering it. Two workers, both families.
    /// </summary>
    [Fact]
    public unsafe void BindsTheAddressesItIsGiven()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(Answer, workers: 2, edit: (ref ServerOptions o) => o.Address6[15] = 1);
        Assert.Equal((uint)(ServerIo.Ipv4 | ServerIo.Ipv6), server.Listening);
        Assert.Equal(["0100007F", "0100007F"], ListeningOn("/proc/net/tcp", server.Port));
        Assert.Equal(["00000000000000000000000001000000", "00000000000000000000000001000000"], ListeningOn("/proc/net/tcp6", server.Port));
    }

    /// <summary>The local addresses of the sockets listening on a port, as a /proc/net/tcp file prints them (hexadecimal, each
    /// 32-bit word in the machine's order), sorted.</summary>
    /// <param name="table">/proc/net/tcp or /proc/net/tcp6.</param>
    /// <param name="port">The port.</param>
    /// <returns>The addresses, one per listening socket.</returns>
    private static List<string> ListeningOn(string table, int port)
    {
        string suffix = ":" + port.ToString("X4", System.Globalization.CultureInfo.InvariantCulture);
        List<string> found = [];
        foreach (string line in File.ReadLines(table).Skip(1))
        {
            string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length > 3 && f[3] == "0A" && f[1].EndsWith(suffix, StringComparison.Ordinal))
            {
                found.Add(f[1][..^suffix.Length]);
            }
        }

        found.Sort(StringComparer.Ordinal);
        return found;
    }

    /// <summary>
    /// A server left to choose its families (neither flag nor address) leaves IPv6 out only where the kernel has no
    /// IPv6 at all (tests/native/fallback): an IPv6 port another socket holds ([::]:port, IPV6_V6ONLY, so IPv4's
    /// 0.0.0.0:port stays free and the server's IPv4 listener binds it first) fails the start with -EADDRINUSE - never
    /// a server quietly serving IPv4 alone - and leaves nothing listening on IPv4 either: a connection to 127.0.0.1:port
    /// is refused. (M4 step 12c) That IPv4 port stays free for any socket of the process meanwhile, and the suite's other
    /// classes start servers on ports the kernel picks in parallel: CI run 48805866484 met one listening there, which
    /// answered 500 - not this server, which never listened. An answer is therefore another listener's, and the trial
    /// runs again on a new port (five at most); a refusal is the proof, and a connection that is accepted but never
    /// answered - what a listener this failed start left open would do - still fails.
    /// </summary>
    [Fact]
    public unsafe void FailsWhenItsIpv6PortIsTaken()
    {
        Platform.RequireLinuxX64();
        for (int trial = 0; trial < 5; trial++)
        {
            using var holder = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = false };
            holder.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
            holder.Listen();
            int port = ((IPEndPoint)holder.LocalEndPoint!).Port;
            var options = new ServerOptions { Handler = 1, Workers = 2, Port = (ushort)port };
            int error = 0;
            nint server = Native.ServerCreate(&options, &error);
            Assert.NotEqual(0, server);
            try
            {
                Assert.Equal(-98, Native.ServerStart(server));          // -EADDRINUSE
                Assert.Equal(0u, Native.ServerListening(server));
                if (Reach(IPAddress.Loopback, port) is null)
                {
                    return;                                             // refused: the failed start's IPv4 listener is gone
                }
            }
            finally
            {
                Native.ServerDestroy(server);
            }
        }

        Assert.Fail("five ports in a row were taken on IPv4 by other listeners before the check");
    }

    /// <summary>One HTTP/1.1 request over a new connection, its whole answer read, whatever answers it; or a refusal.</summary>
    /// <param name="address">127.0.0.1 or ::1.</param>
    /// <param name="port">The port.</param>
    /// <returns>The answer as Latin-1 text, or null when the connection was refused (nothing listens there).</returns>
    /// <exception cref="SocketException">Anything but a refusal - an accepted connection never answered within 10 s among
    /// them (a receive timeout), which is what a listener with nothing behind it does.</exception>
    private static string? Reach(IPAddress address, int port)
    {
        for (var clock = Stopwatch.StartNew(); ; Thread.Sleep(1))
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { ReceiveTimeout = 10_000 };
            try
            {
                socket.Connect(address, port);
                socket.Send("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"u8);
                var answer = new MemoryStream();
                byte[] buffer = new byte[4096];
                int n;
                while ((n = socket.Receive(buffer)) > 0)
                {
                    answer.Write(buffer, 0, n);
                }

                return Encoding.Latin1.GetString(answer.ToArray());
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
            {
                return null;
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset && clock.ElapsedMilliseconds < 5_000)
            {
                // let in by a child process's copy of a listener that is closed, until its program began (OriginPorts.AwaitRefusal)
            }
        }
    }

    /// <summary>
    /// scope_id reaches the IPv6 listener's bind (the interface a link-local address needs): fe80::1 with the loopback
    /// interface's index is refused as an address that interface does not hold (-EADDRNOTAVAIL), and with no index as a
    /// link-local address that names no interface (-EINVAL, RFC 4007 6's zone) - two different answers only a scope that
    /// arrived can give.
    /// </summary>
    /// <param name="scoped">The options carry the loopback interface's index (else 0).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public unsafe void PassesTheScopeOfALinkLocalAddress(bool scoped)
    {
        Platform.RequireLinuxX64();
        NetworkInterface loopback = NetworkInterface.GetAllNetworkInterfaces().First(n => n.NetworkInterfaceType == NetworkInterfaceType.Loopback);
        int index = loopback.GetIPProperties().GetIPv6Properties().Index;
        var options = new ServerOptions { Handler = 1, Workers = 1, ScopeId = scoped ? (uint)index : 0 };
        byte[] linkLocal = IPAddress.Parse("fe80::1").GetAddressBytes();
        for (int i = 0; i < 16; i++)
        {
            options.Address6[i] = linkLocal[i];
        }

        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        Assert.NotEqual(0, server);
        try
        {
            Assert.Equal(scoped ? Eaddrnotavail : Einval, Native.ServerStart(server));
        }
        finally
        {
            Native.ServerDestroy(server);
        }
    }

    /// <summary>The answer every request gets: 200 "ok".</summary>
    /// <param name="x">The exchange.</param>
    private static void Answer(Exchange x) => x.Respond(200, "ok");

    /// <summary>The options' edit for a server on ::1 alone (no IPv4 address: the rule's IPv6 address case).</summary>
    /// <param name="o">The options.</param>
    private static unsafe void OnlyIpv6Loopback(ref ServerOptions o)
    {
        o.Address4 = 0;
        o.Address6[15] = 1;
    }

    /// <summary>One HTTP/1.1 request over a new connection to a loopback address: answered 200 "ok", or refused.</summary>
    /// <param name="address">127.0.0.1 or ::1.</param>
    /// <param name="port">The server's port.</param>
    /// <returns>True when answered; false when the connection was refused (nothing listens there for that family).</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The connection was neither refused nor answered as expected.</exception>
    private static bool Answers(IPAddress address, int port)
    {
        using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { ReceiveTimeout = 10_000 };
        try
        {
            socket.Connect(address, port);
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return false;
        }

        socket.Send("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"u8);
        var answer = new MemoryStream();
        byte[] buffer = new byte[4096];
        int n;
        while ((n = socket.Receive(buffer)) > 0)
        {
            answer.Write(buffer, 0, n);
        }

        string text = Encoding.Latin1.GetString(answer.ToArray());
        Assert.StartsWith("HTTP/1.1 200 ", text, StringComparison.Ordinal);
        Assert.EndsWith("ok", text, StringComparison.Ordinal);
        return true;
    }
}
