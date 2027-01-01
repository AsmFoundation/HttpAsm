using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A server that speaks HTTP/3 alone (HTTPASM_SERVER_HTTP3_ONLY): QUIC's sockets and no TCP listener, for a program whose TCP side is another server's, or that is to have none. That nobody is let in over TCP, which port it takes where
/// any will do, whom it shares it with, and what create refuses beside it.
/// </summary>
/// <remarks>(A kernel without IPv6 is tests/native/fallback.c's, failing system calls are faults.c's.)</remarks>
public sealed class Http3AloneTests
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>-EINVAL, -EADDRINUSE and -EADDRNOTAVAIL.</summary>
    private const int Einval = -22, Eaddrinuse = -98, Eaddrnotavail = -99;

    /// <summary>
    /// It serves over UDP on a port that the kernel chose, one socket for each worker, with every request on whichever worker it came to; and it goes on at the same port behind a stop.
    /// </summary>
    /// <param name="workers">How many workers.</param>
    [Theory]
    [InlineData(1u)]
    [InlineData(4u)]
    public void ServesOnAPortOfItsOwn(uint workers)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        using var server = new TestServer(x => x.Respond(200, x.Target), workers, edit: quic.Alone());
        int port = server.Port;
        Assert.NotEqual(0, port);
        Assert.Equal((uint)ServerIo.Ipv4, server.Listening);
        Assert.Equal(Enumerable.Repeat("0100007F", (int)workers), BoundTo("/proc/net/udp", port));
        for (int i = 0; i < 8; i++)
        {
            Assert.Equal($"/{i}", Ask(port, $"/{i}"));
        }

        (string[] own, uint io) = (SocketsAt(port), server.Io);
        server.Stop();
        Assert.Equal(0u, server.Listening);
        AwaitGone(own, port, io);
        Assert.Equal(0, server.Start());
        Assert.Equal((uint)ServerIo.Ipv4, server.Listening);
        // (Another test's socket may have been given the port meanwhile: the server goes elsewhere then, as with port 0 it may.)
        Assert.Equal("/again", Ask(server.Port, "/again"));
    }

    /// <summary>
    /// The port's TCP side is another program's, which lets nobody beside it: the server starts all the same, for it opens nothing there, and each serves its own. Told the port by its number, as such a server is.
    /// </summary>
    [Fact]
    public void LeavesItsPortsTcpSideToOthers()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        for (int attempt = 1; ; attempt++)
        {
            // (Bound without SO_REUSEPORT: a listener of ours beside it would be refused.)
            using var theirs = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            theirs.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            theirs.Listen();
            int port = ((IPEndPoint)theirs.LocalEndPoint!).Port;
            TestServer server;
            try
            {
                server = new TestServer(x => x.Respond(200, x.Target), workers: 2, edit: quic.Alone((ref ServerOptions o) => o.Port = (ushort)port));
            }
            catch (InvalidOperationException e) when (attempt < 6 && e.Message == $"httpasm_server_start: {Eaddrinuse}" && BoundTo("/proc/net/udp", port).Count > 0)
            {
                continue;                                               // the port's UDP side is another test's
            }

            using (server)
            {
                Assert.Equal(port, server.Port);
                Assert.Equal("/ours", Ask(port, "/ours"));
                using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                client.Connect(IPAddress.Loopback, port);
                using Socket accepted = theirs.Accept();
                Assert.Equal(client.LocalEndPoint, accepted.RemoteEndPoint);
                return;
            }
        }
    }

    /// <summary>
    /// The families are the ones that a server with TCP would listen on, by the addresses and by the flags, all on one port: over each that it says it answers, and over the other it has no socket.
    /// </summary>
    /// <param name="address4">options.address4.</param>
    /// <param name="loopback6">Whether options.address6 is ::1, or not given.</param>
    /// <param name="flags">The families' flags.</param>
    /// <param name="families">What it listens on.</param>
    [Theory]
    [InlineData(Loopback, false, (ushort)0, ServerIo.Ipv4)]
    [InlineData(0u, true, (ushort)0, ServerIo.Ipv6)]
    [InlineData(Loopback, true, (ushort)0, ServerIo.Ipv4 | ServerIo.Ipv6)]
    [InlineData(0u, false, (ushort)0, ServerIo.Ipv4 | ServerIo.Ipv6)]
    [InlineData(Loopback, false, ServerIo.Ipv6, ServerIo.Ipv6)]
    [InlineData(0u, false, ServerIo.Ipv4, ServerIo.Ipv4)]
    public unsafe void ListensOnTheFamiliesThatItsOptionsName(uint address4, bool loopback6, ushort flags, int families)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 3, flags: flags, edit: quic.Alone((ref ServerOptions o) =>
        {
            o.Address4 = address4;
            o.Address6[15] = (byte)(loopback6 ? 1 : 0);
        }));
        Assert.Equal((uint)families, server.Listening);
        string[] four = [.. Enumerable.Repeat(address4 == 0 || flags == ServerIo.Ipv6 ? "00000000" : "0100007F", (families & ServerIo.Ipv4) != 0 ? 3 : 0)];
        string[] six = [.. Enumerable.Repeat(loopback6 ? "00000000000000000000000001000000" : "00000000000000000000000000000000", (families & ServerIo.Ipv6) != 0 ? 3 : 0)];
        Assert.Equal((four, six), ([.. BoundTo("/proc/net/udp", server.Port)], [.. BoundTo("/proc/net/udp6", server.Port)]), new SameAddresses());
        foreach (IPAddress address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            if ((families & (address.AddressFamily == AddressFamily.InterNetwork ? ServerIo.Ipv4 : ServerIo.Ipv6)) != 0)
            {
                Assert.Equal("/", Ask(server.Port, "/", address));
            }
        }
    }

    /// <summary>
    /// Nobody shares a port with it: a second server that is told its port is refused, whether that one has TCP or not, and so is it where the port's UDP side is taken. Told no port it goes elsewhere behind a stop.
    /// </summary>
    /// <param name="alone">Whether the second one speaks HTTP/3 alone, too.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SharesItsPortWithNobody(bool alone)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        for (int attempt = 1; ; attempt++)
        {
            using var first = new TestServer(x => x.Respond(200, "first"), workers: 1, edit: quic.Alone());
            int port = first.Port;
            TestServer.OptionsEdit there = (ref ServerOptions o) => o.Port = (ushort)port, over = quic.Options();
            TestServer Second() => new(x => x.Respond(200, "second"), workers: 1, edit: alone ? quic.Alone(there) : (ref ServerOptions o) =>
            {
                over(ref o);
                there(ref o);
            });
            Assert.Equal($"httpasm_server_start: {Eaddrinuse}", Assert.Throws<InvalidOperationException>(Second).Message);
            Assert.Equal("first", Ask(port, "/"));

            (string[] own, uint io) = (SocketsAt(port), first.Io);
            first.Stop();
            AwaitGone(own, port, io);
            using var other = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                other.Bind(new IPEndPoint(IPAddress.Loopback, port));
            }
            catch (SocketException) when (attempt < 6)
            {
                continue;                                               // another test's by now, which may give it back before the server asks: another server, at another port
            }

            Assert.Equal(0, first.Start());
            Assert.NotEqual(port, first.Port);
            Assert.Equal("first", Ask(first.Port, "/"));
            return;
        }
    }

    /// <summary>An address that this machine does not have fails the start, of either family, with nothing open and no port chosen.</summary>
    /// <param name="address">The address.</param>
    /// <param name="port">options.port.</param>
    [Theory]
    [InlineData("192.0.2.1", 0)]
    [InlineData("2001:db8::1", 0)]
    [InlineData("192.0.2.1", 4433)]
    public unsafe void FailsOnAnAddressThatNoInterfaceHas(string address, int port)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        var there = HttpAsmAddress.From(IPAddress.Parse(address), port);
        var options = new ServerOptions { Handler = 1, Workers = 2, Port = (ushort)port };
        if (there.Family == 2)
        {
            options.Address4 = *(uint*)there.Address;
        }
        else
        {
            new ReadOnlySpan<byte>(there.Address, 16).CopyTo(new Span<byte>(options.Address6, 16));
        }

        quic.Alone()(ref options);
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        Assert.NotEqual(0, server);
        try
        {
            Assert.Equal(Eaddrnotavail, Native.ServerStart(server));
            Assert.Equal((0u, port), (Native.ServerListening(server), (int)Native.ServerPort(server)));
        }
        finally
        {
            Native.ServerDestroy(server);
        }
    }

    /// <summary>
    /// Create refuses the flag where it would leave the server without a protocol, or a caller believing that what is TCP's counts for something: without a QUIC configuration, beside a TLS configuration for TCP, beside a version that is
    /// spoken over TCP alone, beside a server that never listens, and beside the advertisement that no answer of its carries.
    /// </summary>
    /// <param name="beside">What is beside the flag.</param>
    /// <param name="taken">Whether create takes it.</param>
    [Theory]
    [InlineData("quic", true)]
    [InlineData("nothing", false)]
    [InlineData("tls", false)]
    [InlineData("quic and tls", false)]
    [InlineData("quic and HTTP/1.1 alone", false)]
    [InlineData("quic and HTTP/2 alone", false)]
    [InlineData("quic and both", false)]
    [InlineData("quic and no listener", false)]
    [InlineData("quic and no Alt-Svc", false)]
    [InlineData("quic and Retry", true)]
    public unsafe void CreateRefusesWhatIsTcps(string beside, bool taken)
    {
        Platform.RequireLinuxX64();
        const ushort noAltSvc = 0x0010;
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        using HttpsConfig tls = HttpsServerTests.Config();
        var options = new ServerOptions
        {
            Handler = (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&NeverCalled,
            Address4 = Loopback,
            Quic = beside.StartsWith("quic", StringComparison.Ordinal) ? (nint)quic.Config : 0,
            Tls = beside.EndsWith("tls", StringComparison.Ordinal) ? tls.Pointer : 0,
            Flags = (ushort)(ServerIo.Http3Only | beside switch
            {
                "quic and HTTP/1.1 alone" => ServerIo.Http1Only,
                "quic and HTTP/2 alone" => ServerIo.Http2Only,
                "quic and both" => ServerIo.Http1Only | ServerIo.Http2Only,
                "quic and no listener" => ServerIo.NoListen,
                "quic and no Alt-Svc" => noAltSvc,
                "quic and Retry" => ServerIo.QuicRetry,
                _ => 0,
            }),
        };
        if (beside == "quic and no listener")
        {
            (options.Handler, options.Address4) = (0, 0);               // (as such a server is made: refused for the flag, then)
        }

        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        Native.ServerDestroy(server);
        Assert.Equal((taken, taken ? 0 : Einval), (server != 0, error));
    }

    /// <summary>The handler of servers that are never started.</summary>
    /// <param name="context">Nothing.</param>
    /// <param name="exchange">Never.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void NeverCalled(nint context, nint exchange)
    {
    }

    /// <summary>One request over a connection of its own.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="path">What to ask for.</param>
    /// <param name="at">The server's address, or null: 127.0.0.1.</param>
    /// <returns>The answer's text.</returns>
    internal static string Ask(int port, string path, IPAddress? at = null)
    {
        using var client = new H3Client(port, at: at);
        Assert.True(client.Connect());
        H3Answer answer = client.Exchange(H3Client.Request("GET", path));
        Assert.Equal(200, answer.Code);
        return Encoding.UTF8.GetString(answer.Body);
    }

    /// <summary>The sockets that are at a port of 127.0.0.1's or of every address, by their inodes: whose they are is known while their server runs, for nobody shares its port.</summary>
    /// <param name="port">The port.</param>
    /// <returns>One inode for each.</returns>
    private static string[] SocketsAt(int port) => [.. SocketTable.At("/proc/net/udp", port).Select(static s => s[9])];

    /// <summary>
    /// Waits until a stopped server's sockets are gone. Under epoll they have to be when the stop returns. Under io_uring the kernel holds them until it has taken the rings down, which it does by itself a moment later: no datagram comes to them by then,
    /// and the library's own start knows them, but for anybody else the port is taken. (CI, 2027-01-01: a test that asked at once was told so in six of its jobs.)
    /// </summary>
    /// <param name="sockets">Their inodes, from <see cref="SocketsAt"/> before the stop.</param>
    /// <param name="port">Their port, where another test's may be by now: those do not count.</param>
    /// <param name="io">What the server ran on (<see cref="TestServer.Io"/>), from before the stop.</param>
    private static void AwaitGone(string[] sockets, int port, uint io)
    {
        bool Gone() => !SocketsAt(port).Intersect(sockets).Any();
        Assert.True(io == ServerIo.Epoll ? Gone() : SpinWait.SpinUntil(Gone, 10_000), $"the stopped server's sockets are still at port {port}: {UdpHolders.Of(port)}");
    }

    /// <summary>The addresses that the sockets at a port are bound to, as the kernel's table prints them, in order.</summary>
    /// <param name="table">/proc/net/udp or /proc/net/udp6.</param>
    /// <param name="port">The port.</param>
    /// <returns>One for each socket.</returns>
    private static List<string> BoundTo(string table, int port) => [.. SocketTable.At(table, port).Select(s => s[1][..s[1].LastIndexOf(':')]).Order(StringComparer.Ordinal)];

    /// <summary>Compares what the tables have for both families: a difference shows both then, and not the first one alone.</summary>
    private sealed class SameAddresses : IEqualityComparer<(string[] Four, string[] Six)>
    {
        /// <summary>Whether both families' addresses are the same ones.</summary>
        /// <param name="x">What was to be there.</param>
        /// <param name="y">What is.</param>
        /// <returns>Whether they are the same.</returns>
        public bool Equals((string[] Four, string[] Six) x, (string[] Four, string[] Six) y) => x.Four.SequenceEqual(y.Four) && x.Six.SequenceEqual(y.Six);

        /// <summary>Nobody asks for one here.</summary>
        /// <param name="obj">The addresses.</param>
        /// <returns>A hash that differs with their counts.</returns>
        public int GetHashCode((string[] Four, string[] Six) obj) => HashCode.Combine(obj.Four.Length, obj.Six.Length);
    }
}

/// <summary>
/// Which port a server of HTTP/3 alone gets where any will do, while thousands of ports are taken by sockets that would let it in beside them: by itself, for nobody else may ask for a port meanwhile.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class Http3AlonePortTests
{
    /// <summary>
    /// The kernel gives a socket with SO_REUSEPORT, which every worker's has, a port that another program of the same user has with the same option: both would get the other's datagrams. The server is never given such a port, however many of them
    /// there are.
    /// </summary>
    [Fact]
    public void NeverComesToAPortThatAnotherWouldShare()
    {
        Platform.RequireLinuxX64();
        const int Taken = 6_000, Starts = 60;
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        var others = new List<Socket>();
        try
        {
            var ports = new HashSet<int>();
            for (int i = 0; i < Taken; i++)
            {
                var other = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                others.Add(other);
                other.Bind(new IPEndPoint(IPAddress.Loopback, 0));      // (a port that nobody has: bound first, and open to others from here on)
                other.SetRawSocketOption(1, 15, BitConverter.GetBytes(1));      // SOL_SOCKET, SO_REUSEPORT
                ports.Add(((IPEndPoint)other.LocalEndPoint!).Port);
            }

            int own = 0;
            for (int i = 0; i < Starts; i++)
            {
                using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Alone());
                own += ports.Contains(server.Port) ? 0 : 1;
            }

            Assert.Equal(Starts, own);
        }
        finally
        {
            others.ForEach(static socket => socket.Dispose());
        }
    }
}
