using System.Globalization;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4g) The receive buffers of the sockets QUIC runs on - a server's, the worker client's and the blocking client's (udp.asm's
/// ha_udp_room). Under the kernel's default, what came while a thread was off its CPU or busy with the datagrams before was dropped, a train at a
/// time: with every CPU shared, a server took a quarter of the uploads it takes with room for them, and a client three fifths of the answers
/// (2026-12-23). Nothing else shows that a buffer is small - every loss is repaired -, so these read the sockets themselves.
/// </summary>
public sealed unsafe class QuicSocketTests
{
    /// <summary>What each socket asks for at least (driver.inc's UDP_RCVBUF).</summary>
    private const int Room = 4 << 20;

    /// <summary>getsockopt's and setsockopt's SOL_SOCKET.</summary>
    private const int SolSocket = 1;

    /// <summary>SOL_SOCKET's SO_TYPE: SOCK_DGRAM for a UDP socket.</summary>
    private const int SoType = 3;

    /// <summary>SOL_SOCKET's SO_RCVBUF.</summary>
    private const int SoRcvbuf = 8;

    /// <summary>socket's AF_INET.</summary>
    private const int AfInet = 2;

    /// <summary>socket's SOCK_DGRAM.</summary>
    private const int SockDgram = 2;

    /// <summary>A server's sockets, one a worker and family: each has the room.</summary>
    [Fact]
    public void GivesAServersSocketsRoom()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        TestServer.OptionsEdit edit = quic.Options();
        using var server = new TestServer(H3ClientTests.Echo, workers: 2, edit: (ref ServerOptions o) =>
        {
            edit(ref o);
            o.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
            o.Address6[15] = 1;                                             // ::1
        });
        List<int> buffers = Buffers(local: server.Port);
        Assert.Equal(4, buffers.Count);
        Assert.All(buffers, b => Assert.Equal(Granted(), b));
    }

    /// <summary>The worker client's socket, dialled for an upstream's first request, and the blocking client's: each has the room.</summary>
    [Fact]
    public void GivesTheClientsSocketsRoom()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        using var server = new TestServer(H3ClientTests.Echo, workers: 1, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(server.Port);
        try
        {
            using var engine = new H2Engine(workers: 1);
            H2Call call = engine.Send(upstream, "GET", "/");
            call.Wait();
            Assert.Equal(200, call.Status);
            Assert.Equal([Granted()], Buffers(peer: server.Port));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }

        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient blocking = H3ClientTests.Connect(server.Port, config);
        Assert.Equal(200, blocking.Send("GET", "/").Status);
        Assert.Contains(Granted(), Buffers(peer: server.Port));
        Assert.All(Buffers(peer: server.Port), b => Assert.Equal(Granted(), b));
    }

    /// <summary>What a socket of ours must report: the room, or its default where an administrator made that larger, as far as the kernel lets a
    /// socket ask (net.core.rmem_max) - found by asking with a socket of the test's own, for a container hides the limits themselves.</summary>
    /// <returns>SO_RCVBUF as getsockopt answers it: twice what was granted.</returns>
    private static int Granted()
    {
        int fd = Native.Socket(AfInet, SockDgram, 0);
        Assert.True(fd >= 0, $"socket: errno {Marshal.GetLastPInvokeError()}");
        try
        {
            int asked = Math.Max(Room, Option(fd, SoRcvbuf) / 2);
            Assert.Equal(0, Native.SetSocketOption(fd, SolSocket, SoRcvbuf, asked, sizeof(int)));
            return Option(fd, SoRcvbuf);
        }
        finally
        {
            Native.Close(fd);
        }
    }

    /// <summary>The receive buffers of this process's UDP sockets on a port. Its descriptors are read as they are: other tests' open and close
    /// meanwhile, and one that went is no socket any more.</summary>
    /// <param name="local">The port they are bound to (0: any).</param>
    /// <param name="peer">The port they are connected to (0: any).</param>
    /// <returns>Each one's SO_RCVBUF.</returns>
    private static List<int> Buffers(int local = 0, int peer = 0)
    {
        var found = new List<int>();
        foreach (string entry in Directory.EnumerateFileSystemEntries("/proc/self/fd"))
        {
            int fd = int.Parse(Path.GetFileName(entry), CultureInfo.InvariantCulture);
            if (Option(fd, SoType) == SockDgram && (local == 0 || Port(fd, ofPeer: false) == local) && (peer == 0 || Port(fd, ofPeer: true) == peer))
            {
                found.Add(Option(fd, SoRcvbuf));
            }
        }

        return found;
    }

    /// <summary>One of a socket's SOL_SOCKET options.</summary>
    /// <param name="fd">The descriptor, of a socket or not.</param>
    /// <param name="name">The option.</param>
    /// <returns>Its value; -1: no socket.</returns>
    private static int Option(int fd, int name)
    {
        int length = sizeof(int);
        return Native.GetSocketOption(fd, SolSocket, name, out int value, ref length) == 0 ? value : -1;
    }

    /// <summary>The port at one end of a socket.</summary>
    /// <param name="fd">The socket.</param>
    /// <param name="ofPeer">The end it is connected to, not its own.</param>
    /// <returns>The port; -1: it has none (a Unix socket, or not connected).</returns>
    private static int Port(int fd, bool ofPeer)
    {
        byte* address = stackalloc byte[128];                               // sockaddr_storage
        int length = 128;
        int error = ofPeer ? Native.PeerName(fd, address, ref length) : Native.SocketName(fd, address, ref length);
        return error == 0 && (*(ushort*)address is AfInet or 10) ? (address[2] << 8) | address[3] : -1;    // (10: AF_INET6; the port at 2 in both)
    }
}
