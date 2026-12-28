using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// The TCP port of a stopped server, kept out of the kernel's choices until the server starts again: a socket bound to it that never listens (<see cref="TestServer.Stop"/>, <see cref="DeliveryServer.Stop"/>). And the port of a scripted
/// server that ends within its test, TCP's or UDP's, where the test needs it refused from then on (<see cref="ScriptedProxy.KeepPort"/>, <see cref="RawH3Origin.KeepPort"/>).
/// </summary>
/// <remarks>
/// A server that stops lets go of its TCP port at once and may take five more seconds to end. Meanwhile the kernel may give that port to any listener of the tests beside it that asks for "any port", and the server, started again, goes to
/// another one, as httpasm.h says of port 0. A test that means the same server at the same port has lost it then. In CI run 51887351117 (the suite at v2 on epoll, 2026-12-26) that was
/// H3ServerTests.GivesUpAnUnansweredExchangeAtTheGracesEnd: six datagrams to a port that nobody had any more, "the handshake did not come within 5000 ms". 9,858 runs of it beside copies of itself had shown nothing: their servers
/// speak QUIC too, and such a one lets go of a port whose UDP side a stopping server still has. It takes a listener of another kind.
/// What it does not keep: a listener that names the port gets it all the same (SO_REUSEADDR on both sides, and this one does not listen), and the port's UDP side is anybody's.
/// </remarks>
internal sealed class HeldPort : IDisposable
{
    /// <summary>SOL_SOCKET, SO_REUSEADDR and SO_REUSEPORT: .NET has no name for the last, and its own for the second sets more than that.</summary>
    private const int SolSocket = 1, SoReuseaddr = 2, SoReuseport = 15;

    /// <summary>One socket for each family.</summary>
    private readonly List<Socket> held = [];

    /// <summary>Binds to the port, over the families its server listens on.</summary>
    /// <param name="port">The port. Its server listens on it still: held only once it was let go of, it could be another's already.</param>
    /// <param name="families">What the server listens on (<see cref="TestServer.Listening"/>: <see cref="ServerIo.Ipv4"/>, <see cref="ServerIo.Ipv6"/>); 0: it is stopped already, and nothing is held.</param>
    /// <exception cref="SocketException">The port is somebody else's already.</exception>
    public HeldPort(int port, uint families)
    {
        try
        {
            foreach ((uint family, IPAddress address) in new[] { (ServerIo.Ipv4, IPAddress.Loopback), (ServerIo.Ipv6, IPAddress.IPv6Loopback) })
            {
                if ((families & family) == 0)
                {
                    continue;
                }

                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                held.Add(socket);                                                   // (before anything can fail: closed below then)
                if (address.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    socket.DualMode = false;                                        // the server's IPv4 listener is on the port too
                }

                // The server's own listeners have it as well, so they bind beside this socket when they come back. (SO_REUSEADDR comes with .NET's bind of a TCP socket.)
                socket.SetRawSocketOption(SolSocket, SoReuseport, BitConverter.GetBytes(1));
                socket.Bind(new IPEndPoint(address, port));
            }
        }
        catch (SocketException)
        {
            Dispose();
            throw;
        }
    }

    /// <summary>Binds to the port of one of .NET's own sockets, a listener or a datagram socket, which goes on as if nobody were beside it.</summary>
    /// <remarks>
    /// Once that socket is closed whoever comes to the port is refused, as at the port of a process that is gone, and the kernel gives the number to nobody. Let go of for a moment it would be the next one's who asks for any port: with a
    /// program beside the suite that took each number as soon as it was free (2026-12-28), a client met silence where a refusal was due, and a tunnel "opened" at a server that no test had started.
    /// Over UDP this socket is connected to itself. The kernel has nobody there for anybody else then: what comes goes to the server's own socket while there is one, and is refused by ICMP behind it.
    /// </remarks>
    /// <param name="server">The socket, bound. It gets SO_REUSEPORT (UDP: SO_REUSEADDR) here and must not have it before: a socket that has it as it asks for any port may be given one that another such socket holds.</param>
    /// <exception cref="SocketException">The kernel refused it.</exception>
    public HeldPort(Socket server)
    {
        var place = (IPEndPoint)server.LocalEndPoint!;
        bool datagrams = server.SocketType == SocketType.Dgram;
        var socket = new Socket(place.AddressFamily, server.SocketType, server.ProtocolType);
        held.Add(socket);
        try
        {
            if (place.AddressFamily == AddressFamily.InterNetworkV6)
            {
                socket.DualMode = false;
            }

            // Two TCP sockets share a port on which one listens by SO_REUSEPORT alone; over UDP that would make a group of them, whose kernel shares the datagrams out.
            int option = datagrams ? SoReuseaddr : SoReuseport;
            server.SetRawSocketOption(SolSocket, option, BitConverter.GetBytes(1));
            socket.SetRawSocketOption(SolSocket, option, BitConverter.GetBytes(1));
            socket.Bind(place);
            if (datagrams)
            {
                socket.Connect(place);
            }
        }
        catch (SocketException)
        {
            Dispose();
            throw;
        }
    }

    /// <summary>Lets go of the port: whoever listens there goes on.</summary>
    public void Dispose()
    {
        foreach (Socket socket in held)
        {
            socket.Dispose();
        }

        held.Clear();
    }
}
