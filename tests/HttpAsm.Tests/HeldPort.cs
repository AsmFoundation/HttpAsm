using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// The TCP port of a stopped server, kept out of the kernel's choices until the server starts again: a socket bound to it that never listens (<see cref="TestServer.Stop"/>, <see cref="DeliveryServer.Stop"/>).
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
    /// <summary>SOL_SOCKET and SO_REUSEPORT, for which .NET has no name of its own.</summary>
    private const int SolSocket = 1, SoReuseport = 15;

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
