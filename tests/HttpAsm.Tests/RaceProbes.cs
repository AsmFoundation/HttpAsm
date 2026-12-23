using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4c) The TCP side of an origin that never says a word (<see cref="UpstreamRaceTests"/>): it accepts, reads,
/// and keeps for each connection when it came, when its first octet did, how many there were, and that the client closed it -
/// what a race's TCP side spends on an origin whose HTTP/3 answers. With <see cref="Fill"/> its queue is full, so the kernel
/// drops a client's SYN and the one sent again a second later finds room: a round trip of a second, made on loopback.
/// </summary>
internal sealed class TcpProbe : IDisposable
{
    /// <summary>One connection. Times are milliseconds of the probe's clock.</summary>
    internal sealed class Connection
    {
        /// <summary>When it was accepted.</summary>
        public double AcceptedAt { get; init; }

        /// <summary>When its first octet came, or null: none did.</summary>
        public double? FirstOctetAt { get; set; }

        /// <summary>The octets the client sent.</summary>
        public int Octets { get; set; }

        /// <summary>The client closed or reset it.</summary>
        public bool Closed { get; set; }
    }

    /// <summary>The listener.</summary>
    private readonly Socket listener;

    /// <summary>The probe's clock.</summary>
    private readonly Stopwatch clock = Stopwatch.StartNew();

    /// <summary>The connections, in the order they were accepted.</summary>
    private readonly List<Connection> connections = [];

    /// <summary>Every accepted socket and every filler, closed by <see cref="Dispose"/>.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>Listens on 127.0.0.1, and accepts unless told not to.</summary>
    /// <param name="port">The port (0: one the kernel chooses).</param>
    /// <param name="accept">Accept at once; false: <see cref="Fill"/>, then <see cref="Accept"/>, are the test's.</param>
    /// <exception cref="SocketException">The port is taken.</exception>
    public TcpProbe(int port = 0, bool accept = true)
    {
        listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            listener.Bind(new IPEndPoint(IPAddress.Loopback, port));
            listener.Listen(accept ? 128 : 0);
        }
        catch (SocketException)
        {
            listener.Dispose();
            throw;
        }

        Port = ((IPEndPoint)listener.LocalEndPoint!).Port;
        if (accept)
        {
            Accept();
        }
    }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>The connections so far (a copy of the list; each one's members move on).</summary>
    /// <returns>Them, oldest first.</returns>
    public List<Connection> Connections()
    {
        lock (connections)
        {
            return [.. connections];
        }
    }

    /// <summary>Fills the listener's queue (listen(0) holds one connection): a SYN that comes now is dropped.</summary>
    /// <returns>The connections made for it, the last - whose SYN was dropped, and comes again before any client's - among
    /// them: a client's is accepted after so many.</returns>
    /// <exception cref="InvalidOperationException">Twenty connections found room.</exception>
    public int Fill()
    {
        for (int i = 1; i <= 20; i++)
        {
            var filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            sockets.Add(filler);
            if (!filler.ConnectAsync(new IPEndPoint(IPAddress.Loopback, Port)).Wait(150))
            {
                return i;                                           // dropped: full
            }
        }

        throw new InvalidOperationException("the listener's queue never filled");
    }

    /// <summary>Accepts from here on, on a thread of the probe's.</summary>
    public void Accept() => Task.Factory.StartNew(AcceptAll, TaskCreationOptions.LongRunning);

    /// <summary>Stops listening and closes everything.</summary>
    public void Dispose()
    {
        listener.Dispose();
        foreach (Socket socket in sockets)
        {
            socket.Dispose();
        }
    }

    /// <summary>Accepts until disposed, each connection read on a thread of its own.</summary>
    private void AcceptAll()
    {
        while (true)
        {
            Socket socket;
            try
            {
                socket = listener.Accept();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                return;
            }

            sockets.Add(socket);
            var connection = new Connection { AcceptedAt = clock.Elapsed.TotalMilliseconds };
            lock (connections)
            {
                connections.Add(connection);
            }

            Task.Factory.StartNew(() => ReadAll(socket, connection), TaskCreationOptions.LongRunning);
        }
    }

    /// <summary>Reads one connection until its end.</summary>
    /// <param name="socket">The socket.</param>
    /// <param name="connection">What is kept of it.</param>
    private void ReadAll(Socket socket, Connection connection)
    {
        byte[] buffer = new byte[16384];
        try
        {
            while (socket.Receive(buffer) is var n and > 0)
            {
                connection.FirstOctetAt ??= clock.Elapsed.TotalMilliseconds;
                connection.Octets += n;
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // a reset, or the probe's own end
        }

        connection.Closed = true;
    }
}

/// <summary>
/// (M5's client, C4c) The UDP side of an origin that has no HTTP/3 though something holds the port: it counts who wrote to it -
/// a QUIC dial is a socket of its own, so a client address each - and answers nothing, or one octet that is no packet at
/// all: enough for a client to know that something is there.
/// </summary>
internal sealed class UdpProbe : IDisposable
{
    /// <summary>The socket.</summary>
    private readonly Socket socket;

    /// <summary>Whether each datagram is answered with an octet.</summary>
    private readonly bool answers;

    /// <summary>Who wrote, in the order they first did, and how many datagrams each.</summary>
    private readonly List<(EndPoint Client, int Datagrams)> clients = [];

    /// <summary>Binds and reads.</summary>
    /// <param name="port">The port (0: one the kernel chooses).</param>
    /// <param name="answers">Answer each datagram with one octet.</param>
    /// <exception cref="SocketException">The port is taken.</exception>
    public UdpProbe(int port = 0, bool answers = false)
    {
        this.answers = answers;
        socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.Bind(new IPEndPoint(IPAddress.Loopback, port));
        }
        catch (SocketException)
        {
            socket.Dispose();
            throw;
        }

        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        Task.Factory.StartNew(Read, TaskCreationOptions.LongRunning);
    }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>How many QUIC dials reached it.</summary>
    public int Clients => Datagrams().Length;

    /// <summary>The datagrams each dial sent so far: a handshake given up sends no more, one that goes on probes again.</summary>
    /// <returns>One count a dial, the first dial's first.</returns>
    public int[] Datagrams()
    {
        lock (clients)
        {
            return [.. clients.Select(c => c.Datagrams)];
        }
    }

    /// <summary>Closes the socket: from then on the port refuses (ICMP).</summary>
    public void Dispose() => socket.Dispose();

    /// <summary>Reads until disposed.</summary>
    private void Read()
    {
        byte[] buffer = new byte[65536];
        while (true)
        {
            try
            {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                socket.ReceiveFrom(buffer, ref from);
                lock (clients)
                {
                    int i = clients.FindIndex(c => c.Client.Equals(from));
                    if (i < 0)
                    {
                        clients.Add((from, 1));
                    }
                    else
                    {
                        clients[i] = (from, clients[i].Datagrams + 1);
                    }
                }

                if (answers)
                {
                    socket.SendTo("?"u8.ToArray(), from);
                }
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
            {
                // a client that closed since: its socket refused our octet
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                return;
            }
        }
    }
}

/// <summary>(M5's client, C4c) A TCP port held without a listener: every connection to it is refused, and nothing else of the
/// machine's can take it meanwhile.</summary>
internal sealed class TcpClosedPort : IDisposable
{
    /// <summary>The socket: bound, never listening.</summary>
    private readonly Socket socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

    /// <summary>Binds.</summary>
    /// <param name="port">The port (0: one the kernel chooses).</param>
    /// <exception cref="SocketException">The port is taken.</exception>
    public TcpClosedPort(int port = 0)
    {
        try
        {
            socket.Bind(new IPEndPoint(IPAddress.Loopback, port));
        }
        catch (SocketException)
        {
            socket.Dispose();
            throw;
        }

        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>Gives the port back.</summary>
    public void Dispose() => socket.Dispose();
}
