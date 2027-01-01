using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4c) Ports for the TCP side of an origin. A raced member dials QUIC at the same number, where a test means its own UDP
/// side to be, or nobody: refused, as an origin without HTTP/3 refuses it. A socket bound to port 0 gets a number of the kernel's
/// ephemeral range (32768 and up), and so do the QUIC servers of every test that runs beside this one, in this process or another: once
/// in some thousands of tests one of them had an origin's number, and answered its client (HearsAnAltsvcFrameOfItsOrigin, on both
/// backends at once - each was the other's stranger -, 2026-12-23). These numbers lie below that range.
/// A UDP side that no number was chosen for has one of these too, since 2027-01-01. In the kernel's range it is not only a server's port that others remember: a QUIC server goes on for
/// seconds sending to a client that has gone, and the next socket that the kernel gives that number has its packets (a probe that nobody was to dial had been, twice in one run on CI).
/// </summary>
internal static class OriginPorts
{
    /// <summary>The first of them.</summary>
    private const int First = 10_240;

    /// <summary>How many there are.</summary>
    private const int Count = 20_000;

    /// <summary>The last one given, from <see cref="First"/>: a place of its own for each process at first.</summary>
    private static int last = Random.Shared.Next(Count);

    /// <summary>Binds something to a port that nothing else holds, over TCP or UDP.</summary>
    /// <typeparam name="T">What is bound.</typeparam>
    /// <param name="bind">Binds it to a port, or throws <see cref="SocketException"/> with nothing left behind.</param>
    /// <returns>It.</returns>
    /// <exception cref="SocketException">No port of two hundred would do.</exception>
    public static T Bind<T>(Func<int, T> bind)
    {
        for (int attempt = 1; ; attempt++)
        {
            int port = First + (int)((uint)Interlocked.Increment(ref last) % Count);
            try
            {
                using (var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    udp.Bind(new IPEndPoint(IPAddress.Loopback, port));         // (a machine's service may be there)
                }

                return bind(port);
            }
            catch (SocketException) when (attempt < 200)
            {
                // taken: the next
            }
        }
    }

    /// <summary>Binds something to a port that its last holder just let go of, and asks again while it is still taken: a child process has a
    /// copy of every open socket between its fork and its exec, and a test beside this one may be starting one.</summary>
    /// <typeparam name="T">What is bound.</typeparam>
    /// <param name="port">The port, one of <see cref="Bind"/>'s: no other caller has it meanwhile.</param>
    /// <param name="bind">Binds it to the port, or throws <see cref="SocketException"/> with nothing left behind.</param>
    /// <returns>It.</returns>
    /// <exception cref="SocketException">The port was taken for five seconds, or could not be bound for another reason.</exception>
    public static T Again<T>(int port, Func<int, T> bind)
    {
        for (var clock = Stopwatch.StartNew(); ; Thread.Sleep(1))
        {
            try
            {
                return bind(port);
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse && clock.ElapsedMilliseconds < 5_000)
            {
                // still a child's
            }
        }
    }

    /// <summary>Waits until whoever dials a port of 127.0.0.1 is refused, once its listener was closed. A child process that a test beside
    /// this one starts has a copy of the listener between its fork and its exec: it lets clients in for as long, and they are reset as
    /// the child's program begins. One refusal is the end of it, for no later child has a copy.</summary>
    /// <param name="port">The port. Nobody else may listen there meanwhile, or the wait is in vain.</param>
    /// <exception cref="TimeoutException">Somebody was still let in after five seconds.</exception>
    /// <exception cref="SocketException">A dial failed for another reason than a refusal or a reset.</exception>
    public static void AwaitRefusal(int port)
    {
        for (var clock = Stopwatch.StartNew(); clock.ElapsedMilliseconds < 5_000; Thread.Sleep(1))
        {
            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                client.Connect(IPAddress.Loopback, port);
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
            {
                return;
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset)
            {
                // let in by a child, whose program began just then
            }
        }

        throw new TimeoutException($"port {port} still let clients in five seconds after its listener was closed");
    }

    /// <summary>A UDP socket on a loopback address.</summary>
    /// <param name="port">Its port; 0: one of these, to which no other test's datagrams go.</param>
    /// <param name="ipv6">On ::1 instead of 127.0.0.1.</param>
    /// <param name="room">Its receive buffer, octets; 0: the kernel's own.</param>
    /// <returns>It, bound.</returns>
    /// <exception cref="SocketException">The port is taken, or no port of two hundred would do.</exception>
    public static Socket Udp(int port = 0, bool ipv6 = false, int room = 0)
    {
        if (port == 0)
        {
            return Bind(free => Udp(free, ipv6, room));
        }

        var socket = new Socket(ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (room > 0)
            {
                socket.ReceiveBufferSize = room;
            }

            socket.Bind(new IPEndPoint(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, port));
            return socket;
        }
        catch (SocketException)
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>A port nothing holds at this moment, over TCP or UDP: for a server that makes its own sockets from a number. No other
    /// caller of this process is given it; another process's would have to begin at the same place.</summary>
    /// <returns>Its number.</returns>
    /// <exception cref="SocketException">No port of two hundred would do.</exception>
    public static ushort Free() => Bind(port =>
    {
        using var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        tcp.Bind(new IPEndPoint(IPAddress.Loopback, port));
        return (ushort)port;
    });
}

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

    /// <summary>The connections, in the order they were accepted. What the accepting thread and a look share goes under its lock.</summary>
    private readonly List<Connection> connections = [];

    /// <summary>Every accepted socket and every filler, closed by <see cref="Dispose"/>.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>It accepts from its beginning on: a look may connect behind the others (<see cref="Connections"/>).</summary>
    private readonly bool prompt;

    /// <summary>The ports from which looks have connected and which the accepting thread has not come to yet.</summary>
    private readonly HashSet<int> marks = [];

    /// <summary>The probe is closed: nobody comes to a look's connection any more.</summary>
    private bool closed;

    /// <summary>Listens on 127.0.0.1, and accepts unless told not to.</summary>
    /// <param name="accept">Accept at once; false: <see cref="Fill"/>, then <see cref="Accept"/>, are the test's.</param>
    public TcpProbe(bool accept = true)
    {
        listener = OriginPorts.Bind(port =>
        {
            var made = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                made.Bind(new IPEndPoint(IPAddress.Loopback, port));
                made.Listen(accept ? 128 : 0);
                return made;
            }
            catch (SocketException)
            {
                made.Dispose();
                throw;
            }
        });
        Port = ((IPEndPoint)listener.LocalEndPoint!).Port;
        prompt = accept;
        if (accept)
        {
            Accept();
        }
    }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>The connections so far (a copy of the list; each one's members move on).</summary>
    /// <remarks>
    /// All that were made before the call are in it, as with <see cref="UdpProbe.Datagrams"/>: the thread that accepts them may be held up, and a look that came before it saw one connection of two (found on 2026-12-28, by holding up
    /// listeners alone). So a look connects as well, behind them, and reads the list once the thread has come to that: a listener gives its connections in their order. Not where the test fills the queue itself (<see cref="Fill"/>): there
    /// a look's own would take the place that the client's is to find, and the list is what the thread has come to.
    /// </remarks>
    /// <returns>Them, oldest first.</returns>
    /// <exception cref="TimeoutException">The thread did not come to it within ten seconds.</exception>
    /// <exception cref="SocketException">The probe could not be connected to.</exception>
    public List<Connection> Connections()
    {
        lock (connections)
        {
            if (!prompt || closed)
            {
                return [.. connections];
            }
        }

        // It ends with a reset: a look repeated for seconds would leave a thousand closed connections in the kernel's table otherwise, for a minute each.
        using var mark = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { LingerState = new LingerOption(true, 0) };
        mark.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int from = ((IPEndPoint)mark.LocalEndPoint!).Port;
        lock (connections)
        {
            marks.Add(from);                                        // (before it connects: the thread may be there at once)
        }

        mark.Connect(IPAddress.Loopback, Port);
        lock (connections)
        {
            for (var waited = Stopwatch.StartNew(); marks.Contains(from) && !closed;)
            {
                if (waited.ElapsedMilliseconds > 10_000)
                {
                    throw new TimeoutException("the probe's thread did not come to the connections that were there within ten seconds");
                }

                Monitor.Wait(connections, 100);
            }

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
        lock (connections)
        {
            closed = true;                                          // (a look that waits is let go)
            Monitor.PulseAll(connections);
        }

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

            var connection = new Connection { AcceptedAt = clock.Elapsed.TotalMilliseconds };
            int from = ((IPEndPoint)socket.RemoteEndPoint!).Port;
            lock (connections)
            {
                if (marks.Remove(from))
                {
                    Monitor.PulseAll(connections);
                    socket.Dispose();
                    continue;                                       // a look's own, and nobody's dial
                }

                connections.Add(connection);
            }

            sockets.Add(socket);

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
/// (M5's client, C4c) The UDP side of an origin that has no HTTP/3 though something holds the port: it counts the dials that reached
/// it, each by the connection ID it drew (<see cref="Dial"/>), and answers nothing, or one octet that is no packet at
/// all: enough for a client to know that something is there.
/// </summary>
internal sealed class UdpProbe : IDisposable
{
    /// <summary>The socket.</summary>
    private readonly Socket socket;

    /// <summary>Whether each datagram is answered with an octet.</summary>
    private readonly bool answers;

    /// <summary>The dials that wrote, each by its mark (<see cref="Dial"/>), in the order they first did, and how many datagrams each. What the reader and a look share goes under its lock.</summary>
    private readonly List<(string Dial, int Datagrams)> clients = [];

    /// <summary>Sends the looks' own datagrams (<see cref="Datagrams"/>).</summary>
    private readonly Socket marker;

    /// <summary>What a look's datagram begins with, its number behind: eight octets drawn for this probe, so that nothing a client sends is taken for one.</summary>
    private readonly byte[] nonce = [.. Guid.NewGuid().ToByteArray().AsSpan(0, 8)];

    /// <summary>How many looks there were, and the last one whose datagram the reader has come to.</summary>
    private long looks, met;

    /// <summary>The probe is closed: its reader comes to nothing more.</summary>
    private bool closed;

    /// <summary>Binds and reads.</summary>
    /// <param name="port">The port (0: one that nobody else sends to, <see cref="OriginPorts"/>).</param>
    /// <param name="answers">Answer each datagram with one octet.</param>
    /// <param name="ipv6">On ::1 instead of 127.0.0.1.</param>
    /// <exception cref="SocketException">The port is taken.</exception>
    public UdpProbe(int port = 0, bool answers = false, bool ipv6 = false)
    {
        this.answers = answers;
        socket = OriginPorts.Udp(port, ipv6);
        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        marker = new Socket(socket.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        Task.Factory.StartNew(Read, TaskCreationOptions.LongRunning);
    }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>How many QUIC dials reached it: all whose first datagram had arrived by the call (<see cref="Datagrams"/>).</summary>
    /// <exception cref="TimeoutException">As <see cref="Datagrams"/>'s.</exception>
    public int Clients => Datagrams().Length;

    /// <summary>The datagrams each dial sent so far: a handshake given up sends no more, one that goes on probes again.</summary>
    /// <remarks>
    /// All that had arrived by the call is counted. The reader is a thread, and while the machine lets it wait a datagram lies unread in the socket: a look at that moment told less than had come, and the next look took the rest for
    /// news. (CI, 2026-12-28: a dial that had ended seemed to go on. The same look could have missed a dial that should never have come.) So each look sends a datagram of its own behind what is there, and reads the counts once the
    /// reader has come to it: a socket gives its datagrams in the order in which they arrived. Behind the probe's end a look tells what the reader had come to by then.
    /// </remarks>
    /// <returns>One count a dial, the first dial's first.</returns>
    /// <exception cref="TimeoutException">The reader did not come to it within ten seconds.</exception>
    public int[] Datagrams()
    {
        lock (clients)
        {
            byte[] mark = [.. nonce, .. new byte[8]];
            long look = ++looks;
            BinaryPrimitives.WriteInt64LittleEndian(mark.AsSpan(8), look);
            for (var clock = Stopwatch.StartNew(); !closed && met < look;)
            {
                if (clock.ElapsedMilliseconds > 10_000)
                {
                    throw new TimeoutException("the probe's reader did not come to what had arrived within ten seconds");
                }

                marker.SendTo(mark, socket.LocalEndPoint!);                 // (again after a while: a full socket drops it)
                Monitor.Wait(clients, 100);
            }

            return [.. clients.Select(c => c.Datagrams)];
        }
    }

    /// <summary>Closes the socket: from then on the port refuses (ICMP).</summary>
    public void Dispose()
    {
        lock (clients)
        {
            closed = true;                                                  // (a look that waits is let go: nobody comes to its datagram any more)
            Monitor.PulseAll(clients);
        }

        socket.Dispose();
        marker.Dispose();
    }

    /// <summary>
    /// Whose a datagram is: the Destination Connection ID's, which a dial draws at random and keeps until its server says something (RFC 9000 7.2), so for good here. Its address is no
    /// mark of it: a new socket may draw the port of one that is closed, once in some 28,000 dials (the ephemeral ports' number; 2 of 79,888 on purpose), and a test that waited for the
    /// second dial waited in vain (CI, 2026-12-27).
    /// </summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="from">Its sender's address: the mark of what does not begin with a long header (RFC 8999 5.1), which nothing that a dial sends before it is answered does.</param>
    /// <returns>The mark.</returns>
    private static string Dial(ReadOnlySpan<byte> datagram, EndPoint from) =>
        datagram.Length > 6 && datagram[0] >= 0x80 && datagram.Length >= 6 + datagram[5]
            ? Convert.ToHexString(datagram.Slice(6, datagram[5]))
            : from.ToString()!;

    /// <summary>Reads until disposed.</summary>
    private void Read()
    {
        byte[] buffer = new byte[65536];
        while (true)
        {
            try
            {
                EndPoint from = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
                int length = socket.ReceiveFrom(buffer, ref from);
                if (length == nonce.Length + 8 && buffer.AsSpan(0, nonce.Length).SequenceEqual(nonce))
                {
                    lock (clients)
                    {
                        met = BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(nonce.Length));
                        Monitor.PulseAll(clients);
                    }

                    continue;                                               // a look's own, and nobody's dial
                }

                string dial = Dial(buffer.AsSpan(0, length), from);
                lock (clients)
                {
                    int i = clients.FindIndex(c => c.Dial == dial);
                    if (i < 0)
                    {
                        clients.Add((dial, 1));
                    }
                    else
                    {
                        clients[i] = (dial, clients[i].Datagrams + 1);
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
    private readonly Socket socket;

    /// <summary>Binds.</summary>
    public TcpClosedPort()
    {
        socket = OriginPorts.Bind(port =>
        {
            var made = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                made.Bind(new IPEndPoint(IPAddress.Loopback, port));
                return made;
            }
            catch (SocketException)
            {
                made.Dispose();
                throw;
            }
        });
        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>Gives the port back.</summary>
    public void Dispose() => socket.Dispose();
}
