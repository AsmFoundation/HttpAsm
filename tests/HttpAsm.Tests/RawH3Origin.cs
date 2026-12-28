using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4a) An HTTP/3 origin on 127.0.0.1 whose every connection a test scripts frame by frame - the server the
/// upstream client's hard cases need (<see cref="UpstreamH3Tests"/>), where ours never breaks a rule: the server side is the
/// library's own I/O-free QUIC connection, the HTTP/3 octets the test's. Beside <see cref="H3ScriptServer"/>, which serves
/// the one connection a blocking client makes, this one takes as many as come - a client that goes again after GOAWAY, a
/// refused stream or a broken connection makes another -, each a <see cref="H3Peer"/> numbered from 1 in the order it came,
/// and can lose datagrams on the way (<see cref="Lose"/>). One thread runs them all; the scripts run on it.
/// </summary>
internal sealed unsafe class RawH3Origin : IDisposable
{
    /// <summary>Guards the connections between the origin's thread and the test's.</summary>
    private readonly Lock gate = new();

    /// <summary>The socket, bound to a loopback port the kernel chose.</summary>
    private readonly Socket socket;

    /// <summary>The protocols and the resumption world.</summary>
    private readonly QuicWorld world;

    /// <summary>The server's configuration.</summary>
    private readonly QuicSide side;

    /// <summary>The script: each request taken whole (or at its HEADERS, for an early origin).</summary>
    private readonly Action<H3Peer, H3ScriptRequest> answer;

    /// <summary>The test's own work at a handshake's end (null: none).</summary>
    private readonly Action<H3Peer>? connected;

    /// <summary>Whether requests go to the script at their HEADERS rather than their FIN.</summary>
    private readonly bool early;

    /// <summary>The connections, in the order they came.</summary>
    private readonly List<H3Peer> peers = [];

    /// <summary>The thread that runs them.</summary>
    private readonly Thread thread;

    /// <summary>Set by <see cref="Dispose"/>: the thread ends.</summary>
    private volatile bool stopping;

    /// <summary>Datagrams counted for <see cref="Lose"/>: from the clients, and to them.</summary>
    private int fromClients, toClients;

    /// <summary>Starts the origin: the socket bound, the thread waiting for clients.</summary>
    /// <param name="answer">The script: called on the origin's thread with each request.</param>
    /// <param name="settings">The control stream's SETTINGS pairs (none given: an empty SETTINGS); null: no control stream -
    /// the client never waits for one (RFC 9114 7.2.4.2).</param>
    /// <param name="parameters">Changes the server's transport parameters (null: <see cref="QuicSide.DefaultParams"/>) - its
    /// stream limit, its windows, its idle timeout.</param>
    /// <param name="connected">Runs once a connection's handshake completed, after its control stream opened: a test's own
    /// unidirectional streams go there. Null: nothing.</param>
    /// <param name="early">Hand each request over as soon as its HEADERS came whole (its body still coming), not at its
    /// FIN.</param>
    /// <param name="protocols">The protocols the server's TLS chooses from (null: "h3").</param>
    /// <param name="ipv6">Listen on ::1 instead of 127.0.0.1.</param>
    /// <param name="port">(C4c) The UDP port, a TCP side's own (0: one the kernel chooses).</param>
    /// <param name="streams">The streams a connection has room for (config.streams).</param>
    /// <param name="tls">(C4c) Changes the server's TLS configuration before it is initialized (null: as it is).</param>
    /// <param name="credential">(C4c) Its key and certificate (null: the tests' P-256).</param>
    /// <param name="versions">(C4e) The QUIC versions it speaks, the one it prefers first (null: version 1 alone).</param>
    /// <param name="flight">(C4h) The packets it may have in flight (config.flight; 0: the library's 256).</param>
    /// <exception cref="InvalidOperationException">The library refused the server's configuration.</exception>
    /// <exception cref="SocketException">The port is taken.</exception>
    public RawH3Origin(Action<H3Peer, H3ScriptRequest> answer, (ulong Id, ulong Value)[]? settings = null,
        Func<QuicParams, QuicParams>? parameters = null, Action<H3Peer>? connected = null, bool early = false,
        IReadOnlyList<string>? protocols = null, bool ipv6 = false, int port = 0, uint streams = 64, ConfigSetter? tls = null,
        TlsInteropTests.Credential? credential = null, uint[]? versions = null, uint flight = 0)
    {
        // The port first: a test that finds it taken makes another origin, and nothing here was made for this one yet.
        socket = new Socket(ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
        {
            ReceiveBufferSize = 1 << 22,
        };
        try
        {
            socket.Bind(new IPEndPoint(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, port));
        }
        catch (SocketException)
        {
            socket.Dispose();
            throw;
        }

        this.answer = answer;
        Settings = settings;
        this.connected = connected;
        this.early = early;
        world = new QuicWorld(Protocols.List([.. protocols ?? H3ClientTests.H3]));
        QuicParams given = parameters?.Invoke(QuicSide.DefaultParams()) ?? QuicSide.DefaultParams();
        side = new QuicSide(world, server: true, versions: versions, parameters: given, configure: c =>
        {
            c->Streams = streams;
            c->Segments = 1024;                                     // an answer written octet by octet
            c->Mtu = 1500;
            c->Flight = flight;
        }, credential: credential, serverTls: tls);
        if (side.TlsAnswer != 0 || side.Answer != 0)
        {
            throw new InvalidOperationException($"the origin's configuration: TLS {side.TlsAnswer}, QUIC {side.Answer}");
        }

        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        thread = new Thread(Run) { IsBackground = true, Name = "h3-origin" };
        thread.Start();
    }

    /// <summary>The SETTINGS its control stream carries, opened as a handshake ends (null: no control stream - a test may open one itself,
    /// <see cref="H3Peer.Tell"/>). Changed under <see cref="Do"/>: the origin's thread reads it.</summary>
    public (ulong Id, ulong Value)[]? Settings { get; set; }

    /// <summary>(C4e) Its control stream opens as soon as the client's hello came whole, so that <see cref="Settings"/> goes in the server's
    /// first flight (RFC 9001 5.7: a server may send before the handshake ends) and reaches the client before any ticket does; else
    /// it opens as the handshake ends, and a ticket comes first. Set it before the connection it is for begins.</summary>
    public bool TellsEarly { get; set; }

    /// <summary>(C5) The error of QUIC's (RFC 9000 20.1) that each connection is closed with as soon as its first datagram came, inside its handshake (10.2.3: in an Initial packet). Null: none is. Set it before the connection it is
    /// for begins.</summary>
    public ulong? RefusesWith { get; set; }

    /// <summary>The empty SETTINGS most tests' control stream carries.</summary>
    public static (ulong Id, ulong Value)[] NoSettings { get; } = [];

    /// <summary>The origin's UDP port.</summary>
    public int Port { get; }

    /// <summary>(M5's client, C5) Keeps the port this origin's own beyond its end: disposed of, it is refused there (ICMP), as a server whose process is gone. Ask for it before the first client comes.</summary>
    /// <remarks>Without it the number is free as soon as the origin closes its socket, and a client of another test may be given it: it takes in what this test's client sends, and says nothing.</remarks>
    /// <returns>What holds the port, for the test to dispose of.</returns>
    /// <exception cref="SocketException">The kernel refused it.</exception>
    public HeldPort KeepPort() => new(socket);

    /// <summary>What the origin's thread threw (it ended then), or null.</summary>
    public Exception? Failure { get; private set; }

    /// <summary>(C5) For a script that goes by more than a request's coming: called on the origin's thread at each of its turns - ten milliseconds apart at the most - for every connection, with what
    /// happened to it since the turn before (often nothing). What it writes leaves with the same turn. Null: nothing is called.</summary>
    public Action<H3Peer, IReadOnlyList<QuicSeen>>? Turn { get; init; }

    /// <summary>Whether a datagram is lost: from a client (true) or to one, and its count in that direction from 1. Set it
    /// before the first request; null: none is.</summary>
    public Func<bool, int, bool>? Lose { get; set; }

    /// <summary>(C4g) Judges each datagram to a client by its octets, besides <see cref="Lose"/>: true loses it. It runs on the origin's thread, so a
    /// script may set it for the answer it is about to write. Null: none is lost so.</summary>
    public Func<byte[], bool>? LoseSent { get; set; }

    /// <summary>(C4c) The origin hears nothing and says nothing while this is set, as behind a network that broke - what waits in its socket
    /// as this ends included. A <see cref="Lose"/> that a test flips judges a datagram when the origin's thread gets to it, which may
    /// be after the flip: the last datagrams of a dial that was given up then made a connection of their own
    /// (UpstreamH3Tests.KeepsToTheUpstreamsOwnTimes, twice in CI, 2026-12-23).</summary>
    public bool Deaf
    {
        get => deaf;
        set
        {
            lock (gate)
            {
                byte[] unheard = new byte[65536];
                while (deaf && !value && socket.Available > 0)
                {
                    EndPoint from = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
                    socket.ReceiveFrom(unheard, ref from);
                }

                deaf = value;
            }
        }
    }

    /// <summary><see cref="Deaf"/>, read under the gate by whoever sends or receives.</summary>
    private volatile bool deaf;

    /// <summary>(M5's client, C4h) How much later than it is sent each datagram to a client goes out, in milliseconds, in order: an origin that far away. Set before the
    /// first request.</summary>
    public int DelayMs { get; init; }

    /// <summary>The datagrams on that way, under the gate: when each is due, its octets, its client.</summary>
    private readonly Queue<(ulong Due, byte[] Datagram, EndPoint Client)> way = new();

    /// <summary>(C4c) The one client whose datagrams are still read - every other's are lost -, or null: every client's.</summary>
    public IPEndPoint? Only { get; set; }

    /// <summary>(C4c) The origin does nothing while this is set: it reads no datagram and runs no timer, and what comes waits in its
    /// socket - so a test says when a handshake goes on, where a datagram lost (<see cref="Lose"/>) comes again a probe timeout
    /// later, a second at first. <see cref="Do"/> works all the same.</summary>
    public bool Asleep
    {
        get => asleep;
        set => asleep = value;
    }

    /// <summary><see cref="Asleep"/>, read by the origin's thread.</summary>
    private volatile bool asleep;

    /// <summary>The process's monotonic clock in microseconds (the connections').</summary>
    private static ulong Now => QuicUdpClient.Now;

    /// <summary>The connections so far, in the order they came.</summary>
    /// <returns>A copy of the list.</returns>
    public List<H3Peer> Peers()
    {
        lock (gate)
        {
            return [.. peers];
        }
    }

    /// <summary>Waits until a connection's events hold one the condition takes - the client's STOP_SENDING, its close -, or
    /// any connection's when none is named.</summary>
    /// <param name="condition">The condition.</param>
    /// <param name="what">What is waited for, for the timeout's message.</param>
    /// <param name="peer">The connection's number, or 0 for any.</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <returns>The first event it took.</returns>
    /// <exception cref="TimeoutException">None came in time.</exception>
    public QuicSeen Await(Func<QuicSeen, bool> condition, string what, int peer = 0, int timeoutMs = 10_000)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            List<QuicSeen> events;
            lock (gate)
            {
                events = [.. peers.Where(p => peer == 0 || p.Number == peer).SelectMany(p => p.Connection.Events)];
            }

            if (events.FirstOrDefault(condition) is { } seen)
            {
                return seen;
            }

            if (clock.ElapsedMilliseconds > timeoutMs || Failure is not null)
            {
                throw new TimeoutException($"{what} did not come within {timeoutMs} ms (origin failure: {Failure?.Message}; events: "
                    + string.Join(", ", events.Select(e => $"{e.Kind}/{e.A}/{e.B}")) + ")");
            }

            Pause.AtLeast(2);
        }
    }

    /// <summary>Waits for a connection's end and gives the code it ended with (an application's or a transport's).</summary>
    /// <param name="peer">The connection's number.</param>
    /// <returns>Its CLOSED event's code.</returns>
    public ulong CloseCode(int peer = 1) => Await(e => e.Kind == QuicApi.EventClosed, $"connection {peer}'s close", peer).A;

    /// <summary>The codes the clients' RESET_STREAM and STOP_SENDING frames carried so far, on every connection. From any
    /// thread.</summary>
    /// <returns>One for each stream's direction ended so, in the order they came, a connection after the other.</returns>
    public List<ulong> CancelCodes()
    {
        lock (gate)
        {
            return [.. peers.SelectMany(p => p.Connection.Events)
                .Where(e => e.Kind is QuicApi.EventStreamReset or QuicApi.EventStopSending).Select(e => e.B)];
        }
    }

    /// <summary>Runs a test's own work on a connection from the test's thread, under the lock the origin's thread holds for
    /// every call it makes, and sends what it left due.</summary>
    /// <param name="work">The work.</param>
    /// <param name="peer">The connection's number.</param>
    public void Do(Action<H3Peer> work, int peer = 1)
    {
        lock (gate)
        {
            work(peers[peer - 1]);
            peers[peer - 1].Flush();
        }
    }

    /// <summary>(C4c) Sends a connection's client a stateless reset (RFC 9000 10.3): what a server that lost the connection's state -
    /// it started again - answers its packets with. The token is the handshake connection ID's, which the origin's transport
    /// parameters told the client; the origin's own connection goes on as if nothing were sent.</summary>
    /// <param name="peer">The connection's number.</param>
    /// <exception cref="InvalidOperationException">The library refused to make the reset.</exception>
    public void StatelessReset(int peer = 1)
    {
        lock (gate)
        {
            byte[] id = peers[peer - 1].Connection.Scid;
            byte[] token = new byte[16];
            byte[] reset = new byte[64];
            long made;
            fixed (byte* k = side.ResetKeyOctets, i = id, t = token, r = reset)
            {
                Native.QuicResetToken(k, 32, i, (nuint)id.Length, t);
                made = Native.QuicStatelessReset(t, 44, side.Config->Random, side.Config->RandomContext, r, 64);
            }

            if (made <= 0)
            {
                throw new InvalidOperationException($"httpasm_quic_stateless_reset: {made}");
            }

            socket.SendTo(reset[..(int)made], peers[peer - 1].Client);
        }
    }

    /// <summary>What every connection's origin side holds now, for a test's failure message: its state, its recovery (what is
    /// in flight, the probe backoff), its reassembly pool, its next deadline, the events it told, the requests it got.</summary>
    /// <returns>A line a connection.</returns>
    public string Describe()
    {
        lock (gate)
        {
            ulong now = Now;
            return string.Join('\n', peers.Select(p => $"connection {p.Number}: {QuicLoss.Describe(p.Connection.Connection, now)}; "
                + $"{QuicLoss.Handshakes(p.Connection.Connection)}; "
                + $"{QuicLoss.Pool(p.Connection.Connection)}; deadline {(long)(p.Connection.TimerDeadline() - now)} us on; "
                + $"{p.Connection.Events.Count} events; requests {string.Join(' ', p.Requests.Select(r => $"{r.Path}({r.Stream})"))}; "
                + $"unfinished {string.Join(' ', p.Unfinished())}"))
                + $"\n{fromClients} datagrams from clients, {toClients} to them; thread {(thread.IsAlive ? "running" : "ended")}; {Failure}";
        }
    }

    /// <summary>What the origin's thread met, thrown on the test's (a script's failed assertion among it).</summary>
    public void AssertNoFailure() => Assert.True(Failure is null, Failure?.ToString());

    /// <summary>Stops the thread and frees the connections, the socket and the configurations.</summary>
    public void Dispose()
    {
        stopping = true;
        thread.Join();
        foreach (H3Peer peer in peers)
        {
            peer.Dispose();
        }

        socket.Dispose();
        side.Dispose();
        world.Dispose();
    }

    /// <summary>Whether what comes is consumed at once, so that the windows move on (the default); false: only what a test
    /// consumes itself. Set with the origin: a connection's first requests come in the same turn as its handshake's end, so a
    /// script that turned consuming off when it connected would find octets consumed already.</summary>
    public bool Consumes { get; init; } = true;

    /// <summary>Sends one datagram to a client, unless the test loses it.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="client">The client.</param>
    internal void SendOne(byte[] datagram, EndPoint client)
    {
        toClients++;
        if (!deaf && Lose?.Invoke(false, toClients) != true && LoseSent?.Invoke(datagram) != true)
        {
            if (DelayMs > 0)
            {
                way.Enqueue((Now + ((ulong)DelayMs * 1000), datagram, client));
                return;
            }

            socket.SendTo(datagram, client);
        }
    }

    /// <summary>The thread: datagrams taken as they come - a new address's first one a new connection -, every connection's
    /// events handled, its bursts sent, its timers run when due, until <see cref="Dispose"/>.</summary>
    private void Run()
    {
        byte[] buffer = new byte[65536];
        try
        {
            while (!stopping)
            {
                if (asleep)
                {
                    Pause.AtLeast(1);
                    continue;
                }

                ulong deadline = ulong.MaxValue;
                lock (gate)
                {
                    foreach (H3Peer peer in peers)
                    {
                        if (peer.Connection.TimerDeadline() <= Now)
                        {
                            peer.Connection.Expire(Now);
                        }

                        peer.Handle();
                        peer.Flush();
                        deadline = Math.Min(deadline, peer.Connection.TimerDeadline());
                    }

                    for (; way.TryPeek(out var first); way.Dequeue())
                    {
                        if (first.Due > Now)
                        {
                            deadline = Math.Min(deadline, first.Due);
                            break;
                        }

                        socket.SendTo(first.Datagram, first.Client);
                    }
                }

                ulong now = Now;
                int waitUs = deadline <= now ? 0 : (int)Math.Min(deadline - now, 10_000);
                if (!socket.Poll(waitUs, SelectMode.SelectRead))
                {
                    continue;
                }

                for (int i = 0; i < 64 && !asleep; i++)
                {
                    lock (gate)
                    {
                        if (socket.Available == 0)                  // (asked under the gate: Deaf's end empties the socket too)
                        {
                            break;
                        }

                        EndPoint from = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
                        int n = socket.ReceiveFrom(buffer, ref from);
                        fromClients++;
                        if (!deaf && Lose?.Invoke(true, fromClients) != true && (Only is null || Only.Equals(from)))
                        {
                            Take(buffer[..n], (IPEndPoint)from);
                        }
                    }
                }
            }
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            Failure = e;                                            // (a script's assertion too: AssertNoFailure rethrows it)
        }
    }

    /// <summary>One datagram: to its connection, or a new one's first.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="from">The client's address.</param>
    private void Take(byte[] datagram, IPEndPoint from)
    {
        // The newest of that address. A new client's socket may draw the port of one whose connection is over - once in some
        // 28,000 dials, the ephemeral ports' number -: its Initial begins a connection of its own, where the old one would drop
        // it and the dial time out. While the old connection is closing yet, for three probe timeouts behind its close, its own
        // client may send an Initial again: only one that names itself otherwise is another client.
        H3Peer? peer = peers.LastOrDefault(p => p.Client.Equals(from));
        bool reused = datagram.Length >= 1200 && (datagram[0] & 0xC0) == 0xC0 && (peer?.Connection.State >= QuicApi.StateDraining
            || (peer?.Connection.State == QuicApi.StateClosing && !SourceId(datagram).SequenceEqual(SourceId(peer.First))));
        if (peer is not null && !reused)
        {
            peer.Connection.Receive(datagram, Now);
            TellEarly(peer);
            return;
        }

        QuicPath path = QuicUdpClient.MakePath((IPEndPoint)socket.LocalEndPoint!, from);
        byte[] first = [.. datagram];                               // (opened in place)
        QuicEndpoint accepted = QuicEndpoint.Accept(side, datagram, Now, path);
        if (accepted.StartAnswer == -1)
        {
            accepted.Dispose();                                     // a closed connection's last datagram, say: no Initial
            return;
        }

        accepted.AutoConsume = Consumes;
        peer = new H3Peer(this, peers.Count + 1, accepted, from, first);
        peers.Add(peer);
        TellEarly(peer);
        if (RefusesWith is { } error)
        {
            Assert.Equal(0, accepted.Close(error, application: false));
        }
    }

    /// <summary>The connection ID that the sender of a long header gave itself (RFC 9000 17.2): the same in every Initial of one client.</summary>
    /// <param name="datagram">A datagram that begins with a long header, 1,200 octets at the least: whatever lengths it names lie within it.</param>
    /// <returns>The ID; empty for a client that has none.</returns>
    private static ReadOnlySpan<byte> SourceId(ReadOnlySpan<byte> datagram)
    {
        int at = 6 + datagram[5];                                   // (behind the first octet, the version, and the destination's ID)
        return datagram.Slice(at + 1, datagram[at]);
    }

    /// <summary>A connection's SETTINGS before its handshake ends, when they are asked for so (<see cref="TellsEarly"/>): with the datagram that
    /// ends the client's hello, for no stream opens before it.</summary>
    /// <param name="peer">The connection.</param>
    private void TellEarly(H3Peer peer)
    {
        if (TellsEarly && Settings is not null && peer.Control is null && peer.Connection.OpenStream(unidirectional: true) is >= 0 and var stream)
        {
            peer.Control = (ulong)stream;
            peer.Write((ulong)stream, [.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Settings(Settings)], fin: false);
        }
    }

    /// <summary>A connection's handshake ended: its control stream, then the test's own work - unless the client left again
    /// already, in the datagrams of the same turn (a raced connection past its lifetime does): nothing can be opened then.</summary>
    /// <param name="peer">The connection.</param>
    internal void OnConnected(H3Peer peer)
    {
        if (peer.Connection.State >= QuicApi.StateDraining)
        {
            return;
        }

        if (Settings is not null && peer.Control is null)
        {
            peer.Tell(Settings);
        }

        connected?.Invoke(peer);
    }

    /// <summary>A request to the script.</summary>
    /// <param name="peer">Its connection.</param>
    /// <param name="request">The request.</param>
    internal void OnRequest(H3Peer peer, H3ScriptRequest request) => answer(peer, request);

    /// <summary>Whether requests are handed over at their HEADERS.</summary>
    internal bool Early => early;

    /// <summary>The lock the origin's thread holds for every call it makes: what a peer's reads for a test's thread take too
    /// (the same thread may take it again).</summary>
    internal Lock Gate => gate;
}

/// <summary>
/// (M5's client, C4a) One connection a <see cref="RawH3Origin"/> serves: its QUIC endpoint, the requests it carried, and a
/// script's way to answer them octet by octet. Every member runs on the origin's thread, or under
/// <see cref="RawH3Origin.Do"/>.
/// </summary>
internal sealed class H3Peer : IDisposable
{
    /// <summary>Its origin.</summary>
    private readonly RawH3Origin origin;

    /// <summary>The server's QPACK encoder: the static table alone, strings as they are.</summary>
    private readonly QpackEncoder encoder = new(0, 0, 0);

    /// <summary>The server's QPACK decoder for the requests: no table (the client never inserts).</summary>
    private readonly QpackDecoder decoder = new(0, 0);

    /// <summary>Each request stream's octets so far.</summary>
    private readonly Dictionary<ulong, List<byte>> octets = [];

    /// <summary>The requests handed to the script already.</summary>
    private readonly HashSet<ulong> given = [];

    /// <summary>The request streams whose FIN came, their octets all in <see cref="octets"/>, and when (<see cref="Stopwatch.GetTimestamp"/>).</summary>
    private readonly Dictionary<ulong, long> ended = [];

    /// <summary>When the connection closed (<see cref="Stopwatch.GetTimestamp"/>); null: it has not.</summary>
    private long? closed;

    /// <summary>The events handled so far.</summary>
    private int handled;

    /// <summary>Takes an accepted connection.</summary>
    /// <param name="origin">Its origin.</param>
    /// <param name="number">Its number, from 1.</param>
    /// <param name="connection">The connection (disposed with this).</param>
    /// <param name="client">The client's address.</param>
    /// <param name="first">Its first datagram.</param>
    public H3Peer(RawH3Origin origin, int number, QuicEndpoint connection, IPEndPoint client, byte[] first)
    {
        this.origin = origin;
        Number = number;
        Connection = connection;
        Client = client;
        First = first;
    }

    /// <summary>Its number, from 1 in the order the connections came.</summary>
    public int Number { get; }

    /// <summary>The QUIC connection.</summary>
    public QuicEndpoint Connection { get; }

    /// <summary>The client's address.</summary>
    public IPEndPoint Client { get; }

    /// <summary>(C4e) The client's first datagram as it came: its Initial packet's header says which address token it brought.</summary>
    public byte[] First { get; }

    /// <summary>Opens its control stream, SETTINGS first (RFC 9114 6.2.1).</summary>
    /// <param name="settings">The settings.</param>
    public void Tell((ulong Id, ulong Value)[] settings) =>
        Control = OpenUni([.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Settings(settings)]);

    /// <summary>Our control stream (null until the handshake ended, or without one).</summary>
    public ulong? Control { get; set; }

    /// <summary>Every request handed to the script, in order.</summary>
    public List<H3ScriptRequest> Requests { get; } = [];

    /// <summary>A HEADERS frame of the fields (names as given: malformed ones too), encoded against the static
    /// table.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The fields, in order.</param>
    /// <returns>The frame.</returns>
    public byte[] Head(ulong stream, params (string Name, string Value)[] fields) => H3Wire.Frame(H3.Headers, Section(stream, fields));

    /// <summary>The fields as an encoded field section, no frame around it.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The fields, in order.</param>
    /// <returns>The section.</returns>
    public byte[] Section(ulong stream, params (string Name, string Value)[] fields) =>
        encoder.Encode(stream, [.. fields.Select(f => new HpackField(f.Name, f.Value))]);

    /// <summary>A DATA frame.</summary>
    /// <param name="content">Its payload.</param>
    /// <returns>The frame.</returns>
    public static byte[] Data(params byte[] content) => H3Wire.Frame(H3.Data, content);

    /// <summary>Writes octets on a stream.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="content">The octets.</param>
    /// <param name="fin">Whether its FIN follows them.</param>
    /// <exception cref="InvalidOperationException">The connection refused the write.</exception>
    public void Write(ulong stream, byte[] content, bool fin = true)
    {
        int answered = Connection.Write(stream, content, fin);
        if (answered != 0)
        {
            throw new InvalidOperationException($"httpasm_quic_stream_write({stream}): {answered}");
        }
    }

    /// <summary>A whole answer: its head, a DATA frame when it has content, the FIN. One to a request that its client took back
    /// goes nowhere: where this thread had no turn for a while, the STOP_SENDING is here as soon as the request is. (So it is behind
    /// a race that TCP won: the client takes back what had gone in QUIC's early data too, and says so along with its next request.)</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="content">The content (empty: no DATA frame).</param>
    /// <param name="status">The status.</param>
    /// <param name="fields">More fields.</param>
    /// <exception cref="InvalidOperationException">The connection refused it for another reason.</exception>
    public void Answer(ulong stream, byte[] content, int status = 200, params (string Name, string Value)[] fields)
    {
        int answered = Connection.Write(stream, [.. Head(stream, [(":status", $"{status}"), .. fields]), .. content.Length > 0 ? Data(content) : []], fin: true);
        if (answered != 0 && !Connection.Events.Exists(e => e.Kind == QuicApi.EventStopSending && e.A == stream))
        {
            throw new InvalidOperationException($"httpasm_quic_stream_write({stream}): {answered}");
        }
    }

    /// <summary>Opens a unidirectional stream of the origin's and writes octets on it.</summary>
    /// <param name="content">The octets (its type first, as the test wants it).</param>
    /// <param name="fin">Whether its FIN follows them.</param>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened or written.</exception>
    public ulong OpenUni(byte[] content, bool fin = false)
    {
        long stream = Connection.OpenStream(unidirectional: true);
        if (stream < 0)
        {
            throw new InvalidOperationException($"no unidirectional stream: {stream}");
        }

        Write((ulong)stream, content, fin);
        return (ulong)stream;
    }

    /// <summary>Sends what the connection has due now: the writes made so far go in datagrams of their own, so the client
    /// meets them apart from the writes after.</summary>
    public void Flush()
    {
        foreach ((byte[] datagram, QuicPath _) in Connection.SendAll(QuicUdpClient.Now))
        {
            origin.SendOne(datagram, Client);
        }
    }

    /// <summary>Sends the client one datagram of the test's own - no packet at all, say - past the connection.</summary>
    /// <param name="datagram">Its octets (none: an empty datagram).</param>
    public void SendRaw(byte[] datagram) => origin.SendOne(datagram, Client);

    /// <summary>Sends the client a 1-RTT packet of frames the library's own server would never write, sealed under the
    /// connection's real key, the next of its own numbers.</summary>
    /// <param name="frames">The frames (padded to 32 octets).</param>
    /// <exception cref="InvalidOperationException">The connection has no 1-RTT key yet.</exception>
    public unsafe void Forge(byte[] frames)
    {
        (byte[] secret, int suite) = Connection.Secret(3, write: true) ?? throw new InvalidOperationException("no 1-RTT secret yet");
        SendRaw(QuicWire.Short(QuicApi.V1, QuicLoss.PeerId(Connection.Connection), QuicLoss.TakeNumber(Connection.Connection),
            [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite, secret));
    }

    /// <summary>What the connection met so far: a copy, for the connection's own list (<see cref="QuicEndpoint.Events"/>) grows on the
    /// origin's thread, an acknowledgment behind the last answer among it, and a test that walks it meanwhile ends with "Collection was
    /// modified". From any thread.</summary>
    /// <returns>The events, in the order they came.</returns>
    public List<QuicSeen> Seen()
    {
        lock (origin.Gate)
        {
            return [.. Connection.Events];
        }
    }

    /// <summary>The octets a request stream carried so far, as they came. From any thread.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>A copy.</returns>
    public byte[] Raw(ulong stream)
    {
        lock (origin.Gate)
        {
            return octets.TryGetValue(stream, out List<byte>? so) ? [.. so] : [];
        }
    }

    /// <summary>(C4e) What each of the client's unidirectional streams of a type (RFC 9114 6.2) carried so far, its type left out: one entry a
    /// stream, so a second control stream shows. From any thread.</summary>
    /// <param name="type">The type, one octet's (<see cref="H3.ControlStream"/>).</param>
    /// <returns>The octets, in the order the streams began.</returns>
    public List<byte[]> Unidirectional(ulong type)
    {
        lock (origin.Gate)
        {
            return [.. Connection.Events.Where(e => e.Kind == QuicApi.EventStream && e.A % 4 == 2).GroupBy(e => e.A)
                .Select(stream => stream.SelectMany(e => e.Data ?? []).ToArray()).Where(sent => sent.Length > 0 && sent[0] == type).Select(sent => sent[1..])];
        }
    }

    /// <summary>The request a stream carried so far: its HEADERS decoded, its DATA joined. From any thread.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The request (no fields until its HEADERS came whole).</returns>
    public H3ScriptRequest Request(ulong stream)
    {
        lock (origin.Gate)
        {
            return Parse(stream, Raw(stream));
        }
    }

    /// <summary>Whether a request stream's FIN came, and every octet before it can be read (<see cref="Raw"/>): the
    /// connection's own events say so a moment sooner, before the origin's thread kept their octets. From any thread.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>True once it did.</returns>
    public bool Ended(ulong stream)
    {
        lock (origin.Gate)
        {
            return ended.ContainsKey(stream);
        }
    }

    /// <summary>How long behind a request stream's FIN the connection closed, by when the origin's thread met the two: a test that looks for each of them itself is late for the first by as much as it was away, and then the time between them is short.
    /// Waits for both, ten seconds at most. From any thread.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The time.</returns>
    /// <exception cref="TimeoutException">One of them did not come.</exception>
    public TimeSpan ClosedBehind(ulong stream)
    {
        TimeSpan? behind = null;
        return SpinWait.SpinUntil(() =>
        {
            lock (origin.Gate)
            {
                behind = closed is { } at && ended.TryGetValue(stream, out long end) ? Stopwatch.GetElapsedTime(end, at) : null;
            }

            return behind is not null;
        }, 10_000) ? behind!.Value : throw new TimeoutException($"stream {stream}'s end or its connection's did not come within 10 s: {origin.Describe()}");
    }

    /// <summary>The request streams that began and whose FIN has not come.</summary>
    /// <returns>Each one's number and octets so far.</returns>
    internal IEnumerable<string> Unfinished() => octets.Where(o => !given.Contains(o.Key)).Select(o => $"{o.Key}:{o.Value.Count}");

    /// <summary>The events not handled yet: the handshake's end, the requests.</summary>
    internal void Handle()
    {
        List<QuicSeen> events = Connection.Events;
        int before = handled;
        for (; handled < events.Count; handled++)
        {
            QuicSeen e = events[handled];
            if (e.Kind == QuicApi.EventConnected)
            {
                origin.OnConnected(this);
            }
            else if (e.Kind == QuicApi.EventClosed)
            {
                closed ??= Stopwatch.GetTimestamp();
            }
            else if (e.Kind == QuicApi.EventStream && e.A % 4 == 0)
            {
                if (!octets.TryGetValue(e.A, out List<byte>? so))
                {
                    octets[e.A] = so = [];
                }

                so.AddRange(e.Data ?? []);
                bool fin = (e.Flags & QuicApi.EfFin) != 0;
                if (fin)
                {
                    ended.TryAdd(e.A, Stopwatch.GetTimestamp());
                }

                if (given.Contains(e.A) || (!fin && !origin.Early))
                {
                    continue;
                }

                H3ScriptRequest request = Parse(e.A, [.. so]);
                if (fin || request.Fields.Count > 0)
                {
                    given.Add(e.A);
                    Requests.Add(request);
                    origin.OnRequest(this, request);
                }
            }
        }

        origin.Turn?.Invoke(this, events.GetRange(before, handled - before));
    }

    /// <summary>Frees the connection and QPACK's codecs.</summary>
    public void Dispose()
    {
        Connection.Dispose();
        encoder.Dispose();
        decoder.Dispose();
    }

    /// <summary>A request's octets as frames: its HEADERS decoded, its DATA joined - a frame cut by what came so far gives
    /// what it has -, other frames skipped.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="content">What came on it.</param>
    /// <returns>The request.</returns>
    private H3ScriptRequest Parse(ulong stream, byte[] content)
    {
        List<HpackField> fields = [];
        List<byte> body = [];
        int at = 0;
        while (Varint(content, ref at, out ulong type) && Varint(content, ref at, out ulong length))
        {
            int here = (int)Math.Min(length, (ulong)(content.Length - at));
            byte[] payload = content[at..(at + here)];
            at += here;
            if (type == H3.Headers && fields.Count == 0)
            {
                if ((ulong)here < length)
                {
                    break;
                }

                fields.AddRange(decoder.Decode(stream, payload).Fields);
            }
            else if (type == H3.Data)
            {
                body.AddRange(payload);
            }
        }

        return new H3ScriptRequest(stream, fields, [.. body]);
    }

    /// <summary>A variable-length integer (RFC 9000 16) at content[at], at advanced past it - when it is whole there.</summary>
    /// <param name="content">The octets.</param>
    /// <param name="at">Where it begins (unchanged when it is not whole).</param>
    /// <param name="value">Its value (0 when it is not whole).</param>
    /// <returns>Whether it was whole.</returns>
    private static bool Varint(byte[] content, ref int at, out ulong value)
    {
        value = 0;
        if (at >= content.Length)
        {
            return false;
        }

        int length = 1 << (content[at] >> 6);
        if (content.Length - at < length)
        {
            return false;
        }

        value = (ulong)(content[at] & 0x3F);
        for (int i = 1; i < length; i++)
        {
            value = (value << 8) | content[at + i];
        }

        at += length;
        return true;
    }
}
