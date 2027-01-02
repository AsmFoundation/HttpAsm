using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 6b) A server's QUIC configuration as a C caller makes one for httpasm_server_options.quic: a TLS 1.3 server
/// configuration with HTTPASM_TLS_QUIC (<see cref="HttpsConfig"/>: the library's thread-safe random source and clock - every
/// worker draws from them at once, which a test's <see cref="RandomScript"/> could not take) offering the protocols the
/// server speaks over QUIC, and the httpasm_quic_config over it - the server's role, the transport parameters, a random
/// stateless reset key and address token key - initialized by httpasm_quic_config_init. Native memory the server keeps
/// pointers into: it must outlive every server made with it.
/// </summary>
internal sealed unsafe class QuicServerConfig : IDisposable
{
    /// <summary>"hq-interop" as a ProtocolNameList's contents: HTTP/0.9 over QUIC, the first application the server runs.</summary>
    public static readonly string[] HqInterop = ["hq-interop"];

    /// <summary>The TLS configuration.</summary>
    private readonly HttpsConfig tls;

    /// <summary>The 32-octet stateless reset key.</summary>
    private readonly byte* resetKey;

    /// <summary>The address token key (AES-128-GCM), or null when the test asked for none.</summary>
    private readonly AesGcmKey* tokenKey;

    /// <summary>Makes and initializes the configuration.</summary>
    /// <param name="protocols">The protocols offered over ALPN in the server's order (null: "hq-interop").</param>
    /// <param name="tokenKey">Whether an address token key is set (Retry and NEW_TOKEN need it).</param>
    /// <param name="configure">Changes the QUIC configuration before its init (null: none) - a refusal test breaks it here.</param>
    /// <param name="credential">The server's key and certificate (null: P-256).</param>
    /// <param name="tlsSettings">Changes the TLS configuration before its init (null: none) - its suites, say.</param>
    /// <exception cref="InvalidOperationException">The TLS configuration's init refused (<see cref="HttpsConfig"/>).</exception>
    public QuicServerConfig(IReadOnlyList<string>? protocols = null, bool tokenKey = true, QuicConfigSetter? configure = null,
        TlsInteropTests.Credential? credential = null, ConfigSetter? tlsSettings = null)
    {
        credential ??= QuicWorld.P256;
        tls = new HttpsConfig(credential.Key, [credential.Certificate], protocols ?? HqInterop, TlsEngine.Quic, tlsSettings);
        Config = (QuicConfig*)NativeMemory.AllocZeroed((nuint)sizeof(QuicConfig));
        nint library = NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);
        Config->Flags = QuicApi.CfServer;
        Config->TlsServer = (TlsServerConfig*)tls.Pointer;
        Config->Params = QuicSide.DefaultParams();
        Config->Random = (delegate* unmanaged<void*, byte*, nuint, int>)NativeLibrary.GetExport(library, "httpasm_tls_random");
        ResetKeyOctets = RandomNumberGenerator.GetBytes(32);
        resetKey = (byte*)NativeMemory.Alloc(32);
        ResetKeyOctets.CopyTo(new Span<byte>(resetKey, 32));
        Config->ResetKey = resetKey;
        if (tokenKey)
        {
            this.tokenKey = (AesGcmKey*)NativeMemory.AlignedAlloc((nuint)sizeof(AesGcmKey), 16);
            byte[] octets = RandomNumberGenerator.GetBytes(16);
            fixed (byte* t = octets)
            {
                _ = Native.AesGcmInit(this.tokenKey, t, 16);
            }

            Config->TokenKey = this.tokenKey;
        }

        configure?.Invoke(Config);
        Answer = Native.QuicConfigInit(Config);
    }

    /// <summary>The configuration, for httpasm_server_options.quic.</summary>
    public QuicConfig* Config { get; }

    /// <summary>httpasm_quic_config_init's answer (0: initialized; a refusal test reads it).</summary>
    public int Answer { get; }

    /// <summary>The stateless reset key's octets: a test computes the reset token the server must send for an ID
    /// (httpasm_quic_reset_token).</summary>
    public byte[] ResetKeyOctets { get; }

    /// <summary>The option edit that hands the configuration to a <see cref="TestServer"/> (with its limits).</summary>
    /// <param name="connections">options.quic_connections (0: 1024).</param>
    /// <param name="retryAbove">options.quic_retry_above (0: by itself, once half full, with a token key; <see cref="ServerIo.QuicRetryNever"/>: never).</param>
    /// <returns>The edit.</returns>
    public TestServer.OptionsEdit Options(uint connections = 0, uint retryAbove = 0)
    {
        nint pointer = (nint)Config;
        return (ref ServerOptions o) =>
        {
            o.Quic = pointer;
            o.QuicConnections = connections;
            o.QuicRetryAbove = retryAbove;
        };
    }

    /// <summary>The option edit of a server that speaks HTTP/3 alone (<see cref="ServerIo.Http3Only"/>).</summary>
    /// <param name="also">More to change in the options, or null.</param>
    /// <returns>The edit.</returns>
    public TestServer.OptionsEdit Alone(TestServer.OptionsEdit? also = null)
    {
        TestServer.OptionsEdit quic = Options();
        return (ref ServerOptions o) =>
        {
            quic(ref o);
            o.Flags |= ServerIo.Http3Only;
            also?.Invoke(ref o);
        };
    }

    /// <summary>Frees the configurations. Footgun: every server made with it must be destroyed first.</summary>
    public void Dispose()
    {
        NativeMemory.Free(Config);
        new Span<byte>(resetKey, 32).Clear();
        NativeMemory.Free(resetKey);
        if (tokenKey is not null)
        {
            NativeMemory.AlignedFree(tokenKey);
        }

        tls.Dispose();
    }
}

/// <summary>
/// (M4 step 6b) A QUIC client of the library's own (httpasm_quic_connect, a <see cref="QuicEndpoint"/>) on a real UDP socket
/// on loopback, talking to a running server's datapath: every burst the connection makes is sent to the server's port, every
/// datagram that comes back is given to the connection with the path it came on, and the connection's timers are met by
/// the process's clock. hq-interop's requests (<see cref="Get"/>) go on new bidirectional streams. Single-threaded: one test
/// drives it.
/// </summary>
internal sealed unsafe class QuicUdpClient : IDisposable
{
    /// <summary>The socket (bound to a loopback port the kernel chose); after a <see cref="Move"/>, the new port's.</summary>
    private Socket socket;

    /// <summary>The socket of the path the last <see cref="Move"/> left (null before any): kept open, since the connection
    /// may still send there - an answer to the server's probe of the address it left (RFC 9000 9.3.3) - and what comes to
    /// it is the connection's too.</summary>
    private Socket? left;

    /// <summary>The server's address.</summary>
    private readonly IPEndPoint server;

    /// <summary>The client's configuration (its own: a test may change it).</summary>
    private readonly QuicSide side;

    /// <summary>A datagram's room.</summary>
    private readonly byte[] buffer = new byte[65536];

    /// <summary>Makes the socket and starts the connection (its first flight goes with the first <see cref="Pump"/>).</summary>
    /// <param name="world">The world: its protocols are the ones the client offers.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="ipv6">Over ::1 (else 127.0.0.1).</param>
    /// <param name="configure">Changes the client's QUIC configuration before its init (null: none).</param>
    /// <param name="socket">A socket to share with another client (null: a new one) - the stray tests' two connections on
    /// one 4-tuple; the caller then reads the socket itself (<see cref="Take"/>).</param>
    /// <param name="tlsSettings">Changes the client's TLS configuration after the world's (null: none) - its suites, say.</param>
    /// <param name="at">The server's address (null: the loopback address of the family): 127.0.0.2 reaches a server
    /// listening on every IPv4 address through an address the client's own socket (127.0.0.1) is not on.</param>
    /// <param name="session">(M4 step 7c) A session an earlier connection saved (httpasm_quic_session_save) to resume with
    /// (null: a full handshake).</param>
    /// <param name="early">(7c) Offer 0-RTT with the session: what the test writes before the handshake completes goes in
    /// 0-RTT packets.</param>
    /// <param name="credential">The certificate, with its key, that the client gives to a server that asks for one (null: it has none).</param>
    /// <param name="serverName">The name that it asks for (null: none).</param>
    /// <param name="behind">What it sends behind that certificate (null: nothing).</param>
    /// <exception cref="InvalidOperationException">The client's configuration was refused, or httpasm_quic_connect
    /// refused to start the connection.</exception>
    public QuicUdpClient(QuicWorld world, int port, bool ipv6 = false, QuicConfigSetter? configure = null, Socket? socket = null,
        ClientConfigSetter? tlsSettings = null, IPAddress? at = null, byte[]? session = null, bool early = false,
        TlsInteropTests.Credential? credential = null, string? serverName = "localhost", IReadOnlyList<byte[]>? behind = null)
    {
        // Room for the tests' many requests at once (the library's 16 streams and 8 unacknowledged writes a stream are a
        // core test's defaults; a client here opens 50 streams, or writes a request one octet at a time), then the test's.
        side = new QuicSide(world, server: false, configure: c =>
        {
            c->Streams = 128;
            c->Segments = 64;
            configure?.Invoke(c);
        }, credential: credential, chain: behind, clientTls: tlsSettings);
        if (side.TlsAnswer != 0 || side.Answer != 0)
        {
            throw new InvalidOperationException($"the client's configuration: TLS {side.TlsAnswer}, QUIC {side.Answer}");
        }

        IPAddress loopback = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        Shared = socket is not null;
        this.socket = socket ?? new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (!Shared)
        {
            // (A link-local address is an interface's, and nobody there can answer to the loopback's.)
            this.socket.Bind(new IPEndPoint(at is { IsIPv6LinkLocal: true } ? at : loopback, 0));
        }

        server = new IPEndPoint(at ?? loopback, port);
        Path = MakePath((IPEndPoint)this.socket.LocalEndPoint!, server);
        Connection = QuicEndpoint.Connect(side, Now, Path, serverName, session, early);
        if (Connection.StartAnswer != 0)
        {
            throw new InvalidOperationException($"httpasm_quic_connect: {Connection.StartAnswer}");
        }

        Connection.AutoConsume = true;
    }

    /// <summary>The process's monotonic clock in microseconds - the clock every call of the client is given.</summary>
    public static ulong Now => (ulong)(Stopwatch.GetTimestamp() / (Stopwatch.Frequency / 1_000_000));

    /// <summary>The connection.</summary>
    public QuicEndpoint Connection { get; }

    /// <summary>The path: the client's socket to the server's port (after a <see cref="Move"/>, the new socket's).</summary>
    public QuicPath Path { get; private set; }

    /// <summary>Whether the socket is another's (not closed with this client).</summary>
    public bool Shared { get; }

    /// <summary>The socket.</summary>
    public Socket Socket => socket;

    /// <summary>Every datagram the server sent this client, in arrival order (a test reads what came: a Retry first, say) -
    /// those from the server's address and port alone (<see cref="Strays"/> counts the rest).</summary>
    public List<byte[]> Received { get; } = [];

    /// <summary>
    /// Datagrams that came to this client's socket from anywhere but the server: the connection was given them (its own
    /// rules drop them: RFC 9000 9), <see cref="Received"/> was not. The socket's port is the kernel's choice and may have
    /// been another test's a moment before, whose server can still be sending to it - its stop's CONNECTION_CLOSE to a
    /// client it outlived: a test that waits for the server's silence counted such a datagram as the server's (CI run
    /// 47967025909).
    /// </summary>
    public int Strays { get; private set; }

    /// <summary>Whether the handshake completed (CONNECTED came).</summary>
    public bool Connected => Connection.Events.Any(e => e.Kind == QuicApi.EventConnected);

    /// <summary>The CLOSED event, once the connection ended (null while it lives).</summary>
    public QuicSeen? Closed => Connection.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed);

    /// <summary>A path from two socket addresses.</summary>
    /// <param name="local">Ours.</param>
    /// <param name="remote">The peer's.</param>
    /// <returns>The path.</returns>
    public static QuicPath MakePath(IPEndPoint local, IPEndPoint remote)
    {
        QuicPath p = default;
        Fill(&p.Local, local);
        Fill(&p.Remote, remote);
        return p;
    }

    /// <summary>One address into httpasm_address's layout.</summary>
    /// <param name="a">The address record.</param>
    /// <param name="e">The socket address.</param>
    private static void Fill(HttpAsmAddress* a, IPEndPoint e)
    {
        a->Family = (ushort)(e.AddressFamily == AddressFamily.InterNetworkV6 ? 10 : 2);
        a->Port = (ushort)e.Port;
        byte[] octets = e.Address.GetAddressBytes();
        octets.CopyTo(new Span<byte>(a->Address, 16));
        a->ScopeId = e.AddressFamily == AddressFamily.InterNetworkV6 ? (uint)e.Address.ScopeId : 0;
    }

    /// <summary>Datagrams this client sent so far (a test that expects silence, or a retransmission, counts them).</summary>
    public int Sent { get; private set; }

    /// <summary>(M4 step 8's fix of a 7c flake) Judges each datagram <see cref="Flush"/> sends: true loses it - counted as
    /// sent (the connection made it, as one the network then lost), never written to the socket - a test's loss of the
    /// client's own datagrams, as <see cref="DropIncoming"/> loses the server's. Null: nothing is lost.</summary>
    public Func<byte[], bool>? DropOutgoing { get; set; }

    /// <summary>The datagrams <see cref="DropOutgoing"/> lost.</summary>
    public int Lost { get; private set; }

    /// <summary>Sends every burst due now, each datagram on its own (the kernel's own datagram per send), from the socket
    /// of the path the connection sends it on: the path a <see cref="Move"/> left goes from the socket it left. A datagram
    /// <see cref="DropOutgoing"/> loses is made and counted, and not written.</summary>
    public void Flush()
    {
        foreach ((byte[] datagram, QuicPath path) in Connection.SendAll(Now))
        {
            Socket from = left is not null && path.Local.Port == ((IPEndPoint)left.LocalEndPoint!).Port ? left : socket;
            if (DropOutgoing?.Invoke(datagram) == true)
            {
                Lost++;
                FirstDatagram ??= datagram;
                LastDatagram = datagram;
                Sent++;
                continue;
            }

            from.SendTo(datagram, server);
            FirstDatagram ??= datagram;
            LastDatagram = datagram;
            Sent++;
        }
    }

    /// <summary>The first datagram this client sent (its first Initial: its Destination ID is the client's original one,
    /// octets 6 on, its length at 5), or null before any.</summary>
    public byte[]? FirstDatagram { get; private set; }

    /// <summary>The last datagram this client sent (after the handshake, a short header: the server's ID it addresses is
    /// octets 1-8), or null before any.</summary>
    public byte[]? LastDatagram { get; private set; }

    /// <summary>
    /// Moves the connection to a new local port - a new socket on the same loopback address - as a client whose address
    /// changed on purpose (httpasm_quic_migrate, RFC 9000 9.2): its next datagrams go from the new port with a new ID of
    /// the server's, and it retires the ID the path it left used. The socket it left stays open (<see cref="left"/>).
    /// </summary>
    /// <exception cref="InvalidOperationException">The socket is shared (a <see cref="QuicUdpMux"/>'s: its other
    /// connections would move too), or the core refused the move (no ID of the server's to spare, the handshake not
    /// confirmed).</exception>
    public void Move()
    {
        if (Shared)
        {
            throw new InvalidOperationException("a client on a shared socket cannot move alone");
        }

        left?.Dispose();
        left = socket;
        var next = new Socket(socket.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        next.Bind(new IPEndPoint(((IPEndPoint)socket.LocalEndPoint!).Address, 0));
        socket = next;
        Path = MakePath((IPEndPoint)next.LocalEndPoint!, server);
        int answer = Connection.Migrate(Path, Now);
        if (answer != 0)
        {
            throw new InvalidOperationException($"httpasm_quic_migrate: {answer}");
        }
    }

    /// <summary>The datagrams due now, made but not sent - waiting up to 200 ms for the connection's pacer to let them go -
    /// for a test that sends them its own way (a UDP_SEGMENT train).</summary>
    /// <returns>The datagrams (none when nothing came due in time).</returns>
    public List<byte[]> Due()
    {
        ulong end = Now + 200_000;
        while (true)
        {
            List<byte[]> due = [.. Connection.SendAll(Now).Select(d => d.Datagram)];
            if (due.Count > 0 || Now >= end)
            {
                return due;
            }

            Thread.Yield();
        }
    }

    /// <summary>(M4 step 7c) Judges each datagram <see cref="Pump"/> reads before the connection takes it: true drops it, as
    /// the network would have (counted in <see cref="Dropped"/>) - a test's loss, placed by what the connection received
    /// so far (the predicate runs before each datagram is taken, so it sees everything the ones before it brought). Null:
    /// nothing is dropped.</summary>
    public Func<byte[], bool>? DropIncoming { get; set; }

    /// <summary>The datagrams <see cref="DropIncoming"/> dropped.</summary>
    public int Dropped { get; private set; }

    /// <summary>(M4 step 8c) When the connection last took a datagram (<see cref="Now"/>, µs; 0: never) - a timeout's
    /// message tells how long ago, so a stall shows whether the server stopped sending or only stopped helping.</summary>
    public ulong LastTaken { get; private set; }

    /// <summary>Gives the connection a datagram <see cref="Pump"/> read, unless <see cref="DropIncoming"/> drops it.</summary>
    /// <param name="datagram">Its octets.</param>
    /// <param name="path">The path it came on.</param>
    private void TakeRead(byte[] datagram, QuicPath path)
    {
        if (DropIncoming?.Invoke(datagram) == true)
        {
            Dropped++;
            return;
        }

        Take(datagram, path);
    }

    /// <summary>Gives the connection a datagram that came from the server to the current socket.</summary>
    /// <param name="datagram">Its octets.</param>
    public void Take(byte[] datagram) => Take(datagram, Path);

    /// <summary>Gives the connection a datagram that came from the server on a path - the current socket's, or the one a
    /// <see cref="Move"/> left.</summary>
    /// <param name="datagram">Its octets.</param>
    /// <param name="path">The path it came on.</param>
    public void Take(byte[] datagram, QuicPath path)
    {
        // Recorded only when it came from the server's own address and port; the connection takes it either way.
        LastTaken = Now;
        byte[] address = server.Address.GetAddressBytes();
        if (path.Remote.Port == server.Port && new ReadOnlySpan<byte>(path.Remote.Address, address.Length).SequenceEqual(address))
        {
            Received.Add(datagram);
        }
        else
        {
            Strays++;
        }

        Connection.Receive(datagram, Now, path);
    }

    /// <summary>
    /// Drives the connection until <paramref name="done"/> holds: its bursts sent, the server's datagrams taken as they come,
    /// its timers expired when due (<see cref="QuicEndpoint.TimerDeadline"/>: the idle timeout is no timer to wait for).
    /// </summary>
    /// <param name="done">The condition, judged after each step - and at least every 5 ms, so a condition on what another
    /// thread does (the server has read an acknowledgment, say) is seen though no datagram comes with it. (Until
    /// 2026-12-30 such a wait took its whole time now and then, and passed.)</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <param name="what">What is waited for, for the timeout's message.</param>
    /// <exception cref="TimeoutException">The condition did not hold in time.</exception>
    public void Pump(Func<bool> done, int timeoutMs = 5000, string what = "the condition")
    {
        ulong end = Now + (ulong)timeoutMs * 1000;
        EndPoint from = new IPEndPoint(server.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (true)
        {
            Flush();
            if (done())
            {
                return;
            }

            ulong now = Now;
            if (now >= end)
            {
                // (M4 step 8, for CI run 48148525124's stalled upload) What the client's recovery held when the wait ended:
                // a stall that cannot be reproduced at will is read from these - the probe backoff (pto), the octets and
                // ack-eliciting packets in flight per space, the loss timer, the deadline the pump waited for (MaxValue:
                // none but the idle timeout), and the datagrams made, lost on purpose and dropped.
                // (M4 step 8c, the same stall's second sighting: 178 packets in flight, none acknowledged for ten probe
                // timeouts) The Application space's numbers too - whether the server's acknowledgments stopped coming or
                // stopped counting, and whether the server still sent anything - and when the last datagram came.
                // (M5's client, C5) And who holds the server's port, for the handshake that nobody answers (UdpHolders).
                throw new TimeoutException($"{what} did not come within {timeoutMs} ms (state {Connection.State}, {Received.Count} datagrams in, "
                    + $"{Strays} strays; {Sent} sent, {Lost} lost, {Dropped} dropped; pto {QuicLoss.PtoCount(Connection)}, "
                    + $"in flight {QuicLoss.BytesInFlight(Connection)} octets, eliciting {QuicLoss.ElicitingCount(Connection, 0)}/"
                    + $"{QuicLoss.ElicitingCount(Connection, 1)}/{QuicLoss.ElicitingCount(Connection, 2)}, loss timer "
                    + $"{QuicLoss.Timer(Connection)}, deadline {Connection.TimerDeadline()}, now {now}; application space: "
                    + $"{QuicLoss.SpaceState(Connection, QuicLoss.Application, now)}; last datagram "
                    + $"{(LastTaken == 0 ? "never" : $"{(long)(now - LastTaken)} µs ago")}; at the server's port: {UdpHolders.Of(server.Port)})");
            }

            ulong deadline = Connection.TimerDeadline();
            int wait = (int)Math.Min(Math.Min(end, deadline) - Math.Min(now, Math.Min(end, deadline)), 5_000);
            if (left is null)
            {
                if (socket.Poll(wait, SelectMode.SelectRead))
                {
                    while (socket.Available > 0)
                    {
                        // the path the datagram really came on - its sender as it is, so a datagram from an address the
                        // client never sent to is the connection's to drop (RFC 9000 9-6), not this harness's to mend
                        int n = socket.ReceiveFrom(buffer, ref from);
                        TakeRead(buffer[..n], MakePath((IPEndPoint)socket.LocalEndPoint!, (IPEndPoint)from));
                    }
                }
            }
            else
            {
                // Moved: what comes to either socket is the connection's, each on its own path.
                var readable = new List<Socket> { socket, left };
                Socket.Select(readable, null, null, wait);
                foreach (Socket s in readable)
                {
                    while (s.Available > 0)
                    {
                        int n = s.ReceiveFrom(buffer, ref from);
                        TakeRead(buffer[..n], MakePath((IPEndPoint)s.LocalEndPoint!, (IPEndPoint)from));
                    }
                }
            }

            if (Now >= Connection.TimerDeadline())
            {
                Connection.Expire(Now);
            }
        }
    }

    /// <summary>Drives the connection for a while whatever comes (a test waiting for the server to act - a stop's close,
    /// a deferred answer - keeps its side answering meanwhile).</summary>
    /// <param name="ms">How long.</param>
    public void Run(int ms)
    {
        try
        {
            Pump(() => false, ms, "nothing");
        }
        catch (TimeoutException)
        {
            // the time is up: what was waited for was the time itself
        }
    }

    /// <summary>
    /// (M4 step 8c) Takes the server's datagrams as they come until <paramref name="done"/> holds, sending nothing - not
    /// even the acknowledgments the connection then owes, which go with whatever the test writes next, in one packet, at
    /// the next <see cref="Flush"/> or <see cref="Pump"/> (the core adds an ACK to any packet once a packet came since its
    /// last one). For a test that needs the server to meet an acknowledgment and a frame of the client's own in one
    /// packet, the ACK first (the core's order). The client's timers do not run meanwhile: a wait past the server's probe
    /// timeout (some 26 ms on loopback, its max_ack_delay mostly) brings the server's probes, which are taken too.
    /// </summary>
    /// <param name="done">The condition, judged before each wait - and at least every 5 ms, so a condition on what
    /// another thread does (a handler that ran) is seen even when no datagram comes after it.</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <param name="what">What is waited for, for the timeout's message.</param>
    /// <exception cref="InvalidOperationException">The client moved: two sockets would need reading (use
    /// <see cref="Pump"/>).</exception>
    /// <exception cref="TimeoutException">The condition did not hold in time.</exception>
    public void TakeUntil(Func<bool> done, int timeoutMs = 5000, string what = "the condition")
    {
        if (left is not null)
        {
            throw new InvalidOperationException("a moved client reads two sockets: Pump reads both");
        }

        ulong end = Now + (ulong)timeoutMs * 1000;
        EndPoint from = new IPEndPoint(server.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!done())
        {
            ulong now = Now;
            if (now >= end)
            {
                throw new TimeoutException($"{what} did not come within {timeoutMs} ms, taking without sending "
                    + $"({Received.Count} datagrams in, {Strays} strays, {Dropped} dropped)");
            }

            // Socket.Poll's timeout is in microseconds, as Now is. A wait of 5 ms at most: the condition may turn on a
            // handler's thread after the last datagram came, and the next one may be the server's probe, or none.
            if (socket.Poll((int)Math.Min(end - now, 5_000), SelectMode.SelectRead))
            {
                while (socket.Available > 0)
                {
                    int n = socket.ReceiveFrom(buffer, ref from);
                    TakeRead(buffer[..n], MakePath((IPEndPoint)socket.LocalEndPoint!, (IPEndPoint)from));
                }
            }
        }
    }

    /// <summary>(M4 step 8c) Takes the server's datagrams for a while, sending nothing (<see cref="TakeUntil"/> with no
    /// condition but the time): a test that shows something the server does NOT send while the client acknowledges
    /// nothing - a write that waits for a segment - or that loses a stretch of the server's datagrams on purpose
    /// (<see cref="DropIncoming"/> judges each).</summary>
    /// <param name="ms">How long.</param>
    public void TakeFor(int ms)
    {
        try
        {
            TakeUntil(() => false, ms, "nothing");
        }
        catch (TimeoutException)
        {
            // the time is up: what was waited for was the time itself
        }
    }

    /// <summary>(2026-12-28) Sends the server a 1-RTT packet of frames that the library's own client would never write, sealed under the
    /// connection's real key, the next of its own numbers. The connection goes on as if it had sent them itself.</summary>
    /// <param name="frames">The frames (padded to 32 octets).</param>
    /// <exception cref="InvalidOperationException">The connection has no 1-RTT key yet.</exception>
    public void Forge(byte[] frames)
    {
        (byte[] secret, int suite) = Connection.Secret(3, write: true) ?? throw new InvalidOperationException("no 1-RTT secret yet");
        socket.SendTo(QuicWire.Short(QuicApi.V1, QuicLoss.PeerId(Connection.Connection), QuicLoss.TakeNumber(Connection.Connection),
            [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite, secret), server);
    }

    /// <summary>Pumps until the handshake completes (CONNECTED) or the connection ends.</summary>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <returns>Whether it is connected.</returns>
    /// <exception cref="TimeoutException">Neither came in time.</exception>
    public bool Connect(int timeoutMs = 5000)
    {
        Pump(() => Connected || Closed is not null, timeoutMs, "the handshake");
        return Connected && Closed is null;
    }

    /// <summary>Starts an hq-interop request: a new bidirectional stream carrying "GET target\r\n" and its FIN.</summary>
    /// <param name="target">The request target.</param>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened or written.</exception>
    public ulong Request(string target)
    {
        long stream = Connection.OpenStream();
        if (stream < 0 || Connection.Write((ulong)stream, Encoding.ASCII.GetBytes($"GET {target}\r\n"), fin: true) != 0)
        {
            throw new InvalidOperationException($"no stream for {target}: {stream}");
        }

        return (ulong)stream;
    }

    /// <summary>Whether a request's answer is complete: its stream's FIN came, or its reset.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>True once answered.</returns>
    public bool Answered(ulong stream) =>
        Connection.Events.Any(e => e.A == stream && (e.Kind == QuicApi.EventStreamReset
            || (e.Kind == QuicApi.EventStream && (e.Flags & QuicApi.EfFin) != 0)));

    /// <summary>A request's answer as it came: the body (the stream's octets) and, when the server reset the stream instead,
    /// the reset's code (hq-interop's way of saying a status other than 2xx).</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The body, whether its FIN came, and the reset code or null.</returns>
    public (byte[] Body, bool Fin, ulong? Reset) Answer(ulong stream)
    {
        (byte[] data, bool fin) = Connection.Delivered(stream);
        QuicSeen? reset = Connection.Events.FirstOrDefault(e => e.Kind == QuicApi.EventStreamReset && e.A == stream);
        return (data, fin, reset?.B);
    }

    /// <summary>One request, waited for: <see cref="Request"/>, pumped until <see cref="Answered"/>.</summary>
    /// <param name="target">The request target.</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <returns>The answer (<see cref="Answer"/>).</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened or written.</exception>
    /// <exception cref="TimeoutException">Neither the answer nor the connection's end came in time.</exception>
    public (byte[] Body, bool Fin, ulong? Reset) Get(string target, int timeoutMs = 5000)
    {
        ulong stream = Request(target);
        Pump(() => Answered(stream) || Closed is not null, timeoutMs, $"the answer to {target}");
        return Answer(stream);
    }

    /// <summary>Closes the connection (NO_ERROR) and sends the close.</summary>
    public void Close()
    {
        if (Closed is null && Connection.State < QuicApi.StateClosing)
        {
            _ = Connection.Close(0, application: false);
            Flush();
        }
    }

    /// <summary>Frees the connection, its configuration and (unless shared) the socket, and the one a move left - a
    /// connection still open acknowledging what it took first (a PING's packet carries its pending acknowledgment at
    /// once).</summary>
    /// <remarks>A test disposes its client right after its last answer, before the client's delayed acknowledgment
    /// (up to its max_ack_delay) goes; the server counts an answer whose delivery is unconfirmed as an exchange in
    /// progress, so the test's stop would wait its whole grace (5 s) for an acknowledgment that never comes - the cost,
    /// measured on 2026-12-08, of most QUIC server tests before this. The connection stays open on the server.</remarks>
    public void Dispose()
    {
        if (Connected && Closed is null && Connection.State < QuicApi.StateClosing && Connection.Ping() == 0)
        {
            try
            {
                Flush();
            }
            catch (SocketException)
            {
                // the server's port gone already: nothing to acknowledge to
            }
        }

        Connection.Dispose();
        side.Dispose();
        if (!Shared)
        {
            socket.Dispose();
        }

        left?.Dispose();
    }
}

/// <summary>
/// (M4 step 6b) Several <see cref="QuicUdpClient"/>s on one socket - one 4-tuple carrying several connections, as a client
/// endpoint that multiplexes them does: what the server sends is routed to the connection its Destination Connection ID
/// names (the client's own ID: a short header's 8 octets after its first, a long header's after its length octet). The
/// hand-over tests build on it: datagrams of two connections in one UDP_SEGMENT train (<see cref="GsoTrain"/>) reach the
/// worker the first one's ID names, which must hand the other's over to its owner.
/// </summary>
internal sealed class QuicUdpMux : IDisposable
{
    /// <summary>A datagram's room.</summary>
    private readonly byte[] buffer = new byte[65536];

    /// <summary>The shared socket on 127.0.0.1.</summary>
    public Socket Socket { get; } = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

    /// <summary>The server's address.</summary>
    public IPEndPoint Server { get; }

    /// <summary>The connections, in the order they were added.</summary>
    public List<QuicUdpClient> Clients { get; } = [];

    /// <summary>Binds the socket.</summary>
    /// <param name="port">The server's port.</param>
    public QuicUdpMux(int port)
    {
        Socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Server = new IPEndPoint(IPAddress.Loopback, port);
    }

    /// <summary>Starts one more connection on the socket.</summary>
    /// <param name="world">Its world (the protocols it offers).</param>
    /// <returns>The client.</returns>
    /// <exception cref="InvalidOperationException">The client's configuration or start was refused.</exception>
    public QuicUdpClient Add(QuicWorld world)
    {
        var client = new QuicUdpClient(world, Server.Port, socket: Socket);
        Clients.Add(client);
        return client;
    }

    /// <summary>The connection a datagram from the server is for, by its Destination Connection ID (null: none of
    /// ours).</summary>
    /// <param name="datagram">The datagram.</param>
    /// <returns>The client, or null.</returns>
    private QuicUdpClient? Owner(byte[] datagram)
    {
        ReadOnlySpan<byte> id = (datagram[0] & 0x80) != 0
            ? datagram.AsSpan(6, Math.Min(datagram[5], datagram.Length - 6))
            : datagram.AsSpan(1, Math.Min(8, datagram.Length - 1));
        foreach (QuicUdpClient c in Clients)
        {
            if (id.SequenceEqual(c.Connection.Scid))
            {
                return c;
            }
        }

        return null;
    }

    /// <summary>
    /// Drives every connection until <paramref name="done"/> holds: bursts sent, datagrams routed as they come, timers met
    /// - or, with <paramref name="timers"/> false, none: a connection then sends only what a datagram that came makes it
    /// send (acknowledgments), never a retransmission, so an answer that comes proves the server had the request.
    /// </summary>
    /// <param name="done">The condition.</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <param name="what">What is waited for (the timeout's message).</param>
    /// <param name="timers">Whether the connections' timers run.</param>
    /// <exception cref="TimeoutException">The condition did not hold in time.</exception>
    public void Pump(Func<bool> done, int timeoutMs = 5000, string what = "the condition", bool timers = true)
    {
        ulong end = QuicUdpClient.Now + (ulong)timeoutMs * 1000;
        EndPoint from = new IPEndPoint(IPAddress.Any, 0);
        while (true)
        {
            foreach (QuicUdpClient c in Clients)
            {
                c.Flush();
            }

            if (done())
            {
                return;
            }

            ulong now = QuicUdpClient.Now;
            if (now >= end)
            {
                throw new TimeoutException($"{what} did not come within {timeoutMs} ms");
            }

            ulong deadline = timers ? Clients.Min(c => c.Connection.TimerDeadline()) : ulong.MaxValue;
            ulong until = Math.Min(end, deadline);
            ulong wait = until > now ? until - now : 0;
            if (Socket.Poll((int)Math.Min(wait, int.MaxValue), SelectMode.SelectRead))
            {
                while (Socket.Available > 0)
                {
                    int n = Socket.ReceiveFrom(buffer, ref from);
                    Owner(buffer[..n])?.Take(buffer[..n]);
                }
            }

            if (!timers)
            {
                continue;
            }

            foreach (QuicUdpClient c in Clients.Where(c => QuicUdpClient.Now >= c.Connection.TimerDeadline()))
            {
                c.Connection.Expire(QuicUdpClient.Now);
            }
        }
    }

    /// <summary>Frees every connection, then the socket.</summary>
    public void Dispose()
    {
        foreach (QuicUdpClient c in Clients)
        {
            c.Dispose();
        }

        Socket.Dispose();
    }
}

/// <summary>
/// (M4 step 6b) UDP_SEGMENT trains from a test: several datagrams in one sendmsg, which the kernel carries as one GSO
/// packet - over loopback to a socket with UDP_GRO whole, its UDP_GRO cmsg naming the segment size - so the receiving
/// SO_REUSEPORT group chooses one socket for all of them by the first datagram, and the receiver cuts them apart. .NET's
/// Socket sends no control messages: this builds the msghdr itself (<see cref="Native.SendMessage"/>).
/// </summary>
internal static unsafe class GsoTrain
{
    /// <summary>Sends the datagrams as one train: every one but the last must be the first's size, the last at most that
    /// (the kernel's rule for a segment size).</summary>
    /// <param name="socket">An IPv4 UDP socket.</param>
    /// <param name="to">Where to (an IPv4 address).</param>
    /// <param name="datagrams">The datagrams, in order (at most 64).</param>
    /// <returns>sendmsg's answer: the octets sent, or -1.</returns>
    /// <exception cref="ArgumentException">A datagram breaks the segment size's rule.</exception>
    public static nint Send(Socket socket, IPEndPoint to, IReadOnlyList<byte[]> datagrams)
    {
        int segment = datagrams[0].Length;
        for (int i = 0; i < datagrams.Count; i++)
        {
            if (datagrams[i].Length > segment || (i < datagrams.Count - 1 && datagrams[i].Length != segment))
            {
                throw new ArgumentException($"datagram {i} is {datagrams[i].Length} octets in a train of {segment}");
            }
        }

        byte[] payload = [.. datagrams.SelectMany(d => d)];
        byte* message = stackalloc byte[56];
        byte* name = stackalloc byte[16];
        byte* iov = stackalloc byte[16];
        byte* control = stackalloc byte[24];
        new Span<byte>(message, 56).Clear();
        new Span<byte>(name, 16).Clear();
        new Span<byte>(control, 24).Clear();
        // sockaddr_in: the family (host order), the port and the address (network order)
        *(ushort*)name = 2;
        name[2] = (byte)(to.Port >> 8);
        name[3] = (byte)to.Port;
        to.Address.GetAddressBytes().CopyTo(new Span<byte>(name + 4, 4));
        // one cmsg: CMSG_LEN(2) = 18 octets, SOL_UDP (17), UDP_SEGMENT (103), the u16 segment size
        *(ulong*)control = 18;
        *(int*)(control + 8) = 17;
        *(int*)(control + 12) = 103;
        *(ushort*)(control + 16) = (ushort)segment;
        fixed (byte* p = payload)
        {
            *(byte**)iov = p;
            *(ulong*)(iov + 8) = (ulong)payload.Length;
            *(byte**)message = name;                            // msg_name
            *(uint*)(message + 8) = 16;                         // msg_namelen
            *(byte**)(message + 16) = iov;                      // msg_iov
            *(ulong*)(message + 24) = 1;                        // msg_iovlen
            *(byte**)(message + 32) = control;                  // msg_control
            *(ulong*)(message + 40) = 24;                       // msg_controllen: CMSG_SPACE(2)
            return Native.SendMessage((int)socket.Handle, message, 0);
        }
    }
}

/// <summary>
/// (M4 step 6b) Raw datagrams to and from a server's UDP port with no QUIC connection behind them: the stateless replies'
/// tests (a Version Negotiation for an unknown version, a stateless reset for an unknown ID) send what no client of the
/// library would and read what comes back.
/// </summary>
internal sealed class RawUdp : IDisposable
{
    /// <summary>The socket.</summary>
    private readonly Socket socket;

    /// <summary>The server's address.</summary>
    private readonly IPEndPoint server;

    /// <summary>The socket (a test sends a UDP_SEGMENT train on it: <see cref="GsoTrain"/>).</summary>
    public Socket Socket => socket;

    /// <summary>The server's address.</summary>
    public IPEndPoint Server => server;

    /// <summary>A socket on loopback aimed at the server's port.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="ipv6">Over ::1.</param>
    public RawUdp(int port, bool ipv6 = false)
    {
        IPAddress loopback = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        socket = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(loopback, 0));
        server = new IPEndPoint(loopback, port);
    }

    /// <summary>Sends one datagram.</summary>
    /// <param name="datagram">Its octets.</param>
    public void Send(byte[] datagram) => socket.SendTo(datagram, server);

    /// <summary>The server's datagrams that come within a time (each read as it arrives; the wait ends that long after the last). Others' are passed over: this socket's port was perhaps another's a moment ago, to whom somebody still writes.</summary>
    /// <param name="quietMs">How long to wait for each next datagram.</param>
    /// <returns>The datagrams.</returns>
    public List<byte[]> Receive(int quietMs = 300)
    {
        List<byte[]> all = [];
        byte[] buffer = new byte[65536];
        EndPoint from = new IPEndPoint(server.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (socket.Poll(quietMs * 1000, SelectMode.SelectRead))
        {
            int n = socket.ReceiveFrom(buffer, ref from);
            if (from.Equals(server))
            {
                all.Add(buffer[..n]);
            }
        }

        return all;
    }

    /// <summary>Closes the socket.</summary>
    public void Dispose() => socket.Dispose();
}
