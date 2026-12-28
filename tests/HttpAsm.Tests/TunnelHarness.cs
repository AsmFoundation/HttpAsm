using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A proxy on 127.0.0.1 whose every connection a test serves by hand, on a thread of its own: it reads what the client
/// sends, says what the test wants it to say - cut in pieces, late, wrong, or nothing -, and relays a tunnel to an origin when the test
/// tells it to. In the clear, or over TLS by .NET's SslStream (OpenSSL's, nothing of HttpAsm's engine).
/// </summary>
/// <remarks>What a serving thread throws is kept (<see cref="AssertNoFailures"/>), unless it is the connection's end: a client that goes
/// away is the subject of many of these tests.</remarks>
internal sealed class ScriptedProxy : IDisposable
{
    /// <summary>The listener.</summary>
    private readonly TcpListener listener;

    /// <summary>The test's code for one connection.</summary>
    private readonly Action<ProxyHop> serve;

    /// <summary>The proxy's certificate with its key, or null: in the clear.</summary>
    private readonly X509Certificate2? certificate;

    /// <summary>Every socket, the relays' to the origin too, closed by <see cref="Dispose"/>.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>What serving threads threw.</summary>
    private readonly ConcurrentQueue<Exception> failures = new();

    /// <summary>Connections accepted so far.</summary>
    private int connections;

    /// <summary>Starts listening and accepting.</summary>
    /// <param name="serve">Serves one connection; it is closed when this returns.</param>
    /// <param name="certificate">The certificate to speak TLS with, or null for the clear.</param>
    /// <param name="at">The address it listens at, one of this machine's; null: 127.0.0.1.</param>
    public ScriptedProxy(Action<ProxyHop> serve, X509Certificate2? certificate = null, IPAddress? at = null)
    {
        this.serve = serve;
        this.certificate = certificate;
        listener = new TcpListener(at ?? IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task.Factory.StartNew(Accept, TaskCreationOptions.LongRunning);
    }

    /// <summary>The port it listens on.</summary>
    public int Port { get; }

    /// <summary>Keeps the port this proxy's own beyond its end: disposed of, it refuses connections there, where another test's server could have been given the number otherwise.</summary>
    /// <returns>What holds the port, for the test to dispose of.</returns>
    /// <exception cref="SocketException">The kernel refused it.</exception>
    public HeldPort KeepPort() => new(listener.Server);

    /// <summary>How many connections it accepted.</summary>
    public int Connections => Volatile.Read(ref connections);

    /// <summary>Every request head <see cref="ProxyHop.ReadHead"/> read, without its empty line, in order over all connections.</summary>
    public ConcurrentQueue<string> Heads { get; } = new();

    /// <summary>The server name of each TLS handshake, "" for none.</summary>
    public ConcurrentQueue<string> ServerNames { get; } = new();

    /// <summary>The protocol each TLS handshake chose, "" for none.</summary>
    public ConcurrentQueue<string> Protocols { get; } = new();

    /// <summary>TLS handshakes that failed - a client that refused the certificate, say.</summary>
    public ConcurrentQueue<Exception> HandshakeFailures { get; } = new();

    /// <summary>What the server's TLS takes over ALPN, or null: it is not asked.</summary>
    public List<SslApplicationProtocol>? Alpn { get; init; }

    /// <summary>A proxy that answers every CONNECT with a 200 and relays to one origin, whatever was asked for: names need no resolver
    /// then.</summary>
    /// <param name="origin">The origin's port on 127.0.0.1.</param>
    /// <param name="certificate">The certificate to speak TLS with, or null.</param>
    /// <returns>It.</returns>
    public static ScriptedProxy Tunnels(int origin, X509Certificate2? certificate = null) => new(hop =>
    {
        if (hop.ReadHead() != null)
        {
            hop.Send("HTTP/1.1 200 Connection established\r\n\r\n");
            hop.Relay(origin);
        }
    }, certificate);

    /// <summary>Asserts that no serving thread failed, an assertion of the test's in one included.</summary>
    public void AssertNoFailures() => Assert.True(failures.IsEmpty, string.Join("\n", failures));

    /// <summary>Keeps a socket for <see cref="Dispose"/> to close.</summary>
    /// <param name="socket">It.</param>
    public void Keep(Socket socket) => sockets.Add(socket);

    /// <summary>Keeps what one more thread of a connection's threw, for <see cref="AssertNoFailures"/>.</summary>
    /// <param name="e">It.</param>
    public void Fail(Exception e) => failures.Enqueue(e);

    /// <summary>Stops listening and closes every connection.</summary>
    public void Dispose()
    {
        listener.Stop();
        foreach (Socket socket in sockets)
        {
            socket.Dispose();
        }
    }

    /// <summary>Accepts until disposed.</summary>
    private void Accept()
    {
        while (true)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            // (a Stop between AcceptSocket's check that the listener is active and its read of the socket: an NRE)
            catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException or NullReferenceException)
            {
                return;
            }

            sockets.Add(socket);
            int number = Interlocked.Increment(ref connections);
            new Thread(() => Run(socket, number)) { IsBackground = true, Name = $"ScriptedProxy {number}" }.Start();
        }
    }

    /// <summary>One connection: its TLS handshake where there is one, then the test's code.</summary>
    /// <param name="socket">The accepted socket.</param>
    /// <param name="number">1 for the first.</param>
    private void Run(Socket socket, int number)
    {
        NetworkStream network;
        try
        {
            socket.NoDelay = true;
            socket.ReceiveTimeout = TunnelAbi.Patience;
            socket.SendTimeout = TunnelAbi.Patience;
            network = new NetworkStream(socket, ownsSocket: true);
        }
        catch (Exception e) when (e is ObjectDisposedException or SocketException or IOException)
        {
            return;                                                             // (the test was over before this thread began; an exception out of here would end the whole run)
        }

        using NetworkStream connection = network;
        Stream stream = network;
        if (certificate != null)
        {
            var tls = new SslStream(network, leaveInnerStreamOpen: true);
            try
            {
                tls.AuthenticateAsServer(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = SslStreamCertificateContext.Create(certificate, null, offline: true), ApplicationProtocols = Alpn,
                });
            }
            catch (Exception e)
            {
                HandshakeFailures.Enqueue(e);
                return;
            }

            ServerNames.Enqueue(tls.TargetHostName ?? "");
            Protocols.Enqueue(tls.NegotiatedApplicationProtocol.ToString());
            stream = tls;
        }

        try
        {
            var hop = new ProxyHop(this, stream, socket, number);
            serve(hop);
            hop.End();
            stream.Dispose();
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
        {
            // the client went, or the test closed it
        }
        catch (Exception e)
        {
            failures.Enqueue(e);
        }
    }
}

/// <summary>One connection of a <see cref="ScriptedProxy"/>, as the test's code serves it.</summary>
/// <param name="proxy">The proxy.</param>
/// <param name="stream">What is said over it: the socket's stream, or the TLS one.</param>
/// <param name="socket">The socket, for what is done under TLS: a reset, a FIN without close_notify.</param>
/// <param name="number">1 for the proxy's first connection.</param>
internal sealed class ProxyHop(ScriptedProxy proxy, Stream stream, Socket socket, int number)
{
    /// <summary>Whether <see cref="End"/> was called.</summary>
    private bool ended;

    /// <summary>What is said over it.</summary>
    public Stream Stream { get; } = stream;

    /// <summary>Its socket.</summary>
    public Socket Socket { get; } = socket;

    /// <summary>1 for the proxy's first connection.</summary>
    public int Number { get; } = number;

    /// <summary>Reads a request's head, kept in <see cref="ScriptedProxy.Heads"/>.</summary>
    /// <returns>It, without its empty line; null when the connection ended before one.</returns>
    public string? ReadHead()
    {
        string? head = TlsOrigin.ReadHead(Stream);
        if (head != null)
        {
            proxy.Heads.Enqueue(head);
        }

        return head;
    }

    /// <summary>Reads exactly so many octets.</summary>
    /// <param name="count">How many.</param>
    /// <returns>Them.</returns>
    /// <exception cref="IOException">The connection ended first.</exception>
    public byte[] Read(int count)
    {
        byte[] octets = new byte[count];
        Stream.ReadExactly(octets);
        return octets;
    }

    /// <summary>Reads until the client's end, dropping what comes.</summary>
    /// <returns>How many octets came first.</returns>
    /// <exception cref="IOException">It ended with a reset, or not within 20 seconds.</exception>
    public int ReadToEnd()
    {
        byte[] buffer = new byte[4096];
        int total = 0;
        while (Stream.Read(buffer) is var n and > 0)
        {
            total += n;
        }

        return total;
    }

    /// <summary>Says something, whole.</summary>
    /// <param name="text">Latin-1.</param>
    public void Send(string text) => Send(Encoding.Latin1.GetBytes(text));

    /// <summary>Says something, whole.</summary>
    /// <param name="octets">It.</param>
    public void Send(byte[] octets)
    {
        Stream.Write(octets);
        Stream.Flush();
    }

    /// <summary>Says something in pieces, each its own segment (TCP_NODELAY is on) or TLS record, with a pause between them long enough for
    /// the client to have read the one before.</summary>
    /// <param name="octets">It.</param>
    /// <param name="cuts">Where it is cut.</param>
    public void SendCut(byte[] octets, params int[] cuts)
    {
        int from = 0;
        foreach (int cut in cuts.Append(octets.Length))
        {
            Stream.Write(octets, from, cut - from);
            Stream.Flush();
            Thread.Sleep(cut < octets.Length ? 5 : 0);
            from = cut;
        }
    }

    /// <summary>Ends this side as politely as it can be: close_notify over TLS - SslStream's own Dispose sends none, which its client has to take for a cut -, then
    /// a FIN. What the client says still arrives. The proxy does so itself when the test's code returns; a second call does nothing.</summary>
    /// <exception cref="IOException">The connection is gone, or its TLS layer takes no close_notify any more: the inner exception is what SslStream threw then.</exception>
    /// <exception cref="ObjectDisposedException">The test's code closed the socket.</exception>
    /// <exception cref="SocketException">The connection is gone.</exception>
    public void End()
    {
        if (ended)
        {
            return;
        }

        ended = true;
        try
        {
            (Stream as SslStream)?.ShutdownAsync().GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is not (IOException or SocketException or InvalidOperationException))
        {
            // OpenSSL's refusal - of a layer that a read on the other thread found broken, say - comes as it is out of ShutdownAsync alone: Interop.OpenSsl.SslException, a
            // type that nobody outside .NET can name (2026-12-25: past every catch here it ended a whole run on CI).
            throw new IOException("the TLS layer takes no close_notify", e);
        }

        Socket.Shutdown(SocketShutdown.Send);
    }

    /// <summary>Resets the connection: a RST goes, whatever is on its way.</summary>
    public void Reset()
    {
        Socket.LingerState = new LingerOption(true, 0);
        Socket.Close();
    }

    /// <summary>The tunnel: connects to an origin on 127.0.0.1 and carries octets both ways until both sides ended. The origin's end is passed on
    /// as <see cref="End"/> says it, the client's as a FIN, a reset as a reset.</summary>
    /// <param name="port">The origin's port.</param>
    /// <param name="delayMs">How long each octet is on its way, each way: a far origin's distance, not a slow one's rate.</param>
    /// <param name="piece">Octets a piece at most, each written by itself, or 0: as they come.</param>
    /// <param name="holdEvery">Each time so many of the client's octets came, nothing is read for 300 ms: a body longer than the client's socket holds (2.6 MB
    /// on the loopback) fills it then. 0: never.</param>
    /// <param name="heard">Where every octet of the client's is kept too, or null. Whole once this returns.</param>
    public void Relay(int port, int delayMs = 0, int piece = 0, int holdEvery = 0, Stream? heard = null)
    {
        var origin = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        proxy.Keep(origin);
        origin.Connect(IPAddress.Loopback, port);
        Relay(new NetworkStream(origin, ownsSocket: true), origin, delayMs, piece, holdEvery, heard);
    }

    /// <summary>The tunnel to an origin already connected to.</summary>
    /// <param name="origin">Its stream, closed at the end.</param>
    /// <param name="under">Its socket.</param>
    /// <param name="delayMs">How long each octet is on its way, each way.</param>
    /// <param name="piece">Octets a piece at most, or 0.</param>
    /// <param name="holdEvery">After how many of the client's octets it rests, or 0.</param>
    /// <param name="heard">Where the client's octets are kept too, or null.</param>
    private void Relay(NetworkStream origin, Socket under, int delayMs, int piece, int holdEvery, Stream? heard)
    {
        using (origin)
        {
            var back = new Thread(() => Guarded(() => Carry(origin, Stream, End, Reset, delayMs, piece))) { IsBackground = true };
            back.Start();
            Carry(Stream, origin, () => under.Shutdown(SocketShutdown.Send), () => Abort(under), delayMs, piece, holdEvery, heard);
            back.Join(TunnelAbi.Patience);
        }
    }

    /// <summary>A thread's work, whose exceptions are the proxy's failures: out of a thread one would end the whole run, without a failed test to say why.</summary>
    /// <param name="work">It.</param>
    private void Guarded(Action work)
    {
        try
        {
            work();
        }
        catch (Exception e)
        {
            proxy.Fail(e);
        }
    }

    /// <summary>Resets a socket.</summary>
    /// <param name="socket">It.</param>
    private static void Abort(Socket socket)
    {
        socket.LingerState = new LingerOption(true, 0);
        socket.Close();
    }

    /// <summary>One direction of a tunnel, until its source ends.</summary>
    /// <param name="from">The source.</param>
    /// <param name="to">The sink.</param>
    /// <param name="end">Passes the source's end on.</param>
    /// <param name="reset">Passes its reset on.</param>
    /// <param name="delayMs">How long an octet is on its way.</param>
    /// <param name="piece">Octets a piece at most, or 0.</param>
    /// <param name="holdEvery">After how many octets it reads nothing for 300 ms, or 0.</param>
    /// <param name="heard">Where they are kept too, or null.</param>
    private void Carry(Stream from, Stream to, Action end, Action reset, int delayMs, int piece, int holdEvery = 0, Stream? heard = null)
    {
        // A queue between two threads where there is a distance to cover: what is on its way holds nothing up behind it.
        using var way = new BlockingCollection<(long Due, byte[] Octets)>();
        Thread? sender = null;
        if (delayMs > 0)
        {
            sender = new Thread(() => Guarded(() =>
            {
                foreach ((long due, byte[] octets) in way.GetConsumingEnumerable())
                {
                    long wait = due - Stopwatch.GetTimestamp();
                    if (wait > 0)
                    {
                        Thread.Sleep(TimeSpan.FromSeconds((double)wait / Stopwatch.Frequency));
                    }

                    try
                    {
                        to.Write(octets);
                        to.Flush();
                    }
                    catch (Exception e) when (e is IOException or ObjectDisposedException)
                    {
                        return;
                    }
                }
            })) { IsBackground = true };
            sender.Start();
        }

        byte[] buffer = new byte[65536];
        int taken = 0;
        try
        {
            while (from.Read(buffer) is var n and > 0)
            {
                taken += n;
                heard?.Write(buffer, 0, n);
                if (holdEvery > 0 && taken >= holdEvery)
                {
                    taken = 0;
                    Pause.AtLeast(300);
                }

                for (int at = 0; at < n;)
                {
                    int size = piece == 0 ? n - at : Math.Min(piece, n - at);
                    if (sender == null)
                    {
                        to.Write(buffer, at, size);
                        to.Flush();
                    }
                    else
                    {
                        way.Add((Stopwatch.GetTimestamp() + delayMs * Stopwatch.Frequency / 1000, buffer.AsSpan(at, size).ToArray()));
                    }

                    at += size;
                }
            }

            way.CompleteAdding();
            sender?.Join(TunnelAbi.Patience);
            end();
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
        {
            way.CompleteAdding();
            try
            {
                reset();
            }
            catch (Exception gone) when (gone is SocketException or ObjectDisposedException)
            {
                // the other side went first
            }
        }
        finally
        {
            // Before the queue goes: a thread that still takes from it would throw where nobody catches, which ends the whole process without a failed test.
            sender?.Join(TunnelAbi.Patience);
        }
    }

    // ---- a SOCKS server's side, written from RFC 1928, RFC 1929 and SOCKS4.protocol

    /// <summary>What a client asked a SOCKS server for.</summary>
    /// <param name="Version">4 or 5.</param>
    /// <param name="Methods">The methods it offered (5).</param>
    /// <param name="User">Its user name or user id, or null: none was said.</param>
    /// <param name="Password">Its password, or null.</param>
    /// <param name="Host">The origin: a name as it was written, or an address as .NET writes it.</param>
    /// <param name="Named">Whether it was a name.</param>
    /// <param name="Port">Its port.</param>
    internal sealed record SocksHeard(int Version, byte[] Methods, string? User, string? Password, string Host, bool Named, int Port);

    /// <summary>Serves a SOCKS client up to its request, which waits for an answer then (<see cref="GrantSocks"/>, or the test's own
    /// words).</summary>
    /// <param name="wantsUser">Choose user name and password among SOCKS 5's methods (it must have been offered); else none.</param>
    /// <returns>What it asked for.</returns>
    public SocksHeard ReadSocks(bool wantsUser = false)
    {
        int version = Read(1)[0];
        if (version == 4)
        {
            byte[] fixedPart = Read(7);
            Assert.Equal(1, fixedPart[0]);
            string id = ReadToNul();
            bool named = fixedPart[3] == 0 && fixedPart[4] == 0 && fixedPart[5] == 0 && fixedPart[6] != 0;
            return new SocksHeard(4, [], id, null, named ? ReadToNul() : new IPAddress(fixedPart.AsSpan(3, 4)).ToString(), named, (fixedPart[1] << 8) | fixedPart[2]);
        }

        Assert.Equal(5, version);
        byte[] methods = Read(Read(1)[0]);
        string? user = null, password = null;
        Assert.Contains((byte)(wantsUser ? 2 : 0), methods);
        Send([5, (byte)(wantsUser ? 2 : 0)]);
        if (wantsUser)
        {
            Assert.Equal(1, Read(1)[0]);
            user = Encoding.Latin1.GetString(Read(Read(1)[0]));
            password = Encoding.Latin1.GetString(Read(Read(1)[0]));
            Send([1, 0]);
        }

        byte[] request = Read(4);
        Assert.Equal([5, 1, 0], request[..3]);
        string host = request[3] switch
        {
            1 => new IPAddress(Read(4)).ToString(),
            4 => new IPAddress(Read(16)).ToString(),
            3 => Encoding.Latin1.GetString(Read(Read(1)[0])),
            _ => throw new InvalidOperationException($"address type {request[3]}"),
        };
        byte[] port = Read(2);
        return new SocksHeard(5, methods, user, password, host, request[3] == 3, (port[0] << 8) | port[1]);
    }

    /// <summary>The answer that opens the tunnel, in the client's version.</summary>
    /// <param name="heard">What it asked.</param>
    public void GrantSocks(SocksHeard heard) => Send(heard.Version == 5 ? [5, 0, 0, 1, 127, 0, 0, 1, 0, 80] : [0, 90, 0, 0, 0, 0, 0, 0]);

    /// <summary>Reads a NUL-terminated text.</summary>
    /// <returns>It, without the NUL.</returns>
    private string ReadToNul()
    {
        var text = new StringBuilder();
        while (Read(1)[0] is var octet and not 0)
        {
            text.Append((char)octet);
        }

        return text.ToString();
    }
}

/// <summary>One call of on_tunnel, as it was made: a question, or how the way of a dial ended.</summary>
/// <param name="Tunnel">The question's number; 0: no question, the way is over.</param>
/// <param name="Before">The number of the dial's question before it, whose CONNECT got <paramref name="Status"/>; 0: a dial's first.</param>
/// <param name="Status">What the proxy said to that CONNECT; 0: a dial's first question, or a way that ended without a tunnel.</param>
/// <param name="Fields">Its answer's fields, "name: value".</param>
/// <param name="Kept">Whether the answer says that the next CONNECT goes on the same connection.</param>
/// <param name="Thread">The managed thread it came on: the worker's.</param>
internal sealed record TunnelAsk(ulong Tunnel, ulong Before, int Status, IReadOnlyList<string> Fields, bool Kept, int Thread)
{
    /// <summary>A field's value, or null.</summary>
    /// <param name="name">Its name, in the case it came in.</param>
    /// <returns>It.</returns>
    public string? Field(string name) => Fields.Select(f => f.Split(": ", 2)).FirstOrDefault(p => p[0] == name)?[1];
}

/// <summary>
/// An upstream whose members are proxies, from a test's words: every setting an init property, the memory create and the connections need
/// owned here. <see cref="Open"/> makes it, <see cref="Refusal"/> asks what create says of it.
/// </summary>
/// <remarks>Dispose releases the upstream and frees the options' memory: only after the server that uses it stopped, or no
/// connection of its is left.</remarks>
internal sealed unsafe class TunnelUpstream : IDisposable
{
    /// <summary>The proxy's TLS options and the origin's, two in a block.</summary>
    private readonly TlsClientOptions* names = (TlsClientOptions*)NativeMemory.AllocZeroed(2, (nuint)sizeof(TlsClientOptions));

    /// <summary>Their names' octets.</summary>
    private readonly List<NativeOctets> octets = [];

    /// <summary>The last question's number of each dial whose way is not over (under its own lock: every worker asks).</summary>
    private readonly HashSet<ulong> open = [];

    /// <summary>The objects that <see cref="Asked"/> may be called for, by their numbers. on_tunnel's context is such a number and no handle, for a call may
    /// come after its object went: until the server has stopped (httpasm.h), and a test closes its engine after its upstreams. It then finds nobody here.
    /// (Until 2026-12-25 it found a freed handle, and threw on the worker's thread, where nobody catches: xUnit's handler for that waits for the
    /// run's end, and the run waited for the worker.)</summary>
    private static readonly ConcurrentDictionary<nint, TunnelUpstream> numbered = new();

    /// <summary>The last number given in <see cref="numbered"/>.</summary>
    private static long lastNumber;

    /// <summary>This object's number there; 0: none yet.</summary>
    private nint number;

    /// <summary>httpasm_upstream_proxy_kind.</summary>
    public uint Kind { get; init; } = TunnelAbi.Connect;

    /// <summary>The proxies' ports, one a member.</summary>
    public required int[] Proxies { get; init; }

    /// <summary>Where they all are.</summary>
    public IPAddress Address { get; init; } = IPAddress.Loopback;

    /// <summary>The origin's host as the proxy is told it, or null.</summary>
    public string? Host { get; init; } = "origin.test";

    /// <summary>Its port.</summary>
    public int Port { get; init; } = 443;

    /// <summary>Proxy-Authorization's value, or null.</summary>
    public string? Authorization { get; init; }

    /// <summary>SOCKS' user, or null.</summary>
    public string? User { get; init; }

    /// <summary>SOCKS' password, or null.</summary>
    public string? Password { get; init; }

    /// <summary>CONNECT's other fields.</summary>
    public (string Name, string Value)[] Fields { get; init; } = [];

    /// <summary>TLS to the proxy, or null.</summary>
    public HttpsClientConfig? ProxyTls { get; init; }

    /// <summary>The proxy's name for SNI and its certificate, or null: no options are given.</summary>
    public string? ProxyName { get; init; }

    /// <summary>on_tunnel: gets each question on the worker, returns 0 or 1; null: none is set. An exception it throws answers 0 and is kept in
    /// <see cref="Failures"/>.</summary>
    public Func<TunnelAsk, int>? OnTunnel { get; init; }

    /// <summary>on_tunnel's last call for a dial: gets on the worker how its way ended, returns 0, or 1 to refuse the proxy that opened the tunnel; null: 0. An
    /// exception as <see cref="OnTunnel"/>'s.</summary>
    public Func<TunnelAsk, int>? OnOver { get; init; }

    /// <summary>What the members speak with the origin.</summary>
    public uint Member { get; init; } = UpstreamAbi.MemberPlain;

    /// <summary>The origin's TLS configuration, or null.</summary>
    public HttpsClientConfig? OriginTls { get; init; }

    /// <summary>The origin's name for SNI, or null.</summary>
    public string? OriginName { get; init; }

    /// <summary>Changes the options before create reads them, or null.</summary>
    public Func<UpstreamOptions, UpstreamOptions>? Change { get; init; }

    /// <summary>Changes the proxy before create reads it, or null.</summary>
    public Func<UpstreamProxy, UpstreamProxy>? ChangeProxy { get; init; }

    /// <summary>The upstream, once <see cref="Open"/> made it; 0 after <see cref="Dispose"/>.</summary>
    public nint Pointer { get; private set; }

    /// <summary>Every question so far, in order.</summary>
    public ConcurrentQueue<TunnelAsk> Asks { get; } = new();

    /// <summary>Every dial's way that was told to be over, in order.</summary>
    public ConcurrentQueue<TunnelAsk> Ends { get; } = new();

    /// <summary>How many dials asked something and were not told to be over yet.</summary>
    public int Unended
    {
        get
        {
            lock (open)
            {
                return open.Count;
            }
        }
    }

    /// <summary>What <see cref="OnTunnel"/> or <see cref="OnOver"/> threw, and every call that did not fit those before it - a question, or an end, that follows none
    /// that was a dial's last -: a test asserts it empty.</summary>
    public ConcurrentQueue<Exception> Failures { get; } = new();

    /// <summary>Makes the upstream.</summary>
    /// <returns>This.</returns>
    /// <exception cref="InvalidOperationException">create refused it.</exception>
    public TunnelUpstream Open()
    {
        int error = Create();
        return error == 0 ? this : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }

    /// <summary>What create says: 0 (the upstream made is released at once), or its error.</summary>
    /// <returns>It.</returns>
    public int Refusal()
    {
        int error = Create();
        Native.UpstreamDestroy(Pointer);
        Pointer = 0;
        return error;
    }

    /// <summary>httpasm_upstream_tunnel_authorize with a text.</summary>
    /// <param name="server">The server.</param>
    /// <param name="tunnel">The number.</param>
    /// <param name="value">The value, Latin-1, or null.</param>
    /// <returns>Its answer.</returns>
    public static int Authorize(nint server, ulong tunnel, string? value)
    {
        byte[]? text = value == null ? null : Encoding.Latin1.GetBytes(value);
        fixed (byte* t = text)
        {
            return Native.UpstreamTunnelAuthorize(server, tunnel, value is "" ? (byte*)1 : t, (nuint)(text?.Length ?? 0));
        }
    }

    /// <summary>Releases the upstream and frees what it needed.</summary>
    public void Dispose()
    {
        if (Pointer != 0)
        {
            Native.UpstreamDestroy(Pointer);
            Pointer = 0;
        }

        numbered.TryRemove(number, out _);
        foreach (NativeOctets o in octets)
        {
            o.Dispose();
        }

        octets.Clear();
        NativeMemory.Free(names);
    }

    /// <summary>Calls create with the settings, every text in memory that goes when it returns: it must have copied them.</summary>
    /// <returns>0 with <see cref="Pointer"/> set, or its error.</returns>
    private int Create()
    {
        number = number != 0 ? number : (nint)Interlocked.Increment(ref lastNumber);
        numbered[number] = this;
        names[0] = Name(ProxyName);
        names[1] = Name(OriginName);
        using var host = Text(Host);
        using var authorization = Text(Authorization);
        using var user = Text(User);
        using var password = Text(Password);
        using var fields = new NativeFields(Fields);
        var members = new UpstreamMember[Proxies.Length];
        for (int i = 0; i < members.Length; i++)
        {
            members[i] = new UpstreamMember { Address = HttpAsmAddress.From(Address, Proxies[i]), Flags = Member };
        }

        var proxy = new UpstreamProxy
        {
            Kind = Kind, Port = (uint)Port, Host = host.Pointer, HostLength = (uint)host.Length,
            Authorization = Authorization == null ? null : authorization.Pointer, AuthorizationLength = (uint)authorization.Length,
            User = User == null ? null : user.Pointer, UserLength = (uint)user.Length,
            Password = Password == null ? null : password.Pointer, PasswordLength = (uint)password.Length,
            Fields = fields.Count == 0 ? null : fields.Pointer, FieldCount = fields.Count,
            Tls = ProxyTls == null ? null : ProxyTls.Pointer, TlsOptions = ProxyName == null ? null : &names[0],
        };
        if (Host == null)
        {
            proxy.Host = null;
        }

        if (OnTunnel != null)
        {
            proxy.OnTunnel = &Asked;
            proxy.TunnelContext = number;
        }

        proxy = ChangeProxy?.Invoke(proxy) ?? proxy;
        fixed (UpstreamMember* m = members)
        {
            var options = new UpstreamOptions
            {
                Members = m, MemberCount = (uint)members.Length, Flags = UpstreamAbi.FailFast, ConnectTimeoutMs = TunnelAbi.Patience, Proxy = &proxy,
                Tls = OriginTls == null ? null : OriginTls.Pointer, TlsOptions = OriginName == null ? null : &names[1],
            };
            options = Change?.Invoke(options) ?? options;
            int error = 0;
            Pointer = Native.UpstreamCreate(&options, &error);
            return Pointer != 0 ? 0 : error;
        }
    }

    /// <summary>A text for the length of a call.</summary>
    /// <param name="text">It, Latin-1, or null: no octets.</param>
    /// <returns>Its octets.</returns>
    private static NativeOctets Text(string? text) => new(Encoding.Latin1.GetBytes(text ?? ""));

    /// <summary>TLS options that name a server, its octets kept until <see cref="Dispose"/>.</summary>
    /// <param name="name">The name, or null: none.</param>
    /// <returns>Them.</returns>
    private TlsClientOptions Name(string? name)
    {
        if (name == null)
        {
            return default;
        }

        var text = new NativeOctets(Encoding.ASCII.GetBytes(name));
        octets.Add(text);
        return new TlsClientOptions { ServerName = text.Pointer, ServerNameLength = (nuint)text.Length };
    }

    /// <summary>on_tunnel, on a worker: the call copied out and held to those before it, the test's code asked, or told.</summary>
    /// <param name="context">This object's number (<see cref="numbered"/>).</param>
    /// <param name="upstream">The upstream: this one's.</param>
    /// <param name="tunnel">The question's number, or 0: the way is over.</param>
    /// <param name="answer">What the proxy said to the CONNECT before, or null: a dial's first question.</param>
    /// <returns>What the test's code returned; 0 once this object is disposed.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Asked(nint context, nint upstream, ulong tunnel, ClientResponse* answer)
    {
        if (!numbered.TryGetValue(context, out TunnelUpstream? it))
        {
            return 0;
        }

        try
        {
            Assert.Equal(it.Pointer, upstream);
            var fields = new List<string>();
            for (uint i = 0; answer != null && i < answer->Head.FieldCount; i++)
            {
                HttpField f = answer->Head.Fields[i];
                fields.Add(Encoding.Latin1.GetString(f.Name, (int)f.NameLength) + ": " + Encoding.Latin1.GetString(f.Value, (int)f.ValueLength));
            }

            if (answer != null)
            {
                Assert.True(answer->Body == null && answer->BodyLength == 0 && answer->TrailerCount == 0, "an answer with a body");
            }

            var ask = new TunnelAsk(tunnel, answer == null ? 0 : answer->Head.Connection, answer == null ? 0 : answer->Head.Status, fields,
                answer != null && (answer->Head.Flags & Abi.HeadKeepAlive) != 0, Environment.CurrentManagedThreadId);
            lock (it.open)
            {
                Assert.True(tunnel != 0 || answer != null, "no question, and nothing that ended");
                Assert.True(answer == null || it.open.Remove(ask.Before), $"{ask} follows no dial's last question");
                Assert.True(tunnel == 0 || it.open.Add(tunnel), $"{ask}: its number was another's");
            }

            if (tunnel == 0)
            {
                it.Ends.Enqueue(ask);
                return it.OnOver?.Invoke(ask) ?? 0;
            }

            it.Asks.Enqueue(ask);
            return it.OnTunnel!(ask);
        }
        catch (Exception e)
        {
            it.Failures.Enqueue(e);
            return 0;
        }
    }
}

/// <summary>What an origin behind a proxy speaks (public: a theory's parameter).</summary>
public enum Spoken
{
    /// <summary>HTTP/1.1 in the clear.</summary>
    Http1,

    /// <summary>HTTP/1.1 over TLS, the server OpenSSL's.</summary>
    Tls,

    /// <summary>HTTP/2 over TLS, chosen by ALPN.</summary>
    Http2Tls,

    /// <summary>HTTP/2 in the clear, by prior knowledge.</summary>
    Http2,
}

/// <summary>
/// An origin that says back what it was asked - "protocol scheme method authority target body" -, in any of the four ways a member can be spoken to
/// through a tunnel, with the member's flags and the TLS settings that go with it.
/// </summary>
internal sealed class EchoOrigin : IDisposable
{
    /// <summary>The origin in the clear, or null.</summary>
    private readonly ScriptedUpstream? clear;

    /// <summary>The origin over OpenSSL's TLS, or null.</summary>
    private readonly TlsOrigin? tls;

    /// <summary>The HTTP/2 origin, or null.</summary>
    private readonly RawH2Origin? h2;

    /// <summary>The certificate of the one over OpenSSL's TLS.</summary>
    private readonly TlsTestPki? pki;

    /// <summary>Starts it.</summary>
    /// <param name="spoken">What it speaks.</param>
    /// <param name="wide">(HTTP/2) Open its windows as far as they go, so that nothing holds an upload up but the socket's room; else a request's content comes a
    /// 64 KiB window at a time.</param>
    public EchoOrigin(Spoken spoken, bool wide = false)
    {
        Spoken = spoken;
        switch (spoken)
        {
            case Spoken.Http1:
                clear = new ScriptedUpstream(r => UpstreamReply.Ok($"h1 http {r.Method} {r.Header("Host")} {r.Target} {Encoding.Latin1.GetString(r.Body)}"));
                break;
            case Spoken.Tls:
                Tls = new HttpsClientConfig(["http/1.1"]);
                pki = new TlsTestPki();
                tls = new TlsOrigin(pki.Server, c =>
                {
                    while (TlsOrigin.ReadHead(c.Stream) is { } head)
                    {
                        string[] words = head.Split("\r\n")[0].Split(' ');
                        string host = head.Split("\r\n").First(l => l.StartsWith("Host: ", StringComparison.Ordinal))["Host: ".Length..];
                        string body = Encoding.Latin1.GetString(TlsOrigin.ReadBody(c.Stream, head));
                        TlsOrigin.Answer(c.Stream, words[0] == "HEAD" ? [] : Encoding.Latin1.GetBytes($"h1 https {words[0]} {host} {words[1]} {body}"));
                    }
                });
                break;
            default:
                Tls = spoken == Spoken.Http2Tls ? new HttpsClientConfig(["h2", "http/1.1"]) : null;
                h2 = new RawH2Origin((peer, _) =>
                {
                    if (wide)
                    {
                        peer.Handshake((4, 0x7FFFFFFF));                                // SETTINGS_INITIAL_WINDOW_SIZE
                        peer.AutoGrant = false;
                        peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
                    }
                    else
                    {
                        peer.Handshake();
                    }

                    while (peer.ReadRequest() is { } r)
                    {
                        peer.Respond(r.Stream, 200, Encoding.Latin1.GetBytes(
                            $"h2 {r.Pseudo(":scheme")} {r.Pseudo(":method")} {r.Pseudo(":authority")} {r.Pseudo(":path")} {Encoding.Latin1.GetString(r.Body)}"));
                    }
                }, tls: spoken == Spoken.Http2Tls ? _ => UpstreamH2TlsTests.Engine("h2") : null);
                break;
        }
    }

    /// <summary>What it speaks.</summary>
    public Spoken Spoken { get; }

    /// <summary>Its port on 127.0.0.1.</summary>
    public int Port => clear?.Port ?? tls?.Port ?? h2!.Port;

    /// <summary>Connections it accepted.</summary>
    public int Connections => clear?.Connections ?? tls?.Connections ?? h2!.Connections;

    /// <summary>The TLS configuration its clients need, or null in the clear.</summary>
    public HttpsClientConfig? Tls { get; }

    /// <summary>The flags of a member that speaks as it does.</summary>
    public uint Member => Spoken switch
    {
        Spoken.Http1 => UpstreamAbi.MemberPlain,
        Spoken.Http2 => UpstreamAbi.MemberH2c,
        _ => UpstreamAbi.MemberTls,
    };

    /// <summary>What it says to a request.</summary>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="body">The body.</param>
    /// <param name="authority">The authority.</param>
    /// <returns>Its answer's body.</returns>
    public string Echo(string method, string target, string body = "", string authority = "post.test") => Spoken switch
    {
        Spoken.Http1 => $"h1 http {method} {authority} {target} {body}",
        Spoken.Tls => $"h1 https {method} {authority} {target} {body}",
        Spoken.Http2Tls => $"h2 https {method} {authority} {target} {body}",
        _ => $"h2 http {method} {authority} {target} {body}",
    };

    /// <summary>Asserts that no serving thread failed.</summary>
    public void AssertNoFailures()
    {
        h2?.AssertNoFailures();
        Assert.True(tls == null || tls.Failures.IsEmpty, tls == null ? "" : string.Join("\n", tls.Failures));
    }

    /// <summary>Stops it. Its TLS configuration goes too: the server that uses it has to have stopped.</summary>
    public void Dispose()
    {
        clear?.Dispose();
        tls?.Dispose();
        h2?.Dispose();
        pki?.Dispose();
        Tls?.Dispose();
    }
}
