using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// A TLS server configuration in native memory for the HTTPS tests (M2 step 5), shaped as a
/// caller of the C ABI shapes it: the key loaded (httpasm_private_key_load), the library's own
/// random source and clock (httpasm_tls_random, httpasm_tls_time: every worker thread draws at
/// once, and the scripted sources of the engine's tests are not thread-safe), the protocols
/// offered over ALPN, then httpasm_tls13_server_config_init called twice as httpasm.h says - once
/// with no buffer to learn the Certificate message's room, once to build it. Everything it hands
/// the library (the key, the protocols, the buffer, the configuration) stays where it is until
/// <see cref="Dispose"/>, which must come after every server that uses it is destroyed.
/// </summary>
internal sealed unsafe class HttpsConfig : IDisposable
{
    /// <summary>The loaded private key.</summary>
    private readonly PrivateKey* key;

    /// <summary>The configuration.</summary>
    private readonly TlsServerConfig* config;

    /// <summary>The Certificate message's buffer (and the compressed messages', when asked).</summary>
    private byte* certificate;

    /// <summary>The ProtocolNameList's contents (each name a length octet, then the name).</summary>
    private readonly byte* alpn;

    /// <summary>
    /// Loads the key and initializes the configuration.
    /// </summary>
    /// <param name="keyFile">The private key's file (DER or PEM).</param>
    /// <param name="chain">The DER certificates, the leaf first.</param>
    /// <param name="protocols">The protocols offered over ALPN in the server's order (null or
    /// empty: no ALPN - the server then speaks HTTP/1.1).</param>
    /// <param name="flags">HTTPASM_TLS_* configuration flags (client authentication, ...).</param>
    /// <param name="configure">Sets more "in" fields before init (tickets, early data, a
    /// replay filter, compression), as a caller does; null: nothing more.</param>
    /// <exception cref="InvalidOperationException">The key does not load, or init refuses the
    /// configuration (its answer in the message).</exception>
    public HttpsConfig(byte[] keyFile, IReadOnlyList<byte[]> chain, IReadOnlyList<string>? protocols = null, uint flags = 0, ConfigSetter? configure = null)
    {
        key = (PrivateKey*)NativeMemory.AllocZeroed((nuint)sizeof(PrivateKey));
        config = (TlsServerConfig*)NativeMemory.AllocZeroed((nuint)sizeof(TlsServerConfig));
        fixed (byte* k = keyFile)
        {
            if (Native.PrivateKeyLoad(key, k, (nuint)keyFile.Length) <= 0)
            {
                Dispose();
                throw new InvalidOperationException("the key does not load");
            }
        }

        nint library = NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);
        config->Key = key;
        config->Random = (delegate* unmanaged<void*, byte*, nuint, int>)NativeLibrary.GetExport(library, "httpasm_tls_random");
        config->Time = (delegate* unmanaged<void*, ulong>)NativeLibrary.GetExport(library, "httpasm_tls_time");
        config->Flags = flags;
        if (protocols is { Count: > 0 })
        {
            byte[] list = [.. protocols.SelectMany(p => (byte[])[(byte)p.Length, .. Encoding.ASCII.GetBytes(p)])];
            alpn = (byte*)NativeMemory.Alloc((nuint)list.Length);
            list.CopyTo(new Span<byte>(alpn, list.Length));
            config->Alpn = alpn;
            config->AlpnLength = (uint)list.Length;
        }

        configure?.Invoke(config);
        // the room first (-3 leaves the octets needed in certificate_length), then the message
        int answer = TlsServerHarness.InitConfig(config, chain, null, 0);
        if (answer == -3)
        {
            nuint room = config->CertificateLength;
            certificate = (byte*)NativeMemory.AllocZeroed(room);
            answer = TlsServerHarness.InitConfig(config, chain, certificate, room);
        }

        if (answer != 0)
        {
            Dispose();
            throw new InvalidOperationException($"httpasm_tls13_server_config_init: {answer}");
        }
    }

    /// <summary>The configuration, for httpasm_server_options.tls.</summary>
    public nint Pointer => (nint)config;

    /// <summary>The configuration as init left it (a copy).</summary>
    public TlsServerConfig Config => *config;

    /// <summary>Frees what the configuration holds. Every server that uses it must be gone.</summary>
    public void Dispose()
    {
        NativeMemory.Free(certificate);
        certificate = null;
        NativeMemory.Free(alpn);
        NativeMemory.Free(config);
        NativeMemory.Free(key);
    }
}

/// <summary>
/// A TLS client configuration in native memory for httpasm_client_connect_tls (M2 step 5), shaped
/// as a C caller shapes it: the library's random source and clock (the clock lets the client
/// save the sessions the server's tickets give), the protocols offered over ALPN, our key and
/// certificate when the server is to authenticate us, then httpasm_tls13_client_config_init.
/// Everything it hands the library stays where it is until <see cref="Dispose"/>, which must
/// come after every client that uses it is closed.
/// </summary>
internal sealed unsafe class HttpsClientConfig : IDisposable
{
    /// <summary>Our loaded private key, or null.</summary>
    private readonly PrivateKey* key;

    /// <summary>The configuration.</summary>
    private readonly TlsClientConfig* config;

    /// <summary>Our Certificate message's buffer (one octet without a chain).</summary>
    private readonly byte* certificate;

    /// <summary>The ProtocolNameList's contents, or null without ALPN.</summary>
    private readonly NativeOctets? alpn;

    /// <summary>Loads the key (when given) and initializes the configuration.</summary>
    /// <param name="protocols">The protocols offered over ALPN in order (null or empty: none).</param>
    /// <param name="credential">Our certificate and key for client authentication, or null.</param>
    /// <param name="flags">HTTPASM_TLS_CLIENT_* flags.</param>
    /// <param name="clock">Whether the configuration has a clock (false: no session is saved
    /// or resumed - a C caller that sets none).</param>
    /// <param name="configure">Sets more "in" fields before init (groups, suites), or null.</param>
    /// <exception cref="InvalidOperationException">The key does not load, or init refuses the
    /// configuration (its answer in the message).</exception>
    public HttpsClientConfig(IReadOnlyList<string>? protocols = null, TlsInteropTests.Credential? credential = null, uint flags = 0,
        bool clock = true, ClientConfigSetter? configure = null)
    {
        config = (TlsClientConfig*)NativeMemory.AllocZeroed((nuint)sizeof(TlsClientConfig));
        IReadOnlyList<byte[]> chain = credential is null ? [] : [credential.Certificate];
        int total = 8 + chain.Sum(c => c.Length + 5);
        certificate = (byte*)NativeMemory.AllocZeroed((nuint)total);
        if (credential is not null)
        {
            key = (PrivateKey*)NativeMemory.AllocZeroed((nuint)sizeof(PrivateKey));
            fixed (byte* k = credential.Key)
            {
                if (Native.PrivateKeyLoad(key, k, (nuint)credential.Key.Length) <= 0)
                {
                    Dispose();
                    throw new InvalidOperationException("the key does not load");
                }
            }
        }

        nint library = NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);
        config->Key = key;
        config->Random = (delegate* unmanaged<void*, byte*, nuint, int>)NativeLibrary.GetExport(library, "httpasm_tls_random");
        if (clock)
        {
            config->Time = (delegate* unmanaged<void*, ulong>)NativeLibrary.GetExport(library, "httpasm_tls_time");
        }

        config->Flags = flags;
        if (protocols is { Count: > 0 })
        {
            alpn = new NativeOctets(Protocols.List([.. protocols]));
            config->Alpn = alpn.Pointer;
            config->AlpnLength = (uint)alpn.Length;
        }

        configure?.Invoke(config);
        int answer = TlsClientHarness.InitConfig(config, chain, certificate, (nuint)total);
        if (answer != 0)
        {
            Dispose();
            throw new InvalidOperationException($"httpasm_tls13_client_config_init: {answer}");
        }
    }

    /// <summary>The configuration, for httpasm_client_connect_tls.</summary>
    public TlsClientConfig* Pointer => config;

    /// <summary>Frees what the configuration holds. Every client that uses it must be closed.</summary>
    public void Dispose()
    {
        NativeMemory.Free(certificate);
        alpn?.Dispose();
        NativeMemory.Free(config);
        NativeMemory.Free(key);
    }
}

/// <summary>
/// A TLS 1.3 server of our own engine (<see cref="TlsServerHarness"/>) over sockets, scripted by
/// the test one connection at a time (M2 step 5): the server side the C client's tests need
/// exact, where an HTTP server keeps it to the protocol - a KeyUpdate before an answer, a
/// post-handshake CertificateRequest, application data no request asked for, a body that ends at
/// the close with close_notify or without it (a truncation), an alert mid-connection, silence.
/// Each accepted connection gets a fresh engine from the factory and runs the script on the
/// listener's own thread; what a script throws is kept in <see cref="Errors"/>.
/// </summary>
internal sealed class EngineTlsServer : IDisposable
{
    /// <summary>The listener on 127.0.0.1.</summary>
    private readonly TcpListener listener;

    /// <summary>The accept loop.</summary>
    private readonly Task loop;

    /// <summary>Starts listening and serving.</summary>
    /// <param name="make">Makes each connection's engine (a fresh server harness).</param>
    /// <param name="script">What the server does on each connection.</param>
    /// <param name="receiveBuffer">The accepted sockets' receive buffer, set on the listener (0: the kernel's own, which grows). What a client sends to a server that does not read goes no further than this.</param>
    /// <remarks>The accept loop gets a thread of its own (LongRunning), not one of the pool's: it
    /// blocks in AcceptSocket and in the script's reads, and under the suite's parallel load a
    /// starved pool once started it after a client's 300 ms timeout had passed
    /// (TimesOutAnAnswerThatStops failed its connect in two of the coverage gate's six suite runs,
    /// 2026-12-01). A dedicated thread starts at once, whatever the pool is doing.</remarks>
    public EngineTlsServer(Func<TlsServerHarness> make, Action<EngineTlsPeer> script, int receiveBuffer = 0)
    {
        listener = new TcpListener(IPAddress.Loopback, 0);
        if (receiveBuffer > 0)
        {
            listener.Server.ReceiveBufferSize = receiveBuffer;              // before the listen: what accepted sockets offer
        }

        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        loop = Task.Factory.StartNew(() =>
        {
            while (true)
            {
                Socket accepted;
                try
                {
                    accepted = listener.AcceptSocket();
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException
                                              // (2026-12-16) TcpListener.Stop racing AcceptSocket: AcceptSocket checks
                                              // the listener is active, then reads its socket, which a Stop between
                                              // the two has nulled - an NRE the coverage gate met once
                                              // (BoundsTlsReadsInOctetsAndTime's Dispose)
                                              or NullReferenceException)
                {
                    return;                     // stopped (an accept after Stop: "not listening")
                }

                using var peer = new EngineTlsPeer(accepted, make());
                try
                {
                    script(peer);
                }
                catch (Exception e) when (e is IOException or SocketException or InvalidOperationException or Xunit.Sdk.XunitException)
                {
                    Errors.Enqueue(e);
                }
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>What the scripts threw, in order.</summary>
    public System.Collections.Concurrent.ConcurrentQueue<Exception> Errors { get; } = new();

    /// <summary>Stops listening and waits for the script in progress. Again: nothing more.</summary>
    public void Dispose()
    {
        listener.Stop();
        loop.Wait(TimeSpan.FromSeconds(15));        // (the loop catches its own ends: it never faults)
    }
}

/// <summary>
/// One connection of an <see cref="EngineTlsServer"/>: the server engine and its socket, with the
/// moves a script makes. Plaintext the client sent collects in <see cref="Plain"/>; every
/// receive call's answer in <see cref="Events"/>.
/// </summary>
internal sealed class EngineTlsPeer : IDisposable
{
    /// <summary>The accepted socket.</summary>
    private readonly Socket socket;

    /// <summary>Ciphertext received, not yet taken (a partial record).</summary>
    private readonly List<byte> pending = [];

    /// <summary>Takes over an accepted socket and its engine.</summary>
    /// <param name="socket">The socket.</param>
    /// <param name="tls">The engine (disposed with the peer).</param>
    public EngineTlsPeer(Socket socket, TlsServerHarness tls)
    {
        this.socket = socket;
        socket.NoDelay = true;
        Tls = tls;
    }

    /// <summary>The server engine.</summary>
    public TlsServerHarness Tls { get; }

    /// <summary>(M5's client, C5) The socket, for what the kernel counted of its connection: its octets are this peer's alone to read and to write.</summary>
    public Socket Socket => socket;

    /// <summary>The plaintext the client sent and the script has not taken.</summary>
    public List<byte> Plain { get; } = [];

    /// <summary>Every receive call's answer.</summary>
    public List<TlsServerHarness.Received> Events { get; } = [];

    /// <summary>Whether the client's socket ended (FIN or reset).</summary>
    public bool Ended { get; private set; }

    /// <summary>Whether the client's close_notify came.</summary>
    public bool PeerClosed { get; private set; }

    /// <summary>Sends what the engine queued.</summary>
    public void Flush() => Raw(Tls.TakeOutput());

    /// <summary>Sends octets as they are (past the engine).</summary>
    /// <param name="octets">The octets.</param>
    public void Raw(ReadOnlySpan<byte> octets)
    {
        try
        {
            while (octets.Length > 0)
            {
                octets = octets[socket.Send(octets)..];
            }
        }
        catch (SocketException)
        {
            Ended = true;
        }
    }

    /// <summary>Pumps until a condition holds, the client's socket ends, or the time runs out.</summary>
    /// <param name="until">The condition.</param>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Whether the condition held.</returns>
    public bool Pump(Func<EngineTlsPeer, bool> until, int timeoutMs = 10_000)
    {
        var clock = Stopwatch.StartNew();
        byte[] buffer = new byte[1 << 16];
        while (true)
        {
            Flush();
            if (until(this))
            {
                return true;
            }

            long left = timeoutMs - clock.ElapsedMilliseconds;
            if (Ended || left <= 0)
            {
                return false;
            }

            if (!socket.Poll((int)Math.Min(left, 100) * 1000, SelectMode.SelectRead))
            {
                continue;
            }

            int n;
            try
            {
                n = socket.Receive(buffer);
            }
            catch (SocketException)
            {
                n = 0;
            }

            if (n == 0)
            {
                Ended = true;
                continue;
            }

            pending.AddRange(buffer.AsSpan(0, n));
            while (pending.Count > 0)
            {
                TlsServerHarness.Received r = Tls.Receive(CollectionsMarshal.AsSpan(pending));
                if (r.Answer == 0)
                {
                    break;
                }

                Events.Add(r);
                if (r.Event.Kind == TlsEngine.EventData)
                {
                    Plain.AddRange(r.Data);
                }
                else if (r.Event.Kind == TlsEngine.EventClosed)
                {
                    PeerClosed = true;
                }

                if (r.Answer < 0)
                {
                    pending.Clear();
                    break;
                }

                pending.RemoveRange(0, (int)r.Answer);
            }
        }
    }

    /// <summary>The handshake: pumps until CONNECTED (or a failure).</summary>
    /// <returns>Whether it connected.</returns>
    public bool Handshake() => Pump(p => p.Events.Any(e => e.Event.Kind is TlsEngine.EventConnected or TlsEngine.EventFailed))
        && Events.Any(e => e.Event.Kind == TlsEngine.EventConnected);

    /// <summary>Waits for one whole HTTP/1.1 request head (and its Content-Length body), takes it
    /// out of <see cref="Plain"/> and returns it.</summary>
    /// <returns>The request's octets.</returns>
    /// <exception cref="IOException">No whole request came in time.</exception>
    public byte[] ReadRequest()
    {
        int whole = 0;
        bool Complete(EngineTlsPeer p)
        {
            byte[] all = [.. p.Plain];
            int end = all.AsSpan().IndexOf("\r\n\r\n"u8);
            if (end < 0)
            {
                return false;
            }

            Match m = Regex.Match(Encoding.Latin1.GetString(all, 0, end), @"(?im)^content-length:\s*(\d+)");
            whole = end + 4 + (m.Success ? int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : 0);
            return all.Length >= whole;
        }

        if (!Pump(Complete))
        {
            throw new IOException("no whole request came");
        }

        byte[] request = [.. Plain.Take(whole)];
        Plain.RemoveRange(0, whole);
        return request;
    }

    /// <summary>Seals and sends plaintext (as many records as it takes).</summary>
    /// <param name="plaintext">The plaintext.</param>
    /// <exception cref="InvalidOperationException">The engine refused it.</exception>
    public void Write(ReadOnlySpan<byte> plaintext)
    {
        while (plaintext.Length > 0)
        {
            long n = Tls.Send(plaintext);
            if (n < 0)
            {
                throw new InvalidOperationException("the server engine refused application data");
            }

            plaintext = plaintext[(int)n..];
            Flush();
        }
    }

    /// <summary>Seals and sends text (Latin-1).</summary>
    /// <param name="text">The text.</param>
    public void Write(string text) => Write(Encoding.Latin1.GetBytes(text));

    /// <summary>Our close_notify, sent.</summary>
    public void CloseNotify()
    {
        Tls.Close();
        Flush();
    }

    /// <summary>A reset instead of a close (SO_LINGER 0): whatever the client still sends then
    /// fails with ECONNRESET or EPIPE. The socket is unusable afterwards.</summary>
    public void Abort()
    {
        socket.LingerState = new LingerOption(true, 0);
        socket.Close();
        Ended = true;
    }

    /// <summary>Our FIN (no close_notify unless sent before).</summary>
    public void Fin() => socket.Shutdown(SocketShutdown.Send);

    /// <summary>Waits until the client closes its side (or the time runs out), its records
    /// opened on the way.</summary>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Whether it closed.</returns>
    public bool WaitForEnd(int timeoutMs = 10_000) => Pump(p => p.Ended, timeoutMs);

    /// <summary>Closes the socket and frees the engine.</summary>
    public void Dispose()
    {
        socket.Dispose();
        Tls.Dispose();
    }
}

/// <summary>
/// A TLS 1.3 client of our own engine (<see cref="TlsClientHarness"/>) over a real TCP socket to
/// an HTTPS server (M2 step 5): the client side the tests need exact, where HttpClient and
/// SslStream hide it - 0-RTT requests and replays of them, records cut anywhere (a few octets a
/// segment) or holding many requests, KeyUpdates mid-connection, our close_notify sent or held
/// back, the server's close_notify seen apart from its FIN, a record corrupted on purpose. The
/// engine seals and opens; this class moves its octets: what the engine queues goes to the
/// socket at each <see cref="Flush"/> (in <see cref="Segment"/>-octet sends when a test asks),
/// and what the socket brings is opened in order (<see cref="Pump"/>), its plaintext kept in
/// <see cref="Plain"/> and every receive call's answer in <see cref="Events"/>.
/// </summary>
/// <remarks>Footgun: blocking sends and polled receives - a test that waits for something the
/// server never sends fails at its timeout (10 s by default), not at once; and the server
/// certificate is not verified (the tests' are self-signed; path validation is M3's).</remarks>
internal sealed unsafe class HttpsWire : IDisposable
{
    /// <summary>The socket, connected to 127.0.0.1.</summary>
    private readonly Socket socket;

    /// <summary>The ProtocolNameList the client configuration points at (kept by pointer for the
    /// connection's life), or null without ALPN.</summary>
    private readonly NativeOctets? alpn;

    /// <summary>Ciphertext received and not yet taken by the engine: the start of a record whose
    /// rest is still on its way.</summary>
    private readonly List<byte> pending = [];

    /// <summary>
    /// Starts the client (its ClientHello queued, nothing sent yet) and connects.
    /// </summary>
    /// <param name="port">The server's port on 127.0.0.1.</param>
    /// <param name="protocols">The protocols offered over ALPN, in order (null or empty: no ALPN).</param>
    /// <param name="world">The tickets' world whose client clock the configuration reads (4e:
    /// without a clock the client neither saves nor resumes sessions), or null.</param>
    /// <param name="session">A session to offer (httpasm_tls13_session_save's octets), or null.</param>
    /// <param name="early">Offer 0-RTT with the session (HTTPASM_TLS_RESUME_EARLY_DATA): until the
    /// server's Finished, <see cref="Write"/> seals early data.</param>
    /// <param name="credential">Our certificate and key for client authentication, or null:
    /// a CertificateRequest is then declined (an empty Certificate).</param>
    /// <param name="flags">HTTPASM_TLS_CLIENT_* configuration flags.</param>
    /// <param name="serverName">The server_name sent (null: none).</param>
    /// <param name="behind">Certificates to send behind the credential's own (null: none).</param>
    /// <exception cref="InvalidOperationException">The engine refused the configuration or the
    /// start (its answers in the message).</exception>
    /// <exception cref="SocketException">The connection was refused.</exception>
    public HttpsWire(int port, IReadOnlyList<string>? protocols = null, TlsTickets? world = null, byte[]? session = null, bool early = false,
        TlsInteropTests.Credential? credential = null, uint flags = 0, string? serverName = "localhost", IReadOnlyList<byte[]>? behind = null)
    {
        alpn = protocols is { Count: > 0 } ? new NativeOctets(Protocols.List([.. protocols])) : null;
        NativeOctets? list = alpn;
        Tls = new TlsClientHarness(credential?.Key, credential is null ? null : [credential.Certificate, .. behind ?? []], flags: flags, libraryRandom: true,
            configure: c =>
            {
                world?.ClientSettings()(c);
                if (list is not null)
                {
                    c->Alpn = list.Pointer;
                    c->AlpnLength = (uint)list.Length;
                }
            },
            session: session, resumeFlags: early ? TlsEngine.ResumeEarlyData : 0, serverName: serverName);
        if (Tls.ConfigAnswer != 0 || Tls.InitAnswer != 0)
        {
            string answers = $"config {Tls.ConfigAnswer}, init {Tls.InitAnswer}";
            Tls.Dispose();
            alpn?.Dispose();
            throw new InvalidOperationException($"the client did not start: {answers}");
        }

        socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        socket.Connect(IPAddress.Loopback, port);
    }

    /// <summary>The client engine (its sessions, its sequence numbers, KeyUpdate, close).</summary>
    public TlsClientHarness Tls { get; }

    /// <summary>The plaintext the server sent, in order (application data only).</summary>
    public List<byte> Plain { get; } = [];

    /// <summary>Every receive call's answer, in order (the calls that found no whole record left out).</summary>
    public List<TlsServerHarness.Received> Events { get; } = [];

    /// <summary>The sessions that the server's tickets gave (httpasm_tls13_session_save), in order: each is to be had until the next record alone, so they are kept as they come. Empty without a
    /// tickets' world, whose clock a client needs to save one.</summary>
    public List<byte[]> Sessions { get; } = [];

    /// <summary>Every octet sent to the socket, in order: a replay's source.</summary>
    public List<byte> Sent { get; } = [];

    /// <summary>The octets the socket brought, opened or not: after a failure the engine opens
    /// nothing more (<see cref="Feed"/> drops it), so this count is how a test tells that nothing
    /// came after an alert.</summary>
    public long ReceivedOctets { get; private set; }

    /// <summary>The octets of each socket send at most (0: whatever the engine queued, at once).
    /// With <see cref="SegmentPauseMs"/>, the server reads records a few octets at a time.</summary>
    public int Segment { get; set; }

    /// <summary>A pause after each segment (ms; 0: none), so the segments arrive apart.</summary>
    public int SegmentPauseMs { get; set; }

    /// <summary>Whether <see cref="Pump"/> sends what the engine queues (true by default). False
    /// holds the client's flights back - its Finished, its answers - for a test of a client that
    /// stalls.</summary>
    public bool AutoFlush { get; set; } = true;

    /// <summary>CONNECTED's flags (HTTPASM_TLS_EVENT_RESUMED, _EARLY_*), or null before it came.</summary>
    public uint? ConnectedFlags => Events.Any(e => e.Event.Kind == TlsEngine.EventConnected)
        ? Events.First(e => e.Event.Kind == TlsEngine.EventConnected).Event.Flags
        : null;

    /// <summary>Whether the server's close_notify came (CLOSED).</summary>
    public bool PeerClosed { get; private set; }

    /// <summary>Whether the socket ended: the server's FIN, or a reset.</summary>
    public bool Ended { get; private set; }

    /// <summary>Whether the end was a reset (ECONNRESET) rather than a FIN.</summary>
    public bool Reset { get; private set; }

    /// <summary>A failure's alert (FAILED), or null.</summary>
    public uint? Alert { get; private set; }

    /// <summary>Whether that alert was the server's (HTTPASM_TLS_EVENT_PEER) rather than our
    /// engine's own verdict on what came.</summary>
    public bool AlertFromPeer { get; private set; }

    /// <summary>Sends what the engine queued (in segments, when asked).</summary>
    public void Flush() => SendRaw(Tls.TakeOutput());

    /// <summary>Sends octets as they are, past the engine (a replay, a corrupted record), in
    /// segments when asked. A send the server refuses (it closed) marks the socket ended
    /// instead of throwing: the tests judge what came before it.</summary>
    /// <param name="octets">The octets.</param>
    public void SendRaw(ReadOnlySpan<byte> octets)
    {
        Sent.AddRange(octets);
        try
        {
            while (octets.Length > 0)
            {
                int piece = Segment > 0 ? Math.Min(Segment, octets.Length) : octets.Length;
                int sent = socket.Send(octets[..piece]);
                octets = octets[sent..];
                if (SegmentPauseMs > 0 && octets.Length > 0)
                {
                    Thread.Sleep(SegmentPauseMs);
                }
            }
        }
        catch (SocketException)
        {
            Ended = true;
            Reset = true;
        }
    }

    /// <summary>
    /// Seals application data (early data before the server's Finished, when 0-RTT was offered)
    /// and sends it: the engine cuts it into records of up to 16 KiB, or one record per
    /// <paramref name="perRecord"/> octets.
    /// </summary>
    /// <param name="plaintext">The data.</param>
    /// <param name="perRecord">The octets of each record at most (0: the engine's choice).</param>
    /// <returns>The octets the engine took: fewer when 0-RTT's allowance ran out (the rest is the
    /// caller's to send again after the handshake), -1 when it took none and refused.</returns>
    public long Write(ReadOnlySpan<byte> plaintext, int perRecord = 0)
    {
        long total = 0;
        while (plaintext.Length > 0)
        {
            int piece = perRecord > 0 ? Math.Min(perRecord, plaintext.Length) : plaintext.Length;
            long n = Tls.Send(plaintext[..piece]);
            if (n < 0)
            {
                return total == 0 ? -1 : total;
            }

            if (n == 0)
            {
                if (Tls.Queued == 0)
                {
                    break;                      // nothing to drain: the engine takes no more (0-RTT spent)
                }

                Flush();                        // the output was full: drained, then again
                continue;
            }

            total += n;
            plaintext = plaintext[(int)n..];
        }

        Flush();
        return total;
    }

    /// <summary>Seals text (Latin-1) as <see cref="Write"/> does.</summary>
    /// <param name="text">The text.</param>
    /// <param name="perRecord">The octets of each record at most (0: the engine's choice).</param>
    /// <returns>The octets taken, or -1.</returns>
    public long Write(string text, int perRecord = 0) => Write(Encoding.Latin1.GetBytes(text), perRecord);

    /// <summary>
    /// Sends what the engine queued and opens what comes, until a condition holds, the socket
    /// ends, or the time runs out. Whatever the engine queues on the way (its Finished, its
    /// answer to a KeyUpdate) goes out at once, unless <see cref="AutoFlush"/> is off.
    /// </summary>
    /// <param name="until">The condition, judged after every send and every receive.</param>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Whether the condition held.</returns>
    public bool Pump(Func<HttpsWire, bool> until, int timeoutMs = 10_000)
    {
        var clock = Stopwatch.StartNew();
        byte[] buffer = new byte[1 << 16];
        while (true)
        {
            if (!Ended && AutoFlush)
            {
                Flush();
            }

            if (until(this))
            {
                return true;
            }

            long left = timeoutMs - clock.ElapsedMilliseconds;
            if (Ended || left <= 0)
            {
                return false;
            }

            if (!socket.Poll((int)Math.Min(left, 100) * 1000, SelectMode.SelectRead))
            {
                continue;
            }

            int n;
            try
            {
                n = socket.Receive(buffer);
            }
            catch (SocketException)
            {
                // a reset ends the stream as a FIN does (the tests tell them apart by Reset)
                n = 0;
                Reset = true;
            }

            if (n == 0)
            {
                Ended = true;
                continue;                       // once more: the condition may hold at the end
            }

            ReceivedOctets += n;
            Feed(buffer.AsSpan(0, n));
        }
    }

    /// <summary>The handshake: pumps until CONNECTED or a failure.</summary>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Whether it connected.</returns>
    public bool Handshake(int timeoutMs = 10_000) => Pump(w => w.ConnectedFlags is not null || w.Alert is not null, timeoutMs) && ConnectedFlags is not null;

    /// <summary>Pumps until the socket ends (the server's FIN or reset).</summary>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Whether it ended in time.</returns>
    public bool PumpToEnd(int timeoutMs = 10_000) => Pump(w => w.Ended, timeoutMs);

    /// <summary>Our close_notify, sent (nothing more goes; the server may still answer).</summary>
    /// <returns>httpasm_tls13_close's answer.</returns>
    public int Close()
    {
        int answer = Tls.Close();
        Flush();
        return answer;
    }

    /// <summary>Our FIN (TCP's half close), with or without our close_notify before it.</summary>
    public void ShutdownSend() => socket.Shutdown(SocketShutdown.Send);

    /// <summary>A reset instead of a close (SO_LINGER 0): the server's next read or write of it fails. Nothing more can be done with the socket then.</summary>
    public void Abort()
    {
        socket.LingerState = new LingerOption(true, 0);
        socket.Close();
        Ended = true;
    }

    /// <summary>Whether the server closed or reset within a time without anything more coming:
    /// the octets that came are opened all the same.</summary>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Whether the socket ended.</returns>
    public bool ServerClosed(int timeoutMs = 10_000) => PumpToEnd(timeoutMs);

    /// <summary>The plaintext as Latin-1 text.</summary>
    public string Text => Encoding.Latin1.GetString(CollectionsMarshal.AsSpan(Plain));

    /// <summary>
    /// Opens what arrived, one record a receive call, until no whole record is left: each
    /// answer goes to <see cref="Events"/>, application data to <see cref="Plain"/>, the server's
    /// close_notify to <see cref="PeerClosed"/>, a failure to <see cref="Alert"/> (and nothing
    /// after it is opened).
    /// </summary>
    /// <param name="octets">What the socket brought.</param>
    private void Feed(ReadOnlySpan<byte> octets)
    {
        pending.AddRange(octets);
        while (pending.Count > 0 && Alert is null)
        {
            Span<byte> whole = CollectionsMarshal.AsSpan(pending);
            TlsServerHarness.Received r = Tls.Receive(whole[..Math.Min(whole.Length, 1 << 18)]);
            if (r.Answer == 0)
            {
                break;                          // the next record is not whole yet
            }

            Events.Add(r);
            switch (r.Event.Kind)
            {
                case TlsEngine.EventData:
                    Plain.AddRange(r.Data);
                    break;
                case TlsEngine.EventClosed:
                    PeerClosed = true;
                    break;
                case TlsEngine.EventTicket:
                    KeepSessions((int)r.Event.Length);
                    break;
                case TlsEngine.EventConnected when (r.Event.Flags & TlsEngine.EventSession) != 0:
                    KeepSessions(1);                    // (TLS 1.2's, whose ticket came inside the handshake)
                    break;
                case TlsEngine.EventFailed:
                    Alert = r.Event.Alert;
                    AlertFromPeer = (r.Event.Flags & TlsEngine.EventPeer) != 0;
                    break;
            }

            if (r.Answer < 0)
            {
                pending.Clear();
                break;
            }

            pending.RemoveRange(0, (int)r.Answer);
        }
    }

    /// <summary>Saves the sessions of the record that was opened last into <see cref="Sessions"/>.</summary>
    /// <param name="count">How many tickets it brought.</param>
    private void KeepSessions(int count)
    {
        for (int i = 0; i < count; i++)
        {
            if (Tls.SessionSave((nuint)i) is { } session)
            {
                Sessions.Add(session);
            }
        }
    }

    /// <summary>Closes the socket (a FIN, or a reset with octets unread) and frees the engine.</summary>
    public void Dispose()
    {
        socket.Dispose();
        Tls.Dispose();
        alpn?.Dispose();
    }
}

/// <summary>
/// HTTP over the plaintext an <see cref="HttpsWire"/> received: HTTP/1.1 responses framed by
/// Content-Length (as the server frames every answer it has whole), and HTTP/2 frames with
/// their field blocks decoded - what the step 5 tests read back.
/// </summary>
internal static partial class HttpsPlain
{
    /// <summary>An HTTP/1.1 response.</summary>
    /// <param name="Status">Its status code.</param>
    /// <param name="Head">Its head (the status line and the fields, Latin-1).</param>
    /// <param name="Body">Its body.</param>
    internal sealed record Response(int Status, string Head, byte[] Body)
    {
        /// <summary>A field's value, or null (the first by that name; case-insensitive).</summary>
        /// <param name="name">The field's name.</param>
        /// <returns>The value.</returns>
        public string? Field(string name)
        {
            foreach (string line in Head.Split("\r\n").Skip(1))
            {
                int colon = line.IndexOf(':', StringComparison.Ordinal);
                if (colon > 0 && line[..colon].Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    return line[(colon + 1)..].Trim();
                }
            }

            return null;
        }
    }

    /// <summary>An HTTP/2 frame.</summary>
    /// <param name="Type">Its type.</param>
    /// <param name="Flags">Its flags.</param>
    /// <param name="Stream">Its stream.</param>
    /// <param name="Payload">Its payload.</param>
    internal sealed record Frame(int Type, int Flags, int Stream, byte[] Payload);

    /// <summary>The Content-Length field of a head.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"(?im)^content-length:\s*(\d+)\s*$")]
    private static partial Regex ContentLength();

    /// <summary>The whole HTTP/1.1 responses at the plaintext's start, in order (a response not
    /// all there yet ends the list).</summary>
    /// <param name="plain">The plaintext.</param>
    /// <returns>The responses.</returns>
    /// <exception cref="FormatException">A status line that is not HTTP/1.1's.</exception>
    public static List<Response> Responses(IReadOnlyList<byte> plain)
    {
        byte[] all = [.. plain];
        var list = new List<Response>();
        int at = 0;
        while (true)
        {
            int end = all.AsSpan(at).IndexOf("\r\n\r\n"u8);
            if (end < 0)
            {
                break;
            }

            end += at;
            string head = Encoding.Latin1.GetString(all, at, end - at);
            if (!head.StartsWith("HTTP/1.1 ", StringComparison.Ordinal) || head.Length < 12)
            {
                throw new FormatException($"not a status line: {head[..Math.Min(head.Length, 40)]}");
            }

            Match m = ContentLength().Match(head);
            int length = m.Success ? int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : 0;
            if (end + 4 + length > all.Length)
            {
                break;
            }

            list.Add(new Response(int.Parse(head.AsSpan(9, 3), CultureInfo.InvariantCulture), head, all[(end + 4)..(end + 4 + length)]));
            at = end + 4 + length;
        }

        return list;
    }

    /// <summary>The whole HTTP/2 frames of the plaintext, in order (a frame not all there yet
    /// ends the list).</summary>
    /// <param name="plain">The plaintext.</param>
    /// <returns>The frames.</returns>
    public static List<Frame> Frames(IReadOnlyList<byte> plain)
    {
        byte[] all = [.. plain];
        var list = new List<Frame>();
        int at = 0;
        while (all.Length - at >= 9)
        {
            int length = (all[at] << 16) | (all[at + 1] << 8) | all[at + 2];
            if (all.Length - at - 9 < length)
            {
                break;
            }

            int stream = (int)(BinaryPrimitives.ReadUInt32BigEndian(all.AsSpan(at + 5)) & 0x7FFF_FFFF);
            list.Add(new Frame(all[at + 3], all[at + 4], stream, all[(at + 9)..(at + 9 + length)]));
            at += 9 + length;
        }

        return list;
    }

    /// <summary>A frame's octets.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="payload">Its payload.</param>
    /// <returns>The frame.</returns>
    public static byte[] Frame9(int type, int flags, int stream, ReadOnlySpan<byte> payload)
    {
        byte[] frame = new byte[9 + payload.Length];
        frame[0] = (byte)(payload.Length >> 16);
        frame[1] = (byte)(payload.Length >> 8);
        frame[2] = (byte)payload.Length;
        frame[3] = (byte)type;
        frame[4] = (byte)flags;
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(5), (uint)stream);
        payload.CopyTo(frame.AsSpan(9));
        return frame;
    }

    /// <summary>
    /// An HTTP/2 connection's opening and one GET: the preface, an empty SETTINGS, and HEADERS
    /// (END_HEADERS, END_STREAM) on a stream, its block encoded by the given table.
    /// </summary>
    /// <param name="encoder">The connection's HPACK encoder (its dynamic table goes on from
    /// block to block).</param>
    /// <param name="stream">The stream (odd).</param>
    /// <param name="path">The :path.</param>
    /// <param name="preface">Whether the preface and SETTINGS come first.</param>
    /// <returns>The octets.</returns>
    public static byte[] Get(HpackTable encoder, int stream, string path, bool preface = true)
    {
        byte[] block = encoder.Encode([new(":method", "GET"), new(":scheme", "https"), new(":authority", "localhost"), new(":path", path)]);
        byte[] headers = Frame9(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream, block);
        return preface ? [.. H2Connection.Preface, .. Frame9(H2Connection.Settings, 0, 0, []), .. headers] : headers;
    }

    /// <summary>A stream's response from the frames: its fields (every HEADERS block of the
    /// stream, decoded in order by the connection's decoder) and its DATA, once END_STREAM came.</summary>
    /// <param name="frames">The connection's frames, in order.</param>
    /// <param name="decoder">The connection's HPACK decoder (each block decoded once: call it
    /// once per connection, with every frame).</param>
    /// <param name="stream">The stream.</param>
    /// <returns>Its fields and body, or null while it has not ended.</returns>
    public static (List<HpackField> Fields, byte[] Body)? Response2(List<Frame> frames, HpackTable decoder, int stream)
    {
        var fields = new List<HpackField>();
        var body = new List<byte>();
        bool ended = false;
        foreach (Frame f in frames)
        {
            if (f.Type == H2Connection.Headers)
            {
                // every block decoded, whichever stream: the dynamic table is the connection's
                HpackDecoded d = decoder.Decode(f.Payload);
                if (f.Stream == stream)
                {
                    fields.AddRange(d.Fields);
                    ended |= (f.Flags & H2Connection.EndStream) != 0;
                }
            }
            else if (f.Type == H2Connection.Data && f.Stream == stream)
            {
                body.AddRange(f.Payload);
                ended |= (f.Flags & H2Connection.EndStream) != 0;
            }
        }

        return ended ? (fields, [.. body]) : null;
    }
}
