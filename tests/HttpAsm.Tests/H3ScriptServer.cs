using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>(M4 step 9) One request an <see cref="H3ScriptServer"/> took whole: its stream, its head as decoded, its
/// body.</summary>
/// <param name="Stream">The request's stream.</param>
/// <param name="Fields">The HEADERS' fields, pseudo-fields first, as the client encoded them.</param>
/// <param name="Body">Its DATA frames' payloads, joined.</param>
internal sealed record H3ScriptRequest(ulong Stream, IReadOnlyList<HpackField> Fields, byte[] Body)
{
    /// <summary>The request's :path, or "" without one.</summary>
    public string Path => Fields.FirstOrDefault(f => f.Name == ":path")?.Value ?? "";

    /// <summary>The first field of a name, or null.</summary>
    /// <param name="name">The name.</param>
    /// <returns>Its value.</returns>
    public string? Field(string name) => Fields.FirstOrDefault(f => f.Name == name)?.Value;
}

/// <summary>
/// (M4 step 9) A scripted HTTP/3 server for the C client's tests: the library's own QUIC connection (a
/// <see cref="QuicEndpoint"/> accepted from the client's first datagram) on a real UDP socket on loopback, run on a thread
/// of its own - the client's calls block in native code meanwhile - which opens the control stream once the handshake
/// completes (SETTINGS as the test gives them, or no control stream at all) and hands each request, once it came whole
/// (its FIN), to the test's script. The script answers with whatever octets it likes - well-formed frames or not, a FIN
/// or none, a reset, a close - which is what the client's refusals are judged against: what a sound server never sends.
/// The script and every call it makes run on the server's thread; the test reads what the server saw
/// (<see cref="Seen"/>) once the client's call returned.
/// </summary>
internal sealed unsafe class H3ScriptServer : IDisposable
{
    /// <summary>Guards the connection between the server's thread and the test's reads.</summary>
    private readonly Lock gate = new();

    /// <summary>The socket, bound to a loopback port the kernel chose.</summary>
    private readonly Socket socket;

    /// <summary>The protocols ("h3") and the resumption world.</summary>
    private readonly QuicWorld world;

    /// <summary>The server's configuration.</summary>
    private readonly QuicSide side;

    /// <summary>The script: each request taken whole.</summary>
    private readonly Action<H3ScriptServer, H3ScriptRequest> answer;

    /// <summary>The control stream's SETTINGS (null: no control stream at all).</summary>
    private readonly (ulong Id, ulong Value)[]? settings;

    /// <summary>The test's own work at the handshake's end (null: none).</summary>
    private readonly Action<H3ScriptServer>? connected;

    /// <summary>Whether requests go to the script at their HEADERS rather than their FIN.</summary>
    private readonly bool early;

    /// <summary>The requests handed to the script already (an early server's: once each).</summary>
    private readonly HashSet<ulong> answered = [];

    /// <summary>The server's QPACK encoder: the static table alone, strings as they are (a test reads its sections).</summary>
    private readonly QpackEncoder encoder = new(0, 0);

    /// <summary>The server's QPACK decoder for the requests: no table (the client never inserts).</summary>
    private readonly QpackDecoder decoder = new(0, 0);

    /// <summary>Each request stream's octets so far.</summary>
    private readonly Dictionary<ulong, List<byte>> requests = [];

    /// <summary>The thread that runs the connection.</summary>
    private readonly Thread thread;

    /// <summary>Set by <see cref="Dispose"/>: the thread ends.</summary>
    private volatile bool stopping;

    /// <summary>The connection, once the client's first datagram came.</summary>
    private QuicEndpoint? connection;

    /// <summary>The client's address (its first datagram's).</summary>
    private IPEndPoint? client;

    /// <summary>The connection's events handled so far (an index into its Events).</summary>
    private int handled;

    /// <summary>(M4 step 9d, the HTTP/3 upload stall) Datagrams the socket took and gave the connection.</summary>
    private int datagramsIn;

    /// <summary>(9d) Datagrams the server sent - the loop's bursts, a script's Flush and SendRaw.</summary>
    private int datagramsOut;

    /// <summary>(9d) When the last datagram came, the connection's clock (0: none yet).</summary>
    private ulong lastIn;

    /// <summary>(9d) When the last datagram went (0: none yet).</summary>
    private ulong lastOut;

    /// <summary>Starts the server: the socket bound, the thread waiting for a client.</summary>
    /// <param name="answer">The script: called on the server's thread with each request taken whole.</param>
    /// <param name="settings">The control stream's SETTINGS pairs (empty: an empty SETTINGS); null: no control stream.</param>
    /// <param name="parameters">The server's transport parameters (null: <see cref="QuicSide.DefaultParams"/>).</param>
    /// <param name="connected">Runs on the server's thread once the handshake completed, after the control stream opened
    /// (when <paramref name="settings"/> asks for one): a test's own unidirectional streams - a control stream of its
    /// own making, a QPACK stream, a push stream - go there. Null: nothing.</param>
    /// <param name="early">Hand each request to the script as soon as its HEADERS frame came whole (its body may still be
    /// coming: the request's Body holds the DATA whole so far), not at its FIN - a server's early answer.</param>
    /// <param name="protocols">(M4 step 9d) The protocols the server's TLS chooses from, in its order (null: "h3") - a
    /// test of the client's refusal of another one.</param>
    /// <param name="versions">(M4 step 9d) The QUIC versions the server takes, in its order of preference (null: the
    /// library's default) - one preferring version 2 moves a version 1 client there (RFC 9368), its CONNECTED event
    /// naming the version; over this server's socket it acknowledges the client's first datagram before the rest of a
    /// two-datagram first flight comes, which is how a client's switch once stalled.</param>
    /// <exception cref="InvalidOperationException">The library refused the server's TLS or QUIC configuration.</exception>
    public H3ScriptServer(Action<H3ScriptServer, H3ScriptRequest> answer, (ulong Id, ulong Value)[]? settings = null,
        QuicParams? parameters = null, Action<H3ScriptServer>? connected = null, bool early = false,
        IReadOnlyList<string>? protocols = null, uint[]? versions = null)
    {
        this.answer = answer;
        this.settings = settings;
        this.connected = connected;
        this.early = early;
        world = new QuicWorld(Protocols.List([.. protocols ?? H3ClientTests.H3]));
        side = new QuicSide(world, server: true, versions: versions, parameters: parameters, configure: c =>
        {
            c->Streams = 64;
            c->Segments = 64;
            c->Mtu = 1500;
        });
        if (side.TlsAnswer != 0 || side.Answer != 0)
        {
            throw new InvalidOperationException($"the server's configuration: TLS {side.TlsAnswer}, QUIC {side.Answer}");
        }

        socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        thread = new Thread(Run) { IsBackground = true, Name = "h3-script-server" };
        thread.Start();
    }

    /// <summary>The server's UDP port.</summary>
    public int Port { get; }

    /// <summary>What the server's thread threw (it ended then), or null.</summary>
    public Exception? Failure { get; private set; }

    /// <summary>The control stream (null until the handshake completed, or without one).</summary>
    public ulong? Control { get; private set; }

    /// <summary>The connection, for the script's own calls (on the server's thread only).</summary>
    public QuicEndpoint Connection => connection ?? throw new InvalidOperationException("no connection yet");

    /// <summary>The process's monotonic clock in microseconds (the connection's).</summary>
    private static ulong Now => QuicUdpClient.Now;

    /// <summary>A copy of every event the server's connection reported so far (none before a client came).</summary>
    /// <returns>The events.</returns>
    public List<QuicSeen> Seen()
    {
        lock (gate)
        {
            return connection is null ? [] : [.. connection.Events];
        }
    }

    /// <summary>Waits until the server's events hold one the condition takes (the client's STOP_SENDING, a close).</summary>
    /// <param name="condition">The condition.</param>
    /// <param name="what">What is waited for, for the timeout's message.</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <returns>The first event it took.</returns>
    /// <exception cref="TimeoutException">None came in time.</exception>
    public QuicSeen Await(Func<QuicSeen, bool> condition, string what, int timeoutMs = 5000)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            QuicSeen? seen = Seen().FirstOrDefault(condition);
            if (seen is not null)
            {
                return seen;
            }

            if (clock.ElapsedMilliseconds > timeoutMs || Failure is not null)
            {
                throw new TimeoutException($"{what} did not come within {timeoutMs} ms (server failure: {Failure?.Message})");
            }

            Pause.AtLeast(5);
        }
    }

    /// <summary>A HEADERS frame of the fields (names as given: a test's malformed ones too), encoded against the static
    /// table for the stream.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The fields, in order.</param>
    /// <returns>The frame.</returns>
    public byte[] Head(ulong stream, params (string Name, string Value)[] fields) =>
        H3Wire.Frame(H3.Headers, encoder.Encode(stream, [.. fields.Select(f => new HpackField(f.Name, f.Value))]));

    /// <summary>Writes octets on a stream (the core reads them until acknowledged: the endpoint keeps its copies).</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="octets">The octets.</param>
    /// <param name="fin">Whether its FIN follows them.</param>
    /// <exception cref="InvalidOperationException">The connection refused the write.</exception>
    public void Write(ulong stream, byte[] octets, bool fin = true)
    {
        int answered = Connection.Write(stream, octets, fin);
        if (answered != 0)
        {
            throw new InvalidOperationException($"httpasm_quic_stream_write({stream}): {answered}");
        }
    }

    /// <summary>(M4 step 9d) Sends what the connection has due now, from the script: the writes made so far go in
    /// datagrams of their own, so the client meets them as a STREAM event apart from the writes after (an instruction cut
    /// in two, a stream's type before its reset). On the server's thread (a script's): the loop sends the rest as
    /// always.</summary>
    public void Flush()
    {
        foreach ((byte[] datagram, QuicPath _) in Connection.SendAll(Now))
        {
            SendOne(datagram);
        }
    }

    /// <summary>(M4 step 9d) Sends one datagram of the test's own to the client, from the server's socket and address - a
    /// datagram no packet is in (an empty one), which the client's socket hands over all the same.</summary>
    /// <param name="datagram">The datagram's octets (empty: a datagram of none).</param>
    public void SendRaw(byte[] datagram) => SendOne(datagram);

    /// <summary>(M5's client, C4g) Sends the client a 1-RTT packet of frames the library's own server would never write, sealed under the connection's
    /// real key, the next of its own numbers. From the script, or under <see cref="Do"/>.</summary>
    /// <param name="frames">The frames (padded to 32 octets).</param>
    /// <exception cref="InvalidOperationException">The connection has no 1-RTT key yet.</exception>
    public unsafe void Forge(byte[] frames)
    {
        (byte[] secret, int suite) = Connection.Secret(3, write: true) ?? throw new InvalidOperationException("no 1-RTT secret yet");
        SendRaw(QuicWire.Short(QuicApi.V1, QuicLoss.PeerId(Connection.Connection), QuicLoss.TakeNumber(Connection.Connection),
            [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite, secret));
    }

    /// <summary>(M4 step 9d, the HTTP/3 upload stall) What the server's side held, for a test's failure message: the
    /// connection's state, the datagrams that came and went and how long ago the last of each did, its recovery (probe
    /// backoff, octets in flight, the Application space's numbers - what it acknowledged and opened last), its timer
    /// deadline against now, and what ended the server's thread, if anything did (a script's exception, or the
    /// connection's - an event a stream could not consume).</summary>
    /// <returns>The description.</returns>
    public string Describe()
    {
        lock (gate)
        {
            ulong now = Now;
            string ago(ulong at) => at == 0 ? "never" : $"{(long)(now - at)} µs ago";
            if (connection is null)
            {
                return $"server: no connection yet; thread {(thread.IsAlive ? "running" : "ended")}; failure: {Failure?.ToString() ?? "none"}";
            }

            return $"server: {datagramsIn} datagrams in (last {ago(lastIn)}), {datagramsOut} out (last {ago(lastOut)}); "
                + $"{QuicLoss.Describe(connection.Connection, now)}; {QuicLoss.Pool(connection.Connection)}; deadline "
                + $"{connection.TimerDeadline()}, now {now}; events "
                + $"{connection.Events.Count}, handled {handled}; thread {(thread.IsAlive ? "running" : "ended")}; failure: "
                + (Failure?.ToString() ?? "none");
        }
    }

    /// <summary>(M5's client, C4g) Judges each datagram to the client by its octets: true loses it. It runs on the server's thread, so a script may
    /// set it for the answer it is about to write. Null: none is lost.</summary>
    public Func<byte[], bool>? LoseSent { get; set; }

    /// <summary>Sends one datagram to the client, unless <see cref="LoseSent"/> loses it, and counts it (<see cref="Describe"/>).</summary>
    /// <param name="datagram">The datagram.</param>
    private void SendOne(byte[] datagram)
    {
        if (LoseSent?.Invoke(datagram) == true)
        {
            return;
        }

        socket.SendTo(datagram, client!);
        datagramsOut++;
        lastOut = Now;
    }

    /// <summary>(M4 step 9d) A stateless reset of the connection (RFC 9000 10.3), sent to the client now: the token of the
    /// server's handshake connection ID under its reset key (httpasm_quic_reset_token - the one its transport parameters
    /// told the client), at the end of 43 unpredictable octets (httpasm_quic_stateless_reset answering a 44-octet
    /// datagram). The server's own connection goes on as if nothing were sent; a client that knows the token ends its
    /// connection (EF_RESET).</summary>
    /// <exception cref="InvalidOperationException">The library refused to make the reset.</exception>
    public void SendStatelessReset()
    {
        byte[] cid = Connection.Scid;
        byte[] token = new byte[16];
        byte[] reset = new byte[64];
        long n;
        fixed (byte* k = side.ResetKeyOctets)
        fixed (byte* i = cid)
        fixed (byte* t = token)
        fixed (byte* r = reset)
        {
            Native.QuicResetToken(k, 32, i, (nuint)cid.Length, t);
            n = Native.QuicStatelessReset(t, 44, side.Config->Random, side.Config->RandomContext, r, 64);
        }

        if (n <= 0)
        {
            throw new InvalidOperationException($"httpasm_quic_stateless_reset: {n}");
        }

        SendRaw(reset[..(int)n]);
    }

    /// <summary>(M4 step 9d) Runs a test's own work on the connection from the test's thread, between the client's calls
    /// (a close the client then finds while idle): under the lock the server's thread holds for every call it makes, so
    /// the two never touch the connection at once. A <see cref="Flush"/> in it sends at once; else the thread's next
    /// round does.</summary>
    /// <param name="work">The work (the server as its argument, as a script's).</param>
    public void Do(Action<H3ScriptServer> work)
    {
        lock (gate)
        {
            work(this);
        }
    }

    /// <summary>Opens a unidirectional stream of the server's and writes octets on it.</summary>
    /// <param name="octets">The octets (its type first, as the test wants it).</param>
    /// <param name="fin">Whether its FIN follows them.</param>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened or written.</exception>
    public ulong OpenUni(byte[] octets, bool fin = false)
    {
        long stream = Connection.OpenStream(unidirectional: true);
        if (stream < 0)
        {
            throw new InvalidOperationException($"no unidirectional stream: {stream}");
        }

        Write((ulong)stream, octets, fin);
        return (ulong)stream;
    }

    /// <summary>The thread: the client's first datagram accepted, then the connection run - its bursts sent, datagrams
    /// taken as they come, timers expired when due, events handled - until <see cref="Dispose"/>.</summary>
    private void Run()
    {
        byte[] buffer = new byte[65536];
        try
        {
            while (!stopping)
            {
                if (connection is null)
                {
                    if (!socket.Poll(20_000, SelectMode.SelectRead))
                    {
                        continue;
                    }

                    EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                    int n = socket.ReceiveFrom(buffer, ref from);
                    client = (IPEndPoint)from;
                    QuicPath path = QuicUdpClient.MakePath((IPEndPoint)socket.LocalEndPoint!, client);
                    lock (gate)
                    {
                        connection = QuicEndpoint.Accept(side, buffer[..n], Now, path);
                        if (connection.StartAnswer == -1)
                        {
                            throw new InvalidOperationException("httpasm_quic_accept refused the client's first datagram");
                        }

                        connection.AutoConsume = true;
                    }

                    continue;
                }

                lock (gate)
                {
                    foreach ((byte[] datagram, QuicPath _) in connection.SendAll(Now))
                    {
                        SendOne(datagram);
                    }

                    Handle();
                }

                ulong deadline;
                lock (gate)
                {
                    deadline = connection.TimerDeadline();
                }

                ulong now = Now;
                int waitUs = deadline <= now ? 0 : (int)Math.Min(deadline - now, 20_000);
                if (socket.Poll(waitUs, SelectMode.SelectRead))
                {
                    while (socket.Available > 0)
                    {
                        EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                        int n = socket.ReceiveFrom(buffer, ref from);
                        lock (gate)
                        {
                            datagramsIn++;
                            lastIn = Now;
                            connection.Receive(buffer[..n], Now);
                        }
                    }
                }
                else if (Now >= deadline)
                {
                    lock (gate)
                    {
                        connection.Expire(Now);
                    }
                }
            }
        }
        catch (Exception e) when (e is InvalidOperationException or SocketException or ObjectDisposedException or TimeoutException)
        {
            Failure = e;
        }
    }

    /// <summary>(M4 step 12c) The octets a client's request stream carried so far, exactly as they came - what an
    /// hq-interop client wrote (its request line, which <see cref="Parse"/> does not read: it is no HTTP/3 frame), for a
    /// test to hold to the octet.</summary>
    /// <param name="stream">The request's stream.</param>
    /// <returns>A copy of its octets (empty when nothing came on it).</returns>
    public byte[] RawRequest(ulong stream)
    {
        lock (gate)
        {
            return requests.TryGetValue(stream, out List<byte>? octets) ? [.. octets] : [];
        }
    }

    /// <summary>The events not handled yet: the handshake's end opens the control stream; a request stream's octets are
    /// gathered, and its FIN hands the request to the script.</summary>
    private void Handle()
    {
        List<QuicSeen> events = connection!.Events;
        for (; handled < events.Count; handled++)
        {
            QuicSeen e = events[handled];
            if (e.Kind == QuicApi.EventConnected)
            {
                if (settings is not null)
                {
                    Control = OpenUni([.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Settings(settings)]);
                }

                connected?.Invoke(this);
            }
            else if (e.Kind == QuicApi.EventStream && e.A % 4 == 0)
            {
                if (!requests.TryGetValue(e.A, out List<byte>? octets))
                {
                    octets = [];
                    requests[e.A] = octets;
                }

                octets.AddRange(e.Data ?? []);
                if (answered.Contains(e.A))
                {
                    continue;
                }

                // Only a FIN hands a request over, unless the server answers early: parsing a request's octets so far on
                // every event copied and walked them all again each time - quadratic in its body (a 2 MiB upload's 1,500
                // datagrams copied 1.5 GB, every copy a large-object allocation), which under the whole suite's load
                // outlasted the client's 10 s wait.
                bool fin = (e.Flags & QuicApi.EfFin) != 0;
                if (!fin && !early)
                {
                    continue;
                }

                H3ScriptRequest request = Parse(e.A, [.. octets]);
                if (fin || (early && request.Fields.Count > 0))
                {
                    answered.Add(e.A);
                    answer(this, request);
                }
            }
        }
    }

    /// <summary>A request's octets so far as frames: its HEADERS decoded, its DATA joined (other frames skipped), up to the
    /// first frame not whole yet (an early server's request is read before its FIN). The decoder sees each HEADERS once
    /// it is whole; with no table, decoding a section again changes nothing.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="octets">What came on it so far.</param>
    /// <returns>The request (no fields until its HEADERS is whole).</returns>
    private H3ScriptRequest Parse(ulong stream, byte[] octets)
    {
        List<HpackField> fields = [];
        List<byte> body = [];
        int at = 0;
        while (TryReadVarint(octets, ref at, out ulong type) && TryReadVarint(octets, ref at, out ulong length)
            && (ulong)(octets.Length - at) >= length)
        {
            byte[] payload = octets[at..(at + (int)length)];
            at += (int)length;
            if (type == H3.Headers && fields.Count == 0)
            {
                fields.AddRange(decoder.Decode(stream, payload).Fields);
            }
            else if (type == H3.Data)
            {
                body.AddRange(payload);
            }
        }

        return new H3ScriptRequest(stream, fields, [.. body]);
    }

    /// <summary>A variable-length integer (RFC 9000 16) at octets[at], at advanced past it - when it is whole there.</summary>
    /// <param name="octets">The octets.</param>
    /// <param name="at">Where it begins (unchanged when it is not whole).</param>
    /// <param name="value">Its value (0 when it is not whole).</param>
    /// <returns>Whether it was whole.</returns>
    private static bool TryReadVarint(byte[] octets, ref int at, out ulong value)
    {
        value = 0;
        if (at >= octets.Length)
        {
            return false;
        }

        int length = 1 << (octets[at] >> 6);
        if (octets.Length - at < length)
        {
            return false;
        }

        value = (ulong)(octets[at] & 0x3F);
        for (int i = 1; i < length; i++)
        {
            value = (value << 8) | octets[at + i];
        }

        at += length;
        return true;
    }

    /// <summary>Stops the thread and frees the connection, the socket and the configurations.</summary>
    public void Dispose()
    {
        stopping = true;
        thread.Join();
        connection?.Dispose();
        socket.Dispose();
        encoder.Dispose();
        decoder.Dispose();
        side.Dispose();
        world.Dispose();
    }
}
