using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// TLS 1.3's QUIC mode for the tests (M4 step 3, RFC 9001 4): the calls a QUIC transport makes around the engine -
/// taking its handshake bytes chunk by chunk with their levels, asking each level's secret, reading the peer's
/// transport parameters - each checked for what the C header promises of its outputs, and the encodings a test needs
/// (RFC 9000 16's integers and 18's transport parameters, the handshake messages inside a level's stream).
/// </summary>
internal static unsafe class TlsQuic
{
    /// <summary>The protocols both QUIC roles of the tests configure: "h3" (RFC 9114 3.1's ALPN token).</summary>
    public static readonly byte[] H3 = Protocols.List("h3");

    /// <summary>
    /// Takes every chunk queued (httpasm_tls13_quic_output, then _output_done of its count), in order. With nothing
    /// queued the call must answer 0 with *level -1 and *out NULL (the C header): anything else - a chunk of no octets
    /// among them - is thrown, so a test never reads it as an empty output.
    /// </summary>
    /// <param name="connection">The connection.</param>
    /// <returns>Each chunk's level and octets.</returns>
    /// <exception cref="InvalidOperationException">An empty answer with its outputs not reset, or an output that never
    /// empties.</exception>
    public static List<(int Level, byte[] Octets)> Take(TlsConnection* connection)
    {
        var chunks = new List<(int, byte[])>();
        for (int guard = 0; guard < 100_000; guard++)
        {
            // values the call must overwrite either way: a stale one would show
            int level = 77;
            byte* output = (byte*)1;
            nuint n = Native.Tls13QuicOutput(connection, &level, &output);
            if (n == 0)
            {
                if (level != -1 || output != null)
                {
                    throw new InvalidOperationException($"an empty answer with level {level} and out {(nint)output:x}");
                }

                return chunks;
            }

            chunks.Add((level, new ReadOnlySpan<byte>(output, (int)n).ToArray()));
            Native.Tls13QuicOutputDone(connection, n);
        }

        throw new InvalidOperationException("the output never emptied");
    }

    /// <summary>
    /// The first chunk queued, left queued (httpasm_tls13_quic_output alone).
    /// </summary>
    /// <param name="connection">The connection.</param>
    /// <returns>Its level and octets, or null with nothing queued.</returns>
    public static (int Level, byte[] Octets)? Peek(TlsConnection* connection)
    {
        int level;
        byte* output;
        nuint n = Native.Tls13QuicOutput(connection, &level, &output);
        return n == 0 ? null : (level, new ReadOnlySpan<byte>(output, (int)n).ToArray());
    }

    /// <summary>
    /// httpasm_tls13_quic_secret into a 48-octet buffer filled with 0xA5 and a suite of 0xA5A5A5A5 first, so what the
    /// call wrote and left shows.
    /// </summary>
    /// <param name="connection">The connection.</param>
    /// <param name="level">The level asked (any value: the refusals' tests pass bad ones).</param>
    /// <param name="write">The direction asked (likewise).</param>
    /// <returns>The answer, the buffer and the suite as the call left them.</returns>
    public static (int Answer, byte[] Secret, uint Suite) Secret(TlsConnection* connection, int level, int write)
    {
        byte[] secret = new byte[48];
        Array.Fill(secret, (byte)0xA5);
        uint suite = 0xA5A5A5A5;
        fixed (byte* s = secret)
        {
            int answer = Native.Tls13QuicSecret(connection, level, write, s, &suite);
            return (answer, secret, suite);
        }
    }

    /// <summary>
    /// The peer's transport parameters by httpasm_tls13_quic_params, asked four ways - both out pointers, each alone,
    /// neither (the C header lets either be NULL) - which must agree; a refused call must leave its outputs as they
    /// were.
    /// </summary>
    /// <param name="connection">The connection.</param>
    /// <returns>The answer and a copy of the parameters (null when refused).</returns>
    /// <exception cref="InvalidOperationException">The four answers disagree, or a refused call wrote.</exception>
    public static (int Answer, byte[]? Params) PeerParams(TlsConnection* connection)
    {
        byte* parameters = (byte*)1;
        nuint length = 12345;
        int answer = Native.Tls13QuicParams(connection, &parameters, &length);
        byte* pointerAlone = (byte*)1;
        nuint lengthAlone = 12345;
        int[] answers = [Native.Tls13QuicParams(connection, null, null), Native.Tls13QuicParams(connection, &pointerAlone, null),
            Native.Tls13QuicParams(connection, null, &lengthAlone)];
        if (answers.Any(a => a != answer))
        {
            throw new InvalidOperationException($"answers {answer} and {string.Join(", ", answers)}");
        }

        if (answer != 0)
        {
            if (parameters != (byte*)1 || length != 12345 || pointerAlone != (byte*)1 || lengthAlone != 12345)
            {
                throw new InvalidOperationException("a refused call wrote its outputs");
            }

            return (answer, null);
        }

        if (pointerAlone != parameters || lengthAlone != length)
        {
            throw new InvalidOperationException("the outputs differ between calls");
        }

        return (answer, new ReadOnlySpan<byte>(parameters, (int)length).ToArray());
    }

    /// <summary>RFC 9000 16's variable-length integer, written apart from the library's (the shortest encoding).</summary>
    /// <param name="value">Below 2^62.</param>
    /// <returns>Its 1, 2, 4 or 8 octets.</returns>
    /// <exception cref="ArgumentOutOfRangeException">2^62 or more.</exception>
    public static byte[] Varint(ulong value)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(value, 1UL << 62);
        if (value < 64)
        {
            return [(byte)value];
        }

        if (value < 16384)
        {
            return [(byte)(0x40 | (value >> 8)), (byte)value];
        }

        byte[] octets = new byte[value < (1UL << 30) ? 4 : 8];
        if (octets.Length == 4)
        {
            BinaryPrimitives.WriteUInt32BigEndian(octets, (uint)value | 0x80000000);
        }
        else
        {
            BinaryPrimitives.WriteUInt64BigEndian(octets, value | 0xC000000000000000);
        }

        return octets;
    }

    /// <summary>RFC 9000 18's transport parameters: each its identifier and length as variable-length integers, then
    /// its value - octets TLS carries opaque.</summary>
    /// <param name="entries">The parameters, in order.</param>
    /// <returns>Their encoding.</returns>
    public static byte[] Parameters(params (ulong Id, byte[] Value)[] entries) =>
        [.. entries.SelectMany(e => (byte[])[.. Varint(e.Id), .. Varint((ulong)e.Value.Length), .. e.Value])];

    /// <summary>A client's parameters as a QUIC client sends them (RFC 9000 18.2): flow-control limits, the streams it
    /// allows, an idle timeout, and its initial_source_connection_id (8 random octets: every client's differ).</summary>
    /// <returns>Their encoding.</returns>
    public static byte[] ClientParameters() => Parameters(
        (0x01, Varint(30_000)),                     // max_idle_timeout (ms)
        (0x04, Varint(1 << 20)),                    // initial_max_data
        (0x05, Varint(1 << 18)),                    // initial_max_stream_data_bidi_local
        (0x06, Varint(1 << 18)),                    // initial_max_stream_data_bidi_remote
        (0x07, Varint(1 << 18)),                    // initial_max_stream_data_uni
        (0x08, Varint(100)),                        // initial_max_streams_bidi
        (0x09, Varint(100)),                        // initial_max_streams_uni
        (0x0f, RandomNumberGenerator.GetBytes(8))); // initial_source_connection_id

    /// <summary>A server's (RFC 9000 18.2): its limits, original_destination_connection_id and
    /// initial_source_connection_id (random each), and a stateless_reset_token.</summary>
    /// <returns>Their encoding.</returns>
    public static byte[] ServerParameters() => Parameters(
        (0x00, RandomNumberGenerator.GetBytes(8)),  // original_destination_connection_id
        (0x01, Varint(30_000)),
        (0x02, RandomNumberGenerator.GetBytes(16)), // stateless_reset_token
        (0x04, Varint(1 << 20)),
        (0x05, Varint(1 << 18)),
        (0x06, Varint(1 << 18)),
        (0x07, Varint(1 << 18)),
        (0x08, Varint(100)),
        (0x09, Varint(100)),
        (0x0f, RandomNumberGenerator.GetBytes(8)));

    /// <summary>
    /// The handshake messages in a level's stream, each whole (its type, its body): QUIC's CRYPTO data carries them
    /// with no record around them (RFC 9001 4), so a level's chunks, concatenated, must parse into whole messages to
    /// their last octet.
    /// </summary>
    /// <param name="stream">The octets.</param>
    /// <returns>The messages in order.</returns>
    /// <exception cref="InvalidDataException">The octets end inside a message.</exception>
    public static List<(byte Type, byte[] Body)> Messages(ReadOnlySpan<byte> stream)
    {
        var messages = new List<(byte, byte[])>();
        int at = 0;
        while (at < stream.Length)
        {
            if (stream.Length - at < 4)
            {
                throw new InvalidDataException($"a message header cut at {at}");
            }

            int length = (stream[at + 1] << 16) | (stream[at + 2] << 8) | stream[at + 3];
            if (stream.Length - at - 4 < length)
            {
                throw new InvalidDataException($"a message of {length} octets cut at {at}");
            }

            messages.Add((stream[at], stream.Slice(at + 4, length).ToArray()));
            at += 4 + length;
        }

        return messages;
    }

    /// <summary>A level's octets in chunks, concatenated in their order.</summary>
    /// <param name="chunks">The chunks.</param>
    /// <param name="level">The level.</param>
    /// <returns>That level's stream.</returns>
    public static byte[] Stream(IEnumerable<(int Level, byte[] Octets)> chunks, int level) =>
        [.. chunks.Where(c => c.Level == level).SelectMany(c => c.Octets)];

    /// <summary>A handshake message's octets: its type, its body's uint24 length, the body.</summary>
    /// <param name="type">HandshakeType.</param>
    /// <param name="body">The body.</param>
    /// <returns>The message.</returns>
    public static byte[] Message(byte type, byte[] body) => [type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];

    /// <summary>An extensions block (uint16 length, then each extension's type, length and data).</summary>
    /// <param name="extensions">The extensions in order.</param>
    /// <returns>The block.</returns>
    public static byte[] Block(IEnumerable<(ushort Type, byte[] Data)> extensions)
    {
        byte[] inner = [.. extensions.SelectMany(e => (byte[])[(byte)(e.Type >> 8), (byte)e.Type, (byte)(e.Data.Length >> 8), (byte)e.Data.Length, .. e.Data])];
        return [(byte)(inner.Length >> 8), (byte)inner.Length, .. inner];
    }

    /// <summary>An extensions block read (from its uint16 length on).</summary>
    /// <param name="block">The octets, the block first.</param>
    /// <param name="end">Receives where the block ends.</param>
    /// <returns>Each extension's type and data.</returns>
    public static List<(ushort Type, byte[] Data)> ReadBlock(ReadOnlySpan<byte> block, out int end)
    {
        var list = new List<(ushort, byte[])>();
        end = 2 + BinaryPrimitives.ReadUInt16BigEndian(block);
        for (int at = 2; at < end;)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(block[(at + 2)..]);
            list.Add((BinaryPrimitives.ReadUInt16BigEndian(block[at..]), block.Slice(at + 4, length).ToArray()));
            at += 4 + length;
        }

        return list;
    }
}

/// <summary>
/// A ClientHello's body taken apart and put back together (M4 step 3): its fixed part, legacy_session_id, the lists
/// and the extensions, so a test sends the engine's server a QUIC hello with one thing changed - a session id, an
/// extension gone, replaced or added - every length rewritten to match.
/// </summary>
/// <param name="Head">legacy_version and random (34 octets).</param>
/// <param name="SessionId">legacy_session_id.</param>
/// <param name="Suites">cipher_suites with its length.</param>
/// <param name="Compression">legacy_compression_methods with its length.</param>
/// <param name="Extensions">The extensions in order.</param>
internal sealed record QuicHello(byte[] Head, byte[] SessionId, byte[] Suites, byte[] Compression, List<(ushort Type, byte[] Data)> Extensions)
{
    /// <summary>Reads a ClientHello message.</summary>
    /// <param name="message">The message, its header included.</param>
    /// <returns>Its parts.</returns>
    /// <exception cref="InvalidDataException">Not a whole ClientHello.</exception>
    public static QuicHello Read(byte[] message)
    {
        if (message[0] != 1 || message.Length != 4 + ((message[1] << 16) | (message[2] << 8) | message[3]))
        {
            throw new InvalidDataException("not one ClientHello");
        }

        int at = 4;
        byte[] head = message[at..(at + 34)];
        at += 34;
        byte[] session = message[(at + 1)..(at + 1 + message[at])];
        at += 1 + message[at];
        int suites = 2 + BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at));
        byte[] suiteList = message[at..(at + suites)];
        at += suites;
        byte[] compression = message[at..(at + 1 + message[at])];
        at += 1 + message[at];
        List<(ushort, byte[])> extensions = TlsQuic.ReadBlock(message.AsSpan(at), out int end);
        if (at + end != message.Length)
        {
            throw new InvalidDataException("octets after the extensions");
        }

        return new QuicHello(head, session, suiteList, compression, extensions);
    }

    /// <summary>The hello's message again, every length from the parts.</summary>
    /// <returns>The ClientHello message.</returns>
    public byte[] Write() => TlsQuic.Message(1, [.. Head, (byte)SessionId.Length, .. SessionId, .. Suites, .. Compression, .. TlsQuic.Block(Extensions)]);

    /// <summary>The hello with one extension's data replaced (or removed, or added last when it was not there).</summary>
    /// <param name="type">The extension's type.</param>
    /// <param name="data">Its new data, or null to remove it.</param>
    /// <returns>A new hello.</returns>
    public QuicHello With(ushort type, byte[]? data)
    {
        var list = new List<(ushort Type, byte[] Data)>(Extensions);
        int index = list.FindIndex(e => e.Type == type);
        if (data is null)
        {
            if (index >= 0)
            {
                list.RemoveAt(index);
            }
        }
        else if (index >= 0)
        {
            list[index] = (type, data);
        }
        else
        {
            // added before pre_shared_key, which must stay last (RFC 9846 4.3.11)
            int psk = list.FindIndex(e => e.Type == 41);
            list.Insert(psk >= 0 ? psk : list.Count, (type, data));
        }

        return this with { Extensions = list };
    }
}

/// <summary>
/// Moves CRYPTO data between a client and a server connection of the engine in QUIC mode (both in this process) as
/// two QUIC transports would (M4 step 3): each side's chunks, in order, appended to its peer's stream of that level,
/// and a level's stream given to TLS only once it reads that level - which a transport learns from the secrets TLS
/// hands over (RFC 9001 4.1.4: Handshake's once its read secret is there, 1-RTT's likewise), holding newer data until
/// then (4.1.3: "saved for later processing by TLS"). Each stream may be given in slices of any size, so a message
/// arrives across calls. A chunk may be edited or dropped on its way (a tampering test's man in the middle).
/// </summary>
internal static class QuicPump
{
    /// <summary>Edits a chunk on its way.</summary>
    /// <param name="fromClient">Whether the client sent it.</param>
    /// <param name="level">Its level.</param>
    /// <param name="octets">Its octets.</param>
    /// <returns>What goes on in its place (null: dropped).</returns>
    internal delegate byte[]? Edit(bool fromClient, int level, byte[] octets);

    /// <summary>What a pump saw.</summary>
    /// <param name="Client">The client's quic_receive answers, in order.</param>
    /// <param name="Server">The server's.</param>
    /// <param name="ClientSent">The client's chunks as it queued them (before any edit), in order.</param>
    /// <param name="ServerSent">The server's.</param>
    internal sealed record Seen(List<TlsServerHarness.Received> Client, List<TlsServerHarness.Received> Server,
        List<(int Level, byte[] Octets)> ClientSent, List<(int Level, byte[] Octets)> ServerSent)
    {
        /// <summary>The client's CONNECTED event's flags, or null when it did not connect.</summary>
        public uint? ClientConnected => Client.Any(r => r.Event.Kind == TlsEngine.EventConnected)
            ? Client.First(r => r.Event.Kind == TlsEngine.EventConnected).Event.Flags : null;

        /// <summary>The server's CONNECTED event's flags, or null when it did not connect.</summary>
        public uint? ServerConnected => Server.Any(r => r.Event.Kind == TlsEngine.EventConnected)
            ? Server.First(r => r.Event.Kind == TlsEngine.EventConnected).Event.Flags : null;

        /// <summary>The client's failure (the QUIC error its event names), or null.</summary>
        public uint? ClientAlert => Client.Any(r => r.Event.Kind == TlsEngine.EventFailed)
            ? Client.First(r => r.Event.Kind == TlsEngine.EventFailed).Event.Alert : null;

        /// <summary>The server's failure, or null.</summary>
        public uint? ServerAlert => Server.Any(r => r.Event.Kind == TlsEngine.EventFailed)
            ? Server.First(r => r.Event.Kind == TlsEngine.EventFailed).Event.Alert : null;

        /// <summary>The TICKET events the client saw (each its count).</summary>
        public int ClientTickets => Client.Where(r => r.Event.Kind == TlsEngine.EventTicket).Sum(r => (int)r.Event.Length);

        /// <summary>How each side ended, for a test's assertion message: its CONNECTED flags and its failure (hex, as
        /// QUIC errors are written), then every answer it gave (octets taken, the event's kind, its alert).</summary>
        public string Why => $"client {ClientConnected?.ToString() ?? "-"} alert {ClientAlert?.ToString("x") ?? "-"}, server {ServerConnected?.ToString() ?? "-"} alert {ServerAlert?.ToString("x") ?? "-"}; "
            + $"client answers {string.Join(" ", Client.Select(r => $"{r.Answer}/{r.Event.Kind}/{r.Event.Alert:x}"))}; "
            + $"server answers {string.Join(" ", Server.Select(r => $"{r.Answer}/{r.Event.Kind}/{r.Event.Alert:x}"))}";
    }

    /// <summary>One side's incoming streams, as its QUIC transport holds them.</summary>
    private sealed class Inbox
    {
        /// <summary>Octets received and not yet given to TLS, by level.</summary>
        public readonly List<byte>[] Pending = [[], [], [], []];

        /// <summary>The level TLS reads now, as the transport knows it: the highest whose read secret TLS handed over
        /// (Initial before any).</summary>
        public int ReadLevel;

        /// <summary>Whether TLS failed: nothing more is given.</summary>
        public bool Failed;
    }

    /// <summary>
    /// Pumps until both sides are quiet (or a round limit: a loop that never settles is a failure the test sees as a
    /// missing event).
    /// </summary>
    /// <param name="client">The client (QUIC).</param>
    /// <param name="server">The server (QUIC).</param>
    /// <param name="slice">The most octets one quic_receive call is given (a level's stream cut so).</param>
    /// <param name="edit">Edits each chunk on its way (null: none).</param>
    /// <param name="rounds">The most round trips.</param>
    /// <returns>Both sides' answers and chunks.</returns>
    /// <exception cref="InvalidOperationException">A call answered neither its length nor -1.</exception>
    public static Seen Run(TlsClientHarness client, TlsServerHarness server, int slice = int.MaxValue, Edit? edit = null, int rounds = 16)
    {
        var seen = new Seen([], [], [], []);
        // each side's read level as its secrets say now: a test may pump a handshake in several runs
        var toServer = new Inbox { ReadLevel = ReadLevel(server.QuicSecret) };
        var toClient = new Inbox { ReadLevel = ReadLevel(client.QuicSecret) };
        for (int round = 0; round < rounds; round++)
        {
            List<(int Level, byte[] Octets)> fromClient = client.QuicTake();
            seen.ClientSent.AddRange(fromClient);
            Queue(toServer, fromClient, true, edit);
            Deliver(toServer, slice, server.QuicReceive, server.QuicSecret, seen.Server);
            List<(int Level, byte[] Octets)> fromServer = server.QuicTake();
            seen.ServerSent.AddRange(fromServer);
            Queue(toClient, fromServer, false, edit);
            Deliver(toClient, slice, client.QuicReceive, client.QuicSecret, seen.Client);
            if (fromClient.Count == 0 && fromServer.Count == 0)
            {
                break;
            }
        }

        return seen;
    }

    /// <summary>Appends chunks to an inbox's streams, each edited on its way.</summary>
    /// <param name="inbox">The receiving side's.</param>
    /// <param name="chunks">The chunks.</param>
    /// <param name="fromClient">Whether the client sent them.</param>
    /// <param name="edit">The edit, or null.</param>
    private static void Queue(Inbox inbox, List<(int Level, byte[] Octets)> chunks, bool fromClient, Edit? edit)
    {
        foreach ((int level, byte[] octets) in chunks)
        {
            byte[]? passed = edit is null ? octets : edit(fromClient, level, octets);
            if (passed is not null)
            {
                inbox.Pending[level].AddRange(passed);
            }
        }
    }

    /// <summary>
    /// Gives TLS what its transport holds: the lowest level with octets pending, when TLS reads it (or an older one,
    /// which TLS must refuse), in slices; after each call the read level is learned again from the secrets.
    /// </summary>
    /// <param name="inbox">The side's inbox.</param>
    /// <param name="slice">The most octets a call.</param>
    /// <param name="receive">The side's quic_receive.</param>
    /// <param name="secret">The side's quic_secret.</param>
    /// <param name="answers">Where the answers go.</param>
    /// <exception cref="InvalidOperationException">A call answered neither its length nor -1.</exception>
    private static void Deliver(Inbox inbox, int slice, Func<int, ReadOnlySpan<byte>, TlsServerHarness.Received> receive,
        Func<int, int, (int Answer, byte[] Secret, uint Suite)> secret, List<TlsServerHarness.Received> answers)
    {
        while (!inbox.Failed)
        {
            int level = Array.FindIndex(inbox.Pending, p => p.Count > 0);
            if (level < 0 || level > inbox.ReadLevel)
            {
                return;                                 // nothing, or held until TLS reads that level
            }

            byte[] data = [.. inbox.Pending[level]];
            inbox.Pending[level].Clear();
            for (int at = 0; at < data.Length && !inbox.Failed; at += slice)
            {
                int n = Math.Min(slice, data.Length - at);
                TlsServerHarness.Received r = receive(level, data.AsSpan(at, n));
                answers.Add(r);
                if (r.Answer == -1)
                {
                    inbox.Failed = true;
                }
                else if (r.Answer != n)
                {
                    throw new InvalidOperationException($"quic_receive answered {r.Answer} for {n} octets");
                }

                // the level TLS reads, as the transport learns it: the read secrets handed over so far (kept at the
                // highest: a level QUIC discarded is not read again)
                inbox.ReadLevel = Math.Max(inbox.ReadLevel, ReadLevel(secret));
            }
        }
    }

    /// <summary>The level a side's TLS reads, as its transport learns it from the read secrets handed over: 1-RTT's,
    /// else Handshake's, else Initial.</summary>
    /// <param name="secret">The side's quic_secret.</param>
    /// <returns>The level.</returns>
    private static int ReadLevel(Func<int, int, (int Answer, byte[] Secret, uint Suite)> secret) =>
        secret(TlsEngine.QuicApplication, 0).Answer > 0 ? TlsEngine.QuicApplication
            : secret(TlsEngine.QuicHandshake, 0).Answer > 0 ? TlsEngine.QuicHandshake : TlsEngine.QuicInitial;
}

/// <summary>
/// What QUIC connections of the engine share in a test (M4 step 3): the protocols ("h3", native: configurations keep
/// a pointer), the resumption world (<see cref="TlsTickets"/>: ticket keys, the replay filter, both clocks), and each
/// role's default transport parameters and the server's early-data context. Its factories make QUIC harnesses with
/// these, a test changing what it is about.
/// </summary>
internal sealed unsafe class QuicWorld : IDisposable
{
    /// <summary>A world whose roles configure "h3" - every test before M4 step 6b - or the protocols given.</summary>
    /// <param name="protocols">(M4 step 6b) A ProtocolNameList's contents (<see cref="Protocols.List"/>) both roles
    /// configure instead of "h3": the server's datapath tests speak "hq-interop", the first application the server runs
    /// over QUIC; null: "h3".</param>
    public QuicWorld(byte[]? protocols = null) => Alpn = new NativeOctets(protocols ?? TlsQuic.H3);

    /// <summary>The protocols both roles configure.</summary>
    public NativeOctets Alpn { get; }

    /// <summary>The resumption world.</summary>
    public TlsTickets Tickets { get; } = new();

    /// <summary>The client's transport parameters by default.</summary>
    public byte[] ClientParams { get; } = TlsQuic.ClientParameters();

    /// <summary>The server's.</summary>
    public byte[] ServerParams { get; } = TlsQuic.ServerParameters();

    /// <summary>The server's early-data context by default.</summary>
    public byte[] Context { get; } = "h3 settings v1; initial_max_data 1048576"u8.ToArray();

    /// <summary>A server credential (P-256, made once for the test process).</summary>
    public static TlsInteropTests.Credential P256 => TlsClientTests.Credential("p256");

    /// <summary>A QUIC server of this world.</summary>
    /// <param name="credential">Its key and certificate (null: P-256).</param>
    /// <param name="groups">Its groups (null: the library's).</param>
    /// <param name="suites">Its suites (null: the library's).</param>
    /// <param name="flags">More configuration flags (<see cref="TlsEngine.Quic"/> is always set).</param>
    /// <param name="parameters">Its transport parameters (null: <see cref="ServerParams"/>).</param>
    /// <param name="context">Its early-data context (null: <see cref="Context"/>).</param>
    /// <param name="maxEarlyData">Non-zero: its tickets allow 0-RTT.</param>
    /// <param name="configure">More configuration after this world's (null: none).</param>
    /// <param name="random">Its random source (null: random).</param>
    /// <param name="chain">Its chain past the leaf (null: the leaf alone).</param>
    /// <param name="beforeStart">Edits the configuration after its init and before the connection starts (an output that
    /// lies: <see cref="TlsServerHarness"/>'s parameter of the name); null: none.</param>
    /// <param name="noContext">Start with no early-data context at all (a NULL pointer and 0) instead of
    /// <paramref name="context"/>.</param>
    /// <returns>The server.</returns>
    public TlsServerHarness Server(TlsInteropTests.Credential? credential = null, ushort[]? groups = null, ushort[]? suites = null,
        uint flags = 0, byte[]? parameters = null, byte[]? context = null, uint maxEarlyData = 0, ConfigSetter? configure = null,
        RandomScript? random = null, IReadOnlyList<byte[]>? chain = null, ConfigSetter? beforeStart = null, bool noContext = false)
    {
        credential ??= P256;
        return new TlsServerHarness(credential.Key, [credential.Certificate, .. chain ?? []], random, groups, suites,
            TlsEngine.Quic | flags, configure: c =>
            {
                Tickets.ServerSettings(maxEarlyData)(c);
                c->Alpn = Alpn.Pointer;
                c->AlpnLength = (uint)Alpn.Length;
                configure?.Invoke(c);
            }, beforeStart: beforeStart, quicParams: parameters ?? ServerParams, quicContext: noContext ? null : context ?? Context);
    }

    /// <summary>A QUIC client of this world.</summary>
    /// <param name="parameters">Its transport parameters (null: <see cref="ClientParams"/>).</param>
    /// <param name="session">A session to offer, or null.</param>
    /// <param name="early">Whether 0-RTT is offered with it.</param>
    /// <param name="groups">Its groups (null: the library's).</param>
    /// <param name="suites">Its suites (null: the library's).</param>
    /// <param name="flags">More configuration flags (<see cref="TlsEngine.Quic"/> is always set).</param>
    /// <param name="configure">More configuration after this world's (null: none).</param>
    /// <param name="keyFile">Its key, for client authentication (null: none).</param>
    /// <param name="chain">Its certificates with the key.</param>
    /// <param name="shareCount">Its first hello's shares (0: the library's).</param>
    /// <param name="random">Its random source (null: random).</param>
    /// <param name="echConfigs">An ECHConfigList to offer (the configuration needs <see cref="TlsEngine.ClientEch"/>).</param>
    /// <returns>The client (its init answer in <see cref="TlsClientHarness.InitAnswer"/>).</returns>
    public TlsClientHarness Client(byte[]? parameters = null, byte[]? session = null, bool early = false, ushort[]? groups = null,
        ushort[]? suites = null, uint flags = 0, ClientConfigSetter? configure = null, byte[]? keyFile = null,
        IReadOnlyList<byte[]>? chain = null, uint shareCount = 0, RandomScript? random = null, byte[]? echConfigs = null) =>
        new(keyFile, chain, random, groups, suites, TlsEngine.Quic | flags, shareCount: shareCount, configure: c =>
        {
            Tickets.ClientSettings()(c);
            c->Alpn = Alpn.Pointer;
            c->AlpnLength = (uint)Alpn.Length;
            configure?.Invoke(c);
        }, session: session, resumeFlags: early ? TlsEngine.ResumeEarlyData : 0, serverName: "localhost", echConfigs: echConfigs,
            quicParams: parameters ?? ClientParams);

    /// <summary>Frees the protocols and the resumption world. Footgun: harnesses of this world must be disposed
    /// first.</summary>
    public void Dispose()
    {
        Alpn.Dispose();
        Tickets.Dispose();
    }
}
