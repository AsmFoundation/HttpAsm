using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 7c) One HTTP/3 answer as it came on a request stream, read by the library's own HTTP/3 reader
/// (httpasm_h3_read, the client's side: M4 step 7b, held to the RFC by its own tests) and QPACK decoder (7a): every head
/// in order - interim (1xx) ones, the final one, trailers - the body, and how the stream ended.
/// </summary>
/// <param name="Heads">Each HEADERS frame's decoded fields, in order (interim heads, the final head, the trailers).</param>
/// <param name="Body">The DATA frames' octets, joined.</param>
/// <param name="Fin">Whether the server's side ended cleanly (its FIN came).</param>
/// <param name="Reset">The code the server reset its side with, or null.</param>
/// <param name="Stopped">The code the server asked the client to stop sending with (STOP_SENDING), or null.</param>
/// <param name="Frames">Every frame's type in order (HEADERS, DATA; a frame type the reader skips is not listed).</param>
/// <param name="ReaderError">The reader's connection error over the stream (0: none) - a well-formed answer has none.</param>
internal sealed record H3Answer(IReadOnlyList<IReadOnlyList<HpackField>> Heads, byte[] Body, bool Fin, ulong? Reset, ulong? Stopped,
    IReadOnlyList<ulong> Frames, int ReaderError)
{
    /// <summary>The final head (the first whose :status is 2xx-5xx), or null when none came.</summary>
    public IReadOnlyList<HpackField>? Head => Heads.FirstOrDefault(h => Status(h) >= 200);

    /// <summary>The final status, or 0 when no final head came.</summary>
    public int Code => Head is null ? 0 : Status(Head);

    /// <summary>The statuses of the interim heads (1xx) before the final one.</summary>
    public IReadOnlyList<int> Interim => [.. Heads.TakeWhile(h => Status(h) is >= 100 and < 200).Select(Status)];

    /// <summary>The trailers: a head after the final one, or null.</summary>
    public IReadOnlyList<HpackField>? Trailers
    {
        get
        {
            int final = Heads.ToList().FindIndex(h => Status(h) >= 200);
            return final >= 0 && final + 1 < Heads.Count ? Heads[final + 1] : null;
        }
    }

    /// <summary>The value of the final head's first field of a name (exactly as sent: HTTP/3 names are lower case), or
    /// null.</summary>
    /// <param name="name">The name.</param>
    /// <returns>The value, or null.</returns>
    public string? Field(string name) => Head?.FirstOrDefault(f => f.Name == name)?.Value;

    /// <summary>The body as UTF-8 text.</summary>
    public string Text => Encoding.UTF8.GetString(Body);

    /// <summary>A head's :status (0 when it has none or it is not a number).</summary>
    /// <param name="head">The head.</param>
    /// <returns>The status.</returns>
    private static int Status(IReadOnlyList<HpackField> head) =>
        int.TryParse(head.FirstOrDefault(f => f.Name == ":status")?.Value, out int s) ? s : 0;
}

/// <summary>
/// (M4 step 7c) An HTTP/3 client for the server's tests, over <see cref="QuicUdpClient"/> (the library's own QUIC
/// connection on a real UDP socket): its control stream with the SETTINGS a test chooses, request streams written as the
/// test says - frames well-formed or not, in any order, with or without the FIN - sections encoded by the library's QPACK
/// encoder (the static table, or a dynamic table the test asks for, its encoder stream written as it inserts), and the
/// answers and the server's unidirectional streams read back (<see cref="H3Answer"/>, <see cref="ServerSettings"/>).
/// Single-threaded: one test drives it.
/// </summary>
internal sealed class H3Client : IDisposable
{
    /// <summary>"h3" as a ProtocolNameList's contents.</summary>
    public static readonly string[] Alpn = ["h3"];

    /// <summary>The client's QPACK encoder: the static table, unless the test asked for a dynamic table.</summary>
    private readonly QpackEncoder encoder;

    /// <summary>The client's QPACK decoder for the server's sections (capacity 0: this client advertises none, so the
    /// server's encoder may use the static table alone - which is all it ever uses).</summary>
    private readonly QpackDecoder decoder;

    /// <summary>The world the client's connection was made in when the client made it (disposed with the client), or null
    /// when the test gave one (it outlives the client: a resumption test shares it between connections).</summary>
    private readonly QuicWorld? ownWorld;

    /// <summary>Makes the connection (its handshake starts with <see cref="Connect"/>).</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="dynamicTable">The client's encoder uses a dynamic table of this many octets (0: the static table
    /// alone), within the server's SETTINGS - its encoder stream opened at the first insertion.</param>
    /// <param name="configure">Changes the client's QUIC configuration before its init (null: none).</param>
    /// <param name="world">The world to make the connection in (its tickets shared with the server's: resumption, 0-RTT);
    /// null: one of the client's own, offering "h3".</param>
    /// <param name="session">A session an earlier connection of the world saved, to resume with (null: none).</param>
    /// <param name="early">Offer 0-RTT with the session: streams written before the handshake completes go in 0-RTT.</param>
    /// <param name="sections">How many sections that reference the dynamic table the encoder keeps unacknowledged at once
    /// (64: the encoder's tracking room; past it, sections go without references until acknowledgments come) - a test
    /// that needs every one of many sections acknowledged (the server's decoder stream piling up) asks for more.</param>
    /// <param name="credential">The certificate, with its key, that the client gives to a server that asks for one (null: it has none).</param>
    /// <param name="at">The server's address (null: 127.0.0.1).</param>
    /// <param name="serverName">The name that the client asks for in its handshake (null: none).</param>
    /// <param name="behind">What the client sends behind that certificate (null: nothing).</param>
    /// <param name="tls">Changes the client's TLS configuration before its init (null: none) - the largest message that it takes, say.</param>
    /// <exception cref="InvalidOperationException">The client's configuration or start was refused.</exception>
    public H3Client(int port, uint dynamicTable = 0, QuicConfigSetter? configure = null, QuicWorld? world = null,
        byte[]? session = null, bool early = false, uint sections = 64, TlsInteropTests.Credential? credential = null, System.Net.IPAddress? at = null, string? serverName = "localhost",
        IReadOnlyList<byte[]>? behind = null, ClientConfigSetter? tls = null)
    {
        ownWorld = world is null ? new QuicWorld(Protocols.List(Alpn)) : null;
        Quic = new QuicUdpClient(world ?? ownWorld!, port, ipv6: at?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6, configure: configure, at: at, session: session, early: early,
            credential: credential, serverName: serverName, behind: behind, tlsSettings: tls);
        encoder = new QpackEncoder(dynamicTable, sections,
            dynamicTable > 0 ? Abi.QpackHuffman | Abi.QpackDynamic : Abi.QpackHuffman);
        decoder = new QpackDecoder(0, 0);
    }

    /// <summary>The QUIC connection.</summary>
    public QuicUdpClient Quic { get; }

    /// <summary>Our control stream, once opened.</summary>
    public ulong? Control { get; private set; }

    /// <summary>Our QPACK encoder stream, once opened (the first insertion opens it).</summary>
    public ulong? EncoderStream { get; private set; }

    /// <summary>The client's encoder, for a test that reads its table (the Known Received Count the server's decoder
    /// stream raised).</summary>
    public QpackEncoder Encoder => encoder;

    /// <summary>The CLOSED event once the connection ended, or null.</summary>
    public QuicSeen? Closed => Quic.Closed;

    /// <summary>Completes the handshake and opens the control stream with SETTINGS (RFC 9114 6.2.1).</summary>
    /// <param name="settings">The SETTINGS' pairs (none: an empty SETTINGS, every setting at its default).</param>
    /// <returns>Whether the handshake completed.</returns>
    /// <exception cref="InvalidOperationException">The control stream could not be opened or written.</exception>
    /// <exception cref="TimeoutException">The handshake neither completed nor failed in time.</exception>
    public bool Connect(params (ulong Id, ulong Value)[] settings)
    {
        if (!Quic.Connect())
        {
            return false;
        }

        OpenControl(settings);
        return true;
    }

    /// <summary>Opens the control stream with SETTINGS now - after <see cref="Connect"/>'s handshake, or before it in 0-RTT
    /// (a resumed connection's streams open on the limits it remembers).</summary>
    /// <param name="settings">The SETTINGS' pairs.</param>
    /// <exception cref="InvalidOperationException">The stream could not be opened or written.</exception>
    public void OpenControl(params (ulong Id, ulong Value)[] settings)
    {
        byte[] opening = [.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Settings(settings)];
        Control = OpenUni(opening);
        ControlWritten = (ulong)opening.Length;
    }

    /// <summary>(M4 step 8b) The octets written on our control stream so far (<see cref="AwaitControlTaken"/> waits for the
    /// server's acknowledgment of them all).</summary>
    public ulong ControlWritten { get; private set; }

    /// <summary>(M4 step 8b) Writes a frame on our control stream, counted in <see cref="ControlWritten"/>.</summary>
    /// <param name="frame">The frame.</param>
    /// <exception cref="InvalidOperationException">No control stream is open, or it took no write.</exception>
    public void WriteControl(byte[] frame)
    {
        Write(Control ?? throw new InvalidOperationException("no control stream"), frame);
        ControlWritten += (ulong)frame.Length;
    }

    /// <summary>(M4 step 8b) Pumps until the server acknowledged every octet of our control stream (or the connection
    /// ended): the server acknowledges a packet only after handling it, so the frames written there - a MAX_PUSH_ID, a
    /// GOAWAY, a CANCEL_PUSH - are in force for whatever the client sends next, with no wait guessed.</summary>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <exception cref="TimeoutException">The acknowledgment did not come in time.</exception>
    public void AwaitControlTaken(int timeoutMs = 5000) =>
        Quic.Pump(() => Closed is not null || Quic.Connection.Events.Any(e => e.Kind == QuicApi.EventAcked && e.A == Control
            && e.B >= ControlWritten), timeoutMs, "the server's acknowledgment of the control stream");

    /// <summary>Opens a unidirectional stream and writes octets on it - none (no octet, no FIN) leaves it opened on this
    /// side alone, for a test that resets it before its first octet.</summary>
    /// <param name="octets">The octets (its type first, as the test wants it).</param>
    /// <param name="fin">Whether its FIN follows them.</param>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened or written.</exception>
    public ulong OpenUni(byte[] octets, bool fin = false)
    {
        long stream = Quic.Connection.OpenStream(unidirectional: true);
        if (stream < 0 || (octets.Length > 0 || fin) && Quic.Connection.Write((ulong)stream, octets, fin) != 0)
        {
            throw new InvalidOperationException($"no unidirectional stream: {stream}");
        }

        return (ulong)stream;
    }

    /// <summary>Whether the encoder stream's insertions go one octet a write, each flushed in a datagram of its own - so
    /// every instruction the server's decoder reads arrives cut at every octet (its tail keeping the rest).</summary>
    public bool InsertOctetByOctet { get; set; }

    /// <summary>How far the client's encoder read the server's decoder stream (<see cref="FeedServerDecoderStream"/>):
    /// the octets after its type taken so far.</summary>
    private int decoderFed;

    /// <summary>Gives the client's encoder what the server's decoder stream brought since the last call - section
    /// acknowledgments, stream cancellations, insert count increments (RFC 9204 4.4) - so its Known Received Count
    /// follows the server's.</summary>
    /// <returns>The octets taken this call.</returns>
    /// <exception cref="InvalidOperationException">The client's encoder refused an instruction of the server's.</exception>
    public int FeedServerDecoderStream()
    {
        foreach (byte[] octets in ServerStreams().Values)
        {
            if (octets.Length > 0 && octets[0] == H3.DecoderStream && octets.Length - 1 > decoderFed)
            {
                long taken = encoder.Feed(octets.AsSpan(1 + decoderFed));
                if (taken < 0)
                {
                    throw new InvalidOperationException($"the server's decoder stream: {taken}");
                }

                decoderFed += (int)taken;
                return (int)taken;
            }
        }

        return 0;
    }

    /// <summary>Opens a request stream and writes octets on it.</summary>
    /// <param name="octets">The octets (frames, as the test wants them).</param>
    /// <param name="fin">Whether the FIN follows them.</param>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened or written.</exception>
    public ulong Open(byte[] octets, bool fin = true)
    {
        long stream = Quic.Connection.OpenStream();
        if (stream < 0 || (octets.Length > 0 || fin) && Quic.Connection.Write((ulong)stream, octets, fin) != 0)
        {
            throw new InvalidOperationException($"no request stream: {stream}");
        }

        return (ulong)stream;
    }

    /// <summary>Opens a request stream with nothing written yet: its ID names the sections encoded for it
    /// (<see cref="Headers"/>) before the test writes them.</summary>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened.</exception>
    public ulong NewStream()
    {
        long stream = Quic.Connection.OpenStream();
        return stream >= 0 ? (ulong)stream : throw new InvalidOperationException($"no request stream: {stream}");
    }

    /// <summary>Writes more octets on a stream (and its FIN).</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="octets">The octets.</param>
    /// <param name="fin">Whether the FIN follows them.</param>
    /// <exception cref="InvalidOperationException">The write was refused.</exception>
    public void Write(ulong stream, byte[] octets, bool fin = false)
    {
        if (Quic.Connection.Write(stream, octets, fin) != 0)
        {
            throw new InvalidOperationException($"stream {stream} took no write");
        }
    }

    /// <summary>A HEADERS frame of fields, encoded by the client's encoder for a stream; with a dynamic table, its
    /// insertions are written on the encoder stream first (opened at the first), so the server has them before the
    /// section that references them.</summary>
    /// <param name="stream">The stream the section is for.</param>
    /// <param name="fields">The fields, in order (their Flags the encoder's instructions).</param>
    /// <returns>The frame.</returns>
    /// <exception cref="InvalidOperationException">The encoder refused the fields, or the encoder stream could not be
    /// opened or written.</exception>
    public byte[] Headers(ulong stream, IReadOnlyList<HpackField> fields)
    {
        byte[] section = encoder.Encode(stream, fields);
        byte[] inserts = encoder.Drain();
        if (inserts.Length > 0)
        {
            EncoderStream ??= OpenUni(H3Wire.Varint(H3.EncoderStream));
            if (InsertOctetByOctet)
            {
                foreach (byte b in inserts)
                {
                    Write(EncoderStream.Value, [b]);
                    Quic.Flush();
                }
            }
            else
            {
                Write(EncoderStream.Value, inserts);
            }
        }

        return H3Wire.Frame(H3.Headers, section);
    }

    /// <summary>A request's fields: the pseudo-fields (:method, :scheme https, :authority localhost, :path) and the
    /// test's.</summary>
    /// <param name="method">The method.</param>
    /// <param name="path">The :path.</param>
    /// <param name="fields">More fields, after the pseudo-fields.</param>
    /// <returns>The fields.</returns>
    public static List<HpackField> Request(string method, string path, params (string Name, string Value)[] fields) =>
        [new(":method", method), new(":scheme", "https"), new(":authority", "localhost"), new(":path", path),
            .. fields.Select(f => new HpackField(f.Name, f.Value))];

    /// <summary>Sends a whole request: HEADERS, the body as one DATA frame (none when empty), trailers, the FIN.</summary>
    /// <param name="fields">The request's fields (<see cref="Request"/>).</param>
    /// <param name="body">The body (null or empty: no DATA frame).</param>
    /// <param name="trailers">Trailers (null: none).</param>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">No stream could be opened or written, or the encoder refused a
    /// section.</exception>
    public ulong Send(IReadOnlyList<HpackField> fields, byte[]? body = null, IReadOnlyList<HpackField>? trailers = null)
    {
        ulong stream = NewStream();
        List<byte> octets = [.. Headers(stream, fields)];
        if (body is { Length: > 0 })
        {
            octets.AddRange(H3Wire.Frame(H3.Data, body));
        }

        if (trailers is not null)
        {
            octets.AddRange(Headers(stream, trailers));
        }

        Write(stream, [.. octets], fin: true);
        return stream;
    }

    /// <summary>Whether a request stream's answer is over: the server's FIN came, or its reset.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>True once over.</returns>
    public bool Answered(ulong stream) => Quic.Answered(stream);

    /// <summary>Pumps until a stream's answer is over or the connection ended, then reads it.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="TimeoutException">Neither came in time.</exception>
    /// <exception cref="InvalidOperationException">A section of the answer did not decode.</exception>
    public H3Answer Await(ulong stream, int timeoutMs = 5000)
    {
        Quic.Pump(() => Answered(stream) || Closed is not null, timeoutMs, $"the answer on stream {stream}");
        return Answer(stream);
    }

    /// <summary>One request sent whole and its answer awaited (<see cref="Send"/>, <see cref="Await"/>).</summary>
    /// <param name="fields">The request's fields.</param>
    /// <param name="body">Its body (null: none).</param>
    /// <param name="trailers">Its trailers (null: none).</param>
    /// <returns>The answer.</returns>
    /// <exception cref="InvalidOperationException">The request could not be sent, or a section of the answer did not
    /// decode.</exception>
    /// <exception cref="TimeoutException">Neither the answer nor the connection's end came in time.</exception>
    public H3Answer Exchange(IReadOnlyList<HpackField> fields, byte[]? body = null, IReadOnlyList<HpackField>? trailers = null) =>
        Await(Send(fields, body, trailers));

    /// <summary>What came on a request stream so far, read: every HEADERS frame's section decoded, the DATA frames'
    /// octets joined, the server's reset and STOP_SENDING codes.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="InvalidOperationException">A section did not decode.</exception>
    public H3Answer Answer(ulong stream)
    {
        (byte[] data, bool fin) = Quic.Connection.Delivered(stream);
        using var reader = new H3Reader(H3.ReadRequest | H3.FromServer);
        return Read(stream, reader.Feed(data), fin);
    }

    /// <summary>An answer from the reader's events over a stream's octets - a request stream's, or (M4 step 8) a push
    /// stream's after its header: HEADERS' sections decoded (heads), DATA's octets joined (body), a PUSH_PROMISE's section
    /// left to <see cref="Promises"/>.</summary>
    /// <param name="stream">The stream (its sections decoded for it).</param>
    /// <param name="outcome">The reader's events and error.</param>
    /// <param name="fin">Whether the stream's FIN came.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="InvalidOperationException">A section did not decode.</exception>
    private H3Answer Read(ulong stream, H3Outcome outcome, bool fin)
    {
        List<IReadOnlyList<HpackField>> heads = [];
        List<byte> body = [];
        List<ulong> frames = [];
        ulong current = ulong.MaxValue;
        foreach (H3Seen e in outcome.Events)
        {
            switch (e.Event)
            {
                case H3.EventFrame:
                    current = e.Type;
                    frames.Add(e.Type);
                    if (e.Type == H3.Headers && e.Value == 0)
                    {
                        heads.Add(Decode(stream, []));
                    }

                    break;
                case H3.EventPayload when current == H3.Headers:
                    heads.Add(Decode(stream, Convert.FromHexString(e.Data)));
                    break;
                case H3.EventPayload when current == H3.PushPromise:
                    break;                              // (M4 step 8) a promise: Promises reads it
                case H3.EventPayload:
                    body.AddRange(Convert.FromHexString(e.Data));
                    break;
            }
        }

        ulong? reset = Quic.Connection.Events.FirstOrDefault(e => e.Kind == QuicApi.EventStreamReset && e.A == stream)?.B;
        ulong? stopped = Quic.Connection.Events.FirstOrDefault(e => e.Kind == QuicApi.EventStopSending && e.A == stream)?.B;
        return new H3Answer(heads, [.. body], fin, reset, stopped, frames, outcome.Error);
    }

    /// <summary>(M4 step 8) Allows the server to push (RFC 9114 7.2.7): MAX_PUSH_ID on the control stream, naming the
    /// largest push ID it may use. A later one may not be smaller (the server's connection error, H3_ID_ERROR).</summary>
    /// <param name="maxPushId">The largest push ID allowed.</param>
    /// <exception cref="InvalidOperationException">No control stream is open, or it took no write.</exception>
    public void AllowPushes(ulong maxPushId) => WriteControl(H3Wire.Frame(H3.MaxPushId, H3Wire.Varint(maxPushId)));

    /// <summary>(M4 step 8) Refuses a promise (RFC 9114 7.2.3): CANCEL_PUSH on the control stream.</summary>
    /// <param name="pushId">The promise's push ID.</param>
    /// <exception cref="InvalidOperationException">No control stream is open, or it took no write.</exception>
    public void CancelPush(ulong pushId) => WriteControl(H3Wire.Frame(H3.CancelPush, H3Wire.Varint(pushId)));

    /// <summary>(M4 step 8b) The client's GOAWAY (RFC 9114 5.2): on the control stream, naming the first push ID it will
    /// not process - every push at or past it is rejected, and none may be promised after it.</summary>
    /// <param name="pushId">The push ID.</param>
    /// <exception cref="InvalidOperationException">No control stream is open, or it took no write.</exception>
    public void Goaway(ulong pushId) => WriteControl(H3Wire.Frame(H3.Goaway, H3Wire.Varint(pushId)));

    /// <summary>(M4 step 8b) The CANCEL_PUSH frames on the server's control stream so far (RFC9114-7.2.3-3): the push IDs
    /// whose promises the server will not keep, in the order sent.</summary>
    /// <returns>The push IDs.</returns>
    /// <exception cref="InvalidOperationException">No control stream came from the server.</exception>
    public List<ulong> ServerCancels() =>
        [.. ServerControl().Events.Where(e => e.Event == H3.EventFrame && e.Type == H3.CancelPush).Select(e => e.Value)];

    /// <summary>(M4 step 8b) The code the server reset one of its streams with (a push stream's: what it ended a push
    /// with), or null while it did not.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The code, or null.</returns>
    public ulong? ResetOf(ulong stream) =>
        Quic.Connection.Events.FirstOrDefault(e => e.Kind == QuicApi.EventStreamReset && e.A == stream)?.B;

    /// <summary>(M4 step 8) The promises that came whole on a request stream so far (RFC 9114 4.6, 7.2.5): each
    /// PUSH_PROMISE's push ID and its promised request, decoded, in the order they came. A promise is read only once its
    /// frame ended (the reader's END): its section gathered from every payload span first - a large one comes across
    /// many packets, and half a section decoded would be QPACK's decompression failure - so a test may poll this while
    /// the frames arrive.</summary>
    /// <param name="stream">The request stream.</param>
    /// <returns>The promises.</returns>
    /// <exception cref="InvalidOperationException">A promised request's whole section did not decode.</exception>
    public List<(ulong PushId, IReadOnlyList<HpackField> Request)> Promises(ulong stream)
    {
        (byte[] data, _) = Quic.Connection.Delivered(stream);
        using var reader = new H3Reader(H3.ReadRequest | H3.FromServer);
        List<(ulong, IReadOnlyList<HpackField>)> promises = [];
        ulong current = ulong.MaxValue, pushId = 0;
        List<byte> section = [];
        foreach (H3Seen e in reader.Feed(data).Events)
        {
            if (e.Event == H3.EventFrame)
            {
                current = e.Type;
                pushId = e.Id;
                section.Clear();
            }
            else if (e.Event == H3.EventPayload && current == H3.PushPromise)
            {
                section.AddRange(Convert.FromHexString(e.Data));
            }
            else if (e.Event == H3.EventEnd && current == H3.PushPromise)
            {
                promises.Add((pushId, Decode(stream, [.. section])));
            }
        }

        return promises;
    }

    /// <summary>(M4 step 8) The push streams that came (RFC 9114 4.6, 6.2.2): the server's unidirectional streams of type
    /// 0x01 whose push ID has come, by push ID.</summary>
    /// <returns>The push streams' IDs by push ID.</returns>
    public Dictionary<ulong, ulong> PushStreams()
    {
        Dictionary<ulong, ulong> streams = [];
        foreach ((ulong id, byte[] octets) in ServerStreams())
        {
            if (octets.Length == 0 || octets[0] != H3.PushStream)
            {
                continue;
            }

            using var reader = new H3Reader(H3.ReadUni | H3.FromServer);
            H3Seen? header = reader.Feed(octets).Events.FirstOrDefault(e => e.Event == H3.EventStream);
            if (header is not null)
            {
                streams[header.Id] = id;
            }
        }

        return streams;
    }

    /// <summary>(M4 step 8) A pushed answer: what came on a promise's push stream after its header, read as a request
    /// stream's answer is (<see cref="H3Answer"/>), or null before the stream came.</summary>
    /// <param name="pushId">The promise's push ID.</param>
    /// <returns>The answer, or null.</returns>
    /// <exception cref="InvalidOperationException">A section did not decode.</exception>
    public H3Answer? PushAnswer(ulong pushId)
    {
        if (!PushStreams().TryGetValue(pushId, out ulong stream))
        {
            return null;
        }

        (byte[] data, bool fin) = Quic.Connection.Delivered(stream);
        using var reader = new H3Reader(H3.ReadUni | H3.FromServer);
        return Read(stream, reader.Feed(data), fin);
    }

    /// <summary>(M4 step 8) Pumps until a promise's pushed answer is over - its push stream's FIN or reset came - or the
    /// connection ended, then reads it.</summary>
    /// <param name="pushId">The promise's push ID.</param>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="TimeoutException">Neither came in time.</exception>
    /// <exception cref="InvalidOperationException">A section did not decode, or the connection ended without the
    /// stream.</exception>
    public H3Answer AwaitPush(ulong pushId, int timeoutMs = 5000)
    {
        Quic.Pump(() => Closed is not null || PushStreams().TryGetValue(pushId, out ulong s) && Answered(s), timeoutMs,
            $"the pushed answer of push {pushId}");
        return PushAnswer(pushId) ?? throw new InvalidOperationException($"no push stream for push {pushId}");
    }

    /// <summary>One section of the server's, decoded.</summary>
    /// <param name="stream">Its stream.</param>
    /// <param name="section">The section.</param>
    /// <returns>Its fields.</returns>
    /// <exception cref="InvalidOperationException">It did not decode.</exception>
    private IReadOnlyList<HpackField> Decode(ulong stream, byte[] section)
    {
        HpackDecoded decoded = decoder.Decode(stream, section);
        return decoded.Result == 0 ? decoded.Fields : throw new InvalidOperationException($"the server's section on stream {stream}: {decoded.Result}");
    }

    /// <summary>The server's unidirectional streams as they came (3 mod 4): each one's octets.</summary>
    /// <returns>The streams by ID.</returns>
    public Dictionary<ulong, byte[]> ServerStreams() =>
        Quic.Connection.Events.Where(e => e.Kind == QuicApi.EventStream && (e.A & 3) == 3).Select(e => e.A).Distinct()
            .ToDictionary(id => id, id => Quic.Connection.Delivered(id).Data);

    /// <summary>The server's control stream read with the library's reader (the client's side): its events.</summary>
    /// <returns>The events (its type first), and the reader's error (0: none).</returns>
    /// <exception cref="InvalidOperationException">No control stream came.</exception>
    public H3Outcome ServerControl()
    {
        foreach ((ulong id, byte[] octets) in ServerStreams())
        {
            if (octets.Length > 0 && octets[0] == H3.ControlStream)
            {
                using var reader = new H3Reader(H3.ReadUni | H3.FromServer);
                return reader.Feed(octets);
            }
        }

        throw new InvalidOperationException("no control stream from the server");
    }

    /// <summary>The server's SETTINGS as the reader reports them (the settings this side knows).</summary>
    /// <returns>The identifiers and values.</returns>
    /// <exception cref="InvalidOperationException">No control stream came.</exception>
    public Dictionary<ulong, ulong> ServerSettings() =>
        ServerControl().Events.Where(e => e.Event == H3.EventSetting).ToDictionary(e => e.Id, e => e.Value);

    /// <summary>Pumps until the server's control stream brought its whole SETTINGS frame (or the connection ended).</summary>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <exception cref="TimeoutException">It did not come in time.</exception>
    public void AwaitSettings(int timeoutMs = 5000) =>
        Quic.Pump(() => Closed is not null || ServerStreams().Values.Any(o => o.Length > 0 && o[0] == H3.ControlStream
            && ServerControl().Events.Any(e => e.Event == H3.EventEnd)), timeoutMs, "the server's SETTINGS");

    /// <summary>Pumps until the connection ends, and returns its CLOSED event (a connection error's code in A).</summary>
    /// <param name="timeoutMs">How long it may take.</param>
    /// <returns>The event.</returns>
    /// <exception cref="TimeoutException">It did not end in time.</exception>
    public QuicSeen AwaitClose(int timeoutMs = 5000)
    {
        Quic.Pump(() => Closed is not null, timeoutMs, "the connection's close");
        return Closed!;
    }

    /// <summary>Whether <see cref="Dispose"/> leaves the connection open on the server (a client gone without a word)
    /// instead of closing it first - for a test that needs the server to find its connection's client silent.</summary>
    public bool LeaveOpen { get; set; }

    /// <summary>Frees the connection and its world, and the QPACK state - a connection still open closed first, as a client
    /// that is done closes it (CONNECTION_CLOSE with H3_NO_ERROR, the code of a graceful end: RFC9114-5.2-11#2), unless
    /// <see cref="LeaveOpen"/>.</summary>
    /// <remarks>Left open, the connection held each test's stop for its whole grace (5 s): a stopping server keeps an
    /// HTTP/3 connection until its GOAWAY is acknowledged (h3.asm's ha_h3_busy: the client must know which requests were
    /// taken), and a client gone acknowledges nothing - the cost, measured on 2026-12-08, of most of this class's tests
    /// (234 s a backend for 91). A socket that refuses the close's datagram changes nothing the test judges: the server's
    /// idle timeout or its stop's grace ends the connection then.</remarks>
    public void Dispose()
    {
        if (!LeaveOpen && Quic.Connected && Quic.Closed is null && Quic.Connection.State < QuicApi.StateClosing)
        {
            _ = Quic.Connection.Close(H3Codes.NoError, application: true);
            try
            {
                Quic.Flush();
            }
            catch (System.Net.Sockets.SocketException)
            {
                // the close goes nowhere: the server ends the connection by its own timers (the remarks)
            }
        }

        Quic.Dispose();
        ownWorld?.Dispose();
        encoder.Dispose();
        decoder.Dispose();
    }
}
