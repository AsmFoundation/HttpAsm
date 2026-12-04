using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// A TLS 1.2 server written for the tests, apart from the engine (M3 step 9c): RFC 5246 with RFC 7627's extended master
/// secret, RFC 8422's ECDHE, RFC 5077's tickets and the AEAD suites of RFC 5288, 5289 and 7905 in C# over .NET's
/// primitives - the PRF (<see cref="Tls12PrfTests.ModelPrf"/>), the key block, the records
/// (<see cref="Tls12RecordTests.ModelSeal"/> and its opening twin here), the ECDHE share (<see cref="TlsShare"/>), the
/// ServerKeyExchange signed by .NET's RSA and ECDsa (EdDSA by the library: <see cref="TlsTestClient.ClientSigner"/>). It
/// reads the engine's ClientHello (every field and extension kept for the test to judge), answers with a flight the test
/// shapes field by field - the ServerHello's version, random (RFC 9846 4.2.3's sentinels among what it may end with),
/// session id, suite, compression and extensions; the Certificate; a CertificateStatus; the ServerKeyExchange's curve
/// type, group, point, scheme and signature; a CertificateRequest; ServerHelloDone - each message editable or dropped
/// before it goes and the flight cut into records of any size; then reads the client's flight (its Certificate,
/// ClientKeyExchange and CertificateVerify, verified by .NET; its ChangeCipherSpec and Finished, verified) and ends the
/// handshake (a NewSessionTicket, ChangeCipherSpec, Finished) or resumes one in an abbreviated handshake. What the
/// engine's TLS 1.2 client does is checked by something that is not the engine.
/// </summary>
internal sealed class Tls12TestServer : IDisposable
{
    /// <summary>Makes a server that signs with a credential's key under the scheme its kind signs with in TLS 1.3's
    /// terms (<see cref="TlsTestClient.ClientSigner"/>: ECDSA under its curve's hash, RSASSA-PSS rsae or pss, EdDSA) -
    /// each a meaning TLS 1.2 gives the same code.</summary>
    /// <param name="kind">The credential's kind (<see cref="Tls12ServerTests.Credential"/>'s).</param>
    public Tls12TestServer(string kind = "p256")
    {
        TlsInteropTests.Credential c = Tls12ServerTests.Credential(kind);
        Chain = [c.Certificate];
        Signer = TlsTestClient.ClientSigner(kind, c.Key);
        Suite = kind.StartsWith("rsa", StringComparison.Ordinal) ? (ushort)0xC02F : (ushort)0xC02B;
    }

    // ---- the ServerHello

    /// <summary>server_version (0x0303: TLS 1.2).</summary>
    public ushort Version { get; set; } = 0x0303;

    /// <summary>The server random (32 octets; the test may end it with a sentinel).</summary>
    public byte[] Random { get; set; } = RandomNumberGenerator.GetBytes(32);

    /// <summary>The session id the ServerHello carries; null: empty in a full handshake, the client's echoed in an
    /// abbreviated one (RFC 5077 3.4).</summary>
    public byte[]? SessionId { get; set; }

    /// <summary>The suite chosen.</summary>
    public ushort Suite { get; set; }

    /// <summary>The compression method chosen.</summary>
    public byte Compression { get; set; }

    /// <summary>Whether the ServerHello carries extended_master_secret (empty: RFC 7627 5.1); the master secret is then
    /// the extended one when the client offered it too.</summary>
    public bool ExtendedMasterSecret { get; set; } = true;

    /// <summary>renegotiation_info's extension_data (RFC 5746 3.4: [0], naming no connection); null: left out.</summary>
    public byte[]? RenegotiationInfo { get; set; } = [0];

    /// <summary>ec_point_formats' extension_data (RFC 8422 5.2: a list holding uncompressed); null: left out.</summary>
    public byte[]? PointFormats { get; set; } = [1, 0];

    /// <summary>Whether session_ticket (empty: RFC 5077 3.2) goes - a NewSessionTicket then follows.</summary>
    public bool SessionTicket { get; set; }

    /// <summary>Whether status_request (empty: RFC 6066 8) goes - a CertificateStatus may then follow.</summary>
    public bool StatusRequest { get; set; }

    /// <summary>signed_certificate_timestamp's data (RFC 6962 3.3.1: the SCT list); null: left out.</summary>
    public byte[]? Scts { get; set; }

    /// <summary>The protocol chosen (RFC 7301); null: no application_layer_protocol_negotiation.</summary>
    public string? Alpn { get; set; }

    /// <summary>record_size_limit's value (RFC 8449); null: left out.</summary>
    public ushort? RecordSizeLimit { get; set; }

    /// <summary>Whether an empty server_name goes (RFC 6066 3: the name was used).</summary>
    public bool ServerNameAck { get; set; }

    /// <summary>Whether the ServerHello ends at its compression method: no extensions block at all.</summary>
    public bool NoExtensions { get; set; }

    /// <summary>Extension types left out whatever the switches say.</summary>
    public HashSet<ushort> Omit { get; } = [];

    /// <summary>Extensions added after the standard ones (type, data).</summary>
    public List<(ushort Type, byte[] Data)> Extra { get; } = [];

    // ---- the rest of the flight

    /// <summary>The certificates the Certificate lists (DER, the leaf first).</summary>
    public IReadOnlyList<byte[]> Chain { get; set; }

    /// <summary>The OCSP response a CertificateStatus carries; null: no CertificateStatus.</summary>
    public byte[]? Staple { get; set; }

    /// <summary>The CertificateStatus' status_type (1: ocsp).</summary>
    public byte StatusType { get; set; } = 1;

    /// <summary>The ServerKeyExchange's group (our share is made in it).</summary>
    public ushort Group { get; set; } = TlsEngine.X25519;

    /// <summary>The group the ServerKeyExchange names, when another than <see cref="Group"/>'s (a group the client never
    /// offered, one that is no ECDHE group, one whose points have another length); null: <see cref="Group"/>.</summary>
    public ushort? NamedGroup { get; set; }

    /// <summary>ECParameters' curve_type (3: named_curve).</summary>
    public byte CurveType { get; set; } = 3;

    /// <summary>Edits the server's point before it goes and is signed (a wrong length, a point off the curve).</summary>
    public Func<byte[], byte[]>? EditPoint { get; set; }

    /// <summary>The ServerKeyExchange's scheme and signer (what was signed in, the signature out).</summary>
    public (ushort Scheme, Func<byte[], byte[]> Sign) Signer { get; set; }

    /// <summary>When set, the ServerKeyExchange's signature has a bit flipped after it was made.</summary>
    public bool BreakSignature { get; set; }

    /// <summary>A CertificateRequest's certificate_types, supported_signature_algorithms and certificate_authorities'
    /// octets (RFC 5246 7.4.4); null: none asked for.</summary>
    public (byte[] Types, ushort[] Schemes, byte[] Authorities)? Request { get; set; }

    /// <summary>Edits a message of ours (its whole octets, header included) before it goes and joins the transcript;
    /// null from it drops the message. The test's way to break one, reorder two, or add another.</summary>
    public Func<byte[], byte[]?>? Edit { get; set; }

    /// <summary>The most octets of handshake messages a record carries (2^14: the flight packed; smaller cuts
    /// messages across records).</summary>
    public int RecordSize { get; set; } = 16384;

    /// <summary>The ticket a NewSessionTicket carries (RFC 5077 3.3); it goes when <see cref="SessionTicket"/> does.</summary>
    public byte[] Ticket { get; set; } = RandomNumberGenerator.GetBytes(96);

    /// <summary>When set, no NewSessionTicket goes even when the ServerHello announced one (3.3's MUST broken). And
    /// <see cref="Omit"/> holding session_ticket (35) with <see cref="SessionTicket"/> set sends one unannounced.</summary>
    public bool OmitTicketMessage { get; set; }

    /// <summary>A handshake type after whose message the flight's record is closed and a plaintext ChangeCipherSpec
    /// record goes (one out of its place); null: none.</summary>
    public byte? ChangeCipherSpecAfter { get; set; }

    /// <summary>The NewSessionTicket's ticket_lifetime_hint (seconds; 0: unspecified).</summary>
    public uint TicketLifetime { get; set; } = 7200;

    /// <summary>When set, our Finished's verify_data has a bit flipped (in its <see cref="WrongOctet"/>).</summary>
    public bool WrongFinished { get; set; }

    /// <summary>Which of our Finished's 12 verify_data octets <see cref="WrongFinished"/> flips a bit of (0: the first;
    /// 11, the last, catches a client comparing fewer than all 12).</summary>
    public int WrongOctet { get; set; }

    /// <summary>Records sealed between our ChangeCipherSpec and our Finished (content type, content), in order, none of
    /// them in the transcript: a HelloRequest inside the handshake, data before it ends, an alert.</summary>
    public List<(byte Type, byte[] Content)> BeforeFinished { get; } = [];

    // ---- what the client sent

    /// <summary>The ClientHello's record's legacy_record_version, and every later record's, in order.</summary>
    public List<int> RecordVersions { get; } = [];

    /// <summary>The ClientHello's legacy_version.</summary>
    public ushort ClientVersion { get; private set; }

    /// <summary>The client random.</summary>
    public byte[] ClientRandom { get; private set; } = [];

    /// <summary>The ClientHello's legacy_session_id.</summary>
    public byte[] ClientSessionId { get; private set; } = [];

    /// <summary>The ClientHello's cipher_suites, in order.</summary>
    public List<ushort> ClientSuites { get; } = [];

    /// <summary>The ClientHello's compression methods.</summary>
    public byte[] ClientCompression { get; private set; } = [];

    /// <summary>The ClientHello's extensions, in order.</summary>
    public List<(ushort Type, byte[] Data)> ClientExtensions { get; } = [];

    /// <summary>The client's Certificate's list (null: no Certificate came).</summary>
    public List<byte[]>? ClientChain { get; private set; }

    /// <summary>The client's ECDHE point (its ClientKeyExchange).</summary>
    public byte[]? ClientPoint { get; private set; }

    /// <summary>The pre-master secret our share and the client's point made (empty before its ClientKeyExchange): the
    /// secret a white-box test looks for in the client's memory, where it must no longer be once the master secret is
    /// made.</summary>
    public byte[] PreMaster { get; private set; } = [];

    /// <summary>The client's CertificateVerify: its scheme, signature and whether it verified (TLS 1.2's meaning,
    /// over every message before it, under the client's leaf key).</summary>
    public (ushort Scheme, byte[] Signature, bool Verified)? ClientVerify { get; private set; }

    /// <summary>Whether the client's ChangeCipherSpec came.</summary>
    public int ChangeCipherSpecs { get; private set; }

    /// <summary>Whether the client's Finished verified.</summary>
    public bool ClientFinished { get; private set; }

    /// <summary>Whether a client Finished came that did not verify.</summary>
    public bool ClientFinishedWrong { get; private set; }

    /// <summary>The alerts the client sent (level, description).</summary>
    public List<(byte Level, byte Description)> Alerts { get; } = [];

    /// <summary>Application data the client sent, record by record.</summary>
    public List<byte[]> Data { get; } = [];

    /// <summary>The client's handshake messages, whole, in order.</summary>
    public List<byte[]> ClientMessages { get; } = [];

    /// <summary>The master secret, once made (from the client's ClientKeyExchange, or the resumed one).</summary>
    public byte[] Master { get; private set; } = [];

    /// <summary>The handshake messages so far, whole, both sides' in order: the transcript (HelloRequest never in it).</summary>
    private readonly List<byte[]> messages = [];

    /// <summary>Our ECDHE share (made for the ServerKeyExchange).</summary>
    private TlsShare? share;

    /// <summary>The record keys: (key, iv, sequence) for reading the client and writing ours.</summary>
    private (byte[] Key, byte[] Iv, ulong Sequence) read, write;

    /// <summary>Whether the client's records are protected (after its ChangeCipherSpec) and ours (after ours).</summary>
    private bool reading, writing;

    /// <summary>A handshake message the client cut across records, gathered so far.</summary>
    private readonly List<byte> partial = [];

    /// <summary>The PRF's hash's name, by the suite: SHA-384 for the AES-256-GCM pair (RFC 5289), SHA-256 otherwise.</summary>
    private string Prf => Suite is 0xC02C or 0xC030 ? "SHA-384" : "SHA-256";

    /// <summary>Whether the suite's AEAD is AES-GCM (an explicit nonce in each record).</summary>
    private bool Gcm => Suite is not (0xCCA9 or 0xCCA8);

    /// <summary>
    /// Takes what the client sent: its records one by one - plaintext until its ChangeCipherSpec, then opened under its
    /// key - their handshake messages read (gathered across records), alerts and application data kept. A record or
    /// message this server cannot read ends it with an exception: the test sees what the engine sent wrong.
    /// </summary>
    /// <param name="octets">The client's output.</param>
    /// <exception cref="InvalidDataException">A record or message this server cannot read.</exception>
    public void Take(ReadOnlySpan<byte> octets)
    {
        int at = 0;
        while (at < octets.Length)
        {
            if (octets.Length - at < 5)
            {
                throw new InvalidDataException("a record cut short");
            }

            int length = octets[at + 3] << 8 | octets[at + 4];
            byte[] record = octets.Slice(at, 5 + length).ToArray();
            at += 5 + length;
            RecordVersions.Add(record[1] << 8 | record[2]);
            byte type = record[0];
            byte[] content = reading && type != 20 ? Open(record) : record[5..];
            switch (type)
            {
                case 20:
                    if (content is not [1])
                    {
                        throw new InvalidDataException("a ChangeCipherSpec not of the one octet 1");
                    }

                    ChangeCipherSpecs++;
                    reading = true;
                    break;
                case 21:
                    Alerts.Add((content[0], content[1]));
                    break;
                case 22:
                    partial.AddRange(content);
                    while (partial.Count >= 4)
                    {
                        int body = partial[1] << 16 | partial[2] << 8 | partial[3];
                        if (partial.Count < 4 + body)
                        {
                            break;
                        }

                        byte[] message = [.. partial.GetRange(0, 4 + body)];
                        partial.RemoveRange(0, 4 + body);
                        Read(message);
                    }

                    break;
                case 23:
                    Data.Add(content);
                    break;
                default:
                    throw new InvalidDataException($"a record of type {type}");
            }
        }
    }

    /// <summary>Reads one of the client's handshake messages.</summary>
    /// <param name="message">The message, whole.</param>
    /// <exception cref="InvalidDataException">A message this server does not take.</exception>
    private void Read(byte[] message)
    {
        ClientMessages.Add(message);
        byte[] body = message[4..];
        switch (message[0])
        {
            case 1:
                messages.Add(message);
                ClientHello(body);
                break;
            case 11:
                {
                    messages.Add(message);
                    var chain = new List<byte[]>();
                    int listLength = body[0] << 16 | body[1] << 8 | body[2];
                    for (int i = 3; i < 3 + listLength;)
                    {
                        int n = body[i] << 16 | body[i + 1] << 8 | body[i + 2];
                        chain.Add(body[(i + 3)..(i + 3 + n)]);
                        i += 3 + n;
                    }

                    ClientChain = chain;
                    break;
                }

            case 16:
                {
                    messages.Add(message);
                    ClientPoint = body[1..(1 + body[0])];
                    byte[] preMaster = share?.Secret(ClientPoint) ?? throw new InvalidDataException("the client's point does not exchange");
                    PreMaster = preMaster;
                    bool ems = ExtendedMasterSecret && ClientExtensions.Any(x => x.Type == 23);
                    Master = ems
                        ? Tls12PrfTests.ModelPrf(Prf, preMaster, [.. "extended master secret"u8.ToArray(), .. TranscriptHash()], 48)
                        : Tls12PrfTests.ModelPrf(Prf, preMaster, [.. "master secret"u8.ToArray(), .. ClientRandom, .. Random], 48);
                    MakeKeys();
                    break;
                }

            case 15:
                {
                    // over every message before it (RFC 5246 7.4.8), under the client's leaf key
                    ushort scheme = (ushort)(body[0] << 8 | body[1]);
                    byte[] signature = body[4..(4 + (body[2] << 8 | body[3]))];
                    bool verified = ClientChain is [byte[] leaf, ..] && Tls12TestClient.VerifyWith(leaf, scheme, [.. messages.SelectMany(m => m)], signature);
                    ClientVerify = (scheme, signature, verified);
                    messages.Add(message);
                    break;
                }

            case 20:
                {
                    byte[] expected = Tls12PrfTests.ModelPrf(Prf, Master, [.. "client finished"u8.ToArray(), .. TranscriptHash()], 12);
                    ClientFinished = body.AsSpan().SequenceEqual(expected);
                    ClientFinishedWrong = !ClientFinished;
                    messages.Add(message);
                    break;
                }

            default:
                throw new InvalidDataException($"a handshake message of type {message[0]}");
        }
    }

    /// <summary>Reads the ClientHello's fields and extensions.</summary>
    /// <param name="body">Its body.</param>
    private void ClientHello(byte[] body)
    {
        ClientVersion = (ushort)(body[0] << 8 | body[1]);
        ClientRandom = body[2..34];
        ClientSessionId = body[35..(35 + body[34])];
        int at = 35 + body[34];
        int suites = body[at] << 8 | body[at + 1];
        for (int i = 0; i < suites; i += 2)
        {
            ClientSuites.Add((ushort)(body[at + 2 + i] << 8 | body[at + 3 + i]));
        }

        at += 2 + suites;
        ClientCompression = body[(at + 1)..(at + 1 + body[at])];
        at += 1 + body[at];
        int end = at + 2 + (body[at] << 8 | body[at + 1]);
        for (at += 2; at < end;)
        {
            ushort type = (ushort)(body[at] << 8 | body[at + 1]);
            int n = body[at + 2] << 8 | body[at + 3];
            ClientExtensions.Add((type, body[(at + 4)..(at + 4 + n)]));
            at += 4 + n;
        }
    }

    /// <summary>An extension of the ClientHello's, or null when it was not there.</summary>
    /// <param name="type">Its type.</param>
    /// <returns>Its data.</returns>
    public byte[]? ClientExtension(ushort type) => ClientExtensions.Where(x => x.Type == type).Select(x => x.Data).FirstOrDefault();

    /// <summary>The ServerHello as the switches shape it.</summary>
    /// <param name="sessionId">Its session id.</param>
    /// <returns>The message.</returns>
    private byte[] ServerHello(byte[] sessionId)
    {
        var e = new List<(ushort, byte[])>();
        void Add(ushort type, byte[] data)
        {
            if (!Omit.Contains(type))
            {
                e.Add((type, data));
            }
        }

        if (RenegotiationInfo is { } renegotiation)
        {
            Add(0xFF01, renegotiation);
        }

        if (ExtendedMasterSecret)
        {
            Add(23, []);
        }

        if (PointFormats is { } formats)
        {
            Add(11, formats);
        }

        if (ServerNameAck)
        {
            Add(0, []);
        }

        if (SessionTicket)
        {
            Add(35, []);
        }

        if (StatusRequest)
        {
            Add(5, []);
        }

        if (Scts is { } scts)
        {
            Add(18, scts);
        }

        if (Alpn is { } protocol)
        {
            Add(16, TlsTestClient.V16(TlsTestClient.V8(System.Text.Encoding.ASCII.GetBytes(protocol))));
        }

        if (RecordSizeLimit is { } limit)
        {
            Add(28, TlsTestClient.U16(limit));
        }

        foreach ((ushort type, byte[] data) in Extra)
        {
            e.Add((type, data));
        }

        byte[] body = [.. TlsTestClient.U16(Version), .. Random, .. TlsTestClient.V8(sessionId), .. TlsTestClient.U16(Suite), Compression];
        if (!NoExtensions)
        {
            body = [.. body, .. TlsTestClient.V16([.. e.SelectMany(x => (byte[])[.. TlsTestClient.U16(x.Item1), .. TlsTestClient.V16(x.Item2)])])];
        }

        return TlsTestClient.Message(2, body);
    }

    /// <summary>
    /// Our flight for a full handshake (RFC 5246 7.3's Figure 1): ServerHello, Certificate, a CertificateStatus when
    /// <see cref="Staple"/> is set, the ServerKeyExchange (a new share in <see cref="Group"/>, its parameters signed
    /// over both randoms), a CertificateRequest when <see cref="Request"/> is set, ServerHelloDone - each through
    /// <see cref="Edit"/>, packed into plaintext records of <see cref="RecordSize"/> octets.
    /// </summary>
    /// <returns>The records.</returns>
    public byte[] Flight()
    {
        byte[] list = [.. Chain.SelectMany(c => (byte[])[.. TlsTestClient.U24(c.Length), .. c])];
        var flight = new List<byte[]>
        {
            ServerHello(SessionId ?? []),
            TlsTestClient.Message(11, [.. TlsTestClient.U24(list.Length), .. list]),
        };
        if (Staple is { } staple)
        {
            flight.Add(TlsTestClient.Message(22, [StatusType, .. TlsTestClient.U24(staple.Length), .. staple]));
        }

        share?.Dispose();
        share = new TlsShare(Group);
        byte[] point = EditPoint?.Invoke(share.Public) ?? share.Public;
        byte[] parameters = [CurveType, .. TlsTestClient.U16(NamedGroup ?? Group), .. TlsTestClient.V8(point)];
        byte[] signature = Signer.Sign([.. ClientRandom, .. Random, .. parameters]);
        if (BreakSignature)
        {
            signature[^1] ^= 1;
        }

        flight.Add(TlsTestClient.Message(12, [.. parameters, .. TlsTestClient.U16(Signer.Scheme), .. TlsTestClient.V16(signature)]));
        if (Request is { } request)
        {
            flight.Add(TlsTestClient.Message(13, [.. TlsTestClient.V8(request.Types),
                .. TlsTestClient.V16([.. request.Schemes.SelectMany(TlsTestClient.U16)]), .. TlsTestClient.V16(request.Authorities)]));
        }

        flight.Add(TlsTestClient.Message(14, []));
        return Records(flight);
    }

    /// <summary>
    /// The end of a full handshake after the client's flight (RFC 5246 7.3): a NewSessionTicket when the ServerHello
    /// announced one (<see cref="SessionTicket"/>), our ChangeCipherSpec, our Finished sealed - over every message
    /// so far.
    /// </summary>
    /// <returns>The records.</returns>
    public byte[] Finish()
    {
        var octets = new List<byte>();
        if (SessionTicket && !OmitTicketMessage)
        {
            octets.AddRange(Records([TicketMessage()]));
        }

        octets.AddRange(ChangeCipherSpecAndFinished());
        return [.. octets];
    }

    /// <summary>
    /// An abbreviated handshake (RFC 5246 7.3's Figure 2; RFC 5077 3.4): the ServerHello echoing the client's session
    /// id (or <see cref="SessionId"/>), a NewSessionTicket when <see cref="SessionTicket"/> is set, our ChangeCipherSpec
    /// and Finished - the keys from the session's master secret and this handshake's randoms. The client's
    /// ChangeCipherSpec and Finished come next.
    /// </summary>
    /// <param name="master">The session's master secret.</param>
    /// <returns>The records.</returns>
    public byte[] Abbreviated(byte[] master)
    {
        var octets = new List<byte>();
        octets.AddRange(Records([ServerHello(SessionId ?? ClientSessionId)]));
        Master = master;
        MakeKeys();
        if (SessionTicket && !OmitTicketMessage)
        {
            octets.AddRange(Records([TicketMessage()]));
        }

        octets.AddRange(ChangeCipherSpecAndFinished());
        return [.. octets];
    }

    /// <summary>A NewSessionTicket of <see cref="TicketLifetime"/> and <see cref="Ticket"/>.</summary>
    /// <returns>The message.</returns>
    private byte[] TicketMessage() =>
        TlsTestClient.Message(4, [(byte)(TicketLifetime >> 24), (byte)(TicketLifetime >> 16), (byte)(TicketLifetime >> 8), (byte)TicketLifetime,
            .. TlsTestClient.V16(Ticket)]);

    /// <summary>Our ChangeCipherSpec (plaintext), the <see cref="BeforeFinished"/> records, and our Finished (sealed
    /// under our new key; <see cref="WrongFinished"/> flips a bit of it).</summary>
    /// <returns>The records.</returns>
    public byte[] ChangeCipherSpecAndFinished()
    {
        var octets = new List<byte>(TlsTestClient.Plain(20, [1]));
        writing = true;
        foreach ((byte type, byte[] content) in BeforeFinished)
        {
            octets.AddRange(Seal(type, content));
        }

        byte[] verify = Tls12PrfTests.ModelPrf(Prf, Master, [.. "server finished"u8.ToArray(), .. TranscriptHash()], 12);
        if (WrongFinished)
        {
            verify[WrongOctet] ^= 1;
        }

        byte[]? finished = Own(TlsTestClient.Message(20, verify));
        if (finished is not null)
        {
            octets.AddRange(Seal(22, finished));
        }

        return [.. octets];
    }

    /// <summary>A message of ours as it goes: the test's edit (null: dropped), then into the transcript.</summary>
    /// <param name="message">The message, whole.</param>
    /// <returns>What goes, or null.</returns>
    private byte[]? Own(byte[] message)
    {
        byte[]? sent = Edit is null ? message : Edit(message);
        if (sent is not null)
        {
            messages.Add(sent);
        }

        return sent;
    }

    /// <summary>Messages of ours, each through <see cref="Own"/>, packed into records of <see cref="RecordSize"/>
    /// octets each (plaintext before our ChangeCipherSpec, sealed after); after a message of the type
    /// <see cref="ChangeCipherSpecAfter"/> names, the record is closed and a plaintext ChangeCipherSpec goes.</summary>
    /// <param name="flight">The messages.</param>
    /// <returns>The records.</returns>
    public byte[] Records(IEnumerable<byte[]> flight)
    {
        var octets = new List<byte>();
        var run = new List<byte>();
        void Pack()
        {
            byte[] all = [.. run];
            for (int at = 0; at < all.Length; at += RecordSize)
            {
                octets.AddRange(Seal(22, all[at..Math.Min(all.Length, at + RecordSize)]));
            }

            run.Clear();
        }

        foreach (byte[] message in flight)
        {
            byte[]? sent = Own(message);
            if (sent is null)
            {
                continue;
            }

            run.AddRange(sent);
            if (ChangeCipherSpecAfter is { } type && message[0] == type)
            {
                Pack();
                octets.AddRange(TlsTestClient.Plain(20, [1]));
            }
        }

        Pack();
        return [.. octets];
    }

    /// <summary>Both directions' keys from the master secret and the randoms (RFC 5246 6.3): the server writes with the
    /// server_write pair and reads with the client_write pair.</summary>
    private void MakeKeys()
    {
        int keyLength = Suite is 0xC02B or 0xC02F ? 16 : 32, ivLength = Gcm ? 4 : 12;
        byte[] block = Tls12PrfTests.ModelPrf(Prf, Master, [.. "key expansion"u8.ToArray(), .. Random, .. ClientRandom], 2 * (keyLength + ivLength));
        read = (block[..keyLength], block[(2 * keyLength)..(2 * keyLength + ivLength)], 0);
        write = (block[keyLength..(2 * keyLength)], block[(2 * keyLength + ivLength)..], 0);
    }

    /// <summary>A record of ours: plaintext before our ChangeCipherSpec, sealed after (the model's).</summary>
    /// <param name="type">The content type.</param>
    /// <param name="content">The content.</param>
    /// <returns>The record.</returns>
    public byte[] Seal(byte type, byte[] content) =>
        writing ? Tls12RecordTests.ModelSeal(Suite, write.Key, write.Iv, write.Sequence++, type, content) : TlsTestClient.Plain(type, content);

    /// <summary>Application data of ours, sealed.</summary>
    /// <param name="data">The data.</param>
    /// <returns>The record.</returns>
    public byte[] SealData(byte[] data) => Seal(23, data);

    /// <summary>An alert of ours (level, description), sealed once our keys are on.</summary>
    /// <param name="level">1 warning, 2 fatal.</param>
    /// <param name="description">The AlertDescription.</param>
    /// <returns>The record.</returns>
    public byte[] Alert(byte level, byte description) => Seal(21, [level, description]);

    /// <summary>A HelloRequest (RFC 5246 7.4.1.1: an empty body, never in the transcript), sealed once our keys are on.</summary>
    /// <param name="body">Its body (empty as the RFC has it; a test's octets to break it).</param>
    /// <returns>The record.</returns>
    public byte[] HelloRequest(byte[]? body = null) => Seal(22, TlsTestClient.Message(0, body ?? []));

    /// <summary>Opens one of the client's protected records (RFC 5246 6.2.3.3 in C#).</summary>
    /// <param name="record">The record.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="InvalidDataException">It does not open.</exception>
    private byte[] Open(byte[] record)
    {
        int explicitLength = Gcm ? 8 : 0;
        int plain = record.Length - 5 - explicitLength - 16;
        byte[] seq = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(seq, read.Sequence++);
        byte[] nonce = new byte[12];
        if (Gcm)
        {
            read.Iv.AsSpan(0, 4).CopyTo(nonce);
            record.AsSpan(5, 8).CopyTo(nonce.AsSpan(4));
        }
        else
        {
            for (int i = 0; i < 12; i++)
            {
                nonce[i] = (byte)(read.Iv[i] ^ (i < 4 ? 0 : seq[i - 4]));
            }
        }

        byte[] aad = [.. seq, record[0], record[1], record[2], (byte)(plain >> 8), (byte)plain];
        byte[] output = new byte[plain];
        try
        {
            if (Gcm)
            {
                using var g = new AesGcm(read.Key, 16);
                g.Decrypt(nonce, record.AsSpan(5 + explicitLength, plain), record.AsSpan(record.Length - 16), output, aad);
            }
            else
            {
                using var c = new ChaCha20Poly1305(read.Key);
                c.Decrypt(nonce, record.AsSpan(5, plain), record.AsSpan(record.Length - 16), output, aad);
            }
        }
        catch (CryptographicException e)
        {
            throw new InvalidDataException("a client record does not open", e);
        }

        return output;
    }

    /// <summary>The transcript's hash so far, under the suite's PRF hash.</summary>
    /// <returns>The hash.</returns>
    public byte[] TranscriptHash()
    {
        byte[] all = [.. messages.SelectMany(m => m)];
        return Prf == "SHA-384" ? SHA384.HashData(all) : SHA256.HashData(all);
    }

    /// <summary>
    /// A signer under TLS 1.2's meaning of a scheme (RFC 5246 7.4.1.4.1, RFC 9846 4.2.3) for a credential's key: ECDSA
    /// under the code's hash (its high octet: 4 SHA-256, 5 SHA-384, 6 SHA-512) whatever the key's curve, RSASSA-PKCS1-v1_5
    /// (0x0401, 0x0501, 0x0601) and RSASSA-PSS rsae (0x0804-0x0806) by .NET over an rsaEncryption key, EdDSA and pss
    /// as <see cref="TlsTestClient.ClientSigner"/> makes them.
    /// </summary>
    /// <param name="kind">The credential's kind.</param>
    /// <param name="scheme">The SignatureAndHashAlgorithm.</param>
    /// <returns>The scheme and its signer.</returns>
    /// <exception cref="ArgumentException">A scheme this helper does not make for the kind.</exception>
    public static (ushort Scheme, Func<byte[], byte[]> Sign) SignerFor(string kind, ushort scheme)
    {
        byte[] key = Tls12ServerTests.Credential(kind).Key;
        byte[] pkcs8 = key;
        if (key.Length > 0 && key[0] == (byte)'-')
        {
            string text = System.Text.Encoding.ASCII.GetString(key);
            PemFields pem = PemEncoding.Find(text);
            pkcs8 = Convert.FromBase64String(text[pem.Base64Data]);
        }

        HashAlgorithmName hash = (scheme >> 8) switch { 4 => HashAlgorithmName.SHA256, 5 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
        switch (scheme)
        {
            case 0x0403 or 0x0503 or 0x0603 when kind is "p256" or "p384" or "p521":
                {
                    ECDsa ec = ECDsa.Create();
                    ec.ImportPkcs8PrivateKey(pkcs8, out _);
                    return (scheme, content => ec.SignData(content, hash, DSASignatureFormat.Rfc3279DerSequence));
                }

            case 0x0401 or 0x0501 or 0x0601 when kind is "rsa2048" or "rsa":
                {
                    RSA rsa = RSA.Create();
                    rsa.ImportPkcs8PrivateKey(pkcs8, out _);
                    return (scheme, content => rsa.SignData(content, hash, RSASignaturePadding.Pkcs1));
                }

            case 0x0804 or 0x0805 or 0x0806 when kind is "rsa2048" or "rsa":
                {
                    RSA rsa = RSA.Create();
                    rsa.ImportPkcs8PrivateKey(pkcs8, out _);
                    HashAlgorithmName pss = scheme switch { 0x0804 => HashAlgorithmName.SHA256, 0x0805 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
                    return (scheme, content => rsa.SignData(content, pss, RSASignaturePadding.Pss));
                }

            default:
                {
                    (ushort made, Func<byte[], byte[]> sign) = TlsTestClient.ClientSigner(kind, key);
                    return made == scheme ? (made, sign) : throw new ArgumentException($"no signer for {kind} under {scheme:X4}", nameof(scheme));
                }
        }
    }

    /// <summary>
    /// (M3 step 9d) An RSASSA-PKCS1-v1_5 signer whose DigestInfo the test writes, for an RSA credential: the content's
    /// digest under the scheme's hash put after <paramref name="prefix"/> (a DigestInfo's octets up to the digest - its
    /// NULL parameters there or not, or any other encoding), padded as RFC 8017 9.2 pads it (00 01 FF..FF 00 T) and raised
    /// to the private exponent by <see cref="System.Numerics.BigInteger"/> - the raw operation .NET's RSA does not offer,
    /// so the encodings .NET never makes can be signed. Slow (no CRT) and not constant time: test keys only.
    /// </summary>
    /// <param name="kind">An RSA credential's kind ("rsa2048").</param>
    /// <param name="scheme">rsa_pkcs1_sha256, -384 or -512 (0x0401, 0x0501, 0x0601): the digest's hash.</param>
    /// <param name="prefix">The octets the digest follows.</param>
    /// <returns>The scheme and its signer.</returns>
    /// <exception cref="ArgumentException">The prefix and digest leave no room for RFC 8017's eight padding
    /// octets.</exception>
    public static (ushort Scheme, Func<byte[], byte[]> Sign) Pkcs1SignerWith(string kind, ushort scheme, byte[] prefix)
    {
        byte[] key = Tls12ServerTests.Credential(kind).Key;
        byte[] pkcs8 = key;
        if (key.Length > 0 && key[0] == (byte)'-')
        {
            string text = System.Text.Encoding.ASCII.GetString(key);
            PemFields pem = PemEncoding.Find(text);
            pkcs8 = Convert.FromBase64String(text[pem.Base64Data]);
        }

        using RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(pkcs8, out _);
        RSAParameters p = rsa.ExportParameters(includePrivateParameters: true);
        var n = new System.Numerics.BigInteger(p.Modulus, isUnsigned: true, isBigEndian: true);
        var d = new System.Numerics.BigInteger(p.D, isUnsigned: true, isBigEndian: true);
        int k = p.Modulus!.Length;
        Func<byte[], byte[]> digest = (scheme >> 8) switch { 4 => SHA256.HashData, 5 => SHA384.HashData, _ => SHA512.HashData };
        return (scheme, content =>
        {
            byte[] t = [.. prefix, .. digest(content)];
            if (t.Length + 11 > k)
            {
                throw new ArgumentException($"a DigestInfo of {t.Length} octets leaves no padding in {k}", nameof(prefix));
            }

            byte[] em = new byte[k];                // 00 01 FF..FF 00 T: the 00 before T stays as allocated
            em[1] = 1;
            em.AsSpan(2, k - t.Length - 3).Fill(0xFF);
            t.CopyTo(em, k - t.Length);
            byte[] s = System.Numerics.BigInteger.ModPow(new System.Numerics.BigInteger(em, isUnsigned: true, isBigEndian: true), d, n)
                .ToByteArray(isUnsigned: true, isBigEndian: true);
            byte[] signature = new byte[k];         // I2OSP: the leading zeros the integer drops put back
            s.CopyTo(signature, k - s.Length);
            return signature;
        });
    }

    /// <summary>Frees the share's key.</summary>
    public void Dispose() => share?.Dispose();
}
