using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// A TLS 1.2 client written for the tests, apart from the engine (M3 step 9b): RFC 5246 with RFC 7627's extended master
/// secret, RFC 8422's ECDHE and the AEAD suites of RFC 5288, 5289 and 7905 in C# over .NET's primitives - the PRF
/// (<see cref="Tls12PrfTests.ModelPrf"/>), the key block, the records (<see cref="Tls12RecordTests.ModelSeal"/> and its
/// opening twin here), the ECDHE shares (<see cref="TlsShare"/>: X25519 and X448 the library's proven primitives, the NIST
/// curves .NET's), the ServerKeyExchange's signature verified by .NET's RSA and ECDsa (EdDSA by the library). Its
/// ClientHello is the test's to shape (every field and extension, broken ones too); the server's flight is read and kept
/// for the test to judge (the ServerHello's version, random, session id, suite and extensions; the Certificate; a
/// CertificateStatus; the ServerKeyExchange; a CertificateRequest; ServerHelloDone; a NewSessionTicket; ChangeCipherSpec;
/// Finished, verified); its own flight (Certificate and CertificateVerify when asked, ClientKeyExchange,
/// ChangeCipherSpec, Finished) and an abbreviated handshake's (a session resumed by its id or its ticket) are built on
/// request, each message's octets editable before they go. What the engine's TLS 1.2 server says is checked by something
/// that is not the engine.
/// </summary>
internal sealed class Tls12TestClient : IDisposable
{
    /// <summary>The suites offered, in order (TLS_EMPTY_RENEGOTIATION_INFO_SCSV and TLS_FALLBACK_SCSV by their own
    /// switches).</summary>
    public ushort[] Suites { get; set; } = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8];

    /// <summary>supported_groups, in order (null: the extension left out).</summary>
    public ushort[]? Groups { get; set; } = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1];

    /// <summary>ec_point_formats' list (null: the extension left out; RFC 8422 5.1.2: uncompressed, 0, must be in it).</summary>
    public byte[]? PointFormats { get; set; } = [0];

    /// <summary>signature_algorithms, in order (null: left out).</summary>
    public ushort[]? SignatureAlgorithms { get; set; } =
        [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601];

    /// <summary>legacy_version (0x0303: TLS 1.2).</summary>
    public ushort LegacyVersion { get; set; } = 0x0303;

    /// <summary>supported_versions' list (null: the extension left out, as a TLS 1.2 client's hello).</summary>
    public ushort[]? Versions { get; set; }

    /// <summary>The session id offered (RFC 5246 7.4.1.2: a session to resume; empty: none).</summary>
    public byte[] SessionId { get; set; } = [];

    /// <summary>session_ticket's data (RFC 5077 3.2: empty to ask for a ticket, a ticket to resume; null: left out).</summary>
    public byte[]? SessionTicket { get; set; } = [];

    /// <summary>Whether extended_master_secret goes (RFC 7627 5.1).</summary>
    public bool ExtendedMasterSecret { get; set; } = true;

    /// <summary>renegotiation_info's renegotiated_connection (RFC 5746 3.4: empty in an initial hello; null: left
    /// out).</summary>
    public byte[]? RenegotiationInfo { get; set; } = [];

    /// <summary>Whether TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00FF) follows the suites (RFC 5746 3.3).</summary>
    public bool RenegotiationScsv { get; set; }

    /// <summary>Whether TLS_FALLBACK_SCSV (0x5600) follows the suites (RFC 7507 4: a fallback's retry).</summary>
    public bool FallbackScsv { get; set; }

    /// <summary>The compression methods (RFC 5246 7.4.1.2: null, 0, must be among them).</summary>
    public byte[] CompressionMethods { get; set; } = [0];

    /// <summary>server_name's host, or null for none.</summary>
    public string? ServerName { get; set; } = "localhost";

    /// <summary>ALPN's ProtocolNameList (each name as it goes), or null for none.</summary>
    public string[]? Alpn { get; set; }

    /// <summary>Whether status_request (ocsp, empty lists) goes (RFC 6066 8).</summary>
    public bool StatusRequest { get; set; }

    /// <summary>Whether signed_certificate_timestamp (empty) goes (RFC 6962 3.3.1).</summary>
    public bool Sct { get; set; }

    /// <summary>record_size_limit's value, or null for none (RFC 8449).</summary>
    public ushort? RecordSizeLimit { get; set; }

    /// <summary>Extension types left out of the ClientHello whatever the switches say.</summary>
    public HashSet<ushort> Omit { get; } = [];

    /// <summary>Extensions added after the standard ones (type, data).</summary>
    public List<(ushort Type, byte[] Data)> Extra { get; } = [];

    /// <summary>
    /// When set, the ClientHello's extensions go in the reverse of the order this client builds them in (M3 step 9d: RFC
    /// 5246 7.4.1.4 lets them "appear in any order"), <see cref="Extra"/>'s first. The transcript is the reversed hello's,
    /// so a server that reads them in any order completes the handshake with it.
    /// </summary>
    public bool ReverseExtensions { get; set; }

    /// <summary>The master secret of the session offered (by <see cref="SessionId"/> or <see cref="SessionTicket"/>), for
    /// an abbreviated handshake; null: a full one expected.</summary>
    public byte[]? ResumeMaster { get; set; }

    /// <summary>The certificates our Certificate carries when the server asks (DER, the leaf first); null or empty: an
    /// empty Certificate (RFC 5246 7.4.6: the client declines).</summary>
    public IReadOnlyList<byte[]>? ClientChain { get; set; }

    /// <summary>Our CertificateVerify's scheme and signer (what was signed in - every handshake message so far - the
    /// signature out): <see cref="TlsTestClient.ClientSigner"/> makes the pair for a key (TLS 1.3's codes; in TLS 1.2 they
    /// name a hash and a signature, RFC 9846 4.2.3).</summary>
    public (ushort Scheme, Func<byte[], byte[]> Sign)? ClientKey { get; set; }

    /// <summary>Edits a message of ours (its whole octets, header included) before it goes and joins the transcript: the
    /// test's way to break one.</summary>
    public Func<byte[], byte[]>? EditOwn { get; set; }

    /// <summary>When set, no Certificate goes even when the server asked (RFC 5246 7.4.6 requires one, if empty): the
    /// ClientKeyExchange comes where the server waits for it.</summary>
    public bool OmitCertificate { get; set; }

    /// <summary>When set, a Certificate goes even when the server did not ask (<see cref="ClientChain"/>, or empty): a
    /// message the server never asked for.</summary>
    public bool CertificateUnasked { get; set; }

    /// <summary>When set, no CertificateVerify follows a Certificate with certificates: the ChangeCipherSpec comes
    /// where the server waits for it.</summary>
    public bool OmitCertificateVerify { get; set; }

    /// <summary>When set, a CertificateVerify (by <see cref="ClientKey"/>) follows even an empty Certificate.</summary>
    public bool VerifyEmpty { get; set; }

    /// <summary>When set, the CertificateVerify goes before the ClientKeyExchange (7.3's Figure 1 has it after): over the
    /// messages so far, as a client that sent it there would sign it.</summary>
    public bool VerifyFirst { get; set; }

    /// <summary>When set, a record of application data (three octets), sealed under our new key, goes between our
    /// ChangeCipherSpec and our Finished: data before the handshake ends.</summary>
    public bool DataBeforeFinished { get; set; }

    /// <summary>Records sealed under our new key between our ChangeCipherSpec and our Finished (after
    /// <see cref="DataBeforeFinished"/>'s), each its outer type and plaintext - any type, any content (an empty
    /// handshake record, a type no TLS version defines), for the server's refusals of what comes there.</summary>
    public List<(byte Type, byte[] Content)> BeforeFinished { get; } = [];

    /// <summary>The client random.</summary>
    public byte[] ClientRandom { get; } = RandomNumberGenerator.GetBytes(32);

    /// <summary>The server's random, once its ServerHello came.</summary>
    public byte[] ServerRandom { get; private set; } = [];

    /// <summary>The ServerHello's version.</summary>
    public ushort ServerVersion { get; private set; }

    /// <summary>The ServerHello's session id.</summary>
    public byte[] ServerSessionId { get; private set; } = [];

    /// <summary>The suite the server chose.</summary>
    public ushort Suite { get; private set; }

    /// <summary>The ServerHello's compression method (M3 step 9d: RFC 9325 3.3 - null, 0, whatever the hello
    /// offered).</summary>
    public byte ServerCompression { get; private set; }

    /// <summary>The ServerHello's extensions, in order.</summary>
    public List<(ushort Type, byte[] Data)> ServerExtensions { get; } = [];

    /// <summary>The server's certificates, as its Certificate listed them.</summary>
    public List<byte[]> ServerChain { get; } = [];

    /// <summary>A CertificateStatus' OCSP response, when one came.</summary>
    public byte[]? Staple { get; private set; }

    /// <summary>The ServerKeyExchange's group, point, scheme and whether its signature verified.</summary>
    public (ushort Group, byte[] Point, ushort Scheme, bool Verified)? KeyExchange { get; private set; }

    /// <summary>A CertificateRequest's certificate_types and schemes, once one came.</summary>
    public (byte[] Types, ushort[] Schemes, byte[] Authorities)? Request { get; private set; }

    /// <summary>Whether ServerHelloDone came.</summary>
    public bool ServerDone { get; private set; }

    /// <summary>The NewSessionTickets' (lifetime hint, ticket), in order.</summary>
    public List<(uint Lifetime, byte[] Ticket)> Tickets { get; } = [];

    /// <summary>The server's ChangeCipherSpec records.</summary>
    public int ChangeCipherSpecs { get; private set; }

    /// <summary>Whether the server's Finished verified.</summary>
    public bool ServerFinished { get; private set; }

    /// <summary>Whether a server Finished came that did not verify.</summary>
    public bool ServerFinishedWrong { get; private set; }

    /// <summary>The alerts the server sent (level, description).</summary>
    public List<(byte Level, byte Description)> Alerts { get; } = [];

    /// <summary>Application data the server sent, record by record.</summary>
    public List<byte[]> Data { get; } = [];

    /// <summary>The server's handshake messages, whole, in order (for a test's own checks).</summary>
    public List<byte[]> ServerMessages { get; } = [];

    /// <summary>The master secret, once made (a full handshake's, or the resumed one).</summary>
    public byte[] Master { get; private set; } = [];

    /// <summary>Whether the handshake was abbreviated (the server resumed: its ChangeCipherSpec came before any
    /// Certificate).</summary>
    public bool Resumed { get; private set; }

    /// <summary>The handshake messages so far, whole (header and body), in order: the transcript (RFC 5246 7.4.9's
    /// handshake_messages; HelloRequest never in it).</summary>
    private readonly List<byte[]> messages = [];

    /// <summary>Our ECDHE share (made when the ServerKeyExchange named its group).</summary>
    private TlsShare? share;

    /// <summary>The record keys: (key, iv, sequence) for reading the server and writing ours.</summary>
    private (byte[] Key, byte[] Iv, ulong Sequence) read, write;

    /// <summary>Whether the server's records are protected (after its ChangeCipherSpec) and ours (after ours).</summary>
    private bool reading, writing;

    /// <summary>A handshake message the server cut across records, gathered so far.</summary>
    private readonly List<byte> partial = [];

    /// <summary>The PRF's hash's name, by the suite: SHA-384 for the AES-256-GCM pair (RFC 5289), SHA-256 otherwise.</summary>
    private string Prf => Suite is 0xC02C or 0xC030 ? "SHA-384" : "SHA-256";

    /// <summary>Whether the suite's AEAD is AES-GCM (an explicit nonce in each record).</summary>
    private bool Gcm => Suite is not (0xCCA9 or 0xCCA8);

    /// <summary>The ClientHello as a plaintext record (the message joins the transcript).</summary>
    /// <returns>The record.</returns>
    public byte[] Hello()
    {
        var e = new List<(ushort, byte[])>();
        void Add(ushort type, byte[] data)
        {
            if (!Omit.Contains(type))
            {
                e.Add((type, data));
            }
        }

        if (ServerName is { } name)
        {
            byte[] host = System.Text.Encoding.ASCII.GetBytes(name);
            Add(0, TlsTestClient.V16([0, .. TlsTestClient.V16(host)]));
        }

        if (StatusRequest)
        {
            Add(5, [1, 0, 0, 0, 0]);
        }

        if (Groups is { } groups)
        {
            Add(10, TlsTestClient.V16([.. groups.SelectMany(TlsTestClient.U16)]));
        }

        if (PointFormats is { } formats)
        {
            Add(11, TlsTestClient.V8(formats));
        }

        if (SignatureAlgorithms is { } schemes)
        {
            Add(13, TlsTestClient.V16([.. schemes.SelectMany(TlsTestClient.U16)]));
        }

        if (Alpn is { } protocols)
        {
            Add(16, TlsTestClient.V16([.. protocols.SelectMany(p => TlsTestClient.V8(System.Text.Encoding.ASCII.GetBytes(p)))]));
        }

        if (Sct)
        {
            Add(18, []);
        }

        if (ExtendedMasterSecret)
        {
            Add(23, []);
        }

        if (RecordSizeLimit is { } limit)
        {
            Add(28, TlsTestClient.U16(limit));
        }

        if (SessionTicket is { } ticket)
        {
            Add(35, ticket);
        }

        if (Versions is { } versions)
        {
            Add(43, TlsTestClient.V8([.. versions.SelectMany(TlsTestClient.U16)]));
        }

        if (RenegotiationInfo is { } renegotiated)
        {
            Add(0xFF01, TlsTestClient.V8(renegotiated));
        }

        foreach ((ushort type, byte[] data) in Extra)
        {
            e.Add((type, data));
        }

        if (ReverseExtensions)
        {
            e.Reverse();                            // (the order is the test's; the octets are the same)
        }

        ushort[] suites =[.. Suites, .. RenegotiationScsv ? new ushort[] { 0x00FF } : [], .. FallbackScsv ? new ushort[] { 0x5600 } : []];
        byte[] body = [.. TlsTestClient.U16(LegacyVersion), .. ClientRandom, .. TlsTestClient.V8(SessionId),
            .. TlsTestClient.V16([.. suites.SelectMany(TlsTestClient.U16)]), .. TlsTestClient.V8(CompressionMethods),
            .. TlsTestClient.V16([.. e.SelectMany(x => (byte[])[.. TlsTestClient.U16(x.Item1), .. TlsTestClient.V16(x.Item2)])])];
        return Plain(22, Own(TlsTestClient.Message(1, body)));
    }

    /// <summary>A message of ours as it goes: the test's edit, then into the transcript.</summary>
    /// <param name="message">The message, whole.</param>
    /// <returns>What goes.</returns>
    private byte[] Own(byte[] message)
    {
        byte[] sent = EditOwn?.Invoke(message) ?? message;
        messages.Add(sent);
        return sent;
    }

    /// <summary>
    /// Takes what the server sent: its records one by one - plaintext until its ChangeCipherSpec, then opened under its
    /// key - their handshake messages read (and gathered across records), alerts and application data kept. A message
    /// this client does not expect, or one that does not parse, ends it with an exception: the test sees what the engine
    /// sent wrong.
    /// </summary>
    /// <param name="octets">The server's output.</param>
    /// <exception cref="InvalidDataException">A record or message this client cannot read.</exception>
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
                    if (ResumeMaster is not null && Master.Length == 0)
                    {
                        // an abbreviated handshake: the session's master secret, this handshake's randoms (RFC 5246 F.1.4)
                        Master = ResumeMaster;
                        Resumed = true;
                        MakeKeys();
                    }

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

    /// <summary>Reads one of the server's handshake messages.</summary>
    /// <param name="message">The message, whole.</param>
    /// <exception cref="InvalidDataException">A message this client does not take.</exception>
    private void Read(byte[] message)
    {
        ServerMessages.Add(message);
        byte[] body = message[4..];
        switch (message[0])
        {
            case 2:
                messages.Add(message);
                ServerHello(body);
                break;
            case 11:
                messages.Add(message);
                int listLength = body[0] << 16 | body[1] << 8 | body[2];
                for (int i = 3; i < 3 + listLength;)
                {
                    int n = body[i] << 16 | body[i + 1] << 8 | body[i + 2];
                    ServerChain.Add(body[(i + 3)..(i + 3 + n)]);
                    i += 3 + n;
                }

                break;
            case 22:
                messages.Add(message);
                if (body[0] != 1)
                {
                    throw new InvalidDataException("a CertificateStatus not of type ocsp");
                }

                Staple = body[4..(4 + (body[1] << 16 | body[2] << 8 | body[3]))];
                break;
            case 12:
                messages.Add(message);
                ServerKeyExchange(body);
                break;
            case 13:
                messages.Add(message);
                byte[] types = body[1..(1 + body[0])];
                int s = 1 + body[0];
                int schemesLength = body[s] << 8 | body[s + 1];
                ushort[] schemes = [.. Enumerable.Range(0, schemesLength / 2).Select(i => (ushort)(body[s + 2 + 2 * i] << 8 | body[s + 3 + 2 * i]))];
                int c = s + 2 + schemesLength;
                Request = (types, schemes, body[(c + 2)..]);
                break;
            case 14:
                messages.Add(message);
                ServerDone = true;
                break;
            case 4:
                messages.Add(message);
                uint lifetime = (uint)(body[0] << 24 | body[1] << 16 | body[2] << 8 | body[3]);
                Tickets.Add((lifetime, body[6..(6 + (body[4] << 8 | body[5]))]));
                break;
            case 20:
                byte[] expected = Tls12PrfTests.ModelPrf(Prf, Master, [.. "server finished"u8.ToArray(), .. TranscriptHash()], 12);
                ServerFinished = body.AsSpan().SequenceEqual(expected);
                ServerFinishedWrong = !ServerFinished;
                messages.Add(message);
                break;
            default:
                throw new InvalidDataException($"a handshake message of type {message[0]}");
        }
    }

    /// <summary>Reads the ServerHello's fields and extensions.</summary>
    /// <param name="body">Its body.</param>
    private void ServerHello(byte[] body)
    {
        ServerVersion = (ushort)(body[0] << 8 | body[1]);
        ServerRandom = body[2..34];
        ServerSessionId = body[35..(35 + body[34])];
        int at = 35 + body[34];
        Suite = (ushort)(body[at] << 8 | body[at + 1]);
        ServerCompression = body[at + 2];
        at += 3;
        if (at < body.Length)
        {
            int end = at + 2 + (body[at] << 8 | body[at + 1]);
            for (at += 2; at < end;)
            {
                ushort type = (ushort)(body[at] << 8 | body[at + 1]);
                int n = body[at + 2] << 8 | body[at + 3];
                ServerExtensions.Add((type, body[(at + 4)..(at + 4 + n)]));
                at += 4 + n;
            }
        }
    }

    /// <summary>Reads the ServerKeyExchange (RFC 8422 5.4): named_curve's group and point, the signature over
    /// client_random || server_random || the parameters verified under the server's leaf key.</summary>
    /// <param name="body">Its body.</param>
    /// <exception cref="InvalidDataException">Not a named_curve's parameters.</exception>
    private void ServerKeyExchange(byte[] body)
    {
        if (body[0] != 3)
        {
            throw new InvalidDataException("a ServerKeyExchange not of a named_curve");
        }

        ushort group = (ushort)(body[1] << 8 | body[2]);
        byte[] point = body[4..(4 + body[3])];
        int at = 4 + body[3];
        ushort scheme = (ushort)(body[at] << 8 | body[at + 1]);
        byte[] signature = body[(at + 4)..(at + 4 + (body[at + 2] << 8 | body[at + 3]))];
        bool verified = Verify(scheme, [.. ClientRandom, .. ServerRandom, .. body[..at]], signature);
        KeyExchange = (group, point, scheme, verified);
    }

    /// <summary>
    /// Our flight after ServerHelloDone (RFC 5246 7.3): our Certificate when the server asked (<see cref="ClientChain"/>,
    /// or empty), ClientKeyExchange (our share in the ServerKeyExchange's group), the master secret (RFC 7627's over the
    /// session hash through ClientKeyExchange when both sent extended_master_secret, RFC 5246 8.1's otherwise), the
    /// keys, our CertificateVerify over every message so far when our Certificate carried certificates, ChangeCipherSpec
    /// and Finished - as records, the last sealed. <see cref="OmitCertificate"/>, <see cref="CertificateUnasked"/>,
    /// <see cref="OmitCertificateVerify"/>, <see cref="VerifyEmpty"/> and <see cref="VerifyFirst"/> break that order for
    /// the refusals' tests.
    /// </summary>
    /// <returns>The records.</returns>
    /// <exception cref="InvalidOperationException">No ServerKeyExchange came, or its group is none this client has.</exception>
    public byte[] Flight()
    {
        if (KeyExchange is not { } exchange)
        {
            throw new InvalidOperationException("no ServerKeyExchange");
        }

        var records = new List<byte>();
        bool certificate = (Request is not null && !OmitCertificate) || CertificateUnasked;
        IReadOnlyList<byte[]> chain = ClientChain ?? [];
        if (certificate)
        {
            byte[] list = [.. chain.SelectMany(c => (byte[])[.. TlsTestClient.U24(c.Length), .. c])];
            records.AddRange(Plain(22, Own(TlsTestClient.Message(11, [.. TlsTestClient.U24(list.Length), .. list]))));
        }

        // our CertificateVerify, where the switches put it: over every message of ours and the server's so far
        bool verify = certificate && (chain.Count > 0 || VerifyEmpty) && !OmitCertificateVerify && ClientKey is not null;
        void CertificateVerify()
        {
            (ushort scheme, Func<byte[], byte[]> sign) = ClientKey!.Value;
            byte[] signature = sign([.. messages.SelectMany(m => m)]);
            records.AddRange(Plain(22, Own(TlsTestClient.Message(15, [.. TlsTestClient.U16(scheme), .. TlsTestClient.V16(signature)]))));
        }

        if (verify && VerifyFirst)
        {
            CertificateVerify();
        }

        share?.Dispose();
        share = new TlsShare(exchange.Group);
        records.AddRange(Plain(22, Own(TlsTestClient.Message(16, TlsTestClient.V8(share.Public)))));
        byte[] preMaster = share.Secret(exchange.Point) ?? throw new InvalidOperationException("the server's point does not exchange");
        bool ems = ServerExtensions.Any(x => x.Type == 23) && ExtendedMasterSecret;
        Master = ems
            ? Tls12PrfTests.ModelPrf(Prf, preMaster, [.. "extended master secret"u8.ToArray(), .. TranscriptHash()], 48)
            : Tls12PrfTests.ModelPrf(Prf, preMaster, [.. "master secret"u8.ToArray(), .. ClientRandom, .. ServerRandom], 48);
        MakeKeys();
        if (verify && !VerifyFirst)
        {
            CertificateVerify();
        }

        records.AddRange(ChangeCipherSpecAndFinished());
        return [.. records];
    }

    /// <summary>Our ChangeCipherSpec and Finished: the abbreviated handshake's whole flight after the server's Finished
    /// (RFC 5246 7.3's figure 2), the full one's end.</summary>
    /// <returns>The records.</returns>
    public byte[] ChangeCipherSpecAndFinished()
    {
        byte[] ccs = Plain(20, [1]);
        writing = true;
        byte[] early = DataBeforeFinished ? SealData([1, 2, 3]) : [];
        // (sealed in order: each takes the next sequence number, as a peer's records would)
        byte[] before = [.. BeforeFinished.SelectMany(r => Seal(r.Type, r.Content))];
        byte[] verify = Tls12PrfTests.ModelPrf(Prf, Master, [.. "client finished"u8.ToArray(), .. TranscriptHash()], 12);
        return [.. ccs, .. early, .. before, .. Seal(22, Own(TlsTestClient.Message(20, verify)))];
    }

    /// <summary>Both directions' keys from the master secret and the randoms (RFC 5246 6.3).</summary>
    private void MakeKeys()
    {
        int keyLength = Suite is 0xC02B or 0xC02F ? 16 : 32, ivLength = Gcm ? 4 : 12;
        byte[] block = Tls12PrfTests.ModelPrf(Prf, Master, [.. "key expansion"u8.ToArray(), .. ServerRandom, .. ClientRandom], 2 * (keyLength + ivLength));
        write = (block[..keyLength], block[(2 * keyLength)..(2 * keyLength + ivLength)], 0);
        read = (block[keyLength..(2 * keyLength)], block[(2 * keyLength + ivLength)..], 0);
    }

    /// <summary>A record of ours: plaintext before our ChangeCipherSpec, sealed after (the model's).</summary>
    /// <param name="type">The content type.</param>
    /// <param name="content">The content.</param>
    /// <returns>The record.</returns>
    public byte[] Seal(byte type, byte[] content) =>
        writing ? Tls12RecordTests.ModelSeal(Suite, write.Key, write.Iv, write.Sequence++, type, content) : Plain(type, content);

    /// <summary>Application data of ours, sealed.</summary>
    /// <param name="data">The data.</param>
    /// <returns>The record.</returns>
    public byte[] SealData(byte[] data) => Seal(23, data);

    /// <summary>An alert of ours (level, description), sealed once our keys are on.</summary>
    /// <param name="level">1 warning, 2 fatal.</param>
    /// <param name="description">The AlertDescription.</param>
    /// <returns>The record.</returns>
    public byte[] Alert(byte level, byte description) => Seal(21, [level, description]);

    /// <summary>Opens one of the server's protected records (RFC 5246 6.2.3.3 in C#).</summary>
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
            throw new InvalidDataException("a server record does not open", e);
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

    /// <summary>A plaintext record (TLSPlaintext, 0x0303).</summary>
    /// <param name="type">The content type.</param>
    /// <param name="content">The content.</param>
    /// <returns>The record.</returns>
    public static byte[] Plain(byte type, byte[] content) => TlsTestClient.Plain(type, content);

    /// <summary>
    /// Verifies a signature under the server's leaf key with TLS 1.2's meaning of the scheme (RFC 5246 7.4.1.4.1, RFC
    /// 9846 4.2.3): ECDSA's hash by the scheme (0x0403 SHA-256, 0x0503 SHA-384, 0x0603 SHA-512) whatever the curve,
    /// RSASSA-PSS (rsae) and PKCS#1 v1.5 by .NET, EdDSA by the library.
    /// </summary>
    /// <param name="scheme">The SignatureAndHashAlgorithm.</param>
    /// <param name="content">The signed content.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>Whether it verifies (false before a Certificate came).</returns>
    private bool Verify(ushort scheme, byte[] content, byte[] signature) =>
        ServerChain.Count > 0 && VerifyWith(ServerChain[0], scheme, content, signature);

    /// <summary>
    /// Verifies a TLS 1.2 signature under a certificate's key with TLS 1.2's meaning of the scheme (RFC 5246 7.4.1.4.1,
    /// RFC 9846 4.2.3) - a ServerKeyExchange's here, a client's CertificateVerify for <see cref="Tls12TestServer"/>:
    /// ECDSA's hash by the scheme (0x0403 SHA-256, 0x0503 SHA-384, 0x0603 SHA-512) whatever the curve, RSASSA-PSS (rsae
    /// and pss) and PKCS#1 v1.5 by .NET, EdDSA by the library. A scheme of none of these kinds does not verify.
    /// </summary>
    /// <param name="leaf">The certificate's DER.</param>
    /// <param name="scheme">The SignatureAndHashAlgorithm.</param>
    /// <param name="content">The signed content.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>Whether it verifies.</returns>
    /// <exception cref="NullReferenceException">An RSA or ECDSA scheme over a key of another kind (.NET's accessor gives
    /// no key): a test that pairs them wrongly, its own error.</exception>
    internal static unsafe bool VerifyWith(byte[] leaf, ushort scheme, byte[] content, byte[] signature)
    {
        using var cert = X509CertificateLoader.LoadCertificate(leaf);
        HashAlgorithmName h = (scheme >> 8) switch { 4 => HashAlgorithmName.SHA256, 5 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
        switch (scheme)
        {
            case 0x0804 or 0x0805 or 0x0806:
                {
                    using RSA rsa = cert.GetRSAPublicKey()!;
                    HashAlgorithmName p = scheme switch { 0x0804 => HashAlgorithmName.SHA256, 0x0805 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
                    return rsa.VerifyData(content, signature, p, RSASignaturePadding.Pss);
                }

            case 0x0809 or 0x080A or 0x080B:
                {
                    // an RSASSA-PSS key (id-RSASSA-PSS): its BIT STRING holds the RSAPublicKey whatever the OID, which
                    // .NET's certificate accessor does not take
                    using RSA rsa = RSA.Create();
                    rsa.ImportRSAPublicKey(cert.PublicKey.EncodedKeyValue.RawData, out _);
                    HashAlgorithmName p = scheme switch { 0x0809 => HashAlgorithmName.SHA256, 0x080A => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
                    return rsa.VerifyData(content, signature, p, RSASignaturePadding.Pss);
                }

            case 0x0401 or 0x0501 or 0x0601:
                {
                    using RSA rsa = cert.GetRSAPublicKey()!;
                    return rsa.VerifyData(content, signature, h, RSASignaturePadding.Pkcs1);
                }

            case 0x0403 or 0x0503 or 0x0603:
                {
                    using ECDsa ec = cert.GetECDsaPublicKey()!;
                    return ec.VerifyData(content, signature, h, DSASignatureFormat.Rfc3279DerSequence);
                }

            case 0x0807 or 0x0808:
                {
                    byte[] key = cert.PublicKey.EncodedKeyValue.RawData;
                    fixed (byte* k = key, c = content, s = signature)
                    {
                        return scheme == 0x0807
                            ? signature.Length == 64 && Native.Ed25519Verify(k, c, (nuint)content.Length, s) == 0
                            : signature.Length == 114 && Native.Ed448Verify(k, c, (nuint)content.Length, null, 0, s) == 0;
                    }
                }

            default:
                return false;
        }
    }

    /// <summary>Frees the share's key.</summary>
    public void Dispose() => share?.Dispose();
}
