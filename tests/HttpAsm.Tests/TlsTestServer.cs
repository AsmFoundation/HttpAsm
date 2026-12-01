using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// A TLS 1.3 server of the tests' own (RFC 9846; AES-128-GCM-SHA256, AES-256-GCM-SHA384 or ChaCha20-Poly1305-SHA256), written
/// apart from the engine, so the engine's client (M2 step 4d) can be shown a flight that breaks one
/// rule at a time: it reads the client's hello, answers with a ServerHello or a HelloRetryRequest
/// and its flight (EncryptedExtensions, a CertificateRequest when asked, Certificate,
/// CertificateVerify, Finished), takes the client's flight (verifying its Finished), and after that
/// seals what a test wants (data, KeyUpdate, NewSessionTicket, a post-handshake request). Every
/// knob defaults to a correct server; each message of the flight can be edited before it is sealed
/// (<see cref="Edits"/>: the edited octets are also what its transcript hashes, so the client's
/// refusal is the edit's, not a Finished that no longer matches). The key exchange is the tests'
/// <see cref="TlsShare"/> (Diffie-Hellman is symmetric: our share's secret with the client's public
/// value is the client's with ours); the signature is <see cref="TlsTestClient.ClientSigner"/>'s
/// over the server's context string.
/// </summary>
internal sealed class TlsTestServer : IDisposable
{
    /// <summary>The server's key kind and credential (P-256 by default).</summary>
    public string KeyKind { get; init; } = "p256";

    /// <summary>The suite chosen (offered by the client or not: the test's choice).</summary>
    public ushort Suite { get; set; } = 0x1301;

    /// <summary>The group the ServerHello answers in (its share computed against the client's
    /// share of it; without one, the share is made against a fresh key: a test of a wrong group).</summary>
    public ushort Group { get; set; } = TlsEngine.X25519;

    // ---- the ServerHello

    /// <summary>legacy_version.</summary>
    public ushort LegacyVersion { get; set; } = 0x0303;

    /// <summary>supported_versions' selected_version; null leaves the extension out.</summary>
    public ushort? SupportedVersion { get; set; } = 0x0304;

    /// <summary>The legacy_session_id_echo made from the client's (null: echoed).</summary>
    public Func<byte[], byte[]>? SessionIdEcho { get; set; }

    /// <summary>Leaves key_share out of the ServerHello.</summary>
    public bool OmitKeyShare { get; set; }

    /// <summary>The group key_share names (null: <see cref="Group"/>).</summary>
    public ushort? ShareGroup { get; set; }

    /// <summary>Changes our key_exchange before it is sent (null: as made).</summary>
    public Func<byte[], byte[]>? ShareEdit { get; set; }

    /// <summary>legacy_compression_method.</summary>
    public byte Compression { get; set; }

    /// <summary>More extensions in the ServerHello, after its own.</summary>
    public List<(ushort Type, byte[] Data)> HelloExtra { get; } = [];

    /// <summary>A ServerHello with no extensions block at all, ending at its compression method:
    /// how a TLS 1.0 or 1.1 server without extensions answers (M2 step 6c: a TLS 1.3 client
    /// answers protocol_version, RFC 9846 E.1, before any rule a TLS 1.3 hello is held to).</summary>
    public bool OmitHelloExtensions { get; set; }

    // ---- Encrypted Client Hello (4f5, RFC 9849): a shared-mode server of the tests' own

    /// <summary>The ECH key this server holds, or null for none: an outer hello naming its
    /// config_id is opened (HPKE by <see cref="HpkeReference"/>), decoded
    /// (<see cref="EchReference.DecodeInner"/>) and the inner hello answered, the ServerHello
    /// (and a retry) confirming it; anything else the outer hello answered.</summary>
    public EchKey? EchKey { get; set; }

    /// <summary>Answer the outer hello even when it opens (a server that rejects: its keys
    /// rotated).</summary>
    public bool EchReject { get; set; }

    /// <summary>The ECHConfigList EncryptedExtensions carries as retry_configs when ECH is
    /// rejected (null: none: ECH disabled, 6.1.6).</summary>
    public byte[]? EchRetry { get; set; }

    /// <summary>Edits the ServerHello's 8 confirmation octets before they go (null: as computed).</summary>
    public Func<byte[], byte[]>? EchConfirmationEdit { get; set; }

    /// <summary>The retry's encrypted_client_hello data in place of its confirmation (null: the
    /// confirmation when accepted, no extension when rejected).</summary>
    public byte[]? EchRetryExtension { get; set; }

    /// <summary>Whether ECH was accepted (null: no outer encrypted_client_hello came).</summary>
    public bool? EchAccepted { get; private set; }

    /// <summary>The ClientHelloInner messages opened, in order.</summary>
    public List<byte[]> EchInners { get; } = [];

    /// <summary>The EncodedClientHelloInner octets as decrypted, in order (their padding a test
    /// checks).</summary>
    public List<byte[]> EchEncoded { get; } = [];

    /// <summary>The HPKE recipient context the first hello set up (the second opens with it).</summary>
    private HpkeReference.Context? echContext;

    // ---- the HelloRetryRequest

    /// <summary>Answer the first hello with a HelloRetryRequest.</summary>
    public bool Retry { get; set; }

    /// <summary>Its key_share's selected_group (null: no key_share).</summary>
    public ushort? RetryGroup { get; set; }

    /// <summary>Its cookie (null: none).</summary>
    public byte[]? RetryCookie { get; set; }

    /// <summary>Its supported_versions' selected_version (null: left out).</summary>
    public ushort? RetryVersion { get; set; } = 0x0304;

    /// <summary>More extensions in it.</summary>
    public List<(ushort Type, byte[] Data)> RetryExtra { get; } = [];

    /// <summary>Answer the second hello with another HelloRetryRequest.</summary>
    public bool RetryTwice { get; set; }

    /// <summary>The suite the HelloRetryRequest names (null: <see cref="Suite"/>): a ServerHello
    /// after it with another is the client's to refuse.</summary>
    public ushort? RetrySuite { get; set; }

    // ---- the flight

    /// <summary>A CertificateRequest in the flight.</summary>
    public bool Request { get; set; }

    /// <summary>Its context.</summary>
    public byte[] RequestContext { get; set; } = [];

    /// <summary>Its extensions (null: signature_algorithms with the 11 schemes).</summary>
    public List<(ushort Type, byte[] Data)>? RequestExtensions { get; set; }

    /// <summary>EncryptedExtensions' extensions.</summary>
    public List<(ushort Type, byte[] Data)> EncryptedExtensions { get; } = [];

    /// <summary>The Certificate's context.</summary>
    public byte[] CertificateContext { get; set; } = [];

    /// <summary>The chain (null: the credential's certificate alone).</summary>
    public List<byte[]>? Chain { get; set; }

    /// <summary>The leaf entry's extensions (raw block contents).</summary>
    public byte[] LeafExtensions { get; set; } = [];

    /// <summary>Each entry's extensions by its place (raw block contents; 4f3: a credential on an
    /// entry past the leaf); null, or a place past its count: the leaf's
    /// <see cref="LeafExtensions"/>, the others none.</summary>
    public List<byte[]>? ChainExtensions { get; set; }

    /// <summary>The CertificateVerify's scheme (null: the key's).</summary>
    public ushort? VerifyScheme { get; set; }

    /// <summary>Signs the CertificateVerify's content in place of the credential's key (4f3: a
    /// delegated credential's key, or the leaf's against a credential); null: the key of
    /// <see cref="KeyKind"/>. Its scheme is <see cref="VerifyScheme"/>'s, which a signer needs.</summary>
    public Func<byte[], byte[]>? Signer { get; set; }

    /// <summary>Flips the CertificateVerify signature's last octet.</summary>
    public bool CorruptSignature { get; set; }

    /// <summary>Flips the Finished's first octet.</summary>
    public bool CorruptFinished { get; set; }

    /// <summary>Edits of a built message, by its HandshakeType, before it is sealed (and hashed).</summary>
    public Dictionary<byte, Func<byte[], byte[]>> Edits { get; } = [];

    /// <summary>The flight's messages in one record (true) or one record each.</summary>
    public bool OneRecord { get; set; }

    /// <summary>Messages added after Finished, in its record (a message after a key change).</summary>
    public List<byte[]> AfterFinished { get; } = [];

    /// <summary>Replaces the flight's message order (by HandshakeType; null: the protocol's).</summary>
    public byte[]? Order { get; set; }

    // ---- what happened

    /// <summary>The client's first hello and (after a retry) its second, whole messages.</summary>
    public List<byte[]> Hellos { get; } = [];

    /// <summary>The content octets of each plaintext handshake record the client's hellos came
    /// in, in order: a hello past 2^14 octets (4f5: an ECH outer hello, or a GREASE one) spans
    /// records (RFC 9846 5.1), which a test checks here.</summary>
    public List<int> HelloRecords { get; } = [];

    /// <summary>A hello's octets gathered from plaintext records until the whole message came.</summary>
    private readonly List<byte> helloParts = [];

    /// <summary>The alerts the client sent (description), in order.</summary>
    public List<byte> Alerts { get; } = [];

    /// <summary>The outer content type of every record <see cref="Take"/> was given, in order:
    /// where the client's change_cipher_spec (20) went among its plaintext (21, 22) and protected
    /// (23) records (M2 step 6c: before the first protected one, an alert's too).</summary>
    public List<byte> Taken { get; } = [];

    /// <summary>The client's Certificate (whole message) when it sent one, and its CertificateVerify
    /// (4g: a CompressedCertificate's decoded Certificate, type 11).</summary>
    public byte[]? ClientCertificate { get; private set; }

    /// <summary>(4g) The algorithm the client's last Certificate came compressed in (0: as it is).</summary>
    public int ClientCompression { get; private set; }

    /// <summary>Its CertificateVerify, when it sent one.</summary>
    public byte[]? ClientVerify { get; private set; }

    /// <summary>Whether the client's Finished verified.</summary>
    public bool ClientFinished { get; private set; }

    /// <summary>The application data the client sent.</summary>
    public List<byte> Data { get; } = [];

    /// <summary>The handshake's transcript: its messages.</summary>
    private readonly List<byte[]> transcript = [];

    /// <summary>Our ephemeral share.</summary>
    private TlsShare? share;

    /// <summary>The key schedule's secrets.</summary>
    private byte[] handshakeSecret = [], clientHandshake = [], serverHandshake = [], master = [];

    /// <summary>The application traffic secrets (the current ones).</summary>
    private byte[] clientApplication = [], serverApplication = [];

    /// <summary>Our write key and the client's (key, IV, sequence).</summary>
    private (byte[] Key, byte[] Iv, ulong Sequence) write, read;

    /// <summary>The transcript through the client's Finished (post-handshake exchanges start there).</summary>
    private List<byte[]> handshakeTranscript = [];

    /// <summary>The hash's name and octets (the suite's).</summary>
    private (HashAlgorithmName Name, int Length) Hash => Suite == 0x1302 ? (HashAlgorithmName.SHA384, 48) : (HashAlgorithmName.SHA256, 32);

    /// <summary>Takes the client's first records (its hello, maybe a change_cipher_spec) and
    /// answers: a HelloRetryRequest, or the ServerHello and the flight.</summary>
    /// <param name="records">The client's records.</param>
    /// <returns>Our records.</returns>
    /// <exception cref="InvalidDataException">No ClientHello in them.</exception>
    public byte[] Answer(byte[] records)
    {
        // the hello in as many handshake records as it took (RFC 9846 5.1: a message may span
        // records; 4f5's outer hello may pass 2^14 octets)
        List<byte[]> parts = [.. Records(records).Where(r => r.Type == 22).Select(r => r.Content)];
        if (parts.Count == 0)
        {
            throw new InvalidDataException("no ClientHello");
        }

        HelloRecords.AddRange(parts.Select(p => p.Length));
        return AnswerHello([.. parts.SelectMany(p => p)]);
    }

    /// <summary>Answers one whole ClientHello (its header first): a HelloRetryRequest, or the
    /// ServerHello and the flight.</summary>
    /// <param name="hello">The message.</param>
    /// <returns>Our records.</returns>
    private byte[] AnswerHello(byte[] hello)
    {
        Hellos.Add(hello);
        bool second = Hellos.Count == 2;
        if (EchKey is not null)
        {
            hello = EchOpen(hello, second);         // (4f5) the inner hello when it opens
        }

        if ((Retry && !second) || (RetryTwice && second))
        {
            return HelloRetry(hello, second);
        }

        // the first hello, or the second after our retry's message_hash and retry
        transcript.Add(hello);
        return Flight(hello);
    }

    /// <summary>
    /// (4f5) An outer hello's ECH as a shared-mode server takes it (RFC 9849 7.1, 7.1.1): a first
    /// hello naming our config_id with a suite our config lists opens under SetupBaseR(enc, skR,
    /// "tls ech" || 0 || ECHConfig) and the hello with its payload zeroed as AAD; a second (after
    /// a retry that accepted) under the same context, its enc empty. The inner hello rebuilt from
    /// the outer is the one answered.
    /// </summary>
    /// <param name="hello">The hello as it came.</param>
    /// <param name="second">Whether it is the second.</param>
    /// <returns>The hello to answer: the inner one when ECH opens, else the outer.</returns>
    /// <exception cref="InvalidDataException">What a server refuses (5.1's illegal_parameter: an
    /// inner hello that does not decode; 7.1.1's: a second hello leaving the first's ECH or not
    /// opening): the client under test made it.</exception>
    private byte[] EchOpen(byte[] hello, bool second)
    {
        EchReference.Hello outer = EchReference.ReadHello(hello[4..], out _);
        int index = outer.Extensions.FindIndex(e => e.Type == EchReference.Version);
        if (index < 0 || outer.Extensions[index].Data[0] != 0)
        {
            if (second && EchAccepted == true)
            {
                throw new InvalidDataException("missing_extension: a second hello without the first's ECH");
            }

            return hello;                           // none, or not an outer one: no ECH here
        }

        byte[] data = outer.Extensions[index].Data;
        ushort kdf = (ushort)((data[1] << 8) | data[2]), aead = (ushort)((data[3] << 8) | data[4]);
        int encLength = (data[6] << 8) | data[7];
        byte[] enc = data[8..(8 + encLength)];
        byte[] payload = data[(8 + encLength + 2)..];
        if (second)
        {
            if (EchAccepted != true)
            {
                return hello;                       // rejected at the first: the outer goes on
            }

            if (encLength != 0)
            {
                throw new InvalidDataException("illegal_parameter: a second hello's enc is not empty");
            }
        }
        else
        {
            HpkeReference.Kem kem = HpkeReference.Kems[EchKey!.Fields.Kem];
            byte[]? shared = data[5] == EchKey.Fields.ConfigId && !EchReject && EchKey.Fields.Suites.Contains((kdf, aead))
                ? HpkeReference.Decap(kem, enc, EchKey.PrivateKey, null)
                : null;
            if (shared is null)
            {
                EchAccepted = false;
                return hello;
            }

            echContext = HpkeReference.KeySchedule(kem.Id, kdf, aead, 0, shared, EchReference.Info(EchKey.Config), [], []);
        }

        byte[] aad = EchReference.Aad(hello[4..], EchReference.DataOffset(outer, index) + data.Length - payload.Length, payload.Length);
        byte[]? encoded = HpkeReference.Open(aead, echContext!, second ? 1UL : 0UL, aad, payload);
        if (encoded is null)
        {
            if (second)
            {
                throw new InvalidDataException("decrypt_error: the second hello's payload does not open");
            }

            EchAccepted = false;
            return hello;
        }

        EchEncoded.Add(encoded);
        EchReference.Hello inner = EchReference.DecodeInner(encoded, outer)
            ?? throw new InvalidDataException("illegal_parameter: EncodedClientHelloInner does not decode");
        byte[] message = TlsTestClient.Message(1, EchReference.WriteHello(inner));
        EchInners.Add(message);
        EchAccepted = true;
        return message;
    }

    /// <summary>A HelloRetryRequest: the transcript becomes message_hash(the first hello) and
    /// the retry (4.4.1).</summary>
    /// <param name="hello">The hello it answers.</param>
    /// <param name="again">Whether this is a second retry (the transcript then just goes on).</param>
    /// <returns>Its record.</returns>
    private byte[] HelloRetry(byte[] hello, bool again)
    {
        ushort suite = RetrySuite ?? Suite;
        var extensions = new List<(ushort, byte[])>();
        if (RetryGroup is { } g)
        {
            extensions.Add((51, TlsTestClient.U16(g)));
        }

        if (RetryVersion is { } v)
        {
            extensions.Add((43, TlsTestClient.U16(v)));
        }

        if (RetryCookie is { } cookie)
        {
            extensions.Add((44, TlsTestClient.V16(cookie)));
        }

        extensions.AddRange(RetryExtra);
        // (4f5) ECH accepted: encrypted_client_hello with the confirmation (RFC 9849 7.2.1), its 8
        // octets zeros while it is computed, last; or the test's data in its place
        bool confirming = false;
        if (EchRetryExtension is { } echData)
        {
            extensions.Add((EchReference.Version, echData));
        }
        else if (EchAccepted == true)
        {
            confirming = true;
            extensions.Add((EchReference.Version, new byte[8]));
        }

        byte[] retryRandom = Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");
        byte[] message = TlsTestClient.Message(2, [0x03, 0x03, .. retryRandom, .. TlsTestClient.V8(SessionId(hello)),
            .. TlsTestClient.U16(suite), 0, .. Block(extensions)]);
        if (confirming)
        {
            HashAlgorithmName name = suite == 0x1302 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
            byte[] inner = suite == 0x1302 ? SHA384.HashData(hello) : SHA256.HashData(hello);
            byte[] all = [.. TlsTestClient.Message(254, inner), .. message];
            byte[] th = suite == 0x1302 ? SHA384.HashData(all) : SHA256.HashData(all);
            EchReference.Confirmation(name, hello[6..38], th, true).CopyTo(message, message.Length - 8);
        }

        if (!again)
        {
            // message_hash under the retry's suite's hash (a ServerHello naming another suite
            // after it is the client's to refuse before any of this matters)
            byte[] first = suite == 0x1302 ? SHA384.HashData(hello) : SHA256.HashData(hello);
            transcript.Clear();
            transcript.Add(TlsTestClient.Message(254, first));
        }
        else
        {
            transcript.Add(hello);
        }

        transcript.Add(message);
        return [.. TlsTestClient.Plain(22, message), .. TlsTestClient.Plain(20, [1])];
    }

    /// <summary>The ServerHello and the flight, sealed under our handshake key.</summary>
    /// <param name="hello">The client's hello (its share of <see cref="Group"/> taken).</param>
    /// <returns>Our records.</returns>
    private byte[] Flight(byte[] hello)
    {
        byte[]? clientShare = ShareOf(hello, Group);
        share = new TlsShare(Group);
        byte[] ours = share.Public;
        byte[] secret = clientShare is null ? new byte[32] : share.Secret(clientShare) ?? new byte[32];
        var extensions = new List<(ushort, byte[])>();
        if (!OmitKeyShare)
        {
            byte[] exchange = ShareEdit?.Invoke(ours) ?? ours;
            extensions.Add((51, [.. TlsTestClient.U16(ShareGroup ?? Group), .. TlsTestClient.V16(exchange)]));
        }

        if (SupportedVersion is { } v)
        {
            extensions.Add((43, TlsTestClient.U16(v)));
        }

        extensions.AddRange(HelloExtra);
        byte[] echo = SessionId(hello);
        echo = SessionIdEcho?.Invoke(echo) ?? echo;
        byte[] serverHello = TlsTestClient.Message(2, [.. TlsTestClient.U16(LegacyVersion), .. RandomNumberGenerator.GetBytes(32),
            .. TlsTestClient.V8(echo), .. TlsTestClient.U16(Suite), Compression, .. (OmitHelloExtensions ? [] : Block(extensions))]);
        if (EchAccepted == true)
        {
            // (4f5) the random's last 8 octets: the confirmation over the inner transcript and
            // this ServerHello with them zeroed (RFC 9849 7.2)
            serverHello.AsSpan(4 + 2 + 24, 8).Clear();
            byte[] confirmed = Digest([.. transcript.SelectMany(m => m), .. serverHello]);
            byte[] confirmation = EchReference.Confirmation(Hash.Name, hello[6..38], confirmed, false);
            (EchConfirmationEdit?.Invoke(confirmation) ?? confirmation).CopyTo(serverHello, 4 + 2 + 24);
        }

        transcript.Add(serverHello);
        byte[] output = [.. TlsTestClient.Plain(22, serverHello), .. TlsTestClient.Plain(20, [1])];

        // the key schedule (7.1): the early secret from the test's PSK when it gives one (4e: the
        // script resumes; the ServerHello's pre_shared_key is the test's to put in HelloExtra)
        byte[] zeros = new byte[Hash.Length];
        byte[] early = HKDF.Extract(Hash.Name, Psk ?? zeros, zeros);
        byte[] derived = DeriveSecret(early, "derived", Digest([]));
        handshakeSecret = HKDF.Extract(Hash.Name, secret, derived);
        byte[] th = TranscriptHash();
        clientHandshake = DeriveSecret(handshakeSecret, "c hs traffic", th);
        serverHandshake = DeriveSecret(handshakeSecret, "s hs traffic", th);
        write = Keys(serverHandshake);
        read = Keys(clientHandshake);

        // the flight's messages, each built, edited, hashed; sealed as asked
        var built = new List<byte[]>();
        byte[] order = Order ?? (Request ? [8, 13, 11, 15, 20] : [8, 11, 15, 20]);
        foreach (byte type in order)
        {
            byte[] message = type switch
            {
                8 => TlsTestClient.Message(8, Block(EchAccepted == false && EchRetry is { } retry
                    ? [.. EncryptedExtensions, (EchReference.Version, retry)]       // (4f5: 7.1's retry_configs)
                    : EncryptedExtensions)),
                13 => TlsTestClient.Message(13, [.. TlsTestClient.V8(RequestContext), .. Block(RequestExtensions ?? [(13, SchemeList)])]),
                11 => CertificateMessage(),
                15 => VerifyMessage(),
                20 => FinishedMessage(),
                _ => TlsTestClient.Message(type, []),
            };
            if (Edits.TryGetValue(type, out Func<byte[], byte[]>? edit))
            {
                message = edit(message);
            }

            transcript.Add(message);
            built.Add(message);
        }

        built.AddRange(AfterFinished);
        if (OneRecord)
        {
            output = [.. output, .. Seal(22, [.. built.SelectMany(m => m)])];
        }
        else
        {
            for (int i = 0; i < built.Count; i++)
            {
                // the messages after Finished share its record (the key change must end it)
                if (i == built.Count - AfterFinished.Count - 1 && AfterFinished.Count > 0)
                {
                    output = [.. output, .. Seal(22, [.. built.Skip(i).SelectMany(m => m)])];
                    break;
                }

                output = [.. output, .. Seal(22, built[i])];
            }
        }

        // the application secrets over ClientHello .. server Finished (7.1)
        byte[] derived2 = DeriveSecret(handshakeSecret, "derived", Digest([]));
        master = HKDF.Extract(Hash.Name, zeros, derived2);
        th = TranscriptHash();
        clientApplication = DeriveSecret(master, "c ap traffic", th);
        serverApplication = DeriveSecret(master, "s ap traffic", th);
        write = Keys(serverApplication);
        return output;
    }

    /// <summary>The signature_algorithms extension's data: the 11 schemes.</summary>
    private static byte[] SchemeList => TlsTestClient.V16([.. new ushort[] { 0x0403, 0x0807, 0x0503, 0x0808, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B }
        .SelectMany(TlsTestClient.U16)]);

    /// <summary>Our Certificate message (the knobs' context, chain and leaf extensions).</summary>
    /// <returns>The message.</returns>
    private byte[] CertificateMessage()
    {
        List<byte[]> chain = Chain ?? [TlsClientTests.Credential(KeyKind).Certificate];
        byte[] entries = [.. chain.SelectMany((c, i) => (byte[])[.. TlsTestClient.U24(c.Length), .. c,
            .. TlsTestClient.V16(ChainExtensions is { } x && i < x.Count ? x[i] : i == 0 ? LeafExtensions : [])])];
        return TlsTestClient.Message(11, [.. TlsTestClient.V8(CertificateContext), .. TlsTestClient.U24(entries.Length), .. entries]);
    }

    /// <summary>Our CertificateVerify over the transcript so far (the knobs' scheme, a corrupted
    /// signature).</summary>
    /// <returns>The message.</returns>
    private byte[] VerifyMessage()
    {
        (ushort scheme, Func<byte[], byte[]> sign) = Signer is { } other ? ((ushort)0, other)
            : TlsTestClient.ClientSigner(KeyKind, TlsClientTests.Credential(KeyKind).Key);
        byte[] content = [.. Enumerable.Repeat((byte)0x20, 64), .. "TLS 1.3, server CertificateVerify"u8, 0, .. TranscriptHash()];
        byte[] signature = sign(content);
        if (CorruptSignature)
        {
            signature[^1] ^= 1;
        }

        return TlsTestClient.Message(15, [.. TlsTestClient.U16(VerifyScheme ?? scheme), .. TlsTestClient.V16(signature)]);
    }

    /// <summary>Our Finished over the transcript so far.</summary>
    /// <returns>The message.</returns>
    private byte[] FinishedMessage()
    {
        byte[] mac = FinishedMac(serverHandshake, TranscriptHash());
        if (CorruptFinished)
        {
            mac[0] ^= 1;
        }

        return TlsTestClient.Message(20, mac);
    }

    /// <summary>
    /// Takes the client's records after our flight: change_cipher_spec dropped, its alerts kept,
    /// its Certificate and CertificateVerify kept, its Finished verified (then our application
    /// keys: the client's too), and application data kept.
    /// </summary>
    /// <param name="records">The client's records.</param>
    public void Take(byte[] records)
    {
        foreach ((byte type, byte[] content) in Records(records))
        {
            Taken.Add(type);
            if (type == 20)
            {
                continue;
            }

            if (type == 21)
            {
                Alerts.Add(content[1]);             // (a plaintext alert: a client that failed
                continue;                           // before it had keys)
            }

            if (type == 22)
            {
                // a second hello, after our retry, in as many plaintext records as it takes (RFC
                // 9846 5.1; 4f5's outer hello, or a GREASE one, may pass 2^14 octets): answered
                // once whole, its header's uint24 length telling when
                HelloRecords.Add(content.Length);
                helloParts.AddRange(content);
                if (helloParts.Count < 4 || helloParts.Count < 4 + ((helloParts[1] << 16) | (helloParts[2] << 8) | helloParts[3]))
                {
                    continue;
                }

                byte[] whole = [.. helloParts];
                helloParts.Clear();
                pendingOutput.AddRange(AnswerHello(whole));
                continue;
            }

            (byte inner, byte[] plain) = Open(records: [.. TlsTestClient.Plain(23, content).Take(5), .. content]);
            if (inner == 21)
            {
                Alerts.Add(plain[1]);
            }
            else if (inner == 23)
            {
                Data.AddRange(plain);
            }
            else if (inner == 22)
            {
                ClientMessages(plain);
            }
        }
    }

    /// <summary>What <see cref="Take"/> produced to send (a reply to a second hello).</summary>
    private readonly List<byte> pendingOutput = [];

    /// <summary>The octets the server has to send and has not given out yet.</summary>
    /// <returns>Them (taken).</returns>
    public byte[] TakeOutput()
    {
        byte[] o = [.. pendingOutput];
        pendingOutput.Clear();
        return o;
    }

    /// <summary>The client's handshake messages in a record: its Certificate and
    /// CertificateVerify kept (into the transcript), its Finished verified.</summary>
    /// <param name="plain">The record's content.</param>
    private void ClientMessages(byte[] plain)
    {
        int at = 0;
        while (at + 4 <= plain.Length)
        {
            int length = (plain[at + 1] << 16) | (plain[at + 2] << 8) | plain[at + 3];
            byte[] message = plain[at..(at + 4 + length)];
            at += 4 + length;
            switch (message[0])
            {
                case 11:
                    ClientCertificate = message;
                    ClientCompression = 0;
                    transcript.Add(message);
                    break;
                case TlsEngine.CompressedCertificate:
                    {
                        // (4g, RFC 8879 4) decoded by the reference libraries; the transcript
                        // takes the message as it came (the client's CertificateVerify and
                        // Finished must be over it)
                        (int algorithm, byte[] certificate) = CertificateCompression.Read(message);
                        ClientCertificate = certificate;
                        ClientCompression = algorithm;
                        transcript.Add(message);
                        break;
                    }
                case 15:
                    ClientVerify = message;
                    transcript.Add(message);
                    break;
                case 20:
                    {
                        byte[] baseKey = ClientFinished ? clientApplication : clientHandshake;
                        ClientFinished = message[4..].AsSpan().SequenceEqual(FinishedMac(baseKey, TranscriptHash()));
                        transcript.Add(message);
                        if (handshakeTranscript.Count == 0)
                        {
                            handshakeTranscript = [.. transcript];
                            read = Keys(clientApplication);
                            // the resumption secret over ClientHello .. the client's Finished (7.1)
                            ResumptionSecret = DeriveSecret(master, "res master", TranscriptHash());
                        }
                        else
                        {
                            transcript.Clear();
                            transcript.AddRange(handshakeTranscript);
                        }

                        break;
                    }

                case 24:
                    clientApplication = ExpandLabel(clientApplication, "traffic upd", [], Hash.Length);
                    read = Keys(clientApplication);
                    break;
            }
        }
    }

    /// <summary>A post-handshake CertificateRequest (4.7.2) under our application key; the
    /// client's answer is then judged over ClientHello .. its Finished + the request.</summary>
    /// <param name="context">The request's context.</param>
    /// <param name="extensions">Extensions after signature_algorithms (4g: compress_certificate),
    /// or null for none.</param>
    /// <returns>Its record.</returns>
    public byte[] PostRequest(byte[] context, List<(ushort Type, byte[] Data)>? extensions = null)
    {
        byte[] message = TlsTestClient.Message(13, [.. TlsTestClient.V8(context), .. Block([(13, SchemeList), .. extensions ?? []])]);
        transcript.Clear();
        transcript.AddRange(handshakeTranscript);
        transcript.Add(message);
        ClientFinished = true;                          // (the answer's Finished: under the application key)
        return Seal(22, message);
    }

    /// <summary>A NewSessionTicket (4.7.1) under our application key.</summary>
    /// <param name="extensions">Its extensions' block contents.</param>
    /// <returns>Its record.</returns>
    public byte[] Ticket(byte[] extensions) => Seal(22, TicketMessage(7200, 0x01020304, [1, 2], [9, 9, 9], extensions));

    /// <summary>A NewSessionTicket message of any shape (4.7.1), not sealed: its fields as given.</summary>
    /// <param name="lifetime">ticket_lifetime.</param>
    /// <param name="ageAdd">ticket_age_add.</param>
    /// <param name="nonce">ticket_nonce.</param>
    /// <param name="ticket">The ticket.</param>
    /// <param name="extensions">Its extensions' block contents.</param>
    /// <returns>The message.</returns>
    public static byte[] TicketMessage(uint lifetime, uint ageAdd, byte[] nonce, byte[] ticket, byte[] extensions) => TlsTestClient.Message(4,
        [(byte)(lifetime >> 24), (byte)(lifetime >> 16), (byte)(lifetime >> 8), (byte)lifetime,
         (byte)(ageAdd >> 24), (byte)(ageAdd >> 16), (byte)(ageAdd >> 8), (byte)ageAdd,
         .. TlsTestClient.V8(nonce), .. TlsTestClient.V16(ticket), .. TlsTestClient.V16(extensions)]);

    /// <summary>The PSK our key schedule starts from (4e), or null for none (a full handshake's
    /// zeros). The test puts the ServerHello's pre_shared_key in <see cref="HelloExtra"/> itself, so
    /// it may also name an identity the client never offered.</summary>
    public byte[]? Psk { get; set; }

    /// <summary>The resumption secret (7.1), once the client's Finished came.</summary>
    public byte[] ResumptionSecret { get; private set; } = [];

    /// <summary>A ticket's PSK as the client must derive it (4.7.1): HKDF-Expand-Label of our
    /// resumption secret, "resumption", the ticket's nonce, Hash.length.</summary>
    /// <param name="nonce">The ticket's nonce.</param>
    /// <returns>The PSK.</returns>
    public byte[] TicketPsk(byte[] nonce) => ExpandLabel(ResumptionSecret, "resumption", nonce, Hash.Length);

    /// <summary>Moves the client's record count we expect next: the counterpart of a test
    /// moving the client's own (<see cref="TlsClientHarness.WriteSequence"/>).</summary>
    /// <param name="sequence">The next record's sequence number.</param>
    public void SetReadSequence(ulong sequence) => read.Sequence = sequence;

    /// <summary>A record under our current write key.</summary>
    /// <param name="type">The inner content type.</param>
    /// <param name="content">The content.</param>
    /// <returns>The record.</returns>
    public byte[] Seal(byte type, byte[] content)
    {
        byte[] inner = [.. content, type];
        byte[] header = [23, 3, 3, .. TlsTestClient.U16((ushort)(inner.Length + 16))];
        byte[] cipher = new byte[inner.Length];
        byte[] tag = new byte[16];
        byte[] nonce = Nonce(write.Iv, write.Sequence++);
        if (Suite == 0x1303)
        {
            using var chacha = new ChaCha20Poly1305(write.Key);
            chacha.Encrypt(nonce, inner, cipher, tag, header);
        }
        else
        {
            using var aes = new AesGcm(write.Key, 16);
            aes.Encrypt(nonce, inner, cipher, tag, header);
        }

        return [.. header, .. cipher, .. tag];
    }

    /// <summary>Opens one of the client's protected records under its current key.</summary>
    /// <param name="records">The record whole.</param>
    /// <returns>Its inner type and content.</returns>
    /// <exception cref="CryptographicException">It does not open.</exception>
    private (byte Type, byte[] Content) Open(byte[] records)
    {
        byte[] header = records[..5];
        byte[] body = records[5..];
        byte[] cipher = body[..^16];
        byte[] plain = new byte[cipher.Length];
        byte[] nonce = Nonce(read.Iv, read.Sequence++);
        if (Suite == 0x1303)
        {
            using var chacha = new ChaCha20Poly1305(read.Key);
            chacha.Decrypt(nonce, cipher, body[^16..], plain, header);
        }
        else
        {
            using var aes = new AesGcm(read.Key, 16);
            aes.Decrypt(nonce, cipher, body[^16..], plain, header);
        }
        int end = plain.Length - 1;
        while (end >= 0 && plain[end] == 0)
        {
            end--;
        }

        return (plain[end], plain[..end]);
    }

    /// <summary>A record stream's records (type, content).</summary>
    /// <param name="octets">Whole records.</param>
    /// <returns>Each record's type and fragment.</returns>
    internal static List<(byte Type, byte[] Content)> Records(byte[] octets)
    {
        var list = new List<(byte, byte[])>();
        int at = 0;
        while (at + 5 <= octets.Length)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(octets.AsSpan(at + 3));
            list.Add((octets[at], octets[(at + 5)..(at + 5 + length)]));
            at += 5 + length;
        }

        return list;
    }

    /// <summary>A ClientHello's legacy_session_id.</summary>
    /// <param name="hello">The hello, its header included.</param>
    /// <returns>Its octets.</returns>
    private static byte[] SessionId(byte[] hello) => hello[(4 + 2 + 32 + 1)..(4 + 2 + 32 + 1 + hello[4 + 2 + 32])];

    /// <summary>A ClientHello's key_exchange for a group, or null.</summary>
    /// <param name="hello">The hello.</param>
    /// <param name="group">The group.</param>
    /// <returns>Its share's key_exchange.</returns>
    internal static byte[]? ShareOf(byte[] hello, ushort group)
    {
        byte[]? shares = TlsClientTests.Extensions(hello).Where(e => e.Type == 51).Select(e => e.Data).FirstOrDefault();
        if (shares is null)
        {
            return null;
        }

        int at = 2;
        while (at + 4 <= shares.Length)
        {
            ushort g = BinaryPrimitives.ReadUInt16BigEndian(shares.AsSpan(at));
            int n = BinaryPrimitives.ReadUInt16BigEndian(shares.AsSpan(at + 2));
            if (g == group)
            {
                return shares[(at + 4)..(at + 4 + n)];
            }

            at += 4 + n;
        }

        return null;
    }

    /// <summary>An extension block (its uint16 length, then each extension).</summary>
    /// <param name="extensions">The extensions.</param>
    /// <returns>The block.</returns>
    internal static byte[] Block(IEnumerable<(ushort Type, byte[] Data)> extensions) =>
        TlsTestClient.V16([.. extensions.SelectMany(e => (byte[])[.. TlsTestClient.U16(e.Type), .. TlsTestClient.V16(e.Data)])]);

    /// <summary>The transcript's hash so far.</summary>
    /// <returns>The hash.</returns>
    private byte[] TranscriptHash() => Digest([.. transcript.SelectMany(m => m)]);

    /// <summary>The suite's hash of some octets.</summary>
    /// <param name="data">The octets.</param>
    /// <returns>The hash.</returns>
    private byte[] Digest(byte[] data) => Hash.Length == 48 ? SHA384.HashData(data) : SHA256.HashData(data);

    /// <summary>HKDF-Expand-Label (7.1).</summary>
    /// <param name="secret">The secret.</param>
    /// <param name="label">The label, without "tls13 ".</param>
    /// <param name="context">The context.</param>
    /// <param name="length">The octets wanted.</param>
    /// <returns>The output.</returns>
    private byte[] ExpandLabel(byte[] secret, string label, byte[] context, int length)
    {
        byte[] full = [.. "tls13 "u8, .. System.Text.Encoding.ASCII.GetBytes(label)];
        byte[] info = [.. TlsTestClient.U16((ushort)length), .. TlsTestClient.V8(full), .. TlsTestClient.V8(context)];
        return HKDF.Expand(Hash.Name, secret, length, info);
    }

    /// <summary>Derive-Secret (7.1).</summary>
    /// <param name="secret">The secret.</param>
    /// <param name="label">The label.</param>
    /// <param name="transcriptHash">The transcript's hash.</param>
    /// <returns>The secret derived.</returns>
    private byte[] DeriveSecret(byte[] secret, string label, byte[] transcriptHash) => ExpandLabel(secret, label, transcriptHash, Hash.Length);

    /// <summary>A Finished's verify_data (4.5.3).</summary>
    /// <param name="baseKey">The Base Key.</param>
    /// <param name="transcriptHash">The transcript's hash.</param>
    /// <returns>The MAC.</returns>
    private byte[] FinishedMac(byte[] baseKey, byte[] transcriptHash)
    {
        byte[] key = ExpandLabel(baseKey, "finished", [], Hash.Length);
        return Hash.Length == 48 ? HMACSHA384.HashData(key, transcriptHash) : HMACSHA256.HashData(key, transcriptHash);
    }

    /// <summary>A traffic secret's key and IV (7.3), sequence 0.</summary>
    /// <param name="secret">The secret.</param>
    /// <returns>The key, the IV and the sequence.</returns>
    private (byte[] Key, byte[] Iv, ulong Sequence) Keys(byte[] secret) =>
        (ExpandLabel(secret, "key", [], Suite == 0x1301 ? 16 : 32), ExpandLabel(secret, "iv", [], 12), 0);

    /// <summary>A record's nonce: the IV XOR the sequence number, left-padded (5.3).</summary>
    /// <param name="iv">The IV.</param>
    /// <param name="sequence">The sequence number.</param>
    /// <returns>The nonce.</returns>
    private static byte[] Nonce(byte[] iv, ulong sequence)
    {
        byte[] nonce = (byte[])iv.Clone();
        for (int i = 0; i < 8; i++)
        {
            nonce[11 - i] ^= (byte)(sequence >> (8 * i));
        }

        return nonce;
    }

    /// <summary>Our KeyUpdate under the current key, then our next key (4.7.3).</summary>
    /// <param name="request">update_requested.</param>
    /// <returns>Its record.</returns>
    public byte[] KeyUpdate(bool request)
    {
        byte[] record = Seal(22, TlsTestClient.Message(24, [(byte)(request ? 1 : 0)]));
        serverApplication = ExpandLabel(serverApplication, "traffic upd", [], Hash.Length);
        write = Keys(serverApplication);
        return record;
    }

    /// <summary>Releases our share.</summary>
    public void Dispose() => share?.Dispose();
}
