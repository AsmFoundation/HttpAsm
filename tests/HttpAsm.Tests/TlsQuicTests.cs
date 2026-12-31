using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// M4 step 3: TLS 1.3's QUIC mode (RFC 9001 4, 8) - the engine's own client and server as QUIC stacks drive them,
/// CRYPTO data moved level by level by <see cref="QuicPump"/> (a QUIC transport's holding of a level until TLS reads
/// it), every handshake shape with each level's secrets equal on both sides and named by the key log, the transport
/// parameters both ways, 0-RTT bound to the server's early-data context, and every refusal QUIC adds: data at the wrong
/// level or after a level's end, a legacy_session_id, the parameters missing or past our room, the extension over TCP,
/// ALPN failing, TLS 1.2, KeyUpdate, post-handshake authentication, a ticket's early-data size, and the record calls on
/// a QUIC connection (and the QUIC calls on a record one). Failures name the QUIC error to close with and send nothing.
/// </summary>
public sealed unsafe class TlsQuicTests
{
    /// <summary>The Initial level.</summary>
    private const int Initial = TlsEngine.QuicInitial;

    /// <summary>0-RTT's.</summary>
    private const int Early = TlsEngine.QuicEarly;

    /// <summary>The Handshake level.</summary>
    private const int Handshake = TlsEngine.QuicHandshake;

    /// <summary>1-RTT's.</summary>
    private const int Application = TlsEngine.QuicApplication;

    /// <summary>HandshakeType values (RFC 9846 4).</summary>
    private const byte ClientHelloType = 1, ServerHelloType = 2, NewSessionTicketType = 4, EncryptedExtensionsType = 8,
        CertificateType = 11, CertificateRequestType = 13, CertificateVerifyType = 15, FinishedType = 20, KeyUpdateType = 24;

    /// <summary>The QUIC errors the tests expect (RFC 9001 4.8: CRYPTO_ERROR is 0x0100 plus the alert).</summary>
    private const uint UnexpectedMessage = TlsEngine.QuicCryptoError + 10, MissingExtension = TlsEngine.QuicCryptoError + 109,
        NoApplicationProtocol = TlsEngine.QuicCryptoError + 120, ProtocolVersion = TlsEngine.QuicCryptoError + 70,
        InternalError = TlsEngine.QuicCryptoError + 80, CertificateRequired = TlsEngine.QuicCryptoError + 116,
        DecryptError = TlsEngine.QuicCryptoError + 51, EchRequired = TlsEngine.QuicCryptoError + 121;

    /// <summary>The message types of one level's stream.</summary>
    /// <param name="chunks">A side's chunks.</param>
    /// <param name="level">The level.</param>
    /// <returns>Each message's type, in order.</returns>
    private static byte[] Types(IEnumerable<(int Level, byte[] Octets)> chunks, int level) =>
        [.. TlsQuic.Messages(TlsQuic.Stream(chunks, level)).Select(m => m.Type)];

    /// <summary>
    /// A level's secrets equal across the two sides - the client's write the server's read and the reverse - each of
    /// the suite's hash length with the slot's rest zeros, under the suite.
    /// </summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    /// <param name="level">The level.</param>
    /// <param name="suite">The suite negotiated.</param>
    private static void AssertSecrets(TlsClientHarness client, TlsServerHarness server, int level, ushort suite)
    {
        int length = suite == 0x1302 ? 48 : 32;
        foreach (int write in (int[])[0, 1])
        {
            (int Answer, byte[] Secret, uint Suite) c = client.QuicSecret(level, write);
            (int Answer, byte[] Secret, uint Suite) s = server.QuicSecret(level, 1 - write);
            Assert.Equal((length, (uint)suite), (c.Answer, c.Suite));
            Assert.Equal((length, (uint)suite), (s.Answer, s.Suite));
            Assert.Equal(c.Secret, s.Secret);
            Assert.All(c.Secret[length..], b => Assert.Equal(0, b));
        }
    }

    /// <summary>An edit of the first chunk one side sends at one level (the rest pass as they are).</summary>
    /// <param name="fromClient">Whose chunk.</param>
    /// <param name="level">Its level.</param>
    /// <param name="change">What it becomes (null: dropped).</param>
    /// <returns>The pump's edit.</returns>
    private static QuicPump.Edit First(bool fromClient, int level, Func<byte[], byte[]?> change)
    {
        bool done = false;
        return (client, l, octets) =>
        {
            if (done || client != fromClient || l != level)
            {
                return octets;
            }

            done = true;
            return change(octets);
        };
    }

    /// <summary>A chunk whose first message is EncryptedExtensions, that message's extensions changed (the rest of the
    /// chunk kept: the server's flight follows it).</summary>
    /// <param name="chunk">The server's first Handshake chunk.</param>
    /// <param name="change">The change to the extensions.</param>
    /// <returns>The chunk.</returns>
    private static byte[] EditEncryptedExtensions(byte[] chunk, Func<List<(ushort Type, byte[] Data)>, IEnumerable<(ushort Type, byte[] Data)>> change)
    {
        Assert.Equal(EncryptedExtensionsType, chunk[0]);
        int length = (chunk[1] << 16) | (chunk[2] << 8) | chunk[3];
        List<(ushort Type, byte[] Data)> extensions = TlsQuic.ReadBlock(chunk.AsSpan(4, length), out _);
        return [.. TlsQuic.Message(EncryptedExtensionsType, TlsQuic.Block(change(extensions))), .. chunk[(4 + length)..]];
    }

    /// <summary>A chunk of NewSessionTickets with each one's extensions changed.</summary>
    /// <param name="chunk">The server's 1-RTT chunk.</param>
    /// <param name="change">The change to each ticket's extensions.</param>
    /// <returns>The chunk.</returns>
    private static byte[] EditTickets(byte[] chunk, Func<List<(ushort Type, byte[] Data)>, IEnumerable<(ushort Type, byte[] Data)>> change) =>
        [.. TlsQuic.Messages(chunk).SelectMany(m =>
        {
            Assert.Equal(NewSessionTicketType, m.Type);
            int at = 8 + 1 + m.Body[8];
            at += 2 + BinaryPrimitives.ReadUInt16BigEndian(m.Body.AsSpan(at));
            return TlsQuic.Message(m.Type, [.. m.Body[..at], .. TlsQuic.Block(change(TlsQuic.ReadBlock(m.Body.AsSpan(at), out _)))]);
        })];

    /// <summary>A full handshake's session from a QUIC server allowing 0-RTT (the client's first ticket's).</summary>
    /// <param name="world">The world.</param>
    /// <param name="context">The server's early-data context (null: the world's).</param>
    /// <returns>The session.</returns>
    private static byte[] QuicSession(QuicWorld world, byte[]? context = null)
    {
        using TlsServerHarness server = world.Server(maxEarlyData: 16384, context: context);
        using TlsClientHarness client = world.Client();
        QuicPump.Seen seen = QuicPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, seen.Why);
        Assert.NotEmpty(client.Sessions);
        return client.Sessions[0];
    }

    /// <summary>The suites and groups of the full handshakes: every suite, and groups of each kind (ECDHE, ML-KEM's
    /// hybrid, FFDHE).</summary>
    /// <returns>The pairs.</returns>
    public static TheoryData<ushort, ushort> SuitesAndGroups() => new()
    {
        { 0x1301, TlsEngine.X25519 },
        { 0x1302, TlsEngine.Secp384r1 },
        { 0x1303, TlsEngine.X25519MlKem768 },
        { 0x1301, TlsEngine.Ffdhe2048 },
    };

    /// <summary>
    /// A full handshake level by level. The client's hello goes alone at Initial - an empty legacy_session_id (no
    /// compatibility mode), TLS 1.3 alone, our transport parameters where TCP's record_size_limit goes, the protocols -
    /// with no 0-RTT secret and no peer parameters yet. Then each level's stream holds whole messages and only its own:
    /// the hellos at Initial, the flights at Handshake (no change_cipher_spec anywhere), the tickets at 1-RTT, nothing at
    /// 0-RTT. EncryptedExtensions carries the server's parameters and no record_size_limit. Each level's secrets are
    /// equal across, of the suite's hash length, and are the key log's traffic secrets for that level and direction;
    /// the parameters, the protocol, the version, the suite and the group are each side's as the other sent them.
    /// </summary>
    /// <param name="suite">The one suite both offer.</param>
    /// <param name="group">The one group both offer.</param>
    [Theory]
    [MemberData(nameof(SuitesAndGroups))]
    [Requirement("RFC9001-4.2-3#1", "RFC9001-8.2-5#1", "RFC9001-8.4-2#1", "RFC9001-8.1-1", "RFC9001-4.4-2", "RFC9001-5.3-2",
        "RFC9001-4-1")]
    public void HandsOverEachLevelsBytesAndSecrets(ushort suite, ushort group)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var book = new KeyLogBook();
        using TlsServerHarness server = world.Server(suites: [suite], groups: [group]);
        using TlsClientHarness client = world.Client(suites: [suite], groups: [group], configure: c => book.Install(c));
        Assert.Equal(0, client.InitAnswer);

        (int Level, byte[] Octets) first = TlsQuic.Peek(client.ConnectionPointer)!.Value;
        Assert.Equal(Initial, first.Level);
        QuicHello hello = QuicHello.Read(first.Octets);
        Assert.Empty(hello.SessionId);
        Assert.Equal([2, 0x03, 0x04], hello.Extensions.Single(e => e.Type == 43).Data);
        Assert.DoesNotContain(hello.Extensions, e => e.Type == 28);
        Assert.Equal(world.ClientParams, hello.Extensions.Single(e => e.Type == TlsEngine.ExtensionQuicTransportParameters).Data);
        Assert.Equal(Protocols.Extension("h3"), hello.Extensions.Single(e => e.Type == 16).Data);
        Assert.Equal(0, client.QuicSecret(Early, 1).Answer);
        Assert.Equal(0, client.QuicSecret(Handshake, 0).Answer);
        Assert.Equal(-1, client.QuicParams().Answer);
        Assert.Equal(-1, server.QuicParams().Answer);

        QuicPump.Seen seen = QuicPump.Run(client, server);
        Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
        Assert.Equal([ClientHelloType], Types(seen.ClientSent, Initial));
        Assert.Equal([FinishedType], Types(seen.ClientSent, Handshake));
        Assert.DoesNotContain(seen.ClientSent, c => c.Level is Early or Application);
        Assert.Equal([ServerHelloType], Types(seen.ServerSent, Initial));
        Assert.Equal([EncryptedExtensionsType, CertificateType, CertificateVerifyType, FinishedType], Types(seen.ServerSent, Handshake));
        Assert.Equal([NewSessionTicketType, NewSessionTicketType], Types(seen.ServerSent, Application));
        Assert.DoesNotContain(seen.ServerSent, c => c.Level == Early);
        Assert.Equal(2, seen.ClientTickets);
        Assert.Equal(2, client.Sessions.Count);

        List<(ushort Type, byte[] Data)> ee = TlsQuic.ReadBlock(TlsQuic.Messages(TlsQuic.Stream(seen.ServerSent, Handshake))[0].Body, out _);
        Assert.Equal(world.ServerParams, ee.Single(e => e.Type == TlsEngine.ExtensionQuicTransportParameters).Data);
        Assert.DoesNotContain(ee, e => e.Type == 28);
        Assert.Equal(Protocols.Extension("h3"), ee.Single(e => e.Type == 16).Data);

        AssertSecrets(client, server, Handshake, suite);
        AssertSecrets(client, server, Application, suite);
        Assert.Equal(0, server.QuicSecret(Early, 0).Answer);
        Assert.Equal(0, client.QuicSecret(Early, 1).Answer);
        int length = suite == 0x1302 ? 48 : 32;
        Assert.Equal(book.Secret("CLIENT_HANDSHAKE_TRAFFIC_SECRET"), client.QuicSecret(Handshake, 1).Secret[..length]);
        Assert.Equal(book.Secret("SERVER_HANDSHAKE_TRAFFIC_SECRET"), client.QuicSecret(Handshake, 0).Secret[..length]);
        Assert.Equal(book.Secret("CLIENT_TRAFFIC_SECRET_0"), client.QuicSecret(Application, 1).Secret[..length]);
        Assert.Equal(book.Secret("SERVER_TRAFFIC_SECRET_0"), client.QuicSecret(Application, 0).Secret[..length]);
        // the suite's pointer may be NULL (the C header): the same answer and secret
        byte[] alone = new byte[48];
        fixed (byte* a = alone)
        {
            Assert.Equal(length, Native.Tls13QuicSecret(client.ConnectionPointer, Application, 0, a, null));
        }

        Assert.Equal(client.QuicSecret(Application, 0).Secret, alone);

        (int Answer, byte[]? Params) atClient = client.QuicParams(), atServer = server.QuicParams();
        Assert.Equal(0, atClient.Answer);
        Assert.Equal(world.ServerParams, atClient.Params);
        Assert.Equal(0, atServer.Answer);
        Assert.Equal(world.ClientParams, atServer.Params);
        Assert.Equal("h3", client.Alpn());
        Assert.Equal("h3", server.Alpn());
        Assert.Equal((0x0304, 0x0304), (client.Version(), server.Version()));
        Assert.Equal((2, (uint)suite, (uint)group), (client.Negotiated().Progress, client.Negotiated().Suite, client.Negotiated().Group));
        Assert.Equal((2, (uint)suite, (uint)group), (server.Negotiated().Progress, server.Negotiated().Suite, server.Negotiated().Group));
    }

    /// <summary>The slice sizes the stream is cut into.</summary>
    /// <returns>The sizes.</returns>
    public static TheoryData<int> Slices() => [1, 2, 3, 4, 5, 7, 64, 333, 1200];

    /// <summary>
    /// QUIC cuts CRYPTO data wherever its frames end: each level's stream given a slice at a time - one octet, a
    /// message header's worth and less, more - is gathered across calls into the same handshake, each call answering
    /// all it was given, with the same secrets on both sides; a client authenticated by a certificate, so the client's
    /// flight has three messages to cut too.
    /// </summary>
    /// <param name="slice">The most octets a call.</param>
    [Theory]
    [MemberData(nameof(Slices))]
    [Requirement("RFC9001-4.1.4-3#1")]
    public void GivesTheSameHandshakeWhateverTheSlices(int slice)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        TlsInteropTests.Credential clientCredential = TlsClientTests.Credential("p256");
        using TlsServerHarness server = world.Server(flags: TlsEngine.ClientAuthRequire);
        using TlsClientHarness client = world.Client(keyFile: clientCredential.Key, chain: [clientCredential.Certificate]);
        QuicPump.Seen seen = QuicPump.Run(client, server, slice);
        Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
        Assert.Equal([CertificateType, CertificateVerifyType, FinishedType], Types(seen.ClientSent, Handshake));
        Assert.All(seen.Client.Concat(seen.Server), r => Assert.True(r.Answer >= 0));
        ushort suite = (ushort)client.Negotiated().Suite;
        AssertSecrets(client, server, Handshake, suite);
        AssertSecrets(client, server, Application, suite);
        Assert.Equal(2, client.Sessions.Count);
    }

    /// <summary>
    /// A HelloRetryRequest keeps both sides at Initial: the server's answer is that message alone at Initial (no level
    /// moved, no secret made), the client's second hello goes at Initial again with the same transport parameters and
    /// still no session id, and the handshake then completes with the secrets equal and the server holding the
    /// parameters of the hello it answered.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.4-2#1", "RFC9001-8.2-5#1")]
    public void RetriesItsHelloAtTheInitialLevel()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsServerHarness server = world.Server(groups: [TlsEngine.Secp256r1]);
        using TlsClientHarness client = world.Client(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1);
        byte[] hello1 = client.QuicTake().Single(c => c.Level == Initial).Octets;
        TlsServerHarness.Received r = server.QuicReceive(Initial, hello1);
        Assert.Equal(hello1.Length, r.Answer);
        List<(int Level, byte[] Octets)> retry = server.QuicTake();
        Assert.Equal(Initial, Assert.Single(retry).Level);
        Assert.Equal([ServerHelloType], Types(retry, Initial));
        Assert.Equal(0, server.QuicSecret(Handshake, 0).Answer);
        Assert.Equal(0, server.QuicSecret(Handshake, 1).Answer);

        r = client.QuicReceive(Initial, retry[0].Octets);
        Assert.Equal(retry[0].Octets.Length, r.Answer);
        Assert.Equal(0, client.QuicSecret(Handshake, 0).Answer);
        List<(int Level, byte[] Octets)> second = client.QuicTake();
        Assert.Equal(Initial, Assert.Single(second).Level);
        QuicHello hello2 = QuicHello.Read(second[0].Octets);
        Assert.Empty(hello2.SessionId);
        Assert.Equal(world.ClientParams, hello2.Extensions.Single(e => e.Type == TlsEngine.ExtensionQuicTransportParameters).Data);

        r = server.QuicReceive(Initial, second[0].Octets);
        Assert.Equal(second[0].Octets.Length, r.Answer);
        QuicPump.Seen seen = QuicPump.Run(client, server);
        Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
        ushort suite = (ushort)client.Negotiated().Suite;
        AssertSecrets(client, server, Handshake, suite);
        AssertSecrets(client, server, Application, suite);
        Assert.Equal(TlsEngine.Secp256r1, (ushort)server.Negotiated().Group);
        Assert.Equal(world.ClientParams, server.QuicParams().Params);
    }

    /// <summary>
    /// 0-RTT over QUIC. The first server's tickets allow it with early_data's size 0xffffffff (QUIC bounds 0-RTT by its
    /// flow control) and their state says QUIC and holds the early-data context's SHA-256 (its first 16 octets); the
    /// client's session keeps 0xffffffff. Resumed with 0-RTT, the client's 0-RTT secret is there at once (the session's
    /// suite) and its hello goes alone - no change_cipher_spec - with early_data and the PSK last. A server of the same
    /// context accepts: its 0-RTT read secret is the client's write one, both sides report RESUMED and EARLY_ACCEPTED,
    /// EncryptedExtensions says early_data, and the client's Handshake stream is its Finished alone - no EndOfEarlyData -
    /// with the Handshake and 1-RTT secrets equal (the server's Finished check ran over a transcript without it).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.6.1-2#1", "RFC9001-8.3-2#1", "RFC9001-9.2-2")]
    public void ResumesWithZeroRttUnderTheSameContext()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] session;
        using (TlsServerHarness server1 = world.Server(maxEarlyData: 16384))
        using (TlsClientHarness client1 = world.Client())
        {
            QuicPump.Seen seen1 = QuicPump.Run(client1, server1);
            Assert.True(seen1.ClientConnected == 0 && seen1.ServerConnected == 0, seen1.Why);
            foreach ((byte type, byte[] body) in TlsQuic.Messages(TlsQuic.Stream(seen1.ServerSent, Application)))
            {
                Assert.Equal(NewSessionTicketType, type);
                int at = 8 + 1 + body[8];
                at += 2 + BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(at));
                (ushort extension, byte[] data) = Assert.Single(TlsQuic.ReadBlock(body.AsSpan(at), out _));
                Assert.Equal(42, extension);
                Assert.Equal([0xFF, 0xFF, 0xFF, 0xFF], data);
            }

            session = client1.Sessions[0];
            Assert.Equal(0xFFFFFFFFu, BinaryPrimitives.ReadUInt32LittleEndian(session.AsSpan(TlsSession.Early)));
            byte[] state = TlsResumptionTests.OpenTicket(TlsSession.TicketOf(session), world.Tickets.Added[^1].Secret);
            TicketState s = System.Runtime.InteropServices.MemoryMarshal.Read<TicketState>(state);
            Assert.Equal(TlsEngine.TicketQuic | TlsEngine.TicketEarlyData, s.Flags & (TlsEngine.TicketQuic | TlsEngine.TicketEarlyData));
            Assert.Equal(0xFFFFFFFFu, s.MaxEarlyData);
            byte[] context = new byte[16];
            new ReadOnlySpan<byte>(s.QuicContext, 16).CopyTo(context);
            // (4a-2) the context's hash in the first 12 octets, the QUIC version in the last 4 (unset here: 0)
            Assert.Equal([.. SHA256.HashData(world.Context)[..12], 0, 0, 0, 0], context);
        }

        using var book = new KeyLogBook();
        using TlsServerHarness server = world.Server(maxEarlyData: 16384);
        using TlsClientHarness client = world.Client(session: session, early: true, configure: c => book.Install(c));
        Assert.Equal(0, client.InitAnswer);
        ushort suite = BinaryPrimitives.ReadUInt16LittleEndian(session.AsSpan(TlsSession.Suite));
        (int Answer, byte[] Secret, uint Suite) early = client.QuicSecret(Early, 1);
        Assert.Equal((suite == 0x1302 ? 48 : 32, (uint)suite), (early.Answer, early.Suite));
        Assert.Equal(book.Secret("CLIENT_EARLY_TRAFFIC_SECRET"), early.Secret[..early.Answer]);
        Assert.Equal(0, client.QuicSecret(Early, 0).Answer);
        List<(int Level, byte[] Octets)> chunks = client.QuicTake();
        QuicHello hello = QuicHello.Read(Assert.Single(chunks).Octets);
        Assert.Equal(Initial, chunks[0].Level);
        Assert.Contains(hello.Extensions, e => e.Type == 42);
        Assert.Equal(41, hello.Extensions[^1].Type);

        TlsServerHarness.Received r = server.QuicReceive(Initial, chunks[0].Octets);
        Assert.Equal(chunks[0].Octets.Length, r.Answer);
        (int Answer, byte[] Secret, uint Suite) read = server.QuicSecret(Early, 0);
        Assert.Equal((early.Answer, early.Suite), (read.Answer, read.Suite));
        Assert.Equal(early.Secret, read.Secret);
        Assert.Equal(0, server.QuicSecret(Early, 1).Answer);

        QuicPump.Seen seen = QuicPump.Run(client, server);
        uint flags = TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted;
        Assert.True(seen.ClientConnected == flags && seen.ServerConnected == flags, seen.Why);
        Assert.Equal([FinishedType], Types(seen.ClientSent, Handshake));
        Assert.Equal([EncryptedExtensionsType, FinishedType], Types(seen.ServerSent, Handshake));
        List<(ushort Type, byte[] Data)> ee = TlsQuic.ReadBlock(TlsQuic.Messages(TlsQuic.Stream(seen.ServerSent, Handshake))[0].Body, out _);
        Assert.Empty(ee.Single(e => e.Type == 42).Data);
        AssertSecrets(client, server, Handshake, suite);
        AssertSecrets(client, server, Application, suite);
        Assert.Equal(early.Secret, client.QuicSecret(Early, 1).Secret);
    }

    /// <summary>
    /// 0-RTT refused where what it relied on may have changed - the resumption itself standing: a server of another
    /// early-data context (its settings changed: RFC 9001 4.6.2), a ticket naming the server's context but not issued
    /// over QUIC (forged: the flag is checked, not only the hash), a ticket issued over TCP offered over QUIC, and a
    /// QUIC ticket offered over TCP. Each handshake completes RESUMED with EARLY_REJECTED on both sides, and no 0-RTT
    /// read secret on the QUIC server.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.6.2-2#1")]
    public void RefusesZeroRttWhereItsTermsMayHaveChanged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        uint rejected = TlsEngine.EventResumed | TlsEngine.EventEarlyRejected;
        byte[] session = QuicSession(world);
        using (TlsServerHarness server = world.Server(maxEarlyData: 16384, context: "h3 settings v2"u8.ToArray()))
        using (TlsClientHarness client = world.Client(session: session, early: true))
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == rejected && seen.ServerConnected == rejected, seen.Why);
            Assert.Equal(0, server.QuicSecret(Early, 0).Answer);
            Assert.Equal([FinishedType], Types(seen.ClientSent, Handshake));
        }

        // a ticket naming this very context but not issued over QUIC (its state forged under the world's key, the QUIC
        // flag cleared): refused all the same - the context's hash alone does not say the ticket was QUIC's
        {
            (byte[] name, byte[] secret) = world.Tickets.Added[^1];
            byte[] state = TlsResumptionTests.OpenTicket(TlsSession.TicketOf(session), secret);
            TicketState s = MemoryMarshal.Read<TicketState>(state);
            s.Flags = (byte)(s.Flags & ~TlsEngine.TicketQuic);
            MemoryMarshal.Write(state, in s);
            byte[] ticket = TlsResumptionTests.SealTicket(state, name, secret);
            byte[] forged = [.. session[..TlsSession.Ticket], .. ticket];
            BitConverter.TryWriteBytes(forged.AsSpan(TlsSession.TicketLength), (ushort)ticket.Length);
            using TlsServerHarness server = world.Server(maxEarlyData: 16384);
            using TlsClientHarness client = world.Client(session: forged, early: true);
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == rejected && seen.ServerConnected == rejected, seen.Why);
            Assert.Equal(0, server.QuicSecret(Early, 0).Answer);
        }

        // a ticket of a record server (the same keys and protocol) over QUIC
        byte[] tcpSession;
        using (var server = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate], configure: c =>
        {
            world.Tickets.ServerSettings(16384)(c);
            c->Alpn = world.Alpn.Pointer;
            c->AlpnLength = (uint)world.Alpn.Length;
        }))
        using (var client = new TlsClientHarness(serverName: "localhost", configure: c =>
        {
            world.Tickets.ClientSettings()(c);
            c->Alpn = world.Alpn.Pointer;
            c->AlpnLength = (uint)world.Alpn.Length;
        }))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null);
            tcpSession = client.Sessions[0];
            Assert.Equal(16384u, BinaryPrimitives.ReadUInt32LittleEndian(tcpSession.AsSpan(TlsSession.Early)));
        }

        using (TlsServerHarness server = world.Server(maxEarlyData: 16384))
        using (TlsClientHarness client = world.Client(session: tcpSession, early: true))
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == rejected && seen.ServerConnected == rejected, seen.Why);
            Assert.Equal(0, server.QuicSecret(Early, 0).Answer);
        }

        // a QUIC ticket over TCP: its early data would be read as records, which it never was
        using (var server = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate], configure: c =>
        {
            world.Tickets.ServerSettings(16384)(c);
            c->Alpn = world.Alpn.Pointer;
            c->AlpnLength = (uint)world.Alpn.Length;
        }))
        using (var client = new TlsClientHarness(serverName: "localhost", session: session, resumeFlags: TlsEngine.ResumeEarlyData, configure: c =>
        {
            world.Tickets.ClientSettings()(c);
            c->Alpn = world.Alpn.Pointer;
            c->AlpnLength = (uint)world.Alpn.Length;
        }))
        {
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == rejected && seen.ServerConnected == rejected, $"{seen.ClientConnected} {seen.ServerConnected}");
        }
    }

    /// <summary>
    /// Client authentication in the handshake (RFC 9001 4.4's MAY): a server requiring a certificate asks in its flight
    /// at Handshake, the client's Certificate, CertificateVerify and Finished go at Handshake, the server keeps the
    /// client's chain, and the secrets are equal. A client without a key answers with an empty Certificate, which the
    /// requiring server refuses with certificate_required (CRYPTO_ERROR 0x0174); a server only requesting one connects.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.4-4#1", "RFC9001-4.4-4#2")]
    public void AuthenticatesTheClientInItsHandshake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        TlsInteropTests.Credential credential = TlsClientTests.Credential("p384");
        using (TlsServerHarness server = world.Server(flags: TlsEngine.ClientAuthRequire))
        using (TlsClientHarness client = world.Client(keyFile: credential.Key, chain: [credential.Certificate]))
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            Assert.Equal([EncryptedExtensionsType, CertificateRequestType, CertificateType, CertificateVerifyType, FinishedType],
                Types(seen.ServerSent, Handshake));
            Assert.Equal([CertificateType, CertificateVerifyType, FinishedType], Types(seen.ClientSent, Handshake));
            Assert.Equal(credential.Certificate, Assert.Single(server.PeerChain()));
            ushort suite = (ushort)client.Negotiated().Suite;
            AssertSecrets(client, server, Handshake, suite);
            AssertSecrets(client, server, Application, suite);
        }

        using (TlsServerHarness server = world.Server(flags: TlsEngine.ClientAuthRequire))
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.Equal(CertificateRequired, seen.ServerAlert);
            Assert.Empty(server.QuicTake());
        }

        using (TlsServerHarness server = world.Server(flags: TlsEngine.ClientAuthRequest))
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            Assert.Empty(server.PeerChain());
        }
    }

    /// <summary>
    /// No post-handshake authentication over QUIC: neither configuration may ask for it (config_init answers -1), a
    /// connected QUIC server's httpasm_tls13_request_certificate is refused with nothing queued, and a client receiving
    /// a CertificateRequest at 1-RTT fails PROTOCOL_VIOLATION, forgetting its secrets and queuing nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.4-5#1", "RFC9001-4.4-5#2", "RFC9001-4.4-5#3")]
    public void RefusesPostHandshakeAuthentication()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (TlsServerHarness refused = world.Server(flags: TlsEngine.ClientAuthPost))
        {
            Assert.Equal(-1, refused.ConfigAnswer);
        }

        using (TlsClientHarness refused = world.Client(flags: TlsEngine.ClientPostAuth))
        {
            Assert.Equal(-1, refused.ConfigAnswer);
        }

        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client();
        QuicPump.Seen seen = QuicPump.Run(client, server);
        Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
        Assert.Equal(-1, server.RequestCertificate());
        Assert.Empty(server.QuicTake());

        byte[] request = TlsQuic.Message(CertificateRequestType, [1, 0x42, .. TlsQuic.Block([(13, [0, 2, 0x04, 0x03])])]);
        TlsServerHarness.Received r = client.QuicReceive(Application, request);
        Assert.Equal((-1L, TlsEngine.EventFailed, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Kind, r.Event.Alert));
        Assert.Equal(0u, r.Event.Flags);
        Assert.Empty(client.QuicTake());
        Assert.Equal(0, client.QuicSecret(Application, 0).Answer);
        Assert.Equal(0, client.QuicSecret(Handshake, 1).Answer);
    }

    /// <summary>
    /// QUIC updates its keys itself (RFC 9001 6): httpasm_tls13_key_update refuses a QUIC connection of either role with
    /// nothing queued, and a TLS KeyUpdate received at 1-RTT fails either role with 0x010a (unexpected_message).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6-5#1", "RFC9001-6-5#2")]
    public void RefusesKeyUpdate()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        foreach (bool atClient in (bool[])[true, false])
        {
            using TlsServerHarness server = world.Server();
            using TlsClientHarness client = world.Client();
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            Assert.Equal(-1, client.KeyUpdate(true));
            Assert.Equal(-1, server.KeyUpdate(false));
            Assert.Empty(client.QuicTake());
            Assert.Empty(server.QuicTake());
            byte[] update = TlsQuic.Message(KeyUpdateType, [0]);
            TlsServerHarness.Received r = atClient ? client.QuicReceive(Application, update) : server.QuicReceive(Application, update);
            Assert.Equal((-1L, UnexpectedMessage), (r.Answer, r.Event.Alert));
        }
    }

    /// <summary>
    /// A ticket's early_data over QUIC is 0xffffffff or nothing (RFC 9001 4.6.1): a server without 0-RTT sends none
    /// (the client's sessions say 0), and a client reading any other size fails PROTOCOL_VIOLATION; a ticket without
    /// the extension is taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.6.1-2#1", "RFC9001-4.6.1-2#2")]
    public void HoldsTicketsToQuicsEarlyDataSize()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0, seen.Why);
            Assert.All(TlsQuic.Messages(TlsQuic.Stream(seen.ServerSent, Application)), m => Assert.Equal(NewSessionTicketType, m.Type));
            Assert.All(client.Sessions, s => Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(s.AsSpan(TlsSession.Early))));
        }

        using (TlsServerHarness server = world.Server(maxEarlyData: 100))
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(false, Application,
                chunk => EditTickets(chunk, e => e.Select(x => x.Type == 42 ? (x.Type, (byte[])[0, 0, 0x40, 0]) : x))));
            Assert.Equal(0u, seen.ClientConnected);
            Assert.Equal(TlsEngine.QuicProtocolViolation, seen.ClientAlert);
            Assert.Empty(client.Sessions);
        }

        using (TlsServerHarness server = world.Server(maxEarlyData: 100))
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(false, Application,
                chunk => EditTickets(chunk, e => e.Where(x => x.Type != 42))));
            Assert.Null(seen.ClientAlert);
            Assert.Equal(2, client.Sessions.Count);
            Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(client.Sessions[0].AsSpan(TlsSession.Early)));
        }
    }

    /// <summary>
    /// CRYPTO data at the wrong level is PROTOCOL_VIOLATION (RFC 9001 4.1.3): at any level but Initial before the
    /// server's hello (0-RTT's included: no CRYPTO frame goes in 0-RTT packets, 8.3), and octets left in a call after
    /// the message that moved the level on - after the ClientHello and after the client's Finished at the server,
    /// after the ServerHello and after the server's Finished at the client. A HelloRetryRequest moves no level, so
    /// octets after it are TLS's own error (unexpected_message, 0x010a). After a failure each call answers it again,
    /// nothing queued; an empty call takes nothing and fails nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.1.3-10.2#2", "RFC9001-4.1.3-10.3", "RFC9001-8.3-2#2")]
    public void RefusesCryptoDataAtTheWrongLevel()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        foreach (int level in (int[])[Early, Handshake, Application, 4, -1])
        {
            using TlsClientHarness client = world.Client();
            client.QuicTake();
            TlsServerHarness.Received empty = client.QuicReceive(level, []);
            Assert.Equal((0L, TlsEngine.EventNone), (empty.Answer, empty.Event.Kind));
            TlsServerHarness.Received r = client.QuicReceive(level, [2, 0, 0, 0]);
            Assert.Equal((-1L, TlsEngine.EventFailed, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Kind, r.Event.Alert));
            r = client.QuicReceive(Initial, [2, 0, 0, 0]);
            Assert.Equal((-1L, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Alert));
            Assert.Empty(client.QuicTake());

            using TlsServerHarness server = world.Server();
            r = server.QuicReceive(level, [1, 0, 0, 0]);
            Assert.Equal((-1L, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Alert));
            Assert.Empty(server.QuicTake());
        }

        // the server: a ClientHello and an octet more
        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            byte[] hello = client.QuicTake()[0].Octets;
            TlsServerHarness.Received r = server.QuicReceive(Initial, [.. hello, 0]);
            Assert.Equal((-1L, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Alert));
            Assert.Empty(server.QuicTake());
        }

        // the client: a ServerHello and an octet more; then (another pair) the server's flight and an octet more
        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(false, Initial, chunk => [.. chunk, 8]));
            Assert.Equal(TlsEngine.QuicProtocolViolation, seen.ClientAlert);
            Assert.Equal(0, client.QuicSecret(Handshake, 0).Answer);
        }

        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server, edit: (fromClient, level, chunk) =>
                !fromClient && level == Handshake && TlsQuic.Messages(chunk)[^1].Type == FinishedType ? [.. chunk, 4] : chunk);
            Assert.Equal(TlsEngine.QuicProtocolViolation, seen.ClientAlert);
            Assert.Null(seen.ClientConnected);
        }

        // the server: the client's Finished and an octet more
        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(true, Handshake, chunk => [.. chunk, 20]));
            Assert.Equal(TlsEngine.QuicProtocolViolation, seen.ServerAlert);
            Assert.Null(seen.ServerConnected);
        }

        // a HelloRetryRequest and an octet more: no level moved, TLS's own rule
        using (TlsServerHarness server = world.Server(groups: [TlsEngine.Secp256r1]))
        using (TlsClientHarness client = world.Client(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1))
        {
            QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(false, Initial, chunk => [.. chunk, 2]));
            Assert.Equal(UnexpectedMessage, seen.ClientAlert);
            TlsServerHarness.Received again = client.QuicReceive(Initial, [1]);
            Assert.Equal((-1L, UnexpectedMessage), (again.Answer, again.Event.Alert));
        }
    }

    /// <summary>
    /// (M4 step 12a) A level moved past takes no octet beyond what its flow brought (RFC 9001 4.1.3-10.2#1): the client
    /// takes the server's ServerHello at Initial - its Handshake level installed - and an octet more at Initial in a later
    /// call, past the end of that flow, is PROTOCOL_VIOLATION (10.2#2); the server likewise once the client's Finished
    /// moved it to 1-RTT, an octet more at Handshake.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.1.3-10.2#1")]
    public void RefusesNewOctetsAtALevelItMovedPast()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            byte[] hello = client.QuicTake().Single(c => c.Level == Initial).Octets;
            Assert.Equal(hello.Length, server.QuicReceive(Initial, hello).Answer);
            byte[] serverHello = server.QuicTake().Single(c => c.Level == Initial).Octets;
            Assert.Equal(serverHello.Length, client.QuicReceive(Initial, serverHello).Answer);
            Assert.True(client.QuicSecret(Handshake, 0).Answer > 0);                   // the Handshake level installed
            TlsServerHarness.Received r = client.QuicReceive(Initial, [2]);
            Assert.Equal((-1L, TlsEngine.EventFailed, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Kind, r.Event.Alert));
        }

        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            TlsServerHarness.Received r = server.QuicReceive(Handshake, [20]);
            Assert.Equal((-1L, TlsEngine.EventFailed, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Kind, r.Event.Alert));
        }
    }

    /// <summary>
    /// (M4 step 12a) A ClientHello is not refused for a suite the server does not take (RFC 9001 5.3-3): the client's hello
    /// with TLS_AES_128_CCM_8_SHA256 - which QUIC never takes - and a GREASE suite put first is taken whole, and the server
    /// answers with a ServerHello naming one of the TLS 1.3 suites it does take. (The client's own transcript differs from
    /// the hello the server read, so the handshake stops there.)
    /// </summary>
    [Fact]
    [Requirement("RFC9001-5.3-3")]
    public void PassesOverSuitesItDoesNotTake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client();
        QuicHello hello = QuicHello.Read(client.QuicTake().Single(c => c.Level == Initial).Octets);
        byte[] suites = [0x13, 0x05, 0xEA, 0xEA, .. hello.Suites[2..]];
        byte[] changed = (hello with { Suites = [(byte)(suites.Length >> 8), (byte)suites.Length, .. suites] }).Write();
        TlsServerHarness.Received r = server.QuicReceive(Initial, changed);
        Assert.Equal((long)changed.Length, r.Answer);
        byte[] serverHello = server.QuicTake().Single(c => c.Level == Initial).Octets;
        Assert.Equal(2, serverHello[0]);                                               // a ServerHello
        int at = 4 + 2 + 32;                                                           // its legacy_session_id_echo
        at += 1 + serverHello[at];
        ushort suite = BinaryPrimitives.ReadUInt16BigEndian(serverHello.AsSpan(at));
        Assert.InRange(suite, (ushort)0x1301, (ushort)0x1303);
    }

    /// <summary>
    /// No compatibility mode over QUIC (RFC 9001 8.4): a ClientHello with a legacy_session_id fails the server
    /// PROTOCOL_VIOLATION - the SHOULD taken as a MUST, QUIC clients sending none - with nothing queued.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.4-2#2")]
    public void RefusesALegacySessionId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        foreach (int length in (int[])[1, 32])
        {
            using TlsServerHarness server = world.Server();
            using TlsClientHarness client = world.Client();
            QuicHello edited = QuicHello.Read(client.QuicTake()[0].Octets) with { SessionId = RandomNumberGenerator.GetBytes(length) };
            TlsServerHarness.Received r = server.QuicReceive(Initial, edited.Write());
            Assert.Equal((-1L, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Alert));
            Assert.Empty(server.QuicTake());
        }
    }

    /// <summary>
    /// The transport parameters are opaque to TLS and carried exactly: none at all (an empty extension), and the most
    /// we take, HTTPASM_TLS_QUIC_PARAMS_MAX octets, both ways; each side reports the other's.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.2-5#1")]
    public void CarriesTheTransportParametersBothWays()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        foreach (int length in (int[])[0, 1, TlsEngine.QuicParamsMax])
        {
            byte[] fromClient = RandomNumberGenerator.GetBytes(length), fromServer = RandomNumberGenerator.GetBytes(length);
            using TlsServerHarness server = world.Server(parameters: fromServer);
            using TlsClientHarness client = world.Client(parameters: fromClient);
            Assert.Equal(0, client.InitAnswer);
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            Assert.Equal(fromServer, client.QuicParams().Params);
            Assert.Equal(fromClient, server.QuicParams().Params);
        }
    }

    /// <summary>
    /// The transport parameters are required and held to our room (RFC 9001 8.2): a ClientHello without them fails
    /// the server and an EncryptedExtensions without them the client, missing_extension (0x016d); more than
    /// HTTPASM_TLS_QUIC_PARAMS_MAX octets fail either TRANSPORT_PARAMETER_ERROR - nothing queued, nothing taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.2-5#2")]
    public void RequiresTheTransportParametersWithinOurRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] tooMany = RandomNumberGenerator.GetBytes(TlsEngine.QuicParamsMax + 1);
        foreach (byte[]? replaced in (byte[]?[])[null, tooMany])
        {
            uint expected = replaced is null ? MissingExtension : TlsEngine.QuicTransportParameterError;
            using (TlsServerHarness server = world.Server())
            using (TlsClientHarness client = world.Client())
            {
                byte[] hello = QuicHello.Read(client.QuicTake()[0].Octets).With(TlsEngine.ExtensionQuicTransportParameters, replaced).Write();
                TlsServerHarness.Received r = server.QuicReceive(Initial, hello);
                Assert.Equal((-1L, expected), (r.Answer, r.Event.Alert));
                Assert.Empty(server.QuicTake());
                Assert.Equal(-1, server.QuicParams().Answer);
            }

            using (TlsServerHarness server = world.Server())
            using (TlsClientHarness client = world.Client())
            {
                QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(false, Handshake, chunk => EditEncryptedExtensions(chunk,
                    e => replaced is null ? e.Where(x => x.Type != TlsEngine.ExtensionQuicTransportParameters)
                        : e.Select(x => x.Type == TlsEngine.ExtensionQuicTransportParameters ? (x.Type, replaced) : x))));
                Assert.Equal(expected, seen.ClientAlert);
                Assert.Equal(-1, client.QuicParams().Answer);
                Assert.DoesNotContain(seen.ClientSent, c => c.Level == Handshake);
            }
        }
    }

    /// <summary>
    /// QUIC's extension never crosses into TCP (RFC 9001 8.2): a record client's hello carries none, a record server
    /// reading one in a ClientHello fails unsupported_extension with that alert queued, and a record client reading
    /// one in a server's EncryptedExtensions (the tests' own server) fails unsupported_extension as any unsolicited
    /// extension.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.2-7#1", "RFC9001-8.2-7#2")]
    public void RefusesTheTransportParametersOverTcp()
    {
        Platform.RequireLinuxX64();
        using (var server = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate]))
        using (var client = new TlsClientHarness())
        {
            byte[] record = client.TakeOutput();
            byte[] message = record[5..];
            Assert.DoesNotContain(QuicHello.Read(message).Extensions, e => e.Type == TlsEngine.ExtensionQuicTransportParameters);
            byte[] edited = QuicHello.Read(message).With(TlsEngine.ExtensionQuicTransportParameters, TlsQuic.ClientParameters()).Write();
            TlsServerHarness.Received r = server.Receive([22, 3, 1, (byte)(edited.Length >> 8), (byte)edited.Length, .. edited]);
            Assert.Equal((-1L, 110u), (r.Answer, r.Event.Alert));
            byte[] alert = server.TakeOutput();
            Assert.Equal([21, 0, 2, 2, 110], (byte[])[alert[0], .. alert[3..]]);
        }

        var script = new TlsTestServer();
        script.EncryptedExtensions.Add((TlsEngine.ExtensionQuicTransportParameters, TlsQuic.ServerParameters()));
        using (script)
        using (var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1))
        {
            List<TlsServerHarness.Received> answers = client.ReceiveAll(script.Answer(client.TakeOutput()));
            Assert.Equal(110u, answers[^1].Event.Alert);
            Assert.Equal(TlsEngine.EventFailed, answers[^1].Event.Kind);
        }
    }

    /// <summary>
    /// QUIC requires a protocol (RFC 9001 8.1): a QUIC configuration of either role without protocols is refused, and
    /// a handshake that agrees on none fails with no_application_protocol (0x0178) - the server when the client offers
    /// none it has or none at all, the client when the server's EncryptedExtensions names none.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.1-1", "RFC9001-8.1-2#1", "RFC9001-8.1-2#2", "RFC9001-8.1-3#3")]
    public void NegotiatesAProtocolOrFails()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (TlsServerHarness refused = world.Server(configure: c =>
        {
            c->Alpn = null;
            c->AlpnLength = 0;
        }))
        {
            Assert.Equal(-1, refused.ConfigAnswer);
        }

        using (TlsClientHarness refused = world.Client(configure: c =>
        {
            c->Alpn = null;
            c->AlpnLength = 0;
        }))
        {
            Assert.Equal(-1, refused.ConfigAnswer);
        }

        using var other = new NativeOctets(Protocols.List("hq-interop"));
        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client(configure: c =>
        {
            c->Alpn = other.Pointer;
            c->AlpnLength = (uint)other.Length;
        }))
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.Equal(NoApplicationProtocol, seen.ServerAlert);
            Assert.Empty(seen.ServerSent);
        }

        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            byte[] hello = QuicHello.Read(client.QuicTake()[0].Octets).With(16, null).Write();
            TlsServerHarness.Received r = server.QuicReceive(Initial, hello);
            Assert.Equal((-1L, NoApplicationProtocol), (r.Answer, r.Event.Alert));
        }

        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(false, Handshake, chunk => EditEncryptedExtensions(chunk, e => e.Where(x => x.Type != 16))));
            Assert.Equal(NoApplicationProtocol, seen.ClientAlert);
        }
    }

    /// <summary>
    /// TLS 1.3 alone over QUIC (RFC 9001 4.2): the client offers no other version (its hello's supported_versions is
    /// 0x0304 alone, its suites TLS 1.3's), a QUIC server configuration may not be TLS 1.2's, and a QUIC server reading
    /// a hello that offers TLS 1.2 alone fails protocol_version (0x0146) - also where the name in it switches the connection to
    /// a configuration of TCP's, which speaks TLS 1.2 there.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.2-3#1", "RFC9001-4.2-3#2")]
    public void NeverOffersNorAnswersTls12()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (TlsServerHarness refused = world.Server(flags: TlsEngine.Tls12Only))
        {
            Assert.Equal(-1, refused.ConfigAnswer);
        }

        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client();
        QuicHello hello = QuicHello.Read(client.QuicTake()[0].Octets);
        Assert.Equal([2, 0x03, 0x04], hello.Extensions.Single(e => e.Type == 43).Data);
        Assert.All(Enumerable.Range(0, (hello.Suites.Length - 2) / 2), i => Assert.Equal(0x13, hello.Suites[2 + (2 * i)]));
        TlsServerHarness.Received r = server.QuicReceive(Initial, hello.With(43, [2, 0x03, 0x03]).Write());
        Assert.Equal((-1L, ProtocolVersion), (r.Answer, r.Event.Alert));

        using var tcp = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate]);
        using var sni = new SniScript { Decide = _ => (0, (nint)tcp.ConfigPointer) };
        using TlsServerHarness switching = world.Server(configure: c => sni.Install(c));
        r = switching.QuicReceive(Initial, hello.With(43, [2, 0x03, 0x03]).Write());
        Assert.Equal((-1L, ProtocolVersion), (r.Answer, r.Event.Alert));
        Assert.Equal(["localhost"], sni.Names);
    }

    /// <summary>
    /// Secrets end when QUIC discards them (RFC 9001 4.9): httpasm_tls13_quic_discard wipes a level's two, the others
    /// kept, and the handshake goes on with the engine's own copies (the server's tickets still go at 1-RTT after both
    /// sides discarded Handshake and 0-RTT); a level outside 0-RTT..1-RTT is nothing. A failed connection forgets
    /// every secret, and a wiped one leaves no octet of the connection or its memory, the QUIC span included.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.9.2-1", "RFC9001-4.9.3-2")]
    public void ForgetsSecretsWhenDiscardedOrFailed()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] session = QuicSession(world);
        using (TlsServerHarness server = world.Server(maxEarlyData: 16384))
        using (TlsClientHarness client = world.Client(session: session, early: true))
        {
            // the server's flight, then the discards QUIC makes - the client's 0-RTT key once it installs 1-RTT's
            QuicPump.Seen seen = QuicPump.Run(client, server, rounds: 1);
            Assert.True(client.QuicSecret(Application, 1).Answer > 0);
            client.QuicDiscard(Early);
            Assert.Equal(0, client.QuicSecret(Early, 1).Answer);
            foreach (int level in (int[])[Initial, 4, -1, 100])
            {
                byte[] before = client.MemoryOctets();
                client.QuicDiscard(level);
                Assert.Equal(before, client.MemoryOctets());
            }

            Assert.True(client.QuicSecret(Handshake, 0).Answer > 0);
            seen = QuicPump.Run(client, server);
            Assert.True(seen.ServerConnected is not null, seen.Why);
            // the secrets discarded are gone from the connections' memory (the QUIC span holds them there), not only
            // unreported: each searched for before and after
            byte[][] handshake = [.. ((int[])[0, 1]).Select(w => client.QuicSecret(Handshake, w).Secret[..client.QuicSecret(Handshake, w).Answer])];
            byte[] serverEarly = server.QuicSecret(Early, 0).Secret[..server.QuicSecret(Early, 0).Answer];
            Assert.All(handshake, s => Assert.True(client.MemoryOctets().AsSpan().IndexOf(s) >= 0));
            Assert.True(server.MemoryOctets().AsSpan().IndexOf(serverEarly) >= 0);
            server.QuicDiscard(Early);
            server.QuicDiscard(Handshake);
            client.QuicDiscard(Handshake);
            Assert.All(handshake, s => Assert.True(client.MemoryOctets().AsSpan().IndexOf(s) < 0));
            Assert.All(handshake, s => Assert.True(server.MemoryOctets().AsSpan().IndexOf(s) < 0));
            Assert.True(server.MemoryOctets().AsSpan().IndexOf(serverEarly) < 0);
            foreach (int write in (int[])[0, 1])
            {
                Assert.Equal(0, server.QuicSecret(Handshake, write).Answer);
                Assert.Equal(0, client.QuicSecret(Handshake, write).Answer);
                Assert.Equal(0, server.QuicSecret(Early, write).Answer);
                Assert.True(client.QuicSecret(Application, write).Answer > 0);
            }

            ushort suite = (ushort)client.Negotiated().Suite;
            AssertSecrets(client, server, Application, suite);
            client.QuicDiscard(Application);
            Assert.Equal(0, client.QuicSecret(Application, 0).Answer);
            Assert.Equal(0, client.QuicSecret(Application, 1).Answer);
        }

        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0, seen.Why);
            (int Answer, byte[] Secret, uint Suite) written = client.QuicSecret(Application, 1);
            byte[] application = written.Secret[..written.Answer];
            Assert.True(client.MemoryOctets().AsSpan().IndexOf(application) >= 0);
            TlsServerHarness.Received r = client.QuicReceive(Handshake, [20, 0, 0, 0]);
            Assert.Equal((-1L, TlsEngine.QuicProtocolViolation), (r.Answer, r.Event.Alert));
            foreach (int level in (int[])[Early, Handshake, Application])
            {
                Assert.Equal(0, client.QuicSecret(level, 0).Answer);
                Assert.Equal(0, client.QuicSecret(level, 1).Answer);
            }

            // forgotten in the span too (RFC 9846 6: a failed connection's secrets), not only unreported
            Assert.True(client.MemoryOctets().AsSpan().IndexOf(application) < 0);

            (byte[] connection, byte[] memory) = client.WipeAndRead();
            Assert.All(connection, b => Assert.Equal(0, b));
            Assert.All(memory, b => Assert.Equal(0, b));
            (connection, memory) = server.WipeAndRead();
            Assert.All(connection, b => Assert.Equal(0, b));
            Assert.All(memory, b => Assert.Equal(0, b));
        }
    }

    /// <summary>
    /// The record calls refuse a QUIC connection and the QUIC calls a record one: httpasm_tls13_receive fails a QUIC
    /// connection internal_error (0x0150, nothing queued), _send, _send_to, _close, _key_update and
    /// _request_certificate answer -1; on a record connection _quic_receive fails it internal_error (its alert queued as
    /// a record's), _quic_output answers 0 with *level -1 and *out NULL, _quic_secret -1 with its outputs untouched,
    /// _quic_params -1, _quic_discard and _quic_output_done nothing. _quic_secret also refuses a level outside
    /// 0-RTT..1-RTT and a direction other than 0 and 1.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.8-3")]
    public void KeepsTheQuicAndRecordCallsApart()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (TlsServerHarness server = world.Server())
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            Assert.Equal(-1, client.Send("data"u8));
            Assert.Equal(-1, server.SendTo("data"u8, 4096).Answer);
            Assert.Equal(-1, client.Close());
            Assert.Equal(-1, server.KeyUpdate(true));
            Assert.Equal(-1, server.RequestCertificate());
            foreach ((int level, int write) in ((int, int)[])[(Initial, 0), (4, 1), (-1, 0), (Handshake, 2), (Application, -1)])
            {
                (int Answer, byte[] Secret, uint Suite) s = client.QuicSecret(level, write);
                Assert.Equal(-1, s.Answer);
                Assert.All(s.Secret, b => Assert.Equal(0xA5, b));
                Assert.Equal(0xA5A5A5A5u, s.Suite);
            }

            Assert.Empty(client.QuicTake());
            TlsServerHarness.Received r = client.Receive([23, 3, 3, 0, 1, 0]);
            Assert.Equal((-1L, InternalError), (r.Answer, r.Event.Alert));
            Assert.Empty(client.QuicTake());
        }

        using (var server = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate]))
        using (var client = new TlsClientHarness())
        {
            TlsConnection* c = client.ConnectionPointer;
            int level = 77;
            byte* output = (byte*)1;
            Assert.Equal(0u, Native.Tls13QuicOutput(c, &level, &output));
            Assert.Equal((-1, 0L), (level, (long)output));
            Native.Tls13QuicOutputDone(c, 5);
            Native.Tls13QuicDiscard(c, Handshake);
            (int Answer, byte[] Secret, uint Suite) s = client.QuicSecret(Handshake, 1);
            Assert.Equal((-1, 0xA5A5A5A5u), (s.Answer, s.Suite));
            Assert.All(s.Secret, b => Assert.Equal(0xA5, b));
            Assert.Equal(-1, client.QuicParams().Answer);
            Assert.Equal(22, client.Peek()[0]);
            TlsServerHarness.Received r = server.QuicReceive(Initial, client.TakeOutput()[5..]);
            Assert.Equal((-1L, 80u), (r.Answer, r.Event.Alert));
            Assert.Equal([21, 3, 3, 0, 2, 2, 80], server.TakeOutput());
        }
    }

    /// <summary>
    /// httpasm_tls13_quic_output and _output_done: a chunk stays until taken, the same answer on every call; part of one
    /// taken leaves the rest at the same level (its octets after the ones taken), a count past the chunk takes that
    /// chunk whole and no more, and everything taken leaves nothing.
    /// </summary>
    [Fact]
    public void TakesItsOutputWholeOrInPart()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client();
        server.QuicReceive(Initial, client.QuicTake()[0].Octets);
        TlsConnection* c = server.ConnectionPointer;
        (int Level, byte[] Octets) first = TlsQuic.Peek(c)!.Value;
        Assert.Equal(first.Octets, TlsQuic.Peek(c)!.Value.Octets);
        Assert.Equal(Initial, first.Level);
        Native.Tls13QuicOutputDone(c, 10);
        (int Level, byte[] Octets) rest = TlsQuic.Peek(c)!.Value;
        Assert.Equal((Initial, first.Octets[10..]), (rest.Level, rest.Octets), new TupleBytes());
        Native.Tls13QuicOutputDone(c, (nuint)rest.Octets.Length - 1);
        rest = TlsQuic.Peek(c)!.Value;
        Assert.Equal((Initial, first.Octets[^1..]), (rest.Level, rest.Octets), new TupleBytes());
        Native.Tls13QuicOutputDone(c, 1_000_000);
        (int Level, byte[] Octets) flight = TlsQuic.Peek(c)!.Value;
        Assert.Equal(Handshake, flight.Level);
        Assert.Equal(EncryptedExtensionsType, flight.Octets[0]);
        List<(int Level, byte[] Octets)> all = server.QuicTake();
        Assert.Equal(flight.Octets, all[0].Octets);
        Assert.All(all, x => Assert.Equal(Handshake, x.Level));
        Assert.Null(TlsQuic.Peek(c));
        Native.Tls13QuicOutputDone(c, 7);
        Assert.Null(TlsQuic.Peek(c));
    }

    /// <summary>Compares (level, octets) pairs by the octets' contents.</summary>
    private sealed class TupleBytes : IEqualityComparer<(int, byte[])>
    {
        /// <inheritdoc/>
        public bool Equals((int, byte[]) x, (int, byte[]) y) => x.Item1 == y.Item1 && x.Item2.AsSpan().SequenceEqual(y.Item2);

        /// <inheritdoc/>
        public int GetHashCode((int, byte[]) obj) => obj.Item1;
    }

    /// <summary>
    /// A flight larger than a chunk (TE_QUIC_CHUNK, 16,384 octets): the server's chain of a leaf and three 7,000-octet
    /// certificates goes as Handshake chunks of 16,384 octets at most, which concatenated hold the flight's messages
    /// whole, and the handshake completes with the client keeping the chain.
    /// </summary>
    [Fact]
    public void CutsALargeFlightIntoChunks()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        // certificates of their own (the server's configuration reads every one of its chain), each made large by a
        // subjectAltName of 120 names: the server sends what it is given past its leaf, and a client without a trust
        // store keeps them unjudged
        byte[][] fillers = [.. Enumerable.Range(0, 3).Select(i =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest($"CN=filler {i}", key, HashAlgorithmName.SHA256);
            var names = new System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder();
            for (int n = 0; n < 120; n++)
            {
                names.AddDnsName($"name-{n:D3}-of-a-certificate-made-large-for-the-flight.example");
            }

            request.CertificateExtensions.Add(names.Build());
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            return certificate.RawData;
        })];
        Assert.All(fillers, f => Assert.InRange(f.Length, 7000, 9000));
        using TlsServerHarness server = world.Server(chain: fillers, configure: c => c->MaxMessage = 65536);
        Assert.Equal(0, server.ConfigAnswer);
        using TlsClientHarness client = world.Client(configure: c => c->MaxMessage = 65536);
        Assert.Equal(0, client.InitAnswer);
        QuicPump.Seen seen = QuicPump.Run(client, server);
        Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
        List<(int Level, byte[] Octets)> flight = [.. seen.ServerSent.Where(c => c.Level == Handshake)];
        Assert.True(flight.Count >= 2);
        Assert.All(flight, c => Assert.InRange(c.Octets.Length, 1, 16384));
        Assert.Equal([EncryptedExtensionsType, CertificateType, CertificateVerifyType, FinishedType], Types(seen.ServerSent, Handshake));
        Assert.Equal(4, client.PeerChain().Count);
    }

    /// <summary>
    /// ECH over QUIC (RFC 9849 with RFC 9001): accepted, the handshake completes as any other with the inner hello's
    /// parameters taken; the outer hello keeps ALPN (a QUIC server answering the outer hello needs a protocol) and the
    /// transport parameters. Rejected by a server without the key, the client completes the outer handshake and fails
    /// ech_required (0x0179).
    /// </summary>
    [Fact]
    public void OffersEchWithTheProtocolsOutside()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(key);
        byte[] list = EchReference.List(key.Config);
        using (TlsServerHarness server = world.Server(configure: c => ring.Install(c)))
        using (TlsClientHarness client = world.Client(flags: TlsEngine.ClientEch, echConfigs: list))
        {
            Assert.Equal(0, client.InitAnswer);
            QuicHello outer = QuicHello.Read(TlsQuic.Peek(client.ConnectionPointer)!.Value.Octets);
            Assert.Equal(Protocols.Extension("h3"), outer.Extensions.Single(e => e.Type == 16).Data);
            Assert.Equal(world.ClientParams, outer.Extensions.Single(e => e.Type == TlsEngine.ExtensionQuicTransportParameters).Data);
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            Assert.Equal(TlsEngine.EchAccepted, client.Ech().State);
            Assert.Equal(TlsEngine.EchAccepted, server.Ech().State);
            Assert.Equal(world.ClientParams, server.QuicParams().Params);
            ushort suite = (ushort)client.Negotiated().Suite;
            AssertSecrets(client, server, Application, suite);
        }

        using (TlsServerHarness server = world.Server(credential: TlsClientTests.Credential("p256")))
        using (TlsClientHarness client = world.Client(flags: TlsEngine.ClientEch, echConfigs: list))
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.Equal(EchRequired, seen.ClientAlert);
            Assert.Equal(TlsEngine.EchRejected, client.Ech().State);
        }
    }

    /// <summary>
    /// What the QUIC inits refuse, with nothing written: a record configuration; parameters past
    /// HTTPASM_TLS_QUIC_PARAMS_MAX; a length without its parameters or (the server's) its context. And the record inits
    /// refuse a QUIC configuration. Parameters NULL with no length are an empty extension.
    /// </summary>
    [Fact]
    public void RefusesWhatInitCannotStart()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsServerHarness quicServer = world.Server();
        using TlsClientHarness quicClient = world.Client();
        using var recordServer = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate]);
        using var recordClient = new TlsClientHarness();
        // native copies of the four configurations (the lambdas below take them by pointer: the inits read them)
        var quicServerConfig = (TlsServerConfig*)NativeMemory.Alloc((nuint)sizeof(TlsServerConfig));
        var recordServerConfig = (TlsServerConfig*)NativeMemory.Alloc((nuint)sizeof(TlsServerConfig));
        var quicClientConfig = (TlsClientConfig*)NativeMemory.Alloc((nuint)sizeof(TlsClientConfig));
        var recordClientConfig = (TlsClientConfig*)NativeMemory.Alloc((nuint)sizeof(TlsClientConfig));
        *quicServerConfig = quicServer.Config;
        *recordServerConfig = recordServer.Config;
        *quicClientConfig = quicClient.Config;
        *recordClientConfig = recordClient.Config;
        nuint size = (nuint)Math.Max(quicServerConfig->Memory, quicClientConfig->Memory);
        nuint past = TlsEngine.QuicParamsMax + 1;
        byte* memory = (byte*)NativeMemory.AllocZeroed(size);
        byte* p = (byte*)NativeMemory.AllocZeroed(past);
        var connection = (TlsConnection*)NativeMemory.AlignedAlloc((nuint)sizeof(TlsConnection), 16);
        try
        {
            (string What, Func<int> Call)[] cases =
            [
                ("a record server configuration", () => Native.Tls13QuicServerInit(connection, recordServerConfig, memory, size, p, 8, null, 0)),
                ("a server's parameters past the room", () => Native.Tls13QuicServerInit(connection, quicServerConfig, memory, size, p, past, null, 0)),
                ("a server's length without parameters", () => Native.Tls13QuicServerInit(connection, quicServerConfig, memory, size, null, 8, null, 0)),
                ("a context's length without it", () => Native.Tls13QuicServerInit(connection, quicServerConfig, memory, size, p, 8, null, 4)),
                ("a QUIC configuration to the record server init", () => Native.Tls13ServerInit(connection, quicServerConfig, memory, size)),
                ("a record client configuration", () => Native.Tls13QuicClientInit(connection, recordClientConfig, memory, size, null, p, 8)),
                ("a client's parameters past the room", () => Native.Tls13QuicClientInit(connection, quicClientConfig, memory, size, null, p, past)),
                ("a client's length without parameters", () => Native.Tls13QuicClientInit(connection, quicClientConfig, memory, size, null, null, 8)),
                ("a QUIC configuration to the record client init", () => Native.Tls13ClientInit(connection, quicClientConfig, memory, size, null)),
                ("a server's memory an octet short", () => Native.Tls13QuicServerInit(connection, quicServerConfig, memory,
                    (nuint)quicServerConfig->Memory - 1, p, 8, null, 0)),
                ("a client's memory an octet short", () => Native.Tls13QuicClientInit(connection, quicClientConfig, memory,
                    (nuint)quicClientConfig->Memory - 1, null, p, 8)),
            ];
            foreach ((string what, Func<int> call) in cases)
            {
                new Span<byte>(connection, sizeof(TlsConnection)).Fill(0x5A);
                new Span<byte>(memory, (int)size).Fill(0x5A);
                Assert.True(call() == -1, what);
                Assert.True(new ReadOnlySpan<byte>(connection, sizeof(TlsConnection)).IndexOfAnyExcept((byte)0x5A) < 0, what);
                Assert.True(new ReadOnlySpan<byte>(memory, (int)size).IndexOfAnyExcept((byte)0x5A) < 0, what);
            }

            // a server with neither parameters nor context (NULL and 0 each): started, an empty extension to come
            Assert.Equal(0, Native.Tls13QuicServerInit(connection, quicServerConfig, memory, size, null, 0, null, 0));
            Native.Tls13Wipe(connection);
        }
        finally
        {
            NativeMemory.AlignedFree(connection);
            NativeMemory.Free(memory);
            NativeMemory.Free(p);
            NativeMemory.Free(quicServerConfig);
            NativeMemory.Free(recordServerConfig);
            NativeMemory.Free(quicClientConfig);
            NativeMemory.Free(recordClientConfig);
        }

        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client(configure: null, parameters: []);
        Assert.Equal(0, client.InitAnswer);
        QuicPump.Seen seen = QuicPump.Run(client, server);
        Assert.True(seen.ClientConnected == 0, seen.Why);
        Assert.Empty(server.QuicParams().Params!);

        // NULL parameters of no octets: an empty extension (the harness always passes a pointer, so a direct call)
        TlsClientConfig config = client.Config;
        var copy = (TlsClientConfig*)NativeMemory.Alloc((nuint)sizeof(TlsClientConfig));
        var c = (TlsConnection*)NativeMemory.AlignedAlloc((nuint)sizeof(TlsConnection), 16);
        byte* m = (byte*)NativeMemory.AllocZeroed((nuint)config.Memory);
        try
        {
            *copy = config;
            Assert.Equal(0, Native.Tls13QuicClientInit(c, copy, m, (nuint)config.Memory, null, null, 0));
            QuicHello hello = QuicHello.Read(TlsQuic.Take(c).Single().Octets);
            Assert.Empty(hello.Extensions.Single(e => e.Type == TlsEngine.ExtensionQuicTransportParameters).Data);
            Native.Tls13Wipe(c);
        }
        finally
        {
            NativeMemory.Free(m);
            NativeMemory.AlignedFree(c);
            NativeMemory.Free(copy);
        }
    }

    /// <summary>
    /// A QUIC server's hello echoing a legacy_session_id the client never sent (none: RFC 9001 8.4) fails the client
    /// illegal_parameter (0x012f), as any wrong echo (RFC 9846 4.1.3).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.4-2#1")]
    public void RefusesAnEchoedSessionId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client();
        QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(false, Initial, chunk =>
        {
            // the ServerHello's body: legacy_version (2), random (32), legacy_session_id (empty: 1 octet), the rest;
            // an id of 32 octets put in its place and the message's length grown by them
            Assert.Equal(ServerHelloType, chunk[0]);
            Assert.Equal(0, chunk[4 + 34]);
            byte[] body = [.. chunk[4..(4 + 34)], 32, .. RandomNumberGenerator.GetBytes(32), .. chunk[(4 + 35)..]];
            return TlsQuic.Message(ServerHelloType, body);
        }));
        Assert.Equal(TlsEngine.QuicCryptoError + 47, seen.ClientAlert);
        Assert.Equal(0, client.QuicSecret(Handshake, 0).Answer);
    }

    /// <summary>
    /// QUIC has no records to limit: a QUIC server answers a hello carrying record_size_limit with none in its
    /// EncryptedExtensions - which a QUIC client, offering none, would refuse as unsolicited (unsupported_extension,
    /// 0x016e). The hello reached the server edited, so the client's transcript is not the server's: it reads the
    /// EncryptedExtensions and fails only at the server's Finished (decrypt_error, 0x0133) - the proof the
    /// extensions passed.
    /// </summary>
    [Fact]
    public void AnswersNoRecordSizeLimitOverQuic()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client();
        QuicPump.Seen seen = QuicPump.Run(client, server, edit: First(true, Initial,
            chunk => QuicHello.Read(chunk).With(28, [0x40, 0x01]).Write()));
        Assert.Equal(DecryptError, seen.ClientAlert);
        List<(ushort Type, byte[] Data)> ee = TlsQuic.ReadBlock(TlsQuic.Messages(TlsQuic.Stream(seen.ServerSent, Handshake))[0].Body, out _);
        Assert.DoesNotContain(ee, e => e.Type == 28);
    }

    /// <summary>
    /// What a QUIC configuration measures beside the same configuration over TCP (TLS 1.3 alone, the same protocols):
    /// output_min grows by the transport parameters' extension at its largest, 4 + HTTPASM_TLS_QUIC_PARAMS_MAX octets
    /// - a client's by that up to output_min's rounding to 64 (its hello goes whole); a server's by that and the
    /// overhead its flight measure counts for records of 63 octets (22 octets each: the measure is TCP's, kept, a few
    /// hundred octets more than QUIC's chunks need) - and the memory by the growth and the QUIC span (2,400 octets: the
    /// secrets, the levels, the peer's parameters).
    /// </summary>
    [Fact]
    public void MeasuresItsQuicRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        const int Extension = 4 + TlsEngine.QuicParamsMax, Span = 2400;
        // the TCP twins configured as the world configures its QUIC ones (its clock, tickets and protocols), the flag
        // aside
        using (var tcp = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate], flags: TlsEngine.Tls13Only, configure: c =>
        {
            world.Tickets.ServerSettings(0)(c);
            c->Alpn = world.Alpn.Pointer;
            c->AlpnLength = (uint)world.Alpn.Length;
        }))
        using (TlsServerHarness quic = world.Server())
        {
            // the extension, and its share of 63-octet records' overhead: 32 to 34 more records of 22 octets
            long grown = (long)quic.Config.OutputMin - (long)tcp.Config.OutputMin;
            Assert.InRange(grown, Extension + (22 * 32) - 63, Extension + (22 * 34) + 63);
            Assert.Equal(grown + Span, (long)quic.Config.Memory - (long)tcp.Config.Memory);
        }

        using (var tcp = new TlsClientHarness(flags: TlsEngine.Tls13Only, configure: c =>
        {
            world.Tickets.ClientSettings()(c);
            c->Alpn = world.Alpn.Pointer;
            c->AlpnLength = (uint)world.Alpn.Length;
        }))
        using (TlsClientHarness quic = world.Client())
        {
            long grown = (long)quic.Config.OutputMin - (long)tcp.Config.OutputMin;
            Assert.InRange(grown, Extension - 63, Extension + 63);
            Assert.Equal(grown + Span, (long)quic.Config.Memory - (long)tcp.Config.Memory);
        }
    }

    /// <summary>
    /// (M4 step 4a-2) A QUIC ticket resumes only under the QUIC version that issued it (RFC9369-5-2: a server MUST NOT
    /// accept a session ticket from another version): a server running version 1 (httpasm_tls13_quic_version) seals the
    /// version into its tickets' quic_context after the context's 12 octets; a version 2 server passes such a ticket over
    /// - a full handshake, the 0-RTT offered with it rejected (EARLY_REJECTED, not RESUMED) - and a version 1 server
    /// resumes it with its 0-RTT. A record connection refuses the call.
    /// </summary>
    [Fact]
    [Requirement("RFC9369-5-2")]
    public void ResumesATicketUnderItsOwnQuicVersionAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] session;
        using (TlsServerHarness server = world.Server(maxEarlyData: 16384))
        using (TlsClientHarness client = world.Client())
        {
            Assert.Equal(0, Native.Tls13QuicVersion(server.ConnectionPointer, 1));
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            session = client.Sessions[0];
            TicketState state = MemoryMarshal.Read<TicketState>(TlsResumptionTests.OpenTicket(TlsSession.TicketOf(session), world.Tickets.Added[^1].Secret));
            byte[] context = new byte[16];
            new ReadOnlySpan<byte>(state.QuicContext, 16).CopyTo(context);
            Assert.Equal([.. SHA256.HashData(world.Context)[..12], 0, 0, 0, 1], context);
        }

        foreach ((uint version, uint expected) in new[]
            { (0x6b3343cfu, TlsEngine.EventEarlyRejected), (1u, TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted) })
        {
            using TlsServerHarness server = world.Server(maxEarlyData: 16384);
            using TlsClientHarness client = world.Client(session: session, early: true);
            Assert.Equal(0, Native.Tls13QuicVersion(server.ConnectionPointer, version));
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == expected && seen.ServerConnected == expected, $"version {version:x}: {seen.Why}");
        }

        using var record = new TlsServerHarness(QuicWorld.P256.Key, [QuicWorld.P256.Certificate]);
        Assert.Equal(-1, Native.Tls13QuicVersion(record.ConnectionPointer, 1));
    }

    /// <summary>
    /// No early-data context at all (NULL and 0) is the empty one: a ticket of a server started without one carries
    /// SHA-256 of nothing, and a server whose context is zero octets takes its 0-RTT.
    /// </summary>
    [Fact]
    public void TakesNoContextAsTheEmptyOne()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] session;
        using (TlsServerHarness server = world.Server(maxEarlyData: 16384, noContext: true))
        using (TlsClientHarness client = world.Client())
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            Assert.True(seen.ClientConnected == 0 && seen.ServerConnected == 0, seen.Why);
            session = client.Sessions[0];
            TicketState state = MemoryMarshal.Read<TicketState>(TlsResumptionTests.OpenTicket(TlsSession.TicketOf(session), world.Tickets.Added[^1].Secret));
            byte[] context = new byte[16];
            new ReadOnlySpan<byte>(state.QuicContext, 16).CopyTo(context);
            Assert.Equal([.. SHA256.HashData([])[..12], 0, 0, 0, 0], context);
        }

        using (TlsServerHarness server = world.Server(maxEarlyData: 16384, context: []))
        using (TlsClientHarness client = world.Client(session: session, early: true))
        {
            QuicPump.Seen seen = QuicPump.Run(client, server);
            uint accepted = TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted;
            Assert.True(seen.ClientConnected == accepted && seen.ServerConnected == accepted, seen.Why);
        }
    }

    /// <summary>
    /// An output that lies (output_min edited below what init measured, max_message given what it gives up - the C
    /// header's footgun) is met by the QUIC server's own room checks at every octet: for each capacity from none up to
    /// the full flight's and past it, the server either queues a flight of the same chunks - levels, messages and
    /// lengths (an Ed25519 key: every signature 64 octets) - as with room to spare, or fails internal_error (0x0150)
    /// with nothing queued; and the capacities that hold the flight are all those from one up - the hello's chunk,
    /// EncryptedExtensions with the most transport parameters we send, and each later message each refused at the
    /// octet its room runs out.
    /// </summary>
    [Fact]
    public void KeepsInsideItsOutputWhenOutputMinLies()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        TlsInteropTests.Credential ed25519 = TlsClientTests.Credential("ed25519");
        byte[] parameters = RandomNumberGenerator.GetBytes(TlsEngine.QuicParamsMax);
        byte[] hello;
        using (TlsClientHarness client = world.Client(groups: [TlsEngine.X25519]))
        {
            hello = client.QuicTake()[0].Octets;
        }

        // a flight's shape: each chunk's level and length, and its messages' types and lengths
        static string Shape(List<(int Level, byte[] Octets)> chunks) => string.Join(" ", chunks.Select(c => $"{c.Level}:{c.Octets.Length}"))
            + " | " + string.Join(" ", ((int[])[Initial, Handshake]).SelectMany(l => TlsQuic.Messages(TlsQuic.Stream(chunks, l)).Select(m => $"{m.Type}:{m.Body.Length}")));

        List<(int Level, byte[] Octets)> full;
        int memoryMax;
        using (TlsServerHarness server = world.Server(credential: ed25519, parameters: parameters))
        {
            Assert.Equal(hello.Length, server.QuicReceive(Initial, hello).Answer);
            full = server.QuicTake();
            memoryMax = (int)server.Config.OutputMin;
        }

        int flight = full.Sum(c => c.Octets.Length + 5);
        int? threshold = null;
        for (int capacity = 64; capacity <= flight + 300; capacity++)
        {
            nuint octets = (nuint)capacity;
            TlsServerHarness server;
            try
            {
                // the output span exactly `octets`: max_message takes what output_min gives up (the QUIC span and the
                // reassembly lie before the output, which gets the rest of the memory)
                server = world.Server(credential: ed25519, parameters: parameters, beforeStart: c =>
                {
                    c->MaxMessage = (uint)(c->MaxMessage + (c->OutputMin - octets));
                    c->OutputMin = octets;
                });
            }
            catch (InvalidOperationException)
            {
                continue;                       // (an output under the engine's own minimum: refused at the start)
            }

            using (server)
            {
                TlsServerHarness.Received r = server.QuicReceive(Initial, hello);
                List<(int Level, byte[] Octets)> taken = server.QuicTake();
                if (r.Answer == hello.Length)
                {
                    Assert.True(Shape(full) == Shape(taken), $"capacity {capacity}: {Shape(taken)}, not {Shape(full)}");
                    threshold ??= capacity;
                }
                else
                {
                    Assert.True(r.Answer == -1 && r.Event.Alert == InternalError, $"capacity {capacity}: answer {r.Answer}, alert 0x{r.Event.Alert:x}");
                    Assert.Empty(taken);
                    Assert.True(threshold is null, $"capacity {capacity} failed above {threshold}, which held the flight");
                }
            }
        }

        Assert.NotNull(threshold);
        Assert.InRange(threshold.Value, flight, memoryMax);
    }

    /// <summary>
    /// A QUIC client draws no legacy_session_id: its draws are the client random and its shares' private parts, a
    /// record client's with 32 more octets between them.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.4-2#1")]
    public void DrawsNoSessionId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsClientHarness quic = world.Client(groups: [TlsEngine.X25519]);
        using var record = new TlsClientHarness(groups: [TlsEngine.X25519]);
        Assert.Equal([32, 32], quic.Random.Lengths);
        Assert.Equal([32, 32, 32], record.Random.Lengths);
    }

    /// <summary>
    /// A failure sends nothing (RFC 9001 4.8: QUIC closes with CONNECTION_CLOSE): the client whose server's Finished
    /// does not verify fails decrypt_error as CRYPTO_ERROR 0x0133 with nothing queued at any level, forgetting its
    /// secrets; every later call answers the same, and an empty call too after the failure.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.8-3")]
    public void FailsWithTheQuicErrorAndSendsNothing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using TlsServerHarness server = world.Server();
        using TlsClientHarness client = world.Client();
        QuicPump.Seen seen = QuicPump.Run(client, server, edit: (fromClient, level, chunk) =>
        {
            if (fromClient || level != Handshake || TlsQuic.Messages(chunk)[^1].Type != FinishedType)
            {
                return chunk;
            }

            byte[] tampered = [.. chunk];
            tampered[^1] ^= 1;
            return tampered;
        });
        Assert.Equal(DecryptError, seen.ClientAlert);
        Assert.Empty(client.QuicTake());
        Assert.DoesNotContain(seen.ClientSent, c => c.Level != Initial);
        Assert.Equal(0, client.QuicSecret(Handshake, 1).Answer);
        TlsServerHarness.Received again = client.QuicReceive(Application, [4, 0, 0, 0]);
        Assert.Equal((-1L, TlsEngine.EventFailed, DecryptError), (again.Answer, again.Event.Kind, again.Event.Alert));
        again = client.QuicReceive(Handshake, []);
        Assert.Equal((-1L, DecryptError), (again.Answer, again.Event.Alert));
    }
}
