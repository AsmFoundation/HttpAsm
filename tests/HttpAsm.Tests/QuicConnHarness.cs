using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>httpasm.h's QUIC connection constants (M4 step 4a-2), as the tests name them.</summary>
internal static class QuicApi
{
    /// <summary>HTTPASM_QUIC_CF_SERVER: the configuration is the server's.</summary>
    public const uint CfServer = 0x0001;

    /// <summary>HTTPASM_QUIC_CF_GREASE_BIT: advertise grease_quic_bit, and grease our QUIC bit once the peer did too.</summary>
    public const uint CfGreaseBit = 0x0002;

    /// <summary>HTTPASM_QUIC_CF_PREFERRED (4c): a client follows the server's preferred_address.</summary>
    public const uint CfPreferred = 0x0004;

    /// <summary>HTTPASM_QUIC_CF_RESUME (5d): a server's Careful Resume (RFC 9959) - its NEW_TOKEN tokens carry what it observed of
    /// the client's path, and a connection whose token carries it starts near that rate; needs a token key and a claims
    /// register.</summary>
    public const uint CfResume = 0x0008;

    /// <summary>HTTPASM_QUIC_CF_RETRY (2026-12-30): a server's; a connection only for a client whose address a token has proven, any other's
    /// first datagram being answered with -3, for a Retry; needs a token key.</summary>
    public const uint CfRetry = 0x0010;

    /// <summary>HTTPASM_QUIC_CONNECTION_SIZE: a connection's octets (9,024 since M5's client, C4g, added the reassembly pool that
    /// grows at its end; every offset before it as it was).</summary>
    public const int ConnectionSize = 9024;

    /// <summary>HTTPASM_QUIC_IDS_MAX (4c): the most connection IDs each side holds of the other's.</summary>
    public const int IdsMax = 8;

    /// <summary>HTTPASM_QUIC_PATHS (4c): the paths a connection keeps at once.</summary>
    public const int Paths = 4;

    /// <summary>HTTPASM_QUIC_MTU_MIN (4c): the link MTU that carries a 1,200-octet datagram in IPv4 - what the tests'
    /// configurations take unless a test sets another, so DPLPMTUD searches nothing on their IPv4 paths.</summary>
    public const uint MtuMin = 1228;

    /// <summary>HTTPASM_QUIC_CONTEXT_MAX (M4 step 7c): a server configuration's application context, octets at
    /// most.</summary>
    public const uint ContextMax = 256;

    /// <summary>HTTPASM_QUIC_EVENT_NEW_ID (4c): an ID of ours the peer may address now; A its sequence number.</summary>
    public const uint EventNewId = 11;

    /// <summary>HTTPASM_QUIC_EVENT_RETIRED_ID (4c): the peer retired an ID of ours; A its sequence number.</summary>
    public const uint EventRetiredId = 12;

    /// <summary>HTTPASM_QUIC_EVENT_PATH_VALIDATED (4c): a path answered (EF_FAILED: did not); the data the path.</summary>
    public const uint EventPathValidated = 13;

    /// <summary>HTTPASM_QUIC_EVENT_MIGRATED (4c): the active path changed; the data the new one.</summary>
    public const uint EventMigrated = 14;

    /// <summary>HTTPASM_QUIC_EF_FAILED (PATH_VALIDATED, 4c).</summary>
    public const uint EfFailed = 0x0040;

    /// <summary>HTTPASM_QUIC_EF_REVERTED (MIGRATED, 4c): back to the last validated path.</summary>
    public const uint EfReverted = 0x0080;

    /// <summary>HTTPASM_QUIC_EF_PREFERRED (MIGRATED, 4c): a client moved to the server's preferred address.</summary>
    public const uint EfPreferred = 0x0100;

    /// <summary>HTTPASM_QUIC_EF_IDLE (CLOSED, 4d): the idle timeout ended the connection silently (RFC 9000 10.1).</summary>
    public const uint EfIdle = 0x0200;

    /// <summary>HTTPASM_QUIC_EVENTS_MIN: the smallest event array that delivers stream data (M4 step 4b: the reserve and
    /// four more).</summary>
    public const int EventsMin = 8;

    /// <summary>HTTPASM_QUIC_EVENTS_RESERVE: the slots at an array's end kept for the once-a-call kinds (CONNECTED,
    /// CLOSED, NEW_TOKEN, SESSION); stream and datagram events never take them.</summary>
    public const int EventsReserve = 4;

    /// <summary>HTTPASM_QUIC_EVENT_CONNECTED.</summary>
    public const uint EventConnected = 1;

    /// <summary>HTTPASM_QUIC_EVENT_CLOSED.</summary>
    public const uint EventClosed = 2;

    /// <summary>HTTPASM_QUIC_EVENT_NEW_TOKEN.</summary>
    public const uint EventNewToken = 3;

    /// <summary>HTTPASM_QUIC_EVENT_SESSION.</summary>
    public const uint EventSession = 4;

    /// <summary>HTTPASM_QUIC_EVENT_STREAM (4b): A the stream, B the offset, the data; EF_FIN, EF_OPENED, EF_EARLY.</summary>
    public const uint EventStream = 5;

    /// <summary>HTTPASM_QUIC_EVENT_STREAM_RESET (4b): A the stream, B the peer's error, the length the final size.</summary>
    public const uint EventStreamReset = 6;

    /// <summary>HTTPASM_QUIC_EVENT_STOP_SENDING (4b): A the stream, B the peer's error (our side reset with it).</summary>
    public const uint EventStopSending = 7;

    /// <summary>HTTPASM_QUIC_EVENT_ACKED (4b): A the stream, B its octets acknowledged from 0; EF_FIN with the FIN.</summary>
    public const uint EventAcked = 8;

    /// <summary>HTTPASM_QUIC_EVENT_STREAMS (4b): A bidirectional and B unidirectional streams we may open now.</summary>
    public const uint EventStreams = 9;

    /// <summary>HTTPASM_QUIC_EVENT_DATAGRAM (4b): a DATAGRAM frame's payload; EF_EARLY.</summary>
    public const uint EventDatagram = 10;

    /// <summary>HTTPASM_QUIC_EF_RESUMED (CONNECTED).</summary>
    public const uint EfResumed = 0x0001;

    /// <summary>HTTPASM_QUIC_EF_EARLY (CONNECTED: our 0-RTT accepted; STREAM, DATAGRAM: carried in 0-RTT).</summary>
    public const uint EfEarly = 0x0002;

    /// <summary>HTTPASM_QUIC_EF_REJECTED (CONNECTED, 4b): our 0-RTT refused, every stream reset.</summary>
    public const uint EfRejected = 0x0004;

    /// <summary>HTTPASM_QUIC_EF_FIN (STREAM: the chunk ends the stream; ACKED: the FIN acknowledged too).</summary>
    public const uint EfFin = 0x0010;

    /// <summary>HTTPASM_QUIC_EF_OPENED (STREAM, STREAM_RESET, STOP_SENDING: the first event of a peer's stream).</summary>
    public const uint EfOpened = 0x0020;

    /// <summary>HTTPASM_QUIC_DATAGRAMS: httpasm_quic_stream_priority's "stream" for the DATAGRAM frames.</summary>
    public const ulong Datagrams = ulong.MaxValue;

    /// <summary>HTTPASM_QUIC_POOL_BLOCK: the reassembly pool's block.</summary>
    public const int PoolBlock = 256;

    /// <summary>HTTPASM_QUIC_EF_APPLICATION (CLOSED).</summary>
    public const uint EfApplication = 0x0001;

    /// <summary>HTTPASM_QUIC_EF_PEER (CLOSED).</summary>
    public const uint EfPeer = 0x0002;

    /// <summary>HTTPASM_QUIC_EF_RESET (CLOSED).</summary>
    public const uint EfReset = 0x0004;

    /// <summary>HTTPASM_QUIC_EF_REFUSED (CLOSED).</summary>
    public const uint EfRefused = 0x0008;

    /// <summary>HTTPASM_QUIC_STATE_HANDSHAKE.</summary>
    public const int StateHandshake = 0;

    /// <summary>HTTPASM_QUIC_STATE_CONNECTED.</summary>
    public const int StateConnected = 1;

    /// <summary>HTTPASM_QUIC_STATE_CLOSING.</summary>
    public const int StateClosing = 2;

    /// <summary>HTTPASM_QUIC_STATE_DRAINING.</summary>
    public const int StateDraining = 3;

    /// <summary>HTTPASM_QUIC_STATE_CLOSED.</summary>
    public const int StateClosed = 4;

    /// <summary>QUIC version 1.</summary>
    public const uint V1 = 1;

    /// <summary>QUIC version 2 (RFC 9369 3.1).</summary>
    public const uint V2 = 0x6b3343cf;

    /// <summary>HTTPASM_QUIC_MIN_DATAGRAM: the smallest maximum datagram size (RFC 9000 14).</summary>
    public const int MinDatagram = 1200;
}

/// <summary>An event a QUIC connection reported, copied out of the call's array: its octets copied too, since they
/// pointed into the datagram (a reason, a token) or the connection (the protocol).</summary>
/// <param name="Kind">HTTPASM_QUIC_EVENT_*.</param>
/// <param name="Flags">HTTPASM_QUIC_EF_*.</param>
/// <param name="A">The first value (CONNECTED's version, CLOSED's error, SESSION's count).</param>
/// <param name="B">The second (CLOSED's frame type).</param>
/// <param name="Data">The octets, or null when the event had none.</param>
/// <param name="Length">The event's length field: the octets' count, or (STREAM_RESET) the final size with no octets.</param>
internal sealed record QuicSeen(uint Kind, uint Flags, ulong A, ulong B, byte[]? Data, ulong Length = 0);

/// <summary>Changes a QUIC configuration before httpasm_quic_config_init judges it.</summary>
/// <param name="config">The configuration.</param>
internal unsafe delegate void QuicConfigSetter(QuicConfig* config);

/// <summary>
/// One role's QUIC configuration in a test (M4 step 4a-2): its TLS 1.3 configuration with HTTPASM_TLS_QUIC - a server's
/// credential loaded, both with the world's protocols and resumption settings - and the httpasm_quic_config over it:
/// the role, the connection ID length, the transport parameters, the versions, a scripted random source, and a server's
/// stateless reset key and address token key, initialized. Native memory the connections keep pointers into, so it must
/// outlive them: dispose the connections first.
/// </summary>
internal sealed unsafe class QuicSide : IDisposable
{
    /// <summary>The loaded key of the credential: a server's, or that of a client which has a certificate (null for one that has none).</summary>
    private readonly PrivateKey* key;

    /// <summary>The TLS configuration's Certificate message buffer.</summary>
    private readonly byte* certificate;

    /// <summary>The stateless reset key's 32 octets (null for a client).</summary>
    private readonly byte* resetKey;

    /// <summary>The address token key (null: a client's, or a server's without one).</summary>
    private readonly AesGcmKey* tokenKey;

    /// <summary>The script's handle: both configurations' random callback context.</summary>
    private GCHandle source;

    /// <summary>The TLS server configuration (null for a client).</summary>
    public TlsServerConfig* TlsServer { get; }

    /// <summary>The TLS client configuration (null for a server).</summary>
    public TlsClientConfig* TlsClient { get; }

    /// <summary>The QUIC configuration.</summary>
    public QuicConfig* Config { get; }

    /// <summary>Whether this is the server's.</summary>
    public bool Server { get; }

    /// <summary>The random source both configurations draw from.</summary>
    public RandomScript Random { get; }

    /// <summary>The TLS configuration's init answer (0: initialized).</summary>
    public int TlsAnswer { get; }

    /// <summary>httpasm_quic_config_init's answer (0: initialized; not called when TLS's failed).</summary>
    public int Answer { get; } = int.MinValue;

    /// <summary>The stateless reset key's octets (empty for a client).</summary>
    public byte[] ResetKeyOctets { get; } = [];

    /// <summary>The address token key's 16 octets (empty without one).</summary>
    public byte[] TokenKeyOctets { get; } = [];

    /// <summary>The address token key as the configuration points at it (null without one): what a test seals crafted
    /// tokens under (httpasm_quic_token_seal), to reach every rule a server judges a token by.</summary>
    public AesGcmKey* TokenKey => tokenKey;

    /// <summary>
    /// Our transport parameters by default: an idle timeout, flow control a handshake test never meets, three
    /// unidirectional streams - the values a real HTTP/3 endpoint sends; the four that have defaults are left absent.
    /// </summary>
    /// <returns>The parameters.</returns>
    public static QuicParams DefaultParams()
    {
        QuicParams p = default;
        p.MaxIdleTimeout = 30_000;
        p.InitialMaxData = 1 << 20;
        p.InitialMaxStreamDataBidiLocal = 1 << 18;
        p.InitialMaxStreamDataBidiRemote = 1 << 18;
        p.InitialMaxStreamDataUni = 1 << 18;
        p.InitialMaxStreamsBidi = 100;
        p.InitialMaxStreamsUni = 3;
        p.Present = (1UL << 0x01) | (1UL << 0x04) | (1UL << 0x05) | (1UL << 0x06) | (1UL << 0x07) | (1UL << 0x08) | (1UL << 0x09);
        return p;
    }

    /// <summary>
    /// Makes a role's configurations and initializes them (the answers in <see cref="TlsAnswer"/> and
    /// <see cref="Answer"/>: a test of refusals reads them).
    /// </summary>
    /// <param name="world">The protocols and the resumption world.</param>
    /// <param name="server">The server's role (else the client's).</param>
    /// <param name="flags">More HTTPASM_QUIC_CF_* flags than the role's.</param>
    /// <param name="cidLength">Our connection IDs' octets (0: the library's 8).</param>
    /// <param name="versions">Our versions in preference order (null: none given, the library's version 1).</param>
    /// <param name="version">A client's first flight's version (0: the library's version 1).</param>
    /// <param name="tokenKey">A server's address token key is made (Retry and NEW_TOKEN): else none.</param>
    /// <param name="parameters">Our transport parameters (null: <see cref="DefaultParams"/>).</param>
    /// <param name="random">The random source (null: random octets).</param>
    /// <param name="tlsFlags">More TLS configuration flags (<see cref="TlsEngine.Quic"/> is always set).</param>
    /// <param name="maxEarlyData">A server's tickets allow 0-RTT when non-zero.</param>
    /// <param name="configure">Changes the QUIC configuration before its init (null: none).</param>
    /// <param name="credential">A server's key and certificate (null: P-256); a client's, which it gives to a server that asks for
    /// one (null: it has none, and says so).</param>
    /// <param name="chain">Certificates sent after the credential's leaf (null: none): a server's long chain makes a first flight
    /// larger than the amplification limit lets out at once (the client checks no chain in these tests).</param>
    /// <param name="serverTls">Changes a server's TLS configuration after the world's settings, before its init (its
    /// suites, tickets, ticket keys or store, largest message); null: none.</param>
    /// <param name="clientTls">Changes a client's TLS configuration likewise; null: none.</param>
    /// <exception cref="InvalidOperationException">The credential's key does not load.</exception>
    public QuicSide(QuicWorld world, bool server, uint flags = 0, uint cidLength = 0, uint[]? versions = null, uint version = 0,
        bool tokenKey = true, QuicParams? parameters = null, RandomScript? random = null, uint tlsFlags = 0, uint maxEarlyData = 0,
        QuicConfigSetter? configure = null, TlsInteropTests.Credential? credential = null, IReadOnlyList<byte[]>? chain = null,
        ConfigSetter? serverTls = null, ClientConfigSetter? clientTls = null)
    {
        Server = server;
        Random = random ?? new RandomScript();
        source = GCHandle.Alloc(Random);
        Config = (QuicConfig*)NativeMemory.AllocZeroed((nuint)sizeof(QuicConfig));
        if (server)
        {
            credential ??= QuicWorld.P256;
            key = Load(credential);
            TlsServer = (TlsServerConfig*)NativeMemory.AllocZeroed((nuint)sizeof(TlsServerConfig));
            TlsServer->Key = key;
            TlsServer->Random = &TlsServerHarness.Draw;
            TlsServer->RandomContext = (void*)GCHandle.ToIntPtr(source);
            TlsServer->Flags = TlsEngine.Quic | tlsFlags;
            world.Tickets.ServerSettings(maxEarlyData)(TlsServer);
            TlsServer->Alpn = world.Alpn.Pointer;
            TlsServer->AlpnLength = (uint)world.Alpn.Length;
            serverTls?.Invoke(TlsServer);
            List<byte[]> certificates = [credential.Certificate, .. chain ?? []];
            int total = 8 + certificates.Sum(c => c.Length + 5);
            certificate = (byte*)NativeMemory.AllocZeroed((nuint)total);
            TlsAnswer = TlsServerHarness.InitConfig(TlsServer, certificates, certificate, (nuint)total);

            // the stateless reset key and the token key from the test's own randomness (not the script: a test that
            // scripts the connection's draws must not have them eaten here)
            ResetKeyOctets = RandomNumberGenerator.GetBytes(32);
            resetKey = (byte*)NativeMemory.Alloc(32);
            ResetKeyOctets.CopyTo(new Span<byte>(resetKey, 32));
            Config->ResetKey = resetKey;
            if (tokenKey)
            {
                TokenKeyOctets = RandomNumberGenerator.GetBytes(16);
                this.tokenKey = (AesGcmKey*)NativeMemory.AlignedAlloc((nuint)sizeof(AesGcmKey), 16);
                fixed (byte* t = TokenKeyOctets)
                {
                    _ = Native.AesGcmInit(this.tokenKey, t, 16);
                }

                Config->TokenKey = this.tokenKey;
            }
        }
        else
        {
            TlsClient = (TlsClientConfig*)NativeMemory.AllocZeroed((nuint)sizeof(TlsClientConfig));
            TlsClient->Random = &TlsServerHarness.Draw;
            TlsClient->RandomContext = (void*)GCHandle.ToIntPtr(source);
            TlsClient->Flags = TlsEngine.Quic | tlsFlags;
            world.Tickets.ClientSettings()(TlsClient);
            TlsClient->Alpn = world.Alpn.Pointer;
            TlsClient->AlpnLength = (uint)world.Alpn.Length;
            // A certificate for a server that asks: without one its Certificate message is empty, and the 8 octets are never written.
            List<byte[]> certificates = [];
            if (credential is not null)
            {
                key = Load(credential);
                TlsClient->Key = key;
                certificates = [credential.Certificate, .. chain ?? []];
            }

            clientTls?.Invoke(TlsClient);
            int total = 8 + certificates.Sum(c => c.Length + 5);
            certificate = (byte*)NativeMemory.AllocZeroed((nuint)total);
            TlsAnswer = TlsClientHarness.InitConfig(TlsClient, certificates, certificate, (nuint)total);
        }

        if (TlsAnswer != 0)
        {
            return;
        }

        Config->Flags = (server ? QuicApi.CfServer : 0) | flags;
        Config->CidLength = cidLength;
        Config->TlsServer = TlsServer;
        Config->TlsClient = TlsClient;
        Config->Params = parameters ?? DefaultParams();
        for (int i = 0; versions is not null && i < versions.Length; i++)
        {
            Config->Versions[i] = versions[i];
        }

        Config->Version = version;
        Config->Random = &TlsServerHarness.Draw;
        Config->RandomContext = (void*)GCHandle.ToIntPtr(source);
        // (4c) The smallest link MTU: the tests' IPv4 paths keep 1,200-octet datagrams (no DPLPMTUD search) unless a
        // test configures a larger one - as the datagram sizes 4a and 4b judge assume. And one connection ID: no
        // NEW_CONNECTION_ID after the handshake, so the packet numbers 4a and 4b forge around stay free (the library's
        // default is 4; 4c's tests configure theirs).
        Config->Mtu = QuicApi.MtuMin;
        Config->Ids = 1;
        configure?.Invoke(Config);
        Answer = Native.QuicConfigInit(Config);
    }

    /// <summary>Loads a credential's private key into native memory, for a configuration that keeps a pointer to it.</summary>
    /// <param name="credential">The credential: its key as PKCS#8.</param>
    /// <returns>The key, <see cref="Dispose"/>'s to wipe and free once it is <see cref="key"/>.</returns>
    /// <exception cref="InvalidOperationException">The key does not load; what the constructor had made by then is freed.</exception>
    private PrivateKey* Load(TlsInteropTests.Credential credential)
    {
        var loaded = (PrivateKey*)NativeMemory.AllocZeroed((nuint)sizeof(PrivateKey));
        fixed (byte* k = credential.Key)
        {
            if (Native.PrivateKeyLoad(loaded, k, (nuint)credential.Key.Length) <= 0)
            {
                // (nobody gets this object to dispose of it: its constructor ends here)
                NativeMemory.Free(loaded);
                Dispose();
                throw new InvalidOperationException("the key does not load");
            }
        }

        return loaded;
    }

    /// <summary>Frees the configurations. Footgun: every connection made from them must be disposed first.</summary>
    public void Dispose()
    {
        NativeMemory.Free(Config);
        NativeMemory.Free(TlsServer);
        NativeMemory.Free(TlsClient);
        NativeMemory.Free(certificate);
        if (key is not null)
        {
            new Span<byte>(key, sizeof(PrivateKey)).Clear();    // the key's octets are the secret
            NativeMemory.Free(key);
        }

        NativeMemory.Free(resetKey);
        if (tokenKey is not null)
        {
            NativeMemory.AlignedFree(tokenKey);
        }

        if (source.IsAllocated)
        {
            source.Free();
        }
    }
}

/// <summary>
/// One QUIC connection of the library in a test (M4 step 4a-2): its HTTPASM_QUIC_CONNECTION_SIZE octets (16-aligned),
/// its memory, its path, the output buffer its bursts land in, and the native copies a client's TLS options point at
/// (they are read again for a HelloRetryRequest's second hello). Every event it reports is kept in order
/// (<see cref="Events"/>); every call's answer is kept for the tests that judge them.
/// </summary>
internal sealed unsafe class QuicEndpoint : IDisposable
{
    /// <summary>The output buffer's octets: a burst of 54 full datagrams.</summary>
    public const int OutputSize = 1 << 16;

    /// <summary>The events array's room: twice what one call can give, so a call giving more shows.</summary>
    public const int EventCapacity = 2 * QuicApi.EventsMin;

    /// <summary>The connection's octets.</summary>
    private readonly byte* connection;

    /// <summary>Its memory.</summary>
    private readonly byte* memory;

    /// <summary>The path it was started on (the library copies it).</summary>
    private readonly QuicPath* path;

    /// <summary>Where its bursts are written.</summary>
    private readonly byte* output;

    /// <summary>The events array.</summary>
    private readonly QuicEvent* events;

    /// <summary>A client's TLS options (null: none given).</summary>
    private readonly TlsClientOptions* options;

    /// <summary>The native copies the options point at.</summary>
    private readonly List<NativeOctets> kept = [];

    /// <summary>Whether a start call took the connection (then Dispose wipes it).</summary>
    private readonly bool started;

    /// <summary>(4b) The native copies written to streams: the library reads them again until the peer acknowledges
    /// them, so they live as long as the endpoint (a test judges what arrived, not when buffers came back).</summary>
    private readonly List<NativeOctets> written = [];

    /// <summary>The configuration it was made from.</summary>
    public QuicSide Side { get; }

    /// <summary>httpasm_quic_connect's or httpasm_quic_accept's answer.</summary>
    public int StartAnswer { get; }

    /// <summary>Every event reported, in order (accept's are not: the C header says so).</summary>
    public List<QuicSeen> Events { get; } = [];

    /// <summary>The last httpasm_quic_receive's answer.</summary>
    public long ReceiveAnswer { get; private set; }

    /// <summary>(4b) Every STREAM event's octets are reported consumed (httpasm_quic_stream_consumed) right after the
    /// call that gave them, as a reader that handles data as it comes does - so flow control opens with use.</summary>
    public bool AutoConsume { get; set; }

    /// <summary>(5e) Whether each call's events are copied and kept in <see cref="Events"/> (the default). False - the
    /// network simulator's transfers of hundreds of megabytes - copies and keeps nothing: <see cref="Observe"/> sees each
    /// event in place, <see cref="AutoConsume"/> still reports stream octets consumed, and the calls answer empty lists.
    /// Footgun: <see cref="Events"/> and <see cref="Delivered"/> then know nothing of what came.</summary>
    public bool KeepEvents { get; set; } = true;

    /// <summary>(5e) Called with every event as the library wrote it, before it is copied (when kept) and before its octets
    /// are reported consumed (null: none) - the simulator's applications read and check stream data in place. Footgun: an
    /// event's Data points into the connection or the datagram, valid during the callback alone; a callback may write to
    /// streams, but must not call back into the connection's receive, send or expire.</summary>
    public Action<QuicEvent>? Observe { get; set; }

    /// <summary>The last httpasm_quic_send's answer.</summary>
    public long SendAnswer { get; private set; }

    /// <summary>The last burst httpasm_quic_send described.</summary>
    public QuicBurst LastBurst { get; private set; }

    /// <summary>(4c) The path the last burst went on, copied (the burst points into the connection).</summary>
    public QuicPath LastPath { get; private set; }

    /// <summary>The connection, for the white-box reads a test makes (its TLS connection is its first member).</summary>
    public byte* Connection => connection;

    /// <summary>The TLS connection inside it (httpasm_quic_connection's first member, as include/quic/conn.inc lays it
    /// out): the tests read its QUIC secrets with httpasm_tls13_quic_secret to open the packets on the wire themselves.</summary>
    public TlsConnection* Tls => (TlsConnection*)connection;

    /// <summary>What the server showed, of a client's connection: its certificate and those that it sent behind it.</summary>
    /// <returns>The DER certificates, the server's own first (empty before its Certificate, and on a resumed connection).</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk.</exception>
    public List<byte[]> PeerChain() => TlsClientHarness.PeerChain(Tls);

    /// <summary>Allocates a connection and its memory (zeroed, so a refused start leaves nothing to wipe).</summary>
    /// <param name="side">The configuration.</param>
    /// <param name="at">The path.</param>
    /// <param name="memoryLength">The memory's octets (0: the configuration's).</param>
    private QuicEndpoint(QuicSide side, QuicPath at, nuint memoryLength)
    {
        Side = side;
        connection = (byte*)NativeMemory.AlignedAlloc(QuicApi.ConnectionSize, 16);
        new Span<byte>(connection, QuicApi.ConnectionSize).Clear();
        nuint size = memoryLength != 0 ? memoryLength : (nuint)side.Config->Memory;
        memory = (byte*)NativeMemory.AllocZeroed(Math.Max(size, 1));
        MemorySize = size;
        path = (QuicPath*)NativeMemory.AllocZeroed((nuint)sizeof(QuicPath));
        *path = at;
        output = (byte*)NativeMemory.AllocZeroed(OutputSize);
        events = (QuicEvent*)NativeMemory.AllocZeroed((nuint)(EventCapacity * sizeof(QuicEvent)));
    }

    /// <summary>The memory's octets given to the start call.</summary>
    public nuint MemorySize { get; }

    /// <summary>The memory given to the start call, for a test that looks for what is left in it. Footgun: it is the endpoint's own and not a
    /// copy, so it changes with every call, and is gone once the endpoint is disposed.</summary>
    public ReadOnlySpan<byte> Memory => new(memory, (int)MemorySize);

    /// <summary>Starts a client connection (httpasm_quic_connect).</summary>
    /// <param name="side">A client's configuration.</param>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="at">The path (null: <see cref="QuicLink.ClientPath"/>).</param>
    /// <param name="serverName">TLS's server_name (null: no options at all unless the others are given).</param>
    /// <param name="session">A session httpasm_quic_session_save wrote (null: none).</param>
    /// <param name="early">Offer 0-RTT with the session.</param>
    /// <param name="memoryLength">The memory's octets (0: the configuration's).</param>
    /// <returns>The connection (its answer in <see cref="StartAnswer"/>).</returns>
    public static QuicEndpoint Connect(QuicSide side, ulong now, QuicPath? at = null, string? serverName = "localhost",
        byte[]? session = null, bool early = false, nuint memoryLength = 0) =>
        new(side, now, at ?? QuicLink.ClientPath, serverName, session, early, memoryLength);

    /// <summary>The client's start: the options' native copies made, then httpasm_quic_connect.</summary>
    /// <param name="side">A client's configuration.</param>
    /// <param name="now">Now.</param>
    /// <param name="at">The path.</param>
    /// <param name="serverName">TLS's server_name, or null.</param>
    /// <param name="session">A session, or null.</param>
    /// <param name="early">Offer 0-RTT.</param>
    /// <param name="memoryLength">The memory's octets (0: the configuration's).</param>
    private QuicEndpoint(QuicSide side, ulong now, QuicPath at, string? serverName, byte[]? session, bool early, nuint memoryLength)
        : this(side, at, memoryLength)
    {
        if (serverName is not null || session is not null || early)
        {
            options = (TlsClientOptions*)NativeMemory.AllocZeroed((nuint)sizeof(TlsClientOptions));
            if (serverName is not null)
            {
                var name = new NativeOctets(System.Text.Encoding.ASCII.GetBytes(serverName));
                kept.Add(name);
                options->ServerName = name.Pointer;
                options->ServerNameLength = (nuint)name.Length;
            }

            if (session is not null)
            {
                var copy = new NativeOctets(session);
                kept.Add(copy);
                options->Session = copy.Pointer;
                options->SessionLength = (nuint)copy.Length;
            }

            options->Flags = early ? TlsEngine.ResumeEarlyData : 0;
        }

        StartAnswer = Native.QuicConnect(connection, side.Config, memory, MemorySize, path, options, now);
        started = StartAnswer == 0;
    }

    /// <summary>Starts a server connection from a client's first datagram (httpasm_quic_accept).</summary>
    /// <param name="side">A server's configuration.</param>
    /// <param name="datagram">The datagram (copied: it is opened in place).</param>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="at">The path it came on (null: <see cref="QuicLink.ServerPath"/>).</param>
    /// <param name="memoryLength">The memory's octets (0: the configuration's).</param>
    /// <param name="ecn">(5b) The datagram's ECN mark (HTTPASM_QUIC_ECN_*: 0 Not-ECT, 1 ECT(1), 2 ECT(0), 3 CE).</param>
    /// <returns>The connection (its answer in <see cref="StartAnswer"/>).</returns>
    public static QuicEndpoint Accept(QuicSide side, byte[] datagram, ulong now, QuicPath? at = null, nuint memoryLength = 0,
        uint ecn = 0) =>
        new(side, datagram, now, at ?? QuicLink.ServerPath, memoryLength, ecn);

    /// <summary>The server's start.</summary>
    /// <param name="side">A server's configuration.</param>
    /// <param name="datagram">The datagram.</param>
    /// <param name="now">Now.</param>
    /// <param name="at">The path.</param>
    /// <param name="memoryLength">The memory's octets (0: the configuration's).</param>
    /// <param name="ecn">(5b) The datagram's ECN mark.</param>
    private QuicEndpoint(QuicSide side, byte[] datagram, ulong now, QuicPath at, nuint memoryLength, uint ecn)
        : this(side, at, memoryLength)
    {
        byte* d = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, datagram.Length));
        try
        {
            datagram.CopyTo(new Span<byte>(d, datagram.Length));
            StartAnswer = Native.QuicAccept(connection, side.Config, memory, MemorySize, d, (nuint)datagram.Length, path, ecn,
                now);
        }
        finally
        {
            NativeMemory.Free(d);
        }

        started = StartAnswer is 0 or -2;
    }

    /// <summary>(4c) The events' room a receive or expire gives when its caller names none (at most
    /// <see cref="EventCapacity"/>): a test that judges what waits for room - the IDs told before their frames go - sets
    /// it for every call the link makes.</summary>
    public int Capacity { get; set; } = EventCapacity;

    /// <summary>httpasm_quic_receive over a native copy of the datagram (opened in place; the events' octets copied
    /// before the copy is freed).</summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="from">The path it came on (null: the connection's active path now - the one it started on until a move;
    /// (4c) after a migration the path it moved to, so a datagram forged without a path arrives where the connection is,
    /// not from an address a client left, which RFC 9000 9-6 drops unseen).</param>
    /// <param name="capacity">The events' room (at most <see cref="EventCapacity"/>; 0: <see cref="Capacity"/>).</param>
    /// <param name="ecn">(5b) The datagram's ECN mark (HTTPASM_QUIC_ECN_*: 0 Not-ECT - a forged datagram's unless a test
    /// marks it -, 1 ECT(1), 2 ECT(0), 3 CE).</param>
    /// <returns>The events it reported.</returns>
    public List<QuicSeen> Receive(byte[] datagram, ulong now, QuicPath? from = null, int capacity = 0, uint ecn = 0)
    {
        capacity = capacity == 0 ? Capacity : capacity;
        byte* d = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, datagram.Length));
        QuicPath p = from ?? QuicPaths.SlotPath(this, QuicPaths.ActiveSlot(this));
        try
        {
            datagram.CopyTo(new Span<byte>(d, datagram.Length));
            ReceiveAnswer = Native.QuicReceive(connection, d, (nuint)datagram.Length, &p, ecn, now, events, (nuint)capacity);
            return Collect(ReceiveAnswer);
        }
        finally
        {
            NativeMemory.Free(d);
        }
    }

    /// <summary>httpasm_quic_send into the output buffer, split into datagrams as the burst says (and the burst checked
    /// against the answer: its lengths add up, every datagram but the last is full).</summary>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="capacity">The room given (at most <see cref="OutputSize"/>).</param>
    /// <returns>The datagrams.</returns>
    /// <exception cref="InvalidOperationException">The burst disagrees with the octets written.</exception>
    public List<byte[]> Send(ulong now, int capacity = OutputSize)
    {
        QuicBurst burst = default;
        burst.Size = 0xA5A5A5A5;
        SendAnswer = Native.QuicSend(connection, output, (nuint)capacity, now, &burst);
        LastBurst = burst;
        List<byte[]> datagrams = [];
        if (SendAnswer <= 0)
        {
            return datagrams;
        }

        if (burst.Length != (ulong)SendAnswer || burst.Count == 0 || burst.Size == 0
            || burst.Length > burst.Size * burst.Count || burst.Length <= burst.Size * (burst.Count - 1))
        {
            throw new InvalidOperationException($"the burst ({burst.Count} x {burst.Size}, {burst.Length}) disagrees with {SendAnswer}");
        }

        if (burst.Path is null)
        {
            throw new InvalidOperationException("the burst names no path");
        }

        LastPath = *burst.Path;

        for (ulong i = 0, at = 0; i < burst.Count; i++)
        {
            ulong size = Math.Min(burst.Size, burst.Length - at);
            datagrams.Add(new ReadOnlySpan<byte>(output + at, (int)size).ToArray());
            at += size;
        }

        return datagrams;
    }

    /// <summary>
    /// (M4 step 10) httpasm_quic_send into a room of its own, past <see cref="OutputSize"/> - so one call can write more
    /// datagrams than the endpoint's buffer holds (64 KB: 54 datagrams of 1,200 octets) - split into datagrams as the burst
    /// says. For a test of what a call does past a count no smaller room reaches (the send call's list of 64 packets
    /// waiting for their header protection, masked when it fills). The burst is checked as <see cref="Send"/> checks it,
    /// and <see cref="LastBurst"/> and <see cref="LastPath"/> are left as a call through <see cref="Send"/> would leave them.
    /// </summary>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="capacity">The room given.</param>
    /// <returns>The datagrams.</returns>
    /// <exception cref="InvalidOperationException">The burst disagrees with the octets written, or names no path.</exception>
    public List<byte[]> SendWide(ulong now, int capacity)
    {
        byte* room = (byte*)NativeMemory.AllocZeroed((nuint)capacity);
        try
        {
            QuicBurst burst = default;
            burst.Size = 0xA5A5A5A5;
            SendAnswer = Native.QuicSend(connection, room, (nuint)capacity, now, &burst);
            LastBurst = burst;
            List<byte[]> datagrams = [];
            if (SendAnswer <= 0)
            {
                return datagrams;
            }

            if (burst.Length != (ulong)SendAnswer || burst.Count == 0 || burst.Size == 0
                || burst.Length > burst.Size * burst.Count || burst.Length <= burst.Size * (burst.Count - 1))
            {
                throw new InvalidOperationException($"the burst ({burst.Count} x {burst.Size}, {burst.Length}) disagrees with {SendAnswer}");
            }

            if (burst.Path is null)
            {
                throw new InvalidOperationException("the burst names no path");
            }

            LastPath = *burst.Path;
            for (ulong i = 0, at = 0; i < burst.Count; i++)
            {
                ulong size = Math.Min(burst.Size, burst.Length - at);
                datagrams.Add(new ReadOnlySpan<byte>(room + at, (int)size).ToArray());
                at += size;
            }

            return datagrams;
        }
        finally
        {
            NativeMemory.Free(room);
        }
    }

    /// <summary>httpasm_quic_deadline.</summary>
    /// <returns>The next deadline, or ulong.MaxValue.</returns>
    public ulong Deadline() => Native.QuicDeadline(connection);

    /// <summary>
    /// The connection's deadline as a driver that waits for timers should see it (M4 step 4d): the idle timeout's end - or
    /// any time at or past it - is no timer to wait for, since waiting for it is what ends a quiet connection; it reads as
    /// none. The idle end is read from the connection (conn.inc's .idle_from and .idle_timeout, white-box): the timer's start
    /// plus the timeout, which the library raises to three PTOs - so a deadline past this end and before the library's is
    /// taken for the idle one too, which only a test with a timeout under three PTOs could meet (such a test runs its own
    /// clock). <see cref="QuicLink.Run"/> and <see cref="QuicPaths.Drive"/> wait by it.
    /// </summary>
    /// <returns>The next deadline a driver should wait for, or ulong.MaxValue.</returns>
    public ulong TimerDeadline()
    {
        ulong deadline = Deadline();
        ulong timeout = *(ulong*)(connection + IdleTimeoutAt);
        if (timeout == 0)
        {
            return deadline;
        }

        ulong end = *(ulong*)(connection + IdleFromAt) + timeout;
        return deadline >= end ? ulong.MaxValue : deadline;
    }

    /// <summary>conn.inc's .idle_from (4d): the idle timer's start, microseconds. Kept in step with the layout by the
    /// connection's size, which QuicConnTests checks.</summary>
    private const int IdleFromAt = 8320;

    /// <summary>conn.inc's .idle_timeout (4d): the effective max_idle_timeout in microseconds (0: none).</summary>
    private const int IdleTimeoutAt = 8328;

    /// <summary>httpasm_quic_expire.</summary>
    /// <param name="now">Now, microseconds.</param>
    /// <returns>The events it reported.</returns>
    public List<QuicSeen> Expire(ulong now) => Collect(Native.QuicExpire(connection, now, events, (nuint)Capacity));

    /// <summary>httpasm_quic_expire with an array of a chosen size (4b: what waits is told as the room allows).</summary>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="capacity">The events' room (at most <see cref="EventCapacity"/>).</param>
    /// <returns>The events it reported.</returns>
    public List<QuicSeen> ExpireWith(ulong now, int capacity) => Collect(Native.QuicExpire(connection, now, events, (nuint)capacity));

    /// <summary>httpasm_quic_close.</summary>
    /// <param name="error">The error code.</param>
    /// <param name="application">An application's error.</param>
    /// <param name="reason">The reason (null: none).</param>
    /// <returns>Its answer.</returns>
    public int Close(ulong error, bool application, byte[]? reason = null)
    {
        fixed (byte* r = reason)
        {
            return Native.QuicClose(connection, error, application ? 1 : 0, reason is null ? null : r, (nuint)(reason?.Length ?? 0));
        }
    }

    /// <summary>httpasm_quic_state.</summary>
    public int State => Native.QuicState(connection);

    /// <summary>httpasm_quic_scid's ID, copied.</summary>
    public byte[] Scid
    {
        get
        {
            byte* cid = null;
            nuint n = Native.QuicScid(connection, &cid);
            return new ReadOnlySpan<byte>(cid, (int)n).ToArray();
        }
    }

    /// <summary>
    /// (M4 step 7c) Every session a client's tickets made, saved as their SESSION event came - httpasm_quic_session_save of
    /// each of the event's tickets, in order, inside the call that reported it - and the one a test resumes with. The
    /// pending tickets' octets lie in the datagram that carried them (or TLS's reassembly of CRYPTO data), and
    /// <see cref="Receive(byte[], ulong, QuicPath?, int, uint)"/> frees its native copy of a datagram as the call returns:
    /// a <see cref="SaveSession"/> made after it reads freed memory, which holds the ticket only until the allocator gives
    /// it out again (the HTTP/3 0-RTT test's first connection took a few datagrams more before its save, and resumed with a
    /// ticket of another allocation's octets: the server could not open it, and the handshake went full).
    /// </summary>
    public List<byte[]> Sessions { get; } = [];

    /// <summary>httpasm_quic_session_save of one ticket, now. Footgun: after the call that reported the SESSION event has
    /// returned, the ticket's octets are freed memory (<see cref="Sessions"/>): only the refusals - an index past the
    /// count, a server connection, too little room, none of which reads the ticket - are safe to test this way later, and a
    /// save that succeeds then throws. (2026-12-22: nine tests resumed with one saved late. They passed while the allocator
    /// left the freed datagram alone, failed under the checked one, and on the coverage build one of them now and then, its
    /// ticket the runtime's own octets.)</summary>
    /// <param name="index">The ticket's index.</param>
    /// <param name="capacity">The room given.</param>
    /// <returns>The session, or null when refused.</returns>
    /// <exception cref="InvalidOperationException">A session came, outside the call that reported its ticket.</exception>
    public byte[]? SaveSession(int index, int capacity = 1 << 14)
    {
        byte[]? session = SaveNow(index, capacity);
        return session is null ? null : throw new InvalidOperationException("the ticket's memory is freed by now: use Sessions");
    }

    /// <summary><see cref="SaveSession"/> while the ticket's datagram is still there: for the call that reports its event.</summary>
    /// <param name="index">The ticket's index.</param>
    /// <param name="capacity">The room given.</param>
    /// <returns>The session, or null when refused.</returns>
    private byte[]? SaveNow(int index, int capacity = 1 << 14)
    {
        byte[] out_ = new byte[capacity];
        fixed (byte* o = out_)
        {
            long n = Native.QuicSessionSave(connection, (nuint)index, o, (nuint)capacity);
            return n < 0 ? null : out_[..(int)n];
        }
    }

    /// <summary>httpasm_quic_set_token.</summary>
    /// <param name="token">The token.</param>
    /// <returns>Its answer.</returns>
    public int SetToken(byte[] token)
    {
        fixed (byte* t = token)
        {
            return Native.QuicSetToken(connection, t, (nuint)token.Length);
        }
    }

    /// <summary>httpasm_quic_stream_open (4b).</summary>
    /// <param name="unidirectional">A unidirectional stream (else bidirectional).</param>
    /// <returns>Its ID, or -1.</returns>
    public long OpenStream(bool unidirectional = false) => Native.QuicStreamOpen(connection, unidirectional ? 1 : 0);

    /// <summary>httpasm_quic_stream_write over a native copy of data that lives as long as the endpoint.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="data">The octets.</param>
    /// <param name="fin">The stream's FIN after them.</param>
    /// <returns>Its answer.</returns>
    public int Write(ulong stream, byte[] data, bool fin = false)
    {
        var copy = new NativeOctets(data);
        written.Add(copy);
        return Native.QuicStreamWrite(connection, stream, copy.Pointer, (nuint)data.Length, fin ? 1 : 0);
    }

    /// <summary>
    /// (5e) httpasm_quic_stream_write over the caller's own native octets, with no copy - the simulator's senders write one
    /// pattern buffer again and again, which a copy per write (<see cref="Write"/>) would turn into gigabytes kept until the
    /// endpoint goes.
    /// </summary>
    /// <remarks>Footgun: the octets must stay valid and unchanged until the library reports them acknowledged
    /// (HTTPASM_QUIC_EVENT_ACKED) or the endpoint is disposed - the library reads them again for every retransmission.</remarks>
    /// <param name="stream">The stream.</param>
    /// <param name="data">The octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="fin">The stream's FIN after them.</param>
    /// <returns>Its answer: 0, or the library's refusal (a full segment ring among them: config.segments).</returns>
    public int WriteNative(ulong stream, byte* data, nuint length, bool fin = false) =>
        Native.QuicStreamWrite(connection, stream, data, length, fin ? 1 : 0);

    /// <summary>httpasm_quic_stream_consumed (4b).</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="octets">The octets consumed now.</param>
    /// <returns>Its answer.</returns>
    public int Consumed(ulong stream, ulong octets) => Native.QuicStreamConsumed(connection, stream, octets);

    /// <summary>httpasm_quic_stream_reset (4b).</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="error">The application error.</param>
    /// <returns>Its answer.</returns>
    public int ResetStream(ulong stream, ulong error) => Native.QuicStreamReset(connection, stream, error);

    /// <summary>httpasm_quic_stream_stop (4b).</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="error">The application error.</param>
    /// <returns>Its answer.</returns>
    public int StopStream(ulong stream, ulong error) => Native.QuicStreamStop(connection, stream, error);

    /// <summary>httpasm_quic_stream_priority (4b).</summary>
    /// <param name="stream">The stream, or <see cref="QuicApi.Datagrams"/>.</param>
    /// <param name="urgency">0-7.</param>
    /// <returns>Its answer.</returns>
    public int Priority(ulong stream, uint urgency) => Native.QuicStreamPriority(connection, stream, urgency);

    /// <summary>httpasm_quic_datagram_send (4b): the library copies the payload.</summary>
    /// <param name="data">The payload.</param>
    /// <returns>Its number, or -1.</returns>
    public long SendDatagram(byte[] data)
    {
        fixed (byte* d = data)
        {
            return Native.QuicDatagramSend(connection, data.Length == 0 ? (byte*)1 : d, (nuint)data.Length);
        }
    }

    /// <summary>httpasm_quic_probe (4c): a client validates a path without moving.</summary>
    /// <param name="at">The path.</param>
    /// <param name="now">Now, microseconds (the validation's timers start from it).</param>
    /// <returns>Its answer.</returns>
    public int Probe(QuicPath at, ulong now) => Native.QuicProbe(connection, &at, now);

    /// <summary>httpasm_quic_migrate (4c): a client moves to a path.</summary>
    /// <param name="at">The path.</param>
    /// <param name="now">Now, microseconds (a validation it starts is timed from it).</param>
    /// <returns>Its answer.</returns>
    public int Migrate(QuicPath at, ulong now) => Native.QuicMigrate(connection, &at, now);

    /// <summary>httpasm_quic_max_datagram (4c): the active path's PLPMTU.</summary>
    public int MaxDatagram => (int)Native.QuicMaxDatagram(connection);

    /// <summary>httpasm_quic_update_keys (4d): our key update (RFC 9001 6.1).</summary>
    /// <param name="now">Now, microseconds (compared with the earliest time an update may go: 6.5-6).</param>
    /// <returns>Its answer: 0, or -1 while an update may not go.</returns>
    public int UpdateKeys(ulong now) => Native.QuicUpdateKeys(connection, now);

    /// <summary>httpasm_quic_ping (4d): a PING owed in the next 1-RTT packet (RFC 9000 10.1.1, 10.1.2).</summary>
    /// <returns>Its answer: 0, or -1 when not connected.</returns>
    public int Ping() => Native.QuicPing(connection);

    /// <summary>The datagrams of every burst due now: httpasm_quic_send called until it answers nothing (4c: another
    /// path's answers, a DPLPMTUD probe and the active path's data are bursts of their own), each with its path.</summary>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="calls">The most calls (a guard against a sender that never stops).</param>
    /// <returns>The datagrams with the path each went on.</returns>
    /// <exception cref="InvalidOperationException">The sender still had bursts after <paramref name="calls"/> calls, or a
    /// burst disagreed with the octets written.</exception>
    public List<(byte[] Datagram, QuicPath Path)> SendAll(ulong now, int calls = 64)
    {
        List<(byte[], QuicPath)> all = [];
        for (int i = 0; i < calls; i++)
        {
            List<byte[]> burst = Send(now);
            if (burst.Count == 0)
            {
                return all;
            }

            all.AddRange(burst.Select(d => (d, LastPath)));
        }

        throw new InvalidOperationException($"httpasm_quic_send still sent after {calls} calls");
    }

    /// <summary>
    /// What a stream delivered so far, from its STREAM events in order (4b): each event's offset must be where the
    /// octets before it ended (in order, no gap, no octet twice), and a FIN comes once, last.
    /// </summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The octets and whether the FIN came.</returns>
    /// <exception cref="InvalidOperationException">The events broke the order (a gap, an overlap, data after a FIN).</exception>
    public (byte[] Data, bool Fin) Delivered(ulong stream)
    {
        List<byte> data = [];
        bool fin = false;
        foreach (QuicSeen e in Events.Where(e => e.Kind == QuicApi.EventStream && e.A == stream))
        {
            if (fin || e.B != (ulong)data.Count)
            {
                throw new InvalidOperationException($"stream {stream}: an event at {e.B} after {data.Count} octets{(fin ? " and the FIN" : "")}");
            }

            data.AddRange(e.Data ?? []);
            fin = (e.Flags & QuicApi.EfFin) != 0;
        }

        return ([.. data], fin);
    }

    /// <summary>How many octets a stream delivered so far: for whoever waits for them, step by step, and needs no copy of them each time.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The octets of its STREAM events, whatever their order (<see cref="Delivered"/> judges that).</returns>
    public long DeliveredLength(ulong stream)
    {
        long octets = 0;
        foreach (QuicSeen e in Events)
        {
            octets += e.Kind == QuicApi.EventStream && e.A == stream ? e.Data?.Length ?? 0 : 0;
        }

        return octets;
    }

    /// <summary>TLS's secret of a level and direction as httpasm_tls13_quic_secret gives it now (the connection's TLS
    /// forgets a level's secrets when its keys are discarded).</summary>
    /// <param name="level">1 0-RTT, 2 Handshake, 3 1-RTT.</param>
    /// <param name="write">Ours (else the peer's).</param>
    /// <returns>The secret and its suite, or null when there is none.</returns>
    public (byte[] Secret, int Suite)? Secret(int level, bool write)
    {
        (int answer, byte[] secret, uint suite) = TlsQuic.Secret(Tls, level, write ? 1 : 0);
        return answer > 0 ? (secret[..answer], (int)suite) : null;
    }

    /// <summary>Copies the call's events out (their octets too) and keeps them in <see cref="Events"/> - or, (5e) with
    /// <see cref="KeepEvents"/> false, only shows each to <see cref="Observe"/> - and reports stream octets consumed when
    /// <see cref="AutoConsume"/> asks.</summary>
    /// <param name="answer">The call's answer: the events written, or -1.</param>
    /// <returns>The events.</returns>
    /// <exception cref="InvalidOperationException">The core refuses octets of a stream as consumed that it had just delivered.</exception>
    private List<QuicSeen> Collect(long answer)
    {
        if (!KeepEvents)
        {
            // (5e) Lean: each event seen in place, then its octets consumed as AutoConsume asks - nothing copied or kept,
            // so a transfer of any size costs no memory here.
            for (long i = 0; i < answer; i++)
            {
                QuicEvent e = events[i];
                KeepSessions(e);
                Observe?.Invoke(e);
                if (AutoConsume && e.Kind == QuicApi.EventStream && e.Length > 0
                    && Native.QuicStreamConsumed(connection, e.A, e.Length) != 0)
                {
                    throw new InvalidOperationException($"stream {e.A}: {e.Length} octets delivered at {e.B} could not be consumed");
                }
            }

            return [];
        }

        List<QuicSeen> seen = [];
        for (long i = 0; i < answer; i++)
        {
            QuicEvent e = events[i];
            KeepSessions(e);
            Observe?.Invoke(e);
            byte[]? data = e.Data is null ? null : new ReadOnlySpan<byte>(e.Data, (int)e.Length).ToArray();
            seen.Add(new QuicSeen(e.Kind, e.Flags, e.A, e.B, data, e.Length));
        }

        Events.AddRange(seen);
        foreach (QuicSeen e in seen.Where(e => AutoConsume && e.Kind == QuicApi.EventStream && e.Length > 0))
        {
            int consumed = Native.QuicStreamConsumed(connection, e.A, e.Length);
            if (consumed != 0)
            {
                throw new InvalidOperationException($"stream {e.A}: {e.Length} octets delivered at {e.B} could not be consumed");
            }
        }
        return seen;
    }

    /// <summary>(7c) A SESSION event's tickets saved into <see cref="Sessions"/> while the call that reported it still holds
    /// the datagram they lie in (the event's a is how many: TLS forgets earlier ones as each CRYPTO chunk comes, so every
    /// event's tickets are new). A ticket the library refuses to save adds nothing - a test of such a ticket reads the
    /// refusal from <see cref="SaveSession"/> itself. Any other event: nothing.</summary>
    /// <param name="e">The event as the library wrote it.</param>
    private void KeepSessions(QuicEvent e)
    {
        if (e.Kind != QuicApi.EventSession)
        {
            return;
        }

        for (ulong i = 0; i < e.A; i++)
        {
            // 128 KiB: room for the largest ticket a NewSessionTicket carries (2^16 - 1 octets) with the session's header
            // and the server's transport parameters - so no room is never why a ticket is missing here
            byte[]? session = SaveNow((int)i, capacity: 1 << 17);
            if (session is not null)
            {
                Sessions.Add(session);
            }
        }
    }

    /// <summary>Wipes a started connection and frees everything.</summary>
    public void Dispose()
    {
        if (started)
        {
            Native.QuicWipe(connection);
        }

        NativeMemory.AlignedFree(connection);
        NativeMemory.Free(memory);
        NativeMemory.Free(path);
        NativeMemory.Free(output);
        NativeMemory.Free(events);
        NativeMemory.Free(options);
        foreach (NativeOctets o in kept)
        {
            o.Dispose();
        }

        foreach (NativeOctets o in written)
        {
            o.Dispose();
        }
    }
}

/// <summary>
/// A client and a server of the library joined by a simulated network (M4 step 4a-2): datagrams cross after a one-way
/// delay, in order, unless <see cref="Tamper"/> changes or drops them; the server's first datagram from the client goes
/// to <see cref="Gate"/> (a stateless answer: Version Negotiation, a Retry) or starts the server's connection, or, where the
/// server has every address proven (<see cref="QuicApi.CfRetry"/>) and this one is not, is answered with a Retry. Every
/// datagram is kept as sent (<see cref="Wire"/>), and each side's TLS secrets as they appear (<see cref="Secrets"/>), so a
/// test opens every packet itself (<see cref="QuicWire"/>). Time is simulated: when nothing moves, the clock jumps to the
/// earliest deadline and the timers run.
/// </summary>
internal sealed class QuicLink : IDisposable
{
    /// <summary>The client's path: 192.0.2.1:50000 to 198.51.100.7:443 (RFC 5737's documentation addresses).</summary>
    public static QuicPath ClientPath => Path(true);

    /// <summary>The server's path: the same two addresses the other way round.</summary>
    public static QuicPath ServerPath => Path(false);

    /// <summary>The client's configuration.</summary>
    public QuicSide ClientSide { get; }

    /// <summary>The server's.</summary>
    public QuicSide ServerSide { get; }

    /// <summary>The client's connection.</summary>
    public QuicEndpoint Client { get; }

    /// <summary>The server's (null until the first datagram is accepted).</summary>
    public QuicEndpoint? Server { get; private set; }

    /// <summary>Every server connection started, the refused ones included (disposed with the link).</summary>
    public List<QuicEndpoint> Accepted { get; } = [];

    /// <summary>The simulated clock, microseconds.</summary>
    public ulong Now { get; set; }

    /// <summary>The one-way delay, microseconds.</summary>
    public ulong Delay { get; set; } = 10_000;

    /// <summary>Every datagram as its sender wrote it, in order.</summary>
    public List<(bool FromClient, byte[] Datagram)> Wire { get; } = [];

    /// <summary>(4c) The path each datagram of <see cref="Wire"/> went on, as its sender's burst named it (the same index).</summary>
    public List<QuicPath> WirePaths { get; } = [];

    /// <summary>Changes a datagram in flight (null: dropped); null: none.</summary>
    public Func<bool, byte[], byte[]?>? Tamper { get; set; }

    /// <summary>(5b) Changes a datagram's ECN mark in flight - given who sent it and its sender's mark, the mark it
    /// arrives with: 0 a path that clears marks, 3 a congested router's CE; null: marks arrive as sent (ECN-capable
    /// both ways).</summary>
    public Func<bool, uint, uint>? EcnTamper { get; set; }

    /// <summary>(4b) The server's connection consumes its stream data as it comes (<see cref="QuicEndpoint.AutoConsume"/>),
    /// from its accept on; the client's is set on <see cref="Client"/> itself.</summary>
    public bool ServerConsumes { get; set; }

    /// <summary>The server's stateless gate for a datagram before its connection exists: a datagram to answer with (a
    /// Version Negotiation, a Retry) instead of accepting, or null to accept. Null: accept everything.</summary>
    public Func<byte[], byte[]?>? Gate { get; set; }

    /// <summary>(4c) A NAT in front of the client: the address the server sees for each address the client sends from
    /// (null: none). Its answers are remembered, so the server's datagrams to a mapped address reach the client's real
    /// one; change it mid-test to rebind.</summary>
    public Func<HttpAsmAddress, HttpAsmAddress>? Nat { get; set; }

    /// <summary>(4c) The largest UDP payload the network carries both ways (0: any): a larger datagram is lost, as on a
    /// path whose MTU is smaller - what DPLPMTUD finds.</summary>
    public int PathMtu { get; set; }

    /// <summary>(4c) The NAT's mappings seen so far: the address the server sees, to the client's real one.</summary>
    private readonly Dictionary<(ushort Family, ushort Port, ulong Low, ulong High), HttpAsmAddress> natBack = [];

    /// <summary>Each side's TLS secrets as they appeared: (client's, level, write) to the secret and its suite.</summary>
    public Dictionary<(bool Client, int Level, bool Write), (byte[] Secret, int Suite)> Secrets { get; } = [];

    /// <summary>Starts the client (its connection's answer must be 0).</summary>
    /// <param name="clientSide">The client's configuration.</param>
    /// <param name="serverSide">The server's.</param>
    /// <param name="now">The clock's start (0: a time far from zero, so no deadline is mistaken for none).</param>
    /// <param name="session">A session for the client to offer, or null.</param>
    /// <param name="early">Offer 0-RTT with it.</param>
    /// <param name="at">(4c) The client's first path - its local address and the server's (null:
    /// <see cref="ClientPath"/>); the server's comes from the client's bursts, so an IPv6 path gives both sides IPv6.</param>
    /// <exception cref="InvalidOperationException">The client did not start.</exception>
    public QuicLink(QuicSide clientSide, QuicSide serverSide, ulong now = 0, byte[]? session = null, bool early = false,
        QuicPath? at = null)
    {
        ClientSide = clientSide;
        ServerSide = serverSide;
        Now = now != 0 ? now : 1_000_000_000;
        Client = QuicEndpoint.Connect(clientSide, Now, at: at, session: session, early: early);
        if (Client.StartAnswer != 0)
        {
            Client.Dispose();
            throw new InvalidOperationException($"the client did not start ({Client.StartAnswer})");
        }
    }

    /// <summary>
    /// Runs the exchange: each round the client's datagrams cross, then the server's; a round where nothing crossed
    /// moves the clock to the earliest deadline (within <paramref name="horizon"/>) and runs the timers due - the idle
    /// timeout's end no deadline to wait for (4d: <see cref="QuicEndpoint.TimerDeadline"/>). Stops after
    /// <paramref name="rounds"/>, or when nothing is due and no timer but the idle timeout is set.
    /// </summary>
    /// <param name="rounds">The most rounds.</param>
    /// <param name="horizon">How far past now a deadline may be to be waited for, microseconds.</param>
    public void Run(int rounds = 32, ulong horizon = 60_000_000)
    {
        for (int r = 0; r < rounds; r++)
        {
            bool moved = false;
            foreach (byte[] d in Client.Send(Now))
            {
                moved = true;
                Cross(true, d, Client.LastPath, Client.LastBurst.Ecn);
            }

            Capture();
            Now += Delay;
            if (Server is not null)
            {
                foreach (byte[] d in Server.Send(Now))
                {
                    moved = true;
                    Cross(false, d, Server.LastPath, Server.LastBurst.Ecn);
                }
            }

            Capture();
            Now += Delay;
            if (moved)
            {
                continue;
            }

            ulong next = Math.Min(Client.TimerDeadline(), Server?.TimerDeadline() ?? ulong.MaxValue);
            if (next == ulong.MaxValue || next > Now + horizon)
            {
                return;
            }

            Now = Math.Max(Now, next);
            if (Client.Deadline() <= Now)
            {
                Client.Expire(Now);
            }

            if (Server is not null && Server.Deadline() <= Now)
            {
                Server.Expire(Now);
            }

            Capture();
        }
    }

    /// <summary>One datagram across on the sides' first paths (the client's 192.0.2.1:50000 to the server's
    /// 198.51.100.7:443): what a test that forges or replays a datagram means.</summary>
    /// <param name="fromClient">The client sent it.</param>
    /// <param name="datagram">The datagram.</param>
    public void Cross(bool fromClient, byte[] datagram) => Cross(fromClient, datagram, fromClient ? ClientPath : ServerPath);

    /// <summary>
    /// One datagram across: kept as sent, tampered with, dropped when larger than <see cref="PathMtu"/>, then given to the
    /// receiver on the path it arrives on (4c) - the client's source address through <see cref="Nat"/> as the server sees
    /// it, the server's datagram to a mapped address back to the client's real one - or the server's gate and accept.
    /// </summary>
    /// <param name="fromClient">The client sent it.</param>
    /// <param name="datagram">The datagram.</param>
    /// <param name="sent">The path its sender's burst named (local: where it left from; remote: where it goes).</param>
    /// <param name="ecn">(5b) The ECN mark its sender's burst asked for (burst.ecn; 0: Not-ECT), delivered as
    /// <see cref="EcnTamper"/> leaves it.</param>
    public void Cross(bool fromClient, byte[] datagram, QuicPath sent, uint ecn = 0)
    {
        Wire.Add((fromClient, datagram));
        WirePaths.Add(sent);
        byte[]? d = Tamper is null ? datagram : Tamper(fromClient, datagram);
        if (d is null || (PathMtu != 0 && d.Length > PathMtu))
        {
            return;
        }

        uint mark = EcnTamper is null ? ecn : EcnTamper(fromClient, ecn);
        if (!fromClient)
        {
            QuicPath at = new() { Local = Unmapped(sent.Remote), Remote = sent.Local };
            Client.Receive(d, Now + Delay, at, ecn: mark);
            return;
        }

        QuicPath arrived = new() { Local = sent.Remote, Remote = Mapped(sent.Local) };
        if (Server is not null)
        {
            Server.Receive(d, Now + Delay, arrived, ecn: mark);
            return;
        }

        byte[]? answer = Gate?.Invoke(d);
        if (answer is not null)
        {
            Answer(answer);
            return;
        }

        QuicEndpoint server = QuicEndpoint.Accept(ServerSide, d, Now + Delay, arrived, ecn: mark);
        server.AutoConsume = ServerConsumes;
        Accepted.Add(server);
        if (server.StartAnswer is 0 or -2)
        {
            Server = server;
        }
        else if (server.StartAnswer == -3)
        {
            Answer(Retry(d, arrived));              // its address is to be proven first: what httpasm.h has a server's loop do
        }
    }

    /// <summary>A stateless answer of the server's crosses to the client: kept as sent, and tampered with, as a connection's datagrams are.</summary>
    /// <param name="answer">The datagram.</param>
    private void Answer(byte[] answer)
    {
        Wire.Add((false, answer));
        WirePaths.Add(ServerPath);
        byte[]? a = Tamper is null ? answer : Tamper(false, answer);
        if (a is not null)
        {
            Client.Receive(a, Now + 2 * Delay);
        }
    }

    /// <summary>The server's Retry (httpasm_quic_send_retry) for a client's first datagram.</summary>
    /// <param name="datagram">The client's datagram, as it came.</param>
    /// <param name="path">The path it came on, whose address the Retry's token is good for.</param>
    /// <returns>The Retry. The test fails where the server makes none.</returns>
    private unsafe byte[] Retry(byte[] datagram, QuicPath path)
    {
        byte[] answer = new byte[256];
        fixed (byte* d = datagram, a = answer)
        {
            QuicHeaderView view;
            Assert.Equal(0, Native.QuicHeader(d, (nuint)datagram.Length, 8, &view));
            long length = Native.QuicSendRetry(ServerSide.Config, &view, &path, Now + Delay, a, 256);
            Assert.True(length > 0, "the server made no Retry");
            return answer[..(int)length];
        }
    }

    /// <summary>The address the server sees for one the client sent from: <see cref="Nat"/>'s, remembered for the way
    /// back.</summary>
    /// <param name="real">The client's address.</param>
    /// <returns>What the server sees.</returns>
    private HttpAsmAddress Mapped(HttpAsmAddress real)
    {
        if (Nat is null)
        {
            return real;
        }

        HttpAsmAddress seen = Nat(real);
        natBack[Key(seen)] = real;
        return seen;
    }

    /// <summary>The client's real address behind one the server sends to (itself when the NAT never made it).</summary>
    /// <param name="seen">The address the server sends to.</param>
    /// <returns>The client's.</returns>
    private HttpAsmAddress Unmapped(HttpAsmAddress seen) => natBack.TryGetValue(Key(seen), out HttpAsmAddress real) ? real : seen;

    /// <summary>An address as a dictionary key.</summary>
    /// <param name="a">The address.</param>
    /// <returns>Its family, port and octets.</returns>
    private static unsafe (ushort, ushort, ulong, ulong) Key(HttpAsmAddress a) =>
        (a.Family, a.Port, BinaryPrimitives.ReadUInt64LittleEndian(new ReadOnlySpan<byte>(a.Address, 8)),
            BinaryPrimitives.ReadUInt64LittleEndian(new ReadOnlySpan<byte>(a.Address + 8, 8)));

    /// <summary>Records both sides' TLS secrets that are there now (0-RTT, Handshake, 1-RTT; each direction).</summary>
    public void Capture()
    {
        foreach ((bool isClient, QuicEndpoint? e) in new[] { (true, (QuicEndpoint?)Client), (false, Server) })
        {
            for (int level = 1; e is not null && level <= 3; level++)
            {
                foreach (bool write in new[] { false, true })
                {
                    if (e.Secret(level, write) is { } s)
                    {
                        Secrets[(isClient, level, write)] = s;
                    }
                }
            }
        }
    }

    /// <summary>The secret a datagram's packet of a level was sealed under: its sender's write secret, or the receiver's
    /// read secret (whichever the link saw).</summary>
    /// <param name="fromClient">The client sent it.</param>
    /// <param name="level">1 0-RTT, 2 Handshake, 3 1-RTT.</param>
    /// <returns>The secret and suite, or null.</returns>
    public (byte[] Secret, int Suite)? SealedUnder(bool fromClient, int level) =>
        Secrets.TryGetValue((fromClient, level, true), out var s) ? s
        : Secrets.TryGetValue((!fromClient, level, false), out var r) ? r : null;

    /// <summary>The client's first Destination Connection ID, from the first datagram it sent (empty before it sent).</summary>
    public byte[] OriginalDcid => Wire.Count == 0 ? [] : QuicModel.ReadHeader(Wire.First(w => w.FromClient).Datagram, 0)?.Dcid ?? [];

    /// <summary>
    /// The IDs Initial keys may come from (RFC 9001 5.2): every Destination ID the client's Initial packets carried - the
    /// first one, a new attempt's after Version Negotiation - and every Retry's Source ID (the client's Initials after a
    /// Retry are protected under it). <see cref="QuicWire.Read"/> tries each: the AEAD tells which.
    /// </summary>
    public List<byte[]> InitialIds
    {
        get
        {
            List<byte[]> ids = [];
            foreach ((bool fromClient, byte[] d) in Wire)
            {
                QuicModel.Header? h = QuicModel.ReadHeader(d, 0);
                byte[]? id = h is null ? null : fromClient && h.Type == 0 ? h.Dcid : !fromClient && h.Type == 4 ? h.Scid : null;
                if (id is not null && !ids.Any(i => i.AsSpan().SequenceEqual(id)))
                {
                    ids.Add(id);
                }
            }

            return ids;
        }
    }

    /// <summary>
    /// Every datagram on the wire opened with the tests' reader (<see cref="QuicWire.Read"/>), one line each - its
    /// direction, octets and packets with their kinds, numbers, sizes and frames - then both sides' states and events:
    /// what an assertion's message carries, so a failure shows the exchange.
    /// </summary>
    /// <returns>The description.</returns>
    public unsafe string Describe()
    {
        var text = new System.Text.StringBuilder();
        var track = new QuicWire.Track();
        List<byte[]> ids = InitialIds;
        foreach ((bool fromClient, byte[] d) in Wire)
        {
            text.Append(fromClient ? "C->S " : "S->C ").Append(d.Length).Append(':');
            int cidLength = (int)(fromClient ? ServerSide.Config->CidLength : ClientSide.Config->CidLength);
            QuicModel.Header? first = QuicModel.ReadHeader(d, cidLength);
            if (first is { Type: > 3 })
            {
                text.Append(first.Type == 4 ? " Retry" : first.Type == 5 ? " Version Negotiation" : " unknown version").AppendLine();
                continue;
            }

            foreach (QuicWire.Packet p in QuicWire.Read(d, fromClient, this, ids, cidLength, track))
            {
                string kind = p.Header.Type switch { 0 => "Initial", 1 => "0-RTT", 2 => "Handshake", _ => "1-RTT" };
                string frames = p.Pn == ulong.MaxValue ? "(does not open)"
                    : string.Join(",", p.Frames.Select(f => f.Type switch
                    {
                        0x00 => $"PADDING*{f.V1}",
                        0x02 or 0x03 => $"ACK({f.V1})",
                        0x06 => $"CRYPTO({f.V1}+{f.Data?.Length})",
                        0x1c or 0x1d => $"CLOSE({f.Type:x},{f.V1})",
                        _ => $"{f.Type:x}",
                    }));
                text.Append($" [{kind} pn {(p.Pn == ulong.MaxValue ? "?" : p.Pn)} {p.Size}B {frames}]");
            }

            text.AppendLine();
        }

        foreach ((string name, QuicEndpoint? e) in new[] { ("client", (QuicEndpoint?)Client), ("server", Server) })
        {
            text.AppendLine(e is null ? $"{name}: none" : $"{name}: state {e.State}, receive {e.ReceiveAnswer}, send {e.SendAnswer}, " +
                $"events {string.Join("; ", e.Events.Select(v => $"{v.Kind}/{v.Flags:x}/{v.A:x}/{v.B:x}"))}");
        }

        return text.ToString();
    }

    /// <summary>The documentation addresses as a path from one side.</summary>
    /// <param name="client">The client's view.</param>
    /// <returns>The path.</returns>
    private static unsafe QuicPath Path(bool client)
    {
        HttpAsmAddress c = default, s = default;
        c.Family = 2;
        c.Port = 50000;
        s.Family = 2;
        s.Port = 443;
        byte[] ca = [192, 0, 2, 1], sa = [198, 51, 100, 7];
        for (int i = 0; i < 4; i++)
        {
            c.Address[i] = ca[i];
            s.Address[i] = sa[i];
        }

        return client ? new QuicPath { Local = c, Remote = s } : new QuicPath { Local = s, Remote = c };
    }

    /// <summary>Disposes the connections (the configurations stay the test's).</summary>
    public void Dispose()
    {
        Client.Dispose();
        foreach (QuicEndpoint e in Accepted)
        {
            e.Dispose();
        }
    }
}

/// <summary>
/// A QUIC server forged from the step 3 TLS harness (M4 step 4a-2), so a test chooses every transport parameter a client
/// judges: the client's first datagrams opened with the tests' own Initial keys, their ClientHello given to a raw TLS
/// server (<see cref="TlsServerHarness"/> in QUIC mode, its parameters the test's), and its flight - the ServerHello in an
/// Initial packet, EncryptedExtensions to Finished in a Handshake packet, under keys from the client's ID and the raw
/// server's own secrets - coalesced in one datagram back. The client completes its TLS handshake on it and then judges
/// the parameters (ha_quic_peer_params).
/// </summary>
internal sealed unsafe class ForgedServer : IDisposable
{
    /// <summary>The forged server's Source Connection ID.</summary>
    public static readonly byte[] Id = [0xf5, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];

    /// <summary>The raw TLS server.</summary>
    public TlsServerHarness Tls { get; }

    /// <summary>Starts the raw TLS server with the parameters given.</summary>
    /// <param name="world">The world (protocols, resumption).</param>
    /// <param name="parameters">The transport parameters it sends, encoded (TlsQuic.Parameters).</param>
    /// <param name="chain">Certificates it sends after its leaf (null: none): a long chain makes a Handshake flight a
    /// test can cut into many CRYPTO frames (the client checks no chain in these tests).</param>
    /// <param name="context">(4b) Its early-data context (null: the world's): a real server's own lets it accept a
    /// ticket that server issued for 0-RTT - while sending parameters of its own choosing, which a server that keeps
    /// RFC 9000 7.4.1-6 never does.</param>
    /// <param name="maxEarlyData">(4b) Its tickets' and its acceptance's 0-RTT allowance (0: none).</param>
    public ForgedServer(QuicWorld world, byte[] parameters, IReadOnlyList<byte[]>? chain = null, byte[]? context = null,
        uint maxEarlyData = 0) =>
        Tls = world.Server(parameters: parameters, chain: chain, context: context, maxEarlyData: maxEarlyData);

    /// <summary>The flight's pieces as the last <see cref="Answer"/> took them: the ServerHello's octets, the Handshake
    /// level's (EncryptedExtensions to Finished), and the Handshake secrets (the raw server's write and read) with their
    /// suite - what a test builds its own packets from (split, reordered, acknowledged).</summary>
    public (byte[] Initial, byte[] Handshake, byte[] WriteSecret, byte[] ReadSecret, int Suite) Last { get; private set; }

    /// <summary>
    /// The server's answer to a client's first flight: the ClientHello read back from the client's Initial packets (the
    /// tests' keys from <paramref name="dcid"/>), given to the raw TLS server, and its flight sealed into an Initial and a
    /// Handshake packet coalesced in one datagram to the client's ID.
    /// </summary>
    /// <param name="flight">The client's datagrams.</param>
    /// <param name="dcid">The Destination ID the client's Initials carry (their keys' input).</param>
    /// <param name="clientId">The client's Source ID (the forged packets' Destination).</param>
    /// <param name="version">The version to answer in.</param>
    /// <param name="scid">(4c) The Source ID its packets carry (null: <see cref="Id"/>; empty: a server of zero-length IDs -
    /// its parameters' initial_source_connection_id must say the same).</param>
    /// <returns>The datagram.</returns>
    /// <exception cref="InvalidOperationException">The raw server did not take the hello, or gave no flight.</exception>
    public byte[] Answer(List<byte[]> flight, byte[] dcid, byte[] clientId, uint version = QuicApi.V1, byte[]? scid = null)
    {
        scid ??= Id;
        var track = new QuicWire.Track();
        var hello = new SortedDictionary<ulong, byte[]>();
        foreach (byte[] d in flight)
        {
            foreach (QuicWire.Packet p in QuicWire.Read(d, true, null, [dcid], Id.Length, track))
            {
                foreach (QuicModel.Frame f in p.Frames.Where(f => f.Type == 0x06))
                {
                    hello[f.V1] = f.Data!;
                }
            }
        }

        byte[] octets = [.. hello.Values.SelectMany(v => v)];
        TlsServerHarness.Received received = Tls.QuicReceive(0, octets);
        if (received.Answer < 0)
        {
            throw new InvalidOperationException($"the raw server refused the hello ({received.Answer})");
        }

        List<(int Level, byte[] Octets)> chunks = TlsQuic.Take(Tls.ConnectionPointer);
        byte[] initial = [.. chunks.Where(c => c.Level == 0).SelectMany(c => c.Octets)];
        byte[] handshake = [.. chunks.Where(c => c.Level == 2).SelectMany(c => c.Octets)];
        if (initial.Length == 0 || handshake.Length == 0)
        {
            throw new InvalidOperationException("the raw server gave no flight");
        }

        (int answer, byte[] secret, uint suite) = TlsQuic.Secret(Tls.ConnectionPointer, 2, 1);
        (int readAnswer, byte[] read, _) = TlsQuic.Secret(Tls.ConnectionPointer, 2, 0);
        if (answer <= 0 || readAnswer <= 0)
        {
            throw new InvalidOperationException("no Handshake secret");
        }

        Last = (initial, handshake, secret[..answer], read[..readAnswer], (int)suite);

        static byte[] Crypto(byte[] data) => [0x06, 0x00, .. TlsQuic.Varint((ulong)data.Length), .. data];
        byte[] first = QuicWire.Long(0, version, clientId, scid, [], 0, Crypto(initial), QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(version, dcid).Server);
        byte[] second = QuicWire.Long(2, version, clientId, scid, [], 0, Crypto(handshake), (int)suite, secret[..answer]);
        return [.. first, .. second];
    }

    /// <summary>(4c) The raw server's 1-RTT write secret and its suite, once its flight is made: what a test seals the
    /// forged server's 1-RTT packets under.</summary>
    /// <returns>The secret and suite.</returns>
    /// <exception cref="InvalidOperationException">The raw server has no 1-RTT secret yet.</exception>
    public (byte[] Secret, int Suite) ApplicationSecret()
    {
        (int answer, byte[] secret, uint suite) = TlsQuic.Secret(Tls.ConnectionPointer, 3, 1);
        return answer > 0 ? (secret[..answer], (int)suite) : throw new InvalidOperationException("no 1-RTT secret");
    }

    /// <summary>Wipes and frees the raw server.</summary>
    public void Dispose() => Tls.Dispose();
}

/// <summary>
/// The tests' own reading of QUIC datagrams (M4 step 4a-2), independent of the library's receive path: headers by
/// <see cref="QuicModel.ReadHeader"/>, Initial secrets by .NET's HKDF (RFC 9001 5.2, RFC 9369 3.3.1), header protection
/// and the AEAD by the step 2 model (<see cref="QuicProtectTests"/>'s helpers over .NET's AES, AesGcm and
/// ChaCha20Poly1305), packet numbers by RFC 9000 A.3, frames by <see cref="QuicModel.ReadFrame"/>.
/// </summary>
internal static class QuicWire
{
    /// <summary>Version 1's Initial salt (RFC 9001 5.2).</summary>
    private static readonly byte[] SaltV1 = Convert.FromHexString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");

    /// <summary>Version 2's (RFC 9369 3.3.1).</summary>
    private static readonly byte[] SaltV2 = Convert.FromHexString("0dede3def700a6db819381be6e269dcbf9bd2ed9");

    /// <summary>What reading a link's datagrams in order carries from one to the next: the largest packet number seen per
    /// (sender, space) - RFC 9000 A.3's decoding needs it - and the version the last long header carried, which a
    /// short header does not (a datagram of 1-RTT packets alone opens under the connection's version).</summary>
    internal sealed class Track
    {
        /// <summary>The largest number per (the client sent it, space), -1 when none.</summary>
        public Dictionary<(bool, int), long> Largest { get; } = [];

        /// <summary>The version of the last long header read.</summary>
        public uint Version { get; set; } = QuicApi.V1;
    }

    /// <summary>One packet opened: its header, first octet and number unmasked, its payload and frames.</summary>
    /// <param name="Header">The header as the model read it.</param>
    /// <param name="First">The first octet, header protection removed.</param>
    /// <param name="Pn">The full packet number.</param>
    /// <param name="PnLength">Its octets on the wire.</param>
    /// <param name="Payload">The payload, decrypted.</param>
    /// <param name="Frames">Its frames (the model's reading; PADDING runs one frame each).</param>
    /// <param name="Size">The packet's octets in the datagram.</param>
    /// <param name="Whole">Whether the frames took the whole payload, each one valid at the packet's level.</param>
    internal sealed record Packet(QuicModel.Header Header, byte First, ulong Pn, int PnLength, byte[] Payload,
        List<QuicModel.Frame> Frames, int Size, bool Whole);

    /// <summary>The Initial secrets for a version and the client's first Destination Connection ID.</summary>
    /// <param name="version">1 or 2's number.</param>
    /// <param name="dcid">The ID.</param>
    /// <returns>The client's and the server's.</returns>
    public static (byte[] Client, byte[] Server) InitialSecrets(uint version, byte[] dcid)
    {
        byte[] initial = HKDF.Extract(HashAlgorithmName.SHA256, dcid, version == QuicApi.V1 ? SaltV1 : SaltV2);
        return (QuicProtectTests.ExpandLabel(QuicProtectTests.Aes128, initial, "client in", 32),
            QuicProtectTests.ExpandLabel(QuicProtectTests.Aes128, initial, "server in", 32));
    }

    /// <summary>
    /// Protects a packet the way RFC 9001 5.3 and 5.4 say, with the tests' own model (the inverse of <see cref="Open"/>):
    /// the AEAD over the payload with the header as associated data and the nonce IV ^ pn, then the header protection
    /// mask from the sample over the first octet's low bits and the number's octets. What a test forges a peer's packets
    /// with - any frames, any header bits - to reach the receive path's every rule.
    /// </summary>
    /// <param name="header">The unprotected header, the packet number's octets last (their count in the first octet's
    /// low two bits; a long header's Length already counting the number, the payload and the tag).</param>
    /// <param name="payload">The payload: with the number, 4 octets at least (the sample).</param>
    /// <param name="pn">The full packet number.</param>
    /// <param name="version">The version (its labels).</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The traffic secret.</param>
    /// <param name="hpSecret">The secret whose header protection key masks it (null: <paramref name="secret"/>'s) - a key
    /// update's later generations keep the first generation's (RFC 9001 6: it is never updated), so a packet of one is
    /// sealed with its own secret and masked with the first's (M4 step 4d).</param>
    /// <returns>The protected packet.</returns>
    /// <exception cref="ArgumentException">The payload and number together are under 4 octets: no sample.</exception>
    public static byte[] Seal(byte[] header, byte[] payload, ulong pn, uint version, int suite, byte[] secret, byte[]? hpSecret = null)
    {
        int pnLength = (header[0] & 3) + 1;
        if (pnLength + payload.Length < 4)
        {
            throw new ArgumentException("no room for the header protection sample", nameof(payload));
        }

        (byte[] key, byte[] iv, byte[] hp) = QuicProtectTests.ModelKeys(version, suite, secret);
        if (hpSecret is not null)
        {
            hp = QuicProtectTests.ModelKeys(version, suite, hpSecret).Hp;
        }

        byte[] nonce = (byte[])iv.Clone();
        for (int i = 0; i < 8; i++)
        {
            nonce[4 + i] ^= (byte)(pn >> (56 - (8 * i)));
        }

        byte[] packet = new byte[header.Length + payload.Length + 16];
        header.CopyTo(packet, 0);
        Span<byte> ciphertext = packet.AsSpan(header.Length, payload.Length);
        Span<byte> tag = packet.AsSpan(header.Length + payload.Length, 16);
        if (suite == QuicProtectTests.ChaCha)
        {
            using var aead = new ChaCha20Poly1305(key);
            aead.Encrypt(nonce, payload, ciphertext, tag, header);
        }
        else
        {
            using var aead = new AesGcm(key, 16);
            aead.Encrypt(nonce, payload, ciphertext, tag, header);
        }

        int pnOffset = header.Length - pnLength;
        byte[] mask = QuicProtectTests.ModelMask(suite, hp, packet.AsSpan(pnOffset + 4, 16).ToArray());
        packet[0] ^= (byte)(mask[0] & ((packet[0] & 0x80) != 0 ? 0x0F : 0x1F));
        for (int i = 0; i < pnLength; i++)
        {
            packet[pnOffset + i] ^= mask[1 + i];
        }

        return packet;
    }

    /// <summary>
    /// A long header packet of a kind (0 Initial, 1 0-RTT, 2 Handshake), its header written here - the version's type
    /// bits (RFC 9369 3.2 for version 2), the IDs, an Initial's token, the Length over a 2-octet number, the payload and
    /// the tag - then sealed (<see cref="Seal"/>).
    /// </summary>
    /// <param name="kind">0 Initial, 1 0-RTT, 2 Handshake.</param>
    /// <param name="version">The version.</param>
    /// <param name="dcid">The Destination Connection ID.</param>
    /// <param name="scid">The Source Connection ID.</param>
    /// <param name="token">An Initial's token (empty: none).</param>
    /// <param name="pn">The packet number (its low 16 bits sent).</param>
    /// <param name="payload">The frames.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The traffic secret.</param>
    /// <param name="bits">Bits XORed into the first octet before protection (0x0C the reserved bits, 0x40 the QUIC
    /// bit): a forged header's faults.</param>
    /// <param name="pnLength">The packet number's octets, 1 to 4 (its low octets sent).</param>
    /// <returns>The protected packet.</returns>
    public static byte[] Long(int kind, uint version, byte[] dcid, byte[] scid, byte[] token, ulong pn, byte[] payload,
        int suite, byte[] secret, byte bits = 0, int pnLength = 2)
    {
        int typeBits = version == QuicApi.V1 ? kind : (kind + 1) & 3;
        List<byte> h = [(byte)((0xC0 | (typeBits << 4) | (pnLength - 1)) ^ bits)];
        h.AddRange([(byte)(version >> 24), (byte)(version >> 16), (byte)(version >> 8), (byte)version]);
        h.Add((byte)dcid.Length);
        h.AddRange(dcid);
        h.Add((byte)scid.Length);
        h.AddRange(scid);
        if (kind == 0)
        {
            QuicModel.PutVarint(h, (ulong)token.Length);
            h.AddRange(token);
        }

        QuicModel.PutVarint(h, (ulong)(pnLength + payload.Length + 16), 2);
        for (int i = pnLength - 1; i >= 0; i--)
        {
            h.Add((byte)(pn >> (8 * i)));
        }

        return Seal([.. h], payload, pn, version, suite, secret);
    }

    /// <summary>A short header (1-RTT) packet: the first octet 0x41 (a 2-octet number), the Destination ID, the number's
    /// low 16 bits, then sealed (<see cref="Seal"/>).</summary>
    /// <param name="version">The version (its labels).</param>
    /// <param name="dcid">The Destination Connection ID.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="payload">The frames.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The traffic secret.</param>
    /// <param name="bits">Bits XORed into the first octet before protection (0x18 the reserved bits; 0x04 the Key Phase).</param>
    /// <param name="pnLength">The packet number's octets, 1 to 4.</param>
    /// <param name="hpSecret">The secret whose header protection key masks it (null: <paramref name="secret"/>'s): a
    /// later key generation's packet passes the first generation's (<see cref="Seal"/>).</param>
    /// <returns>The protected packet.</returns>
    public static byte[] Short(uint version, byte[] dcid, ulong pn, byte[] payload, int suite, byte[] secret, byte bits = 0,
        int pnLength = 2, byte[]? hpSecret = null)
    {
        List<byte> h = [(byte)((0x40 | (pnLength - 1)) ^ bits), .. dcid];
        for (int i = pnLength - 1; i >= 0; i--)
        {
            h.Add((byte)(pn >> (8 * i)));
        }

        return Seal([.. h], payload, pn, version, suite, secret, hpSecret);
    }

    /// <summary>The key update's next secret (RFC 9001 6.1): HKDF-Expand-Label(secret, "quic ku" - "quicv2 ku" under
    /// version 2 -, "", the hash's length), by the tests' own HKDF (M4 step 4d).</summary>
    /// <param name="version">The version (its label).</param>
    /// <param name="suite">The suite (its hash).</param>
    /// <param name="secret">The current generation's secret.</param>
    /// <returns>The next generation's.</returns>
    public static byte[] NextSecret(uint version, int suite, byte[] secret) =>
        QuicProtectTests.ExpandLabel(suite, secret, version == QuicApi.V2 ? "quicv2 ku" : "quic ku", secret.Length);

    /// <summary>A 1-RTT secret's generation <paramref name="generation"/> (0: the secret itself): the next secret taken that
    /// many times (M4 step 4d).</summary>
    /// <param name="version">The version.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The first generation's secret (the one TLS made).</param>
    /// <param name="generation">The generation wanted.</param>
    /// <returns>Its secret.</returns>
    public static byte[] Generation(uint version, int suite, byte[] secret, int generation)
    {
        byte[] s = secret;
        for (int g = 0; g < generation; g++)
        {
            s = NextSecret(version, suite, s);
        }

        return s;
    }

    /// <summary>How many key generations <see cref="Read"/> tries on a 1-RTT packet before calling it unopened: more than
    /// any test makes (each update needs round trips and three PTOs).</summary>
    public const int Generations = 8;

    /// <summary>
    /// The packet number ranges an ACK frame acknowledges (RFC 9000 19.3.1), highest first: its first range below Largest
    /// Acknowledged, then each Gap and ACK Range Length pair from the frame's raw octets (as the model read them).
    /// </summary>
    /// <param name="ack">An ACK or ACK_ECN frame.</param>
    /// <returns>The [low, high] ranges, inclusive.</returns>
    /// <exception cref="InvalidOperationException">The ranges' octets do not hold the count the frame names.</exception>
    public static List<(ulong Low, ulong High)> AckRanges(QuicModel.Frame ack)
    {
        List<(ulong, ulong)> ranges = [];
        ulong high = ack.V1, low = ack.V1 - ack.V4;
        ranges.Add((low, high));
        ReadOnlySpan<byte> raw = ack.Data ?? [];
        int at = 0;
        for (ulong i = 0; i < ack.V3; i++)
        {
            if (!QuicModel.TakeVarint(raw, ref at, out ulong gap) || !QuicModel.TakeVarint(raw, ref at, out ulong length))
            {
                throw new InvalidOperationException("an ACK frame's ranges are cut short");
            }

            high = low - gap - 2;
            low = high - length;
            ranges.Add((low, high));
        }

        return ranges;
    }

    /// <summary>RFC 9000 A.3's packet number decoding.</summary>
    /// <param name="largest">The largest number processed in the space, -1 for none.</param>
    /// <param name="truncated">The number's octets as received.</param>
    /// <param name="octets">How many.</param>
    /// <returns>The full number.</returns>
    public static ulong DecodePn(long largest, ulong truncated, int octets)
    {
        ulong expected = (ulong)(largest + 1);
        ulong window = 1UL << (8 * octets);
        ulong half = window / 2;
        ulong mask = window - 1;
        ulong candidate = (expected & ~mask) | truncated;
        if (candidate + half <= expected && candidate < (1UL << 62) - window)
        {
            return candidate + window;
        }

        if (candidate > expected + half && candidate >= window)
        {
            return candidate - window;
        }

        return candidate;
    }

    /// <summary>Opens one protected packet (RFC 9001 5.4, 5.3) with a secret's keys: null when the sample is missing or
    /// the AEAD refuses.</summary>
    /// <param name="packet">The packet's octets (its Length's worth, or a short header's rest).</param>
    /// <param name="pnOffset">Where its number starts.</param>
    /// <param name="version">The version (its labels).</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The traffic secret.</param>
    /// <param name="largest">The largest number seen in its space, -1 for none.</param>
    /// <param name="hpSecret">The secret whose header protection key unmasks it (null: <paramref name="secret"/>'s): a
    /// later key generation's packet is masked with the first generation's key (M4 step 4d).</param>
    /// <returns>The first octet, the number and its octets, the payload; or null.</returns>
    public static (byte First, ulong Pn, int PnLength, byte[] Payload)? Open(ReadOnlySpan<byte> packet, int pnOffset, uint version,
        int suite, byte[] secret, long largest, byte[]? hpSecret = null)
    {
        if (pnOffset + 4 + 16 > packet.Length)
        {
            return null;
        }

        (byte[] key, byte[] iv, byte[] hp) = QuicProtectTests.ModelKeys(version, suite, secret);
        if (hpSecret is not null)
        {
            hp = QuicProtectTests.ModelKeys(version, suite, hpSecret).Hp;
        }

        byte[] p = packet.ToArray();
        byte[] mask = QuicProtectTests.ModelMask(suite, hp, p.AsSpan(pnOffset + 4, 16).ToArray());
        byte first = (byte)(p[0] ^ (mask[0] & ((p[0] & 0x80) != 0 ? 0x0F : 0x1F)));
        int pnLength = (first & 3) + 1;
        ulong truncated = 0;
        for (int i = 0; i < pnLength; i++)
        {
            p[pnOffset + i] ^= mask[1 + i];
            truncated = (truncated << 8) | p[pnOffset + i];
        }

        p[0] = first;
        ulong pn = DecodePn(largest, truncated, pnLength);
        int header = pnOffset + pnLength;
        int payloadLength = p.Length - header - 16;
        if (payloadLength < 0)
        {
            return null;
        }

        byte[] nonce = (byte[])iv.Clone();
        for (int i = 0; i < 8; i++)
        {
            nonce[4 + i] ^= (byte)(pn >> (56 - (8 * i)));
        }

        byte[] plain = new byte[payloadLength];
        try
        {
            if (suite == QuicProtectTests.ChaCha)
            {
                using var aead = new ChaCha20Poly1305(key);
                aead.Decrypt(nonce, p.AsSpan(header, payloadLength), p.AsSpan(header + payloadLength, 16), plain, p.AsSpan(0, header));
            }
            else
            {
                using var aead = new AesGcm(key, 16);
                aead.Decrypt(nonce, p.AsSpan(header, payloadLength), p.AsSpan(header + payloadLength, 16), plain, p.AsSpan(0, header));
            }
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }

        return (first, pn, pnLength, plain);
    }

    /// <summary>
    /// (M4 step 12c) One sender's packets, in the order it sent them, held to quic_send.asm's rule of a flight before the
    /// packets that need it: a 0-RTT or Handshake packet only after the Initial CRYPTO flight's last octet went (a
    /// server's 0-RTT key and a client's Handshake keys come from the whole ClientHello and ServerHello), a 1-RTT packet
    /// only after the Initial and Handshake flights' last octets (the 1-RTT keys come from the server's Finished) - a
    /// flight's end being the furthest CRYPTO octet of its level anywhere in the list, and "went" an octet run from 0 to
    /// it covered by the CRYPTO frames before the packet (sent again or not). The packets must have opened (a test's link
    /// captured the secrets): an unopened one carries no frames to count.
    /// </summary>
    /// <param name="packets">The packets, in the sender's order (one connection's: a Retry's restart is the caller's to
    /// split at).</param>
    /// <returns>Null when every packet came after the flights it needs; else the first that did not, described.</returns>
    internal static string? FlightBeforeLaterPackets(IReadOnlyList<Packet> packets)
    {
        var end = new Dictionary<int, ulong>();
        foreach (Packet p in packets)
        {
            foreach (QuicModel.Frame f in p.Frames.Where(f => f.Type == 0x06))
            {
                ulong last = f.V1 + (ulong)(f.Data?.Length ?? 0);
                end[p.Header.Type] = Math.Max(end.GetValueOrDefault(p.Header.Type), last);
            }
        }

        var runs = new Dictionary<int, List<(ulong From, ulong To)>>();
        for (int i = 0; i < packets.Count; i++)
        {
            Packet p = packets[i];
            int[] needs = p.Header.Type switch { 1 or 2 => [0], 3 => [0, 2], _ => [] };
            foreach (int level in needs)
            {
                ulong flight = end.GetValueOrDefault(level);
                ulong went = Covered(runs.GetValueOrDefault(level) ?? []);
                if (went < flight)
                {
                    return $"packet {i} (type {p.Header.Type}, pn {p.Pn}) went before type {level}'s flight ended: {went} of its {flight} octets sent";
                }
            }

            foreach (QuicModel.Frame f in p.Frames.Where(f => f.Type == 0x06))
            {
                if (!runs.TryGetValue(p.Header.Type, out List<(ulong From, ulong To)>? list))
                {
                    runs[p.Header.Type] = list = [];
                }

                list.Add((f.V1, f.V1 + (ulong)(f.Data?.Length ?? 0)));
            }
        }

        return null;

        // How far from octet 0 the runs cover without a gap.
        static ulong Covered(List<(ulong From, ulong To)> list)
        {
            ulong reach = 0;
            foreach ((ulong from, ulong to) in list.OrderBy(r => r.From))
            {
                if (from > reach)
                {
                    break;
                }

                reach = Math.Max(reach, to);
            }

            return reach;
        }
    }

    /// <summary>
    /// Reads a datagram's coalesced packets and opens each with the secret its kind and the sender pick: Initial ones
    /// under the Initial secrets of each candidate ID in turn (the AEAD tells which one), the others under the link's
    /// secrets. A packet that does not open is returned with an empty payload and no frames (its Pn ulong.MaxValue), so a
    /// test sees it.
    /// </summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="fromClient">The client sent it.</param>
    /// <param name="link">The link (its secrets; null: Initial packets alone open).</param>
    /// <param name="initialIds">The IDs Initial keys may come from (<see cref="QuicLink.InitialIds"/>).</param>
    /// <param name="cidLength">The receiver's connection ID length (for short headers).</param>
    /// <param name="track">What the datagrams before this one left (updated as packets open).</param>
    /// <returns>The packets in order.</returns>
    public static List<Packet> Read(byte[] datagram, bool fromClient, QuicLink? link, IReadOnlyList<byte[]> initialIds, int cidLength,
        Track track) => Read(datagram, fromClient, level => link?.SealedUnder(fromClient, level), initialIds, cidLength, track);

    /// <summary>(M5's client, C4g) <see cref="Read(byte[], bool, QuicLink?, IReadOnlyList{byte[]}, int, Track)"/> for a datagram an endpoint on a
    /// real socket just made: its own write secrets open it - Initial packets apart, and those of a level whose secret TLS forgot already, which
    /// come back without frames.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="fromClient">The client made it.</param>
    /// <param name="sender">The endpoint that made it.</param>
    /// <param name="cidLength">The receiver's connection ID length (for short headers).</param>
    /// <param name="track">What the datagrams before this one left (updated as packets open).</param>
    /// <returns>The packets in order.</returns>
    public static List<Packet> Sent(byte[] datagram, bool fromClient, QuicEndpoint sender, int cidLength, Track track) =>
        Read(datagram, fromClient, level => sender.Secret(level, true), [], cidLength, track);

    /// <summary>What both readers do, the secrets asked for by level.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="fromClient">The client sent it.</param>
    /// <param name="sealedUnder">The secret and suite of a level (1 0-RTT, 2 Handshake, 3 1-RTT), or null.</param>
    /// <param name="initialIds">The IDs Initial keys may come from.</param>
    /// <param name="cidLength">The receiver's connection ID length.</param>
    /// <param name="track">What the datagrams before this one left.</param>
    /// <returns>The packets in order.</returns>
    private static List<Packet> Read(byte[] datagram, bool fromClient, Func<int, (byte[] Secret, int Suite)?> sealedUnder,
        IReadOnlyList<byte[]> initialIds, int cidLength, Track track)
    {
        List<Packet> packets = [];
        int at = 0;
        Dictionary<(bool, int), long> largest = track.Largest;
        while (at < datagram.Length)
        {
            QuicModel.Header? h = QuicModel.ReadHeader(datagram.AsSpan(at), cidLength);
            if (h is null || h.Type > 3)
            {
                break;
            }

            uint version = h.Type == 3 ? track.Version : h.Version;
            track.Version = version;
            int space = h.Type switch { 0 => 0, 2 => 1, _ => 2 };
            long seen = largest.TryGetValue((fromClient, space), out long l) ? l : -1;
            (byte First, ulong Pn, int PnLength, byte[] Payload)? opened = null;
            if (h.Type == 0)
            {
                foreach (byte[] id in initialIds)
                {
                    (byte[] c, byte[] s) = InitialSecrets(version, id);
                    opened = Open(datagram.AsSpan(at, h.Length), h.PnOffset, version, QuicProtectTests.Aes128, fromClient ? c : s, seen);
                    if (opened is not null)
                    {
                        break;
                    }
                }
            }
            else if (sealedUnder(h.Type) is { } k)
            {
                // (4d) A 1-RTT packet of any key generation: each tried in turn (the AEAD tells which), the header masked with
                // the first generation's key throughout (RFC 9001 6) - and the generation that opens it must be the one its
                // Key Phase bit names (the generation's low bit). A side that sealed under a generation its bit does not name
                // reads here as a packet that does not open, as at a real peer, which picks the key by that bit (the interop
                // with OpenSSL 3.5.9 is where a wrong generation shows otherwise); a Handshake packet tries generation 0 alone.
                for (int g = 0; opened is null && (g == 0 || h.Type == 3) && g < Generations; g++)
                {
                    opened = Open(datagram.AsSpan(at, h.Length), h.PnOffset, version, k.Suite,
                        g == 0 ? k.Secret : Generation(version, k.Suite, k.Secret, g), seen, k.Secret);
                    if (opened is { } candidate && h.Type == 3 && ((candidate.First >> 2) & 1) != (g & 1))
                    {
                        opened = null;
                    }
                }
            }

            if (opened is not { } o)
            {
                packets.Add(new Packet(h, datagram[at], ulong.MaxValue, 0, [], [], h.Length, false));
            }
            else
            {
                largest[(fromClient, space)] = Math.Max(seen, (long)o.Pn);
                List<QuicModel.Frame> frames = [];
                int level = h.Type;
                int f = 0;
                while (f < o.Payload.Length)
                {
                    long n = QuicModel.ReadFrame(o.Payload.AsSpan(f), level, out QuicModel.Frame? frame);
                    if (n <= 0 || frame is null)
                    {
                        break;
                    }

                    frames.Add(frame);
                    f += (int)n;
                }

                packets.Add(new Packet(h, o.First, o.Pn, o.PnLength, o.Payload, frames, h.Length, f == o.Payload.Length && frames.Count > 0));
            }

            at += h.Length;
        }

        return packets;
    }
}
