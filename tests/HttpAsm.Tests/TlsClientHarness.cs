using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>Changes a client configuration in place (a pointer type cannot be a generic argument,
/// so not an Action).</summary>
/// <param name="config">The configuration.</param>
internal unsafe delegate void ClientConfigSetter(TlsClientConfig* config);

/// <summary>Changes a connection's options in place before client_init reads them (4f: what a
/// caller may get wrong, for the refusals' tests).</summary>
/// <param name="options">The options.</param>
internal unsafe delegate void ClientOptionsSetter(TlsClientOptions* options);

/// <summary>
/// One TLS 1.3 client connection of the library's engine (M2 step 4d), in native memory this
/// harness owns: our private key when client authentication is wanted (httpasm_private_key_load),
/// the configuration, our Certificate message's buffer, the connection and its spans, and an input
/// buffer records are copied into (a protected record is opened in place there). The ClientHello is
/// queued by the constructor (httpasm_tls13_client_init): <see cref="TakeOutput()"/> takes it;
/// the server's records go in through <see cref="Receive"/>. The random source is a
/// <see cref="RandomScript"/>, whose <see cref="RandomScript.Lengths"/> show the draws the client
/// made in order.
/// </summary>
internal sealed unsafe class TlsClientHarness : IDisposable
{
    /// <summary>The input buffer's size: several whole records.</summary>
    private const int InputSize = 1 << 18;

    /// <summary>Our loaded private key, or null without client authentication.</summary>
    private readonly PrivateKey* key;

    /// <summary>The configuration (kept by pointer by the connection).</summary>
    private readonly TlsClientConfig* config;

    /// <summary>Our Certificate message's buffer (a byte when there is no chain: never null, so
    /// the init call always gets a pointer it may ignore).</summary>
    private readonly byte* certificate;

    /// <summary>The connection.</summary>
    private readonly TlsConnection* connection;

    /// <summary>The connection's spans (null until the configuration was accepted).</summary>
    private readonly byte* memory;

    /// <summary>The spans' octets (what client_init was given).</summary>
    private readonly nuint memorySize;

    /// <summary>Where records are copied for the engine.</summary>
    private readonly byte* input;

    /// <summary>The session offered (a native copy the connection keeps by pointer until its
    /// handshake completes), or null.</summary>
    private readonly byte* session;

    /// <summary>Its octets (the copy is wiped with them: the session holds a PSK).</summary>
    private readonly int sessionLength;

    /// <summary>The options client_init was given (4f; native, the harness's), or null when the
    /// test gave none of them: client_init then got NULL.</summary>
    private readonly TlsClientOptions* options;

    /// <summary>The server name's native copy the options point at, or null.</summary>
    private readonly byte* serverName;

    /// <summary>The script's handle, the random callback's context.</summary>
    private GCHandle source;

    /// <summary>Whether client_init wrote the connection (started it, or failed it on a refused
    /// draw), so Dispose wipes it and its spans.</summary>
    private bool written;

    /// <summary>(M4 step 3) Our transport parameters' native copy, a QUIC connection's (null for a record one): kept for
    /// the harness's life, since the connection reads them by pointer until the ServerHello (a second hello repeats
    /// them).</summary>
    private readonly NativeOctets? quicParams;

    /// <summary>The random source the engine draws from.</summary>
    public RandomScript Random { get; }

    /// <summary>httpasm_tls13_client_config_init's answer (0: accepted).</summary>
    public int ConfigAnswer { get; }

    /// <summary>httpasm_tls13_client_init's answer (0: started, the hello queued; -1 when it was
    /// refused or the random source failed; not run when the configuration was refused).</summary>
    public int InitAnswer { get; } = -1;

    /// <summary>The configuration as initialized (a copy).</summary>
    public TlsClientConfig Config => *config;

    /// <summary>
    /// Loads our key (when given), initializes the configuration and starts the connection, which
    /// queues the ClientHello. A refused configuration or start is reported, not thrown
    /// (<see cref="ConfigAnswer"/>, <see cref="InitAnswer"/>), so the tests of refusals use the same
    /// harness.
    /// </summary>
    /// <param name="keyFile">Our private key's file (DER or PEM), or null: no client
    /// authentication (a CertificateRequest is then declined).</param>
    /// <param name="chain">Our DER certificates, the leaf first (with a key; null or empty
    /// without).</param>
    /// <param name="random">The random source (a fresh random one when null).</param>
    /// <param name="groups">Our groups in order (null: the library's).</param>
    /// <param name="suites">Our suites in order (null: the library's).</param>
    /// <param name="flags">HTTPASM_TLS_CLIENT_POST_AUTH (<see cref="TlsEngine.ClientPostAuth"/>).</param>
    /// <param name="maxMessage">The largest handshake message gathered (0: the default).</param>
    /// <param name="shareCount">The first hello's key shares (0: the library's default).</param>
    /// <param name="beforeStart">Changes the configuration after init and before the connection
    /// starts (what a caller that edits a configuration it already initialized does), so a test
    /// can prove client_init refuses what would break its memory. Null: nothing changed.</param>
    /// <param name="libraryRandom">Draw from the library's own source (httpasm_tls_random).</param>
    /// <param name="forceChain">Pass the chain even without a key (and the key without a chain
    /// when the chain is empty): for the refusals of a key and a chain not given together.</param>
    /// <param name="memoryLength">The memory given to client_init (0: config->memory as init
    /// measured it, before <paramref name="beforeStart"/>). An edit that lowers output_min (the
    /// C header's footgun) gives the connection an output span of exactly the octets a test
    /// wants only with the length lowered to match, and config->memory with it.</param>
    /// <param name="configure">Sets more "in" fields before config init (4e: the clock, the
    /// ticket_request counts), as a caller fills its configuration before initializing it. Null:
    /// nothing more.</param>
    /// <param name="session">A session to offer (httpasm_tls13_session_save's octets, or any
    /// octets a test wants refused), copied into native memory the harness owns for the
    /// connection's life; null: none.</param>
    /// <param name="resumeFlags">The options' flags (<see cref="TlsEngine.ResumeEarlyData"/>).</param>
    /// <param name="serverName">The options' server_name (4f; ASCII), or null: none.</param>
    /// <param name="optionsSetter">Edits the options after they were filled and before
    /// client_init reads them (4f: the refusals); giving one makes the harness pass options even
    /// when nothing else would. Null: as filled.</param>
    /// <param name="certificateExtra">Octets of the init's buffer past the Certificate message's
    /// (4f3: our delegated credential's second message: init answers -3 without them). 0: the
    /// message's exactly.</param>
    /// <param name="echConfigs">(4f5) The options' ech_configs (an ECHConfigList's octets), or
    /// null: none. Copied into native memory for client_init alone, then overwritten and freed
    /// (the C header says the list need not outlive the call: a connection that kept a pointer
    /// into it would read the garbage and fail its tests). The configuration needs
    /// <see cref="TlsEngine.ClientEch"/> in <paramref name="flags"/>.</param>
    /// <param name="quicParams">(M4 step 3) Our transport parameters: given, the connection is a QUIC one, started by
    /// httpasm_tls13_quic_client_init (the configuration then needs <see cref="TlsEngine.Quic"/> in
    /// <paramref name="flags"/> and protocols; <see cref="InitAnswer"/> is that call's), the parameters copied into
    /// native memory kept for the harness's life (read by pointer until the ServerHello). Null: a record
    /// connection.</param>
    /// <exception cref="InvalidOperationException">The key does not load.</exception>
    public TlsClientHarness(byte[]? keyFile = null, IReadOnlyList<byte[]>? chain = null, RandomScript? random = null,
        ushort[]? groups = null, ushort[]? suites = null, uint flags = 0, uint maxMessage = 0, uint shareCount = 0,
        ClientConfigSetter? beforeStart = null, bool libraryRandom = false, bool forceChain = false, nuint memoryLength = 0,
        ClientConfigSetter? configure = null, byte[]? session = null, uint resumeFlags = 0, string? serverName = null,
        ClientOptionsSetter? optionsSetter = null, int certificateExtra = 0, byte[]? echConfigs = null, byte[]? quicParams = null)
    {
        chain ??= [];
        Random = random ?? new RandomScript();
        source = GCHandle.Alloc(Random);
        config = (TlsClientConfig*)NativeMemory.AllocZeroed((nuint)sizeof(TlsClientConfig));
        int total = 8 + chain.Sum(c => c.Length + 5) + certificateExtra;
        certificate = (byte*)NativeMemory.AllocZeroed((nuint)total);
        connection = (TlsConnection*)NativeMemory.AlignedAlloc((nuint)sizeof(TlsConnection), 16);
        // zeroed: a connection client_init refused is left as it was, and Dispose must not take
        // garbage for span pointers
        new Span<byte>(connection, sizeof(TlsConnection)).Clear();
        input = (byte*)NativeMemory.AllocZeroed(InputSize);
        if (session is not null)
        {
            // a native copy: the connection reads the session again for a second hello, after
            // this constructor returned (a managed array could move under it)
            sessionLength = session.Length;
            this.session = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, session.Length));
            session.CopyTo(new Span<byte>(this.session, session.Length));
        }
        if (keyFile is not null)
        {
            key = (PrivateKey*)NativeMemory.AllocZeroed((nuint)sizeof(PrivateKey));
            fixed (byte* k = keyFile)
            {
                if (Native.PrivateKeyLoad(key, k, (nuint)keyFile.Length) <= 0)
                {
                    Dispose();
                    throw new InvalidOperationException("the key does not load");
                }
            }
        }

        config->Key = key;
        config->Random = &TlsServerHarness.Draw;
        config->RandomContext = (void*)GCHandle.ToIntPtr(source);
        if (libraryRandom)
        {
            // the export the C header documents for this field (its context unused)
            nint library = NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);
            config->Random = (delegate* unmanaged<void*, byte*, nuint, int>)NativeLibrary.GetExport(library, "httpasm_tls_random");
            config->RandomContext = null;
        }

        if (groups is not null)
        {
            for (int i = 0; i < groups.Length; i++)
            {
                config->Groups[i] = groups[i];
            }

            config->GroupCount = (uint)groups.Length;
        }

        if (suites is not null)
        {
            for (int i = 0; i < suites.Length; i++)
            {
                config->Suites[i] = suites[i];
            }

            config->SuiteCount = (uint)suites.Length;
        }

        config->Flags = flags;
        config->MaxMessage = maxMessage;
        config->ShareCount = shareCount;
        configure?.Invoke(config);
        // the "out" fields start set to garbage-like values, so what they hold after init is
        // init's own (a client without a key must get a null certificate, not a leftover)
        config->Certificate = (byte*)1;
        config->CertificateLength = 1;
        config->Schemes = ulong.MaxValue;
        config->OutputMin = 0;
        config->Memory = 0;
        IReadOnlyList<byte[]> given = keyFile is not null || forceChain ? chain : [];
        ConfigAnswer = InitConfig(config, given, certificate, (nuint)total);
        if (ConfigAnswer != 0)
        {
            return;
        }

        // the memory is sized before the change (client_init measures it against config->memory),
        // unless the test names its length
        nuint size = memoryLength != 0 ? memoryLength : config->Memory;
        beforeStart?.Invoke(config);
        memory = (byte*)NativeMemory.AllocZeroed(size);
        memorySize = size;
        // the options (4f), when the test gave any of them: native, the harness's (client_init
        // reads them during the call; the session they point at stays for the handshake)
        NativeOctets? ech = null;
        if (session is not null || resumeFlags != 0 || serverName is not null || optionsSetter is not null || echConfigs is not null)
        {
            options = (TlsClientOptions*)NativeMemory.AllocZeroed((nuint)sizeof(TlsClientOptions));
            options->Session = this.session;
            options->SessionLength = (nuint)sessionLength;
            options->Flags = resumeFlags;
            if (serverName is not null)
            {
                byte[] name = System.Text.Encoding.ASCII.GetBytes(serverName);
                this.serverName = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, name.Length));
                name.CopyTo(new Span<byte>(this.serverName, name.Length));
                options->ServerName = this.serverName;
                options->ServerNameLength = (nuint)name.Length;
            }

            if (echConfigs is not null)
            {
                ech = new NativeOctets(echConfigs);
                options->EchConfigs = ech.Pointer;
                options->EchConfigsLength = (nuint)ech.Length;
            }

            optionsSetter?.Invoke(options);
        }

        if (quicParams is not null)
        {
            // (M4 step 3) a QUIC connection: the parameters' copy outlives the call (a second hello repeats them)
            this.quicParams = new NativeOctets(quicParams);
            InitAnswer = Native.Tls13QuicClientInit(connection, config, memory, size, options, this.quicParams.Pointer,
                (nuint)this.quicParams.Length);
        }
        else
        {
            InitAnswer = Native.Tls13ClientInit(connection, config, memory, size, options);
        }

        if (ech is not null)
        {
            // the list is the caller's for the call alone: overwritten and freed now, so a
            // connection still pointing into it would read garbage
            new Span<byte>(ech.Pointer, ech.Length).Fill(0xA5);
            ech.Dispose();
            options->EchConfigs = null;
            options->EchConfigsLength = 0;
        }
        // a refused draw fails a connection client_init already wrote; a refused bound or session
        // writes nothing (the connection stays zeroed): wiping either is safe
        written = true;
    }

    /// <summary>httpasm_tls13_client_config_init over a managed chain.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="chain">Our certificates (empty: none).</param>
    /// <param name="buffer">Our Certificate message's buffer.</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>The library's answer.</returns>
    internal static int InitConfig(TlsClientConfig* config, IReadOnlyList<byte[]> chain, byte* buffer, nuint capacity)
    {
        // the chain's arrays pinned for the call only: the library copies them into the buffer
        var handles = chain.Select(c => GCHandle.Alloc(c, GCHandleType.Pinned)).ToArray();
        try
        {
            byte** pointers = stackalloc byte*[Math.Max(1, chain.Count)];
            nuint* lengths = stackalloc nuint[Math.Max(1, chain.Count)];
            for (int i = 0; i < chain.Count; i++)
            {
                pointers[i] = (byte*)handles[i].AddrOfPinnedObject();
                lengths[i] = (nuint)chain[i].Length;
            }

            return Native.Tls13ClientConfigInit(config, chain.Count == 0 ? null : pointers, lengths, (nuint)chain.Count, buffer, capacity);
        }
        finally
        {
            foreach (GCHandle h in handles)
            {
                h.Free();
            }
        }
    }

    /// <summary>Gives the engine octets (copied into the native input buffer) and calls
    /// httpasm_tls13_receive once.</summary>
    /// <param name="octets">What arrived: one record or more, or part of one.</param>
    /// <returns>Its answer.</returns>
    /// <exception cref="ArgumentException">More octets than the input buffer holds.</exception>
    public TlsServerHarness.Received Receive(ReadOnlySpan<byte> octets)
    {
        if (octets.Length > InputSize)
        {
            throw new ArgumentException("too long for the input buffer", nameof(octets));
        }

        octets.CopyTo(new Span<byte>(input, octets.Length));
        TlsEvent e;
        long answer = Native.Tls13Receive(connection, input, (nuint)octets.Length, &e);
        byte[] data = e.Kind == TlsEngine.EventData ? new ReadOnlySpan<byte>(e.Data, (int)e.Length).ToArray() : [];
        if (e.Kind == TlsEngine.EventTicket)
        {
            // the tickets are valid until the next receive call only (the C header): a pump that
            // goes on receiving would lose them, so each is saved here, as a caller must
            for (nuint i = 0; i < e.Length; i++)
            {
                byte[]? saved = SessionSave(i);
                if (saved is not null)
                {
                    Sessions.Add(saved);
                }
            }
        }
        else if (e.Kind == TlsEngine.EventConnected && (e.Flags & TlsEngine.EventSession) != 0)
        {
            // (M3 step 9) a TLS 1.2 connection's session: its NewSessionTicket came inside the
            // handshake, so CONNECTED says so (its length 1), and index 0 holds it until the next
            // receive call - saved now, as for a TICKET event
            byte[]? saved = SessionSave(0);
            if (saved is not null)
            {
                Sessions.Add(saved);
            }
        }

        return new TlsServerHarness.Received(answer, e, data);
    }

    /// <summary>The sessions saved from every TICKET event so far, in order (each a secret: the
    /// tests' own memory, dropped with the harness).</summary>
    public List<byte[]> Sessions { get; } = [];

    /// <summary>httpasm_tls13_session_save of the index-th ticket the last TICKET event reported,
    /// asked first with no room (the needed length), then into a buffer of exactly that.</summary>
    /// <param name="index">The ticket's index.</param>
    /// <returns>The session, or null when there is no such ticket (an answer of 0).</returns>
    /// <exception cref="InvalidOperationException">The two calls disagree: the needed length and
    /// the length written differ.</exception>
    public byte[]? SessionSave(nuint index)
    {
        long needed = Native.Tls13SessionSave(connection, index, null, 0);
        if (needed == 0)
        {
            return null;
        }

        byte[] saved = new byte[-needed];
        fixed (byte* s = saved)
        {
            long written = Native.Tls13SessionSave(connection, index, s, (nuint)saved.Length);
            if (written != -needed)
            {
                throw new InvalidOperationException($"session_save asked for {-needed} octets and wrote {written}");
            }
        }

        return saved;
    }

    /// <summary>httpasm_tls13_session_save's raw answer into a buffer of a given room (what a
    /// caller with too little room, or asking past the count, gets).</summary>
    /// <param name="index">The ticket's index.</param>
    /// <param name="capacity">The buffer's octets.</param>
    /// <returns>The octets written, 0, or minus the octets needed.</returns>
    public long SessionSaveAnswer(nuint index, int capacity)
    {
        byte[] buffer = new byte[Math.Max(1, capacity)];
        fixed (byte* b = buffer)
        {
            return Native.Tls13SessionSave(connection, index, b, (nuint)capacity);
        }
    }

    /// <summary>httpasm_tls13_resumed.</summary>
    /// <returns>Its answer and the leaf hash it wrote (zeros unless the answer is 2).</returns>
    public (int Answer, byte[] Leaf) Resumed()
    {
        byte[] leaf = new byte[32];
        fixed (byte* l = leaf)
        {
            return (Native.Tls13Resumed(connection, l), leaf);
        }
    }

    /// <summary>httpasm_tls13_resumed with a NULL leaf (the C header allows it: the answer
    /// alone).</summary>
    /// <returns>Its answer.</returns>
    public int ResumedAlone() => Native.Tls13Resumed(connection, null);

    /// <summary>httpasm_tls13_peer_verified (6f): whether the engine validated the server's chain,
    /// with the result it wrote - garbage-filled first, so zeros prove the call wrote them.</summary>
    /// <returns>Its answer (0 not validated, 1 here, 2 resumed from a validated handshake) and the
    /// httpasm_chain_result (its pointers into the connection's room: read them before
    /// disposing).</returns>
    public (int Answer, ChainResult Result) Verified()
    {
        ChainResult result;
        new Span<byte>(&result, sizeof(ChainResult)).Fill(0xA5);
        int answer = Native.Tls13PeerVerified(connection, &result);
        return (answer, result);
    }

    /// <summary>httpasm_tls13_peer_ct (M3 8b): the CT verdict on the server's chain, the result filled with 0xA5 first so
    /// an octet the call left unwritten shows.</summary>
    /// <returns>Its answer (0 not judged, 1 judged here, 2 resumed from a session whose SCTs were judged compliant) and
    /// the result.</returns>
    public (int Answer, CtResult Result) Ct()
    {
        CtResult result;
        new Span<byte>(&result, sizeof(CtResult)).Fill(0xA5);
        int answer = Native.Tls13PeerCt(connection, &result);
        return (answer, result);
    }

    /// <summary>httpasm_tls13_peer_verified with a NULL result (the C header allows it).</summary>
    /// <returns>Its answer.</returns>
    public int VerifiedAlone() => Native.Tls13PeerVerified(connection, null);

    /// <summary>httpasm_tls13_peer_ct with a NULL result (the C header allows it).</summary>
    /// <returns>Its answer.</returns>
    public int CtAlone() => Native.Tls13PeerCt(connection, null);

    /// <summary>httpasm_tls13_server_name (4f): the server_name this client sent.</summary>
    /// <returns>It, as ASCII, or null when none (the call's NULL pointer and 0 checked to agree).</returns>
    /// <exception cref="InvalidOperationException">The answer and the pointer disagree.</exception>
    public string? ServerName() => TlsServerHarness.NameOf(connection, &Native.Tls13ServerName);

    /// <summary>httpasm_tls13_alpn (4f): the protocol the server chose.</summary>
    /// <returns>It, as ASCII, or null when none.</returns>
    /// <exception cref="InvalidOperationException">The answer and the pointer disagree.</exception>
    public string? Alpn() => TlsServerHarness.NameOf(connection, &Native.Tls13Alpn);

    /// <summary>httpasm_tls13_ech on this connection (4f5): its ECH state and, rejected, the
    /// server's retry configs (copied out of the connection's span).</summary>
    /// <returns>-1 undecided, 0 none, 1 accepted, 2 rejected; the retry configs or null.</returns>
    /// <exception cref="InvalidOperationException">The call left its outputs as they were, or
    /// answered a pointer without a length (or the reverse).</exception>
    public (int State, byte[]? Retry) Ech() => TlsServerHarness.EchOf(connection);

    /// <summary>Gives the engine a stream of records, one call a record until it is all taken or
    /// a call answers 0 or -1.</summary>
    /// <param name="octets">The records.</param>
    /// <returns>Each call's answer.</returns>
    public List<TlsServerHarness.Received> ReceiveAll(ReadOnlySpan<byte> octets)
    {
        var answers = new List<TlsServerHarness.Received>();
        while (octets.Length > 0)
        {
            TlsServerHarness.Received r = Receive(octets);
            answers.Add(r);
            if (r.Answer <= 0)
            {
                break;
            }

            octets = octets[(int)r.Answer..];
        }

        return answers;
    }

    /// <summary>Takes everything queued in the output.</summary>
    /// <returns>The octets.</returns>
    public byte[] TakeOutput() => TakeOutput(int.MaxValue);

    /// <summary>Takes the first octets queued in the output (the rest stays queued).</summary>
    /// <param name="most">The octets to take at most.</param>
    /// <returns>The octets taken.</returns>
    public byte[] TakeOutput(int most)
    {
        byte* o;
        nuint n = Native.Tls13Output(connection, &o);
        n = Math.Min(n, (nuint)most);
        byte[] taken = new ReadOnlySpan<byte>(o, (int)n).ToArray();
        Native.Tls13OutputDone(connection, n);
        return taken;
    }

    /// <summary>A copy of what is queued in the output, left queued: a test that keeps the
    /// output untaken (so it fills the span) still gives the peer what the client sent.</summary>
    /// <returns>The octets.</returns>
    public byte[] Peek()
    {
        byte* o;
        nuint n = Native.Tls13Output(connection, &o);
        return new ReadOnlySpan<byte>(o, (int)n).ToArray();
    }

    /// <summary>The octets queued in the output, left there.</summary>
    public int Queued
    {
        get
        {
            byte* o;
            return (int)Native.Tls13Output(connection, &o);
        }
    }

    /// <summary>httpasm_tls13_negotiated's progress alone (every out pointer NULL).</summary>
    /// <returns>0 before the ServerHello, 1 during the handshake, 2 connected, -1 failed.</returns>
    public int Progress() => Native.Tls13Negotiated(connection, null, null, null);

    /// <summary>httpasm_tls13_version (M3 step 9): 0x0304, 0x0303, or 0 before the version is settled.</summary>
    /// <returns>The answer.</returns>
    public int Version() => Native.Tls13Version(connection);

    /// <summary>httpasm_tls13_negotiated.</summary>
    /// <returns>The progress and what was chosen (the scheme: the server's CertificateVerify's).</returns>
    public (int Progress, uint Suite, uint Group, uint Scheme) Negotiated()
    {
        uint suite, group, scheme;
        int progress = Native.Tls13Negotiated(connection, &suite, &group, &scheme);
        return (progress, suite, group, scheme);
    }

    /// <summary>httpasm_tls13_peer_certificates with both out pointers NULL: the server's chain's
    /// entries, or -1 before its Certificate.</summary>
    /// <returns>The count, or -1.</returns>
    public int PeerCount() => Native.Tls13PeerCertificates(connection, null, null);

    /// <summary>(4g) httpasm_tls13_compression on this connection: certificate compression as it
    /// went.</summary>
    /// <returns>The last CertificateRequest's compress_certificate (HTTPASM_TLS_COMPRESS_* bits),
    /// the algorithm our Certificate went in and the one the server's came in (0: none, or as it
    /// is).</returns>
    public (uint Offered, uint Sent, uint Received) Compression()
    {
        uint sent, received;
        uint offered = Native.Tls13Compression(connection, &sent, &received);
        return (offered, sent, received);
    }

    /// <summary>(4g) httpasm_tls13_compression with both out pointers NULL (the C header allows
    /// it): the peer's offer alone.</summary>
    /// <returns>The last CertificateRequest's compress_certificate bits.</returns>
    public uint CompressionOffered() => Native.Tls13Compression(connection, null, null);

    /// <summary>The delegated credential the peer authenticated with (4f3,
    /// httpasm_tls13_peer_delegated), copied out; null when its leaf carried none.</summary>
    /// <returns>The DelegatedCredential's octets, or null.</returns>
    public byte[]? PeerDelegated()
    {
        byte* dc = null;
        nuint n = Native.Tls13PeerDelegated(connection, &dc);
        return n == 0 ? null : new ReadOnlySpan<byte>(dc, (int)n).ToArray();
    }

    /// <summary>httpasm_tls13_peer_delegated with its out pointer NULL (the C header allows it): the
    /// credential's octets alone, for a caller that only asks whether there is one.</summary>
    /// <returns>The DelegatedCredential's octets, 0 when the peer's leaf carried none.</returns>
    public nuint PeerDelegatedLength() => Native.Tls13PeerDelegated(connection, null);

    /// <summary>The server's certificates, walked out of the list the connection keeps by the
    /// library's own entry reader.</summary>
    /// <returns>The DER certificates, the leaf first (empty before the server's Certificate).</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk.</exception>
    public List<byte[]> PeerChain() => PeerChain(connection);

    /// <summary>The same of any TLS 1.3 client connection - a QUIC connection's, say, whose first member it is
    /// (<see cref="QuicEndpoint.PeerChain"/>).</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>The DER certificates, the leaf first (empty before the server's Certificate, and on a resumed connection).</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk.</exception>
    internal static List<byte[]> PeerChain(TlsConnection* connection)
    {
        byte* list;
        nuint length;
        var chain = new List<byte[]>();
        if (Native.Tls13PeerCertificates(connection, &list, &length) <= 0)
        {
            return chain;
        }

        TlsExtensions extensions;
        nuint at = 0;
        while (at < length)
        {
            byte* cert;
            nuint n;
            long next = Native.Tls13CertificateEntry(list, length, at, &cert, &n, &extensions);
            if (next <= (long)at)
            {
                throw new InvalidDataException($"the kept list does not walk at {at}: {next}");
            }

            chain.Add(new ReadOnlySpan<byte>(cert, (int)n).ToArray());
            at = (nuint)next;
        }

        return chain;
    }

    /// <summary>
    /// (M3 7c) What the server stapled: each entry's OCSPResponse as the connection keeps the list (its status_request's
    /// CertificateStatus past status_type and the uint24 length), null for an entry without one - read by the library's
    /// own entry reader (<see cref="TlsStaples.Read"/>).
    /// </summary>
    /// <returns>One element an entry, the leaf's first; empty before the server's Certificate.</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk.</exception>
    public List<byte[]?> PeerStaples() => TlsStaples.Read(connection);

    /// <summary>
    /// Our record key's next sequence number, read and written in the connection itself (the
    /// server harness's offset: the connection's layout is one for both roles): white-box, for
    /// the tests of AES-GCM's record limit, which set it instead of sealing 23 million records.
    /// </summary>
    /// <remarks>Footgun: written while the peer keeps its own count, the two disagree until the
    /// peer's is set to match (<see cref="TlsTestServer.SetReadSequence"/>).</remarks>
    public ulong WriteSequence
    {
        get => *(ulong*)((byte*)connection + TlsServerHarness.WriteSequenceOffset);
        set => *(ulong*)((byte*)connection + TlsServerHarness.WriteSequenceOffset) = value;
    }

    /// <summary>
    /// The peer's record key's next sequence number (<see cref="TlsServerHarness.ReadSequenceOffset"/>):
    /// the records opened under the server's current key. White-box: a server's KeyUpdate shows as
    /// this count starting over (step 5's tests), which no event reports; and (M3 step 9d) set to
    /// match a server whose write sequence a test moved to AES-GCM's record bound.
    /// </summary>
    /// <remarks>Footgun: set while the server keeps its own count, every record after it fails
    /// bad_record_mac until both agree - set it only between records, to the server's next.</remarks>
    public ulong ReadSequence
    {
        get => *(ulong*)((byte*)connection + TlsServerHarness.ReadSequenceOffset);
        set => *(ulong*)((byte*)connection + TlsServerHarness.ReadSequenceOffset) = value;
    }

    /// <summary>Changes the live configuration of a started connection (the C header forbids
    /// it; the engine must stay inside its memory all the same).</summary>
    /// <param name="edit">The change.</param>
    public void EditConfig(ClientConfigSetter edit) => edit(config);

    /// <summary>httpasm_tls13_send.</summary>
    /// <param name="data">Application data.</param>
    /// <returns>The octets taken, or -1.</returns>
    public long Send(ReadOnlySpan<byte> data)
    {
        fixed (byte* d = data)
        {
            return Native.Tls13Send(connection, d, (nuint)data.Length);
        }
    }

    /// <summary>httpasm_tls13_send_to into a buffer of <paramref name="capacity"/> octets (as
    /// <see cref="TlsServerHarness.SendTo"/>: the client's 0-RTT may go so too).</summary>
    /// <param name="data">Application data.</param>
    /// <param name="capacity">The buffer's octets.</param>
    /// <returns>The answer and the records written.</returns>
    public (long Answer, byte[] Records) SendTo(ReadOnlySpan<byte> data, int capacity)
    {
        byte[] buffer = new byte[capacity];
        nuint written = 12345;                                              // (send_to zeroes it first)
        long answer;
        fixed (byte* d = data)
        fixed (byte* o = buffer)
        {
            answer = Native.Tls13SendTo(connection, d, (nuint)data.Length, o, (nuint)capacity, &written);
        }

        return (answer, buffer[..(int)written]);
    }

    /// <summary>httpasm_tls13_close.</summary>
    /// <returns>0, or -1.</returns>
    public int Close() => Native.Tls13Close(connection);

    /// <summary>httpasm_tls13_abort: the connection ends with an alert of ours, as where a server's certificate is not to be trusted.</summary>
    /// <param name="alert">The alert.</param>
    /// <returns>0, or -1: nothing happened.</returns>
    public int Abort(uint alert) => Native.Tls13Abort(connection, alert);

    /// <summary>httpasm_tls13_key_update.</summary>
    /// <param name="request">Whether the server is asked to update too.</param>
    /// <returns>0, or -1.</returns>
    public int KeyUpdate(bool request) => Native.Tls13KeyUpdate(connection, request ? 1 : 0);

    /// <summary>httpasm_tls13_request_certificate on this client connection: a client never
    /// makes a request, so the library must refuse it.</summary>
    /// <returns>The library's answer (-1 expected).</returns>
    public int RequestCertificate() => Native.Tls13RequestCertificate(connection);

    /// <summary>
    /// httpasm_tls13_exporter over the connection: TLS-Exporter(label, context, length) (RFC 9846
    /// 7.5) of its exporter_master_secret (M2 step 6).
    /// </summary>
    /// <param name="label">The label.</param>
    /// <param name="context">The context, or null for none.</param>
    /// <param name="length">The octets wanted.</param>
    /// <returns>The answer and the output (filled with 0xA5 first, so what was written shows).</returns>
    public (int Answer, byte[] Output) Export(byte[] label, byte[]? context, int length)
    {
        byte[] output = new byte[length];
        Array.Fill(output, (byte)0xA5);
        fixed (byte* l = label)
        fixed (byte* c = context)
        fixed (byte* o = output)
        {
            int answer = Native.Tls13Exporter(connection, l, (nuint)label.Length, c, (nuint)(context?.Length ?? 0), o, (nuint)length);
            return (answer, output);
        }
    }

    /// <summary>
    /// The connection's octets as they are (white-box: the C header keeps it opaque), for the
    /// tests of what a failed connection forgets (RFC 9846 6) and of what the wipe leaves.
    /// </summary>
    /// <returns>A copy of httpasm_tls13_connection's 3,864 octets.</returns>
    public byte[] ConnectionOctets() => new ReadOnlySpan<byte>(connection, sizeof(TlsConnection)).ToArray();

    /// <summary>The connection's memory as it is: every span client_init laid out in it.</summary>
    /// <returns>A copy of the memory's octets.</returns>
    public byte[] MemoryOctets() => new ReadOnlySpan<byte>(memory, checked((int)memorySize)).ToArray();

    /// <summary>
    /// The peer-chain span's octets as they are (white-box: the connection's .peer and .peer_capacity, at
    /// <see cref="TlsConnectionLayout.Peer"/>), for the tests of what a client forgets: the span holds its hello's
    /// shares' private parts until the ServerHello, then the server's chain, a TLS 1.2 ticket after it, and zeros past
    /// those once the private parts are wiped.
    /// </summary>
    /// <returns>A copy of the span's octets (empty when the connection has none: never started, or wiped).</returns>
    public byte[] PeerSpanOctets()
    {
        // (the pointer and its capacity read where client_init put them; a wiped connection's are zero)
        byte* peer = *(byte**)((byte*)connection + TlsConnectionLayout.Peer);
        nuint capacity = *(nuint*)((byte*)connection + TlsConnectionLayout.Peer + 8);
        return peer == null ? [] : new ReadOnlySpan<byte>(peer, checked((int)capacity)).ToArray();
    }

    /// <summary>
    /// httpasm_tls13_wipe now, then the connection's and the memory's octets as the wipe left
    /// them (every one should be zero). Dispose wipes again, harmlessly: a wiped connection has
    /// no spans left to wipe.
    /// </summary>
    /// <returns>The connection's octets and the memory's.</returns>
    public (byte[] Connection, byte[] Memory) WipeAndRead()
    {
        Native.Tls13Wipe(connection);
        return (ConnectionOctets(), MemoryOctets());
    }

    /// <summary>Wipes the connection and frees everything the harness holds.</summary>
    public void Dispose()
    {
        if (written)
        {
            Native.Tls13Wipe(connection);
            written = false;
        }

        NativeMemory.Free(memory);
        NativeMemory.AlignedFree(connection);
        NativeMemory.Free(input);
        NativeMemory.Free(certificate);
        NativeMemory.Free(config);
        NativeMemory.Free(options);
        NativeMemory.Free(serverName);
        if (session != null)
        {
            new Span<byte>(session, sessionLength).Clear();     // its PSK is a secret
            NativeMemory.Free(session);
        }

        if (key != null)
        {
            new Span<byte>(key, sizeof(PrivateKey)).Clear();   // the key's octets are the secret
            NativeMemory.Free(key);
        }

        // (M4 step 3) freed only now: the wiped connection no longer points at them
        quicParams?.Dispose();
        if (source.IsAllocated)
        {
            source.Free();
        }
    }

    /// <summary>(M4 step 3) The connection itself, for the QUIC tests' direct calls (a refusal's arguments). Footgun:
    /// it is freed with this harness.</summary>
    internal TlsConnection* ConnectionPointer => connection;

    /// <summary>
    /// (M4 step 3) httpasm_tls13_quic_receive once: the octets copied into the native input buffer, given at a level.
    /// A TICKET event's sessions are saved at once into <see cref="Sessions"/>, as <see cref="Receive"/> saves them:
    /// they are valid until the next receive call alone.
    /// </summary>
    /// <param name="level">The encryption level (<see cref="TlsEngine.QuicInitial"/>...).</param>
    /// <param name="octets">The next CRYPTO data of that level's stream.</param>
    /// <returns>Its answer.</returns>
    /// <exception cref="ArgumentException">More octets than the input buffer holds.</exception>
    public TlsServerHarness.Received QuicReceive(int level, ReadOnlySpan<byte> octets)
    {
        if (octets.Length > InputSize)
        {
            throw new ArgumentException("too long for the input buffer", nameof(octets));
        }

        octets.CopyTo(new Span<byte>(input, octets.Length));
        TlsEvent e;
        long answer = Native.Tls13QuicReceive(connection, level, input, (nuint)octets.Length, &e);
        if (e.Kind == TlsEngine.EventTicket)
        {
            for (nuint i = 0; i < e.Length; i++)
            {
                byte[]? saved = SessionSave(i);
                if (saved is not null)
                {
                    Sessions.Add(saved);
                }
            }
        }

        return new TlsServerHarness.Received(answer, e, []);
    }

    /// <summary>(M4 step 3) Every chunk queued (<see cref="TlsQuic.Take"/>).</summary>
    /// <returns>The chunks in order, each its level and octets.</returns>
    public List<(int Level, byte[] Octets)> QuicTake() => TlsQuic.Take(connection);

    /// <summary>(M4 step 3) A level's secret (<see cref="TlsQuic.Secret"/>).</summary>
    /// <param name="level">EARLY, HANDSHAKE or APPLICATION.</param>
    /// <param name="write">0 the server's direction, 1 ours.</param>
    /// <returns>The answer, the 48 octets written (0xA5 where nothing was), and the suite.</returns>
    public (int Answer, byte[] Secret, uint Suite) QuicSecret(int level, int write) => TlsQuic.Secret(connection, level, write);

    /// <summary>(M4 step 3) httpasm_tls13_quic_discard.</summary>
    /// <param name="level">The level whose secrets are forgotten.</param>
    public void QuicDiscard(int level) => Native.Tls13QuicDiscard(connection, level);

    /// <summary>(M4 step 3) The server's transport parameters (<see cref="TlsQuic.PeerParams"/>).</summary>
    /// <returns>The answer and the parameters (null before they came).</returns>
    public (int Answer, byte[]? Params) QuicParams() => TlsQuic.PeerParams(connection);
}

/// <summary>
/// Pumps records between a client and a server connection of the engine (both in this process),
/// as a network would: each side's output given to the other, one record a receive call, until
/// neither has anything to send. Each side's answers are kept for the test to judge.
/// </summary>
internal static class TlsPump
{
    /// <summary>What a pump saw.</summary>
    /// <param name="Client">The client's receive answers, in order.</param>
    /// <param name="Server">The server's.</param>
    internal sealed record Seen(List<TlsServerHarness.Received> Client, List<TlsServerHarness.Received> Server)
    {
        /// <summary>Whether the client reported an event of a kind.</summary>
        /// <param name="kind">HTTPASM_TLS_EVENT_*.</param>
        /// <returns>True when one of its answers carried it.</returns>
        public bool ClientSaw(uint kind) => Client.Any(r => r.Event.Kind == kind);

        /// <summary>Whether the server reported an event of a kind.</summary>
        /// <param name="kind">HTTPASM_TLS_EVENT_*.</param>
        /// <returns>True when one of its answers carried it.</returns>
        public bool ServerSaw(uint kind) => Server.Any(r => r.Event.Kind == kind);

        /// <summary>The application data the client received, in order.</summary>
        public byte[] ClientData => [.. Client.Where(r => r.Event.Kind == TlsEngine.EventData).SelectMany(r => r.Data)];

        /// <summary>The application data the server received after the handshake (DATA events),
        /// in order.</summary>
        public byte[] ServerData => [.. Server.Where(r => r.Event.Kind == TlsEngine.EventData).SelectMany(r => r.Data)];

        /// <summary>The 0-RTT data the server received (EARLY_DATA events: 4e), in order.</summary>
        public byte[] ServerEarlyData => [.. Server.Where(r => r.Event.Kind == TlsEngine.EventEarlyData).SelectMany(r => r.Data)];

        /// <summary>The client's CONNECTED event's flags (HTTPASM_TLS_EVENT_RESUMED, _EARLY_*), or
        /// null when it did not connect.</summary>
        public uint? ClientConnected => Client.Any(r => r.Event.Kind == TlsEngine.EventConnected)
            ? Client.First(r => r.Event.Kind == TlsEngine.EventConnected).Event.Flags : null;

        /// <summary>The server's CONNECTED event's flags, or null when it did not connect.</summary>
        public uint? ServerConnected => Server.Any(r => r.Event.Kind == TlsEngine.EventConnected)
            ? Server.First(r => r.Event.Kind == TlsEngine.EventConnected).Event.Flags : null;

        /// <summary>The client's failure alert, or null.</summary>
        public uint? ClientAlert => Client.FirstOrDefault(r => r.Event.Kind == TlsEngine.EventFailed).Event.Kind == TlsEngine.EventFailed
            ? Client.First(r => r.Event.Kind == TlsEngine.EventFailed).Event.Alert : null;

        /// <summary>The server's failure alert, or null.</summary>
        public uint? ServerAlert => Server.FirstOrDefault(r => r.Event.Kind == TlsEngine.EventFailed).Event.Kind == TlsEngine.EventFailed
            ? Server.First(r => r.Event.Kind == TlsEngine.EventFailed).Event.Alert : null;
    }

    /// <summary>Pumps until both sides are quiet (or a round limit: a loop that never settles is
    /// a failure the test sees as a missing event).</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    /// <param name="rounds">The most round trips.</param>
    /// <returns>Both sides' answers.</returns>
    public static Seen Run(TlsClientHarness client, TlsServerHarness server, int rounds = 16)
    {
        var seen = new Seen([], []);
        for (int round = 0; round < rounds; round++)
        {
            byte[] toServer = client.TakeOutput();
            if (toServer.Length > 0)
            {
                seen.Server.AddRange(server.ReceiveAll(toServer));
            }

            byte[] toClient = server.TakeOutput();
            if (toClient.Length > 0)
            {
                seen.Client.AddRange(client.ReceiveAll(toClient));
            }

            if (toServer.Length == 0 && toClient.Length == 0)
            {
                break;
            }
        }

        return seen;
    }
}
