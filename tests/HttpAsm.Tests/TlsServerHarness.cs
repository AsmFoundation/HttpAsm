using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's random source as a script: the octets of each draw given in the order the engine
/// draws them (httpasm_tls13_receive's documented order: the server random, the key share's
/// private parts, the CertificateVerify's salt or hedge), so a test replays a trace's randomness
/// and checks the engine asked for exactly what it should. Past the script, draws are random
/// (<see cref="Fallback"/>) or refused.
/// </summary>
internal sealed class RandomScript
{
    /// <summary>The draws still to give, in order.</summary>
    private readonly Queue<byte[]> draws = new();

    /// <summary>Whether a draw past the script gets random octets (true) or is refused.</summary>
    public bool Fallback { get; init; } = true;

    /// <summary>(M4 step 5a) The fallback's octets from this generator instead of the system's (null: the system's): a
    /// connection drawn from it is the same in every run - key shares, randoms, IDs, and so the sizes a hedged ECDSA
    /// signature's DER encoding takes - which a test that loses datagrams by their order needs, or the packets its pattern
    /// hits move from run to run. Footgun: never for anything secret; two sides need two generators of different seeds.</summary>
    public Random? Seeded { get; init; }

    /// <summary>When set, every draw is refused (the source failed): the engine must answer
    /// internal_error.</summary>
    public bool Broken { get; set; }

    /// <summary>The one draw refused, counted from 1 in the engine's order (0: none): a test
    /// walks it over every draw of a handshake to reach each draw site's failure path, which a
    /// source that fails from the start (<see cref="Broken"/>) never passes the first of.</summary>
    public int FailAt { get; init; }

    /// <summary>The lengths of the draws the engine made, in order.</summary>
    public List<int> Lengths { get; } = [];

    /// <summary>What went wrong: a draw of another length than the script's next.</summary>
    public List<string> Failures { get; } = [];

    /// <summary>Appends draws to the script.</summary>
    /// <param name="octets">Each draw's octets.</param>
    /// <returns>This script.</returns>
    public RandomScript Then(params byte[][] octets)
    {
        foreach (byte[] o in octets)
        {
            draws.Enqueue(o);
        }

        return this;
    }

    /// <summary>The draws left unused.</summary>
    public int Left => draws.Count;

    /// <summary>Fills one draw.</summary>
    /// <param name="output">Where the engine wants the octets.</param>
    /// <returns>Whether the draw succeeded.</returns>
    public bool Next(Span<byte> output)
    {
        Lengths.Add(output.Length);
        if (Broken || Lengths.Count == FailAt)
        {
            return false;
        }

        if (draws.TryDequeue(out byte[]? next))
        {
            if (next.Length != output.Length)
            {
                Failures.Add($"draw {Lengths.Count}: {output.Length} octets asked, the script's {next.Length}");
                return false;
            }

            next.CopyTo(output);
            return true;
        }

        if (!Fallback)
        {
            Failures.Add($"draw {Lengths.Count}: past the script");
            return false;
        }

        if (Seeded is { } generator)
        {
            generator.NextBytes(output);                // (a run that repeats itself: see Seeded)
        }
        else
        {
            RandomNumberGenerator.Fill(output);
        }

        return true;
    }
}

/// <summary>Changes a configuration in place (a pointer type cannot be a generic argument, so
/// not an Action).</summary>
/// <param name="config">The configuration.</param>
internal unsafe delegate void ConfigSetter(TlsServerConfig* config);

/// <summary>
/// One TLS 1.3 server connection of the library's engine, in native memory this harness owns: the
/// private key (httpasm_private_key_load), the configuration, the Certificate message's buffer,
/// the connection and its spans, and an input buffer records are copied into (a protected record
/// is opened in place there). Records go in (<see cref="Receive"/>), the output comes out
/// (<see cref="TakeOutput()"/>).
/// </summary>
internal sealed unsafe class TlsServerHarness : IDisposable
{
    /// <summary>The input buffer's size: several whole records.</summary>
    private const int InputSize = 1 << 18;

    /// <summary>
    /// Where the connection keeps our record key's sequence number: httpasm_tls13_connection's
    /// .write (1696: the fields before it, httpasm_abi.inc's struc, summed) plus the record key's
    /// .sequence (8). The C header keeps the connection opaque; the tests that reach AES-GCM's
    /// 2^24.5-record limit set it instead of sealing 23 million records, and check first that it
    /// holds what it must (the records sent so far), so a moved field fails them loudly.
    /// </summary>
    internal const int WriteSequenceOffset = 1696 + 8;

    /// <summary>
    /// Where the connection keeps the peer's record key's sequence number: .read, the record key
    /// right before .write (1696 less httpasm_tls13_record_key's 1,056 octets), plus .sequence
    /// (8). White-box, for the HTTPS tests (step 5) that see a server's KeyUpdate by its effect:
    /// the client's read sequence starts over at 0 under the server's next key. Those tests check
    /// first that it counts the records received, so a moved field fails them loudly.
    /// </summary>
    internal const int ReadSequenceOffset = 1696 - 1056 + 8;

    /// <summary>The loaded private key.</summary>
    private readonly PrivateKey* key;

    /// <summary>The configuration (kept by pointer by the connection).</summary>
    private readonly TlsServerConfig* config;

    /// <summary>The Certificate message's buffer.</summary>
    private readonly byte* certificate;

    /// <summary>The connection.</summary>
    private readonly TlsConnection* connection;

    /// <summary>The connection's spans.</summary>
    private readonly byte* memory;

    /// <summary>The spans' octets (what server_init was given).</summary>
    private readonly nuint memorySize;

    /// <summary>Where records are copied for the engine.</summary>
    private readonly byte* input;

    /// <summary>The script's handle, the random callback's context.</summary>
    private GCHandle source;

    /// <summary>Whether server_init took the connection (so its spans exist and Dispose wipes
    /// them).</summary>
    private bool started;

    /// <summary>(M4 step 3) Our transport parameters' native copy, a QUIC connection's (null for a record one): kept for
    /// the harness's life, since the connection reads them by pointer when it builds its flight.</summary>
    private readonly NativeOctets? quicParams;

    /// <summary>(M4 step 3) The early-data context's native copy (null: none given), read during init alone.</summary>
    private readonly NativeOctets? quicContext;

    /// <summary>The random source the engine draws from.</summary>
    public RandomScript Random { get; }

    /// <summary>httpasm_tls13_server_config_init's answer (0: the connection was started).</summary>
    public int ConfigAnswer { get; }

    /// <summary>The configuration as initialized (a copy).</summary>
    public TlsServerConfig Config => *config;

    /// <summary>
    /// Loads the key, initializes the configuration and starts the connection.
    /// </summary>
    /// <param name="keyFile">The private key's file (DER or PEM).</param>
    /// <param name="chain">The DER certificates, the leaf first.</param>
    /// <param name="random">The random source (a fresh random one when null).</param>
    /// <param name="groups">The server's groups in order (null: the library's).</param>
    /// <param name="suites">Its suites in order (null: the library's).</param>
    /// <param name="flags">HTTPASM_TLS_CLIENT_AUTH_* and HTTPASM_TLS_SERVER_GROUP_ORDER.</param>
    /// <param name="maxMessage">The largest handshake message gathered (0: the default).</param>
    /// <param name="beforeStart">Changes the configuration after init and before the
    /// connection starts: what a caller that edits a configuration it already initialized does
    /// (its sizes then no longer hold), so a test can prove the engine still never writes past
    /// its spans. Null: nothing changed.</param>
    /// <param name="libraryRandom">Draw from the library's own source (httpasm_tls_random) instead
    /// of <see cref="Random"/>, whose script then sees no draws.</param>
    /// <param name="configure">Sets more "in" fields before config init (4e: the clock, the ticket
    /// keys or store, the replay filter, the lifetime, max_early_data, the ticket counts), as a
    /// caller fills its configuration before initializing it; init judges them. Null: nothing
    /// more.</param>
    /// <param name="memoryLength">The memory given to server_init (0: config->memory as init
    /// measured it). 4f: a server whose SNI callback switches to a larger configuration gives its
    /// connections the larger one's memory.</param>
    /// <param name="certificateExtra">Octets of the init's buffer past the Certificate message's
    /// (4f3: a delegated credential's second message, the first's octets, its extension's 4 and
    /// the credential's: init answers -3 without them). 0: the message's exactly.</param>
    /// <param name="quicParams">(M4 step 3) Our transport parameters: given, the connection is a QUIC one, started by
    /// httpasm_tls13_quic_server_init (the configuration then needs <see cref="TlsEngine.Quic"/> in
    /// <paramref name="flags"/> and protocols), the parameters copied into native memory kept for the harness's life
    /// (the connection reads them by pointer when it builds its flight). Null: a record connection.</param>
    /// <param name="quicContext">(M4 step 3) The QUIC connection's early-data context, copied for the init call (null:
    /// none, a NULL pointer and 0). Ignored without <paramref name="quicParams"/>.</param>
    /// <exception cref="InvalidOperationException">The key does not load, or the configuration
    /// is accepted but the connection does not start.</exception>
    public TlsServerHarness(byte[] keyFile, IReadOnlyList<byte[]> chain, RandomScript? random = null, ushort[]? groups = null,
        ushort[]? suites = null, uint flags = 0, uint maxMessage = 0, ConfigSetter? beforeStart = null, bool libraryRandom = false,
        ConfigSetter? configure = null, nuint memoryLength = 0, int certificateExtra = 0, byte[]? quicParams = null,
        byte[]? quicContext = null)
    {
        Random = random ?? new RandomScript();
        source = GCHandle.Alloc(Random);
        key = (PrivateKey*)NativeMemory.AllocZeroed((nuint)sizeof(PrivateKey));
        config = (TlsServerConfig*)NativeMemory.AllocZeroed((nuint)sizeof(TlsServerConfig));
        int total = 8 + chain.Sum(c => c.Length + 5) + certificateExtra;
        certificate = (byte*)NativeMemory.AllocZeroed((nuint)total);
        connection = (TlsConnection*)NativeMemory.AlignedAlloc((nuint)sizeof(TlsConnection), 16);
        // zeroed: a connection server_init refused is left as it was (nothing written), and
        // Dispose must not take garbage for its span pointers (it wipes only a started one too)
        new Span<byte>(connection, sizeof(TlsConnection)).Clear();
        input = (byte*)NativeMemory.AllocZeroed(InputSize);
        fixed (byte* k = keyFile)
        {
            if (Native.PrivateKeyLoad(key, k, (nuint)keyFile.Length) <= 0)
            {
                Dispose();
                throw new InvalidOperationException("the key does not load");
            }
        }

        config->Key = key;
        config->Random = &Draw;
        config->RandomContext = (void*)GCHandle.ToIntPtr(source);
        if (libraryRandom)
        {
            // the export the C header documents for this field (its context unused); the
            // library is the one the bindings already loaded, so Load only finds it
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
        configure?.Invoke(config);

        // the "out" fields start cleared, so what they hold after init is init's own
        config->Certificate = null;
        config->CertificateLength = 0;
        config->Schemes = 0;
        config->OutputMin = 0;
        config->Memory = 0;
        ConfigAnswer = InitConfig(config, chain, certificate, (nuint)total);
        if (ConfigAnswer != 0)
        {
            return;
        }

        // the memory is sized before the change: a changed configuration meets the memory init
        // measured (server_init checks the length against config->memory, which init wrote)
        nuint size = memoryLength != 0 ? memoryLength : config->Memory;
        beforeStart?.Invoke(config);
        memory = (byte*)NativeMemory.AllocZeroed(size);
        memorySize = size;
        if (quicParams is not null)
        {
            // (M4 step 3) a QUIC connection: the parameters' copy outlives the call (kept by pointer until the
            // flight), the context's need not (hashed during init) but is kept beside it for one Dispose
            this.quicParams = new NativeOctets(quicParams);
            this.quicContext = quicContext is null ? null : new NativeOctets(quicContext);
            started = Native.Tls13QuicServerInit(connection, config, memory, size, this.quicParams.Pointer, (nuint)this.quicParams.Length,
                this.quicContext is null ? null : this.quicContext.Pointer, (nuint)(this.quicContext?.Length ?? 0)) == 0;
        }
        else
        {
            started = Native.Tls13ServerInit(connection, config, memory, size) == 0;
        }

        if (!started)
        {
            Dispose();
            throw new InvalidOperationException("the connection does not start");
        }
    }

    /// <summary>httpasm_tls13_server_config_init over a managed chain.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="chain">The certificates.</param>
    /// <param name="buffer">The Certificate message's buffer.</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>The library's answer.</returns>
    internal static int InitConfig(TlsServerConfig* config, IReadOnlyList<byte[]> chain, byte* buffer, nuint capacity)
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

            return Native.Tls13ServerConfigInit(config, pointers, lengths, (nuint)chain.Count, buffer, capacity);
        }
        finally
        {
            foreach (GCHandle h in handles)
            {
                h.Free();
            }
        }
    }

    /// <summary>The engine's random callback: the script in the context fills the draw. Shared
    /// with <see cref="TlsClientHarness"/>: both roles draw through the same configuration field.</summary>
    /// <param name="context">The script's GCHandle.</param>
    /// <param name="output">The octets to fill.</param>
    /// <param name="length">How many.</param>
    /// <returns>0, or -1 when the script refuses.</returns>
    [UnmanagedCallersOnly]
    internal static int Draw(void* context, byte* output, nuint length)
    {
        var script = (RandomScript)GCHandle.FromIntPtr((nint)context).Target!;
        return script.Next(new Span<byte>(output, (int)length)) ? 0 : -1;
    }

    /// <summary>httpasm_tls13_ech on this connection (4f5): its ECH state, and the retry configs
    /// (a client's alone: a server's answer carries none, which this checks by returning them).</summary>
    /// <returns>-1 undecided, 0 none, 1 accepted, 2 rejected; the retry configs or null.</returns>
    /// <exception cref="InvalidOperationException">The call left the outputs as they were, or
    /// answered a pointer without a length (or the reverse).</exception>
    public (int State, byte[]? Retry) Ech() => EchOf(connection);

    /// <summary>httpasm_tls13_ech on a connection, its outputs checked to be written (both
    /// roles' harnesses ask through this).</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>The state and the retry configs (null: none).</returns>
    /// <exception cref="InvalidOperationException">The outputs were left as they were, or a
    /// pointer came without a length (or the reverse).</exception>
    internal static (int State, byte[]? Retry) EchOf(TlsConnection* connection)
    {
        byte* retry = (byte*)1;                     // (values the call must overwrite: never read)
        nuint length = 1;
        int state = Native.Tls13Ech(connection, &retry, &length);
        if (retry == (byte*)1 || (retry == null) != (length == 0))
        {
            throw new InvalidOperationException($"httpasm_tls13_ech answered {(nint)retry:X} with {length} octets");
        }

        return (state, retry == null ? null : new ReadOnlySpan<byte>(retry, (int)length).ToArray());
    }

    /// <summary>What one call of httpasm_tls13_receive answered.</summary>
    /// <param name="Answer">The octets consumed, 0, or -1.</param>
    /// <param name="Event">The event.</param>
    /// <param name="Data">DATA's or EARLY_DATA's plaintext, copied out (empty otherwise; which of
    /// the two it was is the event's kind).</param>
    internal readonly record struct Received(long Answer, TlsEvent Event, byte[] Data);

    /// <summary>Gives the engine octets (copied into the native input buffer) and calls
    /// httpasm_tls13_receive once.</summary>
    /// <param name="octets">What arrived: one record or more, or part of one.</param>
    /// <returns>Its answer.</returns>
    /// <exception cref="ArgumentException">More octets than the input buffer holds.</exception>
    public Received Receive(ReadOnlySpan<byte> octets)
    {
        if (octets.Length > InputSize)
        {
            throw new ArgumentException("too long for the input buffer", nameof(octets));
        }

        octets.CopyTo(new Span<byte>(input, octets.Length));
        TlsEvent e;
        long answer = Native.Tls13Receive(connection, input, (nuint)octets.Length, &e);
        byte[] data = e.Kind is TlsEngine.EventData or TlsEngine.EventEarlyData
            ? new ReadOnlySpan<byte>(e.Data, (int)e.Length).ToArray()
            : [];
        return new Received(answer, e, data);
    }

    /// <summary>The configuration itself (4f: another server's SNI callback switches its
    /// connection to it); valid while this harness lives.</summary>
    internal TlsServerConfig* ConfigPointer => config;

    /// <summary>The connection itself (4f5: httpasm_tls13_ech asked with NULL outputs). Footgun:
    /// it is freed with this harness.</summary>
    internal TlsConnection* ConnectionPointer => connection;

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

    /// <summary>httpasm_tls13_peer_verified (6f): whether the engine validated the client's chain,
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

    /// <summary>httpasm_tls13_peer_ct (M3 8b): the CT verdict on the client's chain, the result filled with 0xA5 first so
    /// an octet the call left unwritten shows.</summary>
    /// <returns>Its answer and the result.</returns>
    public (int Answer, CtResult Result) Ct()
    {
        CtResult result;
        new Span<byte>(&result, sizeof(CtResult)).Fill(0xA5);
        int answer = Native.Tls13PeerCt(connection, &result);
        return (answer, result);
    }

    /// <summary>httpasm_tls13_server_name (4f): the server_name the client's hello carried.</summary>
    /// <returns>It, as ASCII, or null when none.</returns>
    /// <exception cref="InvalidOperationException">The answer and the pointer disagree.</exception>
    public string? ServerName() => NameOf(connection, &Native.Tls13ServerName);

    /// <summary>httpasm_tls13_alpn (4f): the protocol this server chose.</summary>
    /// <returns>It, as ASCII, or null when none.</returns>
    /// <exception cref="InvalidOperationException">The answer and the pointer disagree.</exception>
    public string? Alpn() => NameOf(connection, &Native.Tls13Alpn);

    /// <summary>
    /// One of the name calls (httpasm_tls13_server_name, httpasm_tls13_alpn), asked twice: with a
    /// NULL out pointer (the answer alone, as the C header allows) and with one; the two answers
    /// must agree, and the pointer must be NULL exactly when the answer is 0.
    /// </summary>
    /// <param name="connection">The connection.</param>
    /// <param name="call">The call.</param>
    /// <returns>The name as ASCII, or null when the answer is 0.</returns>
    /// <exception cref="InvalidOperationException">The two answers differ, or the pointer and the
    /// answer disagree about there being a name.</exception>
    internal static string? NameOf(TlsConnection* connection, delegate*<TlsConnection*, byte**, nuint> call)
    {
        nuint alone = call(connection, null);
        byte* name = (byte*)1;                      // (a value the call must overwrite)
        nuint length = call(connection, &name);
        if (alone != length || (length == 0) != (name == null))
        {
            throw new InvalidOperationException($"answers {alone} and {length}, pointer {(nint)name:x}");
        }

        return length == 0 ? null : System.Text.Encoding.ASCII.GetString(name, (int)length);
    }

    /// <summary>httpasm_tls13_session_save on this server connection (a client's call: the
    /// library must answer 0, there being no session for a server to save).</summary>
    /// <returns>The library's answer.</returns>
    public long SessionSaveAnswer()
    {
        byte[] buffer = new byte[512];
        fixed (byte* b = buffer)
        {
            return Native.Tls13SessionSave(connection, 0, b, (nuint)buffer.Length);
        }
    }

    /// <summary>A copy of what is queued in the output, left queued: a test that keeps the
    /// server's flight in its output (as a caller whose socket has not taken it) still gives the
    /// client what the server sent.</summary>
    /// <returns>The octets.</returns>
    public byte[] Peek()
    {
        byte* o;
        nuint n = Native.Tls13Output(connection, &o);
        return new ReadOnlySpan<byte>(o, (int)n).ToArray();
    }

    /// <summary>Gives the engine a stream of records, one call a record until it is all taken or
    /// a call answers 0 or -1.</summary>
    /// <param name="octets">The records.</param>
    /// <returns>Each call's answer.</returns>
    public List<Received> ReceiveAll(ReadOnlySpan<byte> octets)
    {
        var answers = new List<Received>();
        while (octets.Length > 0)
        {
            Received r = Receive(octets);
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

    /// <summary>Takes the first octets queued in the output, as a caller whose socket took only
    /// part of them does: the rest stays queued, ahead of what comes next.</summary>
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

    /// <summary>The octets queued in the output, left there.</summary>
    public int Queued
    {
        get
        {
            byte* o;
            return (int)Native.Tls13Output(connection, &o);
        }
    }

    /// <summary>
    /// Our record key's next sequence number, read and written in the connection itself
    /// (<see cref="WriteSequenceOffset"/>): white-box, for the tests of AES-GCM's record limit.
    /// </summary>
    /// <remarks>Footgun: written while a test's client keeps its own count, the two disagree
    /// until the client's is set to match (<see cref="TlsTestClient.SetReadSequence"/>).</remarks>
    public ulong WriteSequence
    {
        get => *(ulong*)((byte*)connection + WriteSequenceOffset);
        set => *(ulong*)((byte*)connection + WriteSequenceOffset) = value;
    }

    /// <summary>
    /// Where the connection counts the KeyUpdates it sent (M2 step 6, RFC 9846 4.7.3's epoch):
    /// httpasm_tls13_connection's .write_epoch, the struc's last field (3,856: the fields before
    /// it, httpasm_abi.inc's struc, summed).
    /// </summary>
    internal const int WriteEpochOffset = 3856;

    /// <summary>
    /// Our KeyUpdates so far, read and written in the connection itself
    /// (<see cref="WriteEpochOffset"/>): white-box, for the test of the epoch's 2^48 - 1 bound,
    /// which sets it instead of sending 2^48 KeyUpdates.
    /// </summary>
    /// <remarks>Footgun: a moved field would make this read and write another one - the test
    /// checks it holds the updates sent so far before it writes it.</remarks>
    public ulong WriteEpoch
    {
        get => *(ulong*)((byte*)connection + WriteEpochOffset);
        set => *(ulong*)((byte*)connection + WriteEpochOffset) = value;
    }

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

    /// <summary>The connection's memory as it is: every span server_init laid out in it.</summary>
    /// <returns>A copy of the memory's octets.</returns>
    public byte[] MemoryOctets() => new ReadOnlySpan<byte>(memory, checked((int)memorySize)).ToArray();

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

    /// <summary>httpasm_tls13_negotiated with every out pointer NULL (the C header allows each):
    /// the progress alone.</summary>
    /// <returns>The progress.</returns>
    public int Progress() => Native.Tls13Negotiated(connection, null, null, null);

    /// <summary>httpasm_tls13_version (M3 step 9): 0x0304, 0x0303, or 0 before the version is settled.</summary>
    /// <returns>The answer.</returns>
    public int Version() => Native.Tls13Version(connection);

    /// <summary>httpasm_tls13_peer_certificates: the client's certificate_list as the connection
    /// keeps it.</summary>
    /// <returns>The answer (the entries, or -1) and the list's octets (empty before the
    /// client's Certificate).</returns>
    public (int Count, byte[] List) PeerCertificates()
    {
        byte* list;
        nuint length;
        int count = Native.Tls13PeerCertificates(connection, &list, &length);
        return (count, count < 0 ? [] : new ReadOnlySpan<byte>(list, (int)length).ToArray());
    }

    /// <summary>
    /// (M3 7c) What the client stapled: each entry's OCSPResponse as the connection keeps its list (past status_type
    /// and the uint24 length), null for an entry without one (<see cref="TlsStaples.Read"/>).
    /// </summary>
    /// <returns>One element an entry, the leaf's first; empty before the client's Certificate.</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk.</exception>
    public List<byte[]?> PeerStaples() => TlsStaples.Read(connection);

    /// <summary>httpasm_tls13_request_certificate on this connection: post-handshake
    /// authentication's CertificateRequest queued in the output (take it with
    /// <see cref="TakeOutput()"/>); the client's answer then goes through <see cref="Receive"/>.
    /// The request's context comes from the configured random source, so a FailAt counted to
    /// that draw makes this call fail.</summary>
    /// <returns>0 (queued), or -1 with nothing sent or changed.</returns>
    public int RequestCertificate() => Native.Tls13RequestCertificate(connection);

    /// <summary>httpasm_tls13_peer_certificates with both out pointers NULL (the C header allows
    /// either): the count alone.</summary>
    /// <returns>The entries, or -1.</returns>
    public int PeerCount() => Native.Tls13PeerCertificates(connection, null, null);

    /// <summary>(4g) httpasm_tls13_compression on this connection: certificate compression as it
    /// went.</summary>
    /// <returns>The client's compress_certificate (HTTPASM_TLS_COMPRESS_* bits), the algorithm our
    /// Certificate went in and the one the client's came in (0: none, or as it is).</returns>
    public (uint Offered, uint Sent, uint Received) Compression()
    {
        uint sent, received;
        uint offered = Native.Tls13Compression(connection, &sent, &received);
        return (offered, sent, received);
    }

    /// <summary>The delegated credential the peer authenticated with (4f3,
    /// httpasm_tls13_peer_delegated), copied out; null when its leaf carried none.</summary>
    /// <returns>The DelegatedCredential's octets, or null.</returns>
    public byte[]? PeerDelegated()
    {
        byte* dc = null;
        nuint n = Native.Tls13PeerDelegated(connection, &dc);
        return n == 0 ? null : new ReadOnlySpan<byte>(dc, (int)n).ToArray();
    }

    /// <summary>The client's certificates, each entry's cert_data, walked out of the list the
    /// connection keeps by the library's own entry reader (httpasm_tls13_certificate_entry).</summary>
    /// <returns>The DER certificates, the leaf first (empty when none).</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk (the engine kept what
    /// it should not have).</exception>
    public List<byte[]> PeerChain() => ChainOf(connection);

    /// <summary><see cref="PeerChain"/> of any connection of the engine's: one of a server's own, too.</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>The DER certificates, the leaf first (empty when none).</returns>
    /// <exception cref="InvalidDataException">The kept list does not walk.</exception>
    internal static List<byte[]> ChainOf(TlsConnection* connection)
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
            byte* certificate;
            nuint n;
            long next = Native.Tls13CertificateEntry(list, length, at, &certificate, &n, &extensions);
            if (next <= (long)at)
            {
                throw new InvalidDataException($"the kept list does not walk at {at}: {next}");
            }

            chain.Add(new ReadOnlySpan<byte>(certificate, (int)n).ToArray());
            at = (nuint)next;
        }

        return chain;
    }

    /// <summary>Changes the live configuration of a started connection: what a caller that edits
    /// a configuration its connections read does (the C header forbids it; the engine must stay
    /// inside its memory all the same).</summary>
    /// <param name="edit">The change.</param>
    public void EditConfig(ConfigSetter edit) => edit(config);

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

    /// <summary>httpasm_tls13_send_to into a buffer of <paramref name="capacity"/> octets, filled
    /// with 0xEE first so a test can see that nothing past <c>written</c> was touched.</summary>
    /// <param name="data">Application data.</param>
    /// <param name="capacity">The buffer's octets.</param>
    /// <returns>The answer, the records written (the buffer cut at <c>written</c>), and the whole
    /// buffer.</returns>
    public (long Answer, byte[] Records, byte[] Buffer) SendTo(ReadOnlySpan<byte> data, int capacity)
    {
        byte[] buffer = new byte[capacity];
        Array.Fill(buffer, (byte)0xEE);
        nuint written = 12345;                                              // (send_to zeroes it first)
        long answer;
        fixed (byte* d = data)
        fixed (byte* o = buffer)
        {
            answer = Native.Tls13SendTo(connection, d, (nuint)data.Length, o, (nuint)capacity, &written);
        }

        return (answer, buffer[..(int)written], buffer);
    }

    /// <summary>httpasm_tls13_close.</summary>
    /// <returns>0, or -1.</returns>
    public int Close() => Native.Tls13Close(connection);

    /// <summary>httpasm_tls13_abort: the connection ends with an alert of ours.</summary>
    /// <param name="alert">The alert.</param>
    /// <returns>0, or -1: nothing happened.</returns>
    public int Abort(uint alert) => Native.Tls13Abort(connection, alert);

    /// <summary>httpasm_tls13_hold_tickets: whoever shows a certificate gets no ticket before <see cref="GiveTickets"/>. Before the client's first octet.</summary>
    public void HoldTickets() => Native.Tls13HoldTickets(connection);

    /// <summary>httpasm_tls13_give_tickets: those that were held back may go.</summary>
    /// <returns>0, or -1: the connection failed.</returns>
    public int GiveTickets() => Native.Tls13GiveTickets(connection);

    /// <summary>httpasm_tls13_key_update.</summary>
    /// <param name="request">Whether the peer is asked to update too.</param>
    /// <returns>0, or -1.</returns>
    public int KeyUpdate(bool request) => Native.Tls13KeyUpdate(connection, request ? 1 : 0);

    /// <summary>httpasm_tls13_negotiated.</summary>
    /// <returns>The progress and what was chosen.</returns>
    public (int Progress, uint Suite, uint Group, uint Scheme) Negotiated()
    {
        uint suite, group, scheme;
        int progress = Native.Tls13Negotiated(connection, &suite, &group, &scheme);
        return (progress, suite, group, scheme);
    }

    /// <summary>Wipes the connection and frees everything the harness holds.</summary>
    public void Dispose()
    {
        // only a started connection has spans to wipe (an unstarted one is zeroed: nothing secret)
        if (started)
        {
            Native.Tls13Wipe(connection);
            started = false;
        }

        NativeMemory.Free(memory);
        NativeMemory.AlignedFree(connection);
        NativeMemory.Free(input);
        NativeMemory.Free(certificate);
        NativeMemory.Free(config);
        if (key != null)
        {
            new Span<byte>(key, sizeof(PrivateKey)).Clear();   // the key's octets are the secret
        }

        NativeMemory.Free(key);
        // (M4 step 3) the parameters freed only now: the wiped connection no longer points at them
        quicParams?.Dispose();
        quicContext?.Dispose();
        if (source.IsAllocated)
        {
            source.Free();
        }
    }

    /// <summary>
    /// (M4 step 3) httpasm_tls13_quic_receive once: the octets copied into the native input buffer (the engine reads
    /// messages in place and may write there), given at a level.
    /// </summary>
    /// <param name="level">The encryption level (<see cref="TlsEngine.QuicInitial"/>...).</param>
    /// <param name="octets">The next CRYPTO data of that level's stream.</param>
    /// <returns>Its answer (the data empty: QUIC carries no application data through TLS).</returns>
    /// <exception cref="ArgumentException">More octets than the input buffer holds.</exception>
    public Received QuicReceive(int level, ReadOnlySpan<byte> octets)
    {
        if (octets.Length > InputSize)
        {
            throw new ArgumentException("too long for the input buffer", nameof(octets));
        }

        octets.CopyTo(new Span<byte>(input, octets.Length));
        TlsEvent e;
        long answer = Native.Tls13QuicReceive(connection, level, input, (nuint)octets.Length, &e);
        return new Received(answer, e, []);
    }

    /// <summary>(M4 step 3) Every chunk queued (<see cref="TlsQuic.Take"/>).</summary>
    /// <returns>The chunks in order, each its level and octets.</returns>
    public List<(int Level, byte[] Octets)> QuicTake() => TlsQuic.Take(connection);

    /// <summary>(M4 step 3) A level's secret (<see cref="TlsQuic.Secret"/>).</summary>
    /// <param name="level">EARLY, HANDSHAKE or APPLICATION.</param>
    /// <param name="write">0 the client's direction, 1 ours.</param>
    /// <returns>The answer, the 48 octets written (0xA5 where nothing was), and the suite.</returns>
    public (int Answer, byte[] Secret, uint Suite) QuicSecret(int level, int write) => TlsQuic.Secret(connection, level, write);

    /// <summary>(M4 step 3) httpasm_tls13_quic_discard.</summary>
    /// <param name="level">The level whose secrets are forgotten.</param>
    public void QuicDiscard(int level) => Native.Tls13QuicDiscard(connection, level);

    /// <summary>(M4 step 3) The client's transport parameters (<see cref="TlsQuic.PeerParams"/>).</summary>
    /// <returns>The answer and the parameters (null before they came).</returns>
    public (int Answer, byte[]? Params) QuicParams() => TlsQuic.PeerParams(connection);
}
