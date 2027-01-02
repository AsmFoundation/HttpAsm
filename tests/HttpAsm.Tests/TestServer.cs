using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// One request as a handler sees it through the C ABI, with managed copies of what the tests
/// read, and the two ways to answer it.
/// </summary>
internal sealed unsafe class Exchange
{
    /// <summary>The native exchange.</summary>
    private readonly nint pointer;

    /// <summary>Copies the request, its body and trailers while they are valid.</summary>
    /// <param name="pointer">The native exchange.</param>
    public Exchange(nint pointer)
    {
        this.pointer = pointer;
        HttpRequest* r = Native.ExchangeRequest(pointer);
        Method = Encoding.Latin1.GetString(r->Method, (int)r->MethodLength);
        Target = Encoding.Latin1.GetString(r->Target, (int)r->TargetLength);
        Authority = r->Authority == null ? null : Encoding.Latin1.GetString(r->Authority, (int)r->AuthorityLength);
        Scheme = r->Scheme == null ? null : Encoding.Latin1.GetString(r->Scheme, (int)r->SchemeLength);
        Version = r->Version;
        Flags = r->Flags;
        var fields = new List<ParsedField>();
        for (int i = 0; i < r->FieldCount; i++)
        {
            fields.Add(Copy(r->Fields[i]));
        }

        Fields = fields;
        nuint length;
        byte* body = Native.ExchangeBody(pointer, &length);
        Body = new ReadOnlySpan<byte>(body, (int)length).ToArray();
        uint count;
        HttpField* trailers = Native.ExchangeTrailers(pointer, &count);
        Trailers = Enumerable.Range(0, (int)count).Select(i => Copy(trailers[i])).ToList();
    }

    /// <summary>The method.</summary>
    public string Method { get; }

    /// <summary>The request-target.</summary>
    public string Target { get; }

    /// <summary>The authority, or null.</summary>
    public string? Authority { get; }

    /// <summary>An absolute-form target's scheme (HTTP/2: :scheme), or null.</summary>
    public string? Scheme { get; }

    /// <summary>10 or 11.</summary>
    public int Version { get; }

    /// <summary>HTTPASM_REQUEST_*.</summary>
    public uint Flags { get; }

    /// <summary>The header fields.</summary>
    public IReadOnlyList<ParsedField> Fields { get; }

    /// <summary>The decoded body.</summary>
    public byte[] Body { get; }

    /// <summary>The trailer fields.</summary>
    public IReadOnlyList<ParsedField> Trailers { get; }

    /// <summary>The value of the first field with this name (case-insensitive), or null.</summary>
    /// <param name="name">The name.</param>
    /// <returns>The value, or null.</returns>
    public string? Field(string name) => Fields.FirstOrDefault(f => string.Equals(f.Name, name, StringComparison.OrdinalIgnoreCase))?.Value;

    /// <summary>Answers (inside the handler, or from any thread after <see cref="Defer"/>).</summary>
    /// <param name="status">The status.</param>
    /// <param name="body">The body, as UTF-8 text.</param>
    /// <param name="fields">The fields.</param>
    /// <returns>0, or the library's negative error.</returns>
    public int Respond(int status, string body = "", params (string, string)[] fields) => Respond(status, Encoding.UTF8.GetBytes(body), fields);

    /// <summary>Answers with a binary body.</summary>
    /// <param name="status">The status.</param>
    /// <param name="body">The body.</param>
    /// <param name="fields">The fields.</param>
    /// <returns>0, or the library's negative error.</returns>
    public int Respond(int status, byte[] body, params (string, string)[] fields)
    {
        using var native = new NativeFields(fields);
        fixed (byte* b = body)
        {
            return Native.ExchangeRespond(pointer, (ushort)status, native.Pointer, native.Count, b, (nuint)body.Length);
        }
    }

    /// <summary>Answers with fields that carry HTTPASM_FIELD_FLAG_* - NEVER_INDEXED, say, which the writers must keep in
    /// the wire's representation (HPACK's and QPACK's never-indexed literals). A name of its own: as an overload of
    /// <see cref="Respond(int, byte[], (string, string)[])"/> a call with no fields would be ambiguous.</summary>
    /// <param name="status">The status.</param>
    /// <param name="body">The body.</param>
    /// <param name="fields">The fields, each with its flags.</param>
    /// <returns>0, or the library's negative error.</returns>
    public int RespondFlagged(int status, byte[] body, params (string Name, string Value, ushort Flags)[] fields)
    {
        using var native = new NativeFields(fields);
        fixed (byte* b = body)
        {
            return Native.ExchangeRespond(pointer, (ushort)status, native.Pointer, native.Count, b, (nuint)body.Length);
        }
    }

    /// <summary>Defers the answer: the handler returns, and <see cref="Respond(int, string, (string, string)[])"/> comes later.</summary>
    /// <returns>0, or -EINVAL outside the handler.</returns>
    public int Defer() => Native.ExchangeDefer(pointer);

    /// <summary>One part of an answer (httpasm_exchange_part), its content copied. Behind <see cref="Defer"/>, from any thread.</summary>
    /// <param name="flags"><see cref="AnswerPart.Begin"/>, <see cref="AnswerPart.End"/>, both or 0.</param>
    /// <param name="octets">Its content; null: none.</param>
    /// <param name="status">With <see cref="AnswerPart.Begin"/>: the status.</param>
    /// <param name="length">With <see cref="AnswerPart.Begin"/>: the content's octets, all parts' together.</param>
    /// <param name="fields">With <see cref="AnswerPart.Begin"/>: the fields; null: none.</param>
    /// <param name="trailers">With <see cref="AnswerPart.End"/>: the fields behind the content; null: none.</param>
    /// <returns>The octets of the answer that wait, or the library's negative error.</returns>
    public long Part(uint flags, byte[]? octets = null, int status = 200, ulong length = AnswerPart.Unknown, (string, string)[]? fields = null, (string, string)[]? trailers = null)
    {
        using var head = new NativeFields(fields ?? []);
        using var behind = new NativeFields(trailers ?? []);
        fixed (byte* content = octets)
        {
            var part = new AnswerPart
            {
                Flags = flags,
                Status = (ushort)status,
                Fields = head.Pointer,
                FieldCount = head.Count,
                Trailers = behind.Pointer,
                TrailerCount = behind.Count,
                Length = length,
                Octets = content,
                Size = (nuint)(octets?.Length ?? 0),
            };
            return Native.ExchangePart(pointer, &part);
        }
    }

    /// <summary>Asks to be told of something, once (httpasm_exchange_watch).</summary>
    /// <param name="events"><see cref="ExchangeEvents"/>.</param>
    /// <param name="room">How many octets may wait at the most for <see cref="ExchangeEvents.Room"/>.</param>
    /// <param name="context">What the event says.</param>
    /// <returns>Those that are so already, or <see cref="ExchangeEvents.Failed"/>.</returns>
    public uint Watch(uint events, int room = 0, nint context = 0) => Native.ExchangeWatch(pointer, events, (nuint)room, context);

    /// <summary>Ends the exchange without the rest of its answer (httpasm_exchange_abort).</summary>
    /// <param name="error">HTTP/2's or HTTP/3's code; over HTTP/1.1 0 closes the connection behind what went before, and any other at once.</param>
    /// <returns>0, or the library's negative error.</returns>
    public int Abort(ulong error) => Native.ExchangeAbort(pointer, error);

    /// <summary>Refuses the request unprocessed (httpasm_exchange_refuse): HTTP/1.1 gets the status
    /// and Retry-After, HTTP/2 a REFUSED_STREAM reset. Inside the handler, or after <see cref="Defer"/>
    /// from any thread; once, as an answer.</summary>
    /// <param name="status">400-599.</param>
    /// <param name="retryAfter">Retry-After in seconds; 0: none.</param>
    /// <returns>0, or the library's negative error.</returns>
    public int Refuse(int status, uint retryAfter = 0) => Native.ExchangeRefuse(pointer, (ushort)status, retryAfter);

    /// <summary>(M4 step 8) Promises a response to a request the client did not send (httpasm_exchange_push): in the
    /// handler, or after <see cref="Defer"/> from any thread. The promised exchange comes back - its request the promised
    /// one - to be answered like any other (in the handler: answered or deferred before the handler returns, else the
    /// library cancels it).</summary>
    /// <param name="method">The promised :method (null: none given - refused).</param>
    /// <param name="target">The promised :path (null: none given - refused).</param>
    /// <param name="authority">The promised :authority; null: the exchange's own request's.</param>
    /// <param name="scheme">The promised :scheme; null: the exchange's own request's.</param>
    /// <param name="fields">The promised request's fields (names as given: the library lower-cases them).</param>
    /// <returns>The promised exchange, or null when nothing was promised.</returns>
    public Exchange? Push(string? method, string? target, string? authority = null, string? scheme = null, params (string, string)[] fields)
    {
        nint promised = PushRaw(method, target, authority, scheme, fields);
        return promised == 0 ? null : new Exchange(promised);
    }

    /// <summary>(M4 step 8) <see cref="Push"/>'s native call alone: the promised exchange's pointer (0: nothing promised),
    /// for a test that hands it on unread (another thread answers it) or reads nothing of it.</summary>
    /// <param name="method">The promised :method, or null.</param>
    /// <param name="target">The promised :path, or null.</param>
    /// <param name="authority">The promised :authority, or null.</param>
    /// <param name="scheme">The promised :scheme, or null.</param>
    /// <param name="fields">The promised request's fields.</param>
    /// <returns>The promised exchange, or 0.</returns>
    public nint PushRaw(string? method, string? target, string? authority = null, string? scheme = null, params (string, string)[] fields)
    {
        using var native = new NativeFields(fields);
        return PushNative(method, target, authority, scheme, native);
    }

    /// <summary>(M4 step 8c) <see cref="Push"/> with fields that carry HTTPASM_FIELD_FLAG_* - NEVER_INDEXED, which the
    /// promise's field encoder (HPACK, QPACK) must keep in the PUSH_PROMISE's representation, as an answer's.</summary>
    /// <param name="method">The promised :method.</param>
    /// <param name="target">The promised :path.</param>
    /// <param name="fields">The promised request's fields with their flags (names as given: the library lower-cases them).</param>
    /// <returns>The promised exchange, or null when nothing was promised.</returns>
    public Exchange? PushFlagged(string method, string target, params (string Name, string Value, ushort Flags)[] fields)
    {
        using var native = new NativeFields(fields);
        nint promised = PushNative(method, target, null, null, native);
        return promised == 0 ? null : new Exchange(promised);
    }

    /// <summary>httpasm_exchange_push with a promised request of these parts (<see cref="PushRaw"/>'s and
    /// <see cref="PushFlagged"/>'s one text).</summary>
    /// <param name="method">The promised :method, or null.</param>
    /// <param name="target">The promised :path, or null.</param>
    /// <param name="authority">The promised :authority, or null.</param>
    /// <param name="scheme">The promised :scheme, or null.</param>
    /// <param name="native">The promised request's field records (the caller disposes them after the call: the library
    /// copies everything before it returns).</param>
    /// <returns>The promised exchange, or 0.</returns>
    private nint PushNative(string? method, string? target, string? authority, string? scheme, NativeFields native)
    {
        byte[]? m = method is null ? null : Encoding.Latin1.GetBytes(method);
        byte[]? t = target is null ? null : Encoding.Latin1.GetBytes(target);
        byte[]? a = authority is null ? null : Encoding.Latin1.GetBytes(authority);
        byte[]? s = scheme is null ? null : Encoding.Latin1.GetBytes(scheme);
        fixed (byte* mp = m, tp = t, ap = a, sp = s)
        {
            // A string given empty still gets a non-NULL pointer (fixed gives null for an empty array): "" is a value, null
            // is none - the library tells them apart.
            byte empty = 0;
            var request = new HttpRequest
            {
                Method = m is null ? null : m.Length == 0 ? &empty : mp,
                MethodLength = (uint)(m?.Length ?? 0),
                Target = t is null ? null : t.Length == 0 ? &empty : tp,
                TargetLength = (uint)(t?.Length ?? 0),
                Authority = a is null ? null : a.Length == 0 ? &empty : ap,
                AuthorityLength = (uint)(a?.Length ?? 0),
                Scheme = s is null ? null : s.Length == 0 ? &empty : sp,
                SchemeLength = (uint)(s?.Length ?? 0),
                Fields = native.Count == 0 ? null : native.Pointer,
                FieldCount = native.Count,
            };
            return Native.ExchangePush(pointer, &request);
        }
    }

    /// <summary>
    /// The native exchange, for a test that calls the C ABI itself (a NULL argument, say).
    /// </summary>
    /// <remarks>Valid only while the exchange is: inside the handler, or until a deferred
    /// exchange is answered. A test must not use it after that.</remarks>
    public nint Pointer => pointer;

    /// <summary>Copies one field record.</summary>
    /// <param name="f">The record.</param>
    /// <returns>The copy.</returns>
    private static ParsedField Copy(HttpField f) =>
        new(Encoding.Latin1.GetString(f.Name, (int)f.NameLength), Encoding.Latin1.GetString(f.Value, (int)f.ValueLength), f.Id, f.Flags);
}

/// <summary>
/// An HttpAsm server in this test process, on 127.0.0.1 and a port the kernel chooses, whose
/// handler is a managed delegate. The native workers call <see cref="OnRequest"/> directly.
/// </summary>
internal sealed unsafe class TestServer : IDisposable
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>Keeps this object reachable from the native context pointer.</summary>
    private GCHandle self;

    /// <summary>The native server.</summary>
    private nint server;

    /// <summary>The managed handler.</summary>
    private readonly Action<Exchange> handler;

    /// <summary>
    /// Whether this test run asks every server for io_uring: HTTPASM_TEST_IO=uring. A run is
    /// made once with each backend (tests/run-linux.sh, CI): epoll, the default, then io_uring,
    /// so every test proves both.
    /// </summary>
    public static bool UringRun => Environment.GetEnvironmentVariable("HTTPASM_TEST_IO") == "uring";

    /// <summary>
    /// Whether this machine is known to allow io_uring (HTTPASM_REQUIRE_URING=1: WSL, a Linux
    /// host, CI; not Docker, whose seccomp refuses it), so a server that asks for it and comes
    /// up on epoll is a failure, not a fallback.
    /// </summary>
    public static bool RequireUring => Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_URING") == "1";

    /// <summary>Creates and starts a server.</summary>
    /// <param name="handler">Called for each request, on a worker thread.</param>
    /// <param name="workers">Worker threads.</param>
    /// <param name="idleMs">The idle timeout (0: the default).</param>
    /// <param name="maxBody">The body limit (0: the default).</param>
    /// <param name="limits">The heads' limits.</param>
    /// <param name="flags">HTTPASM_SERVER_* (<see cref="ServerIo.AskUring"/> is added in an
    /// io_uring run: <see cref="UringRun"/>).</param>
    /// <param name="minDataRate">Octets a second a transfer keeps to outlive the idle timeout
    /// (0: the library's default, 240).</param>
    /// <param name="tls">HTTPS (M2 step 5): a TLS server configuration (<see cref="HttpsConfig"/>:
    /// it must outlive the server) for every connection; null: cleartext.</param>
    /// <param name="edit">(M4 step 6a) Changes the options last, before the create - the listening families and
    /// addresses (the default listens on 127.0.0.1 alone); null: none.</param>
    /// <param name="tlsSelect">(Phase G) An httpasm_tls_select_fn choosing each connection's configuration by its
    /// client's address (0: none; needs <paramref name="tls"/>).</param>
    /// <param name="tlsSelectContext">Its first argument.</param>
    /// <exception cref="InvalidOperationException">The server could not be created or started, or an io_uring run
    /// (<see cref="UringRun"/>) that requires io_uring (<see cref="RequireUring"/>) did not get it for every worker.</exception>
    public TestServer(Action<Exchange> handler, uint workers = 2, uint idleMs = 0, ulong maxBody = 0, H1Limits limits = default, ushort flags = 0,
        uint minDataRate = 0, HttpsConfig? tls = null, OptionsEdit? edit = null, nint tlsSelect = 0, nint tlsSelectContext = 0)
        : this(handler, 0, 0, workers, idleMs, maxBody, limits, flags, minDataRate, tls, tlsSelect, tlsSelectContext, edit)
    {
    }

    /// <summary>
    /// Creates and starts a server whose handler is native code itself (an httpasm_handler such as
    /// httpasm_proxy_handler), called by the workers with no managed step between: what a program does.
    /// </summary>
    /// <param name="nativeHandler">The httpasm_handler.</param>
    /// <param name="nativeContext">Its first argument.</param>
    /// <param name="workers">Worker threads.</param>
    /// <param name="tls">HTTPS: a TLS server configuration for every connection; null: cleartext.</param>
    /// <param name="tlsSelect">(Phase G) An httpasm_tls_select_fn (0: none; needs <paramref name="tls"/>).</param>
    /// <param name="tlsSelectContext">Its first argument.</param>
    /// <param name="edit">(M4 step 6a) Changes the options last, before the create (the listening families, an IPv6
    /// listener's address); null: none.</param>
    /// <exception cref="InvalidOperationException">As the managed handler's constructor.</exception>
    public TestServer(nint nativeHandler, nint nativeContext, uint workers = 2, HttpsConfig? tls = null, nint tlsSelect = 0,
        nint tlsSelectContext = 0, OptionsEdit? edit = null)
        : this(null, nativeHandler, nativeContext, workers, 0, 0, default, 0, 0, tls, tlsSelect, tlsSelectContext, edit)
    {
    }

    /// <summary>Creates and starts the server either constructor describes (phase G's native handler and TLS choice,
    /// merged with M4's options edit into M5's branch, 2026-12-12).</summary>
    /// <param name="handler">The managed handler, or null when <paramref name="nativeHandler"/> is given.</param>
    /// <param name="nativeHandler">A native httpasm_handler (0: the managed one through <see cref="OnRequest"/>).</param>
    /// <param name="nativeContext">The native handler's first argument.</param>
    /// <param name="workers">Worker threads.</param>
    /// <param name="idleMs">The idle timeout (0: the default).</param>
    /// <param name="maxBody">The body limit (0: the default).</param>
    /// <param name="limits">The heads' limits.</param>
    /// <param name="flags">HTTPASM_SERVER_* (io_uring added in an io_uring run).</param>
    /// <param name="minDataRate">The transfers' minimum rate (0: the default).</param>
    /// <param name="tls">The TLS configuration, or null.</param>
    /// <param name="tlsSelect">The httpasm_tls_select_fn, or 0.</param>
    /// <param name="tlsSelectContext">Its first argument.</param>
    /// <param name="edit">Changes the options last, before the create; null: none.</param>
    /// <exception cref="InvalidOperationException">The server could not be created or started, or an io_uring run
    /// that requires io_uring did not get it for every worker.</exception>
    private TestServer(Action<Exchange>? handler, nint nativeHandler, nint nativeContext, uint workers, uint idleMs, ulong maxBody,
        H1Limits limits, ushort flags, uint minDataRate, HttpsConfig? tls, nint tlsSelect, nint tlsSelectContext, OptionsEdit? edit)
    {
        Https = tls is not null;
        this.handler = handler ?? (_ => throw new InvalidOperationException("a native handler's server has no managed one"));
        self = GCHandle.Alloc(this);
        var options = new ServerOptions
        {
            Handler = nativeHandler != 0 ? nativeHandler : (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnRequest,
            Context = nativeHandler != 0 ? nativeContext : GCHandle.ToIntPtr(self),
            Workers = workers,
            IdleTimeoutMs = idleMs,
            MaxBody = maxBody,
            Address4 = Loopback,
            Limits = limits,
            Flags = (ushort)(flags | (UringRun ? ServerIo.AskUring : 0)),
            MinDataRate = minDataRate,
            Tls = tls?.Pointer ?? 0,
            TlsSelect = tlsSelect,
            TlsSelectContext = tlsSelectContext,
        };
        edit?.Invoke(ref options);
        overTcp = (options.Flags & ServerIo.Http3Only) == 0;
        int error = 0;
        server = Native.ServerCreate(&options, &error);
        if (server == 0)
        {
            self.Free();
            throw new InvalidOperationException($"httpasm_server_create: {error}");
        }

        int started = Native.ServerStart(server);
        if (started != 0)
        {
            Native.ServerDestroy(server);
            self.Free();
            throw new InvalidOperationException($"httpasm_server_start: {started}");
        }

        // An io_uring run must run on io_uring wherever it is known to be allowed: a server that
        // fell back silently would make the run prove epoll twice and io_uring never.
        uint io = Native.ServerIoUsed(server);
        if (UringRun && RequireUring && io != ServerIo.Uring)
        {
            Native.ServerDestroy(server);
            self.Free();
            throw new InvalidOperationException(
                $"HTTPASM_TEST_IO=uring and HTTPASM_REQUIRE_URING=1, but httpasm_server_io says {io} ({Platform.IoUringBudget()})");
        }

        Port = Native.ServerPort(server);
    }

    /// <summary>Changes a server's options before its create (<see cref="TestServer(Action{Exchange}, uint, uint, ulong,
    /// H1Limits, ushort, uint, HttpsConfig?, OptionsEdit?, nint, nint)"/>).</summary>
    /// <param name="options">The options, the harness's defaults already in them.</param>
    public delegate void OptionsEdit(ref ServerOptions options);

    /// <summary>The port the server listens on, or listened on last: a start behind a stop may have moved it (<see cref="Start"/>).</summary>
    /// <remarks>Ask for it anew behind every start. A number kept from before may be somebody else's.</remarks>
    public int Port { get; private set; }

    /// <summary>(M5's client, C5) <see cref="Port"/> kept for this server while it is stopped, or null.</summary>
    private HeldPort? held;

    /// <summary>Whether it listens over TCP: one of HTTP/3 alone has no TCP port to keep, and a socket of ours at its UDP port would send it elsewhere.</summary>
    private readonly bool overTcp;

    /// <summary>(M4 step 6a) The families its listeners serve now: <see cref="ServerIo.Ipv4"/> and
    /// <see cref="ServerIo.Ipv6"/> bits, 0 while stopped.</summary>
    public uint Listening => Native.ServerListening(server);

    /// <summary>The native server, for a test that calls the C ABI on it itself (an argument a
    /// handler-delivery server must refuse, say).</summary>
    /// <remarks>Valid until <see cref="Dispose"/>; a test must not use it after that.</remarks>
    public nint Pointer => server;

    /// <summary>What its workers use now: <see cref="ServerIo.Uring"/>, <see cref="ServerIo.Epoll"/>,
    /// <see cref="ServerIo.Mixed"/> (the kernel refused some workers' rings), or
    /// <see cref="ServerIo.None"/> while stopped.</summary>
    public uint Io => Native.ServerIoUsed(server);

    /// <summary>Whether every connection speaks TLS (the server was given a configuration).</summary>
    public bool Https { get; }

    /// <summary>The base address for HttpClient (https:// on an HTTPS server).</summary>
    public Uri Address => new($"{(Https ? "https" : "http")}://127.0.0.1:{Port}/");

    /// <summary>How many requests the handler threw on (answered 500 by the harness).</summary>
    public int HandlerFailures;

    /// <summary>
    /// Serializes the calls that change the server's life - <see cref="Start"/>, <see cref="Stop"/>, <see cref="Dispose"/>
    /// - so a test that fails while a stop it began on another thread still runs (<see cref="StopInBackground"/>,
    /// waiting out a grace) has its <c>using</c> wait for that stop instead of freeing the server under it: the stopping
    /// thread would then wait on freed memory, glibc would print "The futex facility returned an unexpected error code"
    /// and abort the whole test process, hiding every other result (CI run 47967025909). The library's contract is the
    /// same: no call on a server while httpasm_server_destroy runs. A stop that comes only after the disposal - one that
    /// had not begun yet - finds <see cref="server"/> 0 under the lock and refuses (<see cref="ObjectDisposedException"/>):
    /// it used to stop NULL (CI runs 47975165979 and 47996798084, and a local run: httpasm_server_stop's first read of
    /// its argument, a segmentation fault that killed the test process before its failure was printed).
    /// </summary>
    private readonly Lock life = new();

    /// <summary>Stops the server (the workers finish what is in flight) and frees it - after any stop still running on
    /// another thread (<see cref="life"/>).</summary>
    public void Dispose()
    {
        lock (life)
        {
            if (server != 0)
            {
                Native.ServerDestroy(server);
                server = 0;
                self.Free();
                held?.Dispose();
                held = null;
            }
        }
    }

    /// <summary>Stops the server without freeing it (in-flight exchanges finish first). Its TCP port stays out of the kernel's choices until it starts again or is disposed (<see cref="HeldPort"/>).</summary>
    /// <exception cref="ObjectDisposedException">The server was disposed first (<see cref="life"/>): nothing is stopped.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">Its port could not be kept: nothing is stopped.</exception>
    public void Stop()
    {
        lock (life)
        {
            ObjectDisposedException.ThrowIf(server == 0, this);
            held ??= overTcp ? new HeldPort(Port, Listening) : null;    // before its listeners close: there is no moment in which the port is anybody's
            Native.ServerStop(server);
        }
    }

    /// <summary>
    /// Begins <see cref="Stop"/> on a thread of its own and returns its task, for a test that watches the stop from its own
    /// thread (a grace waited out, an exchange finished during it). The stop begins at once whatever the thread pool's
    /// load: queued on the pool (<c>Task.Run</c>), it could wait seconds behind threads other tests block, so a test that
    /// counted on the server stopping - a newcomer refused within 400 ms, say - saw it still serving, failed, and disposed
    /// the server before the stop even began (CI runs 47975165979 and 47996798084: LetsAnExchangeInProgressFinishWhenStopping
    /// at 73 s into the suite, then the late stop on NULL; see <see cref="life"/>).
    /// </summary>
    /// <param name="ct">The test's cancellation: a stop not begun by then never begins (the disposal stops the server).</param>
    /// <returns>The stop's task (faulted with <see cref="ObjectDisposedException"/> if the server was disposed first).</returns>
    public Task StopInBackground(CancellationToken ct) =>
        Task.Factory.StartNew(Stop, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    /// <summary>Starts the server again after <see cref="Stop"/>: on the same port, or on another where somebody took that one by its number (over TCP, or its UDP side). <see cref="Port"/> says which.</summary>
    /// <returns>0, or -errno: -EINVAL when it runs already.</returns>
    /// <exception cref="ObjectDisposedException">The server was disposed first: nothing is started.</exception>
    public int Start()
    {
        lock (life)
        {
            ObjectDisposedException.ThrowIf(server == 0, this);
            int started = Native.ServerStart(server);
            if (started == 0)
            {
                Port = Native.ServerPort(server);                       // (a server made with port 0 goes elsewhere when its last port is taken: httpasm.h)
                held?.Dispose();                                        // its listeners are on the port again
                held = null;
            }

            return started;
        }
    }

    /// <summary>The native handler: finds this server and runs the managed one.</summary>
    /// <param name="context">The GCHandle.</param>
    /// <param name="exchange">The native exchange.</param>
    /// <remarks>An exception must never unwind into the worker's assembly: it is caught, and the
    /// request answered 500 here.</remarks>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnRequest(nint context, nint exchange)
    {
        var server = (TestServer)GCHandle.FromIntPtr(context).Target!;
        try
        {
            server.handler(new Exchange(exchange));
        }
        catch (Exception)
        {
            Interlocked.Increment(ref server.HandlerFailures);
            Native.ExchangeRespond(exchange, 500, null, 0, null, 0);
        }
    }
}
