using System.Buffers;
using System.IO.Pipelines;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Hosting.Server.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// One request on its way through the app: the features ASP.NET Core reads it and writes its answer
/// through, over the worker's memory, and the work item that runs it. Pooled: the dispatcher rents
/// one per request and takes it back once the answer is handed over.
/// </summary>
/// <typeparam name="TContext">Hosting's per-request context type, kept across requests (hosting
/// reuses its context through <see cref="IHostContextContainer{TContext}"/>, as with Kestrel).</typeparam>
/// <remarks>
/// <para>Ownership: the request's octets (method, target, fields, body) live in the worker's
/// connection memory and stay valid until the exchange is answered; this object answers only after
/// the app's task completed, so the app never sees them freed. An app that keeps HttpContext past
/// its request reads the next request's state, as on Kestrel (where that is equally an error).</para>
/// <para>The answer is whole for now (P1): the body is buffered here and copied once into the
/// worker's output by <c>httpasm_exchange_respond</c>. Streaming answers come with P2.</para>
/// </remarks>
internal sealed unsafe class RequestContext<TContext> : IFeatureCollection, IHttpRequestFeature, IHttpResponseFeature,
    IHttpResponseBodyFeature, IHttpRequestBodyDetectionFeature, IHttpBodyControlFeature, IHttpRequestLifetimeFeature,
    IEndpointFeature, IRouteValuesFeature, IHostContextContainer<TContext>, IThreadPoolWorkItem
    where TContext : notnull
{
    /// <summary>The fields the library writes itself (httpasm_exchange_respond adds Date, Content-Length or
    /// chunked, Connection); an app's copy of one is dropped, never passed on (the library would refuse it).</summary>
    private static readonly HashSet<string> s_libraryFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "TE", "Date",
    };

    /// <summary>The value of the Server field the server adds (Kestrel's AddServerHeader sends "Kestrel").</summary>
    private const string ServerName = "HttpAsm";

    /// <summary>The dispatcher this context belongs to: the app, the options, the pool.</summary>
    private readonly Dispatcher<TContext> _dispatcher;
    /// <summary>The exchange being served; 0 between requests.</summary>
    private nint _exchange;
    /// <summary>The exchange's request, in the worker's memory.</summary>
    private HttpAsmRequest* _request;
    /// <summary>Hosting's context for the current request, created over these features.</summary>
    private TContext? _application;
    /// <summary>Whether hosting's context exists for the current request (TContext may be a struct).</summary>
    private bool _hasApplication;
    /// <summary>The answer's body, buffered: rented from the shared pool, returned at reset.</summary>
    private byte[] _body = Array.Empty<byte>();
    /// <summary>Octets of <see cref="_body"/> written.</summary>
    private int _bodyLength;
    /// <summary>The body writer, made once.</summary>
    private readonly BodyWriter _writer;
    /// <summary>The body stream, made once.</summary>
    private readonly BodyStream _stream;
    /// <summary>The request's headers, read from the worker's fields on first use (null: not read yet), or
    /// the dictionary the app put in their place.</summary>
    private IHeaderDictionary? _requestHeaders;
    /// <summary>The answer's headers, cleared for each request.</summary>
    private readonly HeaderDictionary _responseHeaders = new();
    /// <summary>The request's body, as a stream over the worker's memory (null: not made yet).</summary>
    private Stream? _requestBody;
    /// <summary>Features set by the app or middleware that this object does not implement (null: none).</summary>
    private Dictionary<Type, object>? _extra;
    /// <summary>OnStarting callbacks, run last first when the answer starts.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onStarting = new();
    /// <summary>OnCompleted callbacks, run last first after the answer.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onCompleted = new();
    /// <summary>Bumped on every Set, so DefaultHttpContext's cached lookups notice a change.</summary>
    private int _revision;
    /// <summary>The route values, made once and cleared per request.</summary>
    private RouteValueDictionary? _routeValues;
    /// <summary>Resumes a request whose app task went asynchronous; cached so registering it allocates nothing.</summary>
    private readonly Action _finishLater;
    /// <summary>Goes on behind an OnCompleted callback that was not over when it returned; cached likewise.</summary>
    private readonly Action _completeLater;
    /// <summary>The app's task while it runs asynchronously, and after the answer an OnCompleted callback's.</summary>
    private Task? _pending;
    /// <summary>The next of <see cref="_onCompleted"/> to run, counted down (-1: none is left).</summary>
    private int _nextCompleted;
    /// <summary>What the app failed with, for hosting's end of the request, while the OnCompleted callbacks run (null: nothing).</summary>
    private Exception? _error;

    /// <summary>A context for one dispatcher's requests.</summary>
    /// <param name="dispatcher">The dispatcher that rents and returns it.</param>
    public RequestContext(Dispatcher<TContext> dispatcher)
    {
        _dispatcher = dispatcher;
        _writer = new BodyWriter(this);
        _stream = new BodyStream(this);
        _finishLater = FinishPending;
        _completeLater = CompletePending;
        // A new context starts as Reset leaves a returned one: the options' switch, not the default.
        AllowSynchronousIO = dispatcher.Options.AllowSynchronousIO;
    }

    // ---- the request's life ------------------------------------------------------------------

    /// <summary>
    /// Points this context at a new exchange: its request is read lazily from the worker's memory.
    /// Called on the worker, in the handler, before anything else.
    /// </summary>
    /// <param name="exchange">The exchange the handler was given.</param>
    public void Bind(nint exchange)
    {
        _exchange = exchange;
        _request = Native.ExchangeRequest(exchange);
        ReadRequestLine();
    }

    /// <summary>
    /// Inlined: runs the app on the worker, inside the handler. A request that completes without
    /// awaiting is answered here; one that awaits is deferred (we are still in the handler, the only
    /// place the library allows it) and finished from the thread its await resumes on.
    /// SinglethreadDecoupled runs requests the same way on its worker's taker thread, where the
    /// library deferred the exchange already (so nothing is deferred here: <see cref="InlineState.OnWorker"/>
    /// is false there).
    /// </summary>
    /// <remarks>
    /// The app runs inside <see cref="ExecutionContext.Run"/> with the worker's own clean context, so
    /// AsyncLocal values the app sets (Activity.Current, logging scopes, IHttpContextAccessor) do not
    /// stay on the worker thread for the next request; the thread pool does the same for its items.
    /// </remarks>
    public void RunInlined()
    {
        ExecutionContext? clean = InlineState.CleanContext;
        if (clean is null)
        {
            Start();
            return;
        }
        ExecutionContext.Run(clean, static state => ((RequestContext<TContext>)state!).Start(), this);
    }

    /// <summary>
    /// Runs the app from the calling thread and finishes the request: inline when the app completed
    /// synchronously, else once its task completes.
    /// </summary>
    private void Start()
    {
        Task processing = StartApplication();
        if (processing.IsCompleted)
        {
            Finish(processing);
            return;
        }
        // Inlined only: the answer leaves later, from another thread, so the library must know now.
        if (_dispatcher.Options.ExecutionModel == HttpAsmExecutionModel.Inlined && InlineState.OnWorker)
            Native.ExchangeDefer(_exchange);
        _pending = processing;
        processing.ConfigureAwait(false).GetAwaiter().UnsafeOnCompleted(_finishLater);
    }

    /// <summary>The thread pool's entry (SinglethreadDecoupled with
    /// <see cref="HttpAsmServerOptions.OffloadToThreadPool"/>): runs the request.</summary>
    void IThreadPoolWorkItem.Execute() => Start();

    /// <summary>Resumes a request whose app task completed asynchronously (the cached continuation).</summary>
    private void FinishPending()
    {
        Task processing = _pending!;
        _pending = null;
        Finish(processing);
    }

    /// <summary>
    /// Hosting's context over these features, then the app. An exception the app throws synchronously
    /// becomes a faulted task, as an async app's would.
    /// </summary>
    /// <returns>The app's task.</returns>
    private Task StartApplication()
    {
        try
        {
            _application = _dispatcher.Application.CreateContext(this);
            _hasApplication = true;
            return _dispatcher.Application.ProcessRequestAsync(_application);
        }
        catch (Exception e)
        {
            return Task.FromException(e);
        }
    }

    /// <summary>
    /// Ends the request, on whichever thread the app finished: the answer started (OnStarting), handed
    /// to the worker, the OnCompleted callbacks run, hosting's context disposed, this context returned.
    /// Never throws: a failure is logged and the client gets a 500 if nothing was answered yet. The last three
    /// may come later, from another thread: a callback that is not over yet is awaited (<see cref="Complete"/>).
    /// </summary>
    /// <param name="processing">The app's completed task.</param>
    private void Finish(Task processing)
    {
        Exception? error = processing.IsFaulted ? processing.Exception!.InnerException ?? processing.Exception : null;
        if (error is not null)
            _dispatcher.Logger.LogError(error, "An unhandled exception was thrown by the application.");
        try
        {
            if (error is not null && !HasStarted)
                ClearForError();
            StartIfNeeded();
        }
        catch (Exception e)
        {
            // An OnStarting callback failed: what it would have changed is unknown, so the client gets a 500.
            _dispatcher.Logger.LogError(e, "An OnStarting callback threw.");
            error ??= e;
            ClearForError();
        }
        _dispatcher.Answering();
        Respond();
        _error = error;
        _nextCompleted = _onCompleted.Count - 1;
        Complete();
    }

    /// <summary>
    /// Runs the OnCompleted callbacks, last registered first, and ends the request behind them. One that is not over when it
    /// returns is awaited, never waited for: this thread is the worker itself (Inlined) or its ring's only taker, and every
    /// connection of the worker's would wait with it. (Until 2026-12-27 they did, for as long as an app's callback took.) One that fails is
    /// logged, and the others run, as with Kestrel. Never throws.
    /// </summary>
    private void Complete()
    {
        while (_nextCompleted >= 0)
        {
            (Func<object, Task> callback, object state) = _onCompleted[_nextCompleted--];
            Task task;
            try
            {
                task = callback(state) ?? throw new InvalidOperationException("an OnCompleted callback returned null, not a task");
            }
            catch (Exception e)
            {
                task = Task.FromException(e);
            }
            if (!task.IsCompleted)
            {
                _pending = task;
                task.ConfigureAwait(false).GetAwaiter().UnsafeOnCompleted(_completeLater);
                return;
            }
            LogCompleted(task);
        }
        End();
    }

    /// <summary>Goes on behind a callback that was awaited (the cached continuation).</summary>
    private void CompletePending()
    {
        Task task = _pending!;
        _pending = null;
        LogCompleted(task);
        Complete();
    }

    /// <summary>Logs what an OnCompleted callback failed with, if it did: the answer has left, and nobody else hears of it.</summary>
    /// <param name="task">Its task, over.</param>
    private void LogCompleted(Task task)
    {
        if (!task.IsCompletedSuccessfully)
            _dispatcher.Logger.LogError(task.Exception?.InnerException ?? new TaskCanceledException(task), "An OnCompleted callback threw.");
    }

    /// <summary>The request's end, behind its answer and the callbacks: hosting's context disposed, this context returned to the pool -
    /// nothing may touch it after. Never throws.</summary>
    private void End()
    {
        Exception? error = _error;
        _error = null;
        try
        {
            if (_hasApplication)
                _dispatcher.Application.DisposeContext(_application!, error);
        }
        catch (Exception e)
        {
            _dispatcher.Logger.LogError(e, "Disposing hosting's context threw.");
        }
        _dispatcher.Release(this);
    }

    /// <summary>Prepares the context for the next request: everything of the last one dropped.</summary>
    /// <returns>True: the context can always be reused.</returns>
    internal bool Reset()
    {
        _exchange = 0;
        _request = null;
        _application = default;
        _hasApplication = false;
        if (_body.Length > 0)
        {
            ArrayPool<byte>.Shared.Return(_body);
            _body = Array.Empty<byte>();
        }
        _bodyLength = 0;
        _requestHeaders = null;
        _responseHeaders.IsReadOnly = false;
        _responseHeaders.Clear();
        _requestBody = null;
        if (_extra is { Count: > 0 })
        {
            _extra.Clear();
            _revision++;
        }
        _onStarting.Clear();
        _onCompleted.Clear();
        _routeValues?.Clear();
        Endpoint = null;
        StatusCode = 200;
        ReasonPhrase = null;
        HasStarted = false;
        AllowSynchronousIO = _dispatcher.Options.AllowSynchronousIO;
        RequestAborted = default;
        _pending = null;
        return true;
    }

    // ---- the answer ------------------------------------------------------------------------------

    /// <summary>An error before the answer started: 500, no headers, no body.</summary>
    private void ClearForError()
    {
        StatusCode = 500;
        ReasonPhrase = null;
        _responseHeaders.IsReadOnly = false;
        _responseHeaders.Clear();
        _bodyLength = 0;
    }

    /// <summary>
    /// Starts the answer once: its OnStarting callbacks, last registered first, then the headers frozen
    /// (as Kestrel makes them read-only once sent). Footgun, until answers can be streamed (P2): a callback that is not over
    /// when it returns is waited for here, on the worker's own thread where the app runs there, and every connection of
    /// the worker's waits with it.
    /// </summary>
    /// <exception cref="Exception">Whatever a callback throws.</exception>
    internal void StartIfNeeded()
    {
        if (HasStarted)
            return;
        for (int i = _onStarting.Count - 1; i >= 0; i--)
            _onStarting[i].Callback(_onStarting[i].State).GetAwaiter().GetResult();
        HasStarted = true;
        _responseHeaders.IsReadOnly = true;
    }

    /// <summary>
    /// Hands the whole answer to the worker: the status, the app's fields (those the library writes
    /// itself dropped, Server added), the buffered body. The field records and their octets are built
    /// on the stack when they fit, else in a pinned array; the library copies everything before it
    /// returns. A status or field the library refuses becomes a 500 with nothing else.
    /// </summary>
    private void Respond()
    {
        int count = 0, octets = 0;
        bool hasServer = false;
        foreach (KeyValuePair<string, StringValues> field in _responseHeaders)
        {
            if (s_libraryFields.Contains(field.Key))
                continue;
            hasServer |= string.Equals(field.Key, "Server", StringComparison.OrdinalIgnoreCase);
            foreach (string? value in field.Value)
            {
                count++;
                octets += field.Key.Length + (value?.Length ?? 0);
            }
        }
        bool addServer = _dispatcher.Options.AddServerHeader && !hasServer;
        if (addServer)
        {
            count++;
            octets += "Server".Length + ServerName.Length;
        }

        int size = count * sizeof(HttpAsmField) + octets;
        Span<byte> scratch = size <= 2048 ? stackalloc byte[2048] : new byte[size];
        fixed (byte* memory = scratch)
        fixed (byte* body = _body)
        {
            var fields = (HttpAsmField*)memory;
            byte* text = memory + count * sizeof(HttpAsmField);
            int n = 0;
            foreach (KeyValuePair<string, StringValues> field in _responseHeaders)
            {
                if (s_libraryFields.Contains(field.Key))
                    continue;
                foreach (string? value in field.Value)
                    text = Put(fields + n++, field.Key, value ?? string.Empty, text);
            }
            if (addServer)
                text = Put(fields + n++, "Server", ServerName, text);

            int status = StatusCode is >= 100 and <= 599 ? StatusCode : 500;
            int rc = Native.ExchangeRespond(_exchange, (ushort)status, fields, (uint)n, body, (nuint)_bodyLength);
            if (rc < 0 && rc != -22)
            {
                // A field or status the library refused (nothing was sent): the client gets a 500 instead.
                _dispatcher.Logger.LogError("The answer was refused by the library ({Code}); answering 500.", rc);
                Native.ExchangeRespond(_exchange, 500, null, 0, null, 0);
            }
        }

        // One field record and its octets: the name and value as Latin-1 (a header string holds one
        // octet per char), the record pointing at them. Returns the next free octet.
        static byte* Put(HttpAsmField* record, string name, string value, byte* text)
        {
            record->Name = text;
            record->NameLength = (uint)Encoding.Latin1.GetBytes(name, new Span<byte>(text, name.Length));
            text += name.Length;
            record->Value = text;
            record->ValueLength = (uint)Encoding.Latin1.GetBytes(value, new Span<byte>(text, value.Length));
            text += value.Length;
            record->Id = 0;
            record->Flags = 0;
            record->Reserved = 0;
            return text;
        }
    }

    /// <summary>
    /// Makes room in the body buffer for <paramref name="sizeHint"/> more octets (doubling, from the
    /// shared pool).
    /// </summary>
    /// <param name="sizeHint">The least the writer needs; 0 means any.</param>
    /// <returns>The free part of the buffer.</returns>
    internal Memory<byte> BodyMemory(int sizeHint)
    {
        int need = _bodyLength + Math.Max(sizeHint, 1);
        if (need > _body.Length)
        {
            byte[] larger = ArrayPool<byte>.Shared.Rent(Math.Max(need, Math.Max(_body.Length * 2, 4096)));
            _body.AsSpan(0, _bodyLength).CopyTo(larger);
            if (_body.Length > 0)
                ArrayPool<byte>.Shared.Return(_body);
            _body = larger;
        }
        return _body.AsMemory(_bodyLength);
    }

    /// <summary>Counts octets the app wrote into <see cref="BodyMemory"/>.</summary>
    /// <param name="count">How many.</param>
    internal void BodyAdvance(int count) => _bodyLength += count;

    // ---- the request line, read eagerly ------------------------------------------------------------

    /// <summary>
    /// Reads the method, target, version and scheme from the worker's request into the feature's
    /// strings (routing and hosting read them for every request).
    /// </summary>
    private void ReadRequestLine()
    {
        HttpAsmRequest* r = _request;
        Method = r->MethodId switch
        {
            1 => HttpMethods.Get,
            2 => HttpMethods.Head,
            3 => HttpMethods.Post,
            4 => HttpMethods.Put,
            5 => HttpMethods.Delete,
            6 => HttpMethods.Connect,
            7 => HttpMethods.Options,
            8 => HttpMethods.Trace,
            9 => HttpMethods.Patch,
            _ => Encoding.ASCII.GetString(r->Method, (int)r->MethodLength),
        };
        Protocol = r->Version switch { 20 => "HTTP/2", 10 => "HTTP/1.0", _ => "HTTP/1.1" };
        Scheme = Native.ExchangeTls(_exchange) != 0 ? "https" : "http";
        var target = new ReadOnlySpan<byte>(r->Target, (int)r->TargetLength);
        RawTarget = target.Length == 1 && target[0] == (byte)'/' ? "/" : Encoding.Latin1.GetString(target);
        RequestTarget.Split(target, r->TargetForm, out string path, out string query);
        Path = path;
        QueryString = query;
        PathBase = string.Empty;
    }

    // ---- IFeatureCollection ------------------------------------------------------------------------

    /// <inheritdoc/>
    public bool IsReadOnly => false;

    /// <inheritdoc/>
    public int Revision => _revision;

    /// <summary>
    /// The feature registered for <paramref name="key"/>: one the app or middleware set first (it
    /// replaces this object's own, as response compression replaces the body feature), then this
    /// object for the features it implements, else null. Setting null removes an added one.
    /// </summary>
    /// <param name="key">The feature's interface type.</param>
    public object? this[Type key]
    {
        get
        {
            if (_extra is not null && _extra.TryGetValue(key, out object? added))
                return added;
            return IsOwn(key) ? this : null;
        }
        set
        {
            _revision++;
            if (value is null)
                _extra?.Remove(key);
            else
                (_extra ??= new Dictionary<Type, object>())[key] = value;
        }
    }

    /// <summary>The features this object implements itself.</summary>
    private static readonly Type[] s_own =
    {
        typeof(IHttpRequestFeature), typeof(IHttpResponseFeature), typeof(IHttpResponseBodyFeature),
        typeof(IHttpRequestBodyDetectionFeature), typeof(IHttpBodyControlFeature), typeof(IHttpRequestLifetimeFeature),
        typeof(IEndpointFeature), typeof(IRouteValuesFeature), typeof(IHostContextContainer<TContext>),
    };

    /// <summary>Whether this object implements the feature <paramref name="key"/>.</summary>
    /// <param name="key">A feature's interface type.</param>
    /// <returns>True for the nine features of this class.</returns>
    private static bool IsOwn(Type key) => Array.IndexOf(s_own, key) >= 0;

    /// <inheritdoc/>
    public TFeature? Get<TFeature>() => (TFeature?)this[typeof(TFeature)];

    /// <inheritdoc/>
    public void Set<TFeature>(TFeature? instance) => this[typeof(TFeature)] = instance;

    /// <summary>Every feature present: the added ones, then this object's own that were not replaced.</summary>
    /// <returns>The features as (type, instance) pairs.</returns>
    public IEnumerator<KeyValuePair<Type, object>> GetEnumerator()
    {
        if (_extra is not null)
            foreach (KeyValuePair<Type, object> pair in _extra)
                yield return pair;
        foreach (Type own in s_own)
            if (_extra is null || !_extra.ContainsKey(own))
                yield return new KeyValuePair<Type, object>(own, this);
    }

    /// <inheritdoc/>
    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();

    // ---- IHttpRequestFeature -------------------------------------------------------------------------

    /// <inheritdoc/>
    public string Protocol { get; set; } = "HTTP/1.1";
    /// <inheritdoc/>
    public string Scheme { get; set; } = "http";
    /// <inheritdoc/>
    public string Method { get; set; } = HttpMethods.Get;
    /// <inheritdoc/>
    public string PathBase { get; set; } = string.Empty;
    /// <inheritdoc/>
    public string Path { get; set; } = "/";
    /// <inheritdoc/>
    public string QueryString { get; set; } = string.Empty;
    /// <inheritdoc/>
    public string RawTarget { get; set; } = "/";

    /// <summary>
    /// The request's headers, read from the worker's field records on first use: names as ASCII,
    /// values as Latin-1 (one char per octet, nothing lost).
    /// </summary>
    IHeaderDictionary IHttpRequestFeature.Headers
    {
        get => _requestHeaders ??= ReadHeaders();
        set => _requestHeaders = value;
    }

    /// <summary>Copies the worker's field records into a header dictionary.</summary>
    /// <returns>The request's headers.</returns>
    private HeaderDictionary ReadHeaders()
    {
        HttpAsmRequest* r = _request;
        var headers = new HeaderDictionary((int)r->FieldCount);
        for (uint i = 0; i < r->FieldCount; i++)
        {
            HttpAsmField* f = r->Fields + i;
            string name = Encoding.ASCII.GetString(f->Name, (int)f->NameLength);
            string value = Encoding.Latin1.GetString(f->Value, (int)f->ValueLength);
            headers.Append(name, value);
        }
        // HTTP/2 carries the host in :authority, which is no field: ASP.NET Core reads it as Host (as Kestrel maps it).
        if (r->Authority is not null && !headers.ContainsKey("Host"))
            headers["Host"] = Encoding.Latin1.GetString(r->Authority, (int)r->AuthorityLength);
        return headers;
    }

    /// <summary>
    /// The request's body: a read-only stream over the octets the worker read (valid until the
    /// answer, which comes only after the app finished), or an empty stream.
    /// </summary>
    Stream IHttpRequestFeature.Body
    {
        get
        {
            if (_requestBody is null)
            {
                nuint length;
                byte* body = Native.ExchangeBody(_exchange, &length);
                _requestBody = length == 0 ? Stream.Null : new UnmanagedMemoryStream(body, (long)length);
            }
            return _requestBody;
        }
        set => _requestBody = value;
    }

    // ---- IHttpRequestBodyDetectionFeature --------------------------------------------------------------

    /// <summary>
    /// Whether the request carries a body: Content-Length above zero, chunked framing, or octets the
    /// worker read (an HTTP/2 request may send DATA without Content-Length).
    /// </summary>
    public bool CanHaveBody
    {
        get
        {
            HttpAsmRequest* r = _request;
            if ((r->Flags & Native.RequestChunked) != 0)
                return true;
            if ((r->Flags & Native.RequestContentLength) != 0)
                return r->ContentLength > 0;
            nuint length;
            Native.ExchangeBody(_exchange, &length);
            return length > 0;
        }
    }

    // ---- IHttpBodyControlFeature, IHttpRequestLifetimeFeature --------------------------------------------

    /// <inheritdoc/>
    public bool AllowSynchronousIO { get; set; }

    /// <summary>The client's disconnect is not reported yet (P2): the token never fires.</summary>
    public CancellationToken RequestAborted { get; set; }

    /// <summary>Aborting needs the library's resets (P2); until then the app's request runs to its end.</summary>
    public void Abort() { }

    // ---- IHttpResponseFeature -----------------------------------------------------------------------------

    /// <inheritdoc/>
    public int StatusCode { get; set; } = 200;
    /// <inheritdoc/>
    public string? ReasonPhrase { get; set; }
    /// <inheritdoc/>
    IHeaderDictionary IHttpResponseFeature.Headers { get => _responseHeaders; set => throw new NotSupportedException("the answer's headers cannot be replaced"); }
    /// <inheritdoc/>
    Stream IHttpResponseFeature.Body { get => _stream; set => throw new NotSupportedException("replace IHttpResponseBodyFeature instead"); }
    /// <inheritdoc/>
    public bool HasStarted { get; private set; }

    /// <summary>Registers a callback run just before the answer starts (last registered, first run).</summary>
    /// <param name="callback">The callback.</param>
    /// <param name="state">Its argument.</param>
    /// <exception cref="InvalidOperationException">The answer has already started.</exception>
    public void OnStarting(Func<object, Task> callback, object state)
    {
        if (HasStarted)
            throw new InvalidOperationException("OnStarting cannot be set because the response has already started.");
        _onStarting.Add((callback, state));
    }

    /// <summary>Registers a callback run after the answer (last registered, first run).</summary>
    /// <param name="callback">The callback.</param>
    /// <param name="state">Its argument.</param>
    public void OnCompleted(Func<object, Task> callback, object state) => _onCompleted.Add((callback, state));

    // ---- IHttpResponseBodyFeature -----------------------------------------------------------------------

    /// <inheritdoc/>
    public Stream Stream => _stream;
    /// <inheritdoc/>
    public PipeWriter Writer => _writer;

    /// <summary>The whole answer is buffered until streaming comes (P2): nothing to turn off yet.</summary>
    public void DisableBuffering() { }

    /// <summary>Starts the answer (its OnStarting callbacks).</summary>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>A completed task, or a faulted one if a callback threw.</returns>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            StartIfNeeded();
            return Task.CompletedTask;
        }
        catch (Exception e)
        {
            return Task.FromException(e);
        }
    }

    /// <summary>Copies a file's octets into the answer (sendfile comes with P2).</summary>
    /// <param name="path">The file.</param>
    /// <param name="offset">Where to start.</param>
    /// <param name="count">How many octets, or null for the rest.</param>
    /// <param name="cancellationToken">Cancels the copy.</param>
    /// <returns>The copy.</returns>
    public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) =>
        SendFileFallback.SendFileAsync(_stream, path, offset, count, cancellationToken);

    /// <summary>Starts the answer if the app wrote nothing; the answer leaves when the app's task completes.</summary>
    /// <returns>A completed task, or a faulted one if a callback threw.</returns>
    public Task CompleteAsync() => StartAsync();

    // ---- IEndpointFeature, IRouteValuesFeature, IHostContextContainer --------------------------------------

    /// <inheritdoc/>
    public Endpoint? Endpoint { get; set; }

    /// <inheritdoc/>
    public RouteValueDictionary RouteValues
    {
        get => _routeValues ??= new RouteValueDictionary();
        set => _routeValues = value;
    }

    /// <inheritdoc/>
    public TContext? HostContext { get; set; }

    // ---- the body's writer and stream ---------------------------------------------------------------------

    /// <summary>
    /// The answer's body as a <see cref="PipeWriter"/> over the context's buffer: a flush starts the
    /// answer (OnStarting) and sends nothing until the app's task completes (the answer is whole).
    /// </summary>
    private sealed class BodyWriter(RequestContext<TContext> owner) : PipeWriter
    {
        /// <summary>Counts octets written into the memory handed out.</summary>
        /// <param name="bytes">How many.</param>
        public override void Advance(int bytes) => owner.BodyAdvance(bytes);

        /// <summary>Room for at least <paramref name="sizeHint"/> octets.</summary>
        /// <param name="sizeHint">The least needed; 0 means any.</param>
        /// <returns>Memory to write into.</returns>
        public override Memory<byte> GetMemory(int sizeHint = 0) => owner.BodyMemory(sizeHint);

        /// <summary>As <see cref="GetMemory"/>.</summary>
        /// <param name="sizeHint">The least needed.</param>
        /// <returns>Memory to write into.</returns>
        public override Span<byte> GetSpan(int sizeHint = 0) => owner.BodyMemory(sizeHint).Span;

        /// <summary>Starts the answer; the octets stay buffered.</summary>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed flush.</returns>
        /// <exception cref="Exception">Whatever an OnStarting callback throws.</exception>
        public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
        {
            owner.StartIfNeeded();
            return new ValueTask<FlushResult>(new FlushResult(isCanceled: false, isCompleted: false));
        }

        /// <summary>No flush ever waits, so there is none to cancel.</summary>
        public override void CancelPendingFlush() { }

        /// <summary>The app is done writing; the answer leaves with the app's task.</summary>
        /// <param name="exception">Unused.</param>
        public override void Complete(Exception? exception = null) { }

        /// <inheritdoc/>
        public override bool CanGetUnflushedBytes => true;

        /// <summary>Nothing is held back from a flush.</summary>
        public override long UnflushedBytes => 0;
    }

    /// <summary>
    /// The answer's body as a write-only <see cref="Stream"/> over the same buffer. A write starts the
    /// answer, as a Kestrel stream write does.
    /// </summary>
    private sealed class BodyStream(RequestContext<TContext> owner) : Stream
    {
        /// <inheritdoc/>
        public override bool CanRead => false;
        /// <inheritdoc/>
        public override bool CanSeek => false;
        /// <inheritdoc/>
        public override bool CanWrite => true;
        /// <summary>Not seekable.</summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Length => throw new NotSupportedException();
        /// <summary>Not seekable.</summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        /// <summary>Starts the answer (synchronously: refused unless AllowSynchronousIO).</summary>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
        public override void Flush()
        {
            RequireSynchronous();
            owner.StartIfNeeded();
        }

        /// <summary>Starts the answer.</summary>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed task, or a faulted one if a callback threw.</returns>
        public override Task FlushAsync(CancellationToken cancellationToken) => owner.StartAsync(cancellationToken);

        /// <summary>Appends octets (synchronously: refused unless AllowSynchronousIO).</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="offset">Where they start.</param>
        /// <param name="count">How many.</param>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
        public override void Write(byte[] buffer, int offset, int count)
        {
            RequireSynchronous();
            Append(buffer.AsSpan(offset, count));
        }

        /// <summary>Appends octets and starts the answer.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="offset">Where they start.</param>
        /// <param name="count">How many.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed task, or a faulted one if an OnStarting callback threw.</returns>
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            try
            {
                Append(buffer.AsSpan(offset, count));
                return Task.CompletedTask;
            }
            catch (Exception e)
            {
                return Task.FromException(e);
            }
        }

        /// <summary>Appends octets and starts the answer.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed task, or a faulted one if an OnStarting callback threw.</returns>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                Append(buffer.Span);
                return ValueTask.CompletedTask;
            }
            catch (Exception e)
            {
                return ValueTask.FromException(e);
            }
        }

        /// <summary>Copies octets into the body buffer and starts the answer.</summary>
        /// <param name="octets">The octets.</param>
        private void Append(ReadOnlySpan<byte> octets)
        {
            octets.CopyTo(owner.BodyMemory(octets.Length).Span);
            owner.BodyAdvance(octets.Length);
            owner.StartIfNeeded();
        }

        /// <summary>Refuses synchronous I/O unless the app allowed it, with Kestrel's message.</summary>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
        private void RequireSynchronous()
        {
            if (!owner.AllowSynchronousIO)
                throw new InvalidOperationException("Synchronous operations are disallowed. Call WriteAsync or set AllowSynchronousIO to true instead.");
        }

        /// <summary>Not readable.</summary>
        /// <param name="buffer">Unused.</param>
        /// <param name="offset">Unused.</param>
        /// <param name="count">Unused.</param>
        /// <returns>Never returns.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        /// <summary>Not seekable.</summary>
        /// <param name="offset">Unused.</param>
        /// <param name="origin">Unused.</param>
        /// <returns>Never returns.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <summary>Not seekable.</summary>
        /// <param name="value">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}

/// <summary>
/// Per-thread facts the inline models need: whether the calling thread is an assembly worker, and
/// the clean execution context each inline request runs in.
/// </summary>
internal static class InlineState
{
    /// <summary>True on an assembly worker's thread, set when the worker first enters .NET.</summary>
    [ThreadStatic]
    internal static bool OnWorker;

    /// <summary>
    /// The worker's execution context as it was before any app code ran on it (the default one):
    /// inline requests run inside it, so the AsyncLocal values they set do not reach the next request.
    /// </summary>
    [ThreadStatic]
    internal static ExecutionContext? CleanContext;

    /// <summary>
    /// Marks the calling thread as a worker the first time it enters .NET, capturing its clean context.
    /// </summary>
    internal static void EnterWorker()
    {
        if (OnWorker)
            return;
        OnWorker = true;
        CleanContext = ExecutionContext.Capture();
    }

    /// <summary>
    /// Readies a ring's taker thread (SinglethreadDecoupled) for its requests: they run inside its clean
    /// context, as on a worker, but it stays no worker (<see cref="OnWorker"/> false) - its exchanges
    /// were deferred by the library already, and nothing on it may call httpasm_exchange_defer.
    /// </summary>
    internal static void EnterTaker() => CleanContext = ExecutionContext.Capture();
}
