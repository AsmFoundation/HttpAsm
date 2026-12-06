using System.Diagnostics;
using System.IO.Pipelines;
using System.Text;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Abstractions;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;

namespace HttpAsm.Benchmarks.AspNetCore;

/// <summary>
/// What one measurement of <see cref="AloneServer"/> produced.
/// </summary>
/// <param name="Requests">How many requests the app answered in the measured time.</param>
/// <param name="CpuMicrosecondsPerRequest">The process's CPU time (every thread: the driver, the GC,
/// the JIT's background compiles) over the measured time, divided by <paramref name="Requests"/>.</param>
/// <param name="Sample">The first answer, as "status | content type | body", to show the app ran as
/// it does under Kestrel.</param>
internal readonly record struct AloneResult(long Requests, double CpuMicrosecondsPerRequest, string Sample);

/// <summary>
/// An <see cref="IServer"/> with no network, to measure an app's own cost: hosting starts it like any
/// server and hands it the app; <see cref="Run"/> then drives that app with one request built in
/// memory, answered, reset and answered again, on the calling thread. What it measures is
/// everything ASP.NET Core does for a request once a server has parsed it - hosting's context and
/// diagnostics, the middleware, routing, the endpoint, the answer's headers and body - and none of a
/// server's or the kernel's work. Kestrel's CPU per request minus this is Kestrel's share
/// (benchmarks/aspnetcore/README.md).
/// </summary>
/// <remarks>
/// Like Kestrel, it gives hosting a feature object it can reuse across requests
/// (<see cref="IHostContextContainer{TContext}"/>), so hosting's per-request context is not
/// allocated again each time; without it the floor would include allocations Kestrel avoids.
/// Unlike Kestrel, its header collections are plain <see cref="HeaderDictionary"/>s, not typed
/// ones, so if anything the floor is a little high and Kestrel's share a little low.
/// </remarks>
internal sealed class AloneServer : IServer
{
    /// <summary>Runs the captured app for a path and a time, once <see cref="StartAsync{TContext}"/> has run.</summary>
    private Func<string, TimeSpan, AloneResult>? _run;

    /// <inheritdoc/>
    public IFeatureCollection Features { get; } = new FeatureCollection();

    /// <summary>
    /// Keeps the app hosting hands over; nothing listens and nothing runs until <see cref="Run"/>.
    /// </summary>
    /// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
    /// <param name="application">The app, wrapped by hosting.</param>
    /// <param name="cancellationToken">Unused: starting cannot block.</param>
    /// <returns>A completed task.</returns>
    public Task StartAsync<TContext>(IHttpApplication<TContext> application, CancellationToken cancellationToken)
        where TContext : notnull
    {
        _run = (path, duration) => AloneDriver<TContext>.Run(application, path, duration);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Drives the app: a warm-up of three seconds (the JIT's tiers settle: the runner also sets
    /// DOTNET_TC_CallCountingDelayMs=0), then requests for <paramref name="path"/> for
    /// <paramref name="duration"/>, counting them and the process's CPU time.
    /// </summary>
    /// <param name="path">The request's path (with any query string), such as "/" or "/json".</param>
    /// <param name="duration">How long the measured part runs.</param>
    /// <returns>The requests answered, the CPU per request, and the first answer.</returns>
    /// <exception cref="InvalidOperationException">The host has not started the server yet.</exception>
    public AloneResult Run(string path, TimeSpan duration) =>
        (_run ?? throw new InvalidOperationException("AloneServer.Run before the host started it"))(path, duration);

    /// <summary>Nothing to stop: no request runs outside <see cref="Run"/>.</summary>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>A completed task.</returns>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Nothing to release.</summary>
    public void Dispose() { }
}

/// <summary>
/// The loop that answers requests for <see cref="AloneServer"/>: hosting's three calls per request
/// (create the context, process, dispose), as a server makes them.
/// </summary>
/// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
internal static class AloneDriver<TContext> where TContext : notnull
{
    /// <summary>Requests between two checks of the clock.</summary>
    private const int Batch = 1000;

    /// <summary>
    /// Warms up, then measures (see <see cref="AloneServer.Run"/>).
    /// </summary>
    /// <param name="application">The app.</param>
    /// <param name="path">The request's path and query.</param>
    /// <param name="duration">The measured time.</param>
    /// <returns>The measurement.</returns>
    public static AloneResult Run(IHttpApplication<TContext> application, string path, TimeSpan duration)
    {
        var features = new AloneFeatures<TContext>(path);
        // The first request alone, to record what the app answered.
        Answer(application, features);
        string sample = features.Sample();
        RunFor(application, features, TimeSpan.FromSeconds(3));
        using var process = Process.GetCurrentProcess();
        TimeSpan before = process.TotalProcessorTime;
        long requests = RunFor(application, features, duration);
        process.Refresh();
        TimeSpan after = process.TotalProcessorTime;
        return new AloneResult(requests, (after - before).TotalMicroseconds / requests, sample);
    }

    /// <summary>
    /// Answers requests until <paramref name="duration"/> has passed, checking the clock every
    /// <see cref="Batch"/> requests.
    /// </summary>
    /// <param name="application">The app.</param>
    /// <param name="features">The request, reset before each answer.</param>
    /// <param name="duration">How long to run.</param>
    /// <returns>How many requests were answered.</returns>
    private static long RunFor(IHttpApplication<TContext> application, AloneFeatures<TContext> features, TimeSpan duration)
    {
        long requests = 0;
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < duration)
        {
            for (int i = 0; i < Batch; i++)
                Answer(application, features);
            requests += Batch;
        }
        return requests;
    }

    /// <summary>
    /// One request, as a server answers it: hosting's context created over the features, the app
    /// run, the answer completed (its OnStarting and OnCompleted callbacks), the context disposed.
    /// </summary>
    /// <param name="application">The app.</param>
    /// <param name="features">The request; reset first.</param>
    /// <exception cref="Exception">Whatever the app throws: a measurement of a failing app is void.</exception>
    private static void Answer(IHttpApplication<TContext> application, AloneFeatures<TContext> features)
    {
        features.Reset();
        TContext context = application.CreateContext(features);
        Task processing = application.ProcessRequestAsync(context);
        // Both apps answer synchronously; waiting covers an app that does not (and costs nothing here).
        if (!processing.IsCompletedSuccessfully)
            processing.GetAwaiter().GetResult();
        features.CompleteAsync().GetAwaiter().GetResult();
        features.RunOnCompleted();
        application.DisposeContext(context, null);
    }
}

/// <summary>
/// One request and its answer, as the features a server gives ASP.NET Core: the request line and
/// headers, the answer's status, headers and body (written into a reused buffer and dropped), the
/// endpoint and route values routing sets, and the slot hosting keeps its reusable context in. The
/// object is its own feature collection, as Kestrel's connection objects are, so a lookup is a type
/// comparison rather than a dictionary search.
/// </summary>
/// <typeparam name="TContext">Hosting's per-request context type, kept across requests.</typeparam>
internal sealed class AloneFeatures<TContext> : IFeatureCollection, IHttpRequestFeature, IHttpResponseFeature,
    IHttpResponseBodyFeature, IHttpRequestBodyDetectionFeature, IEndpointFeature, IRouteValuesFeature,
    IHostContextContainer<TContext>, IAnswerStart
    where TContext : notnull
{
    /// <summary>The answer's body octets of the current request (the buffer is reused).</summary>
    private readonly SinkWriter _writer;
    /// <summary>The same sink as a <see cref="System.IO.Stream"/>, for apps that write to Response.Body.</summary>
    private readonly SinkStream _stream;
    /// <summary>Features set by the app or middleware that this object does not implement (null: none).</summary>
    private Dictionary<Type, object>? _extra;
    /// <summary>OnStarting callbacks of the current request, run in reverse order when the answer starts.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onStarting = new();
    /// <summary>OnCompleted callbacks of the current request, run in reverse order after it.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onCompleted = new();
    /// <summary>Bumped on every Set, so cached lookups (DefaultHttpContext's) notice a change.</summary>
    private int _revision;

    /// <summary>
    /// A GET for <paramref name="pathAndQuery"/> with Host: localhost, over HTTP/1.1.
    /// </summary>
    /// <param name="pathAndQuery">The target: a path, optionally with "?query".</param>
    public AloneFeatures(string pathAndQuery)
    {
        int q = pathAndQuery.IndexOf('?');
        Path = q < 0 ? pathAndQuery : pathAndQuery[..q];
        QueryString = q < 0 ? string.Empty : pathAndQuery[q..];
        RawTarget = pathAndQuery;
        RequestHeaders = new HeaderDictionary { ["Host"] = "localhost" };
        _writer = new SinkWriter(this);
        _stream = new SinkStream(_writer);
    }

    // ---- per request -------------------------------------------------------------------------

    /// <summary>
    /// Prepares the next request: the answer back to 200 with no headers, nothing started, no
    /// callbacks, no endpoint, and no feature added by the previous request.
    /// </summary>
    public void Reset()
    {
        StatusCode = 200;
        ReasonPhrase = null;
        ResponseHeaders.Clear();
        HasStarted = false;
        _onStarting.Clear();
        _onCompleted.Clear();
        Endpoint = null;
        _routeValues?.Clear();
        if (_extra is { Count: > 0 })
        {
            _extra.Clear();
            _revision++;
        }
        _writer.Reset();
    }

    /// <summary>
    /// The current answer, for the report: "status | content type | body" (the body as ASCII, as far
    /// as the buffer holds it).
    /// </summary>
    /// <returns>The description.</returns>
    public string Sample() =>
        $"{StatusCode} | {ResponseHeaders.ContentType} | {Encoding.ASCII.GetString(_writer.WrittenSpan)}";

    /// <summary>
    /// Runs the OnCompleted callbacks of the current request, last registered first.
    /// </summary>
    /// <exception cref="Exception">Whatever a callback throws.</exception>
    public void RunOnCompleted()
    {
        for (int i = _onCompleted.Count - 1; i >= 0; i--)
            _onCompleted[i].Callback(_onCompleted[i].State).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Starts the answer once: runs the OnStarting callbacks, last registered first, then marks the
    /// headers as sent (they go nowhere: a server would write them now).
    /// </summary>
    /// <exception cref="Exception">Whatever a callback throws.</exception>
    public void StartIfNeeded()
    {
        if (HasStarted)
            return;
        for (int i = _onStarting.Count - 1; i >= 0; i--)
            _onStarting[i].Callback(_onStarting[i].State).GetAwaiter().GetResult();
        HasStarted = true;
    }

    // ---- IFeatureCollection --------------------------------------------------------------------

    /// <inheritdoc/>
    public bool IsReadOnly => false;

    /// <inheritdoc/>
    public int Revision => _revision;

    /// <summary>
    /// The feature registered for <paramref name="key"/>: one set by the app or middleware first (it
    /// replaces this object's own, as a response-compression middleware replaces the body feature),
    /// then this object for the features it implements, else null. Setting null removes an added one.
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

    /// <summary>
    /// Whether this object implements the feature <paramref name="key"/> itself.
    /// </summary>
    /// <param name="key">A feature's interface type.</param>
    /// <returns>True for the eight features of this class.</returns>
    private static bool IsOwn(Type key) =>
        key == typeof(IHttpRequestFeature) || key == typeof(IHttpResponseFeature) || key == typeof(IHttpResponseBodyFeature)
        || key == typeof(IHttpRequestBodyDetectionFeature) || key == typeof(IEndpointFeature) || key == typeof(IRouteValuesFeature)
        || key == typeof(IHostContextContainer<TContext>);

    /// <inheritdoc/>
    public TFeature? Get<TFeature>() => (TFeature?)this[typeof(TFeature)];

    /// <inheritdoc/>
    public void Set<TFeature>(TFeature? instance) => this[typeof(TFeature)] = instance;

    /// <summary>
    /// Every feature present: the added ones, then this object's own that were not replaced.
    /// </summary>
    /// <returns>The features as (type, instance) pairs.</returns>
    public IEnumerator<KeyValuePair<Type, object>> GetEnumerator()
    {
        if (_extra is not null)
            foreach (var pair in _extra)
                yield return pair;
        foreach (Type own in new[] { typeof(IHttpRequestFeature), typeof(IHttpResponseFeature), typeof(IHttpResponseBodyFeature),
                                     typeof(IHttpRequestBodyDetectionFeature), typeof(IEndpointFeature), typeof(IRouteValuesFeature),
                                     typeof(IHostContextContainer<TContext>) })
            if (_extra is null || !_extra.ContainsKey(own))
                yield return new KeyValuePair<Type, object>(own, this);
    }

    /// <inheritdoc/>
    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();

    // ---- IHttpRequestFeature -------------------------------------------------------------------

    /// <inheritdoc/>
    public string Protocol { get; set; } = "HTTP/1.1";
    /// <inheritdoc/>
    public string Scheme { get; set; } = "http";
    /// <inheritdoc/>
    public string Method { get; set; } = "GET";
    /// <inheritdoc/>
    public string PathBase { get; set; } = string.Empty;
    /// <inheritdoc/>
    public string Path { get; set; }
    /// <inheritdoc/>
    public string QueryString { get; set; }
    /// <inheritdoc/>
    public string RawTarget { get; set; }
    /// <summary>The request's headers (Host only); never cleared, since every request is the same.</summary>
    private IHeaderDictionary RequestHeaders { get; set; }
    /// <inheritdoc/>
    IHeaderDictionary IHttpRequestFeature.Headers { get => RequestHeaders; set => RequestHeaders = value; }
    /// <summary>The request's body: none (a GET), unless the app replaces it.</summary>
    private Stream _requestBody = Stream.Null;
    /// <inheritdoc/>
    Stream IHttpRequestFeature.Body { get => _requestBody; set => _requestBody = value; }

    // ---- IHttpRequestBodyDetectionFeature --------------------------------------------------------

    /// <summary>A GET without Content-Length or Transfer-Encoding has no body.</summary>
    public bool CanHaveBody => false;

    // ---- IHttpResponseFeature --------------------------------------------------------------------

    /// <inheritdoc/>
    public int StatusCode { get; set; } = 200;
    /// <inheritdoc/>
    public string? ReasonPhrase { get; set; }
    /// <summary>The answer's headers, cleared for each request.</summary>
    private IHeaderDictionary ResponseHeaders { get; set; } = new HeaderDictionary();
    /// <inheritdoc/>
    IHeaderDictionary IHttpResponseFeature.Headers { get => ResponseHeaders; set => ResponseHeaders = value; }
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
            throw new InvalidOperationException("OnStarting after the answer started");
        _onStarting.Add((callback, state));
    }

    /// <summary>Registers a callback run after the request (last registered, first run).</summary>
    /// <param name="callback">The callback.</param>
    /// <param name="state">Its argument.</param>
    public void OnCompleted(Func<object, Task> callback, object state) => _onCompleted.Add((callback, state));

    // ---- IHttpResponseBodyFeature ----------------------------------------------------------------

    /// <inheritdoc/>
    public Stream Stream => _stream;
    /// <inheritdoc/>
    public PipeWriter Writer => _writer;

    /// <summary>Nothing is buffered beyond the reused buffer, so there is nothing to disable.</summary>
    public void DisableBuffering() { }

    /// <summary>Starts the answer (its OnStarting callbacks).</summary>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>A completed task.</returns>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        StartIfNeeded();
        return Task.CompletedTask;
    }

    /// <summary>Files are not part of these measurements.</summary>
    /// <param name="path">Unused.</param>
    /// <param name="offset">Unused.</param>
    /// <param name="count">Unused.</param>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>Never returns.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("the measurement apps send no files");

    /// <summary>Ends the answer: starts it if the app wrote nothing.</summary>
    /// <returns>A completed task.</returns>
    public Task CompleteAsync()
    {
        StartIfNeeded();
        return Task.CompletedTask;
    }

    // ---- IEndpointFeature, IRouteValuesFeature, IHostContextContainer ---------------------------

    /// <inheritdoc/>
    public Endpoint? Endpoint { get; set; }

    /// <summary>The route values, made once and cleared for each request.</summary>
    private RouteValueDictionary? _routeValues;

    /// <inheritdoc/>
    public RouteValueDictionary RouteValues
    {
        get => _routeValues ??= new RouteValueDictionary();
        set => _routeValues = value;
    }

    /// <inheritdoc/>
    public TContext? HostContext { get; set; }
}

/// <summary>
/// The answer's body as a <see cref="PipeWriter"/>: octets go into one reused buffer and are dropped
/// at the next request, so writing costs what copying into a server's output buffer would, no more.
/// </summary>
internal sealed class SinkWriter : PipeWriter
{
    /// <summary>The reused buffer: large enough for both apps' answers.</summary>
    private readonly byte[] _buffer = new byte[16 * 1024];
    /// <summary>The request whose answer this is, to start it at the first flush.</summary>
    private readonly IAnswerStart _owner;
    /// <summary>Octets written into <see cref="_buffer"/> since the last reset.</summary>
    private int _written;

    /// <summary>A writer for one request object's answers.</summary>
    /// <param name="owner">The request: its answer starts at the first flush.</param>
    public SinkWriter(IAnswerStart owner) => _owner = owner;

    /// <summary>The octets written since the last reset, as far as the buffer holds them.</summary>
    public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, Math.Min(_written, _buffer.Length));

    /// <summary>Forgets the previous answer's octets.</summary>
    public void Reset() => _written = 0;

    /// <summary>Counts octets the app wrote into the memory it was given.</summary>
    /// <param name="bytes">How many.</param>
    public override void Advance(int bytes) => _written += bytes;

    /// <summary>The rest of the reused buffer, or a fresh array for a write larger than it.</summary>
    /// <param name="sizeHint">The least the caller needs.</param>
    /// <returns>Memory to write into.</returns>
    public override Memory<byte> GetMemory(int sizeHint = 0)
    {
        int free = _buffer.Length - Math.Min(_written, _buffer.Length);
        // An answer larger than the buffer wraps to its start: the octets are dropped anyway.
        if (free < Math.Max(sizeHint, 1))
            return sizeHint > _buffer.Length ? new byte[sizeHint] : _buffer;
        return _buffer.AsMemory(_buffer.Length - free);
    }

    /// <summary>As <see cref="GetMemory"/>.</summary>
    /// <param name="sizeHint">The least the caller needs.</param>
    /// <returns>Memory to write into.</returns>
    public override Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;

    /// <summary>Starts the answer (a server sends the headers at the first flush).</summary>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>A completed, not cancelled, not completed flush.</returns>
    public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
    {
        _owner.StartIfNeeded();
        return new ValueTask<FlushResult>(new FlushResult(isCanceled: false, isCompleted: false));
    }

    /// <summary>No flush ever waits, so there is none to cancel.</summary>
    public override void CancelPendingFlush() { }

    /// <summary>The app finished writing; the request object ends the answer.</summary>
    /// <param name="exception">Unused.</param>
    public override void Complete(Exception? exception = null) { }

    /// <inheritdoc/>
    public override bool CanGetUnflushedBytes => true;

    /// <summary>Nothing is ever held back from a flush.</summary>
    public override long UnflushedBytes => 0;
}

/// <summary>
/// The answer's body as a write-only <see cref="Stream"/> over the same sink, for apps that write to
/// Response.Body (the raw app does).
/// </summary>
internal sealed class SinkStream : Stream
{
    /// <summary>Where the octets go.</summary>
    private readonly SinkWriter _writer;

    /// <summary>A stream over a request's sink.</summary>
    /// <param name="writer">The sink.</param>
    public SinkStream(SinkWriter writer) => _writer = writer;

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

    /// <summary>Starts the answer, as a flush of the pipe does.</summary>
    public override void Flush() => _writer.FlushAsync().GetAwaiter().GetResult();

    /// <summary>Copies the octets into the sink, then flushes (starting the answer).</summary>
    /// <param name="buffer">The octets.</param>
    /// <param name="offset">Where they start.</param>
    /// <param name="count">How many.</param>
    public override void Write(byte[] buffer, int offset, int count)
    {
        buffer.AsSpan(offset, count).CopyTo(_writer.GetSpan(count));
        _writer.Advance(count);
        Flush();
    }

    /// <summary>As <see cref="Write(byte[], int, int)"/>, completed at once.</summary>
    /// <param name="buffer">The octets.</param>
    /// <param name="offset">Where they start.</param>
    /// <param name="count">How many.</param>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>A completed task.</returns>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        Write(buffer, offset, count);
        return Task.CompletedTask;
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

/// <summary>What a sink needs from its request: to start the answer at the first flush.</summary>
internal interface IAnswerStart
{
    /// <summary>Starts the answer if it has not started (runs its OnStarting callbacks).</summary>
    void StartIfNeeded();
}
