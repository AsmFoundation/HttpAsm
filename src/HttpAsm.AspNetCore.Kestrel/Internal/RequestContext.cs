using System.Buffers;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Runtime.CompilerServices;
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
/// <para>Ownership: the request's octets live in the worker's connection memory and stay valid until the exchange is
/// answered. The request line, the headers and the client's address are copied before the app runs, for they are asked for behind the answer
/// too (an OnCompleted callback, hosting's log of the finished request). The body is not: its stream reads the worker's memory,
/// and is closed as the answer leaves. Footgun: an app that keeps HttpContext past its request reads the next request's
/// state. That is an error on Kestrel too, but there the next request is the same connection's, for its contexts are the
/// connection's; here it may be anyone's.</para>
/// <para>The answer is whole for now (P1): the body is buffered here and copied once into the
/// worker's output by <c>httpasm_exchange_respond</c>. Streaming answers come with P2.</para>
/// </remarks>
internal sealed unsafe class RequestContext<TContext> : IFeatureCollection, IHttpRequestFeature, IHttpResponseFeature,
    IHttpResponseBodyFeature, IHttpRequestBodyDetectionFeature, IHttpBodyControlFeature, IHttpRequestLifetimeFeature,
    IHttpConnectionFeature, IEndpointFeature, IRouteValuesFeature, IHostContextContainer<TContext>, IThreadPoolWorkItem
    where TContext : notnull
{
    /// <summary>The longest target that is remembered for the next request.</summary>
    private const int KeptTarget = 256;

    /// <summary>The most octets of an answer's body whose buffer stays with a thread's own context for its next request: most
    /// answers fit, and renting one for each took longer than to write it.</summary>
    private const int KeptBody = 4096;

    /// <summary>The dispatcher this context belongs to: the app, the options, the pool.</summary>
    private readonly Dispatcher<TContext> _dispatcher;
    /// <summary>The exchange being served; 0 between requests.</summary>
    private nint _exchange;
    /// <summary>The lane that the request began on, which counts it.</summary>
    private Lane _lane = null!;
    /// <summary>Hosting's context for the current request, created over these features.</summary>
    private TContext? _application;
    /// <summary>Whether hosting's context exists for the current request (TContext may be a struct).</summary>
    private bool _hasApplication;
    /// <summary>The answer's body, buffered: rented from the shared pool, returned at reset unless it stays for the next
    /// request (<see cref="KeptBody"/>).</summary>
    private byte[] _body = Array.Empty<byte>();
    /// <summary>Octets of <see cref="_body"/> written.</summary>
    private int _bodyLength;
    /// <summary>How many octets behind those the app was given to write into: the most that it may count as written
    /// (<see cref="BodyAdvance"/>). More would send what lies behind the buffer in this process' memory.</summary>
    private int _given;
    /// <summary>Whether the app has memory of <see cref="_body"/>'s that it has not counted yet. One that ends so may still write
    /// there, so the buffer is nobody's from then on (<see cref="Reset"/>).</summary>
    private bool _lent;
    /// <summary>Whether the client asked with HEAD, whatever the app makes of <see cref="Method"/>: the answer has no content, and
    /// says how long GET's would be.</summary>
    private bool _head;
    /// <summary>Whether the request came over HTTP/2, whatever the app makes of <see cref="Protocol"/>.</summary>
    private bool _multiplexed;
    /// <summary>Whether something may be written: from <see cref="Bind"/> until the answer leaves. What an app writes behind that,
    /// from a task that nobody awaited, would stand at the front of the next request's answer.</summary>
    private bool _writable;
    /// <summary>Held over every change of the answer's buffer and of what is counted of it, and as writing ends (<see cref="Close"/>): a write that another
    /// thread is in the middle of is over before the answer is read, and none begins behind that. Footgun: never call the app's own code
    /// under it, an OnStarting callback's say, for that may wait for a thread that writes.</summary>
    private readonly Lock _writing = new();
    /// <summary>Whether the app said that its answer is whole (<see cref="CompleteAsync"/>): nothing may follow, and what fails
    /// behind it spoils it no more.</summary>
    private bool _completed;
    /// <summary>What an OnStarting callback failed with (null: nothing). The answer is an error then, even where the app went on as if
    /// nothing had been.</summary>
    private Exception? _failure;
    /// <summary>The body writer, made once.</summary>
    private readonly BodyWriter _writer;
    /// <summary>The body stream, made once.</summary>
    private readonly BodyStream _stream;
    /// <summary>The request's headers.</summary>
    private readonly RequestHeaders _requestHeaders = new();
    /// <summary>The dictionary that the app put in their place (null: none).</summary>
    private IHeaderDictionary? _replacedHeaders;
    /// <summary>The answer's headers, cleared for each request.</summary>
    private readonly ResponseHeaders _responseHeaders = new();
    /// <summary>The same as the library takes them, the last answer's until the next one's differ.</summary>
    private readonly AnswerFields _fields;
    /// <summary>The request's body as the app reads it: <see cref="_received"/>, or what the app put in its place (null: not
    /// asked for yet).</summary>
    private Stream? _requestBody;
    /// <summary>The stream over the worker's memory, which is ended before that memory is another request's, whatever the app
    /// wrapped around it. Made with the request where there is content, and not as the app first asks: so there is no
    /// moment at which one could be made over memory that is just being given back. Null: no content, and nobody asked.</summary>
    private RequestBody? _received;
    /// <summary>Features set by the app or middleware that this object does not implement (null: none).</summary>
    private Dictionary<Type, object>? _extra;
    /// <summary>The answer's status.</summary>
    private int _statusCode = 200;
    /// <summary>The answer's reason phrase (null: the status' own).</summary>
    private string? _reasonPhrase;
    /// <summary>OnStarting callbacks, run last first when the answer starts, each taken off before it runs.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onStarting = new();
    /// <summary>OnCompleted callbacks, run last first after the answer, each taken off before it runs.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onCompleted = new();
    /// <summary>Bumped on every Set, so DefaultHttpContext's cached lookups notice a change.</summary>
    private int _revision;
    /// <summary>The route values, made once and cleared per request.</summary>
    private RouteValueDictionary? _routeValues;
    /// <summary>The client's end of the request's connection, as the kernel said it.</summary>
    private HttpAsmAddress _peer;
    /// <summary>The client's address: <see cref="_peer"/>'s, once the app has asked for it, or what the app put in its place.</summary>
    private IPAddress? _remoteIpAddress;
    /// <summary>Whether the app put one there, null among them: <see cref="_peer"/> is not asked then.</summary>
    private bool _remoteIsSet;
    /// <summary>The connection's id, once the app has asked for it or set it.</summary>
    private string? _connectionId;
    /// <summary>The target that <see cref="_lastPath"/> and <see cref="_lastQuery"/> were made of, as it came. A server is asked
    /// for few targets again and again, so the three strings mostly serve the next request as well.</summary>
    private string _lastTarget = "/";
    /// <summary>The path of <see cref="_lastTarget"/>, decoded.</summary>
    private string _lastPath = "/";
    /// <summary>The query of <see cref="_lastTarget"/>, raw.</summary>
    private string _lastQuery = string.Empty;
    /// <summary>The form of <see cref="_lastTarget"/> (HTTPASM_TARGET_*).</summary>
    private byte _lastForm = RequestTarget.Origin;
    /// <summary>Resumes a request whose app task went asynchronous; cached so registering it allocates nothing.</summary>
    private readonly Action _finishLater;
    /// <summary>Goes on behind an OnCompleted callback that was not over when it returned; cached likewise.</summary>
    private readonly Action _completeLater;
    /// <summary>The app's task while it runs asynchronously, and after the answer an OnCompleted callback's.</summary>
    private Task? _pending;
    /// <summary>The flow that the request goes on in behind <see cref="_pending"/> (<see cref="Await"/>). Null: nothing is awaited, or the app lets nothing flow.</summary>
    private ExecutionContext? _flow;
    /// <summary>The request's flow as it was before its OnCompleted callbacks, for hosting's end of the request behind them (null: there were none, or the app lets nothing flow).</summary>
    private ExecutionContext? _flowBefore;
    /// <summary>What the app failed with, for hosting's end of the request, while the OnCompleted callbacks run (null: nothing).</summary>
    private Exception? _error;

    /// <summary>A context for one dispatcher's requests.</summary>
    /// <param name="dispatcher">The dispatcher that rents and returns it.</param>
    public RequestContext(Dispatcher<TContext> dispatcher)
    {
        _dispatcher = dispatcher;
        _fields = new AnswerFields(dispatcher.Options.AddServerHeader);
        _writer = new BodyWriter(this);
        _stream = new BodyStream(this);
        _finishLater = () => Resume(_dispatcher.Finishes);
        _completeLater = () => Resume(_dispatcher.Completes);
        // A new context starts as Reset leaves a returned one: the options' switch, not the default, and at rest.
        AllowSynchronousIO = dispatcher.Options.AllowSynchronousIO;
        Rest();
    }

    // ---- the request's life ------------------------------------------------------------------

    /// <summary>
    /// Points this context at a new exchange, and takes from the worker's memory what may be asked for behind the answer:
    /// the request line, the headers and who the client is. Called on the lane's thread, before anything else.
    /// </summary>
    /// <param name="exchange">The exchange the handler was given, or that the ring held.</param>
    /// <param name="lane">The calling thread's lane, which has counted the request in.</param>
    /// <returns>False for a request that no app may get, for what it says is no text: its path has a zero in it, or a header is neither ASCII nor UTF-8.
    /// Then the caller answers it, and nothing but <see cref="Reset"/> may be called of this context.</returns>
    public bool Bind(nint exchange, Lane lane)
    {
        _exchange = exchange;
        _lane = lane;
        HasStarted = false;                     // (at rest it is one that has: Rest)
        _responseHeaders.IsReadOnly = false;
        Volatile.Write(ref _writable, true);    // (so that another thread that sees this sees an empty buffer too)
        HttpAsmRequest* request = Native.ExchangeRequest(exchange);
        if (!ReadRequestLine(request) || !_requestHeaders.Load(request))
            return false;
        nuint length;
        byte* octets = Native.ExchangeBody(exchange, &length);
        if (length != 0)
            _received = new RequestBody(octets, length, this);
        // Content-Length above zero, chunked framing, or octets that the worker read: an HTTP/2 request may send DATA
        // without Content-Length.
        CanHaveBody = (request->Flags & Native.RequestChunked) != 0
            || ((request->Flags & Native.RequestContentLength) != 0 ? request->ContentLength > 0 : length > 0);
        HttpAsmAddress peer;
        if (Native.ExchangePeer(exchange, &peer) == 0)
        {
            _peer = peer;
            RemotePort = peer.Port;
        }
        LocalIpAddress = _dispatcher.LocalAddress;
        LocalPort = _dispatcher.LocalPort;
        return true;
    }

    /// <summary>
    /// Inlined: runs the app on the worker, inside the handler. A request that completes without
    /// awaiting is answered here; one that awaits is deferred (we are still in the handler, the only
    /// place the library allows it) and finished from the thread its await resumes on.
    /// SinglethreadDecoupled runs requests the same way on its worker's taker thread, where the
    /// library deferred the exchange already (so nothing is deferred here: <see cref="Lane.OnWorker"/>
    /// is false there).
    /// </summary>
    /// <remarks>
    /// The app runs inside <see cref="ExecutionContext.Run"/> with the thread's own clean context
    /// (<see cref="Lane.Clean"/>), so nothing that it sets there stays for the next request.
    /// </remarks>
    public void RunInlined()
    {
        ExecutionContext? clean = _lane.Clean;
        if (clean is null)
        {
            Start();
            return;
        }
        ExecutionContext.Run(clean, _dispatcher.Starts, this);
    }

    /// <summary>
    /// Runs the app from the calling thread and finishes the request: inline when the app completed
    /// synchronously, else once its task completes.
    /// </summary>
    internal void Start()
    {
        Task processing = StartApplication();
        if (processing.IsCompleted)
        {
            Finish(processing);
            return;
        }
        // Inlined only: the answer leaves later, from another thread, so the library must know now.
        if (_lane.OnWorker)
            Native.ExchangeDefer(_exchange);
        Await(processing, _finishLater);
    }

    /// <summary>
    /// Goes on once a task of the app's is over, on whichever thread that is, and in the request's own flow as it is now: hosting's logging scope, its activity, what IHttpContextAccessor finds and
    /// the app's own AsyncLocals. Kestrel awaits such a task in an async method, which comes to the same.
    /// </summary>
    /// <remarks>
    /// Whoever completes a task need not know of the request: a timer, a driver's own thread, or the thread pool for one that was over in the instant before this. (Until 2026-12-29 the request went on in
    /// whatever flow it met there. An app whose own async method ends the task had its own, and so it was not seen; behind any other task hosting's line for the finished request had no
    /// scope, its telemetry no activity and with it no status, and IHttpContextAccessor gave the callbacks null, and a task that outlived the request the HttpContext still.)
    /// Footgun: the request may be over before this returns, and this object another one's. The caller returns behind it.
    /// </remarks>
    /// <param name="task">The task, which was not over a moment ago.</param>
    /// <param name="goOn">What goes on: <see cref="_finishLater"/> or <see cref="_completeLater"/>.</param>
    private void Await(Task task, Action goOn)
    {
        _pending = task;
        _flow = ExecutionContext.Capture();
        // (Unsafe is the word for a continuation without the flow: it is kept here, for a task that keeps it allocates an object for that.)
        task.ConfigureAwait(false).GetAwaiter().UnsafeOnCompleted(goOn);
    }

    /// <summary>Runs what goes on behind a task of the app's, in the flow that <see cref="Await"/> kept.</summary>
    /// <param name="what">The dispatcher's callback for it.</param>
    private void Resume(ContextCallback what)
    {
        ExecutionContext? flow = _flow;
        _flow = null;                           // (before it runs: this object may be the next request's when it returns)
        if (flow is null)
            what(this);
        else
            ExecutionContext.Run(flow, what, this);
    }

    /// <summary>The thread pool's entry (SinglethreadDecoupled with
    /// <see cref="HttpAsmServerOptions.OffloadToThreadPool"/>): runs the request.</summary>
    void IThreadPoolWorkItem.Execute() => Start();

    /// <summary>Goes on with a request whose app task completed asynchronously, in the request's flow (<see cref="Await"/>).</summary>
    internal void FinishPending()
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
    /// Never throws. The last three may come later, from another thread: a callback that is not over yet is awaited (<see
    /// cref="Complete"/>).
    /// </summary>
    /// <remarks>
    /// An answer is whole or an error. Whatever fails before the answer is whole is logged, and the client gets a 500 in place of
    /// what there was of it, also where the app had begun to write: nothing of it has left yet. Kestrel, which sends as the app
    /// writes, cuts the connection then. Both tell the client, which must never take half an answer for one. (Until 2026-12-28 it
    /// got the half, with a length that fitted; and an app whose task was cancelled, as one is that let an
    /// OperationCanceledException go, counted as one that had done its work.)
    /// </remarks>
    /// <param name="processing">The app's completed task.</param>
    private void Finish(Task processing)
    {
        Exception? error = null;
        bool counted = true;                    // (against the limit on requests: until the answer leaves)
        try
        {
            error = processing.IsCompletedSuccessfully ? null : FailureOf(processing);
            if (error is null && _failure is null && !HasStarted)
                TryStart();
            Close();
            error ??= _failure ?? TooShort();
            if (error is not null && !IsWhole())
                ClearForError(error);
            MarkStarted();
            counted = false;
            _dispatcher.Answering();
            Respond();
        }
        catch (Exception e)
        {
            // No answer could be made of what the app left: its headers changed as they were read, which only a task can do that nobody
            // awaited. Whoever runs this is a worker, a taker or .NET's thread pool, whose unhandled exceptions end the process, and
            // everybody else's requests with it. Nothing has been sent, for the library's taking the answer is the last thing above.
            error ??= e;
            _dispatcher.Logger.LogError(e, "The answer could not be made; its client gets a 500.");
            Close();
            if (counted)
                _dispatcher.Answering();
            Native.ExchangeRespond(_exchange, 500, null, 0, null, 0);
        }
        _error = error;
        Complete();
    }

    /// <summary>
    /// Ends the app's part in the request: nothing that it still runs, from a task that nobody awaited, writes to the answer or reads the request's
    /// content from here on. Returns once a write or a read is over that such a task is in the middle of. May be called again.
    /// </summary>
    /// <remarks>
    /// <para>The answer is read behind this, by one thread, and the buffer made ready for the next request. (Until 2026-12-28 nothing waited for a write
    /// that was under way: it counted its octets once it had copied them, in the next request's answer by then. That one had a length and no
    /// buffer, and the process ended: within seconds under an app that left such a task behind now and then, a large write in it.)</para>
    /// <para>The request's content is the worker's memory, and the worker's again as soon as the library has the answer: an app that still reads it then
    /// gets an ObjectDisposedException, as on Kestrel, and not another request's octets.</para>
    /// </remarks>
    private void Close()
    {
        lock (_writing)
        {
            _writable = false;
            _given = 0;                         // (memory that was given is counted no more, either)
        }
        if (_received is null)
            _received = RequestBody.Over;       // (for who asks for the first time behind the answer)
        else
            _received.End();
    }

    /// <summary>What the app failed with, logged: its exception, or the cancellation that it let go.</summary>
    /// <param name="processing">Its task: faulted or cancelled.</param>
    /// <returns>The exception as the app threw it.</returns>
    private Exception FailureOf(Task processing)
    {
        try
        {
            processing.GetAwaiter().GetResult();
        }
        catch (Exception e)
        {
            _dispatcher.Logger.LogError(e, "An unhandled exception was thrown by the application.");
            return e;
        }
        throw new UnreachableException("a task that did not succeed throws");
    }

    /// <summary>What is wrong with an answer that has fewer octets than the app announced in Content-Length, logged: a file that got shorter
    /// meanwhile, say. Its client could not tell. Not asked of a HEAD's answer, nor of a 304, which announce another answer's.</summary>
    /// <returns>The error, or null: nothing is missing, or nothing was announced.</returns>
    private InvalidOperationException? TooShort()
    {
        if (_responseHeaders.ContentLength is not long announced || _bodyLength >= announced || _head || _statusCode == StatusCodes.Status304NotModified)
            return null;
        var error = new InvalidOperationException($"Response Content-Length mismatch: too few bytes written ({_bodyLength} of {announced}).");
        _dispatcher.Logger.LogError(error, "The application announced more than it wrote.");
        return error;
    }

    /// <summary>Whether an app that failed had given all of its answer before: it said so (<see cref="CompleteAsync"/>), or wrote
    /// as much as it had announced. Its client gets that then, as it does on Kestrel.</summary>
    /// <returns>True when nothing of the answer is missing.</returns>
    private bool IsWhole() => HasStarted && (_completed || (_responseHeaders.ContentLength is long announced && announced == _bodyLength));

    /// <summary>
    /// Runs the OnCompleted callbacks, last registered first, and ends the request behind them. One that is not over when it
    /// returns is awaited, never waited for: this thread is the worker itself (Inlined) or its ring's only taker, and every
    /// connection of the worker's would wait with it. (Until 2026-12-27 they did, for as long as an app's callback took.) One that fails is
    /// logged, and the others run, as with Kestrel. Never throws.
    /// </summary>
    private void Complete()
    {
        if (_onCompleted.Count != 0)
            _flowBefore ??= ExecutionContext.Capture();
        while (_onCompleted.Count != 0)
        {
            // (Taken off first: one that registers another has that run next, as on Kestrel, where RegisterForDispose is such a one.)
            (Func<object, Task> callback, object state) = _onCompleted[^1];
            _onCompleted.RemoveAt(_onCompleted.Count - 1);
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
                Await(task, _completeLater);
                return;
            }
            LogCompleted(task);
        }
        // What the callbacks changed in the flow is theirs alone, as on Kestrel, which runs them in an async method of their own: hosting's end of the request finds the request's.
        if (_flowBefore is not null)
            ExecutionContext.Restore(_flowBefore);
        End();
    }

    /// <summary>Goes on behind a callback that was awaited, in the flow that it left (<see cref="Await"/>).</summary>
    internal void CompletePending()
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
        _dispatcher.Release(this, _lane);
    }

    /// <summary>Prepares the context for the next request: everything of the last one dropped.</summary>
    /// <param name="stays">Whether it stays with its thread, which has its next request at once: a small buffer of the body's
    /// stays with it then. False for one that goes to the pool, where thousands may rest for long.</param>
    internal void Reset(bool stays)
    {
        _exchange = 0;
        _lane = null!;
        _application = default;
        _hasApplication = false;
        if (_lent)
            // The app never counted what it was given last, and may still write there: neither the next request nor the pool gets it.
            _body = Array.Empty<byte>();
        else if (_body.Length > (stays ? KeptBody : 0))
        {
            ArrayPool<byte>.Shared.Return(_body);
            _body = Array.Empty<byte>();
        }
        _bodyLength = 0;
        _requestHeaders.Reset();
        _replacedHeaders = null;
        // A query is mostly one request's own, and may have a token in it: it does not rest here, nor does what is long.
        if (_lastQuery.Length != 0 || _lastTarget.Length > KeptTarget)
        {
            _lastTarget = _lastPath = "/";
            _lastQuery = string.Empty;
            _lastForm = RequestTarget.Origin;
        }
        _responseHeaders.Reset();
        _fields.Reset();
        _requestBody = null;
        _received = null;
        if (_extra is { Count: > 0 })
        {
            _extra.Clear();
            _revision++;
        }
        _onStarting.Clear();
        _onCompleted.Clear();
        _routeValues?.Clear();
        _peer = default;
        _remoteIpAddress = LocalIpAddress = null;
        _remoteIsSet = false;
        RemotePort = LocalPort = 0;
        _connectionId = null;
        Endpoint = null;
        _statusCode = 200;
        _reasonPhrase = null;
        AllowSynchronousIO = _dispatcher.Options.AllowSynchronousIO;
        RequestAborted = default;
        _pending = null;
        _flowBefore = null;
        Rest();
    }

    /// <summary>
    /// Leaves the answer's side as it is between two requests: as one that has started, and that nobody may write to. So an app that
    /// goes on behind its answer, from a task that nobody awaited, is refused like one that comes too late, with a status, a header or
    /// content, and the next request finds nothing of it. (Behind the next <see cref="Bind"/> it cannot be told from that one's
    /// app: whoever keeps HttpContext has the next request's.)
    /// </summary>
    private void Rest()
    {
        _given = 0;
        _lent = false;
        _writable = false;
        _completed = false;
        _failure = null;
        HasStarted = true;
        _responseHeaders.IsReadOnly = true;
    }

    // ---- the answer ------------------------------------------------------------------------------

    /// <summary>An answer that is not one: an error in its place, without headers, without content, and without the OnStarting callbacks
    /// that have not run, for what those would add belongs to the answer that the app did not give (as on Kestrel).</summary>
    /// <param name="error">What failed: a BadHttpRequestException has a status of its own, 400 mostly; for all others it is 500.</param>
    private void ClearForError(Exception error)
    {
        _onStarting.Clear();
        _statusCode = error is BadHttpRequestException refused ? refused.StatusCode : StatusCodes.Status500InternalServerError;
        _reasonPhrase = null;
        _responseHeaders.Reset();
        _bodyLength = 0;
        if (_head)
            _responseHeaders.ContentLength = 0;     // (known, where nothing written says it: this is what GET would get)
    }

    /// <summary>
    /// Runs the OnStarting callbacks, last registered first. Each is taken off the list before it runs: one that writes to the answer, or starts
    /// it, comes back here, and would run itself again for good. (Until 2026-12-28 it did, until the stack and with it the process ended.)
    /// Footgun, until answers can be streamed (P2): a callback that is not over when it returns is waited for here, on the worker's own
    /// thread where the app runs there, and every connection of the worker's waits with it.
    /// </summary>
    /// <exception cref="ObjectDisposedException">One of them failed, now or before: what it would have changed is unknown, so the
    /// client gets an error whatever the app does next. What it failed with is inside, as on Kestrel.</exception>
    private void RunOnStarting()
    {
        // (What they change in the flow is theirs alone, as with the callbacks behind the answer: <see cref="Complete"/>.)
        ExecutionContext? before = _onStarting.Count != 0 ? ExecutionContext.Capture() : null;
        while (_onStarting.Count != 0)
        {
            (Func<object, Task> callback, object state) = _onStarting[^1];
            _onStarting.RemoveAt(_onStarting.Count - 1);
            try
            {
                callback(state).GetAwaiter().GetResult();
            }
            catch (Exception e)
            {
                _dispatcher.Logger.LogError(e, "An OnStarting callback threw.");
                _failure ??= e;
                break;                          // (the others run if the app writes again, as on Kestrel)
            }
        }
        if (before is not null)
            ExecutionContext.Restore(before);
        if (_failure is not null)
            throw new ObjectDisposedException("The response has been aborted due to an unhandled application exception.", _failure);
    }

    /// <summary>From here on the answer has started: its status and headers stand, as Kestrel's do once they are sent.</summary>
    private void MarkStarted()
    {
        HasStarted = true;
        _responseHeaders.IsReadOnly = true;
    }

    /// <summary>Starts the answer once: its OnStarting callbacks, then its status and headers stand.</summary>
    /// <exception cref="ObjectDisposedException">A callback failed (<see cref="RunOnStarting"/>).</exception>
    internal void StartIfNeeded()
    {
        if (HasStarted)
            return;
        RunOnStarting();
        MarkStarted();
    }

    /// <summary>The same behind the app, where nobody is left to be told: a failure stays in <see cref="_failure"/>.</summary>
    private void TryStart()
    {
        try
        {
            StartIfNeeded();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>
    /// Hands the whole answer to the worker: the status, the app's fields (<see cref="AnswerFields"/>), the buffered body.
    /// The library copies everything before it returns. A status or field the library refuses becomes a 500 with nothing
    /// else.
    /// </summary>
    /// <remarks>Behind <see cref="Close"/>, and never before it: the buffer's length is believed here.</remarks>
    /// <exception cref="InvalidOperationException">The headers changed as they were read (<see cref="AnswerFields.Write"/>); other exceptions are possible
    /// then too. Nothing was sent.</exception>
    private void Respond()
    {
        _responseHeaders.All(out ReadOnlySpan<string> names, out ReadOnlySpan<StringValues> values);
        if (!_fields.Are(names, values))
            _fields.Write(names, values, _multiplexed);
        // (Below 200 is no answer: its client would wait for the one behind it. Beyond 599 is no status: RFC 9110 15.)
        int status = StatusCode is >= 200 and <= 599 ? StatusCode : 500;
        nuint length = (nuint)_bodyLength;
        if (_head)
            // How long GET's answer would be: the app said so, or wrote it, as one does that answers both alike. Else nobody knows, and
            // nothing is said of it: a length that is not GET's must not be there (RFC 9110 8.6). (Until 2026-12-28 it was that of
            // what the app had written: a file asked for with HEAD had 0.)
            length = _responseHeaders.ContentLength is long announced ? (nuint)announced : length != 0 ? length : Native.LengthUnknown;
        if (status == StatusCodes.Status205ResetContent)
            length = 0;                         // (which has no content and says so: RFC 9110 15.3.6)
        fixed (byte* body = _body)
        {
            int rc = Native.ExchangeRespond(_exchange, (ushort)status, _fields.Records, _fields.Count, body, length);
            if (rc < 0 && rc != -22)
            {
                // A field or status the library refused (nothing was sent): the client gets a 500 instead.
                _dispatcher.Logger.LogError("The answer was refused by the library ({Code}); answering 500.", rc);
                Native.ExchangeRespond(_exchange, 500, null, 0, null, 0);
            }
        }
    }

    /// <summary>Gives the app memory of the body buffer to write into: room for <paramref name="sizeHint"/> more octets at the least.</summary>
    /// <param name="sizeHint">The least the writer needs; 0 means any.</param>
    /// <returns>The free part of the buffer.</returns>
    /// <exception cref="ObjectDisposedException">The answer has left.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer.</exception>
    /// <exception cref="OverflowException">The answer would have more than 2 GiB.</exception>
    internal Memory<byte> BodyMemory(int sizeHint)
    {
        lock (_writing)
        {
            ThrowUnlessWritable();
            return Room(sizeHint);
        }
    }

    /// <summary>
    /// Makes room in the body buffer for <paramref name="sizeHint"/> more octets (doubling, from the
    /// shared pool). For who holds <see cref="_writing"/>.
    /// </summary>
    /// <param name="sizeHint">The least that is needed; 0 means any.</param>
    /// <returns>The free part of the buffer, lent (<see cref="_lent"/>).</returns>
    /// <exception cref="OverflowException">The answer would have more than 2 GiB.</exception>
    private Memory<byte> Room(int sizeHint)
    {
        int need = checked(_bodyLength + Math.Max(sizeHint, 1));
        if (need > _body.Length)
        {
            byte[] larger = ArrayPool<byte>.Shared.Rent(Math.Max(need, Math.Max(_body.Length * 2, 4096)));
            _body.AsSpan(0, _bodyLength).CopyTo(larger);
            if (_lent)
                // Somebody was given the rest of the smaller one and has not counted it yet. They may still write there, so the pool does not
                // get it, or the next who rents it would find their octets among its own. And they may count it yet, in the larger one, where
                // only the pool's last user has written so far, for another client maybe: so that is wiped.
                larger.AsSpan(_bodyLength).Clear();
            else if (_body.Length > 0)
                ArrayPool<byte>.Shared.Return(_body);
            _body = larger;
        }
        _given = _body.Length - _bodyLength;
        _lent = true;
        return _body.AsMemory(_bodyLength);
    }

    /// <summary>Counts octets the app wrote into <see cref="BodyMemory"/>.</summary>
    /// <param name="count">How many.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="count"/> is negative, or more than the memory that was given: what lies
    /// behind it is this process' own. (Until 2026-12-28 it was sent.)</exception>
    /// <exception cref="InvalidOperationException">With them there are more than the app announced in Content-Length, or the answer has
    /// started with a status that has no content.</exception>
    internal void BodyAdvance(int count)
    {
        lock (_writing)
        {
            if ((uint)count > (uint)_given)     // (a negative one is a large one here; behind the answer nothing is given)
                throw new ArgumentOutOfRangeException(nameof(count), count, "More than the memory that was given.");
            ThrowIfTooMany(count);
            if (HasStarted)
                ThrowIfWithoutContent();
            _bodyLength += count;
            _given -= count;
            _lent = false;
        }
    }

    /// <summary>
    /// Takes octets that the app writes, and starts the answer with the first of them. In Kestrel's order: the OnStarting callbacks before the octets,
    /// for one of them may write too, and the length held against what was announced before the answer has started.
    /// </summary>
    /// <param name="octets">The octets.</param>
    /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer; or these are more than it announced in Content-Length; or
    /// the answer's status has no content.</exception>
    private void BodyWrite(ReadOnlySpan<byte> octets)
    {
        ThrowUnlessWritable();
        if (!HasStarted)
            RunOnStarting();
        lock (_writing)
        {
            ThrowUnlessWritable();              // (again: a callback may have completed the answer, or the app have ended meanwhile)
            ThrowIfTooMany(octets.Length);
            MarkStarted();
            ThrowIfWithoutContent();
            if (octets.IsEmpty)
                return;
            octets.CopyTo(Room(octets.Length).Span);
            _bodyLength += octets.Length;
            _given = 0;
            _lent = false;
        }
    }

    /// <summary>Refuses a write that comes too late.</summary>
    /// <exception cref="ObjectDisposedException">The answer has left.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer.</exception>
    private void ThrowUnlessWritable()
    {
        if (!_writable)
            throw new ObjectDisposedException("HttpResponse", "The answer has left: nothing can be written behind it.");
        if (_completed)
            throw new InvalidOperationException("Writing is not allowed after writer was completed.");
    }

    /// <summary>Refuses octets beyond what the app announced, in Kestrel's words.</summary>
    /// <param name="count">How many come now.</param>
    /// <exception cref="InvalidOperationException">With them there are more than Content-Length says.</exception>
    private void ThrowIfTooMany(int count)
    {
        if (_responseHeaders.ContentLength is long announced && _bodyLength + (long)count > announced)
            throw new InvalidOperationException($"Response Content-Length mismatch: too many bytes written ({_bodyLength + (long)count} of {announced}).");
    }

    /// <summary>Refuses content where the status has none, in Kestrel's words. What an app writes for a HEAD is taken, and not sent.</summary>
    /// <exception cref="InvalidOperationException">The status is 204, 205 or 304.</exception>
    private void ThrowIfWithoutContent()
    {
        if (_statusCode is StatusCodes.Status204NoContent or StatusCodes.Status205ResetContent or StatusCodes.Status304NotModified && !_head)
            throw new InvalidOperationException($"Writing to the response body is invalid for responses with status code {_statusCode}.");
    }

    // ---- the request line, read eagerly ------------------------------------------------------------

    /// <summary>
    /// Reads the method, target, version and scheme from the worker's request into the feature's
    /// strings (routing and hosting read them for every request).
    /// </summary>
    /// <param name="r">The request, in the worker's memory.</param>
    /// <returns>False when no app may get its path (<see cref="RequestTarget.Split"/>).</returns>
    private bool ReadRequestLine(HttpAsmRequest* r)
    {
        _head = r->MethodId == 2;
        _multiplexed = r->Version >= 20;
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
        // (By the form as well: "a:1" is an authority behind CONNECT. A target with anything but ASCII is made anew each time.)
        if (r->TargetForm != _lastForm || !Ascii.Equals(target, _lastTarget))
        {
            _lastForm = r->TargetForm;
            _lastTarget = Encoding.Latin1.GetString(target);
            if (!RequestTarget.Split(target, _lastForm, _lastTarget, out _lastPath, out _lastQuery))
            {
                _lastTarget = string.Empty;     // (no request has this one: so the same path is judged again, and refused again)
                return false;
            }
        }
        RawTarget = _lastTarget;
        Path = _lastPath;
        QueryString = _lastQuery;
        PathBase = string.Empty;
        return true;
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
            if (_extra is { Count: > 0 } && _extra.TryGetValue(key, out object? added))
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

    /// <summary>The features this object implements itself, for who goes through all of them.</summary>
    /// <returns>Their types.</returns>
    private static Type[] Own() =>
    [
        typeof(IHttpRequestFeature), typeof(IHttpResponseFeature), typeof(IHttpResponseBodyFeature),
        typeof(IHttpRequestBodyDetectionFeature), typeof(IHttpBodyControlFeature), typeof(IHttpRequestLifetimeFeature),
        typeof(IHttpConnectionFeature), typeof(IEndpointFeature), typeof(IRouteValuesFeature), typeof(IHostContextContainer<TContext>),
    ];

    /// <summary>Whether this object implements the feature <paramref name="key"/>. Asked some ten times a request, so it is
    /// ten comparisons of a pointer and not a search through a list. Footgun: a feature that joins the class joins this, <see
    /// cref="Own"/> and <see cref="Get{TFeature}"/>, or the app never finds it.</summary>
    /// <param name="key">A feature's interface type.</param>
    /// <returns>True for the ten features of this class.</returns>
    private static bool IsOwn(Type key) =>
        key == typeof(IHttpRequestFeature) || key == typeof(IHttpResponseFeature) || key == typeof(IHttpResponseBodyFeature)
        || key == typeof(IHttpRequestBodyDetectionFeature) || key == typeof(IHttpBodyControlFeature) || key == typeof(IHttpRequestLifetimeFeature)
        || key == typeof(IEndpointFeature) || key == typeof(IRouteValuesFeature) || key == typeof(IHostContextContainer<TContext>)
        || key == typeof(IHttpConnectionFeature);

    /// <summary>The feature <typeparamref name="TFeature"/>, as the indexer finds it.</summary>
    /// <typeparam name="TFeature">The feature's interface.</typeparam>
    /// <returns>The feature, or null.</returns>
    public TFeature? Get<TFeature>()
    {
        if (_extra is { Count: > 0 })
            return (TFeature?)this[typeof(TFeature)];
        // Nothing was replaced or added, as for most requests: the same comparisons, of type handles, which the JIT makes
        // without a Type object. And no cast: in code that all reference types share it is a call that looks the interface
        // up, and the comparison has said what this object is.
        if (typeof(TFeature) == typeof(IHttpRequestFeature) || typeof(TFeature) == typeof(IHttpResponseFeature) || typeof(TFeature) == typeof(IHttpResponseBodyFeature)
            || typeof(TFeature) == typeof(IHttpRequestBodyDetectionFeature) || typeof(TFeature) == typeof(IHttpBodyControlFeature) || typeof(TFeature) == typeof(IHttpRequestLifetimeFeature)
            || typeof(TFeature) == typeof(IEndpointFeature) || typeof(TFeature) == typeof(IRouteValuesFeature) || typeof(TFeature) == typeof(IHostContextContainer<TContext>)
            || typeof(TFeature) == typeof(IHttpConnectionFeature))
        {
            RequestContext<TContext> self = this;
            return Unsafe.As<RequestContext<TContext>, TFeature>(ref self);
        }
        return default;
    }

    /// <inheritdoc/>
    public void Set<TFeature>(TFeature? instance) => this[typeof(TFeature)] = instance;

    /// <summary>Every feature present: the added ones, then this object's own that were not replaced.</summary>
    /// <returns>The features as (type, instance) pairs.</returns>
    public IEnumerator<KeyValuePair<Type, object>> GetEnumerator()
    {
        if (_extra is not null)
            foreach (KeyValuePair<Type, object> pair in _extra)
                yield return pair;
        foreach (Type own in Own())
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
    /// The request's headers (<see cref="RequestHeaders"/>), or the dictionary that the app put in their place.
    /// </summary>
    IHeaderDictionary IHttpRequestFeature.Headers
    {
        get => _replacedHeaders ?? _requestHeaders;
        set => _replacedHeaders = value;
    }

    /// <summary>
    /// The request's body: a stream over the octets the worker read (<see cref="RequestBody"/>), readable until the answer
    /// leaves, which is once the app has finished. Asked for behind the answer for the first time, it is one that has ended.
    /// </summary>
    Stream IHttpRequestFeature.Body
    {
        get => _requestBody ??= _received ??= new RequestBody(null, 0, this);
        set => _requestBody = value;
    }

    // ---- IHttpRequestBodyDetectionFeature --------------------------------------------------------------

    /// <summary>
    /// Whether the request carries a body: Content-Length above zero, chunked framing, or octets the
    /// worker read (<see cref="Bind"/>).
    /// </summary>
    public bool CanHaveBody { get; private set; }

    // ---- IHttpBodyControlFeature, IHttpRequestLifetimeFeature --------------------------------------------

    /// <inheritdoc/>
    public bool AllowSynchronousIO { get; set; }

    /// <summary>The client's disconnect is not reported yet (P2): the token never fires.</summary>
    public CancellationToken RequestAborted { get; set; }

    /// <summary>Aborting needs the library's resets (P2); until then the app's request runs to its end.</summary>
    public void Abort() { }

    // ---- IHttpConnectionFeature -----------------------------------------------------------------------------

    /// <summary>
    /// The client's address: the other end of the connection, or what the app put in its place for this request, as UseForwardedHeaders does with
    /// what a proxy says. The same behind the answer as before it. IPv4 for an IPv4 client: Kestrel gives it mapped to IPv6
    /// (::ffff:203.0.113.7) where it listens on every address, and a list of addresses that only has those finds nobody here.
    /// </summary>
    /// <remarks>
    /// Until 2026-12-28 there was none, and null is no harmless answer: it is what an app gets of a server without a network, a test's. So
    /// UseForwardedHeaders does not ask whether such a client is a known proxy, and believed everyone's X-Forwarded-For.
    /// </remarks>
    public IPAddress? RemoteIpAddress
    {
        get => _remoteIpAddress ?? (_remoteIsSet ? null : _remoteIpAddress = _peer.ToIPAddress());
        set
        {
            _remoteIpAddress = value;
            _remoteIsSet = true;
        }
    }

    /// <summary>The client's port, or what the app put in its place for this request.</summary>
    public int RemotePort { get; set; }

    /// <summary>The server's address that the client reached, where the server listens on one; null where it listens on all (<see
    /// cref="Dispatcher.LocalAddress"/>). Kestrel knows it there as well.</summary>
    public IPAddress? LocalIpAddress { get; set; }

    /// <summary>The server's port: what an app looks at that answers some of its paths on one port alone, its health checks say.</summary>
    public int LocalPort { get; set; }

    /// <summary>
    /// What tells this connection from the others: the client's address and port, whatever the app made of <see cref="RemoteIpAddress"/>. The
    /// same for every request of a connection, and no other's while it is open. Footgun: once it is closed another may get the
    /// same, which Kestrel's never do: good for a log, not for remembering who somebody is.
    /// </summary>
    public string ConnectionId
    {
        get => _connectionId ??= _peer.ToIPAddress() is { } address ? new IPEndPoint(address, _peer.Port).ToString() : string.Empty;
        set => _connectionId = value;
    }

    // ---- IHttpResponseFeature -----------------------------------------------------------------------------

    /// <summary>The answer's status. Once the answer has started it stands: a change would be told to nobody, or, while answers
    /// are still buffered (until P2), change one whose OnStarting callbacks have seen the other.</summary>
    /// <exception cref="InvalidOperationException">Set once the answer has started.</exception>
    public int StatusCode
    {
        get => _statusCode;
        set
        {
            ThrowIfStarted(nameof(StatusCode));
            _statusCode = value;
        }
    }
    /// <summary>The answer's reason phrase; it stands with the status. (The library sends its own for the status, until P1 hands
    /// this one over.)</summary>
    /// <exception cref="InvalidOperationException">Set once the answer has started.</exception>
    public string? ReasonPhrase
    {
        get => _reasonPhrase;
        set
        {
            ThrowIfStarted(nameof(ReasonPhrase));
            _reasonPhrase = value;
        }
    }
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
        ThrowIfStarted(nameof(OnStarting));
        _onStarting.Add((callback, state));
    }

    /// <summary>Refuses what comes too late, in Kestrel's words.</summary>
    /// <param name="what">What the app wanted to set.</param>
    /// <exception cref="InvalidOperationException">The answer has started.</exception>
    private void ThrowIfStarted(string what)
    {
        if (HasStarted)
            throw new InvalidOperationException($"{what} cannot be set because the response has already started.");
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

    /// <summary>
    /// The app says that its answer is whole: it starts, if it had not, and nothing can be written to it any more. What the app fails
    /// with behind this is logged, and the client gets the answer. It still leaves when the app's task completes, until P2.
    /// </summary>
    /// <returns>A completed task; or a faulted one, if a callback threw or there is less than the app announced.</returns>
    public Task CompleteAsync()
    {
        try
        {
            StartIfNeeded();
        }
        catch (Exception e)
        {
            return Task.FromException(e);
        }
        if (!_writable)
            return Task.CompletedTask;          // (it has left)
        if (TooShort() is { } error)
            return Task.FromException(error);
        _completed = true;
        return Task.CompletedTask;
    }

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
        /// <exception cref="ArgumentOutOfRangeException">Negative, or more than that memory.</exception>
        /// <exception cref="InvalidOperationException">More than was announced, or the status has no content.</exception>
        public override void Advance(int bytes) => owner.BodyAdvance(bytes);

        /// <summary>Room for at least <paramref name="sizeHint"/> octets.</summary>
        /// <param name="sizeHint">The least needed; 0 means any.</param>
        /// <returns>Memory to write into, until the next call of this writer's.</returns>
        /// <exception cref="ObjectDisposedException">The answer has left.</exception>
        /// <exception cref="InvalidOperationException">The answer was completed.</exception>
        public override Memory<byte> GetMemory(int sizeHint = 0) => owner.BodyMemory(sizeHint);

        /// <summary>As <see cref="GetMemory"/>.</summary>
        /// <param name="sizeHint">The least needed.</param>
        /// <returns>Memory to write into.</returns>
        /// <exception cref="ObjectDisposedException">The answer has left.</exception>
        /// <exception cref="InvalidOperationException">The answer was completed.</exception>
        public override Span<byte> GetSpan(int sizeHint = 0) => owner.BodyMemory(sizeHint).Span;

        /// <summary>Starts the answer; the octets stay buffered.</summary>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed flush, or a faulted one if an OnStarting callback failed.</returns>
        public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                owner.StartIfNeeded();
                return Flushed;
            }
            catch (Exception e)
            {
                return ValueTask.FromException<FlushResult>(e);
            }
        }

        /// <summary>Writes octets and starts the answer. Its own, for PipeWriter's takes the octets before the answer starts, and so
        /// before those that an OnStarting callback writes.</summary>
        /// <param name="source">The octets.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed flush, or a faulted one if they were refused or a callback failed.</returns>
        public override ValueTask<FlushResult> WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
        {
            try
            {
                owner.BodyWrite(source.Span);
                return Flushed;
            }
            catch (Exception e)
            {
                return ValueTask.FromException<FlushResult>(e);
            }
        }

        /// <summary>A flush that is over: no reader ever stops this writer.</summary>
        private static ValueTask<FlushResult> Flushed => new(new FlushResult(isCanceled: false, isCompleted: false));

        /// <summary>No flush ever waits, so there is none to cancel.</summary>
        public override void CancelPendingFlush() { }

        /// <summary>The app is done writing; the answer leaves with the app's task.</summary>
        /// <param name="exception">Not looked at, as on Kestrel: what was written is the answer, whatever ended it. An app that wants its client
        /// to know throws.</param>
        /// <exception cref="InvalidOperationException">There is less than the app announced.</exception>
        /// <exception cref="ObjectDisposedException">An OnStarting callback failed.</exception>
        public override void Complete(Exception? exception = null) =>
            owner.CompleteAsync().GetAwaiter().GetResult();         // (which is over when it returns)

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
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed; or these octets are not (<see cref="BodyWrite"/>).</exception>
        /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
        public override void Write(byte[] buffer, int offset, int count)
        {
            RequireSynchronous();
            owner.BodyWrite(buffer.AsSpan(offset, count));
        }

        /// <summary>Appends octets and starts the answer.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="offset">Where they start.</param>
        /// <param name="count">How many.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed task, or a faulted one if they were refused or an OnStarting callback failed.</returns>
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            try
            {
                owner.BodyWrite(buffer.AsSpan(offset, count));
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
        /// <returns>A completed task, or a faulted one if they were refused or an OnStarting callback failed.</returns>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                owner.BodyWrite(buffer.Span);
                return ValueTask.CompletedTask;
            }
            catch (Exception e)
            {
                return ValueTask.FromException(e);
            }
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
