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
/// One request on its way through the app: the work behind the features that ASP.NET Core reads it and writes its answer
/// through, over the worker's memory, and the work item that runs it. Pooled: the dispatcher rents
/// one per request and takes it back once the answer is handed over.
/// </summary>
/// <typeparam name="TContext">Hosting's context type.</typeparam>
/// <remarks>
/// <para>Ownership: the request's octets live in the worker's connection memory and stay valid until the exchange is
/// answered. The request line, the headers and the client's address are copied before the app runs, for they are asked for behind the answer
/// too (an OnCompleted callback, hosting's log of the finished request). The body is not: its stream reads the worker's memory,
/// and is closed as the answer leaves.</para>
/// <para>What an app is given is one request's alone: the HttpContext with its request, its response and its features (<see cref="AppHttpContext{TContext}"/>), the answer's
/// stream and writer, the headers of both sides. Each is a small object that is cut off as the request ends (<see cref="Reset"/>), so a task that nobody
/// awaited, and that goes on with one, is refused or finds it empty for good. No app ever holds this object, which serves the thread's next request, and that may be
/// anyone's. (Until 2026-12-28 all of it was used again, and such a task wrote into other clients' answers. On Kestrel all of it is the connection's, so there it
/// writes into those of its next requests.)</para>
/// <para>The answer is whole for now (P1): the body is buffered here, and <c>httpasm_exchange_respond</c> copies it into the worker's output. A longer one it sends from
/// here instead, and the buffer is lent to it for so long (<see cref="AnswerBuffers"/>). Streaming answers come with P2.</para>
/// </remarks>
internal sealed unsafe class RequestContext<TContext> : IHttpBodyControlFeature, IThreadPoolWorkItem
    where TContext : notnull
{
    /// <summary>The longest target that is remembered for the next request.</summary>
    private const int KeptTarget = 256;

    /// <summary>The most octets of an answer's body whose buffer stays with a thread's own context for its next request: most
    /// answers fit, and renting one for each took longer than to write it. (One a thread, so that it may be a larger answer's as well: a short one that came into it gives nothing back.)</summary>
    private const int KeptBody = 65536;

    /// <summary>The array that an answer begins in where the last one was short: as much as the framework's own writers ask for at a time.</summary>
    private const int ShortBody = 4096;

    /// <summary>The dispatcher this context belongs to: the app, the options, the pool.</summary>
    private readonly Dispatcher<TContext> _dispatcher;
    /// <summary>What the app's options say of hosts, schemes, strings and encodings (the dispatcher's).</summary>
    private readonly RequestRules _rules;
    /// <summary>The exchange being served; 0 between requests.</summary>
    private nint _exchange;
    /// <summary>The lane that the request began on, which counts it.</summary>
    private Lane _lane = null!;
    /// <summary>What the app was given of the current request, its HttpContext above all: cut off as the request ends (null between requests).</summary>
    private AppHttpContext<TContext>? _app;
    /// <summary>Hosting's context for the current request, created over the app's features.</summary>
    private TContext? _application;
    /// <summary>Whether hosting's context exists for the current request (TContext may be a struct).</summary>
    private bool _hasApplication;
    /// <summary>The answer's body, buffered: a short one in an array of the shared pool's, a longer one in <see cref="_buffer"/>'s. Returned at reset unless it stays for the next
    /// request (<see cref="KeptBody"/>).</summary>
    private byte[] _body = Array.Empty<byte>();
    /// <summary>What <see cref="_body"/> is of where the library can send from it: one of the lane's buffers. Null: it is an array of the shared pool's, or none.</summary>
    private AnswerBuffer? _buffer;
    /// <summary>How many octets of a body <see cref="_body"/> has room for.</summary>
    private int _room;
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
    /// <summary>Whether the request came over HTTP/2 or HTTP/3, whatever the app makes of <see cref="Protocol"/>.</summary>
    private bool _multiplexed;
    /// <summary>Whether it came over QUIC, in HTTP/3, likewise.</summary>
    private bool _isOverQuic;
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
    /// <summary>The answer's body as a writer: made as the app asks for it, and ended with the request (null: not asked for).</summary>
    private BodyWriter? _writer;
    /// <summary>The same as a stream.</summary>
    private BodyStream? _stream;
    /// <summary>The request's headers.</summary>
    private RequestHeaders _requestHeaders = new();
    /// <summary>Whether the app has them, and may hold them beyond its request.</summary>
    private bool _requestHeadersGiven;
    /// <summary>The dictionary that the app put in their place (null: none).</summary>
    private IHeaderDictionary? _replacedHeaders;
    /// <summary>The answer's headers.</summary>
    private ResponseHeaders _responseHeaders;
    /// <summary>Whether the app has these.</summary>
    private bool _responseHeadersGiven;
    /// <summary>The same as the library takes them, the last answer's until the next one's differ.</summary>
    private readonly AnswerFields _fields;
    /// <summary>The request's body as the app reads it: <see cref="_received"/>, or what the app put in its place (null: not
    /// asked for yet).</summary>
    private Stream? _requestBody;
    /// <summary>The stream over the worker's memory, which is ended before that memory is another request's, whatever the app
    /// wrapped around it. Made with the request where there is content, and not as the app first asks: so there is no
    /// moment at which one could be made over memory that is just being given back. Null: no content, and nobody asked.</summary>
    private RequestBody? _received;
    /// <summary>The types of the features that the app or its middleware set, or that were made as somebody asked: <see cref="_addedCount"/> of them. A list, for a request has none to
    /// six, and to compare so few pointers takes less than to hash one type.</summary>
    private Type?[] _addedTypes = new Type?[8];
    /// <summary>The features under each of them.</summary>
    private object?[] _added = new object?[8];
    /// <summary>How many there are.</summary>
    private int _addedCount;
    /// <summary>Whether the app had a part of hosting's own object, which nobody else's request may have then (<see cref="HostContext"/>).</summary>
    private bool _hostingLent;
    /// <summary>Whether hosting took its own object down whole, so that nothing of this request is left in it. False until it has: wherever a listener or a logger of the app's throws in
    /// between, the next request gets another one (<see cref="HostContext"/>).</summary>
    private bool _hostingIsDone;
    /// <summary>The answer's status.</summary>
    private int _statusCode = 200;
    /// <summary>The answer's reason phrase (null: the status' own).</summary>
    private string? _reasonPhrase;
    /// <summary>OnStarting callbacks, run last first when the answer starts, each taken off before it runs.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onStarting = new();
    /// <summary>OnCompleted callbacks, run last first after the answer, each taken off before it runs.</summary>
    private readonly List<(Func<object, Task> Callback, object State)> _onCompleted = new();
    /// <summary>The route values: routing's own, or made as somebody asks for them (null: neither).</summary>
    private RouteValueDictionary? _routeValues;
    /// <summary>The client's end of the request's connection, as the kernel said it.</summary>
    private HttpAsmAddress _peer;
    /// <summary>The client's address: <see cref="_peer"/>'s, once the app has asked for it, or what the app put in its place.</summary>
    private IPAddress? _remoteIpAddress;
    /// <summary>Whether the app put one there, null among them: <see cref="_peer"/> is not asked then.</summary>
    private bool _remoteIsSet;
    /// <summary>The server's address that the client reached: known where the server listens on one, else once the app has asked for it, or what the app put in its place.</summary>
    private IPAddress? _localIpAddress;
    /// <summary>Whether the app put one there, null among them: nobody is asked then.</summary>
    private bool _localIsSet;
    /// <summary>The connection's id, once the app has asked for it or set it.</summary>
    private string? _connectionId;
    /// <summary>What the connection's TLS agreed on, if it has any.</summary>
    private Handshake _handshake;
    /// <summary>What the server keeps with the connection (null: nothing, for its client showed no certificate).</summary>
    private ClientConnection? _client;
    /// <summary>What the app was told of the connection's TLS (null: it has not asked).</summary>
    private AppTls? _tls;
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
        _rules = dispatcher.Rules;
        _responseHeaders = new ResponseHeaders(_rules.AnswerEncoding);
        _fields = new AnswerFields(dispatcher.Options.AddServerHeader, _rules.AnswerEncoding);
        _finishLater = () => Resume(_dispatcher.Finishes);
        _completeLater = () => Resume(_dispatcher.Completes);
        Rest();                                 // (a new context starts as Reset leaves a returned one)
    }

    // ---- the request's life ------------------------------------------------------------------

    /// <summary>
    /// Points this context at a new exchange, and takes from the worker's memory what may be asked for behind the answer:
    /// the request line, the headers and who the client is. Called on the lane's thread, before anything else.
    /// </summary>
    /// <param name="exchange">The exchange the handler was given, or that the ring held.</param>
    /// <param name="lane">The calling thread's lane, which has counted the request in.</param>
    /// <returns><see cref="RequestFault.None"/>, or why no app may get the request. Then the caller answers it, and nothing but <see cref="Reset"/> may be called of this context.</returns>
    /// <remarks>An exception of the app's own RequestHeaderEncodingSelector goes to the caller: the request is that one's to answer, and this context no good any more.</remarks>
    public RequestFault Bind(nint exchange, Lane lane)
    {
        _exchange = exchange;
        _lane = lane;
        HasStarted = false;                     // (at rest it is one that has: Rest)
        _responseHeaders.IsReadOnly = false;
        Volatile.Write(ref _writable, true);    // (so that another thread that sees this sees an empty buffer too)
        AllowSynchronousIO = _dispatcher.Options.AllowSynchronousIO;        // (with each request: an app may change it while it runs)
        HttpAsmRequest* request = Native.ExchangeRequest(exchange);
        if (ReadRequestLine(request) is var line and not RequestFault.None)
            return line;
        if (_requestHeaders.Load(request, _rules) is var headers and not RequestFault.None)
            return headers;
        nuint length;
        byte* octets = Native.ExchangeBody(exchange, &length);
        if (length != 0)
        {
            if (_dispatcher.Options.Limits.MaxRequestBodySize == 0)
                return RequestFault.Content;
            _received = new RequestBody(octets, length, this);
        }
        // Content-Length above zero, chunked framing, or octets that the worker read: an HTTP/2 request may send DATA
        // without Content-Length.
        CanHaveBody = (request->Flags & Native.RequestChunked) != 0
            || ((request->Flags & Native.RequestContentLength) != 0 ? request->ContentLength > 0 : length > 0);
        HttpAsmAddress peer = default;          // (where the library does not know the client it writes nothing)
        if (Native.ExchangePeer(exchange, &peer) == 0)
        {
            _peer = peer;
            RemotePort = peer.Port;
        }
        _localIpAddress = _dispatcher.LocalAddress(peer);
        LocalPort = _dispatcher.LocalPort;
        if (_dispatcher.KeepsClients)
            _client = ClientConnection.Of(exchange);
        return RequestFault.None;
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
    /// The app's HttpContext, hosting's context over its features, then the app. An exception the app throws synchronously
    /// becomes a faulted task, as an async app's would.
    /// </summary>
    /// <returns>The app's task.</returns>
    private Task StartApplication()
    {
        try
        {
            _app = new AppHttpContext<TContext>(this);
            _application = _dispatcher.Application.CreateContext(_app);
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
    /// <exception cref="UnreachableException">The task succeeded: nobody asks about one that did.</exception>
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
            {
                _dispatcher.Application.DisposeContext(_application!, error);
                _hostingIsDone = true;
            }
        }
        catch (Exception e)
        {
            _dispatcher.Logger.LogError(e, "Disposing hosting's context threw.");
        }
        _dispatcher.Release(this, _lane);
    }

    /// <summary>Prepares the context for the next request: everything of the last one dropped, and what its app may hold still cut off.</summary>
    /// <param name="stays">Whether it stays with its thread, which has its next request at once: a small buffer of the body's
    /// stays with it then. False for one that goes to the pool, where thousands may rest for long.</param>
    internal void Reset(bool stays)
    {
        if (_lent || _room > (stays ? KeptBody : 0))
            LetGoOfBody();
        _bodyLength = 0;
        _exchange = 0;
        _lane = null!;
        _app?.End();                            // (from here on whoever kept a part of it is refused)
        _app = null;
        DotNets = null;
        Connection = null;
        _application = default;
        _hasApplication = false;
        if (!_hostingIsDone || _hostingLent || Factory is null)
            HostContext = default;
        _hostingIsDone = _hostingLent = false;
        Factory = null;
        // (Each ends here, or goes on as it is where nobody ever had it.)
        _writer?.End();
        _writer = null;
        _stream?.End();
        _stream = null;
        if (_requestHeadersGiven)
            _requestHeaders = _requestHeaders.Next();
        else
            _requestHeaders.Reset();
        if (_responseHeadersGiven)
            _responseHeaders = _responseHeaders.Next();
        else
            _responseHeaders.Reset();
        _requestHeadersGiven = _responseHeadersGiven = false;
        _replacedHeaders = null;
        // A query is mostly one request's own, and may have a token in it: it does not rest here, nor does what is long.
        if (_lastQuery.Length != 0 || _lastTarget.Length > KeptTarget)
        {
            _lastTarget = _lastPath = "/";
            _lastQuery = string.Empty;
            _lastForm = RequestTarget.Origin;
        }
        _fields.Reset();
        _requestBody = null;
        _received = null;
        if (_addedCount != 0)
        {
            _addedTypes.AsSpan(0, _addedCount).Clear();
            _added.AsSpan(0, _addedCount).Clear();
            _addedCount = 0;
        }
        OtherRequest = null;
        OtherResponse = null;
        OtherBody = null;
        OwnReplaced = false;
        _onStarting.Clear();
        _onCompleted.Clear();
        _routeValues = null;
        _peer = default;
        _remoteIpAddress = _localIpAddress = null;
        _remoteIsSet = _localIsSet = false;
        RemotePort = LocalPort = 0;
        _connectionId = null;
        _client = null;
        _tls = null;
        Endpoint = null;
        _statusCode = 200;
        _reasonPhrase = null;
        RequestAborted = default;
        _pending = null;
        _flowBefore = null;
        Rest();
    }

    /// <summary>
    /// Leaves the answer's side as it is between two requests: as one that has started, and that nobody may write to. So an app that
    /// goes on behind its answer, from a task that nobody awaited, is refused like one that comes too late, with a status, a header or
    /// content, and the next request finds nothing of it. (Behind the next <see cref="Bind"/> this object cannot tell it from that one's
    /// app. What the app was given can: all of it was cut off in <see cref="Reset"/>.)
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
    /// The library copies everything before it returns, but for a larger body, whose buffer is not this request's any more then
    /// (<see cref="AnswerBuffers"/>). A status or field the library refuses becomes a 500 with nothing else.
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
        if (!_head)
            _lane.Buffers.WasOf((int)length);
        int rc;
        if (_buffer is not null && length >= AnswerBuffers.Least && !_head)
        {
            // (Others get the buffer behind it but where the app has memory in it that it never counted: LetGoOfBody has the same.)
            rc = _lane.Buffers.Respond(_exchange, (ushort)status, _fields.Records, _fields.Count, _buffer, (int)length, again: !_lent, out bool kept);
            if (!kept)
                ForgetBody();
        }
        else
        {
            fixed (byte* body = _body)
                rc = Native.ExchangeRespond(_exchange, (ushort)status, _fields.Records, _fields.Count, body, length);
        }
        if (rc < 0 && rc != -22)
        {
            // A field or status the library refused (nothing was sent): the client gets a 500 instead.
            _dispatcher.Logger.LogError("The answer was refused by the library ({Code}); answering 500.", rc);
            Native.ExchangeRespond(_exchange, 500, null, 0, null, 0);
        }
    }

    /// <summary>Gives the app memory of the body buffer to write into: room for <paramref name="sizeHint"/> more octets at the least.</summary>
    /// <param name="caller">The writer that was asked (<see cref="ThrowUnlessWritable"/>).</param>
    /// <param name="sizeHint">The least the writer needs; 0 means any.</param>
    /// <returns>The free part of the buffer.</returns>
    /// <exception cref="ObjectDisposedException">The answer has left.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer.</exception>
    /// <exception cref="OverflowException">The answer would have more than 2 GiB.</exception>
    private Memory<byte> BodyMemory(BodyWriter caller, int sizeHint)
    {
        lock (_writing)
        {
            ThrowUnlessWritable(caller);
            return Room(sizeHint);
        }
    }

    /// <summary>
    /// Makes room in the body buffer for <paramref name="sizeHint"/> more octets. For who holds <see cref="_writing"/>.
    /// </summary>
    /// <param name="sizeHint">The least that is needed; 0 means any.</param>
    /// <returns>The free part of the buffer, lent (<see cref="_lent"/>).</returns>
    /// <exception cref="OverflowException">The answer would have more than 2 GiB.</exception>
    private Memory<byte> Room(int sizeHint)
    {
        int need = checked(_bodyLength + Math.Max(sizeHint, 1));
        if (need > _room)
            Grow(need);
        _given = _room - _bodyLength;
        _lent = true;
        return _body.AsMemory(_bodyLength, _given);
    }

    /// <summary>
    /// Puts what there is of the body into a larger buffer: at first an array of the shared pool's, which most answers fit into, and from there on, twice as large each time, one that the library can send
    /// from. Where the lane's last answer was long enough to be lent, such a one at once.
    /// </summary>
    /// <param name="need">How many octets the body is to have room for, more than it has.</param>
    /// <exception cref="OverflowException">No array is so long.</exception>
    private void Grow(int need)
    {
        AnswerBuffers buffers = _lane.Buffers;
        if (_room == 0)
        {
            if (need <= ShortBody && buffers.Usual == 0)
            {
                _body = ArrayPool<byte>.Shared.Rent(ShortBody);
                _room = _body.Length;
                return;
            }
            need = Math.Max(need, buffers.Usual);
        }
        AnswerBuffer larger = buffers.Rent(need);
        _body.AsSpan(0, _bodyLength).CopyTo(larger.Octets);
        if (_lent)
            // Somebody was given the rest of the smaller one and has not counted it yet. They may still write there, so no pool
            // gets it (LetGoOfBody), or the next who has it would find their octets among its own. And they may count it yet, in the larger one, where
            // only its last user has written so far, for another client maybe: so that is wiped.
            larger.Octets.AsSpan(_bodyLength).Clear();
        LetGoOfBody();                          // (its buffer may be the very next that somebody asks for: nothing of it is read any more)
        _body = larger.Octets;
        _buffer = larger;
        _room = larger.Room;
    }

    /// <summary>Gives the body's buffer back to whose it is, but where the app has memory in it that it never counted, and may still write there: then nobody gets it again but the collector.</summary>
    private void LetGoOfBody()
    {
        if (!_lent && _buffer is not null)
            _lane.Buffers.Return(_buffer);
        else if (!_lent && _room != 0)
            ArrayPool<byte>.Shared.Return(_body);
        ForgetBody();
    }

    /// <summary>The body has no buffer any more.</summary>
    private void ForgetBody()
    {
        _body = Array.Empty<byte>();
        _buffer = null;
        _room = 0;
    }

    /// <summary>Counts octets the app wrote into <see cref="BodyMemory"/>.</summary>
    /// <param name="caller">The writer that was told so.</param>
    /// <param name="count">How many.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="count"/> is negative, or more than the memory that was given: what lies
    /// behind it is this process' own. (Until 2026-12-28 it was sent.)</exception>
    /// <exception cref="InvalidOperationException">With them there are more than the app announced in Content-Length, or the answer has
    /// started with a status that has no content.</exception>
    /// <exception cref="ObjectDisposedException">The writer's request is over, and this is another one.</exception>
    private void BodyAdvance(BodyWriter caller, int count)
    {
        lock (_writing)
        {
            if (!ReferenceEquals(caller, _writer))
                throw HasLeft();                // (or it would count what this request's app was given and has not written yet)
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
    /// <param name="caller">The stream or the writer that they were written to.</param>
    /// <param name="octets">The octets.</param>
    /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer; or these are more than it announced in Content-Length; or
    /// the answer's status has no content.</exception>
    private void BodyWrite(object caller, ReadOnlySpan<byte> octets)
    {
        ThrowUnlessWritable(caller);
        if (!HasStarted)
            RunOnStarting();
        lock (_writing)
        {
            ThrowUnlessWritable(caller);        // (again: a callback may have completed the answer, or the app have ended meanwhile)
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

    /// <summary>Refuses a write that comes too late: behind its own answer, or in the middle of another request, where a call of a task that nobody
    /// awaited may arrive that began in this one's stream or writer before that was cut off. Exact for who holds <see cref="_writing"/>.</summary>
    /// <param name="caller">The stream or the writer that was called.</param>
    /// <exception cref="ObjectDisposedException">The answer has left, or it was another request's.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer.</exception>
    private void ThrowUnlessWritable(object caller)
    {
        // (In this order. A request's stream and writer are let go of before another request can be written to, so whoever finds here that something may be
        // written finds that one's behind it, or none.)
        if (!Volatile.Read(ref _writable) || (!ReferenceEquals(caller, _writer) && !ReferenceEquals(caller, _stream)))
            throw HasLeft();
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
    /// <returns>Why no app may get the request: its path (<see cref="RequestTarget.Split"/>) or its :scheme; or <see cref="RequestFault.None"/>.</returns>
    private RequestFault ReadRequestLine(HttpAsmRequest* r)
    {
        _head = r->MethodId == 2;
        _multiplexed = r->Version >= 20;
        _isOverQuic = r->Version >= 30;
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
        Protocol = r->Version switch { 20 => "HTTP/2", 30 => "HTTP/3", 10 => "HTTP/1.0", _ => "HTTP/1.1" };
        _handshake.Read(Native.ExchangeTls(_exchange));
        Scheme = _handshake.Version != 0 ? "https" : "http";
        // (CONNECT has no :scheme, and HTTP/1.1 none of its own: a target's that is a whole URI changes nothing, as on Kestrel.)
        if (_multiplexed && r->SchemeLength != 0 && !Ascii.EqualsIgnoreCase(new ReadOnlySpan<byte>(r->Scheme, (int)r->SchemeLength), Scheme))
        {
            string other = Encoding.Latin1.GetString(r->Scheme, (int)r->SchemeLength);
            if (!_rules.TakesAnyScheme || !Uri.CheckSchemeName(other))
                return RequestFault.OtherScheme;
            Scheme = other;
        }
        var target = new ReadOnlySpan<byte>(r->Target, (int)r->TargetLength);
        // (By the form as well: "a:1" is an authority behind CONNECT. A target with anything but ASCII is made anew each time.)
        if (r->TargetForm != _lastForm || !_rules.KeepsStrings || !Ascii.Equals(target, _lastTarget))
        {
            _lastForm = r->TargetForm;
            _lastTarget = Encoding.Latin1.GetString(target);
            if (!RequestTarget.Split(target, _lastForm, _lastTarget, out _lastPath, out _lastQuery))
            {
                _lastTarget = string.Empty;     // (no request has this one: so the same path is judged again, and refused again)
                return RequestFault.ZeroInPath;
            }
        }
        RawTarget = _lastTarget;
        Path = _lastPath;
        QueryString = _lastQuery;
        PathBase = string.Empty;
        return RequestFault.None;
    }

    // ---- what the app's HttpContext finds here -------------------------------------------------------

    /// <summary>The server's own factory, where hosting asked that for the request's HttpContext. Null: the app has a factory of its own, whose HttpContext goes
    /// by the features alone.</summary>
    internal ServerHttpContextFactory? Factory { get; set; }

    /// <summary>
    /// Hosting's own object for a request, which hosting finds again with the next one. Kept only where hosting has taken it down whole, and no app can have a part of it: .NET's own
    /// HttpContext, which an app's own factory may make, would hang on it and be used again; and so would the activity and the metrics' tags that hosting lends an app as
    /// features. Otherwise the next request has one of its own.
    /// </summary>
    internal TContext? HostContext { get; set; }

    /// <summary>.NET's own HttpContext over the request's features, for what the server's leaves to it (null: nobody asked). Here and not in the app's, which each request pays for.</summary>
    internal DefaultHttpContext? DotNets { get; set; }

    /// <summary>What the app is told of its connection (null: it did not ask).</summary>
    internal AppConnection<TContext>? Connection { get; set; }

    /// <summary>The app's own feature for the request (null: it is the server's).</summary>
    internal IHttpRequestFeature? OtherRequest { get; private set; }

    /// <summary>The app's own feature for the answer (null: it is the server's).</summary>
    internal IHttpResponseFeature? OtherResponse { get; private set; }

    /// <summary>The app's own feature for the answer's content, a compressing one say (null: it is the server's).</summary>
    internal IHttpResponseBodyFeature? OtherBody { get; private set; }

    /// <summary>Whether any of the server's own features was ever replaced during this request. Until then nobody has to look among the added ones for them.</summary>
    internal bool OwnReplaced { get; private set; }

    /// <summary>Bumped with every feature that is set, so that .NET's own objects, which remember what they found, notice a change. (It goes on from request to
    /// request: only that it differs matters.)</summary>
    internal int Revision { get; private set; }

    /// <summary>A feature that was added, in the place of the server's own or beside them.</summary>
    /// <param name="key">Its type.</param>
    /// <returns>The feature; null where there is none.</returns>
    internal object? Added(Type key)
    {
        Type?[] types = _addedTypes;
        for (int i = 0; i < _addedCount; i++)
            if (ReferenceEquals(types[i], key))
                return _added[i];
        return null;
    }

    /// <summary>Every feature that was added.</summary>
    /// <returns>A new list of them, by type.</returns>
    internal List<KeyValuePair<Type, object>> AllAdded()
    {
        var all = new List<KeyValuePair<Type, object>>(_addedCount + 9);
        for (int i = 0; i < _addedCount; i++)
            all.Add(new KeyValuePair<Type, object>(_addedTypes[i]!, _added[i]!));
        return all;
    }

    /// <summary>Adds a feature, puts it in the place of the one that is there, or takes an added one away.</summary>
    /// <param name="key">Its type.</param>
    /// <param name="feature">The feature; null takes the added one away, and the server's own, if there is one, is in force again.</param>
    /// <param name="isOwn">Whether the server has one of this type itself.</param>
    /// <exception cref="InvalidCastException">It takes the place of the request's or the answer's feature, and is none.</exception>
    internal void Add(Type key, object? feature, bool isOwn)
    {
        if (isOwn)
        {
            // (These three each property of the app's request and response goes by: so they need not be looked for.)
            if (key == typeof(IHttpRequestFeature))
                OtherRequest = (IHttpRequestFeature?)feature;
            else if (key == typeof(IHttpResponseFeature))
                OtherResponse = (IHttpResponseFeature?)feature;
            else if (key == typeof(IHttpResponseBodyFeature))
                OtherBody = (IHttpResponseBodyFeature?)feature;
            OwnReplaced = true;
        }
        else if (key == typeof(IHttpActivityFeature) || key == typeof(IHttpMetricsTagsFeature))
            _hostingLent = true;
        Revision++;
        int at = 0;
        while (at < _addedCount && !ReferenceEquals(_addedTypes[at], key))
            at++;
        if (feature is null)
        {
            if (at == _addedCount)
                return;
            // (The last one takes its place: nobody is promised an order.)
            _addedCount--;
            (_addedTypes[at], _added[at]) = (_addedTypes[_addedCount], _added[_addedCount]);
            (_addedTypes[_addedCount], _added[_addedCount]) = (null, null);
            return;
        }
        if (at == _addedCount)
        {
            if (at == _added.Length)
            {
                Array.Resize(ref _addedTypes, at * 2);
                Array.Resize(ref _added, at * 2);
            }
            _addedTypes[at] = key;
            _addedCount++;
        }
        _added[at] = feature;
    }

    /// <summary>A header of the request's, by the feature that is in force. Nobody is given the collection for it (<see cref="GivenRequestHeaders"/>).</summary>
    /// <param name="name">Its name.</param>
    /// <returns>Its values.</returns>
    internal StringValues RequestField(string name) =>
        OtherRequest is { } other ? other.Headers[name] : _replacedHeaders is { } replaced ? replaced[name] : _requestHeaders[name];

    /// <summary>The request's Content-Length, likewise.</summary>
    internal long? RequestContentLength =>
        OtherRequest is { } other ? other.Headers.ContentLength : _replacedHeaders is { } replaced ? replaced.ContentLength : _requestHeaders.ContentLength;

    /// <summary>The answer's headers, by the feature that is in force, for a look or a change of the server's own objects. Footgun: never hand them to an app, which gets <see
    /// cref="GivenResponseHeaders"/>, for these are the next answer's as well where nobody was given them.</summary>
    internal IHeaderDictionary ResponseFields => OtherResponse is { } other ? other.Headers : _responseHeaders;

    // ---- IHttpRequestFeature -------------------------------------------------------------------------

    /// <summary>The request's version ("HTTP/2"), or what the app made of it, as with each of these.</summary>
    public string Protocol { get; set; } = "HTTP/1.1";
    /// <summary>"https" or "http".</summary>
    public string Scheme { get; set; } = "http";
    /// <summary>The request's method.</summary>
    public string Method { get; set; } = HttpMethods.Get;
    /// <summary>What a middleware took off the path's front; none at first.</summary>
    public string PathBase { get; set; } = string.Empty;
    /// <summary>The target's path, decoded.</summary>
    public string Path { get; set; } = "/";
    /// <summary>The target's query, raw, with its question mark.</summary>
    public string QueryString { get; set; } = string.Empty;
    /// <summary>The target as it came.</summary>
    public string RawTarget { get; set; } = "/";

    /// <summary>
    /// The request's headers (<see cref="RequestHeaders"/>), or the dictionary that the app put in their place. Whoever asks for them may keep them: the next request
    /// has others then.
    /// </summary>
    public IHeaderDictionary GivenRequestHeaders
    {
        get
        {
            if (_replacedHeaders is not null)
                return _replacedHeaders;
            _requestHeadersGiven = true;
            return _requestHeaders;
        }
        set => _replacedHeaders = value;
    }

    /// <summary>
    /// The request's body: a stream over the octets the worker read (<see cref="RequestBody"/>), readable until the answer
    /// leaves, which is once the app has finished. Asked for behind the answer for the first time, it is one that has ended.
    /// </summary>
    public Stream RequestContent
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

    /// <summary>Whether the app may read and write the contents synchronously: the option's word, unless the app changes it for its request.</summary>
    public bool AllowSynchronousIO { get; set; }

    /// <summary>The client's disconnect is not reported yet (P2): the token never fires.</summary>
    public CancellationToken RequestAborted { get; set; }

    /// <summary>Aborting needs the library's resets (P2); until then the app's request runs to its end.</summary>
    public void Abort() { }

    // ---- IHttpConnectionFeature -----------------------------------------------------------------------------

    /// <summary>
    /// The client's address: the other end of the connection, or what the app put in its place for this request, as UseForwardedHeaders does with
    /// what a proxy says. The same behind the answer as before it. An IPv4 client's is mapped to IPv6 (::ffff:203.0.113.7) where the server listens on every address of
    /// both families, as on Kestrel, over TCP there as here (<see cref="MapsIPv4"/>).
    /// </summary>
    /// <remarks>
    /// Until 2026-12-28 there was none, and null is no harmless answer: it is what an app gets of a server without a network, a test's. So
    /// UseForwardedHeaders does not ask whether such a client is a known proxy, and believed everyone's X-Forwarded-For.
    /// </remarks>
    public IPAddress? RemoteIpAddress
    {
        get => _remoteIpAddress ?? (_remoteIsSet ? null : _remoteIpAddress = MapsIPv4 ? _peer.ToIPAddress()?.MapToIPv6() : _peer.ToIPAddress());
        set
        {
            _remoteIpAddress = value;
            _remoteIsSet = true;
        }
    }

    /// <summary>The client's port, or what the app put in its place for this request.</summary>
    public int RemotePort { get; set; }

    /// <summary>The server's address that the client reached, or what the app put in its place for this request. Mapped to IPv6 where <see cref="RemoteIpAddress"/> is.</summary>
    /// <remarks>
    /// Where the server listens on every address, the library is asked for it as the app asks for the first time, a system call over TCP. So behind the answer there is one only if the app asked before, and none either where the
    /// client had left by then. (Kestrel has the kernel say it with each connection, before anybody asks. Until 2027-01-01 it was null wherever the server listens on every address.)
    /// </remarks>
    public IPAddress? LocalIpAddress
    {
        get => _localIpAddress ?? (_localIsSet ? null : _localIpAddress = ReachedAddress());
        set
        {
            _localIpAddress = value;
            _localIsSet = true;
        }
    }

    /// <summary>Asks the library which of this machine's addresses the request's client speaks to.</summary>
    /// <returns>The address, a new object each time; null: the answer has left, or the client.</returns>
    private IPAddress? ReachedAddress()
    {
        HttpAsmAddress local;
        // (The exchange may be asked only until it is answered, and a task of the app's that nobody awaited may ask at any time: no answer leaves while this lock is held.)
        lock (_writing)
            if (!_writable || Native.ExchangeLocal(_exchange, &local) != 0)
                return null;
        return MapsIPv4 ? local.ToIPAddress()?.MapToIPv6() : local.ToIPAddress();
    }

    /// <summary>Whether an IPv4 address of this request's connection is said mapped into IPv6: over TCP, where the server listens for both families. Over QUIC Kestrel says it as it is wherever the server listens, and so does this one.</summary>
    private bool MapsIPv4 => _dispatcher.MapsIPv4 && !_isOverQuic;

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

    // ---- ITlsConnectionFeature, ITlsHandshakeFeature, ITlsApplicationProtocolFeature ---------------------------

    /// <summary>What the app is told of its connection's TLS, whatever it made of <see cref="Scheme"/>: made as it asks, one for the request. Null: the connection has none.</summary>
    internal AppTls? Tls => _tls ??= _handshake.Version == 0 ? null : new AppTls(in _handshake, _client?.Certificate);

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
    /// <summary>The answer's headers. Whoever asks for them may keep them: the next answer has others then.</summary>
    public IHeaderDictionary GivenResponseHeaders
    {
        get
        {
            _responseHeadersGiven = true;
            return _responseHeaders;
        }
    }
    /// <summary>Whether the answer has started: its status and headers stand. True between two requests.</summary>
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

    /// <summary>The answer's body as a stream: the same one until the request ends, and it with that. Asked for the first time behind the answer, it is
    /// one that has ended, and is not kept: between two requests it would be the next one's.</summary>
    public Stream Stream => _writable ? _stream ??= new BodyStream(this) : _stream ?? new BodyStream(null);

    /// <summary>The answer's body as a writer, by the same rules.</summary>
    public PipeWriter Writer => _writable ? _writer ??= new BodyWriter(this) : _writer ?? new BodyWriter(null);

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
        SendFileFallback.SendFileAsync(Stream, path, offset, count, cancellationToken);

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

    // ---- IEndpointFeature, IRouteValuesFeature -------------------------------------------------------------

    /// <summary>What routing chose to answer the request (null: nothing yet, or nothing fits).</summary>
    public Endpoint? Endpoint { get; set; }

    /// <summary>What routing took out of the path.</summary>
    public RouteValueDictionary RouteValues
    {
        get => _routeValues ??= new RouteValueDictionary();
        set => _routeValues = value;
    }

    // ---- the body's writer and stream ---------------------------------------------------------------------

    /// <summary>What a write gets that comes behind the answer.</summary>
    /// <returns>The exception, to be thrown.</returns>
    private static ObjectDisposedException HasLeft() => new("HttpResponse", "The answer has left: nothing can be written behind it.");

    /// <summary>
    /// The answer's body as a <see cref="PipeWriter"/> over the context's buffer: a flush starts the
    /// answer (OnStarting) and sends nothing until the app's task completes (the answer is whole).
    /// </summary>
    /// <param name="owner">The request's context; null makes a writer whose request is over.</param>
    private sealed class BodyWriter(RequestContext<TContext>? owner) : PipeWriter
    {
        /// <summary>The request's context, until the request ends: what the context does then is no business of who holds this.</summary>
        private RequestContext<TContext>? _owner = owner;

        /// <summary>The same for a call that needs it.</summary>
        /// <exception cref="ObjectDisposedException">The request is over.</exception>
        private RequestContext<TContext> Owner => _owner ?? throw HasLeft();

        /// <summary>Ends the writer with its request.</summary>
        internal void End() => _owner = null;

        /// <summary>Counts octets written into the memory handed out.</summary>
        /// <param name="bytes">How many.</param>
        /// <exception cref="ArgumentOutOfRangeException">Negative, or more than that memory.</exception>
        /// <exception cref="InvalidOperationException">More than was announced, or the status has no content.</exception>
        /// <exception cref="ObjectDisposedException">The request is over.</exception>
        public override void Advance(int bytes) => Owner.BodyAdvance(this, bytes);

        /// <summary>Room for at least <paramref name="sizeHint"/> octets.</summary>
        /// <param name="sizeHint">The least needed; 0 means any.</param>
        /// <returns>Memory to write into, until the next call of this writer's.</returns>
        /// <exception cref="ObjectDisposedException">The answer has left.</exception>
        /// <exception cref="InvalidOperationException">The answer was completed.</exception>
        public override Memory<byte> GetMemory(int sizeHint = 0) => Owner.BodyMemory(this, sizeHint);

        /// <summary>As <see cref="GetMemory"/>.</summary>
        /// <param name="sizeHint">The least needed.</param>
        /// <returns>Memory to write into.</returns>
        /// <exception cref="ObjectDisposedException">The answer has left.</exception>
        /// <exception cref="InvalidOperationException">The answer was completed.</exception>
        public override Span<byte> GetSpan(int sizeHint = 0) => Owner.BodyMemory(this, sizeHint).Span;

        /// <summary>Starts the answer; the octets stay buffered.</summary>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed flush, or a faulted one if an OnStarting callback failed or the request is over.</returns>
        public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                Owner.StartIfNeeded();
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
                Owner.BodyWrite(this, source.Span);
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

        /// <summary>The app is done writing; the answer leaves with the app's task. Behind the request there is nothing left to be done with.</summary>
        /// <param name="exception">Not looked at, as on Kestrel: what was written is the answer, whatever ended it. An app that wants its client
        /// to know throws.</param>
        /// <exception cref="InvalidOperationException">There is less than the app announced.</exception>
        /// <exception cref="ObjectDisposedException">An OnStarting callback failed.</exception>
        public override void Complete(Exception? exception = null) =>
            _owner?.CompleteAsync().GetAwaiter().GetResult();       // (which is over when it returns)

        /// <inheritdoc/>
        public override bool CanGetUnflushedBytes => true;

        /// <summary>Nothing is held back from a flush.</summary>
        public override long UnflushedBytes => 0;
    }

    /// <summary>
    /// The answer's body as a write-only <see cref="Stream"/> over the same buffer. A write starts the
    /// answer, as a Kestrel stream write does.
    /// </summary>
    /// <param name="owner">The request's context; null makes a stream whose request is over.</param>
    private sealed class BodyStream(RequestContext<TContext>? owner) : Stream
    {
        /// <summary>The request's context, until the request ends (as the writer's).</summary>
        private RequestContext<TContext>? _owner = owner;

        /// <summary>The same for a call that needs it.</summary>
        /// <exception cref="ObjectDisposedException">The request is over.</exception>
        private RequestContext<TContext> Owner => _owner ?? throw HasLeft();

        /// <summary>Ends the stream with its request.</summary>
        internal void End() => _owner = null;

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
        /// <exception cref="ObjectDisposedException">The request is over, or an OnStarting callback failed.</exception>
        public override void Flush()
        {
            RequireSynchronous();
            Owner.StartIfNeeded();
        }

        /// <summary>Starts the answer.</summary>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>A completed task, or a faulted one if a callback threw or the request is over.</returns>
        public override Task FlushAsync(CancellationToken cancellationToken) =>
            _owner is { } context ? context.StartAsync(cancellationToken) : Task.FromException(HasLeft());

        /// <summary>Appends octets (synchronously: refused unless AllowSynchronousIO).</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="offset">Where they start.</param>
        /// <param name="count">How many.</param>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed; or these octets are not (<see cref="BodyWrite"/>).</exception>
        /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
        public override void Write(byte[] buffer, int offset, int count)
        {
            RequireSynchronous();
            Owner.BodyWrite(this, buffer.AsSpan(offset, count));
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
                Owner.BodyWrite(this, buffer.AsSpan(offset, count));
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
                Owner.BodyWrite(this, buffer.Span);
                return ValueTask.CompletedTask;
            }
            catch (Exception e)
            {
                return ValueTask.FromException(e);
            }
        }

        /// <summary>Refuses synchronous I/O unless the app allowed it, with Kestrel's message.</summary>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
        /// <exception cref="ObjectDisposedException">The request is over.</exception>
        private void RequireSynchronous()
        {
            if (!Owner.AllowSynchronousIO)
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
