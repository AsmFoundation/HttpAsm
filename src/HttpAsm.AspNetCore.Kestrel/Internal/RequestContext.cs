using System.Diagnostics;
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
/// <para>In four files: the request and its life here, how the answer is made and leaves in RequestContext.Answer.cs, what the app writes it through in RequestContext.Writers.cs, and what becomes of a request that its client or its app lets go of in RequestContext.Aborts.cs.</para>
/// </remarks>
internal sealed unsafe partial class RequestContext<TContext> : IHttpBodyControlFeature, IThreadPoolWorkItem, AppRuns.IKeeps
    where TContext : notnull
{
    /// <summary>The longest target that is remembered for the next request.</summary>
    private const int KeptTarget = 256;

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
    /// <summary>Whether the client asked with HEAD, whatever the app makes of <see cref="Method"/>: the answer has no content, and
    /// says how long GET's would be.</summary>
    private bool _head;
    /// <summary>Whether the request came over HTTP/2 or HTTP/3, whatever the app makes of <see cref="Protocol"/>.</summary>
    private bool _multiplexed;
    /// <summary>Whether it came over QUIC, in HTTP/3, likewise.</summary>
    private bool _isOverQuic;
    /// <summary>Whether it is an HTTP/1.0 client's, which knows no chunks: an answer without a length ends with the connection there.</summary>
    private bool _isHttp10;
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
    /// <summary>Goes on behind OnStarting callbacks that were not over as the app was; cached likewise.</summary>
    private readonly Action _answerLater;
    /// <summary>Goes on behind an OnCompleted callback that was not over when it returned; cached likewise.</summary>
    private readonly Action _completeLater;
    /// <summary>The app's task while it runs asynchronously, then the OnStarting callbacks', and after the answer an OnCompleted callback's.</summary>
    private Task? _pending;
    /// <summary>The flow that the request goes on in behind <see cref="_pending"/> (<see cref="Await"/>). Null: nothing is awaited, or the app lets nothing flow.</summary>
    private ExecutionContext? _flow;
    /// <summary>The request's flow as it was before its OnCompleted callbacks, for hosting's end of the request behind them (null: there were none, or the app lets nothing flow).</summary>
    private ExecutionContext? _flowBefore;
    /// <summary>What the app failed with, while callbacks run behind it, and for hosting's end of the request (null: nothing).</summary>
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
        _answerLater = () => Resume(_dispatcher.Answers);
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
        _firstOn = lane.ThreadId;
        Open(deferred: !lane.OnWorker);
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
    /// The app runs inside <see cref="ExecutionContext.Run"/> with the lane's own clean context
    /// (<see cref="Lane.Clean"/>), so nothing that it sets there stays for the next request.
    /// </remarks>
    public void RunInlined()
    {
        Lane lane = _lane;                      // (behind the run this object may be another request's)
        ExecutionContext.Run(lane.Clean, _dispatcher.Starts, this);
        if (lane.Kept is not null)              // (the app has ended what another request waited for, and that one went on right here)
            AppRuns.Over(ref lane.Kept);
    }

    /// <summary>
    /// Runs the app from the calling thread and finishes the request: inline when the app completed
    /// synchronously, else once its task completes. What it has flushed by then leaves before that (<see cref="GoesOn"/>).
    /// </summary>
    internal void Start()
    {
        Task processing = StartApplication();
        if (GoesOn(processing))
            Await(processing, _finishLater);
        else
            Finish(processing);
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
    /// <param name="goOn">What goes on: <see cref="_finishLater"/>, <see cref="_answerLater"/> or <see cref="_completeLater"/>.</param>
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
    /// <see cref="HttpAsmServerOptions.OffloadToThreadPool"/>): runs the request, in the lane's flow as elsewhere, for that has the mark by which the end of a run is known (<see cref="AppRuns"/>).</summary>
    void IThreadPoolWorkItem.Execute()
    {
        _firstOn = Environment.CurrentManagedThreadId;
        ExecutionContext.Run(_lane.Clean, _dispatcher.Starts, this);
    }

    /// <summary>Goes on with a request whose app task completed asynchronously, in the request's flow (<see cref="Await"/>).</summary>
    internal void FinishPending()
    {
        Task processing = _pending!;
        _pending = null;
        Finish(processing);
    }

    /// <summary>Goes on behind the OnStarting callbacks that were awaited behind the app, in the request's flow.</summary>
    internal void AnswerPending()
    {
        Exception? error = _error;
        _pending = null;
        _error = null;
        Answer(error);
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
    /// The app is done, on whichever thread: the answer starts if it has not (OnStarting), and the request goes to its end (<see cref="Answer"/>): the answer handed
    /// to the worker, the OnCompleted callbacks run, hosting's context disposed, this context returned.
    /// Never throws. Any of that may come later, from another thread: a callback that is not over yet is awaited, before the answer as behind it (<see
    /// cref="Complete"/>).
    /// </summary>
    /// <param name="processing">The app's completed task.</param>
    private void Finish(Task processing)
    {
        Exception? error = processing.IsCompletedSuccessfully ? null : FailureOf(processing);
        // (A write that nobody awaited may have callbacks under way: the answer is none of this object's business before they are over, for what goes on behind them goes on in this request.)
        Task? starting = _starting is { IsCompleted: false } ? _starting : error is null && _failure is null ? Starting() : null;
        if (starting is null || !GoesOn(starting))
        {
            Answer(error);
            return;
        }
        _error = error;
        Await(starting, _answerLater);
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
            // (An app whose client is gone ends so, as it should, and nothing is wrong with it.)
            _wasTold = e is OperationCanceledException or IOException && IsAborted();
            if (_wasTold)
                _dispatcher.Logger.LogDebug(e, "The request was aborted, and the application let go of it.");
            else
                _dispatcher.Logger.LogError(e, "An unhandled exception was thrown by the application.");
            return e;
        }
        throw new UnreachableException("a task that did not succeed throws");
    }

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
        if (_word != 0)
        {
            _lane.Words.TakeBack(_word);
            _word = 0;
        }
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
        _trailerFields?.Reset();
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
        ForgetAborts();
        _pending = null;
        _flowBefore = null;
        Rest();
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
        _isHttp10 = r->Version == 10;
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

    // ---- IHttpBodyControlFeature --------------------------------------------------------------------------

    /// <summary>Whether the app may read and write the contents synchronously: the option's word, unless the app changes it for its request.</summary>
    public bool AllowSynchronousIO { get; set; }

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
        // (The exchange may be asked only until it is answered, which an app's may be that goes on, and a task of the app's that nobody awaited may ask at any time: no answer leaves while this lock is held.)
        using (Hold())
            if (!_writable || _answered || Native.ExchangeLocal(_exchange, &local) != 0)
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

    /// <summary>The answer's status. Once the answer has started it stands: a change would be told to nobody, or, while nothing of the answer has left,
    /// change one whose OnStarting callbacks have seen the other.</summary>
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
    /// <summary>The answer's reason phrase; it stands with the status. (The library sends its own for the status, and not
    /// this one.)</summary>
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

    /// <summary>Whether the answer may have fields behind its content, and the request's stream may be reset with a code: over HTTP/2 and HTTP/3. Over HTTP/1.1 Kestrel has neither feature, and an app asks for that.</summary>
    internal bool IsMultiplexed => _multiplexed;

    // ---- IEndpointFeature, IRouteValuesFeature -------------------------------------------------------------

    /// <summary>What routing chose to answer the request (null: nothing yet, or nothing fits).</summary>
    public Endpoint? Endpoint { get; set; }

    /// <summary>What routing took out of the path.</summary>
    public RouteValueDictionary RouteValues
    {
        get => _routeValues ??= new RouteValueDictionary();
        set => _routeValues = value;
    }
}
