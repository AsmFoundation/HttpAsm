using System.Buffers;
using System.IO.Pipelines;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <content>
/// The answer: what the app writes, and how that leaves.
/// <para>Whole, where the app waits for nothing once it has begun to write, as most do: in one call, with the content's length (<see cref="Respond"/>). What an app flushes is kept with what follows until its run is over (<see cref="AppRuns"/>), for
/// ASP.NET Core's own JSON ends with a flush, and every such answer would be two pieces for it.</para>
/// <para>In parts, where it waits for something behind a flush: what it has written leaves then, the head with the first part (<see cref="SendPart"/>). And before that, once it has written more than may wait, or has been at work for long.</para>
/// <para>An app that is faster than its client is held up as on Kestrel: a write is over once no more than so much of the answer waits (<see cref="Dispatcher.MostWaiting"/>).</para>
/// </content>
internal sealed partial class RequestContext<TContext>
{
    /// <summary>The longest answer that is kept in an array of the shared pool's between two requests of a thread: most
    /// answers fit, and renting one for each took longer than to write it. (One a thread, so that it may be a larger answer's as well: a short one that came into it gives nothing back.)</summary>
    private const int KeptBody = 65536;

    /// <summary>The array that an answer begins in where the last one was short: as much as the framework's own writers ask for at a time.</summary>
    private const int ShortBody = 4096;

    /// <summary>What the library says of a part whose client is gone, or wants no more of the answer: -EPIPE.</summary>
    private const long NobodyTakesIt = -32;

    /// <summary>What Kestrel tells an app that reads its request's content behind an answer that the app itself has broken off.</summary>
    private const string AbortedByApp = "The connection was aborted by the application.";

    /// <summary>The same where it did so by ending its wait for the client.</summary>
    private const string AbortedByToken = "The connection or stream was aborted because a write operation was aborted with a CancellationToken.";

    /// <summary>Content that the app has written and that has not left, from <see cref="_bodyStart"/> to <see cref="_bodyLength"/>: in an array of the shared pool's, or, where it got longer, in <see cref="_buffer"/>'s. Returned at reset unless it stays for
    /// the next request (<see cref="KeptBody"/>).</summary>
    private byte[] _body = Array.Empty<byte>();
    /// <summary>What <see cref="_body"/> is of where the library can send from it: one of the lane's buffers. Null: it is an array of the shared pool's, or none.</summary>
    private AnswerBuffer? _buffer;
    /// <summary>How many octets of a body <see cref="_body"/> has room for.</summary>
    private int _room;
    /// <summary>Where in <see cref="_body"/> that begins which has not left. 0, but behind a part that left while the app had memory of this very array (<see cref="_lent"/>).</summary>
    private int _bodyStart;
    /// <summary>Where it ends: the next octets are written here.</summary>
    private int _bodyLength;
    /// <summary>How many octets behind that the app was given to write into: the most that it may count as written
    /// (<see cref="BodyAdvance"/>). More would send what lies behind the buffer in this process' memory.</summary>
    private int _given;
    /// <summary>Whether the app has memory of <see cref="_body"/>'s that it has not counted yet. One that ends so may still write
    /// there, so the buffer is nobody's from then on (<see cref="Reset"/>).</summary>
    private bool _lent;
    /// <summary>How many octets were written since the app last flushed: what its writer says (<see cref="PipeWriter.UnflushedBytes"/>), and by which .NET's JSON decides when to flush.</summary>
    private long _unflushed;
    /// <summary>The octets of content that have left in parts.</summary>
    private long _sent;
    /// <summary>Held over every change of the answer's buffer, of what is counted of it and of how it leaves, and as writing ends (<see cref="Close"/>): a write that another
    /// thread is in the middle of is over before the answer is read, and none begins behind that; and parts leave in the order in which they were written. Taken by <see cref="Hold"/>. Footgun: never call the app's own code
    /// under it, an OnStarting callback or its log (<see cref="LogError"/>): that may write, or wait for a thread that does, and would wait for good.</summary>
    private readonly ShortLock _writing = new();
    /// <summary>What is to be logged once nobody holds that any more (null: nothing).</summary>
    private Action? _unsaid;
    /// <summary>Whether something may be written: from <see cref="Bind"/> until the app is done. What an app writes behind that,
    /// from a task that nobody awaited, would stand at the front of the next request's answer.</summary>
    private bool _writable;
    /// <summary>Whether the app said that its answer is whole (<see cref="CompleteAsync"/>): nothing may follow, and what fails
    /// behind it spoils it no more.</summary>
    private bool _completed;
    /// <summary>What fails the answer whatever the app does next (null: nothing): an OnStarting callback that threw, a writer that the app ended with an error, or a part that the library refused.</summary>
    private Exception? _failure;

    /// <summary>Whether the app runs for the first time still: from the request's beginning until it waits for something or is over, on the thread that has the request (<see cref="_firstOn"/>).</summary>
    private bool _runsFirst;
    /// <summary>That thread, by its managed number.</summary>
    private int _firstOn;
    /// <summary>Whether what the app flushes is kept with what follows until its run is over: unless it asks for no such thing (<see cref="DisableBuffering"/>), or was found to go on for long behind a flush (<see cref="Caretaker"/>).</summary>
    private bool _gathers;
    /// <summary>Whether something that the app flushed is kept so.</summary>
    private bool _flushed;
    /// <summary>Whether that is to leave as the app's first run ends: it was flushed in that, or could not leave where it was to (<see cref="MayLeave"/>).</summary>
    private bool _isOwed;
    /// <summary>Whether it is another run that is to tell of its end (<see cref="AppRuns.EndIsHeardOf"/>).</summary>
    private bool _isHeardOf;
    /// <summary>What is to be over before the answer's end: the app's own task, or its OnStarting callbacks' behind that. Once it is, that end is on its way, and takes along what is kept. Null: nobody has had to wait for it, or the request is over.</summary>
    private Task? _goesOnWith;
    /// <summary>The number of the <see cref="Caretaker"/>'s last look when the first of it was kept.</summary>
    private int _keptSince;
    /// <summary>How many octets of the answer waited for the client when its last part left, with that part: no fewer than do now.</summary>
    private long _waits;
    /// <summary>Whether the library knows that the answer comes later, and perhaps from another thread (httpasm_exchange_defer). From the beginning where a ring brought the request.</summary>
    private bool _deferred;
    /// <summary>Whether the answer has begun to leave: its head has, and what follows leaves in parts.</summary>
    private bool _begun;
    /// <summary>Whether the library has the last word on the exchange: an answer, its last part, or its break. Footgun: the exchange may be another request's from then on, while the app may go on for long.</summary>
    private bool _answered;
    /// <summary>Whether the app's last word came where nobody could pass it on (<see cref="MayLeave"/>): the answer leaves as the app's first run ends.</summary>
    private bool _endsLater;
    /// <summary>Whether nobody takes anything more of the answer, for the client is gone, or the app has aborted it: what the app still writes goes nowhere, and its flushes say so.</summary>
    private bool _gone;
    /// <summary>Whether the limit on requests still counts this one (<see cref="CountOut"/>).</summary>
    private bool _counts;
    /// <summary>The flush that waits until less of the answer waits for the client, for all who wait with it (null: none does).</summary>
    private TaskCompletionSource<FlushResult>? _waiting;
    /// <summary>Whether the next flush says that it was cancelled, for none waited as the app cancelled it (<see cref="CancelPendingFlush"/>).</summary>
    private bool _cancelsNext;
    /// <summary>What the library calls the request by in its events (<see cref="EventWords{T}"/>); 0 until it is asked for one.</summary>
    private nint _word;
    /// <summary>The OnStarting callbacks, while one of them waits for something (null: none was started, or none waited).</summary>
    private Task? _starting;

    /// <inheritdoc/>
    AppRuns.IKeeps? AppRuns.IKeeps.NextLookedAfter { get; set; }
    /// <summary>Whether the <see cref="Caretaker"/> is to look at this one.</summary>
    private bool _isLookedAfter;

    /// <summary>The answer's body as a writer: made as the app asks for it, and ended with the request (null: not asked for).</summary>
    private BodyWriter? _writer;
    /// <summary>The same as a stream.</summary>
    private BodyStream? _stream;
    /// <summary>The fields behind the content, where the app asked for them (null: it did not).</summary>
    private ResponseHeaders? _trailers;
    /// <summary>The dictionary that the app put in their place (null: none).</summary>
    private IHeaderDictionary? _replacedTrailers;
    /// <summary>The same as the library takes them: made with the first answer that has any.</summary>
    private AnswerFields? _trailerFields;

    /// <summary>The octets of content that the app has written, whether they have left or not.</summary>
    private long Written => _sent + _bodyLength - _bodyStart;

    /// <summary>How many octets of the answer may wait for the client before the app's writes do.</summary>
    private long MostWaiting => _isOverQuic ? _dispatcher.MostWaitingOverQuic : _dispatcher.MostWaiting;

    /// <summary><see cref="_writing"/>, held until this is disposed.</summary>
    private readonly ref struct Writing
    {
        /// <summary>Whose lock it is.</summary>
        private readonly RequestContext<TContext> _answer;

        /// <summary>Takes the lock.</summary>
        /// <param name="answer">Whose.</param>
        internal Writing(RequestContext<TContext> answer)
        {
            _answer = answer;
            answer._writing.Take();
        }

        /// <summary>Lets go of it, and logs what there was to log meanwhile.</summary>
        public void Dispose()
        {
            _answer._writing.LetGo();
            if (_answer._unsaid is not null)
                _answer.LogUnsaid();
        }
    }

    /// <summary>Takes <see cref="_writing"/>, once it is free.</summary>
    /// <returns>What lets go of it as it is disposed. Footgun: <c>using (Hold())</c>, and never where the thread has it already.</returns>
    private Writing Hold() => new(this);

    /// <summary>Logs an error of the answer's: now, or as <see cref="_writing"/> is let go of.</summary>
    /// <param name="held">Whether the calling thread has that: then no code of the app's may run, and a log is the app's.</param>
    /// <param name="error">The error (null: the message says it all).</param>
    /// <param name="message">What to say, with a {Code} where the library has one.</param>
    /// <param name="code">That.</param>
    private void LogError(bool held, Exception? error, string message, long code = 0)
    {
        if (held)
            _unsaid += () => LogError(held: false, error, message, code);
        else if (code != 0)
            _dispatcher.Logger.LogError(error, message, code);
        else
            _dispatcher.Logger.LogError(error, message);
    }

    /// <summary>Logs what could not be while somebody held <see cref="_writing"/>.</summary>
    private void LogUnsaid() => Interlocked.Exchange(ref _unsaid, null)?.Invoke();

    // ---- the answer's beginning and its end ---------------------------------------------------------

    /// <summary>An answer that is not one: an error in its place, without headers, without content, and without the OnStarting callbacks
    /// that have not run, for what those would add belongs to the answer that the app did not give (as on Kestrel). Only where nothing of it has left.</summary>
    /// <param name="error">What failed: a BadHttpRequestException has a status of its own, 400 mostly; for all others it is 500.</param>
    /// <param name="appRuns">Whether the app goes on: then it may be reading the headers at this moment, on another thread, and it is others that are emptied for the error.</param>
    private void ClearForError(Exception error, bool appRuns)
    {
        _onStarting.Clear();
        _statusCode = error is BadHttpRequestException refused ? refused.StatusCode : StatusCodes.Status500InternalServerError;
        _reasonPhrase = null;
        if (appRuns)
            _responseHeaders = new ResponseHeaders(_rules.AnswerEncoding);
        else
            _responseHeaders.Reset();
        (_trailers, _replacedTrailers) = (null, null);
        _bodyStart = _bodyLength = 0;
        if (_head)
            _responseHeaders.ContentLength = 0;     // (known, where nothing written says it: this is what GET would get)
    }

    /// <summary>
    /// Runs the OnStarting callbacks, last registered first, each behind the one before. Each is taken off the list before it runs: one that writes to the answer, or starts
    /// it, comes back here, and would run itself again for good. (Until 2026-12-28 it did, until the stack and with it the process ended.)
    /// </summary>
    /// <returns>Over once they are; it never fails: what one failed with is in <see cref="_failure"/>, and the others run if the app writes again, as on Kestrel.</returns>
    /// <remarks>What they change in the flow is theirs alone, as in any async method. (Until 2027-01-02 one that was not over when it returned was waited for, on the worker's own thread where the app ran there, and every connection of the worker's
    /// waited with it.)</remarks>
    private async Task RunOnStarting()
    {
        try
        {
            while (_onStarting.Count != 0)
            {
                (Func<object, Task> callback, object state) = _onStarting[^1];
                _onStarting.RemoveAt(_onStarting.Count - 1);
                await callback(state).ConfigureAwait(false);
            }
        }
        catch (Exception e)
        {
            _dispatcher.Logger.LogError(e, "An OnStarting callback threw.");
            _failure ??= e;
        }
    }

    /// <summary>What the answer has to wait for before it may start: an OnStarting callback that is not over when it returns.</summary>
    /// <returns>The callbacks' task; null: they are over, or there are none, or the answer has started.</returns>
    /// <remarks>A callback that is waited for may itself write, as any may, and does not wait for itself: whoever comes here while one is under way finds none and goes on, as on Kestrel.</remarks>
    private Task? Starting()
    {
        if (HasStarted || _onStarting.Count == 0)
            return null;
        Task all = RunOnStarting();
        return all.IsCompleted ? null : _starting = all;
    }

    /// <summary>From here on the answer has started: its status and headers stand, as Kestrel's do once they are sent.</summary>
    private void MarkStarted()
    {
        HasStarted = true;
        _responseHeaders.IsReadOnly = true;
    }

    /// <summary>Starts the answer for the app, its callbacks being over. For who holds <see cref="_writing"/>.</summary>
    /// <exception cref="ObjectDisposedException">What was to come before it failed: what that would have changed is unknown, so the client gets an error whatever the app does next. What it failed with is inside, as on Kestrel.</exception>
    /// <exception cref="InvalidOperationException">The app announced a length for a status that has no content (<see cref="LengthOfNoContent"/>). The answer has not started, so the app may take one of the two back.</exception>
    private void StartNow()
    {
        if (HasStarted)
            return;
        if (_failure is not null)
            throw new ObjectDisposedException("The response has been aborted due to an unhandled application exception.", _failure);
        if (LengthOfNoContent() is { } wrong)
            throw wrong;
        MarkStarted();
    }

    /// <summary>
    /// What is wrong with a length that the app announced for a status that has no content, in Kestrel's words: a 204 says none, and a 205 that it has none (RFC 9110 8.6, 15.3.6). 0 is as good as none, and a 304's is another answer's. Asked as the answer starts, for what has left can only be cut short. (Until 2027-01-02
    /// it was found at the app's end alone, as content that is missing.)
    /// </summary>
    /// <returns>The error, or null.</returns>
    private InvalidOperationException? LengthOfNoContent() => _statusCode switch
    {
        StatusCodes.Status205ResetContent when _responseHeaders.ContentLength > 0 => new InvalidOperationException("Responses with status code 205 cannot have a non-zero Content-Length value."),
        StatusCodes.Status204NoContent or < StatusCodes.Status200OK when _responseHeaders.ContentLength > 0 => new InvalidOperationException($"Setting the header Content-Length is not allowed on responses with status code {_statusCode}."),
        _ => null,
    };

    /// <summary>What is wrong with the length that the app announced in Content-Length, logged: the answer has fewer octets, of a file that got shorter meanwhile, say, and its client could not tell; or its status has none at all. Fewer are not asked for
    /// where the answer is a HEAD's or a 304, which announce another one's, nor where the client is gone.</summary>
    /// <param name="held">Whether the calling thread holds <see cref="_writing"/>.</param>
    /// <returns>The error, or null: nothing is missing, or nothing was announced.</returns>
    private InvalidOperationException? TooShort(bool held)
    {
        if (!HasStarted && LengthOfNoContent() is { } wrong)
        {
            LogError(held, wrong, "The application announced a length for a status that has no content.");
            return wrong;
        }
        if (_responseHeaders.ContentLength is not long announced || Written >= announced || _head || _gone || _statusCode == StatusCodes.Status304NotModified)
            return null;
        var error = new InvalidOperationException($"Response Content-Length mismatch: too few bytes written ({Written} of {announced}).");
        LogError(held, error, "The application announced more than it wrote.");
        return error;
    }

    /// <summary>Whether an app that failed had given all of its answer before: it said so (<see cref="CompleteAsync"/>), or wrote
    /// as much as it had announced. Its client gets that then, as it does on Kestrel.</summary>
    /// <returns>True when nothing of the answer is missing.</returns>
    private bool IsWhole() => HasStarted && _failure is null && (_completed || (_responseHeaders.ContentLength is long announced && announced == Written));

    /// <summary>
    /// The app is done, and so are the callbacks that were to run before its answer: what there is of it leaves, and the request ends behind it. Never throws.
    /// </summary>
    /// <remarks>
    /// An answer is whole or an error. Whatever fails before the answer is whole is logged, and while nothing of it has left the client gets a 500 in the place of
    /// what there was, also where the app had begun to write. Kestrel, which sends as the app
    /// writes, cuts the connection then; and so does this server once a part has left (<see cref="BreakOff"/>). Each tells the client, which must never take half an answer for one. (Until 2026-12-28 it
    /// got the half, with a length that fitted; and an app whose task was cancelled, as one is that let an
    /// OperationCanceledException go, counted as one that had done its work.)
    /// </remarks>
    /// <param name="error">What the app failed with; null: nothing.</param>
    private void Answer(Exception? error)
    {
        if (_isHeardOf)
            AppRuns.LetGo(this);                // (nothing is kept any more behind this)
        try
        {
            Close();
            // (Whether its client is there costs a look: and then the log says what became of the request, 499, as on Kestrel.)
            if (!_answered && !_isAborted && _deferred && (Native.ExchangeClient(_exchange) & Native.EventGone) != 0)
                LetGo(isGone: true);
            if (_isAborted)
            {
                if (!HasStarted)
                    _statusCode = StatusCodes.Status499ClientClosedRequest;
                error = _wasTold ? null : error ?? _failure;        // (to be told was no failure of the app's: hosting hears of none)
            }
            else
                error ??= _failure ?? TooShort(held: false);
            if (!_answered)
                Conclude(error, appRuns: false);
        }
        catch (Exception e)
        {
            // No answer could be made of what the app left: its headers changed as they were read, which only a task can do that nobody
            // awaited. Whoever runs this is a worker, a taker or .NET's thread pool, whose unhandled exceptions end the process, and
            // everybody else's requests with it. Nothing has been sent, for the library's taking the answer is the last thing above.
            error ??= e;
            _dispatcher.Logger.LogError(e, "The answer could not be made; its client gets a 500, or the end of what it has.");
            GiveUp();
        }
        _error = error;
        Complete();
    }

    /// <summary>The answer's last word: all of it that has not left, or an error in its place. For who holds <see cref="_writing"/>, or is alone behind <see cref="Close"/>, where that may leave (<see cref="MayLeave"/>) and has not.</summary>
    /// <param name="error">What fails it, or failed the app; null: nothing.</param>
    /// <param name="appRuns">Whether the app goes on (<see cref="SendLast"/>).</param>
    /// <exception cref="InvalidOperationException">The headers changed as they were read. Nothing was sent, and the exchange is still to be answered.</exception>
    private void Conclude(Exception? error, bool appRuns)
    {
        // (An app that was told of a client that has only ended its side may have stopped in the middle, and nobody knows but where it has said itself that its answer is whole. That client must not take half of one for all of it.)
        if (_gone || (_isAborted && !IsWhole()))
        {
            Drop();
            return;
        }
        if (error is not null && !IsWhole())
        {
            if (_begun)
            {
                BreakOff(appRuns ? AbortedByApp : null);
                return;
            }
            ClearForError(error, appRuns);
        }
        MarkStarted();
        SendLast(appRuns);
    }

    /// <summary>
    /// Ends the app's part in the request: nothing that it still runs, from a task that nobody awaited, writes to the answer or reads the request's
    /// content from here on. Returns once a write or a read is over that such a task is in the middle of; a flush that waits for the client waits no more. May be called again.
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
        using (Hold())
        {
            _writable = false;
            _given = 0;                         // (memory that was given is counted no more, either)
            EndWait();
        }
        if (_received is null)
            _received = RequestBody.Over;       // (for who asks for the first time behind the answer)
        else
            _received.End();
    }

    /// <summary>Leaves the answer's side as it is between two requests: as one that has started, and that nobody may write to. So an app that
    /// goes on behind its answer, from a task that nobody awaited, is refused like one that comes too late, with a status, a header or
    /// content, and the next request finds nothing of it. (Behind the next <see cref="Bind"/> this object cannot tell it from that one's
    /// app. What the app was given can: all of it was cut off in <see cref="Reset"/>.)</summary>
    private void Rest()
    {
        _given = 0;
        _bodyStart = _bodyLength = 0;
        _unflushed = _sent = _waits = 0;
        _lent = false;
        _writable = false;
        _completed = false;
        _failure = null;
        _runsFirst = _gathers = _flushed = _isOwed = _isHeardOf = _deferred = _begun = _answered = _endsLater = _gone = _counts = _cancelsNext = false;
        _starting = _goesOnWith = null;
        (_trailers, _replacedTrailers) = (null, null);
        HasStarted = true;
        _responseHeaders.IsReadOnly = true;
    }

    /// <summary>Makes the answer's side ready for a request. Everything else of it is as <see cref="Rest"/> has left it.</summary>
    /// <param name="deferred">Whether the library has deferred the exchange itself, as it does for a ring.</param>
    private void Open(bool deferred)
    {
        HasStarted = false;                     // (at rest it is one that has)
        _responseHeaders.IsReadOnly = false;
        _deferred = deferred;
        _runsFirst = _gathers = _counts = true;
        Volatile.Write(ref _writable, true);    // (so that another thread that sees this sees an empty buffer too)
    }

    // ---- how it leaves ------------------------------------------------------------------------------

    /// <summary>
    /// The thread that began with the app is back from it: where the app waits for something, its first run is over, and the thread is free for others. What it flushed in it leaves now. Under Inlined the library is told that the answer comes later, which it can only
    /// be while the request's handler has not returned.
    /// </summary>
    /// <remarks>The app may have gone on by now, on another thread, and be in the middle of anything but its end: that is waited for behind this (<see cref="Await"/>). What it has flushed there is kept until the end of that run, and is none of this one's.</remarks>
    /// <param name="with">What is to be over before the request's end: the app's own task, or its OnStarting callbacks'.</param>
    /// <returns>Whether that has to be awaited. False: it is over, perhaps since a moment ago and on another thread, and the request ends right here, whole if nothing of its answer has left.</returns>
    private bool GoesOn(Task with)
    {
        if (with.IsCompleted)
            return false;
        using (Hold())
        {
            if (with.IsCompleted)               // (the lock may have been another thread's until now, which wrote the end)
                return false;
            _runsFirst = false;
            _goesOnWith = with;
            if (_answered)
                return true;
            Defer();
            if (_endsLater || (_isOwed && _flushed))
                SendKept();
            else if (_flushed)
                LookAfterThis();                // (the app has flushed something in a run that goes on elsewhere, where until now nothing could leave under Inlined: it may block its thread there)
            if (_fires is not null && !_answered)
                LookAfterThis();                // (and it wants to hear of its client, if it goes on for more than a moment)
            return true;
        }
    }

    /// <summary>
    /// A run of the app's is over in which it flushed something that was kept: that leaves now. The run is over where the app waits for something, or where a thread of its own has done its part. Never throws.
    /// </summary>
    /// <remarks>
    /// <para>Not where the app has come to its end in that run: then the answer's end is on its way, and it is whole, or callbacks run first, and whoever began them sees to this. Nor while the thread that began with the app is not back from it, which is a matter of an instant as a rule: it sees to this then, and knows whether the app is done
    /// (<see cref="GoesOn"/>, both).</para>
    /// <para>It may come late, where the app was done on another thread meanwhile, and this object be another request's by now: what that one has flushed leaves somewhat sooner than it had to then, or as its first run ends, and nothing else comes of it.</para>
    /// </remarks>
    void AppRuns.IKeeps.RunIsOver()
    {
        using (Hold())
        {
            if (!_flushed || !_writable || _answered)
                return;
            if (_runsFirst || _goesOnWith is { IsCompleted: true })
                _isOwed = true;
            else
                SendKept();
        }
    }

    /// <summary>Tells the library that the answer comes later. For who holds <see cref="_writing"/>, inside the request's handler where it has not been told yet.</summary>
    private void Defer()
    {
        if (_deferred)
            return;
        _deferred = true;
        Native.ExchangeDefer(_exchange);
    }

    /// <summary>
    /// Whether a part, or an answer, may be given to the library now. For who holds <see cref="_writing"/>. Not by another thread than the worker while an Inlined request's handler has not returned: the library knows nothing of a later answer then, and takes one from
    /// its own thread alone. An app is so that waited for something and went on elsewhere before its worker was back from it. What it wants to give leaves in a moment (<see cref="GoesOn"/>).
    /// </summary>
    /// <returns>Whether it may.</returns>
    private bool MayLeave() => _deferred || ReferenceEquals(Lane.Here, _lane);

    /// <summary>
    /// Whether what the app flushes now is kept until its run is over (<see cref="AppRuns"/>). For who holds <see cref="_writing"/>.
    /// </summary>
    /// <remarks>Not where more would wait than may: an app that is faster than its client has to hear that, and hears it of the library as a part leaves.</remarks>
    /// <param name="unsent">How many octets there are of it.</param>
    /// <returns>Whether it is. Then somebody sees to it at the run's end.</returns>
    private bool IsKept(int unsent)
    {
        if (!_gathers || _waits + unsent > MostWaiting)
            return false;
        // (The app's first run ends on a thread that comes back to this request. But the app may be on another one already before it has.)
        return _runsFirst && Environment.CurrentManagedThreadId == _firstOn ? _isOwed = true : _isHeardOf = AppRuns.EndIsHeardOf(this);
    }

    /// <summary>
    /// What the app has written leaves, unless it is kept with what follows. For who holds <see cref="_writing"/>, the answer having started.
    /// </summary>
    /// <param name="cancellationToken">Ends the wait, and with it the answer (<see cref="UntilCancelled"/>).</param>
    /// <returns>Over at once; or once no more than <see cref="MostWaiting"/> says waits for the client. Completed, in a flush's words: nobody reads the answer any more.</returns>
    /// <exception cref="InvalidOperationException">The library refused the answer's head, or there is no memory: the client gets an error.</exception>
    private ValueTask<FlushResult> Leave(CancellationToken cancellationToken)
    {
        _unflushed = 0;
        if (_answered || _gone)
        {
            DropContent();
            return new(Flushed());
        }
        int unsent = _bodyLength - _bodyStart;
        if (unsent == 0 && _begun)
            return new(Flushed());
        if (IsKept(unsent))
        {
            Keep();
            return new(Flushed());
        }
        bool isLast = _responseHeaders.ContentLength is long announced && Written == announced && !MayGetTrailers();
        // (All of a large answer at once, before the app has waited for anything: that leaves whole as the app is done, in an instant.)
        if ((isLast && _runsFirst && _gathers) || !MayLeave())
        {
            _isOwed = true;
            Keep();
            return new(Flushed());
        }
        if (isLast)
        {
            // Nothing can follow: its client need not wait for what the app does behind it, and the library is called once and not twice.
            SendLast(appRuns: true);
            return new(Flushed());
        }
        long waits = SendPart();
        if (waits < 0)
            throw _failure!;
        return waits <= MostWaiting ? new(Flushed()) : UntilThereIsRoom(cancellationToken);
    }

    /// <summary>What a flush says that is over. For who holds <see cref="_writing"/>.</summary>
    /// <returns>Cancelled, where the app cancelled it before it came; completed, where its client is gone. (Not where the app itself has completed its answer: as on Kestrel, for who is told so takes the client for gone.)</returns>
    private FlushResult Flushed()
    {
        bool cancelled = _cancelsNext;
        _cancelsNext = false;
        return new FlushResult(cancelled, isCompleted: _gone);
    }

    /// <summary>Whether the app may still say fields that stand behind the content: over HTTP/2 and HTTP/3, where it has asked for them or announced some (RFC 9110 6.6.2). The answer's end waits for the app's then.</summary>
    /// <returns>Whether it may.</returns>
    private bool MayGetTrailers() => _multiplexed && (_trailers is not null || _replacedTrailers is not null || _responseHeaders.ContainsKey(HeaderNames.Trailer));

    /// <summary>
    /// Keeps what was flushed with what the app writes next. For who holds <see cref="_writing"/>. An app that goes on without waiting for anything for long, computing or blocking its thread, would have its client wait for what it has flushed: so somebody
    /// looks after it (<see cref="Caretaker"/>). Not in an app's first run under Inlined, where that thread is the worker itself, and nothing leaves before it is back.
    /// </summary>
    private void Keep()
    {
        if (!_flushed)
            _keptSince = Caretaker.Looks;
        _flushed = true;
        if (_deferred)
            LookAfterThis();
    }

    /// <summary>Has the <see cref="Caretaker"/> look at this request in a while, unless it does so already. For who holds <see cref="_writing"/>.</summary>
    private void LookAfterThis()
    {
        if (_isLookedAfter || !_dispatcher.Options.LooksAfterApps)
            return;
        _isLookedAfter = true;
        Caretaker.LookAfter(this);
    }

    /// <summary>
    /// The look at a request that waits for the end of a run of the app's, some 10 ms and more behind the last: what the app flushed longer ago than that leaves now, from this thread, and whatever it flushes from here on leaves at once, for it goes on for long
    /// where others wait. And a flush that waits for the client is over if there is room: whoever would say so may be the very thread that the app blocks, waiting for that flush. So it is with the client's end, while the app is in its first run. Behind that the library is asked to tell of it, once, as the request has lasted for a while.
    /// </summary>
    /// <param name="look">The look's number.</param>
    void AppRuns.IKeeps.LookAt(int look)
    {
        using (Hold())
        {
            _isLookedAfter = false;
            // (The request that it was about may be over, and this object another's by now: that one is looked at all the same, for nothing here hangs on which. But not in its first run under Inlined, while the library does not know yet that its answer comes later: nothing leaves before that run is over.)
            if (!_writable || _answered || !_deferred)
                return;
            bool waitsFirst = _runsFirst && _waiting is not null;
            if (_flushed && look - _keptSince >= 2)
            {
                _gathers = false;
                SendKept();
            }
            else if (waitsFirst && Native.ExchangeWatch(_exchange, Native.EventRoom, RoomAgain(MostWaiting), _word) != 0)
                GoOn();
            bool wouldHear = _fires is not null && !_isAborted && !_listens && !IsLastSaid;
            if (wouldHear && _runsFirst)
                wouldHear = !LookAtClient();
            else if (wouldHear)
                Listen();
            if (_flushed || (waitsFirst && _waiting is not null) || (wouldHear && _runsFirst))
                LookAfterThis();
        }
    }

    /// <summary>What the app flushed and was kept leaves now, or its last word. For who holds <see cref="_writing"/>; nobody waits for it, so what goes wrong is found by the app's next call, and by its answer's end. Never throws.</summary>
    private void SendKept()
    {
        _flushed = _isOwed = false;             // (whatever comes of it: nobody is to try again every 10 ms)
        try
        {
            if (_endsLater || (_responseHeaders.ContentLength is long announced && Written == announced && !MayGetTrailers()))
                Conclude(_failure, appRuns: true);
            else
                SendPart();
        }
        catch (Exception e)
        {
            _failure ??= e;
        }
    }

    /// <summary>Hands what the app has written to the library as a part of the answer, the head with the first one. For who holds <see cref="_writing"/>, where that may be (<see cref="MayLeave"/>).</summary>
    /// <returns>How many octets of the answer wait for the client, 0 where it is gone. Less than 0: the library refused it, <see cref="_failure"/> says why, and nothing of it has left.</returns>
    /// <exception cref="InvalidOperationException">The headers changed as they were read.</exception>
    private unsafe long SendPart()
    {
        HttpAsmAnswerPart part = default;
        if (!_begun)
            Begin(&part);
        Defer();
        long waits = Give(&part);
        if (waits >= 0)
        {
            _begun = true;
            _flushed = _isOwed = false;
            return _waits = waits;
        }
        if (waits == NobodyTakesIt)
        {
            LetGo(isGone: true);
            _flushed = _isOwed = false;
            DropContent();
            return 0;
        }
        LogError(held: true, null, "A part of the answer was refused by the library ({Code}).", waits);
        _failure ??= new InvalidOperationException($"The answer was refused by the library ({waits}).");
        return waits;
    }

    /// <summary>
    /// Hands the library all that is left of the answer, and with it the exchange: whole where nothing has left, and has no trailers, else as its last part. For who holds <see cref="_writing"/>, or is alone behind <see cref="Close"/>, where that may be (<see cref="MayLeave"/>).
    /// </summary>
    /// <param name="appRuns">Whether the app goes on: what it has not read of the request's content is kept for it then, for the worker's memory is another request's behind this.</param>
    /// <exception cref="InvalidOperationException">The headers changed as they were read. Nothing was sent, and the exchange is still to be answered.</exception>
    private unsafe void SendLast(bool appRuns)
    {
        bool hasTrailers = WriteTrailers();
        if (appRuns)
            _received?.Keep();
        if (!_begun && !hasTrailers)
        {
            Respond(held: appRuns);
            SaidAll();
            return;
        }
        HttpAsmAnswerPart part = default;
        if (!_begun)
        {
            Begin(&part);
            if (!_head && !HasNoContent(_statusCode))
                part.Length = (ulong)Written;   // (nothing follows, so the client may know)
        }
        part.Flags |= HttpAsmAnswerPart.End;
        if (hasTrailers)
        {
            part.Trailers = _trailerFields!.Records;
            part.TrailerCount = _trailerFields.Count;
        }
        Defer();
        CountOut();
        long rc = Give(&part);
        SaidAll();
        if (rc >= 0)
            return;
        // (No memory, or a field that the library does not take. The exchange is as it was.)
        LogError(held: appRuns, null, "The end of the answer was refused by the library ({Code}): its client gets a 500, or the end of what it has.", rc);
        Refuse();
    }

    /// <summary>
    /// Ends an answer without its rest, for no status can say any more that it is not whole: over HTTP/1.1 its connection ends, over HTTP/2 and HTTP/3 its stream is reset with an internal error, as on Kestrel. For who holds <see cref="_writing"/>, or is alone behind <see
    /// cref="Close"/>, where the answer has begun.
    /// </summary>
    /// <param name="why">What an app that goes on is told as it reads on in its request's content, which is the worker's memory and another request's behind this; null: the app is done.</param>
    private unsafe void BreakOff(string? why)
    {
        if (why is not null)
            (_received ??= new RequestBody(null, 0, this)).Break(why);
        DropContent();
        CountOut();
        SaidAll();
        Refuse();
    }

    /// <summary>The library has the last word, or has it in a moment: nothing of the exchange is the app's from here on, and nobody tells it of its client any more. So whoever waits for that waits no longer. For who holds <see cref="_writing"/>, or is alone behind <see cref="Close"/>.</summary>
    private void SaidAll()
    {
        _answered = true;
        EndWait();
    }

    /// <summary>The last word on an answer that cannot be made, whatever there is of it: see <see cref="Refuse"/>. Nothing may be written behind it. Never throws.</summary>
    private void GiveUp()
    {
        Close();
        if (_answered)
            return;
        CountOut();
        SaidAll();
        Refuse();
    }

    /// <summary>Tells the client of an answer that there is no more of it: with a 500 where nothing has left, and with its stream's or its connection's end where something has. The exchange is the library's behind it.</summary>
    /// <remarks>Over HTTP/1.1 the connection closes behind what was sent, and the client has that much. But for one whose content ends with the connection (HTTP/1.0, and no length): that one could not tell, and is reset.</remarks>
    private unsafe void Refuse()
    {
        if (_begun)
            Native.ExchangeAbort(_exchange, BreakCode);
        else
            Native.ExchangeRespond(_exchange, 500, null, 0, null, 0);
    }

    /// <summary>What an answer breaks off with that nobody gave a code for (<see cref="Native.ExchangeAbort"/>).</summary>
    private ulong BreakCode => _isOverQuic ? 0x102u : _multiplexed || (_isHttp10 && _responseHeaders.ContentLength is null) ? 2u : 0u;

    /// <summary>The request counts against the limit on requests no more: its answer is about to leave (<see cref="Dispatcher{TContext}.Answering"/>). May be called again.</summary>
    private void CountOut()
    {
        if (!_counts)
            return;
        _counts = false;
        _dispatcher.Answering();
    }

    /// <summary>What the app has written goes nowhere, and counts as if it had.</summary>
    private void DropContent()
    {
        _sent += _bodyLength - _bodyStart;
        if (_lent)
            _bodyStart = _bodyLength;           // (the app has memory behind it, and counts from there)
        else
            _bodyStart = _bodyLength = 0;
    }

    /// <summary>The status that is sent. (Below 200 is no answer: its client would wait for the one behind it. Beyond 599 is no status: RFC 9110 15.)</summary>
    private ushort SentStatus => StatusCode is >= 200 and <= 599 ? (ushort)StatusCode : (ushort)500;

    /// <summary>
    /// Hands the whole answer to the worker: the status, the app's fields (<see cref="AnswerFields"/>), the buffered body.
    /// The library copies everything before it returns, but for a larger body, whose buffer is not this request's any more then
    /// (<see cref="AnswerBuffers"/>). A status or field the library refuses becomes a 500 with nothing else.
    /// </summary>
    /// <remarks>Nobody may write meanwhile: the buffer's length is believed here.</remarks>
    /// <param name="held">Whether the calling thread holds <see cref="_writing"/>. Otherwise it is alone behind <see cref="Close"/>.</param>
    /// <exception cref="InvalidOperationException">The headers changed as they were read (<see cref="AnswerFields.Write"/>); other exceptions are possible
    /// then too. Nothing was sent.</exception>
    private unsafe void Respond(bool held)
    {
        WriteFields();
        ushort status = SentStatus;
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
        CountOut();
        int rc;
        if (_buffer is not null && length >= AnswerBuffers.Least && !_head)
        {
            // (Others get the buffer behind it but where the app has memory in it that it never counted: LetGoOfBody has the same.)
            rc = _lane.Buffers.Respond(_exchange, status, _fields.Records, _fields.Count, _buffer, (int)length, again: !_lent, out bool kept);
            if (!kept)
                ForgetBody();
        }
        else
        {
            fixed (byte* body = _body)
                rc = Native.ExchangeRespond(_exchange, status, _fields.Records, _fields.Count, body, length);
        }
        if (rc < 0 && rc != -22)
        {
            // A field or status the library refused (nothing was sent): the client gets a 500 instead.
            LogError(held, null, "The answer was refused by the library ({Code}); answering 500.", rc);
            Native.ExchangeRespond(_exchange, 500, null, 0, null, 0);
        }
    }

    /// <summary>Makes the records of the answer's headers, unless the last answer's are the same.</summary>
    /// <exception cref="InvalidOperationException">They changed as they were read.</exception>
    private void WriteFields()
    {
        _responseHeaders.All(out ReadOnlySpan<string> names, out ReadOnlySpan<StringValues> values);
        if (!_fields.Are(names, values))
            _fields.Write(names, values, _multiplexed);
    }

    /// <summary>Makes the records of the fields that stand behind the content. (Over HTTP/1.1 nobody is given any.)</summary>
    /// <returns>Whether there are any.</returns>
    /// <exception cref="InvalidOperationException">They changed as they were read, or one that the app put there by a dictionary of its own cannot be sent.</exception>
    private bool WriteTrailers()
    {
        ResponseHeaders? trailers = _trailers;
        if (_replacedTrailers is { } replaced)
        {
            trailers = new ResponseHeaders(_rules.AnswerEncoding);
            foreach ((string name, StringValues value) in replaced)
                trailers[name] = value;
        }
        if (trailers is null)
            return false;
        trailers.IsReadOnly = true;             // (they are on their way: who comes later is told so, as on Kestrel)
        if (trailers.Count == 0)
            return false;
        _trailerFields ??= new AnswerFields(addsServer: false, _rules.AnswerEncoding);
        trailers.All(out ReadOnlySpan<string> names, out ReadOnlySpan<StringValues> values);
        _trailerFields.Write(names, values, multiplexed: true);
        return _trailerFields.Count != 0;
    }

    /// <summary>The head of an answer that leaves in parts.</summary>
    /// <param name="part">The first one.</param>
    /// <exception cref="InvalidOperationException">The headers changed as they were read.</exception>
    private unsafe void Begin(HttpAsmAnswerPart* part)
    {
        WriteFields();
        part->Flags |= HttpAsmAnswerPart.Begin;
        part->Status = SentStatus;
        part->Fields = _fields.Records;
        part->FieldCount = _fields.Count;
        // (Where the status has no content, what was announced is another answer's, if anything's. A 205 says that it has none: RFC 9110 15.3.6.)
        part->Length = _statusCode == StatusCodes.Status205ResetContent ? 0
            : _responseHeaders.ContentLength is long announced && !HasNoContent(_statusCode) ? (ulong)announced : HttpAsmAnswerPart.Unknown;
    }

    /// <summary>Gives the library a part, with all that the app has written and that has not left. A larger one is sent from where it lies, and its buffer is the library's then (<see cref="AnswerBuffers"/>).</summary>
    /// <param name="part">The part, but for its content.</param>
    /// <returns>What the library says of it (<see cref="Native.ExchangePart"/>). Less than 0: everything is as it was.</returns>
    private unsafe long Give(HttpAsmAnswerPart* part)
    {
        int unsent = _bodyLength - _bodyStart;
        // (What a HEAD's answer would have is counted and not sent, and so is what was written before the status turned out to have no content.)
        part->Size = _head || HasNoContent(_statusCode) ? 0 : (nuint)unsent;
        long waits;
        AnswerBuffer? lent = null;
        if (_buffer is { } buffer)
        {
            part->Octets = buffer.First + _bodyStart;
            // (Not while the app has memory in the buffer: it may ask for more behind this, and the rest of the buffer would be its, and the library's as well.)
            if (part->Size >= AnswerBuffers.LeastPart && !_lent)
            {
                lent = buffer;
                part->Flags |= HttpAsmAnswerPart.Lent;
                part->Context = buffer.Lend();
            }
            waits = Native.ExchangePart(_exchange, part);
        }
        else
            fixed (byte* first = _body)
            {
                part->Octets = first + _bodyStart;
                waits = Native.ExchangePart(_exchange, part);
            }
        if (waits < 0)
            return waits;
        DropContent();
        if (lent is { IsOver: false })
        {
            _lane.Buffers.IsOut(lent);
            ForgetBody();
        }
        else if (!_lent)
            LetGoOfBody();                      // (nobody knows when the app writes the next: an answer that is open for hours has no memory of its own while it is silent)
        return waits;
    }

    // ---- an app that is faster than its client ----------------------------------------------------------

    /// <summary>Asks to be told once there is room, and waits for that. For who holds <see cref="_writing"/>, behind a part that left more waiting than may.</summary>
    /// <param name="cancellationToken">Ends the wait.</param>
    /// <returns>Over once there is room. Several who wait at once wait for the same.</returns>
    private ValueTask<FlushResult> UntilThereIsRoom(CancellationToken cancellationToken)
    {
        if (_waiting is null)
        {
            if (_word == 0)
                _word = _lane.Words.Give(this);
            // (It may be so by now. Or there is no memory to remember the question, and then nobody waits: this answer has more waiting than it should.)
            if (Native.ExchangeWatch(_exchange, Native.EventRoom, RoomAgain(MostWaiting), _word) != 0)
                return new(Flushed());
            // (Whoever ends it is a worker or its ring's taker: the app goes on on a thread of the pool, as on Kestrel.)
            _waiting = new TaskCompletionSource<FlushResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            if (_runsFirst)
                LookAfterThis();
        }
        return cancellationToken.CanBeCanceled ? new(UntilCancelled(_waiting.Task, _app!, cancellationToken)) : new(_waiting.Task);
    }

    /// <summary>How few octets may wait when a write that waited goes on: half of what may, as Kestrel's sockets have it, so that an app is not woken for each packet.</summary>
    /// <param name="most">What may wait.</param>
    /// <returns>The octets.</returns>
    private static nuint RoomAgain(long most) => (nuint)(most / 2);

    /// <summary>Ends the flush that waits, and has it say whether there is anybody to write for. For who holds <see cref="_writing"/>, where one waits: so the answer is under way.</summary>
    private unsafe void GoOn()
    {
        // (A part with nothing in it, neither a beginning nor an end: the library sends nothing for it, and says whether the client is there, and how much waits for it. Kestrel's flush does not say so, and an app that goes by that writes on for nobody.)
        HttpAsmAnswerPart nothing = default;
        long waits = Native.ExchangePart(_exchange, &nothing);
        if (waits == NobodyTakesIt)
            LetGo(isGone: true);
        if (waits >= 0)
            _waits = waits;
        EndWait(Flushed());
    }

    /// <summary>Ends the flush that waits, if any does. For who holds <see cref="_writing"/>: the app goes on on another thread, and nothing of it runs here.</summary>
    /// <param name="result">What it says: by itself that it is over, and no more.</param>
    private void EndWait(FlushResult result = default)
    {
        _waiting?.TrySetResult(result);
        _waiting = null;
    }

    /// <summary>The app does not want to wait for its flush any more: the one that waits is over, or else the next one says that it was cancelled.</summary>
    private void CancelPendingFlush()
    {
        using (Hold())
            if (_waiting is null)
                _cancelsNext = true;
            else
                EndWait(new FlushResult(isCanceled: true, isCompleted: false));
    }

    // ---- what the app calls -------------------------------------------------------------------------------

    /// <summary>Refuses a call that comes behind its own answer, or in the middle of another request, where one of a task that nobody
    /// awaited may arrive that began in this one's stream or writer before that was cut off. Exact for who holds <see cref="_writing"/>.</summary>
    /// <param name="caller">The stream or the writer that was called.</param>
    /// <exception cref="ObjectDisposedException">The answer has left, or it was another request's.</exception>
    private void ThrowUnlessOpen(object caller)
    {
        // (In this order. A request's stream and writer are let go of before another request can be written to, so whoever finds here that something may be
        // written finds that one's behind it, or none.)
        if (!Volatile.Read(ref _writable) || (!ReferenceEquals(caller, _writer) && !ReferenceEquals(caller, _stream)))
            throw HasLeft();
    }

    /// <summary>The same for a write, which is also refused once the app has completed its answer.</summary>
    /// <param name="caller">The stream or the writer that was called.</param>
    /// <exception cref="ObjectDisposedException">The answer has left, or it was another request's.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer, and the client is there.</exception>
    private void ThrowUnlessWritable(object caller)
    {
        ThrowUnlessOpen(caller);
        if (_completed && !_gone)
            throw new InvalidOperationException("Writing is not allowed after writer was completed.");
    }

    /// <summary>Refuses octets beyond what the app announced, in Kestrel's words.</summary>
    /// <param name="count">How many come now.</param>
    /// <exception cref="InvalidOperationException">With them there are more than Content-Length says.</exception>
    private void ThrowIfTooMany(int count)
    {
        if (_responseHeaders.ContentLength is long announced && Written + count > announced)
            throw new InvalidOperationException($"Response Content-Length mismatch: too many bytes written ({Written + count} of {announced}).");
    }

    /// <summary>Whether answers with a status have no content.</summary>
    /// <param name="status">The status.</param>
    /// <returns>True for 204, 205 and 304.</returns>
    private static bool HasNoContent(int status) => status is StatusCodes.Status204NoContent or StatusCodes.Status205ResetContent or StatusCodes.Status304NotModified;

    /// <summary>Refuses content where the status has none, in Kestrel's words. What an app writes for a HEAD is taken, and not sent.</summary>
    /// <exception cref="InvalidOperationException">The status is 204, 205 or 304.</exception>
    private void ThrowIfWithoutContent()
    {
        if (!_head && HasNoContent(_statusCode))
            throw new InvalidOperationException($"Writing to the response body is invalid for responses with status code {_statusCode}.");
    }

    /// <summary>
    /// Takes octets that the app writes, and flushes them, the answer starting with the first. In Kestrel's order: the OnStarting callbacks before the octets,
    /// for one of them may write too, and the length held against what was announced before the answer has started.
    /// </summary>
    /// <param name="caller">The stream or the writer that they were written to.</param>
    /// <param name="octets">The octets. Good until what this returns is over.</param>
    /// <param name="cancellationToken">Cancelled before: nothing is written. Cancelled while the client has to take more first: the answer breaks off, as on Kestrel, for nobody knows how much of it the client has.</param>
    /// <returns>Over once the app may write on. It fails with an <see cref="ObjectDisposedException"/>: the answer has left, or an OnStarting callback failed; or with an <see cref="InvalidOperationException"/>: the app has completed its answer, or these are more than it
    /// announced in Content-Length, or the answer's status has no content.</returns>
    private ValueTask<FlushResult> Write(object caller, ReadOnlyMemory<byte> octets, CancellationToken cancellationToken)
    {
        try
        {
            ThrowUnlessWritable(caller);
            if (cancellationToken.IsCancellationRequested)
                return ValueTask.FromCanceled<FlushResult>(cancellationToken);
            return Starting() is { } starting ? WriteBehind(starting, caller, octets, cancellationToken) : WriteNow(caller, octets.Span, cancellationToken);
        }
        catch (Exception e)
        {
            return ValueTask.FromException<FlushResult>(e);
        }
    }

    /// <summary>The same behind an OnStarting callback that waits for something.</summary>
    /// <param name="starting">The callbacks.</param>
    /// <param name="caller">As <see cref="Write"/> has it, and so the others.</param>
    /// <param name="octets">The octets.</param>
    /// <param name="cancellationToken">Ends the wait for the client.</param>
    /// <returns>Over once the app may write on.</returns>
    private async ValueTask<FlushResult> WriteBehind(Task starting, object caller, ReadOnlyMemory<byte> octets, CancellationToken cancellationToken)
    {
        await starting.ConfigureAwait(false);
        return await WriteNow(caller, octets.Span, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The write itself, the callbacks being over.</summary>
    /// <param name="caller">As <see cref="Write"/> has it, and so the others.</param>
    /// <param name="octets">The octets, copied before this returns.</param>
    /// <param name="cancellationToken">Ends the wait for the client.</param>
    /// <returns>Over once the app may write on.</returns>
    /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer; or these are more than it announced; or the status has no content, and perhaps a length all the same; or the library refused the answer's head.</exception>
    private ValueTask<FlushResult> WriteNow(object caller, ReadOnlySpan<byte> octets, CancellationToken cancellationToken)
    {
        using (Hold())
        {
            ThrowUnlessWritable(caller);        // (again: a callback may have completed the answer, or the app have ended meanwhile)
            ThrowIfTooMany(octets.Length);
            StartNow();
            ThrowIfWithoutContent();
            if (!octets.IsEmpty)
            {
                octets.CopyTo(Room(octets.Length).Span);
                _bodyLength += octets.Length;
                _given = 0;
                _lent = false;
            }
            return Leave(cancellationToken);
        }
    }

    /// <summary>What the app has written goes to its client, and the answer's head before it. With nothing written the head goes alone.</summary>
    /// <param name="caller">The stream or the writer that was flushed.</param>
    /// <param name="cancellationToken">As <see cref="Write"/> has it.</param>
    /// <returns>Over once the app may write on. It fails with an <see cref="ObjectDisposedException"/>: the answer has left, or an OnStarting callback failed.</returns>
    private ValueTask<FlushResult> Flush(object caller, CancellationToken cancellationToken)
    {
        try
        {
            ThrowUnlessOpen(caller);
            if (cancellationToken.IsCancellationRequested)
                return ValueTask.FromCanceled<FlushResult>(cancellationToken);
            return Starting() is { } starting ? FlushBehind(starting, caller, cancellationToken) : FlushNow(caller, cancellationToken);
        }
        catch (Exception e)
        {
            return ValueTask.FromException<FlushResult>(e);
        }
    }

    /// <summary>The same behind an OnStarting callback that waits for something.</summary>
    /// <param name="starting">The callbacks.</param>
    /// <param name="caller">As <see cref="Flush"/> has it.</param>
    /// <param name="cancellationToken">Ends the wait for the client.</param>
    /// <returns>Over once the app may write on.</returns>
    private async ValueTask<FlushResult> FlushBehind(Task starting, object caller, CancellationToken cancellationToken)
    {
        await starting.ConfigureAwait(false);
        return await FlushNow(caller, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The flush itself, the callbacks being over.</summary>
    /// <param name="caller">As <see cref="Flush"/> has it.</param>
    /// <param name="cancellationToken">Ends the wait for the client.</param>
    /// <returns>Over once the app may write on.</returns>
    /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
    /// <exception cref="InvalidOperationException">The library refused the answer's head, or the app announced a length for a status that has no content.</exception>
    private ValueTask<FlushResult> FlushNow(object caller, CancellationToken cancellationToken)
    {
        using (Hold())
        {
            ThrowUnlessOpen(caller);
            StartNow();
            return Leave(cancellationToken);
        }
    }

    /// <summary>A wait for the client that the app may end. Then the answer breaks off, as on Kestrel: nobody knows how much of it the client has, or will get.</summary>
    /// <param name="room">What is waited for.</param>
    /// <param name="request">Whose answer it is: another request's is none of the caller's business, should that one be over.</param>
    /// <param name="cancellationToken">Ends it.</param>
    /// <returns>What the flush says.</returns>
    /// <exception cref="OperationCanceledException">The app ended the wait.</exception>
    private async Task<FlushResult> UntilCancelled(Task<FlushResult> room, object request, CancellationToken cancellationToken)
    {
        try
        {
            return await room.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            using (Hold())
                if (ReferenceEquals(_app, request) && _writable && !_answered)
                {
                    LetGo(isGone: true);
                    BreakOff(AbortedByToken);
                }
            throw;
        }
    }

    /// <summary>A write of an app that does not wait (<see cref="AllowSynchronousIO"/>).</summary>
    /// <param name="caller">As <see cref="Write"/> has it.</param>
    /// <param name="octets">The octets.</param>
    /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
    /// <exception cref="InvalidOperationException">As <see cref="Write"/> has it.</exception>
    private void WriteSynchronously(object caller, ReadOnlySpan<byte> octets)
    {
        ThrowUnlessWritable(caller);
        Starting()?.GetAwaiter().GetResult();
        Wait(WriteNow(caller, octets, CancellationToken.None));
    }

    /// <summary>A flush of such an app.</summary>
    /// <param name="caller">As <see cref="Flush"/> has it.</param>
    /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
    private void FlushSynchronously(object caller)
    {
        ThrowUnlessOpen(caller);
        Starting()?.GetAwaiter().GetResult();
        Wait(FlushNow(caller, CancellationToken.None));
    }

    /// <summary>
    /// Blocks the thread until a flush is over. But never one that serves a worker: that the client has taken enough is for that very thread to hear, or to see to, and it would wait for itself. So such an app's answer may have more waiting than it should.
    /// </summary>
    /// <param name="flush">The flush.</param>
    private static void Wait(ValueTask<FlushResult> flush)
    {
        if (flush.IsCompleted)
            _ = flush.GetAwaiter().GetResult();
        else if (Lane.Here is null)
            _ = flush.AsTask().GetAwaiter().GetResult();
    }

    /// <summary>Starts the answer: its OnStarting callbacks run, and its status and headers stand. Nothing leaves for it: the head goes with the next flush, as on Kestrel.</summary>
    /// <param name="cancellationToken">Cancelled before: nothing happens.</param>
    /// <returns>A completed task; or a faulted one if a callback threw or the request is over.</returns>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (HasStarted)
            return Task.CompletedTask;
        if (cancellationToken.IsCancellationRequested)
            return Task.FromCanceled(cancellationToken);
        try
        {
            object request = _app!;
            if (Starting() is { } starting)
                return StartBehind(starting, request);
            Started(request);
            return Task.CompletedTask;
        }
        catch (Exception e)
        {
            return Task.FromException(e);
        }

        async Task StartBehind(Task starting, object request)
        {
            await starting.ConfigureAwait(false);
            Started(request);
        }

        void Started(object request)
        {
            using (Hold())
            {
                ThrowUnlessOfThis(request);
                StartNow();
            }
        }
    }

    /// <summary>Refuses what comes behind its request, from a task that nobody awaited. For who holds <see cref="_writing"/>.</summary>
    /// <param name="request">What the app was given of the request that the call was about.</param>
    /// <exception cref="ObjectDisposedException">That one is over.</exception>
    private void ThrowUnlessOfThis(object request)
    {
        if (!_writable || !ReferenceEquals(_app, request))
            throw HasLeft();
    }

    /// <summary>From here on each flush leaves at once, and what was flushed before leaves now: for an app that has content to send while it computes, or blocks its thread, before it has waited for anything. ASP.NET Core's own server-sent events say so.</summary>
    internal void DisableBuffering()
    {
        using (Hold())
        {
            _gathers = false;
            if (_writable && _flushed && !_answered && MayLeave())
                SendKept();
        }
    }

    /// <summary>Sends a file's octets.</summary>
    /// <param name="path">The file.</param>
    /// <param name="offset">Where to start.</param>
    /// <param name="count">How many octets, or null for the rest.</param>
    /// <param name="cancellationToken">Cancels the copy.</param>
    /// <returns>The copy.</returns>
    public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) =>
        SendFileFallback.SendFileAsync(Stream, path, offset, count, cancellationToken);

    /// <summary>
    /// The app says that its answer is whole: it starts, if it had not, and leaves, and nothing can be written to it any more. The app may go on for as long as it likes, and what it fails
    /// with behind this is logged, and no business of its client's.
    /// </summary>
    /// <returns>A completed task, also where an OnStarting callback failed: the client gets a 500 then, as on Kestrel. Or a faulted one, if there is less than the app announced.</returns>
    public Task CompleteAsync()
    {
        try
        {
            object request = _app!;
            if (Starting() is { } starting)
                return CompleteBehind(starting, request);
            CompleteNow(request);
            return Task.CompletedTask;
        }
        catch (Exception e)
        {
            return Task.FromException(e);
        }

        async Task CompleteBehind(Task starting, object request)
        {
            await starting.ConfigureAwait(false);
            CompleteNow(request);
        }

        void CompleteNow(object request)
        {
            using (Hold())
            {
                if (!_writable || !ReferenceEquals(_app, request) || _completed)
                    return;                     // (it has left, or the app says it twice)
                if (_failure is null && TooShort(held: true) is { } error)
                    throw error;
                EndAnswer();
            }
        }
    }

    /// <summary>The app ends its answer with an error, which is logged: the source that it copied broke off, say. The client gets a 500 where nothing has left, and the end of what it has where something has; nothing can be written any more.</summary>
    /// <param name="exception">The error.</param>
    private void Fail(Exception exception)
    {
        var error = new ConnectionAbortedException("The BodyPipe was completed with an exception.", exception);
        using (Hold())
        {
            if (!_writable || _completed)
                return;
            _failure ??= error;
            _gone = _begun;                     // (its client gets no more of it: what the app still writes is taken and goes nowhere, as on Kestrel)
            EndAnswer();
        }
        _dispatcher.Logger.LogError(error, "An unhandled exception was thrown by the application.");
    }

    /// <summary>The app's last word on its answer, which leaves now, or an error in its place where something has failed it (<see cref="_failure"/>). For who holds <see cref="_writing"/>.</summary>
    /// <exception cref="InvalidOperationException">The headers changed as they were read: the app's end tries once more.</exception>
    private void EndAnswer()
    {
        _completed = true;
        if (_answered)
            return;
        if (MayLeave())
            Conclude(_failure, appRuns: true);
        else
            _endsLater = true;
    }

    /// <summary>
    /// The fields behind the answer's content, for who asks over HTTP/2 or HTTP/3 (over HTTP/1.1 there is no such feature, as on Kestrel): gRPC's status, say. They leave with the answer's end, and stand from then on.
    /// </summary>
    internal IHeaderDictionary Trailers
    {
        get => _replacedTrailers ?? (_trailers ??= new ResponseHeaders(_rules.AnswerEncoding) { IsReadOnly = _answered });
        set => _replacedTrailers = value;
    }

    // ---- the content's memory ---------------------------------------------------------------------------

    /// <summary>Gives the app memory of the body buffer to write into: room for <paramref name="sizeHint"/> more octets at the least.</summary>
    /// <param name="caller">The writer that was asked (<see cref="ThrowUnlessWritable"/>).</param>
    /// <param name="sizeHint">The least the writer needs; 0 means any.</param>
    /// <returns>The free part of the buffer.</returns>
    /// <exception cref="ObjectDisposedException">The answer has left.</exception>
    /// <exception cref="InvalidOperationException">The app has completed its answer.</exception>
    /// <exception cref="OverflowException">More than 2 GiB would wait to be flushed.</exception>
    private Memory<byte> BodyMemory(BodyWriter caller, int sizeHint)
    {
        using (Hold())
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
    /// <exception cref="OverflowException">More than 2 GiB would wait to be flushed.</exception>
    private Memory<byte> Room(int sizeHint)
    {
        int need = checked(_bodyLength + Math.Max(sizeHint, 1));
        if (need > _room)
            Grow(need - _bodyStart);
        _given = _room - _bodyLength;
        _lent = true;
        return _body.AsMemory(_bodyLength, _given);
    }

    /// <summary>
    /// Puts what has not left of the body into a larger buffer: at first an array of the shared pool's, which most answers fit into, and from there on, twice as large each time, one that the library can send
    /// from. Where the lane's last answer was long enough to be lent, such a one at once.
    /// </summary>
    /// <param name="need">How many octets that is to have room for, more than it has.</param>
    /// <exception cref="OverflowException">No array is so long.</exception>
    private void Grow(int need)
    {
        AnswerBuffers buffers = _lane.Buffers;
        if (_room == 0)
        {
            // (What the last answer was says something of another that is whole, and nothing of a part.)
            int usual = _begun ? 0 : buffers.Usual;
            if (need <= ShortBody && usual == 0)
            {
                _body = ArrayPool<byte>.Shared.Rent(ShortBody);
                _room = _body.Length;
                return;
            }
            need = Math.Max(need, usual);
        }
        AnswerBuffer larger = buffers.Rent(need);
        int unsent = _bodyLength - _bodyStart;
        _body.AsSpan(_bodyStart, unsent).CopyTo(larger.Octets);
        if (_lent)
            // Somebody was given the rest of the smaller one and has not counted it yet. They may still write there, so no pool
            // gets it (LetGoOfBody), or the next who has it would find their octets among its own. And they may count it yet, in the larger one, where
            // only its last user has written so far, for another client maybe: so that is wiped.
            larger.Octets.AsSpan(unsent).Clear();
        LetGoOfBody();                          // (its buffer may be the very next that somebody asks for: nothing of it is read any more)
        _body = larger.Octets;
        _buffer = larger;
        _room = larger.Room;
        (_bodyStart, _bodyLength) = (0, unsent);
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
        using (Hold())
        {
            if (!ReferenceEquals(caller, _writer))
                throw HasLeft();                // (or it would count what this request's app was given and has not written yet)
            if ((uint)count > (uint)_given)     // (a negative one is a large one here; behind the answer nothing is given)
                throw new ArgumentOutOfRangeException(nameof(count), count, "More than the memory that was given.");
            ThrowIfTooMany(count);
            if (HasStarted)
                ThrowIfWithoutContent();
            _bodyLength += count;
            _unflushed += count;
            _given -= count;
            _lent = false;
        }
    }
}
