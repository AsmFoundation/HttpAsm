using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Tasks.Sources;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-17, "measure both") A response body still on its way from the worker
/// that carries it (httpasm_upstream_post_streamed): the response was handed to the caller at its head, and its body
/// is read through this - pulled (<see cref="PullBody"/>, the owner's pick of 2026-12-18) behind one
/// <see cref="Stream"/> and one <see cref="HttpContent"/> (<see cref="StreamedContent"/>).
/// </summary>
/// <remarks>
/// <para>
/// Threads: the worker delivers (<see cref="Deliver"/>, from on_body) while one reader reads on its own thread, and a
/// token's callback or a disposal may cancel from a third. <see cref="Gate"/> serializes all of them, and every native
/// call on the stream (a read, a resume, a cancel) is made under it - none of them waits for the worker, so the worker
/// taking the gate in its delivery never waits long. The final status is recorded under the gate too, and no native
/// call is made once it is: the library frees the stream's record with its final status, and a call after it would
/// touch freed memory (httpasm.h's rule for the caller).
/// </para>
/// <para>
/// The request's GC handle - both callbacks' context and the cancel's key - is released by the final status here and
/// by the request's send (<see cref="WorkersEngine.Pending.ReleaseHandle"/>), whichever comes last: a cancel made under
/// the gate before the final status is pushed to every worker before the handle can go to another request, so it never
/// ends that one.
/// </para>
/// <para>
/// A reader's continuation runs on .NET's pool, never on the worker (<see cref="Source"/>'s
/// RunContinuationsAsynchronously): a caller's code never holds a worker.
/// </para>
/// </remarks>
internal abstract class StreamedBody : IValueTaskSource<int>
{
    /// <summary>-ECANCELED: a cancel's or a stop's final status.</summary>
    protected const int Ecanceled = -125;

    /// <summary>(C5) -ENOMEM: no memory for what came behind the body.</summary>
    protected const int Enomem = -12;

    /// <summary>The engine, whose server every native call needs. (C5) The body holds its pool, and through it the engine, up to its final status: no call is made behind that.</summary>
    protected readonly WorkersEngine Engine;

    /// <summary>The native stream (httpasm_upstream_stream *), valid until its final status.</summary>
    protected readonly nint Stream;

    /// <summary>The request this body answers: its GC handle is the callbacks' context and the cancel's key.</summary>
    protected readonly WorkersEngine.Pending Owner;

    /// <summary>Serializes the worker's deliveries, the reader, and the cancels (see the class's remarks).</summary>
    protected readonly Lock Gate = new();

    /// <summary>A waiting reader's completion: reset by the reader under <see cref="Gate"/>, set by the worker outside
    /// it. A mutable struct: used in place, never copied.</summary>
    protected ManualResetValueTaskSourceCore<int> Source;

    /// <summary>0 while the body is on its way; 1 at its end; below 0 its failure. Written once, under
    /// <see cref="Gate"/>; no native call follows it.</summary>
    protected int FinalStatus;

    /// <summary>The content or its stream was disposed: the body is cancelled if it has not ended, and what still
    /// comes is dropped.</summary>
    protected bool Abandoned;

    /// <summary>(C5) The fields that came behind the body, from the worker, which told its end, to the reader who hears of it and puts them into the message (<see cref="BodyHold.Tell"/>); null where none came, and
    /// for a body that ended with nobody reading. Written before the read it belongs to is answered, taken by whoever reads.</summary>
    internal KeyValuePair<string, string>[]? Behind;

    /// <summary>A body for a stream head() gave.</summary>
    /// <param name="engine">The engine that posted the request.</param>
    /// <param name="stream">The native stream.</param>
    /// <param name="owner">The request (its handle holds a reference for this body: the caller added it).</param>
    protected StreamedBody(WorkersEngine engine, nint stream, WorkersEngine.Pending owner)
    {
        Engine = engine;
        Stream = stream;
        Owner = owner;
        Source.RunContinuationsAsynchronously = true;
    }

    /// <summary>on_body, on the worker: octets (valid for this call only) and their status. Never throws (the caller,
    /// an unmanaged callback, catches anyway).</summary>
    /// <param name="octets">The octets, or null with none.</param>
    /// <param name="length">How many.</param>
    /// <param name="status">0 more to come, 1 the end, below 0 the failure.</param>
    /// <returns>(pushed) nonzero to pause the connection until a resume; (pulled) ignored.</returns>
    internal abstract unsafe int Deliver(byte* octets, nuint length, int status);

    /// <summary>Reads the body's next octets.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="hold">(C4h) The caller's hold on this body, kept until the read is answered: a read is often all that is left of its response.</param>
    /// <param name="token">Cancels the read: the body is ended in its worker, and the read throws.</param>
    /// <returns>How many came; 0 at the body's end. (C5) An empty buffer gets 0 too, and only once there is something to read, or the end.</returns>
    /// <exception cref="HttpIOException">The body failed (the upstream cut it, a timeout, the engine stopping), or was disposed while this waited.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body's content or stream was disposed before.</exception>
    /// <exception cref="InvalidOperationException">Another read of this body is on its way.</exception>
    internal abstract ValueTask<int> ReadAsync(Memory<byte> buffer, BodyHold hold, CancellationToken token);

    /// <summary>Reads the body's next octets, blocking the calling thread until they come.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="hold">(C4h) The caller's hold on this body, kept until the read is answered.</param>
    /// <returns>How many came; 0 at the body's end. (C5) An empty buffer gets 0 too, and only once there is something to read, or the end.</returns>
    /// <exception cref="HttpIOException">The body failed, or was disposed while this waited.</exception>
    /// <exception cref="ObjectDisposedException">The body's content or stream was disposed before.</exception>
    /// <exception cref="InvalidOperationException">Another read of this body is on its way.</exception>
    internal abstract int Read(Span<byte> buffer, BodyHold hold);

    /// <summary>(C5) How many octets the next read asks the worker for, where its reader's buffer is smaller: a reader that has a choice asks for as many, and nothing is read ahead beside its own buffer.</summary>
    internal abstract int NextRead { get; }

    /// <summary>Writes the rest of the body to a stream.</summary>
    /// <param name="destination">The target.</param>
    /// <param name="bufferSize">A hint, which nobody takes yet: how much is read at once goes by the target and the body's length.</param>
    /// <param name="hold">(C4h) The caller's hold on this body, kept until the end was written.</param>
    /// <param name="token">Cancels the copy (the body is then ended in its worker).</param>
    /// <returns>When the body's end was written.</returns>
    /// <exception cref="HttpIOException">The body failed, or was disposed while this was under way.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body's content or stream was disposed before.</exception>
    internal abstract Task CopyToAsync(Stream destination, int bufferSize, BodyHold hold, CancellationToken token);

    /// <summary>
    /// The caller is done with the body (its stream or content disposed, or - (C4h) - nothing of it left: <see cref="BodyHold"/>). One that has not ended is drained (the
    /// owner's pick of 2026-12-18, "Drain, then reuse"): its worker reads the rest and drops it within the handler's
    /// <see cref="HttpAsmClientOptions.MaxResponseDrainSize"/> and <see cref="HttpAsmClientOptions.ResponseDrainTimeout"/>
    /// (<see cref="WorkersEngine.DrainStream"/>), then keeps the connection for the next request - or closes it past
    /// either, so a large answer read in part never keeps one busy. A body whose read is on its way (a disposal
    /// racing a read on another thread), a drain turned off (either limit zero) or a refused one is cancelled instead,
    /// its connection closed at once. Either way its final status comes later and what still comes is dropped.
    /// Idempotent.
    /// </summary>
    internal virtual void Abandon()
    {
        lock (Gate)
        {
            if (Abandoned)
                return;
            Abandoned = true;
            if (FinalStatus != 0)
                return;
            // A read on its way holds a buffer the worker writes into: a drain would end it as a cancel does anyway
            // (httpasm.h), so the cancel says so at once. A drain refused (off, -EBUSY) is
            // cancelled too: the stream is not final, so the cancel still finds it.
            if (!ReadOnItsWay && Engine.DrainStream(Stream) == 0)
                return;
            Engine.CancelStream(Owner.Context);
        }
    }

    /// <summary>(C5) Whoever waits for the end of a body given up (<see cref="DrainAsync"/>); null where nobody does. Set under
    /// <see cref="Gate"/> while the body is on its way.</summary>
    private TaskCompletionSource<bool>? _drained;

    /// <summary>
    /// (C5) Gives the body up as <see cref="Abandon"/> does and tells when that is done, and how: a connection that waits for the next message of NTLM or Negotiate takes it only once the challenge's own body is off it.
    /// </summary>
    /// <returns>True once the body was read to its end, and the connection lives on; false where it was closed - the body was longer than
    /// <see cref="HttpAsmClientOptions.MaxResponseDrainSize"/>, or slower than <see cref="HttpAsmClientOptions.ResponseDrainTimeout"/>, or it broke. It ends by itself within that window.</returns>
    internal Task<bool> DrainAsync()
    {
        TaskCompletionSource<bool> drained;
        lock (Gate)
        {
            if (FinalStatus != 0)
                return Task.FromResult(FinalStatus == 1);
            drained = _drained ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        Abandon();
        return drained.Task;
    }

    /// <summary>(C5) The body's final status came, and was recorded under <see cref="Gate"/>: the request's content, where it was still on its way beside this answer (HTTP/2 and HTTP/3), goes nowhere any more
    /// (<see cref="UploadBody.End"/>), and who waits for a drain hears it. Called outside the gate, on the worker, before its callback returns: no piece may be sent once it did.</summary>
    /// <param name="status">It: 1, or below 0.</param>
    protected void Ended(int status)
    {
        Owner.Upload?.End(status == 1 ? 0 : status);
        _drained?.TrySetResult(status == 1);
    }

    /// <summary>A read of the body is lent to the worker and not answered yet - read under <see cref="Gate"/>, where
    /// reads are lent and answered.</summary>
    protected virtual bool ReadOnItsWay => false;

    /// <summary>A read's token was cancelled: the body is ended in its worker, whose -ECANCELED wakes the read.</summary>
    protected void Cancel()
    {
        lock (Gate)
        {
            if (FinalStatus == 0)
                Engine.CancelStream(Owner.Context);
        }
    }

    /// <summary>Registers a waiting read's token: its cancellation ends the body (<see cref="Cancel"/>).</summary>
    /// <param name="token">The read's token.</param>
    /// <returns>The registration (default for a token that cannot be cancelled).</returns>
    protected CancellationTokenRegistration Watch(CancellationToken token) =>
        token.CanBeCanceled ? token.UnsafeRegister(static state => ((StreamedBody)state!).Cancel(), this) : default;

    /// <summary>What a read throws for a failed body: a disposal's refusal, a cancellation the read's token asked for,
    /// or the library's error as an <see cref="HttpIOException"/>, as .NET's own handler reports a body cut short - (C5) with the error code in it where one ended the body (<see cref="HttpProtocolException"/>).</summary>
    /// <param name="status">The final status (below 0).</param>
    /// <param name="token">The read's token.</param>
    /// <param name="wasUnderWay">(C5) The read was on its way as the body ended; else it came after that, and is refused.</param>
    /// <returns>The exception.</returns>
    protected Exception Failure(int status, CancellationToken token, bool wasUnderWay)
    {
        // (The token first: a program may well dispose a response because its token was cancelled, by a registration of its own on it. That is a cancel to it, whichever of the two came here first.)
        if (status == Ecanceled && token.IsCancellationRequested)
            return Errors.Cancelled(token);
        if (Abandoned)
            return wasUnderWay ? Errors.DisposedMeanwhile() : new ObjectDisposedException(nameof(StreamedContent), "The response's body was disposed before it was read to its end.");
        var text = $"HttpAsm's client engine: the response's body failed: {Errors.Describe(status, Owner.Origin.Kind)}.";
        if (ProtocolErrors.CodeOf(status, Owner.Origin.Kind) is { } code)
            return new HttpProtocolException(code, text, null);
        // (What broke the body's rules - a chunk that does not read - is an invalid answer; all else that ends one is its end.)
        var kind = Errors.KindOf(status) is (HttpRequestError.InvalidResponse or HttpRequestError.ConfigurationLimitExceeded) and var told ? told : HttpRequestError.ResponseEnded;
        return new HttpIOException(kind, text);
    }

    /// <summary>The exception for a read the library refused at once (a read or resume made as the engine stops).</summary>
    /// <param name="refusal">The call's -errno.</param>
    /// <returns>The exception.</returns>
    protected static Exception Refused(int refusal) =>
        new HttpIOException(HttpRequestError.ResponseEnded, $"HttpAsm's client engine refused to read the response's body: {Errors.Describe(refusal)}.");

    /// <summary>IValueTaskSource: the waiting read's result.</summary>
    /// <param name="token">The source's version.</param>
    /// <returns>The octets (pulled) or 0 (pushed: a wake).</returns>
    public int GetResult(short token) => Source.GetResult(token);

    /// <summary>IValueTaskSource: whether the waiting read was answered.</summary>
    /// <param name="token">The source's version.</param>
    /// <returns>Its status.</returns>
    public ValueTaskSourceStatus GetStatus(short token) => Source.GetStatus(token);

    /// <summary>IValueTaskSource: the waiting read's continuation (run on the pool).</summary>
    /// <param name="continuation">The continuation.</param>
    /// <param name="state">Its state.</param>
    /// <param name="token">The source's version.</param>
    /// <param name="flags">How to run it.</param>
    public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
        Source.OnCompleted(continuation, state, token, flags);
}

/// <summary>
/// (C4h) The caller's hold on a streamed body: its content, the stream taken from it, and every read and copy under way keep this, and nothing keeps it that outlives them. So once the garbage
/// collector finds it unreachable nobody can read the rest any more - a response nobody disposed -, and the body is given up as a disposal gives it up: its connection, or its stream, is free
/// for another request. .NET's own handler does the same, from the finalizers of its HttpConnection, Http2ReadWriteStream and Http3ReadStream.
/// </summary>
/// <param name="body">The body. It does not know this object: the worker keeps the body reachable for as long as it is on its way.</param>
/// <remarks>
/// <para>
/// Footgun: a read's own code must keep this until it was answered - as an async method's parameter that is used after its last await, or used after a call that blocks. Else the collector takes the body
/// away under a read that waits: `return await stream.ReadAsync(buffer)` as a method's last line leaves nothing else that holds the stream.
/// </para>
/// <para>
/// It comes when the collector runs, not before: until then a response nobody disposed holds what it has, with either handler. Costs a streamed answer one small object more; its finalizer runs only
/// for a body that was neither disposed nor read to its end.
/// </para>
/// </remarks>
internal sealed class BodyHold(StreamedBody body)
{
    /// <summary>The body: pass this object to its every read and copy.</summary>
    internal StreamedBody Body => body;

    /// <summary>(C5) The message whose content the body is: what came behind the body goes into it. Known on this side alone: a message that the body knew would be held by the worker, through the body, and nobody could
    /// collect a forgotten one. Null only until the message is made, which is before anybody reads.</summary>
    internal HttpResponseMessage? Message { get; set; }

    /// <summary>The caller is done: the body is given up now (<see cref="StreamedBody.Abandon"/>), and the collector has nothing left to do for it. Idempotent.</summary>
    internal void GiveUp()
    {
        GC.SuppressFinalize(this);
        body.Abandon();
    }

    /// <summary>The body was read to its end: nothing is left to give back, disposed or not.</summary>
    internal void Ended() => GC.SuppressFinalize(this);

    /// <summary>(C5) The program has the last of the body: what came behind it goes into the message, on the reader's own thread and before the read returns that brought the end. So a program finds it there however it
    /// read, and never sees its message change under it. No sooner: an answer given up half read has none, as with .NET's handler. Idempotent.</summary>
    internal void Tell()
    {
        if (body.Behind is not { } fields)
            return;
        body.Behind = null;
        if (Message is { } message)
            Trailers.AddTo(message, fields);
    }

    /// <summary>Nobody can read the body any more, and nobody disposed it.</summary>
    ~BodyHold() => body.Abandon();
}

/// <summary>
/// (C2: the owner's pick of 2026-12-18, "Read-ahead + filled read") The handler's streamed body, pulled
/// (HTTPASM_UPSTREAM_STREAM_PULL): each read lends a buffer to the worker (httpasm_upstream_read), which puts into it all
/// that a turn of the connection brings - a body of known length straight from the socket, the kernel's copy the only one,
/// (C5) or opened into it from its TLS records - and answers in on_body;
/// nothing is read between reads, so a reader that waits leaves the server's sending waiting in TCP and holds no
/// queue. A read smaller than <see cref="WorkersEngine.AheadSize"/> lends the engine's pinned buffer of that size
/// instead and is answered from it, as are the reads after it until it is drained - one round trip through the worker
/// per 256 KiB (a Xeon E5-2690 v2: 1.2x less CPU than SocketsHttpHandler on a streamed answer); a larger read lends its own. (C5) Of a body whose
/// length nobody knows less is asked for until more comes (<see cref="Next"/>): it may stand open for hours with a read that waits.
/// HttpClient's own buffering (GetByteArrayAsync and GetStringAsync call the stream's CopyToAsync, a buffered GetAsync
/// the content's SerializeToStreamAsync) takes the rest in fill reads (HTTPASM_UPSTREAM_READ_FILL): one buffer of the
/// body's length, at most <see cref="FillPiece"/>, answered once full or at the end - one hand-off per buffer, as
/// C1's whole path made one per answer, without its copy out of the worker's input.
/// </summary>
/// <param name="engine">The engine that posted the request.</param>
/// <param name="stream">The native stream.</param>
/// <param name="owner">The request.</param>
/// <param name="length">The body's length from its head (Content-Length), or null when the head named none.</param>
internal sealed class PullBody(WorkersEngine engine, nint stream, WorkersEngine.Pending owner, long? length)
    : StreamedBody(engine, stream, owner)
{
    /// <summary>The largest buffer a fill read lends (one hand-off each): a body longer than this takes several.</summary>
    internal const int FillPiece = 1024 * 1024;

    /// <summary>The body's length, or null: the size of the first fill read's buffer when it is below
    /// <see cref="FillPiece"/>.</summary>
    private readonly long? _length = length;

    /// <summary>
    /// The read-ahead buffer (the engine's, pinned), with the octets in it that nobody has read yet; null before the first read that lends one and after the body's end. (C5) Whoever uses it - a read, a copy, a disposal - takes it out of here
    /// first and puts it back when done, so it is null meanwhile too, and has one user at a time. A program that reads one answer from two threads at once, which it must not, had it given back to the engine under a read that waited, and what
    /// the worker then wrote there went to another answer's reader as well.
    /// </summary>
    private ReadAheadBuffer? _ahead;

    /// <summary>(C5) The body was given up with octets in the read-ahead buffer: whoever reads on all the same hears that, and not that the body is over.</summary>
    private bool _cut;

    /// <summary>(C5) What the last read asked for - 0 before the first -, and what it brought: the next one's size goes by them (<see cref="NextRead"/>).</summary>
    private int _asked, _came;

    /// <summary>A read is lent to the worker and not answered yet.</summary>
    private bool _reading;

    /// <summary>The body's end came: every later read returns 0.</summary>
    private bool _ended;

    /// <summary>The last answer's status, written by the worker before it completes the read.</summary>
    private int _status;

    /// <inheritdoc/>
    protected override bool ReadOnItsWay => _reading;

    /// <inheritdoc/>
    internal override unsafe int Deliver(byte* octets, nuint length, int status)
    {
        // (C5) What came behind the body stands until this call returns, and its reader comes later. It may be what says whether all went well (gRPC's grpc-status): where there is no memory for it the body fails, for
        // an end without it would say that nothing came - and an exception out of here would leave the reader waiting for good.
        KeyValuePair<string, string>[]? behind = null;
        if (status == 1)
        {
            try
            {
                behind = Trailers.Behind(Stream);
            }
            catch (OutOfMemoryException)
            {
                status = Enomem;
            }
        }
        bool answer;
        lock (Gate)
        {
            // A final status with no read waiting (a cancel, the stop, a drain's end) only marks the body: the next read meets it. (C5) So it is not the last answer's either, whose reader may not have come
            // to look at that yet (Settle): the end of a drain, which a disposal on another thread began, told such a reader that its body had come whole. Nor is what came behind a drained body anybody's: no read tells its end.
            answer = _reading;
            _reading = false;
            if (answer)
            {
                _status = status;
                Behind = behind;
            }
            if (status != 0)
                FinalStatus = status;
        }
        if (status != 0)
        {
            Owner.ReleaseHandle();
            Ended(status);
        }
        if (answer)
            Source.SetResult((int)length);
        return 0;
    }

    /// <inheritdoc/>
    internal override ValueTask<int> ReadAsync(Memory<byte> buffer, BodyHold hold, CancellationToken token)
    {
        if (token.IsCancellationRequested)
            return ValueTask.FromCanceled<int>(token);
        // Octets read ahead answer first, with no call at all. (C5) An empty buffer goes the way of a small one: it waits for the read-ahead buffer to be filled, and leaves everything in it.
        var ahead = Interlocked.Exchange(ref _ahead, null);
        if (ahead is { Left: > 0 })
            return new(Serve(ahead, buffer.Span, hold));
        var wanted = NextRead;
        if (buffer.Length < wanted)
            return ReadAhead(Sized(ahead, wanted), buffer, hold, token);
        if (ahead is not null)
            Engine.ReturnAhead(ahead);                                  // (the reader's own is large enough)
        return Lend(buffer, hold, token);
    }

    /// <summary>
    /// (C5) How many octets the next read asks the worker for. A body of known length: all of it, up to <see cref="WorkersEngine.AheadSize"/>, for it is on its way. Any other's first read asks for <see cref="WorkersEngine.AheadFirst"/>, more than most
    /// of those have, and each later one goes by what the last one brought (<see cref="Next"/>).
    /// </summary>
    /// <value>The octets: <see cref="WorkersEngine.AheadIdle"/>, <see cref="WorkersEngine.AheadFirst"/> or <see cref="WorkersEngine.AheadSize"/>, or something between them where the reader's own buffers were used.</value>
    internal override int NextRead => _length switch
    {
        null => _asked == 0 ? WorkersEngine.AheadFirst : Next(_asked, _came, WorkersEngine.AheadSize),
        <= WorkersEngine.AheadIdle => WorkersEngine.AheadIdle,
        <= WorkersEngine.AheadFirst => WorkersEngine.AheadFirst,
        _ => WorkersEngine.AheadSize,
    };

    /// <summary>
    /// (C5) What to ask for after a read of a body whose length nobody knows: four times as much where that one came back full, for there is more; and only <see cref="WorkersEngine.AheadIdle"/> where less than that came, for then the reader keeps up with
    /// its server, and the next read may wait for hours, its buffer with it - an event stream, a gRPC call.
    /// </summary>
    /// <param name="asked">What that read asked for.</param>
    /// <param name="came">What it brought.</param>
    /// <param name="most">The most there is to ask for.</param>
    /// <returns>The octets.</returns>
    /// <remarks>Until 2026-12-25 each read asked for the most there is, 256 KiB, and HttpClient's own for 1 MiB. 400 answers without a length that waited for their server at the same time had .NET's heap at its end in a container of 512 MB, which gives
    /// it three quarters of that; and it counts what was asked for, not what came.</remarks>
    private static int Next(int asked, int came, int most) =>
        came >= asked ? (int)Math.Min(asked * 4L, most) : came < WorkersEngine.AheadIdle ? WorkersEngine.AheadIdle : asked;

    /// <summary>(C5) A read-ahead buffer with room for what the next read wants: the one the caller has where it is of that size, else that one goes back and another comes.</summary>
    /// <param name="ahead">The caller's, with nothing left in it; null: it has none.</param>
    /// <param name="wanted">The octets (<see cref="NextRead"/>).</param>
    /// <returns>The buffer, the caller's.</returns>
    private ReadAheadBuffer Sized(ReadAheadBuffer? ahead, int wanted)
    {
        if (ahead is not null)
        {
            if (WorkersEngine.AheadKind(wanted) == WorkersEngine.AheadKind(ahead.Whole.Length))
                return ahead;
            Engine.ReturnAhead(ahead);
        }
        return Engine.RentAhead(wanted);
    }

    /// <summary>A small read with read-ahead: the read-ahead buffer is lent whole, then the read is answered from it.</summary>
    /// <param name="ahead">(C5) The buffer, this read's now, with nothing left in it.</param>
    /// <param name="buffer">The reader's buffer.</param>
    /// <param name="hold">The caller's hold, for the lent read (what is read ahead is this body's own, given up or not).</param>
    /// <param name="token">The read's token.</param>
    /// <returns>The octets copied into the reader's buffer; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ReadAhead(ReadAheadBuffer ahead, Memory<byte> buffer, BodyHold hold, CancellationToken token)
    {
        try
        {
            ahead.Filled(await Lend(ahead.Whole, hold, token, own: true).ConfigureAwait(false));
        }
        catch
        {
            Failed(ahead);
            throw;
        }
        return Serve(ahead, buffer.Span, hold);
    }

    /// <summary>Copies read-ahead octets into a read's buffer; the read-ahead buffer goes back to the engine once the body ended
    /// and nothing is left in it, and (C5) what came behind the body goes into its message then. Else the next read finds it in its place.</summary>
    /// <param name="ahead">The read-ahead buffer, the caller's until here.</param>
    /// <param name="destination">The read's buffer.</param>
    /// <param name="hold">The caller's hold, which knows the message.</param>
    /// <returns>The octets copied (0 only at the end, or into an empty buffer).</returns>
    private int Serve(ReadAheadBuffer ahead, Span<byte> destination, BodyHold hold)
    {
        var n = ahead.Take(destination);
        if (_ended && ahead.Left == 0)
        {
            Engine.ReturnAhead(ahead);
            hold.Tell();
        }
        else
            PutBack(ahead);
        return n;
    }

    /// <summary>(C5) The read-ahead buffer's user is done with it: the next one finds it in its place - or the engine does, where the body was given up meanwhile. (Not always: the disposal may look for it a moment too early, and this for the
    /// disposal. The collector has it then.)</summary>
    /// <param name="ahead">The buffer.</param>
    private void PutBack(ReadAheadBuffer ahead)
    {
        Volatile.Write(ref _ahead, ahead);
        if (Volatile.Read(ref Abandoned))
            DropAhead();
    }

    /// <summary>(C5) A read ahead failed, so its buffer goes back to the engine, for the worker is done with a read whose failure it told. Not where the wait itself failed, for want of memory, or where this read was refused beside another one:
    /// somebody's buffer is lent then, and it may be this one.</summary>
    /// <param name="ahead">The buffer.</param>
    private void Failed(ReadAheadBuffer ahead)
    {
        if (!Volatile.Read(ref _reading))
            Engine.ReturnAhead(ahead);
    }

    /// <summary>(C5) What was read ahead is nobody's any more: the buffer goes back to the engine, which would have to make a new one for the next answer; an answer that is read in part, and disposed, lost one each time until 2026-12-25.</summary>
    private void DropAhead()
    {
        if (Interlocked.Exchange(ref _ahead, null) is not { } spare)
            return;
        _cut |= spare.Left > 0;
        Engine.ReturnAhead(spare);
    }

    /// <inheritdoc/>
    internal override void Abandon()
    {
        base.Abandon();
        DropAhead();
    }

    /// <summary>Lends a buffer to the worker (httpasm_upstream_read) and waits for its answer: the pulled read itself.</summary>
    /// <param name="buffer">The buffer: the reader's, the read-ahead one, or a fill read's.</param>
    /// <param name="hold">The caller's hold, kept until the answer (<see cref="Answer"/>).</param>
    /// <param name="token">The read's token.</param>
    /// <param name="flags">The read's flags: <see cref="Native.ReadFill"/> for a fill read, else 0.</param>
    /// <param name="own">(C5) The buffer is the body's own - octets read ahead, or on their way to a copy's target -: the program does not have them yet, and whoever hands the last of them on tells what came behind.</param>
    /// <returns>The octets the worker put in it; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    /// <exception cref="InvalidOperationException">Another read is on its way.</exception>
    private unsafe ValueTask<int> Lend(Memory<byte> buffer, BodyHold hold, CancellationToken token, uint flags = 0, bool own = false)
    {
        var pin = buffer.Pin();
        short version;
        int refused;
        lock (Gate)
        {
            if (Settled(token) is { } settled)
            {
                pin.Dispose();
                return settled;
            }
            Source.Reset();
            version = Source.Version;
            _reading = true;
            _asked = buffer.Length;
            refused = Engine.ReadStream(Stream, (byte*)pin.Pointer, buffer.Length, flags);
            if (refused != 0)
                _reading = false;
        }
        if (refused != 0)
        {
            pin.Dispose();
            return ValueTask.FromException<int>(Refused(refused));
        }
        return Answer(version, pin, hold, own, token);
    }

    /// <summary>Waits for a lent read's answer (the buffer unpinned once it came), then settles it.</summary>
    /// <param name="version">The source's version for this read.</param>
    /// <param name="pin">Its buffer, pinned until the answer. (C5) This read's own to let go of, and so not the body's: a second read that comes as the first was answered, but before its reader ran on, had its buffer let go of by that one while the
    /// worker wrote there.</param>
    /// <param name="hold">The caller's hold: this method's state has it while the read waits, and the worker, through the body, has that.</param>
    /// <param name="own">(C5) The buffer is the body's own (<see cref="Lend"/>).</param>
    /// <param name="token">The read's token (watched while it waits).</param>
    /// <returns>The octets.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> Answer(short version, MemoryHandle pin, BodyHold hold, bool own, CancellationToken token)
    {
        int length;
        try
        {
            using (Watch(token))
                length = await new ValueTask<int>(this, version).ConfigureAwait(false);
        }
        finally
        {
            pin.Dispose();
        }
        length = Settle(length, token);
        Release(hold, own);
        return length;
    }

    /// <summary>(C4h) A read is over with its hold, and no sooner: until here nothing may give the body up. One that came to the body's end leaves the collector nothing to do.</summary>
    /// <param name="hold">The caller's hold.</param>
    /// <param name="own">(C5) The octets went into a buffer of the body's own, not to the program, which hears of what came behind them once it has them.</param>
    private void Release(BodyHold hold, bool own)
    {
        if (_ended)
        {
            hold.Ended();
            if (!own)
                hold.Tell();
        }
        GC.KeepAlive(hold);
    }

    /// <inheritdoc/>
    internal override int Read(Span<byte> buffer, BodyHold hold)
    {
        var ahead = Interlocked.Exchange(ref _ahead, null);
        if (ahead is { Left: > 0 })
            return Serve(ahead, buffer, hold);
        var wanted = NextRead;
        if (buffer.Length < wanted)
        {
            ahead = Sized(ahead, wanted);
            try
            {
                ahead.Filled(LendBlocking(ahead.Whole.Span, hold, own: true));
            }
            catch
            {
                Failed(ahead);
                throw;
            }
            return Serve(ahead, buffer, hold);
        }
        if (ahead is not null)
            Engine.ReturnAhead(ahead);                                  // (the reader's own is large enough)
        return LendBlocking(buffer, hold, own: false);
    }

    /// <summary>Lends a buffer to the worker and blocks the calling thread until its answer.</summary>
    /// <param name="buffer">The buffer: the reader's, or the read-ahead one.</param>
    /// <param name="hold">The caller's hold, kept until the answer.</param>
    /// <param name="own">(C5) It is the read-ahead one (<see cref="Lend"/>).</param>
    /// <returns>The octets the worker put in it; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    /// <exception cref="InvalidOperationException">Another read is on its way.</exception>
    private unsafe int LendBlocking(Span<byte> buffer, BodyHold hold, bool own)
    {
        fixed (byte* p = buffer)
        {
            short version;
            int refused;
            lock (Gate)
            {
                if (Settled(default) is { } settled)
                    return settled.GetAwaiter().GetResult();
                Source.Reset();
                version = Source.Version;
                _reading = true;
                _asked = buffer.Length;
                refused = Engine.ReadStream(Stream, p, buffer.Length, 0);
                if (refused != 0)
                    _reading = false;
            }
            if (refused != 0)
                throw Refused(refused);
            // The buffer stays pinned by the fixed statement while the thread blocks for the answer.
            var length = new ValueTask<int>(this, version).AsTask().GetAwaiter().GetResult();
            length = Settle(length, default);
            Release(hold, own);
            return length;
        }
    }

    /// <summary>
    /// Writes the rest of the body to a stream: what the read-ahead buffer holds first, then one pooled buffer lent again and again and written on. Into a buffer of HttpClient's
    /// (GetByteArrayAsync, GetStringAsync, a buffered GetAsync) or a plain <see cref="MemoryStream"/> by fill reads, each answered once full or at the body's end, of the body's length and at most
    /// <see cref="FillPiece"/>: a 1 MiB answer is one hand-off from the worker. Into any other stream by reads that are answered with what came. (C5) Where nobody knows the length the buffer begins with <see cref="WorkersEngine.AheadFirst"/>, and
    /// another one takes its place as more comes (<see cref="Next"/>).
    /// </summary>
    /// <remarks>Until 2026-12-24 every copy went by fill reads. A program that copied an event stream to a client of its own, or a slow download to a file, was given nothing until a megabyte had come or the
    /// answer ended; .NET's handler hands on what comes. Nobody sees the octets of a buffer before the last one came, so there the fewer hand-offs cost nothing.</remarks>
    /// <param name="destination">The target.</param>
    /// <param name="bufferSize">Not read: the reads' size goes by the target and the body's length.</param>
    /// <param name="hold">(C4h) The caller's hold, kept until the end was written: between two reads, while the target takes its octets, a copy is all that holds the body.</param>
    /// <param name="token">Cancels the copy, ending the body in its worker.</param>
    /// <returns>When the body's end was written.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    /// <exception cref="InvalidOperationException">A read of this body is on its way.</exception>
    internal override async Task CopyToAsync(Stream destination, int bufferSize, BodyHold hold, CancellationToken token)
    {
        // What was read ahead goes first, and its buffer back to the engine before the copy's own reads. (Beside a read that waits there is none here: it is that read's.)
        if (Interlocked.Exchange(ref _ahead, null) is { } ahead)
        {
            try
            {
                if (ahead.Left > 0)
                    await destination.WriteAsync(ahead.Unread, token).ConfigureAwait(false);
            }
            finally
            {
                Engine.ReturnAhead(ahead);
            }
        }
        if (_ended)
        {
            hold.Ended();
            hold.Tell();
            return;                                                     // all of it was read ahead: no buffer to rent
        }
        // (A stream of a program's own may be made of MemoryStream: the type itself, then, not what derives from it. HttpClient's buffers are HttpContent's own classes. Whatever else in that assembly can be written to is a request of .NET's
        // handler, on its way to another server, and there an event stream that is passed on waited for its megabyte until 2026-12-25.)
        var type = destination.GetType();
        var buffers = type == typeof(MemoryStream) || type.DeclaringType == typeof(HttpContent);
        var most = buffers ? FillPiece : WorkersEngine.AheadSize;
        var size = (int)Math.Clamp(_length ?? WorkersEngine.AheadFirst, 1, most);
        var buffer = ArrayPool<byte>.Shared.Rent(size);
        var isUnderWay = false;
        try
        {
            int n;
            // The worker holds the buffer until its read is answered, and never after - the pool gets it back only once the
            // last read was answered.
            while ((n = await Lend(buffer.AsMemory(0, size), hold, token, buffers ? Native.ReadFill : 0, own: true).ConfigureAwait(false)) > 0)
            {
                isUnderWay = true;
                await destination.WriteAsync(buffer.AsMemory(0, n), token).ConfigureAwait(false);
                if (_length is null && !_ended && Next(size, n, most) is var next && next != size)
                {
                    // (The old one first, for the new one may find no memory; and the array that is given back below is the one that is there.)
                    ArrayPool<byte>.Shared.Return(buffer);
                    buffer = [];
                    buffer = ArrayPool<byte>.Shared.Rent(size = next);
                }
            }
            hold.Ended();
            hold.Tell();
        }
        // (C5) Disposed while the target took its octets: no read waited that the disposal could have woken, and the next one was refused. The copy was under way all the same.
        catch (ObjectDisposedException) when (isUnderWay && Abandoned)
        {
            throw Errors.DisposedMeanwhile();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>The outcome of a read that cannot be lent (under <see cref="StreamedBody.Gate"/>): the end's 0, the failure, the
    /// disposal, or a read already on its way; null when one may be lent.</summary>
    /// <param name="token">The read's token, for a cancellation's mapping.</param>
    /// <returns>The read's result, or null.</returns>
    private ValueTask<int>? Settled(CancellationToken token)
    {
        if (_ended && !_cut)
            return new ValueTask<int>(0);
        if (FinalStatus < 0 || Abandoned)
            return ValueTask.FromException<int>(Failure(FinalStatus < 0 ? FinalStatus : Ecanceled, token, wasUnderWay: false));
        if (_reading)
            return ValueTask.FromException<int>(OneAtATime());
        return null;
    }

    /// <summary>What whoever comes beside a read hears.</summary>
    /// <returns>The exception.</returns>
    private static InvalidOperationException OneAtATime() => new("A read of the response's body is already on its way: one at a time.");

    /// <summary>An answered read's result: its octets, the end noted (status 1), or its failure thrown.</summary>
    /// <param name="length">The octets.</param>
    /// <param name="token">The read's token.</param>
    /// <returns>The octets.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token asked for its end.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    private int Settle(int length, CancellationToken token)
    {
        if (_status < 0)
            throw Failure(_status, token, wasUnderWay: true);
        if (_status == 1)
            _ended = true;
        _came = length;
        return length;
    }
}

/// <summary>
/// (C2) What a body's small reads are answered from: the octets that one round trip through the worker brought. (C5) With the word on which of them nobody has read yet, for the two go from hand to hand together (<see cref="PullBody"/>).
/// </summary>
/// <param name="size">How many octets it has room for.</param>
/// <remarks>Not thread-safe, and need not be: it has one owner, a body's place for it, the engine's pool, or whoever took it out of either.</remarks>
internal sealed class ReadAheadBuffer(int size)
{
    /// <summary>The octets, in memory that the garbage collector never moves.</summary>
    private readonly byte[] _octets = GC.AllocateUninitializedArray<byte>(size, pinned: true);

    /// <summary>The octets that nobody has read yet: [start, end).</summary>
    private int _start, _end;

    /// <summary>All of its room, for the worker to fill. Pinned as it is: to lend it takes no handle (a plain array's memory would take one, wherever the array lies).</summary>
    internal Memory<byte> Whole => MemoryMarshal.CreateFromPinnedArray(_octets, 0, _octets.Length);

    /// <summary>How many octets nobody has read yet.</summary>
    internal int Left => _end - _start;

    /// <summary>The octets that nobody has read yet.</summary>
    internal ReadOnlyMemory<byte> Unread => _octets.AsMemory(_start, Left);

    /// <summary>The worker filled it. Until then it has nothing to give, so a refill that fails leaves nothing of the last one behind.</summary>
    /// <param name="count">With so many octets.</param>
    internal void Filled(int count) => (_start, _end) = (0, count);

    /// <summary>Gives a reader its next octets.</summary>
    /// <param name="destination">Where they go.</param>
    /// <returns>How many: as many as there is room for there, or are left here.</returns>
    internal int Take(Span<byte> destination)
    {
        var n = Math.Min(destination.Length, Left);
        _octets.AsSpan(_start, n).CopyTo(destination);
        _start += n;
        return n;
    }
}

/// <summary>
/// (C2) A streamed response's content: the body read once, through <see cref="BodyReadStream"/> or a serialization
/// (HttpClient's buffering, ReadAsByteArrayAsync and the like) - a second read is refused, as .NET's own handler refuses
/// a network body read twice. Its length is the response's Content-Length field (set on its headers by the builder),
/// unknown otherwise. Disposing it ends a body not read to its end (<see cref="StreamedBody.Abandon"/>); (C4h) one that nobody disposes
/// ends once the collector finds that neither this nor its stream can be reached (<see cref="BodyHold"/>).
/// </summary>
/// <param name="body">The body.</param>
internal sealed class StreamedContent(StreamedBody body) : HttpContent
{
    /// <summary>The largest piece a synchronous serialization reads at once.</summary>
    private const int CopyPiece = 65536;

    /// <summary>(C4h) The caller's hold on the body: this content's, its stream's and its serialization's.</summary>
    private readonly BodyHold _hold = new(body);

    /// <summary>1 once the body was handed out.</summary>
    private int _taken;

    /// <summary>(C5) Tells whose content this is, before anybody reads it: what came behind the body goes into that message once the program has the last of the body (<see cref="BodyHold.Tell"/>), whatever decoding
    /// content a stage put around this one meanwhile.</summary>
    /// <param name="message">The message.</param>
    internal void BelongsTo(HttpResponseMessage message) => _hold.Message = message;

    /// <summary>(C5) Gives up a body that nobody read, as a disposal does, and tells when its connection is free of it (<see cref="StreamedBody.DrainAsync"/>): for a stage that sends the next message over that very connection.</summary>
    /// <returns>True once it was read to its end; false where its connection was closed instead.</returns>
    internal Task<bool> DrainAsync()
    {
        var drained = body.DrainAsync();
        _hold.GiveUp();
        return drained;
    }

    /// <summary>The body, the first time; a refusal after.</summary>
    /// <returns>The hold on it.</returns>
    /// <exception cref="InvalidOperationException">It was handed out already.</exception>
    private BodyHold Take() =>
        Interlocked.Exchange(ref _taken, 1) == 0
            ? _hold
            : throw new InvalidOperationException("The response's body was already read: a streamed body can be read once.");

    /// <summary>Writes the body to a stream as it comes.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <returns>When the body's end was written.</returns>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        SerializeToStreamAsync(stream, context, CancellationToken.None);

    /// <summary>Writes the body to a stream as it comes.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <param name="cancellationToken">Cancels the copy, ending the body in its worker.</param>
    /// <returns>When the body's end was written.</returns>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        var hold = Take();
        return hold.Body.CopyToAsync(stream, 0, hold, cancellationToken);
    }

    /// <summary>Writes the body to a stream, blocking as it comes.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <param name="cancellationToken">Checked between pieces.</param>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    protected override void SerializeToStream(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        var hold = Take();
        var buffer = ArrayPool<byte>.Shared.Rent(CopyPiece);
        try
        {
            int n;
            while ((n = hold.Body.Read(buffer, hold)) > 0)
            {
                stream.Write(buffer, 0, n);
                Errors.ThrowIfCancelled(cancellationToken);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Unknown here: a Content-Length field, when the answer had one, is on the headers already.</summary>
    /// <param name="length">0.</param>
    /// <returns>False.</returns>
    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }

    /// <summary>The body's stream.</summary>
    /// <returns>The stream (read it once).</returns>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new BodyReadStream(Take()));

    /// <summary>The body's stream.</summary>
    /// <param name="cancellationToken">Unused: nothing waits.</param>
    /// <returns>The stream (read it once).</returns>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    protected override Stream CreateContentReadStream(CancellationToken cancellationToken) => new BodyReadStream(Take());

    /// <summary>Ends a body not read to its end: its connection closed in its worker, what it held given back.</summary>
    /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
            _hold.GiveUp();
        base.Dispose(disposing);
    }
}

/// <summary>
/// (C2) A streamed body as a read-only, forward-only <see cref="System.IO.Stream"/>: reads and copies go to the body;
/// disposing it ends a body not read to its end (GetByteArrayAsync, GetStreamAsync's callers and HttpClient's
/// buffering dispose the stream, not always the response).
/// </summary>
/// <param name="hold">(C4h) The caller's hold on the body, the content's own: the body goes on while this stream can be reached, though its response cannot.</param>
/// <remarks>(C5) A read into an empty buffer waits until there is something to read, or the end, and takes nothing, as with .NET's handler: whoever copies many streams that say little waits so, and holds no buffer of its own meanwhile (YARP
/// does). The body holds one then: 16 KiB where little comes at a time.</remarks>
internal sealed class BodyReadStream(BodyHold hold) : Stream
{
    /// <summary>The stream was disposed.</summary>
    private volatile bool _disposed;

    /// <summary>True until the stream is disposed.</summary>
    public override bool CanRead => !_disposed;

    /// <summary>(C5) What a read of a disposed stream throws. The body knows by itself that it was given up, but not where its end was read before: until 2026-12-25 such a stream went on
    /// saying that the end is there, where the other two streams that an answer may have refuse. (.NET's own handler does the one over HTTP/1.1, and the other over HTTP/2 and HTTP/3.)</summary>
    /// <returns>The exception; null for a stream that was not disposed.</returns>
    private ObjectDisposedException? Refusal() => _disposed ? new(nameof(BodyReadStream), "The stream of the response's body was disposed.") : null;

    /// <summary>(C5) How large a buffer the next read is best given (<see cref="StreamedBody.NextRead"/>).</summary>
    internal int NextRead => hold.Body.NextRead;

    /// <summary>Always false: a body on its way cannot be sought.</summary>
    public override bool CanSeek => false;

    /// <summary>Always false: a response's body is not written.</summary>
    public override bool CanWrite => false;

    /// <summary>Refused: a body on its way has no known length here (the content's headers have its
    /// Content-Length).</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Length => throw new NotSupportedException("A streamed body's length is its Content-Length field, on the content's headers.");

    /// <summary>Refused: the stream does not seek.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Position
    {
        get => throw new NotSupportedException("A streamed body cannot be sought.");
        set => throw new NotSupportedException("A streamed body cannot be sought.");
    }

    /// <summary>Reads the body's next octets, blocking until they come.</summary>
    /// <param name="buffer">Where they go; empty: waits for them alone.</param>
    /// <returns>How many; 0 at the end, or for an empty buffer.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    public override int Read(Span<byte> buffer)
    {
        if (Refusal() is { } refusal)
            throw refusal;
        return hold.Body.Read(buffer, hold);
    }

    /// <summary>Reads the body's next octets, blocking until they come.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="offset">Where in it.</param>
    /// <param name="count">The room there.</param>
    /// <returns>How many; 0 at the end, or for no room.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="buffer"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="offset"/> and <paramref name="count"/> lie outside it.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    /// <summary>Reads the body's next octets.</summary>
    /// <param name="buffer">Where they go; empty: waits for them alone.</param>
    /// <param name="cancellationToken">Cancels the read, ending the body in its worker.</param>
    /// <returns>How many; 0 at the end, or for an empty buffer.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        Refusal() is { } refusal ? ValueTask.FromException<int>(refusal) : hold.Body.ReadAsync(buffer, hold, cancellationToken);

    /// <summary>Reads the body's next octets.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="offset">Where in it.</param>
    /// <param name="count">The room there.</param>
    /// <param name="cancellationToken">Cancels the read, ending the body in its worker.</param>
    /// <returns>How many; 0 at the end, or for no room.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="buffer"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="offset"/> and <paramref name="count"/> lie outside it.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    /// <summary>Writes the rest of the body to a stream, as it comes (<see cref="PullBody.CopyToAsync"/>).</summary>
    /// <param name="destination">The target.</param>
    /// <param name="bufferSize">Checked and not used: how much is read at once goes by the target and the body's length.</param>
    /// <param name="cancellationToken">Cancels the copy, ending the body in its worker.</param>
    /// <returns>When the end was written.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="destination"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="bufferSize"/> is not positive.</exception>
    /// <exception cref="NotSupportedException"><paramref name="destination"/> cannot be written.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="destination"/> was disposed, or the body.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        ValidateCopyToArguments(destination, bufferSize);
        return Refusal() is { } refusal ? Task.FromException(refusal) : hold.Body.CopyToAsync(destination, bufferSize, hold, cancellationToken);
    }

    /// <summary>Nothing to do: nothing is written.</summary>
    public override void Flush()
    {
    }

    /// <summary>Refused: the stream does not seek.</summary>
    /// <param name="offset">Unused.</param>
    /// <param name="origin">Unused.</param>
    /// <returns>Never.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException("A streamed body cannot be sought.");

    /// <summary>Refused: the body is read-only.</summary>
    /// <param name="value">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void SetLength(long value) => throw new NotSupportedException("The body is read-only.");

    /// <summary>Refused: a response's body is not written.</summary>
    /// <param name="buffer">Unused.</param>
    /// <param name="offset">Unused.</param>
    /// <param name="count">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException("The body is read-only.");

    /// <summary>Ends a body not read to its end (its connection closed in its worker).</summary>
    /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
    protected override void Dispose(bool disposing)
    {
        _disposed = true;
        if (disposing)
            hold.GiveUp();
        base.Dispose(disposing);
    }
}
