using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Threading.Tasks.Sources;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-17, "measure both") A response body still on its way from the worker
/// that carries it (httpasm_upstream_post_streamed): the response was handed to the caller at its head, and its body
/// is read through this - pushed (<see cref="PushBody"/>) or pulled (<see cref="PullBody"/>), behind one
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

    /// <summary>The engine: its server, and the guard every native call passes (a call never races its disposal).</summary>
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
    /// <param name="token">Cancels the read: the body is ended in its worker, and the read throws.</param>
    /// <returns>How many came; 0 at the body's end (or for an empty buffer).</returns>
    /// <exception cref="HttpIOException">The body failed (the upstream cut it, a timeout, the engine stopping).</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body's content or stream was disposed.</exception>
    /// <exception cref="InvalidOperationException">Another read of this body is on its way.</exception>
    internal abstract ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token);

    /// <summary>Reads the body's next octets, blocking the calling thread until they come.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <returns>How many came; 0 at the body's end (or for an empty buffer).</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="ObjectDisposedException">The body's content or stream was disposed.</exception>
    /// <exception cref="InvalidOperationException">Another read of this body is on its way.</exception>
    internal abstract int Read(Span<byte> buffer);

    /// <summary>Writes the rest of the body to a stream.</summary>
    /// <param name="destination">The target.</param>
    /// <param name="bufferSize">A hint: the largest piece read at once, or 0 for the body's own choice.</param>
    /// <param name="token">Cancels the copy (the body is then ended in its worker).</param>
    /// <returns>When the body's end was written.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body's content or stream was disposed.</exception>
    internal abstract Task CopyToAsync(Stream destination, int bufferSize, CancellationToken token);

    /// <summary>
    /// The caller is done with the body (its stream or content disposed): a body that has not ended is cancelled in
    /// its worker - its connection closed, so a large answer read in part does not keep one busy - and what still
    /// comes is dropped. Idempotent.
    /// </summary>
    internal virtual void Abandon()
    {
        lock (Gate)
        {
            if (Abandoned)
                return;
            Abandoned = true;
            if (FinalStatus == 0)
                Engine.CancelStream(Owner.Context);
        }
    }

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
    /// or the library's error as an <see cref="HttpIOException"/>, as .NET's own handler reports a body cut short.</summary>
    /// <param name="status">The final status (below 0).</param>
    /// <param name="token">The read's token.</param>
    /// <returns>The exception.</returns>
    protected Exception Failure(int status, CancellationToken token)
    {
        if (Abandoned)
            return new ObjectDisposedException(nameof(StreamedContent), "The response's body was disposed before it was read to its end.");
        if (status == Ecanceled && token.IsCancellationRequested)
            return new OperationCanceledException(token);
        return new HttpIOException(HttpRequestError.ResponseEnded, $"HttpAsm's client engine: the response's body failed: {Errors.Describe(status)}.");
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
/// (C2) A pulled body (HTTPASM_UPSTREAM_STREAM_PULL): each read lends its own buffer to the worker
/// (httpasm_upstream_read), which fills it - a cleartext body of known length straight from the socket, the kernel's
/// copy the only one - and answers in on_body; nothing is read between reads, so a reader that waits leaves the
/// server's sending waiting in TCP and holds no queue. With a read-ahead size (HttpAsmBodyStreaming.PullAhead), a
/// read smaller than it lends the engine's pinned buffer of that size instead and is answered from it, as are the
/// reads after it until it is drained: one round trip through the worker for the size, not for every read.
/// </summary>
/// <param name="engine">The engine that posted the request.</param>
/// <param name="stream">The native stream.</param>
/// <param name="owner">The request.</param>
/// <param name="readAhead">The read-ahead buffer's size (<see cref="WorkersEngine.AheadSize"/>), or 0 for none.</param>
internal sealed class PullBody(WorkersEngine engine, nint stream, WorkersEngine.Pending owner, int readAhead = 0)
    : StreamedBody(engine, stream, owner)
{
    /// <summary>The read-ahead buffer's size, or 0: every read lends its own buffer.</summary>
    private readonly int _readAhead = readAhead;

    /// <summary>The read-ahead buffer (the engine's, pinned), taken at the first read that lends it; null before.
    /// Only the reader touches it, and the worker only while it is lent.</summary>
    private byte[]? _ahead;

    /// <summary>The read-ahead buffer's octets not read yet: [<see cref="_aheadStart"/>, <see cref="_aheadEnd"/>).</summary>
    private int _aheadStart, _aheadEnd;

    /// <summary>The largest piece <see cref="CopyToAsync"/> reads at once when the caller names none.</summary>
    private const int CopyPiece = 65536;

    /// <summary>An asynchronous read's buffer, pinned from its lending until its answer.</summary>
    private MemoryHandle _pin;

    /// <summary>A read is lent to the worker and not answered yet.</summary>
    private bool _reading;

    /// <summary>The body's end came: every later read returns 0.</summary>
    private bool _ended;

    /// <summary>The last answer's status, written by the worker before it completes the read.</summary>
    private int _status;

    /// <inheritdoc/>
    internal override unsafe int Deliver(byte* octets, nuint length, int status)
    {
        bool answer;
        lock (Gate)
        {
            // A final status with no read waiting (a cancel, the stop) only marks the body: the next read meets it.
            answer = _reading;
            _reading = false;
            _status = status;
            if (status != 0)
                FinalStatus = status;
        }
        if (status != 0)
            Owner.ReleaseHandle();
        if (answer)
            Source.SetResult((int)length);
        return 0;
    }

    /// <inheritdoc/>
    internal override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token)
    {
        if (buffer.IsEmpty)
            return new(0);
        if (token.IsCancellationRequested)
            return ValueTask.FromCanceled<int>(token);
        // Octets read ahead answer first, with no call at all.
        if (_aheadEnd > _aheadStart)
            return new(TakeAhead(buffer.Span));
        if (_readAhead > 0 && buffer.Length < _readAhead)
            return ReadAhead(buffer, token);
        return Lend(buffer, token);
    }

    /// <summary>A small read with read-ahead: the read-ahead buffer is lent whole, then the read is answered from it.</summary>
    /// <param name="buffer">The reader's buffer.</param>
    /// <param name="token">The read's token.</param>
    /// <returns>The octets copied into the reader's buffer; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ReadAhead(Memory<byte> buffer, CancellationToken token)
    {
        _ahead ??= Engine.RentAhead();
        // Emptied before the refill: a refill that throws (a failure, a cancellation) must leave nothing to read
        // again - its old bounds would re-serve the previous fill's octets.
        _aheadStart = _aheadEnd = 0;
        _aheadEnd = await Lend(_ahead, token).ConfigureAwait(false);
        return TakeAhead(buffer.Span);
    }

    /// <summary>Copies read-ahead octets into a read's buffer; the buffer goes back to the engine once the body ended
    /// and nothing is left in it.</summary>
    /// <param name="destination">The read's buffer.</param>
    /// <returns>The octets copied (0 only at the end).</returns>
    private int TakeAhead(Span<byte> destination)
    {
        var n = Math.Min(destination.Length, _aheadEnd - _aheadStart);
        _ahead.AsSpan(_aheadStart, n).CopyTo(destination);
        _aheadStart += n;
        if (_ended && _aheadStart == _aheadEnd && _ahead is { } done)
        {
            _ahead = null;
            Engine.ReturnAhead(done);
        }
        return n;
    }

    /// <summary>Lends a buffer to the worker (httpasm_upstream_read) and waits for its answer: the pulled read itself.</summary>
    /// <param name="buffer">The buffer: the reader's, or the read-ahead one.</param>
    /// <param name="token">The read's token.</param>
    /// <returns>The octets the worker put in it; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    /// <exception cref="InvalidOperationException">Another read is on its way.</exception>
    private unsafe ValueTask<int> Lend(Memory<byte> buffer, CancellationToken token)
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
            _pin = pin;
            _reading = true;
            refused = Engine.ReadStream(Stream, (byte*)pin.Pointer, buffer.Length);
            if (refused != 0)
                _reading = false;
        }
        if (refused != 0)
        {
            pin.Dispose();
            return ValueTask.FromException<int>(Refused(refused));
        }
        return Answer(version, token);
    }

    /// <summary>Waits for a lent read's answer (the buffer unpinned once it came), then settles it.</summary>
    /// <param name="version">The source's version for this read.</param>
    /// <param name="token">The read's token (watched while it waits).</param>
    /// <returns>The octets.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> Answer(short version, CancellationToken token)
    {
        int length;
        try
        {
            using (Watch(token))
                length = await new ValueTask<int>(this, version).ConfigureAwait(false);
        }
        finally
        {
            _pin.Dispose();
        }
        return Settle(length, token);
    }

    /// <inheritdoc/>
    internal override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty)
            return 0;
        if (_aheadEnd > _aheadStart)
            return TakeAhead(buffer);
        if (_readAhead > 0 && buffer.Length < _readAhead)
        {
            _ahead ??= Engine.RentAhead();
            _aheadStart = _aheadEnd = 0;                                     // emptied first, as ReadAhead's refill
            _aheadEnd = LendBlocking(_ahead);
            return TakeAhead(buffer);
        }
        return LendBlocking(buffer);
    }

    /// <summary>Lends a buffer to the worker and blocks the calling thread until its answer.</summary>
    /// <param name="buffer">The buffer: the reader's, or the read-ahead one.</param>
    /// <returns>The octets the worker put in it; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    /// <exception cref="InvalidOperationException">Another read is on its way.</exception>
    private unsafe int LendBlocking(Span<byte> buffer)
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
                refused = Engine.ReadStream(Stream, p, buffer.Length);
                if (refused != 0)
                    _reading = false;
            }
            if (refused != 0)
                throw Refused(refused);
            // The buffer stays pinned by the fixed statement while the thread blocks for the answer.
            var length = new ValueTask<int>(this, version).AsTask().GetAwaiter().GetResult();
            return Settle(length, default);
        }
    }

    /// <inheritdoc/>
    internal override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken token)
    {
        if (_readAhead > 0)
        {
            // What is ahead goes first; then the read-ahead buffer is lent whole, each answer written as it came.
            if (_aheadEnd > _aheadStart)
            {
                await destination.WriteAsync(_ahead.AsMemory(_aheadStart, _aheadEnd - _aheadStart), token).ConfigureAwait(false);
                _aheadStart = _aheadEnd;
            }
            _ahead ??= Engine.RentAhead();
            int got;
            while ((got = await Lend(_ahead, token).ConfigureAwait(false)) > 0)
                await destination.WriteAsync(_ahead.AsMemory(0, got), token).ConfigureAwait(false);
            if (_ahead is { } done)
            {
                _ahead = null;
                Engine.ReturnAhead(done);
            }
            return;
        }
        var buffer = ArrayPool<byte>.Shared.Rent(bufferSize > 0 ? bufferSize : CopyPiece);
        try
        {
            int n;
            while ((n = await ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
                await destination.WriteAsync(buffer.AsMemory(0, n), token).ConfigureAwait(false);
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
        if (_ended)
            return new ValueTask<int>(0);
        if (FinalStatus < 0 || Abandoned)
            return ValueTask.FromException<int>(Failure(FinalStatus < 0 ? FinalStatus : Ecanceled, token));
        if (_reading)
            return ValueTask.FromException<int>(new InvalidOperationException("A read of the response's body is already on its way: one at a time."));
        return null;
    }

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
            throw Failure(_status, token);
        if (_status == 1)
            _ended = true;
        return length;
    }
}

/// <summary>
/// (C2) A pushed body (HTTPASM_UPSTREAM_STREAM_PULL not set): the worker hands each decoded chunk (at most its input,
/// 64 KiB) to on_body, which copies it into a pooled array on a queue the reader takes from; past
/// <see cref="HighWater"/> octets held, on_body pauses the connection, and a read that brings the queue down to
/// <see cref="LowWater"/> resumes it (httpasm_upstream_resume) - a slow reader holds at most about HighWater plus a
/// chunk, and the server's sending waits in TCP meanwhile. A copy into another stream hands it the queued arrays
/// themselves.
/// </summary>
internal sealed class PushBody(WorkersEngine engine, nint stream, WorkersEngine.Pending owner)
    : StreamedBody(engine, stream, owner)
{
    /// <summary>Held octets at or past which on_body pauses the connection.</summary>
    private const int HighWater = 256 * 1024;

    /// <summary>Held octets at or below which a read resumes a paused connection.</summary>
    private const int LowWater = 64 * 1024;

    /// <summary>The chunks delivered and not read yet, oldest first: each a pooled array and its octets.</summary>
    private readonly Queue<(byte[] Array, int Length)> _held = new();

    /// <summary>Octets of the queue's first array already read.</summary>
    private int _headTaken;

    /// <summary>Octets held and not read yet.</summary>
    private int _heldOctets;

    /// <summary>on_body paused the connection, and no resume was asked for since.</summary>
    private bool _paused;

    /// <summary>A reader waits for octets (or the end).</summary>
    private bool _waiting;

    /// <inheritdoc/>
    internal override unsafe int Deliver(byte* octets, nuint length, int status)
    {
        // The copy happens outside the gate: the reader is held off only for the queue's update.
        byte[]? array = null;
        var n = (int)length;
        if (n > 0)
        {
            array = ArrayPool<byte>.Shared.Rent(n);
            new ReadOnlySpan<byte>(octets, n).CopyTo(array);
        }
        bool wake, pause = false;
        lock (Gate)
        {
            if (Abandoned)
            {
                // Disposed: the cancel is on its way; nothing more is kept.
                if (array is not null)
                    ArrayPool<byte>.Shared.Return(array);
            }
            else if (array is not null)
            {
                _held.Enqueue((array, n));
                _heldOctets += n;
            }
            if (status != 0)
                FinalStatus = status;
            else if (!Abandoned && _heldOctets >= HighWater)
                pause = _paused = true;
            wake = _waiting;
            _waiting = false;
        }
        if (status != 0)
            Owner.ReleaseHandle();
        if (wake)
            Source.SetResult(0);
        return pause ? 1 : 0;
    }

    /// <inheritdoc/>
    internal override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token)
    {
        if (buffer.IsEmpty)
            return new(0);
        if (token.IsCancellationRequested)
            return ValueTask.FromCanceled<int>(token);
        short version;
        lock (Gate)
        {
            if (_heldOctets > 0)
                return new(Take(buffer.Span));
            if (Settled(token) is { } settled)
                return settled;
            Source.Reset();
            version = Source.Version;
            _waiting = true;
        }
        return WaitThenRead(buffer, version, token);
    }

    /// <summary>Waits for the worker's next delivery (or the end), then reads.</summary>
    /// <param name="buffer">Where the octets go.</param>
    /// <param name="version">The source's version for this wait.</param>
    /// <param name="token">The read's token (watched while it waits).</param>
    /// <returns>The octets read.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed meanwhile.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> WaitThenRead(Memory<byte> buffer, short version, CancellationToken token)
    {
        using (Watch(token))
            await new ValueTask<int>(this, version).ConfigureAwait(false);
        // Woken by octets or the end: the read finds them now.
        return await ReadAsync(buffer, token).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    internal override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty)
            return 0;
        while (true)
        {
            short version;
            lock (Gate)
            {
                if (_heldOctets > 0)
                    return Take(buffer);
                if (Settled(default) is { } settled)
                    return settled.GetAwaiter().GetResult();
                Source.Reset();
                version = Source.Version;
                _waiting = true;
            }
            new ValueTask<int>(this, version).AsTask().GetAwaiter().GetResult();
        }
    }

    /// <inheritdoc/>
    internal override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken token)
    {
        while (true)
        {
            byte[]? array = null;
            int start = 0, length = 0;
            short version = 0;
            ValueTask<int>? settled = null;
            lock (Gate)
            {
                if (_held.TryDequeue(out var head))
                {
                    // The whole chunk goes to the destination as it is: no copy of ours.
                    array = head.Array;
                    start = _headTaken;
                    length = head.Length - _headTaken;
                    _headTaken = 0;
                    _heldOctets -= length;
                    ResumeIfDrained();
                }
                else if ((settled = Settled(token)) is null)
                {
                    Source.Reset();
                    version = Source.Version;
                    _waiting = true;
                }
            }
            if (array is not null)
            {
                try
                {
                    await destination.WriteAsync(array.AsMemory(start, length), token).ConfigureAwait(false);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(array);
                }
            }
            else if (settled is { } outcome)
            {
                // The end (0) returns; a failure throws from here.
                await outcome.ConfigureAwait(false);
                return;
            }
            else
            {
                using (Watch(token))
                    await new ValueTask<int>(this, version).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
            }
        }
    }

    /// <inheritdoc/>
    internal override void Abandon()
    {
        lock (Gate)
        {
            // The queued arrays go back now: nobody will read them.
            while (_held.TryDequeue(out var head))
                ArrayPool<byte>.Shared.Return(head.Array);
            _heldOctets = 0;
            _headTaken = 0;
        }
        base.Abandon();
    }

    /// <summary>Copies held octets into a read's buffer (under <see cref="StreamedBody.Gate"/>), giving each emptied array back, and
    /// resumes a paused connection once the queue is down to <see cref="LowWater"/>.</summary>
    /// <param name="destination">The read's buffer.</param>
    /// <returns>The octets copied (at least one: the caller saw some held).</returns>
    private int Take(Span<byte> destination)
    {
        var taken = 0;
        while (taken < destination.Length && _held.TryPeek(out var head))
        {
            var n = Math.Min(destination.Length - taken, head.Length - _headTaken);
            head.Array.AsSpan(_headTaken, n).CopyTo(destination[taken..]);
            taken += n;
            _headTaken += n;
            if (_headTaken == head.Length)
            {
                _held.Dequeue();
                ArrayPool<byte>.Shared.Return(head.Array);
                _headTaken = 0;
            }
        }
        _heldOctets -= taken;
        ResumeIfDrained();
        return taken;
    }

    /// <summary>A paused connection resumes once the queue is down to <see cref="LowWater"/> (under <see cref="StreamedBody.Gate"/>;
    /// never after the final status or a disposal). A refused resume - the engine stopping - is left to the stop, whose
    /// final status ends the body.</summary>
    private void ResumeIfDrained()
    {
        if (_paused && _heldOctets <= LowWater && FinalStatus == 0 && !Abandoned)
        {
            _paused = false;
            Engine.ResumeStream(Stream);
        }
    }

    /// <summary>The outcome of a read that finds nothing held (under <see cref="StreamedBody.Gate"/>): the end's 0, the failure, the
    /// disposal, or a read already waiting; null when the read should wait.</summary>
    /// <param name="token">The read's token, for a cancellation's mapping.</param>
    /// <returns>The read's result, or null.</returns>
    private ValueTask<int>? Settled(CancellationToken token)
    {
        if (Abandoned)
            return ValueTask.FromException<int>(Failure(Ecanceled, token));
        if (FinalStatus == 1)
            return new ValueTask<int>(0);
        if (FinalStatus < 0)
            return ValueTask.FromException<int>(Failure(FinalStatus, token));
        if (_waiting)
            return ValueTask.FromException<int>(new InvalidOperationException("A read of the response's body is already on its way: one at a time."));
        return null;
    }
}

/// <summary>
/// (C2) A streamed response's content: the body read once, through <see cref="BodyReadStream"/> or a serialization
/// (HttpClient's buffering, ReadAsByteArrayAsync and the like) - a second read is refused, as .NET's own handler refuses
/// a network body read twice. Its length is the response's Content-Length field (set on its headers by the builder),
/// unknown otherwise. Disposing it ends a body not read to its end (<see cref="StreamedBody.Abandon"/>).
/// </summary>
/// <param name="body">The body.</param>
internal sealed class StreamedContent(StreamedBody body) : HttpContent
{
    /// <summary>The largest piece a synchronous serialization reads at once.</summary>
    private const int CopyPiece = 65536;

    /// <summary>1 once the body was handed out.</summary>
    private int _taken;

    /// <summary>The body, the first time; a refusal after.</summary>
    /// <returns>The body.</returns>
    /// <exception cref="InvalidOperationException">It was handed out already.</exception>
    private StreamedBody Take() =>
        Interlocked.Exchange(ref _taken, 1) == 0
            ? body
            : throw new InvalidOperationException("The response's body was already read: a streamed body can be read once.");

    /// <summary>Writes the body to a stream as it comes.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <returns>When the body's end was written.</returns>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        Take().CopyToAsync(stream, 0, CancellationToken.None);

    /// <summary>Writes the body to a stream as it comes.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <param name="cancellationToken">Cancels the copy, ending the body in its worker.</param>
    /// <returns>When the body's end was written.</returns>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
        Take().CopyToAsync(stream, 0, cancellationToken);

    /// <summary>Writes the body to a stream, blocking as it comes.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <param name="cancellationToken">Checked between pieces.</param>
    /// <exception cref="InvalidOperationException">The body was read already.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    protected override void SerializeToStream(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        var source = Take();
        var buffer = ArrayPool<byte>.Shared.Rent(CopyPiece);
        try
        {
            int n;
            while ((n = source.Read(buffer)) > 0)
            {
                stream.Write(buffer, 0, n);
                cancellationToken.ThrowIfCancellationRequested();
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
            body.Abandon();
        base.Dispose(disposing);
    }
}

/// <summary>
/// (C2) A streamed body as a read-only, forward-only <see cref="System.IO.Stream"/>: reads and copies go to the body;
/// disposing it ends a body not read to its end (GetByteArrayAsync, GetStreamAsync's callers and HttpClient's
/// buffering dispose the stream, not always the response).
/// </summary>
/// <param name="body">The body.</param>
internal sealed class BodyReadStream(StreamedBody body) : Stream
{
    /// <summary>Always true.</summary>
    public override bool CanRead => true;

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
    /// <param name="buffer">Where they go.</param>
    /// <returns>How many; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    public override int Read(Span<byte> buffer) => body.Read(buffer);

    /// <summary>Reads the body's next octets, blocking until they come.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="offset">Where in it.</param>
    /// <param name="count">The room there.</param>
    /// <returns>How many; 0 at the end.</returns>
    /// <exception cref="ArgumentOutOfRangeException">offset and count lie outside buffer.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    public override int Read(byte[] buffer, int offset, int count) => body.Read(buffer.AsSpan(offset, count));

    /// <summary>Reads the body's next octets.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="cancellationToken">Cancels the read, ending the body in its worker.</param>
    /// <returns>How many; 0 at the end.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The body was disposed.</exception>
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        body.ReadAsync(buffer, cancellationToken);

    /// <summary>Reads the body's next octets.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="offset">Where in it.</param>
    /// <param name="count">The room there.</param>
    /// <param name="cancellationToken">Cancels the read, ending the body in its worker.</param>
    /// <returns>How many; 0 at the end.</returns>
    /// <exception cref="ArgumentOutOfRangeException">offset and count lie outside buffer.</exception>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        body.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Writes the rest of the body to a stream (a pushed body's chunks handed over as they are).</summary>
    /// <param name="destination">The target.</param>
    /// <param name="bufferSize">The largest piece read at once (pulled).</param>
    /// <param name="cancellationToken">Cancels the copy, ending the body in its worker.</param>
    /// <returns>When the end was written.</returns>
    /// <exception cref="HttpIOException">The body failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken) =>
        body.CopyToAsync(destination, bufferSize, cancellationToken);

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
        if (disposing)
            body.Abandon();
        base.Dispose(disposing);
    }
}
