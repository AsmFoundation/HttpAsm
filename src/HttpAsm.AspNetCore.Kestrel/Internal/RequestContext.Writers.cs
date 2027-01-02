using System.IO.Pipelines;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <content>
/// What an app writes its answer's content through: a writer and a stream, over the same buffer. Each is one request's, made as the app asks for it, and cut off with the request's end.
/// </content>
internal sealed partial class RequestContext<TContext>
{
    /// <summary>The answer's body as a stream: the same one until the request ends, and it with that. Asked for the first time behind the answer, it is
    /// one that has ended, and is not kept: between two requests it would be the next one's.</summary>
    public Stream Stream => _writable ? _stream ??= new BodyStream(this) : _stream ?? new BodyStream(null);

    /// <summary>The answer's body as a writer, by the same rules.</summary>
    public PipeWriter Writer => _writable ? _writer ??= new BodyWriter(this) : _writer ?? new BodyWriter(null);

    /// <summary>What a write gets that comes behind the answer.</summary>
    /// <returns>The exception, to be thrown.</returns>
    private static ObjectDisposedException HasLeft() => new("HttpResponse", "The answer has left: nothing can be written behind it.");

    /// <summary>
    /// The answer's body as a <see cref="PipeWriter"/> over the context's buffer. A flush starts the answer, and what was written leaves with it, or with what the app writes next (<see cref="Leave"/>).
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

        /// <summary>Starts the answer, and has what was written go to its client.</summary>
        /// <param name="cancellationToken">Cancelled before: nothing happens. Cancelled while the client has to take more first: the answer breaks off.</param>
        /// <returns>Over once the app may write on: at once, as a rule, or when a client has taken enough that reads more slowly than the app writes. Completed: the client is gone, or the app has completed its answer. Or it fails, where an OnStarting callback failed or
        /// the request is over.</returns>
        public override ValueTask<FlushResult> FlushAsync(CancellationToken cancellationToken = default) =>
            _owner is { } context ? context.Flush(this, cancellationToken) : ValueTask.FromException<FlushResult>(HasLeft());

        /// <summary>Writes octets and flushes them. Its own, for PipeWriter's takes the octets before the answer starts, and so
        /// before those that an OnStarting callback writes.</summary>
        /// <param name="source">The octets.</param>
        /// <param name="cancellationToken">As <see cref="FlushAsync"/> has it.</param>
        /// <returns>As <see cref="FlushAsync"/>; or it fails, where the octets were refused.</returns>
        public override ValueTask<FlushResult> WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default) =>
            _owner is { } context ? context.Write(this, source, cancellationToken) : ValueTask.FromException<FlushResult>(HasLeft());

        /// <summary>The flush that waits for the client is over, and says that it was cancelled; where none waits the next one says so. What was flushed stays so. Nothing where the request is over.</summary>
        public override void CancelPendingFlush() => _owner?.CancelPendingFlush();

        /// <summary>The app is done writing: the answer leaves. Behind the request there is nothing left to be done with.</summary>
        /// <param name="exception">What ended it, if it was no good end: the client gets an error then, or, where something of the answer has left, no more of it.</param>
        /// <exception cref="InvalidOperationException">There is less than the app announced.</exception>
        /// <exception cref="ObjectDisposedException">The request ended meanwhile.</exception>
        public override void Complete(Exception? exception = null)
        {
            if (_owner is not { } context)
                return;
            if (exception is not null)
                context.Fail(exception);
            // (Where an OnStarting callback waits for something the answer leaves behind it, and the request's end waits for that. Kestrel does not wait here either.)
            Task completing = context.CompleteAsync();
            if (completing.IsCompleted)
                completing.GetAwaiter().GetResult();
        }

        /// <summary>The same for who can wait.</summary>
        /// <param name="exception">Not looked at, as on Kestrel: what was written is the answer, whatever ended it. An app that wants its client
        /// to know throws, or calls <see cref="Complete"/>.</param>
        /// <returns>Over once the answer has left. It fails where there is less than the app announced.</returns>
        public override ValueTask CompleteAsync(Exception? exception = null) => _owner is { } context ? new(context.CompleteAsync()) : ValueTask.CompletedTask;

        /// <inheritdoc/>
        public override bool CanGetUnflushedBytes => true;

        /// <summary>How many octets were written since the last flush.</summary>
        public override long UnflushedBytes => _owner?._unflushed ?? 0;
    }

    /// <summary>
    /// The answer's body as a write-only <see cref="System.IO.Stream"/> over the same buffer. Each write is a flush too, as on Kestrel.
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

        /// <summary>Starts the answer, and has what was written go to its client (synchronously: refused unless AllowSynchronousIO).</summary>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
        /// <exception cref="ObjectDisposedException">The request is over, or an OnStarting callback failed.</exception>
        public override void Flush()
        {
            RequireSynchronous();
            Owner.FlushSynchronously(this);
        }

        /// <summary>Starts the answer, and has what was written go to its client.</summary>
        /// <param name="cancellationToken">As the writer's <see cref="BodyWriter.FlushAsync"/> has it.</param>
        /// <returns>Over once the app may write on; or faulted, if a callback threw or the request is over.</returns>
        public override Task FlushAsync(CancellationToken cancellationToken) =>
            _owner is { } context ? AsTask(context.Flush(this, cancellationToken)) : Task.FromException(HasLeft());

        /// <summary>Writes octets and flushes them (synchronously: refused unless AllowSynchronousIO).</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="offset">Where they start.</param>
        /// <param name="count">How many.</param>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed; or these octets are not (<see cref="RequestContext{TContext}.Write"/>).</exception>
        /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        /// <summary>The same.</summary>
        /// <param name="buffer">The octets.</param>
        /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed; or these octets are not.</exception>
        /// <exception cref="ObjectDisposedException">The answer has left, or an OnStarting callback failed.</exception>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            RequireSynchronous();
            Owner.WriteSynchronously(this, buffer);
        }

        /// <summary>Writes octets and flushes them.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="offset">Where they start.</param>
        /// <param name="count">How many.</param>
        /// <param name="cancellationToken">As the writer's <see cref="BodyWriter.FlushAsync"/> has it.</param>
        /// <returns>Over once the app may write on; or faulted, if they were refused or an OnStarting callback failed.</returns>
        /// <exception cref="ArgumentException"><paramref name="offset"/> and <paramref name="count"/> are not in <paramref name="buffer"/>.</exception>
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            ValidateBufferArguments(buffer, offset, count);
            return _owner is { } context ? AsTask(context.Write(this, buffer.AsMemory(offset, count), cancellationToken)) : Task.FromException(HasLeft());
        }

        /// <summary>Writes octets and flushes them.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="cancellationToken">As the writer's <see cref="BodyWriter.FlushAsync"/> has it.</param>
        /// <returns>Over once the app may write on; or faulted, if they were refused or an OnStarting callback failed.</returns>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_owner is not { } context)
                return ValueTask.FromException(HasLeft());
            ValueTask<FlushResult> write = context.Write(this, buffer, cancellationToken);
            return write.IsCompletedSuccessfully ? ValueTask.CompletedTask : new ValueTask(write.AsTask());
        }

        /// <summary>As WriteAsync, for who still calls it so: the base class would write synchronously, which is refused.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="offset">Where they start.</param>
        /// <param name="count">How many.</param>
        /// <param name="callback">Called when it is over, or null.</param>
        /// <param name="state">The callback's.</param>
        /// <returns>The write, for <see cref="EndWrite"/>.</returns>
        public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state) =>
            TaskToAsyncResult.Begin(WriteAsync(buffer, offset, count, CancellationToken.None), callback, state);

        /// <summary>The end of <see cref="BeginWrite"/>.</summary>
        /// <param name="asyncResult">The write.</param>
        /// <exception cref="InvalidOperationException">The octets were refused.</exception>
        /// <exception cref="ObjectDisposedException">The answer had left, or an OnStarting callback failed.</exception>
        public override void EndWrite(IAsyncResult asyncResult) => TaskToAsyncResult.End(asyncResult);

        /// <summary>A flush as a task, which most are not needed for: they are over at once.</summary>
        /// <param name="flush">The flush.</param>
        /// <returns>The task.</returns>
        private static Task AsTask(ValueTask<FlushResult> flush) => flush.IsCompletedSuccessfully ? Task.CompletedTask : flush.AsTask();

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
