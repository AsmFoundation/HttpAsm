using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http.Features;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// The request's body as the app reads it: the octets that the worker read, in the worker's memory, once and forwards, until
/// the app is done (<see cref="End"/>). Then that memory is another request's, and every read throws. Where the answer leaves before that, what nobody has read yet is copied first (<see cref="Keep"/>); where it breaks off, nobody reads any more (<see
/// cref="Break"/>).
/// </summary>
/// <remarks>
/// <para>What it can do is what Kestrel's request stream can, though all of the content is there: it does not seek, so that
/// <c>EnableBuffering</c> keeps a copy as it does there, which can be read again until the request is over, by a callback
/// behind the answer too; it refuses synchronous reads unless they are allowed; and disposing it, as a StreamReader over it
/// does, leaves it readable. Once bodies stream (P2) it could do no more either.</para>
/// <para>There is a new one for each request that has content, and none is used again. An app that goes on reading behind its
/// answer, from a task that nobody awaited, is wrong on any server; here it must never see another client's content.</para>
/// </remarks>
internal sealed unsafe class RequestBody : Stream
{
    /// <summary>A body that has ended: what a request has that is asked for its body for the first time behind its answer. One
    /// for all of them, for it has nothing of any.</summary>
    internal static readonly RequestBody Over = new(null, 0, null!) { _ended = true };

    /// <summary>Whether synchronous reads are allowed, which the app may change for its request.</summary>
    private readonly IHttpBodyControlFeature _control;
    /// <summary>Held over each copy out of the worker's memory, and to end the body: so no read is under way when that memory is
    /// given back.</summary>
    private readonly Lock _reading = new();
    /// <summary>The next octet.</summary>
    private byte* _next;
    /// <summary>How many are left.</summary>
    private nuint _left;
    /// <summary>What the app had not read when its answer left, which it may still do: memory of this object's own, which lies still (null: the octets are the worker's).</summary>
    private byte[]? _kept;
    /// <summary>Whether the app is done.</summary>
    private bool _ended;
    /// <summary>What an app that goes on is told of an answer that broke off, and of this with it (null: it did not).</summary>
    private string? _broken;

    /// <summary>A body.</summary>
    /// <param name="octets">Its octets, in the worker's memory (null where there are none).</param>
    /// <param name="length">How many.</param>
    /// <param name="control">The request's AllowSynchronousIO.</param>
    internal RequestBody(byte* octets, nuint length, IHttpBodyControlFeature control)
    {
        _next = octets;
        _left = length;
        _control = control;
    }

    /// <summary>The app is done: no read gets an octet from now on. Returns once none is under way.</summary>
    internal void End()
    {
        lock (_reading)
        {
            _ended = true;
            _next = null;
            _left = 0;
            _kept = null;
        }
    }

    /// <summary>The answer is about to leave while its app goes on: what that has not read is copied out of the worker's memory. Returns once no read of that is under way.</summary>
    /// <exception cref="OverflowException">It is more than 2 GiB.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for it.</exception>
    internal void Keep()
    {
        lock (_reading)
        {
            if (_left == 0 || _kept is not null)
                return;
            byte[] kept = GC.AllocateUninitializedArray<byte>(checked((int)_left), pinned: true);
            new ReadOnlySpan<byte>(_next, kept.Length).CopyTo(kept);
            _next = (byte*)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(kept));
            _kept = kept;
        }
    }

    /// <summary>The answer is about to break off while its app goes on: whoever reads from here on is told why there is nothing, as on Kestrel. Returns once no read is under way.</summary>
    /// <param name="why">That, in Kestrel's words. The first one stands.</param>
    internal void Break(string why)
    {
        lock (_reading)
        {
            _broken ??= why;
            _next = null;
            _left = 0;
            _kept = null;
        }
    }

    /// <summary>The next octets.</summary>
    /// <param name="buffer">Takes them.</param>
    /// <returns>How many came: as many as fit, 0 at the end.</returns>
    /// <exception cref="ObjectDisposedException">The answer has left.</exception>
    /// <exception cref="ConnectionAbortedException">It broke off.</exception>
    private int Take(Span<byte> buffer)
    {
        lock (_reading)
        {
            ObjectDisposedException.ThrowIf(_ended, this);
            if (_broken is not null)
                throw new ConnectionAbortedException(_broken);
            int count = (int)nuint.Min((nuint)buffer.Length, _left);
            new ReadOnlySpan<byte>(_next, count).CopyTo(buffer);
            _next += count;
            _left -= (nuint)count;
            return count;
        }
    }

    /// <summary>Refuses a synchronous read unless the app allowed them, in Kestrel's words.</summary>
    /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
    private void RequireSynchronous()
    {
        if (!_ended && !_control.AllowSynchronousIO)
            throw new InvalidOperationException("Synchronous operations are disallowed. Call ReadAsync or set AllowSynchronousIO to true instead.");
    }

    /// <summary>Reads the next octets.</summary>
    /// <param name="buffer">Takes them.</param>
    /// <param name="cancellationToken">Cancelled before: nothing is read.</param>
    /// <returns>How many came, 0 at the end; faulted with an <see cref="ObjectDisposedException"/> once the answer has left, or with a <see cref="ConnectionAbortedException"/> once it has broken off.</returns>
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
            return ValueTask.FromCanceled<int>(cancellationToken);
        try
        {
            return new ValueTask<int>(Take(buffer.Span));
        }
        catch (Exception e) when (e is ObjectDisposedException or ConnectionAbortedException)
        {
            return ValueTask.FromException<int>(e);
        }
    }

    /// <summary>As <see cref="ReadAsync(Memory{byte}, CancellationToken)"/>.</summary>
    /// <param name="buffer">Takes them.</param>
    /// <param name="offset">From where on.</param>
    /// <param name="count">How many at the most.</param>
    /// <param name="cancellationToken">Cancelled before: nothing is read.</param>
    /// <returns>How many came.</returns>
    /// <exception cref="ArgumentException"><paramref name="offset"/> and <paramref name="count"/> are not in <paramref name="buffer"/>.</exception>
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    /// <summary>Reads the next octets where the app allowed synchronous I/O (they are there already, so nothing waits).</summary>
    /// <param name="buffer">Takes them.</param>
    /// <returns>How many came, 0 at the end.</returns>
    /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
    /// <exception cref="ObjectDisposedException">The answer has left.</exception>
    /// <exception cref="ConnectionAbortedException">It broke off.</exception>
    public override int Read(Span<byte> buffer)
    {
        RequireSynchronous();
        return Take(buffer);
    }

    /// <summary>As <see cref="Read(Span{byte})"/>.</summary>
    /// <param name="buffer">Takes them.</param>
    /// <param name="offset">From where on.</param>
    /// <param name="count">How many at the most.</param>
    /// <returns>How many came, 0 at the end.</returns>
    /// <exception cref="ArgumentException"><paramref name="offset"/> and <paramref name="count"/> are not in <paramref name="buffer"/>.</exception>
    /// <exception cref="InvalidOperationException">Synchronous I/O is not allowed.</exception>
    /// <exception cref="ObjectDisposedException">The answer has left.</exception>
    /// <exception cref="ConnectionAbortedException">It broke off.</exception>
    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    /// <summary>As ReadAsync, for who still calls it so: the base class would read synchronously, which is refused.</summary>
    /// <param name="buffer">Takes the octets.</param>
    /// <param name="offset">From where on.</param>
    /// <param name="count">How many at the most.</param>
    /// <param name="callback">Called when it is over, or null.</param>
    /// <param name="state">The callback's.</param>
    /// <returns>The read, for <see cref="EndRead"/>.</returns>
    public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state) =>
        TaskToAsyncResult.Begin(ReadAsync(buffer, offset, count, CancellationToken.None), callback, state);

    /// <summary>The end of <see cref="BeginRead"/>.</summary>
    /// <param name="asyncResult">The read.</param>
    /// <returns>How many octets came.</returns>
    /// <exception cref="ObjectDisposedException">The answer had left.</exception>
    /// <exception cref="ConnectionAbortedException">It had broken off.</exception>
    public override int EndRead(IAsyncResult asyncResult) => TaskToAsyncResult.End<int>(asyncResult);

    /// <inheritdoc/>
    public override bool CanRead => true;
    /// <summary>False, as on Kestrel (see the class).</summary>
    public override bool CanSeek => false;
    /// <inheritdoc/>
    public override bool CanWrite => false;
    /// <summary>Not known to a stream that does not seek: the request's Content-Length is.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Length => throw new NotSupportedException();
    /// <summary>Not seekable.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    /// <summary>Nothing to flush.</summary>
    public override void Flush() { }
    /// <summary>Nothing to flush.</summary>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>A completed task.</returns>
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    /// <summary>Not seekable.</summary>
    /// <param name="offset">Unused.</param>
    /// <param name="origin">Unused.</param>
    /// <returns>Never returns.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    /// <summary>Not writable.</summary>
    /// <param name="value">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void SetLength(long value) => throw new NotSupportedException();
    /// <summary>Not writable.</summary>
    /// <param name="buffer">Unused.</param>
    /// <param name="offset">Unused.</param>
    /// <param name="count">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
