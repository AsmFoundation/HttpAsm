using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net.Http;
using System.Runtime.ExceptionServices;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// A request's whole body as the engines lend it to the library (C1's write side): the content's own memory when the
/// content is one that serializes an immutable buffer of its own in one write - ByteArrayContent, StringContent,
/// FormUrlEncodedContent, ReadOnlyMemoryContent, exactly those types - so the body is never copied before the
/// kernel's own copy; any other content's octets captured into an array rented from <see cref="ArrayPool{T}.Shared"/>.
/// Before C1's write side the engines read bodies with <see cref="HttpContent.ReadAsByteArrayAsync()"/>, which
/// buffers the content and copies it into a new array: a 1 MiB upload allocated 2 MiB of fresh large-object pages,
/// and the workers engine's library copied it once more.
/// </summary>
/// <remarks>
/// <para>A write-only stream the content serializes itself into (<see cref="HttpContent.CopyToAsync(Stream, CancellationToken)"/>);
/// every write completes at once, so reading a body never holds the content's own asynchronous chain open across the
/// exchange. A pooled array starts at the content's declared length when it has one, otherwise at 16 KiB, doubling.</para>
/// <para>Footgun: the octets are valid only until <see cref="Stream.Dispose()"/> (the pooled array goes back then), and
/// the kept memory is the content's - so the engines dispose a body only once the library no longer reads it (after
/// done() for a lent body), and the request, its content with it, must outlive the send, as for any handler. Only the
/// four exact types are kept: a subclass may override its serialization (a pooled buffer written and then reused),
/// so it is copied like any content. One writer at a time, as for any stream, and (C5) held to it (<see cref="OneWriter"/>).</para>
/// </remarks>
internal sealed class RequestBody : Stream
{
    /// <summary>The first array of a content of unknown length: large enough for most API bodies in one go.</summary>
    private const int FirstUnknown = 16 * 1024;

    /// <summary>The rented array (empty until the first copied octet, and again once given back).</summary>
    private byte[] _array = [];

    /// <summary>Octets copied at the array's start.</summary>
    private int _length;

    /// <summary>The content's own memory, kept rather than copied (empty when nothing was kept).</summary>
    private ReadOnlyMemory<byte> _kept;

    /// <summary>True while the content's first write may be kept: a content of one of the four types, before any
    /// octet arrived.</summary>
    private bool _keeping;

    /// <summary>The content's declared length, or null: the size of the first array, and the length the body must
    /// have.</summary>
    private readonly long? _declared;

    /// <summary>
    /// (C5) False while the content writes itself: a disposal is the content's own then, and says that it has no more to write, not that nobody reads the body any more. A StreamWriter or a GZipStream around this stream disposes it with
    /// itself, and it is that disposal which writes their last octets. Until 2026-12-25 it gave the octets away, and such a content went out empty, without a word where it declares no length.
    /// Once it is true the library reads the array, and a write is refused (<see cref="_writer"/>): one that found no room took a larger array and gave this one back to the pool, for others to write into while it was sent.
    /// </summary>
    /// <remarks>The workers' engine sends such a content whole too (<see cref="UploadBody"/>). .NET's handler takes the disposal for misuse, and ends the request's connection by it.</remarks>
    private bool _wrote;

    /// <summary>(C5) Who writes: two at once would give the array back to the pool twice, and another request would send what lies in it.</summary>
    private OneWriter _writer;

    /// <summary>
    /// (C5) The request's own token, which each write looks at. The older of the two ways in which a content writes itself knows no token (SerializeToStreamAsync(Stream, TransportContext)), and most programs' own contents have that one alone:
    /// it is a write that tells them that their request is over. Until 2026-12-25 none did here, and a request that was cancelled, by HttpClient.Timeout too, ended when its content had written its last octet.
    /// </summary>
    private readonly CancellationToken _cancellation;

    /// <summary>A body for a content that declares <paramref name="declared"/> octets (null: unknown).</summary>
    /// <param name="declared">The content's <see cref="System.Net.Http.Headers.HttpContentHeaders.ContentLength"/>.</param>
    /// <param name="keeping">True to keep the content's first write as it is (a content of the four types).</param>
    /// <param name="cancellation">(C5) The request's own token.</param>
    private RequestBody(long? declared, bool keeping, CancellationToken cancellation)
    {
        _declared = declared;
        _keeping = keeping;
        _cancellation = cancellation;
    }

    /// <summary>
    /// Reads a content's whole body: its own memory kept for the four types that serialize an immutable buffer of
    /// their own, any other content's octets copied into a pooled array. The caller disposes it once the octets are no
    /// longer read.
    /// </summary>
    /// <param name="content">The request's content.</param>
    /// <param name="cancellationToken">Cancels the content's serialization.</param>
    /// <returns>The body, whole.</returns>
    /// <exception cref="HttpRequestException">The content failed to serialize - (C5) a stream that was read already and cannot be read again, for a second sending, among the reasons: .NET's handler wraps
    /// an InvalidOperationException and an I/O failure so -, its body is larger than an array can hold, or it wrote other than the octets its Content-Length declared - refused
    /// before anything is sent, as SocketsHttpHandler refuses it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled during the serialization.</exception>
    internal static async ValueTask<RequestBody> ReadAsync(HttpContent content, CancellationToken cancellationToken)
    {
        var body = new RequestBody(content.Headers.ContentLength, Keeps(content), cancellationToken);
        try
        {
            await content.CopyToAsync(body, cancellationToken).ConfigureAwait(false);
            body.EndWriting();
            // A content that breaks its declared length would otherwise leave framed by the octets it wrote - other
            // than its headers said ("Sent N request content bytes, but Content-Length promised M" in .NET's own).
            if (body._declared is { } declared && declared != body.BodyLength)
                throw new HttpRequestException($"The request's content wrote {body.BodyLength} octets, but its Content-Length declared {declared}.");
            return body;
        }
        catch (Exception e)
        {
            // The array would otherwise stay rented: nobody else holds the body.
            body.EndWriting();
            body.Dispose();
            ThrowFailure(e);
            throw;
        }
    }

    /// <summary>
    /// (C5) Throws what a request throws whose content failed while it wrote itself, as .NET's handler tells it (its MapSendException): a content that is in no state to be read, inside an
    /// <see cref="HttpRequestException"/>; anything else as the content threw it, for a program may have an exception of its own there and catch it around its request.
    /// </summary>
    /// <param name="failure">What the content threw. Never a bare <see cref="IOException"/>: every content is asked through <see cref="HttpContent.CopyToAsync(Stream, CancellationToken)"/>, which has put an I/O failure, and a stream
    /// that was disposed, inside an <see cref="HttpRequestException"/> before it comes here.</param>
    /// <exception cref="HttpRequestException"><paramref name="failure"/> is an <see cref="InvalidOperationException"/>, which it has inside; or one itself.</exception>
    /// <exception cref="Exception"><paramref name="failure"/>, with the stack it was thrown with.</exception>
    [DoesNotReturn]
    internal static void ThrowFailure(Exception failure)
    {
        if (failure is InvalidOperationException)
            throw new HttpRequestException($"The request's content failed: {failure.Message}", failure);
        ExceptionDispatchInfo.Throw(failure);
    }

    /// <summary>
    /// Whether a content is one of the four exact types whose serialization writes an immutable buffer of its own in
    /// one write - ByteArrayContent, StringContent, FormUrlEncodedContent, ReadOnlyMemoryContent - so its own memory
    /// can be lent whole (never copied). (C2) The workers engine streams every other content as it writes itself
    /// (<see cref="UploadBody"/>); the blocking engine copies it whole.
    /// </summary>
    /// <param name="content">The request's content.</param>
    /// <returns>True for exactly those four types (a subclass may override its serialization: false).</returns>
    internal static bool Keeps(HttpContent content)
    {
        var type = content.GetType();
        return type == typeof(ByteArrayContent) || type == typeof(StringContent)
            || type == typeof(FormUrlEncodedContent) || type == typeof(ReadOnlyMemoryContent);
    }

    /// <summary>The whole body: the content's kept memory, or the copied octets; valid until <see cref="Stream.Dispose()"/>.</summary>
    internal ReadOnlyMemory<byte> Memory => _kept.IsEmpty ? _array.AsMemory(0, _length) : _kept;

    /// <summary>The body's octets.</summary>
    internal int BodyLength => _kept.IsEmpty ? _length : _kept.Length;

    /// <summary>(C5) The content is through: nobody writes any more, and the octets are the engine's from here on. A write that the content did not wait for ends first; it is a copy in memory, so it is waited for awake.</summary>
    private void EndWriting()
    {
        _writer.Close();
        for (var spin = new SpinWait(); !_writer.TryEnd();)
            spin.SpinOnce();
        _wrote = true;
    }

    /// <summary>Takes a write: the content's first write kept as it is when it may be, else copied.</summary>
    /// <param name="memory">The octets, the content's own memory.</param>
    /// <exception cref="HttpRequestException">The body would pass <see cref="Array.MaxLength"/> octets.</exception>
    /// <exception cref="ObjectDisposedException">(C5) The content had ended already.</exception>
    /// <exception cref="InvalidOperationException">(C5) Another write goes on still.</exception>
    /// <exception cref="OperationCanceledException">(C5) The request was cancelled.</exception>
    private void Take(ReadOnlyMemory<byte> memory)
    {
        Errors.ThrowIfCancelled(_cancellation);
        if (memory.IsEmpty)
            return;
        _writer.EnterWrite();
        try
        {
            if (_keeping)
            {
                // The first octets of a content that serializes its own immutable buffer: kept, never copied.
                _keeping = false;
                _kept = memory;
                return;
            }

            Copy(memory.Span);
        }
        finally
        {
            LeaveWrite();
        }
    }

    /// <summary>(C5) Whoever wrote leaves. A flush that was asked for meanwhile has nothing to do here (<see cref="Flush"/>).</summary>
    private void LeaveWrite()
    {
        while (_writer.LeaveWrite())
        {
        }
    }

    /// <summary>Copies octets after the body's, first copying a kept first write - a second write means the body is
    /// not one piece of the content's memory after all. (C5) By whoever is in (<see cref="_writer"/>).</summary>
    /// <param name="octets">The octets.</param>
    /// <exception cref="HttpRequestException">The body would pass <see cref="Array.MaxLength"/> octets.</exception>
    private void Copy(ReadOnlySpan<byte> octets)
    {
        _keeping = false;
        if (!_kept.IsEmpty)
        {
            var kept = _kept;
            _kept = default;
            Copy(kept.Span);
        }

        if (octets.IsEmpty)
            return;
        if (_array.Length - _length < octets.Length)
            Grow(octets.Length);
        octets.CopyTo(_array.AsSpan(_length));
        _length += octets.Length;
    }

    /// <summary>Takes octets, copying them (a span cannot be kept).</summary>
    /// <param name="buffer">The octets.</param>
    /// <exception cref="HttpRequestException">The body would pass <see cref="Array.MaxLength"/> octets.</exception>
    /// <exception cref="ObjectDisposedException">(C5) The content had ended already.</exception>
    /// <exception cref="InvalidOperationException">(C5) Another write goes on still.</exception>
    /// <exception cref="OperationCanceledException">(C5) The request was cancelled.</exception>
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        Errors.ThrowIfCancelled(_cancellation);
        if (buffer.IsEmpty)
            return;
        _writer.EnterWrite();
        try
        {
            Copy(buffer);
        }
        finally
        {
            LeaveWrite();
        }
    }

    /// <summary>Takes octets: kept when they are the first write of a content that may be kept, else copied.</summary>
    /// <param name="buffer">The array.</param>
    /// <param name="offset">The first octet's index.</param>
    /// <param name="count">The octets' count.</param>
    /// <exception cref="HttpRequestException">The body would pass <see cref="Array.MaxLength"/> octets.</exception>
    /// <exception cref="OperationCanceledException">(C5) The request was cancelled.</exception>
    public override void Write(byte[] buffer, int offset, int count) => Take(buffer.AsMemory(offset, count));

    /// <summary>Takes octets, completing at once.</summary>
    /// <param name="buffer">The octets.</param>
    /// <param name="cancellationToken">Checked first.</param>
    /// <returns>A completed task.</returns>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    /// <exception cref="HttpRequestException">The body would pass <see cref="Array.MaxLength"/> octets.</exception>
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Errors.ThrowIfCancelled(cancellationToken);
        Take(buffer);
        return ValueTask.CompletedTask;
    }

    /// <summary>Takes octets, completing at once; overridden because <see cref="Stream"/>'s own version would run the
    /// synchronous write on the thread pool (ByteArrayContent calls this one).</summary>
    /// <param name="buffer">The array.</param>
    /// <param name="offset">The first octet's index.</param>
    /// <param name="count">The octets' count.</param>
    /// <param name="cancellationToken">Checked first.</param>
    /// <returns>A completed task.</returns>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    /// <exception cref="HttpRequestException">The body would pass <see cref="Array.MaxLength"/> octets.</exception>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        Errors.ThrowIfCancelled(cancellationToken);
        Take(buffer.AsMemory(offset, count));
        return Task.CompletedTask;
    }

    /// <summary>A larger array for <paramref name="more"/> octets past the copied ones: the declared length the first
    /// time when it covers them, else twice the array (16 KiB at least); the copied octets moved over and the old array
    /// given back.</summary>
    /// <param name="more">Octets that must fit after the copied ones.</param>
    /// <exception cref="HttpRequestException">The body would pass <see cref="Array.MaxLength"/> octets.</exception>
    private void Grow(int more)
    {
        var needed = (long)_length + more;
        if (needed > Array.MaxLength)
            throw new HttpRequestException($"HttpAsm's client engine sends whole bodies, and this one passes {Array.MaxLength} octets.");
        long size = _array.Length == 0 && _declared is { } declared && declared >= needed && declared <= Array.MaxLength
            ? declared
            : Math.Max(Math.Max(needed, (long)_array.Length * 2), FirstUnknown);
        var next = ArrayPool<byte>.Shared.Rent((int)Math.Min(size, Array.MaxLength));
        _array.AsSpan(0, _length).CopyTo(next);
        if (_array.Length != 0)
            ArrayPool<byte>.Shared.Return(_array);
        _array = next;
    }

    /// <summary>Gives the array back to the pool (once) and forgets the kept memory: the engine's word that nobody reads the body any more. (C5) By the content, while that writes itself, it does nothing (<see cref="_wrote"/>).</summary>
    /// <param name="disposing">True from <see cref="Stream.Dispose()"/>.</param>
    protected override void Dispose(bool disposing)
    {
        if (!_wrote)
            return;
        if (_array.Length != 0)
            ArrayPool<byte>.Shared.Return(_array);
        _array = [];
        _length = 0;
        _kept = default;
        base.Dispose(disposing);
    }

    /// <summary>False: a body is written, never read.</summary>
    public override bool CanRead => false;

    /// <summary>False.</summary>
    public override bool CanSeek => false;

    /// <summary>True.</summary>
    public override bool CanWrite => true;

    /// <summary>Not supported (not seekable).</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Length => throw new NotSupportedException();

    /// <summary>Not supported (not seekable).</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>Nothing to flush: the octets are kept or copied already.</summary>
    public override void Flush()
    {
    }

    /// <summary>Not supported (write-only).</summary>
    /// <param name="buffer">Unused.</param>
    /// <param name="offset">Unused.</param>
    /// <param name="count">Unused.</param>
    /// <returns>Never.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>Not supported (not seekable).</summary>
    /// <param name="offset">Unused.</param>
    /// <param name="origin">Unused.</param>
    /// <returns>Never.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <summary>Not supported (not seekable).</summary>
    /// <param name="value">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void SetLength(long value) => throw new NotSupportedException();
}
