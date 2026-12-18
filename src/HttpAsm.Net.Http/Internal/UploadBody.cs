using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-18, "The rest of C2": streamed uploads) A request body sent as its
/// content writes it: the write-only stream the content serializes itself into. Its octets are copied into pooled
/// pieces (<see cref="UploadPiece"/>), each lent to the worker (httpasm_upstream_send) once it is full - a flush lends a
/// partial one - at most <see cref="Window"/> out at once: a writer past the window waits for a piece to come back
/// (on_sent: <see cref="Returned"/>). The content's end lends the last piece (HTTPASM_UPSTREAM_PIECE_LAST) with whatever
/// its last writes left. A body of declared length is held to it here, before the library would hold it (.NET's own
/// handler's message, the request refused rather than cut).
/// </summary>
/// <remarks>
/// <para>
/// Threads: the content writes from its own (one writer at a time, as for any stream); the worker gives pieces back on
/// its thread (<see cref="Returned"/>) and ends the upload with the request's head() (<see cref="End"/>). The gate
/// serializes the sends with that end - no piece is sent after the upload's final status, the library's rule - and a
/// write after it fails (<see cref="UploadEndedException"/>).
/// </para>
/// <para>
/// The request's GC handle, on_sent's context, keeps a reference for the upload until its writer ended and every piece
/// it lent came back (<see cref="Finish"/>, <see cref="Returned"/>): on_sent may name it until then, after the request's
/// own answer too.
/// </para>
/// </remarks>
/// <param name="engine">The engine: its pieces' pool and its server.</param>
/// <param name="stream">The upload's handle (httpasm_upstream_post_upload's *stream).</param>
/// <param name="owner">The request: its handle's reference, its cancel.</param>
/// <param name="declared">The content's declared length, or null (chunked).</param>
internal sealed class UploadBody(WorkersEngine engine, nint stream, WorkersEngine.Pending owner, long? declared) : Stream
{
    /// <summary>A piece's size: the octets one hand-off to the worker carries.</summary>
    internal const int PieceSize = 64 * 1024;

    /// <summary>The most pieces an upload has out at once, the one being filled among them: 256 KiB.</summary>
    internal const int Window = 4;

    /// <summary>-ECANCELED: a send refused because the upload ended.</summary>
    private const int Ecanceled = -125;

    /// <summary>Serializes the sends, the worker's returns and the upload's end.</summary>
    private readonly Lock _gate = new();

    /// <summary>The window: a slot for each piece out (lent, or being filled). Its waiters' continuations run on .NET's
    /// pool (SemaphoreSlim's), never on the worker that releases them.</summary>
    private readonly SemaphoreSlim _room = new(Window, Window);

    /// <summary>The pieces lent and not back yet (at most <see cref="Window"/>), so on_sent's pointer finds its piece.</summary>
    private readonly UploadPiece?[] _lent = new UploadPiece?[Window];

    /// <summary>The piece being filled, or null (the writer's alone).</summary>
    private UploadPiece? _current;

    /// <summary>Octets the content wrote so far.</summary>
    private long _written;

    /// <summary>Pieces lent and not back (under the gate).</summary>
    private int _out;

    /// <summary>The upload's failure - a piece's status, or the request's end - or 0 while it is on its way.</summary>
    private int _status;

    /// <summary>head() came: nothing more is sent (under the gate).</summary>
    private bool _ended;

    /// <summary>The writer ended (under the gate).</summary>
    private bool _writerDone;

    /// <summary>The handle's reference went (under the gate): once.</summary>
    private bool _settled;

    /// <summary>What the content did wrong, if it failed - its own exception, or its declared length broken: the
    /// request's failure (<see cref="WorkersEngine"/>'s SendUploadAsync reports it).</summary>
    internal Exception? ContentFailure { get; private set; }

    /// <summary>
    /// Writes the content into the upload, then lends the last piece. A content that fails or breaks its declared length
    /// ends the request in its worker (its cancel: head() then hears -ECANCELED, and the content's failure is reported).
    /// </summary>
    /// <param name="content">The request's content.</param>
    /// <param name="token">The request's token: cancels the content's serialization and a wait for room.</param>
    /// <returns>When the last piece was lent.</returns>
    /// <exception cref="HttpRequestException">The content broke its declared length.</exception>
    /// <exception cref="UploadEndedException">The request ended first (its failure, its cancel, the engine's stop).</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    /// <exception cref="Exception">Whatever the content's serialization threw.</exception>
    internal async Task WriteAllAsync(HttpContent content, CancellationToken token)
    {
        try
        {
            await content.CopyToAsync(this, token).ConfigureAwait(false);
            if (declared is { } length && length != _written)
                throw new HttpRequestException($"The request's content wrote {_written} octets, but its Content-Length declared {length}.");
            _current ??= await TakeAsync(token).ConfigureAwait(false);
            Lend(last: true);
        }
        catch (Exception e)
        {
            // The upload's own end - the request failed, was canceled or the engine stopped - is no content's failure.
            // Anything else is, and the request ends in its worker for it rather than waiting for a body that never comes.
            if (e is not UploadEndedException)
            {
                ContentFailure = e;
                owner.Cancel();
            }
            throw;
        }
        finally
        {
            Finish();
        }
    }

    /// <summary>Takes octets: copied into pieces, each full one lent; waits for room past the window.</summary>
    /// <param name="buffer">The octets.</param>
    /// <param name="cancellationToken">Cancels a wait for room.</param>
    /// <returns>When every octet is in a piece.</returns>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="UploadEndedException">The request ended.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        buffer.IsEmpty ? ValueTask.CompletedTask : WriteCoreAsync(buffer, cancellationToken);

    /// <summary>Takes octets (<see cref="WriteAsync(ReadOnlyMemory{byte}, CancellationToken)"/>).</summary>
    /// <param name="buffer">The array.</param>
    /// <param name="offset">The first octet's index.</param>
    /// <param name="count">The octets' count.</param>
    /// <param name="cancellationToken">Cancels a wait for room.</param>
    /// <returns>When every octet is in a piece.</returns>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="UploadEndedException">The request ended.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>The asynchronous write: a piece taken when none is being filled, then as much copied as fits.</summary>
    /// <param name="buffer">The octets (not empty).</param>
    /// <param name="token">Cancels a wait for room.</param>
    /// <returns>When every octet is in a piece.</returns>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="UploadEndedException">The request ended.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken token)
    {
        while (!buffer.IsEmpty)
        {
            _current ??= await TakeAsync(token).ConfigureAwait(false);
            buffer = buffer[Copy(buffer.Span)..];
        }
    }

    /// <summary>Takes octets synchronously: a content that writes so blocks while the window is full.</summary>
    /// <param name="buffer">The octets.</param>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="UploadEndedException">The request ended.</exception>
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            if (_current is null)
            {
                _room.Wait();
                _current = Rented();
            }
            buffer = buffer[Copy(buffer)..];
        }
    }

    /// <summary>Takes octets synchronously (<see cref="Write(ReadOnlySpan{byte})"/>).</summary>
    /// <param name="buffer">The array.</param>
    /// <param name="offset">The first octet's index.</param>
    /// <param name="count">The octets' count.</param>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="UploadEndedException">The request ended.</exception>
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    /// <summary>A flush sends what was written: the piece being filled is lent now, partial (an interactive content's
    /// octets leave when it says so, not when a piece fills).</summary>
    /// <exception cref="UploadEndedException">The request ended.</exception>
    public override void Flush()
    {
        if (_current is { Filled: > 0 })
            Lend(last: false);
    }

    /// <summary>A flush (<see cref="Flush"/>): it never waits.</summary>
    /// <param name="cancellationToken">Unused: nothing waits.</param>
    /// <returns>A completed task, or a faulted one when the request ended.</returns>
    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        try
        {
            Flush();
            return Task.CompletedTask;
        }
        catch (Exception e)
        {
            return Task.FromException(e);
        }
    }

    /// <summary>Copies what fits of the octets into the piece being filled, which is lent once full.</summary>
    /// <param name="octets">The octets (not empty); a piece is being filled.</param>
    /// <returns>How many were taken.</returns>
    /// <exception cref="HttpRequestException">They pass the declared length (nothing taken).</exception>
    /// <exception cref="UploadEndedException">A full piece could not be lent: the request ended.</exception>
    private int Copy(ReadOnlySpan<byte> octets)
    {
        var piece = _current!;
        var n = Math.Min(octets.Length, PieceSize - piece.Filled);
        if (declared is { } length && _written + n > length)
            throw new HttpRequestException($"The request's content wrote more octets than its Content-Length declared ({length}).");
        octets[..n].CopyTo(piece.Buffer.AsSpan(piece.Filled));
        piece.Filled += n;
        _written += n;
        if (piece.Filled == PieceSize)
            Lend(last: false);
        return n;
    }

    /// <summary>Waits for room in the window, then takes a piece.</summary>
    /// <param name="token">Cancels the wait.</param>
    /// <returns>An empty piece, its slot taken.</returns>
    /// <exception cref="UploadEndedException">The request ended (the slot given back).</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    private async ValueTask<UploadPiece> TakeAsync(CancellationToken token)
    {
        await _room.WaitAsync(token).ConfigureAwait(false);
        return Rented();
    }

    /// <summary>A piece from the engine's pool for a slot already taken - unless the upload ended, which gives the slot
    /// back and refuses.</summary>
    /// <returns>An empty piece.</returns>
    /// <exception cref="UploadEndedException">The request ended.</exception>
    private UploadPiece Rented()
    {
        int status;
        lock (_gate)
            status = _ended || _status < 0 ? (_status < 0 ? _status : Ecanceled) : 0;
        if (status != 0)
        {
            _room.Release();
            throw new UploadEndedException(status);
        }
        return engine.RentPiece();
    }

    /// <summary>Lends the piece being filled to the worker: its fields set, kept among the lent (on_sent's pointer finds
    /// it), and sent under the gate - unless the upload ended or failed, which gives it back and refuses.</summary>
    /// <param name="last">The body's last piece.</param>
    /// <exception cref="UploadEndedException">The upload ended, or the send was refused.</exception>
    private unsafe void Lend(bool last)
    {
        var piece = _current!;
        _current = null;
        int refused;
        lock (_gate)
        {
            if (_ended || _status < 0)
            {
                refused = _status < 0 ? _status : Ecanceled;
            }
            else
            {
                var native = piece.Native;
                native->Octets = piece.Filled > 0 ? piece.Address : null;
                native->Length = (nuint)piece.Filled;
                native->Flags = last ? Native.PieceLast : 0;
                native->Reserved = 0;
                // A free slot exists: the window's slots bound the pieces out, and this piece holds one of them.
                var slot = Array.IndexOf(_lent, null);
                _lent[slot] = piece;
                _out++;
                refused = engine.SendPiece(stream, native);
                if (refused != 0)
                {
                    _lent[slot] = null;
                    _out--;
                }
            }
        }
        if (refused != 0)
        {
            engine.ReturnPiece(piece);
            _room.Release();
            throw new UploadEndedException(refused);
        }
    }

    /// <summary>on_sent, on the worker: a lent piece came back - to the pool, its slot freed (a waiting writer goes on) -
    /// and a failure's status kept; the handle's reference goes with the last piece once the writer ended. Never
    /// throws.</summary>
    /// <param name="native">The native piece given back.</param>
    /// <param name="status">0 sent, below 0 the upload's end without it.</param>
    internal unsafe void Returned(HttpAsmUploadPiece* native, int status)
    {
        UploadPiece? piece = null;
        bool settle;
        lock (_gate)
        {
            for (var i = 0; i < Window; i++)
            {
                if (_lent[i] is { } lent && lent.Native == native)
                {
                    piece = lent;
                    _lent[i] = null;
                    _out--;
                    break;
                }
            }
            if (status < 0 && _status == 0)
                _status = status;
            settle = SettlesLocked();
        }
        if (piece is not null)
        {
            engine.ReturnPiece(piece);
            _room.Release();
        }
        if (settle)
            owner.ReleaseHandle();
    }

    /// <summary>The request's head() came (OnHead): its answer - the last piece left - or its failure. Nothing is sent
    /// after it; a writer still writing (a failure) is refused at its next piece.</summary>
    /// <param name="status">0 for an answer, else head()'s error.</param>
    internal void End(int status)
    {
        lock (_gate)
        {
            _ended = true;
            if (status < 0 && _status == 0)
                _status = status;
        }
    }

    /// <summary>The writer ended: the piece it was filling, never lent, goes back, and the handle's reference goes once
    /// no piece is out.</summary>
    private void Finish()
    {
        UploadPiece? current;
        bool settle;
        lock (_gate)
        {
            _writerDone = true;
            current = _current;
            _current = null;
            settle = SettlesLocked();
        }
        if (current is not null)
        {
            engine.ReturnPiece(current);
            _room.Release();
        }
        if (settle)
            owner.ReleaseHandle();
    }

    /// <summary>Whether the upload's hold on the handle goes now - its writer ended, no piece out, not gone yet - marking
    /// it gone (under the gate).</summary>
    /// <returns>True once.</returns>
    private bool SettlesLocked()
    {
        if (_settled || !_writerDone || _out != 0)
            return false;
        _settled = true;
        return true;
    }

    /// <summary>False: an upload is written, never read.</summary>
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

/// <summary>
/// (C2's uploads) One pooled piece of an upload: a pinned buffer of <see cref="UploadBody.PieceSize"/> octets (the pinned
/// object heap: its address never moves, so it is lent with no GCHandle) and its native httpasm_upstream_piece, which
/// the library writes while the piece is lent. The engine pools them (<see cref="WorkersEngine.RentPiece"/>).
/// </summary>
/// <remarks>Footgun: the native part is freed by <see cref="Dispose"/> or the finalizer, never while lent - a lent piece is
/// referenced by its upload's list, the upload by its request's GC handle, so the collector cannot reach a lent one.</remarks>
internal sealed unsafe class UploadPiece : IDisposable
{
    /// <summary>The native piece the library is lent (48 octets of native memory), or null once freed.</summary>
    private HttpAsmUploadPiece* _native = (HttpAsmUploadPiece*)NativeMemory.AllocZeroed((nuint)sizeof(HttpAsmUploadPiece));

    /// <summary>The octets, pinned for the piece's life.</summary>
    internal byte[] Buffer { get; } = GC.AllocateUninitializedArray<byte>(UploadBody.PieceSize, pinned: true);

    /// <summary>Octets written into <see cref="Buffer"/> so far.</summary>
    internal int Filled { get; set; }

    /// <summary>The native piece (null once freed).</summary>
    internal HttpAsmUploadPiece* Native => _native;

    /// <summary>The buffer's address: stable, the array being pinned.</summary>
    internal byte* Address => (byte*)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(Buffer));

    /// <summary>Frees the native piece, once (never while lent).</summary>
    public void Dispose()
    {
        Free();
        GC.SuppressFinalize(this);
    }

    /// <summary>A piece never disposed (an engine never disposed) frees its native part when collected.</summary>
    ~UploadPiece() => Free();

    /// <summary>Frees the native piece if it still is.</summary>
    private void Free()
    {
        if (_native is not null)
        {
            NativeMemory.Free(_native);
            _native = null;
        }
    }
}

/// <summary>(C2's uploads) A write refused because the request ended - its failure, its cancel, the engine's stop - before
/// its body was sent: the upload's own end, never the content's failure.</summary>
/// <param name="status">The library's status (-errno) the upload ended with.</param>
internal sealed class UploadEndedException(int status)
    : IOException($"HttpAsm's client engine: the request ended before its body was sent: {Errors.Describe(status)}.");
