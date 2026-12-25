using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net.Http;
using System.Runtime.CompilerServices;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (M5's client, C5) An answer's content with one content coding undone, as it comes: a read takes coded octets from the original content and decodes them into the reader's own buffer, on the reader's
/// thread. Nothing is decoded ahead of the reader, so a content that grows to a thousand times its size costs what is read of it and no more.
/// </summary>
/// <remarks>
/// <para>
/// What it holds while its content comes: a buffer for the coded body - as large as the workers engine would lend for the next read, 16 to 256 KiB (<see cref="BodyReadStream.NextRead"/>), so that the octets a worker reads land here without a
/// copy -, and a <see cref="ContentDecoder"/>. Both are taken with the first read and given back at the content's end, which gives the body's connection back as well; a disposal has nothing left to do then. A content whose server says
/// little at a time waits with 16 KiB. (Until 2026-12-25 every one held 256 KiB, and a copy 128 KiB more: some 400 event streams in gzip that waited at once ended a process whose heap may have 128 MiB.)
/// </para>
/// <para>
/// The end is the coding's and the message's: after the coded stream's own end the message is read on, for a second gzip member or zstd frame may follow, and so that a message cut short is told whatever
/// its coding. Octets that belong to no coding end the content where they begin, and are dropped. A content that ends inside its coding fails (<see cref="Truncated"/>).
/// </para>
/// <para>
/// One read or copy at a time, a second one is refused. A disposal may come at any moment from any thread: in the middle of a read it wakes the read and leaves what the read uses to it, for the decoder's
/// block is native memory, and freeing it under a running call would end the process (<see cref="_use"/>).
/// </para>
/// </remarks>
internal sealed class DecompressedStream : Stream
{
    /// <summary>The coded octets asked for at once where the body does not say what is best: a stream of the program's own, or one of .NET's.</summary>
    private const int InputSize = WorkersEngine.AheadSize;

    /// <summary>The octets decoded at a time for a copy (<see cref="CopyToAsync(Stream, int, CancellationToken)"/>).</summary>
    private const int CopySize = 128 * 1024;

    /// <summary><see cref="_use"/>: nobody reads.</summary>
    private const int Idle = 0;

    /// <summary><see cref="_use"/>: a read or a copy is under way, and what the stream holds is its own.</summary>
    private const int InUse = 1;

    /// <summary><see cref="_use"/>: disposed while a read is under way, which gives back what the stream holds when it ends.</summary>
    private const int Closing = 2;

    /// <summary><see cref="_use"/>: disposed, nothing held.</summary>
    private const int Closed = 3;

    /// <summary><see cref="_fault"/>: the message ended inside its coding. (The library's own errors are below 0.)</summary>
    private const int Truncated = 1;

    /// <summary><see cref="_fault"/>: there was no memory for the window the content asks for, and the decoder lost its place.</summary>
    private const int NoMemory = 2;

    /// <summary>The content as it came.</summary>
    private readonly HttpContent _original;

    /// <summary>Its coding (<see cref="Native.CodingGzip"/> to <see cref="Native.CodingZstd"/>).</summary>
    private readonly uint _coding;

    /// <summary>Whether a content that cannot be decoded fails with .NET's own exception (<see cref="Failure"/>).</summary>
    private readonly bool _asDotNet;

    /// <summary>Who holds what the stream holds: <see cref="Idle"/>, <see cref="InUse"/>, <see cref="Closing"/> or <see cref="Closed"/>, changed by exchange alone. Everything below belongs to the thread that
    /// made it <see cref="InUse"/>, or that closed it.</summary>
    private int _use;

    /// <summary>The original content's stream, from the first read on.</summary>
    private Stream? _source;

    /// <summary>The coded octets' buffer, rented at the first read of <see cref="_source"/>; null for a body that is read where it lies.</summary>
    private byte[]? _buffer;

    /// <summary>What came of the body and is not decoded yet.</summary>
    private ReadOnlyMemory<byte> _input;

    /// <summary>The decoder, from the first coded octets to the end; null means that nothing came.</summary>
    private ContentDecoder? _decoder;

    /// <summary>Whether the decoder has more to say without more input: content that found no room, or an error behind the last octets.</summary>
    private bool _more;

    /// <summary>Whether what the decoder was given so far is a whole body.</summary>
    private bool _whole;

    /// <summary>The content is over: every later read returns 0.</summary>
    private bool _ended;

    /// <summary>Why the content cannot be read on, which every later read tells again: the decoder's error (below 0), <see cref="Truncated"/> or <see cref="NoMemory"/>; 0 while it can.</summary>
    private int _fault;

    /// <summary>The decoded content of a coded one, which belongs to it from now on: disposed at the content's end, at a failure, or with this stream.</summary>
    /// <param name="original">The content as it came, not read yet.</param>
    /// <param name="coding">Its coding.</param>
    /// <param name="asDotNet">True to fail as .NET's handler does (<see cref="InvalidDataException"/>), false for <see cref="HttpIOException"/>, which <see cref="HttpClient"/>'s own methods turn into the
    /// <see cref="HttpRequestException"/> their callers catch.</param>
    internal DecompressedStream(HttpContent original, uint coding, bool asDotNet)
    {
        _original = original;
        _coding = coding;
        _asDotNet = asDotNet;
    }

    /// <summary>True until the stream is disposed.</summary>
    public override bool CanRead => Volatile.Read(ref _use) < Closing;

    /// <summary>Always false: what was decoded is gone.</summary>
    public override bool CanSeek => false;

    /// <summary>Always false: an answer's content is not written.</summary>
    public override bool CanWrite => false;

    /// <summary>Refused: nobody knows the content's length before its end.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Length => throw new NotSupportedException("The length of a decoded content is known at its end.");

    /// <summary>Refused: the stream does not seek.</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Position
    {
        get => throw new NotSupportedException("A decoded content cannot be sought.");
        set => throw new NotSupportedException("A decoded content cannot be sought.");
    }

    /// <summary>Takes the stream for one read or copy; <see cref="Exit"/> gives it back, and only after a null here.</summary>
    /// <returns>Null when it is taken; else why it cannot be: <see cref="ObjectDisposedException"/>, or <see cref="InvalidOperationException"/> while another read is under way.</returns>
    private Exception? Enter() => Interlocked.CompareExchange(ref _use, InUse, Idle) switch
    {
        Idle => null,
        InUse => new InvalidOperationException("A read of the response's content is already under way: one at a time."),
        _ => new ObjectDisposedException(nameof(DecompressedStream), "The response's content was disposed."),
    };

    /// <summary>The read is over. When the stream was disposed meanwhile, what it holds is this thread's to give back.</summary>
    private void Exit()
    {
        if (Interlocked.CompareExchange(ref _use, Idle, InUse) == InUse)
            return;
        Release();
        Volatile.Write(ref _use, Closed);
    }

    /// <summary>Gives back everything the stream holds, the original content's connection too. Only for whoever holds the stream (<see cref="_use"/>); a second time it finds nothing left.</summary>
    private void Release()
    {
        if (_decoder is { } decoder)
        {
            _decoder = null;
            decoder.Return();
        }
        _input = default;                   // (before the original goes, whose array this may be)
        if (_buffer is { } buffer)
        {
            // No worker writes into it any more: a read of the body's stream is over only when the worker let go of its buffer, a failed one too.
            _buffer = null;
            ArrayPool<byte>.Shared.Return(buffer);
        }
        _original.Dispose();
    }

    /// <summary>Ends the content: a read not under way is refused from now on, and one that is is woken, fails (<see cref="Errors.DisposedMeanwhile"/>) when it needs more of the body, and gives back what the
    /// stream holds. A body not read to its end gives up its connection, or is read to its end by its worker, as without a coding. Idempotent, and safe from any thread.</summary>
    /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
    protected override void Dispose(bool disposing)
    {
        // Again where a read began or ended between the look and the exchange.
        while (disposing && Volatile.Read(ref _use) is var use and < Closing)
        {
            if (use == Idle)
            {
                if (Interlocked.CompareExchange(ref _use, Closed, Idle) == Idle)
                    Release();
            }
            else if (Interlocked.CompareExchange(ref _use, Closing, InUse) == InUse && _original is not PooledBodyContent)
            {
                // The read may wait for the body, whose end wakes it. Not where the coded octets lie in a pooled array: nothing waits there, and the disposal would give the array to the next answer while the
                // decoder still reads it.
                _original.Dispose();
            }
        }
        base.Dispose(disposing);
    }

    /// <summary>The first read: finds the coded octets.</summary>
    /// <exception cref="ObjectDisposedException">The original content was disposed.</exception>
    private void Open()
    {
        if (_original is PooledBodyContent whole)
        {
            // It came whole and lies in an array: decoded from there, and after it nothing comes.
            _input = whole.Body();
            _source = Null;
        }
        else
            _source = _original.ReadAsStream();     // (nothing waits: the engines' contents have their streams at hand)
    }

    /// <summary>Where the body's next octets go: only once everything that came was decoded.</summary>
    /// <returns><see cref="_buffer"/>, or as much of it as the read asks for.</returns>
    private Memory<byte> Refill()
    {
        if (_source is BodyReadStream body)
        {
            // (C5) As much as the body would ask its worker for: with less it would fill a buffer of its own first, and with more this would hold for hours what a few octets need.
            var size = body.NextRead;
            if (_buffer is { } other && other.Length != size)
            {
                _buffer = null;
                ArrayPool<byte>.Shared.Return(other);
            }
            _buffer ??= ArrayPool<byte>.Shared.Rent(size);
            return _buffer.AsMemory(0, size);
        }
        // A body that lies in memory needs no more room than it has. (1 at the least: a read into no room says 0, which would be the end.)
        _buffer ??= ArrayPool<byte>.Shared.Rent(_source!.CanSeek ? (int)Math.Clamp(_source.Length, 1, InputSize) : InputSize);
        return _buffer;
    }

    /// <summary>A read of the body is answered.</summary>
    /// <param name="count">The octets it put into <see cref="_buffer"/>; 0 at the message's end.</param>
    /// <exception cref="InvalidDataException">The message ended inside its coding (as .NET's).</exception>
    /// <exception cref="HttpIOException">The message ended inside its coding.</exception>
    private void Came(int count)
    {
        if (count > 0)
            _input = _buffer.AsMemory(0, count);
        else if (_decoder is null || _whole)
            End();                          // (a message without a single octet is an empty content in any coding, as .NET has it)
        else
            Fail(Truncated);
    }

    /// <summary>The content is over: what it held goes back now, not when its reader gets to disposing it.</summary>
    private void End()
    {
        _ended = true;
        Release();
    }

    /// <summary>The content cannot be read on: what it held goes back, and this read and every later one say why.</summary>
    /// <param name="fault">Why (<see cref="_fault"/>).</param>
    /// <exception cref="InvalidDataException">Always, as .NET's.</exception>
    /// <exception cref="HttpIOException">Always, else.</exception>
    [DoesNotReturn]
    private void Fail(int fault)
    {
        _fault = fault;
        Release();
        throw Failure(fault);
    }

    /// <summary>What a read throws for a content that cannot be decoded.</summary>
    /// <param name="fault">Why (<see cref="_fault"/>).</param>
    /// <returns>An <see cref="InvalidDataException"/> that says which coding and what is wrong with it - as .NET's handler, whose callers know it -, or that one inside an <see cref="HttpIOException"/>:
    /// <see cref="HttpRequestError.ResponseEnded"/> for a content that stops in its middle, <see cref="HttpRequestError.InvalidResponse"/> for a broken one. An <see cref="OutOfMemoryException"/> where there
    /// was no memory.</returns>
    private Exception Failure(int fault)
    {
        var coding = _coding switch
        {
            Native.CodingGzip => "gzip",
            Native.CodingDeflate => "deflate",
            Native.CodingBr => "br",
            _ => "zstd",
        };
        if (fault == NoMemory)
            return new OutOfMemoryException($"There was no memory for the window that the response's content, coded as \"{coding}\", asks for.");
        var invalid = new InvalidDataException($"The response's content cannot be decoded as \"{coding}\", which its Content-Encoding names: " + fault switch
        {
            Truncated => "it ends in the middle.",
            -Native.ErrorCodingHeader => "it does not begin as that format does.",
            -Native.ErrorCodingData => "its compressed data cannot be read.",
            -Native.ErrorCodingCheck => "its checksum or its length is not the one that came with it.",
            -Native.ErrorCodingWindow => "it asks for a larger window than HTTP allows.",
            -Native.ErrorCodingDictionary => "it was made with a dictionary, which HTTP's codings do not have.",
            _ => $"the decoder answers {fault}.",
        });
        return _asDotNet
            ? invalid
            : new HttpIOException(fault == Truncated ? HttpRequestError.ResponseEnded : HttpRequestError.InvalidResponse, invalid.Message, invalid);
    }

    /// <summary>
    /// Decodes what came into a reader's buffer: the step every read and copy is made of, which waits for nothing.
    /// </summary>
    /// <param name="room">The buffer.</param>
    /// <param name="decoded">How many octets of content are in it; 0 at the content's end, or for a buffer without room.</param>
    /// <returns>True when the read is answered with <paramref name="decoded"/>; false when more of the body has to come first (<see cref="Refill"/>, <see cref="Came"/>). A buffer without room is answered once something came that is not
    /// decoded yet: whether it makes an octet is only known by decoding it.</returns>
    /// <exception cref="InvalidDataException">The content cannot be decoded (as .NET's). Every octet before the fault was read first.</exception>
    /// <exception cref="HttpIOException">The content cannot be decoded. Every octet before the fault was read first.</exception>
    /// <exception cref="ObjectDisposedException">The original content was disposed before the first read.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the decoder, or for the window the content asks for.</exception>
    private bool TryDecode(Span<byte> room, out int decoded)
    {
        decoded = 0;
        if (_fault != 0)
            throw Failure(_fault);
        if (_ended)
            return true;
        if (_source is null)
            Open();
        if (room.IsEmpty)
            return _more || !_input.IsEmpty;
        while (_more || !_input.IsEmpty)
        {
            _decoder ??= ContentDecoder.Rent(_coding);
            // An exception out of the decoder leaves nobody knowing what it used and made: the content must not go on after it as if nothing were missing.
            _fault = NoMemory;
            var answer = _decoder.Decode(_input.Span, room, out var used, out decoded);
            _fault = 0;
            _input = _input[used..];
            // An error comes with the octets before it, and again with every call after: so those are handed out first, and the next read asks once more and finds it.
            _more = answer == Native.DecoderOutput || answer < 0;
            _whole = answer == Native.DecoderDone;
            if (decoded > 0)
                return true;
            if (answer < 0)
                Fail(answer);
            if (_whole && !_input.IsEmpty)
            {
                // What is left begins no other member and no other frame: it is no part of the content, and neither is what may still come behind it.
                End();
                return true;
            }
        }
        return false;
    }

    /// <summary>Reads the content's next octets, blocking until some come.</summary>
    /// <param name="buffer">Where they go; empty: waits until something came, and takes nothing.</param>
    /// <returns>How many; 0 at the content's end, or for a buffer without room.</returns>
    /// <exception cref="InvalidDataException">The content cannot be decoded, for a handler whose <see cref="HttpAsmClientOptions.Decompression"/> was set.</exception>
    /// <exception cref="HttpIOException">The content cannot be decoded, for any other; or the message was cut short, or the content was disposed while this waited.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content was disposed before.</exception>
    public override int Read(Span<byte> buffer)
    {
        if (Enter() is { } refused)
            throw refused;
        try
        {
            int decoded;
            while (!TryDecode(buffer, out decoded))
                Came(_source!.Read(Refill().Span));
            return decoded;
        }
        // (As ReadOnAsync's.)
        catch (ObjectDisposedException) when (Volatile.Read(ref _use) == Closing)
        {
            throw Errors.DisposedMeanwhile();
        }
        finally
        {
            Exit();
        }
    }

    /// <summary>Reads the content's next octets, blocking until some come.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="offset">Where in it.</param>
    /// <param name="count">The room there.</param>
    /// <returns>How many; 0 at the content's end, or for no room.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="buffer"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="offset"/> and <paramref name="count"/> lie outside it.</exception>
    /// <exception cref="InvalidDataException">As <see cref="Read(Span{byte})"/>.</exception>
    /// <exception cref="HttpIOException">As <see cref="Read(Span{byte})"/>.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    /// <summary>Reads one octet. Footgun: each costs a call of the decoder; read into a buffer where many are wanted.</summary>
    /// <returns>The octet, or -1 at the content's end.</returns>
    /// <exception cref="InvalidDataException">As <see cref="Read(Span{byte})"/>.</exception>
    /// <exception cref="HttpIOException">As <see cref="Read(Span{byte})"/>.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    public override int ReadByte()
    {
        // (Stream's own allocates an array for each.)
        byte one = 0;
        return Read(new Span<byte>(ref one)) == 0 ? -1 : one;
    }

    /// <summary>Reads the content's next octets: at once where they came already, on the caller's thread.</summary>
    /// <param name="buffer">Where they go; the reader may not touch it until the read is answered. Empty: waits until something came, and takes nothing.</param>
    /// <param name="cancellationToken">Cancels the read, and with it the body, which is ended in its worker.</param>
    /// <returns>How many; 0 at the content's end, or for a buffer without room.</returns>
    /// <exception cref="InvalidDataException">The content cannot be decoded, for a handler whose <see cref="HttpAsmClientOptions.Decompression"/> was set.</exception>
    /// <exception cref="HttpIOException">The content cannot be decoded, for any other; or the message was cut short.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
            return ValueTask.FromCanceled<int>(cancellationToken);
        if (Enter() is { } refused)
            return ValueTask.FromException<int>(refused);
        var answered = true;
        try
        {
            if (TryDecode(buffer.Span, out var decoded))
                return new(decoded);
            answered = false;
        }
        catch (Exception failure)
        {
            return ValueTask.FromException<int>(failure);
        }
        finally
        {
            // (Else the read goes on below, and ends there.)
            if (answered)
                Exit();
        }
        return ReadOnAsync(buffer, cancellationToken);
    }

    /// <summary>A read that needs more of the body first: the rest of <see cref="ReadAsync(Memory{byte}, CancellationToken)"/>, and the end of its hold on the stream.</summary>
    /// <param name="buffer">The reader's buffer.</param>
    /// <param name="cancellationToken">The read's token.</param>
    /// <returns>As the read's.</returns>
    /// <exception cref="InvalidDataException">As the read's.</exception>
    /// <exception cref="HttpIOException">As the read's; or the content was disposed while the read waited.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ReadOnAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            int decoded;
            // More than once where what came is no content yet: a header, the beginning of a block.
            do
                Came(await _source!.ReadAsync(Refill(), cancellationToken).ConfigureAwait(false));
            while (!TryDecode(buffer.Span, out decoded));
            return decoded;
        }
        // (Disposed between two reads of the body, the second of which was refused: this one was under way all the same.)
        catch (ObjectDisposedException) when (Volatile.Read(ref _use) == Closing)
        {
            throw Errors.DisposedMeanwhile();
        }
        finally
        {
            Exit();
        }
    }

    /// <summary>Reads the content's next octets, as <see cref="ReadAsync(Memory{byte}, CancellationToken)"/>.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="offset">Where in it.</param>
    /// <param name="count">The room there.</param>
    /// <param name="cancellationToken">Cancels the read, and with it the body.</param>
    /// <returns>How many; 0 at the content's end, or for no room.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="buffer"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="offset"/> and <paramref name="count"/> lie outside it.</exception>
    /// <exception cref="InvalidDataException">As the other's.</exception>
    /// <exception cref="HttpIOException">As the other's.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    /// <summary>Writes the rest of the content to a stream, each piece as it is decoded: what <see cref="HttpClient"/>'s methods that return a whole content are made of.</summary>
    /// <param name="destination">The target.</param>
    /// <param name="bufferSize">Checked and not used: the pieces are <see cref="CopySize"/> octets, or what came.</param>
    /// <param name="cancellationToken">Cancels the copy, between two pieces as well: a few coded octets may stand for more content than anyone waits for.</param>
    /// <returns>When the end was written.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="destination"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="bufferSize"/> is not positive.</exception>
    /// <exception cref="NotSupportedException"><paramref name="destination"/> cannot be written.</exception>
    /// <exception cref="InvalidDataException">The content cannot be decoded, for a handler whose <see cref="HttpAsmClientOptions.Decompression"/> was set.</exception>
    /// <exception cref="HttpIOException">The content cannot be decoded, for any other; or the message was cut short.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content or <paramref name="destination"/> was disposed.</exception>
    public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        ValidateCopyToArguments(destination, bufferSize);
        if (cancellationToken.IsCancellationRequested)
            return Task.FromCanceled(cancellationToken);
        return Enter() is { } refused ? Task.FromException(refused) : CopyAsync(destination, async: true, cancellationToken);
    }

    /// <summary>Writes the rest of the content to a stream, blocking the calling thread until its end.</summary>
    /// <param name="destination">The target.</param>
    /// <param name="bufferSize">Checked and not used.</param>
    /// <exception cref="ArgumentNullException"><paramref name="destination"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="bufferSize"/> is not positive.</exception>
    /// <exception cref="NotSupportedException"><paramref name="destination"/> cannot be written.</exception>
    /// <exception cref="InvalidDataException">The content cannot be decoded, for a handler whose <see cref="HttpAsmClientOptions.Decompression"/> was set.</exception>
    /// <exception cref="HttpIOException">The content cannot be decoded, for any other; or the message was cut short.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content or <paramref name="destination"/> was disposed.</exception>
    public override void CopyTo(Stream destination, int bufferSize)
    {
        ValidateCopyToArguments(destination, bufferSize);
        CopyTo(destination, CancellationToken.None);
    }

    /// <summary><see cref="CopyTo(Stream, int)"/> with a token, for a content's synchronous serialization.</summary>
    /// <param name="destination">The target.</param>
    /// <param name="cancellationToken">Looked at between two pieces. Footgun: it does not wake a read that waits for the body; the caller that has a token disposes the content as well
    /// (<see cref="HttpClient.Send(HttpRequestMessage, CancellationToken)"/> does).</param>
    /// <exception cref="InvalidDataException">As the other's.</exception>
    /// <exception cref="HttpIOException">As the other's.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="InvalidOperationException">Another read is under way.</exception>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    internal void CopyTo(Stream destination, CancellationToken cancellationToken)
    {
        if (Enter() is { } refused)
            throw refused;
        CopyAsync(destination, async: false, cancellationToken).GetAwaiter().GetResult();       // (over already: it never waits this way)
    }

    /// <summary>The copy, for a caller that holds the stream (<see cref="Enter"/>), and the end of that hold.</summary>
    /// <param name="destination">The target.</param>
    /// <param name="async">False to block the calling thread wherever something waits.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>When the end was written.</returns>
    /// <exception cref="InvalidDataException">The content cannot be decoded.</exception>
    /// <exception cref="HttpIOException">The content cannot be decoded, the message was cut short, or the content was disposed meanwhile.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The target was disposed.</exception>
    private async Task CopyAsync(Stream destination, bool async, CancellationToken cancellationToken)
    {
        byte[]? room = null;
        try
        {
            while (true)
            {
                room ??= ArrayPool<byte>.Shared.Rent(CopySize);
                while (TryDecode(room, out var decoded))
                {
                    if (decoded == 0)
                        return;
                    // What is decoded goes on before more of the body is waited for: the target may be somebody who reads along.
                    if (async)
                        await destination.WriteAsync(room.AsMemory(0, decoded), cancellationToken).ConfigureAwait(false);
                    else
                        destination.Write(room, 0, decoded);
                    // Nothing else stops a content that goes on for gigabytes out of what came already: its target may be memory, which looks at no token, and no read of the body notices a disposal.
                    Errors.ThrowIfCancelled(cancellationToken);
                    if (Volatile.Read(ref _use) == Closing)
                        throw Errors.DisposedMeanwhile();
                }
                // (C5) No room is held for what is not there yet: the server may take hours, and many such copies may wait at once.
                var idle = room;
                room = null;
                ArrayPool<byte>.Shared.Return(idle);
                Came(async
                    ? await _source!.ReadAsync(Refill(), cancellationToken).ConfigureAwait(false)
                    : _source!.Read(Refill().Span));
            }
        }
        // (As a read's: ReadOnAsync.)
        catch (ObjectDisposedException) when (Volatile.Read(ref _use) == Closing)
        {
            throw Errors.DisposedMeanwhile();
        }
        finally
        {
            if (room is not null)
                ArrayPool<byte>.Shared.Return(room);
            Exit();
        }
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
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException("A decoded content cannot be sought.");

    /// <summary>Refused: the content is read-only.</summary>
    /// <param name="value">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void SetLength(long value) => throw new NotSupportedException("The content is read-only.");

    /// <summary>Refused: an answer's content is not written.</summary>
    /// <param name="buffer">Unused.</param>
    /// <param name="offset">Unused.</param>
    /// <param name="count">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException("The content is read-only.");
}
