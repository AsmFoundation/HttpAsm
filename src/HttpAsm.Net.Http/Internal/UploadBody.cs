using System.Buffers;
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
/// A large write - <see cref="DirectSize"/> or more, nothing partial ahead of it - is not copied: its own memory is lent
/// as one piece, pinned, and the write completes only when that piece came back, as a socket's write completes once the
/// kernel took its octets (a Xeon E5-2690 v2, 2026-12-18, runs c2e and c2f: for a 1 MiB StreamContent over a MemoryStream, written
/// in one write, SocketsHttpHandler's CPU over ours was 0.68-0.79 while it was copied, 0.95 lent). A write that completes
/// the declared length goes as the last piece itself.
/// </para>
/// <para>
/// The post is lazy (a Xeon E5-2690 v2, 2026-12-18: a 1 KiB body streamed cost about a quarter more than the same body lent
/// whole - the post and the piece two hand-offs to the worker, where the whole body's is one): the request is posted
/// as an upload (httpasm_upstream_post_upload) only when the body must stream - its first piece full, or a flush,
/// (C5) with octets or before the first one - and a content that ends inside its first piece goes as one post with that piece lent whole
/// (httpasm_upstream_post_streamed, LENT: framed by the length written, held until head()), C1's path for small
/// bodies. Until the post there is no request in a worker: a cancel or a failure then ends the request here.
/// </para>
/// <para>
/// (C5) What a content wrote does not wait for company for ever: a content whose <see cref="HttpContent.CopyToAsync(Stream)"/> came back before it was through - it waits for something, a file or a network - has its octets sent
/// <see cref="Patience"/> ms after the first of them, though it never flushes, and its request's head as long after it began to wait. (Who waits may wait for the server, which has not heard of the request: both would, for good. With .NET's handler
/// they may still: what fits its buffer, 4 KiB over HTTP/1.1 and 32 KiB over HTTP/2, stays there until a flush.) A content that runs through without waiting, or in less than that time, goes in as few hand-offs as before. Until 2026-12-25 what a content trickled out left a megabyte at a time.
/// </para>
/// <para>
/// (C5) A flush hands over what was written so far, and never waits for the worker: with <see cref="FlushesOut"/> pieces out, what it would send stays in the piece being filled, takes along what is written next, and leaves as soon as one of those is back, behind which
/// it would have had to wait in any case. So a content that flushes every few octets goes in as many hand-offs as the worker has turns for it, and its writer runs through. Until 2026-12-26 each flush was a hand-off of its own, and with the fifth the writer waited for the
/// worker to come round: on a busy machine for its turn on a processor, for every four octets of one of .NET's own stress program's contents.
/// </para>
/// <para>
/// (C5) What it holds of the heap goes by what is on its way. A content that waits holds nothing: its piece leaves <see cref="Patience"/> ms after its first octet and goes back to the engine. One that writes a little at a time holds a small piece
/// (<see cref="FirstPieceSize"/>), however much it wrote in all; until 2026-12-26 whatever came behind the first 64 KiB took a piece of 1 MiB, an octet as well, and a gateway with some hundred slow uploads held one for each. One whose server reads slowly holds
/// its window, 4 MiB; so of large pieces there are only so many in the process (<see cref="UploadPiece.LargeMost"/>), and an upload that finds none goes on in small ones: a quarter of a megabyte, in more hand-offs.
/// </para>
/// <para>
/// Threads: the content writes from its own (one writer at a time, as for any stream, and (C5) held to it: <see cref="OneWriter"/>); the worker gives pieces back on
/// its thread (<see cref="Returned"/>) and ends the upload with the request's final status (<see cref="End"/>). The gate
/// serializes the sends with that end - no piece is sent after the upload's final status, the library's rule - and a
/// write after it fails (<see cref="Over"/>).
/// </para>
/// <para>
/// (C5) That final status is head()'s where the request failed or its answer came whole, and that of the answer's body where that streams: over HTTP/2 and HTTP/3 a server may answer while it still reads, and
/// the content goes on beside the answer until the answer ends - gRPC's calls that both sides talk in, and any server that sends back what it reads. Until 2026-12-25 the head ended every upload, and such a server waited for
/// the rest of a content for good. (Over HTTP/1.1 the library reads no answer before the last piece left.)
/// </para>
/// <para>
/// The request's GC handle, on_sent's context, keeps a reference for the upload until its writer ended and every piece
/// it lent came back (<see cref="Finish"/>, <see cref="Returned"/>): on_sent may name it until then, after the request's
/// own answer too.
/// </para>
/// </remarks>
/// <param name="engine">The engine: its pieces' pool, its server, its posts.</param>
/// <param name="owner">The request: its handle (the callbacks' context), its task, its cancel.</param>
/// <param name="origin">Where the request goes.</param>
/// <param name="declared">The content's declared length, or null (chunked, when it streams).</param>
/// <param name="expect">(C2: Expect: 100-continue) The request expects 100 (Continue): posted at once, its content
/// serialized only after the library's word (<see cref="MayWriteAsync"/>).</param>
/// <param name="chunked">(C5) The program asked for chunks, and <paramref name="declared"/> is null: the body streams, however short it is, for a body that is posted whole names its length.</param>
/// <param name="before">(C5) The octets that the content wrote when it was sent the last time, and its server did nothing with it: it has to write as many again (<see cref="FellShort"/>). -1: there was no last time.</param>
internal sealed class UploadBody(WorkersEngine engine, WorkersEngine.Pending owner, Origin origin, long? declared, bool expect = false, bool chunked = false, long before = -1)
    : Stream
{
    /// <summary>
    /// A piece's size: the most octets one hand-off to the worker carries - 1 MiB, measured (a Xeon E5-2690 v2, 2026-12-18;
    /// SocketsHttpHandler's CPU over ours, above 1 ours the cheaper): a 1 MiB chunked body written in 80 KiB writes was
    /// 1.03 in 256 KiB pieces and 1.20 in 1 MiB ones (run c2e: 4.5 and 1.2 thread switches a request), 0.62 in 64 KiB
    /// ones (run c2d).
    /// </summary>
    internal const int PieceSize = 1024 * 1024;

    /// <summary>
    /// An upload's pieces start this small, and grow into <see cref="PieceSize"/> ones only when a write would fill or
    /// pass one (<see cref="Grow"/>; from then on the upload takes large pieces at once): a small body holds 64 KiB,
    /// not 1 MiB, while it is on its way - run c2g (2026-12-18) had 32 small uploads at once each hold a
    /// 1 MiB piece, and the pool churned. A body that ends inside its piece is still posted whole, grown or not.
    /// (C5) They are small again behind one that left with no more in it than this (<see cref="Lend"/>).
    /// </summary>
    internal const int FirstPieceSize = 64 * 1024;

    /// <summary>
    /// The smallest write lent as it is, from the writer's own memory (<see cref="LendDirectAsync"/>), rather than
    /// copied into pieces: a write this large gains nothing from being gathered, and its copy is what it costs most.
    /// Smaller writes are gathered into pieces, whose hand-offs they share - measured (run c2f, the same ratio): lent from
    /// 1 MiB, a 1 MiB StreamContent over a MemoryStream was 0.95 where its copy was 0.79; lent from 64 KiB, the 80 KiB
    /// writes of a stream's copy loop were 0.77 - nineteen thread switches a request - where gathered they were 1.20.
    /// </summary>
    internal const int DirectSize = PieceSize;

    /// <summary>The most pieces an upload has out at once, the one being filled among them: 4 MiB.</summary>
    internal const int Window = 4;

    /// <summary>(C5) With so many pieces out a flush lends no other: the window's last place is that of the piece being filled, without which the writer would have to wait with its next octet.</summary>
    internal const int FlushesOut = Window - 1;

    /// <summary>(C5) How long octets wait for others that go with them, or for the content's flush, and how long a head waits for the first of them, ms: more than a disk takes, so what is read from a file still goes as one, and less than anybody
    /// notices who talks.</summary>
    internal const int Patience = 20;

    /// <summary>-ECANCELED: a send refused because the upload ended.</summary>
    private const int Ecanceled = -125;

    /// <summary>Serializes the sends, the worker's returns and the upload's end.</summary>
    private readonly Lock _gate = new();

    /// <summary>The window: a slot for each piece out (lent, or being filled). Its waiters' continuations run on .NET's
    /// pool (SemaphoreSlim's), never on the worker that releases them.</summary>
    private readonly SemaphoreSlim _room = new(Window, Window);

    /// <summary>The pieces lent and not back yet (at most <see cref="Window"/>), so on_sent's pointer finds its piece.</summary>
    private readonly UploadPiece?[] _lent = new UploadPiece?[Window];

    /// <summary>(C5) Who is at the stream: what is "the writer's alone" below belongs to whoever is in here.</summary>
    private OneWriter _writer;

    /// <summary>(C5) Ends the content's serialization, and what it waits for: the send's token, for as long as the answer is waited for (<see cref="Stop"/>), and the request's own end (<see cref="End"/>). Never disposed: nothing of it is
    /// native, and a cancel may come at any time.</summary>
    private readonly CancellationTokenSource _stop = new();

    /// <summary>(C5) Sends what waited for <see cref="Patience"/> ms (<see cref="FlushBeside"/>); null for a content that never came back before it was through. Set once, by whoever called the content.</summary>
    private Timer? _late;

    /// <summary>The piece being filled, or null (the writer's alone).</summary>
    private UploadPiece? _current;

    /// <summary>Octets the content wrote so far.</summary>
    private long _written;

    /// <summary>Pieces lent and not back (under the gate).</summary>
    private int _out;

    /// <summary>(C5) What was flushed stays in the piece being filled, for <see cref="FlushesOut"/> were out (under the gate): the next one that comes back sees to it (<see cref="Returned"/>). So whenever this is set, one is out.</summary>
    private bool _stays;

    /// <summary>The upload's failure - a piece's status, or the request's end - or 0 while it is on its way.</summary>
    private int _status;

    /// <summary>The request's final status came - head()'s, or that of an answer's body which streams -: nothing more is sent (under the gate).</summary>
    private bool _ended;

    /// <summary>The writer ended (under the gate): no piece is lent any more, for the request's handle, by which the worker gives one back, may be another request's by then.</summary>
    private bool _writerDone;

    /// <summary>The handle's reference went (under the gate): once.</summary>
    private bool _settled;

    /// <summary>The request was posted - as an upload or whole - or ended before (under the gate): never twice.</summary>
    private bool _posted;

    /// <summary>The upload's handle (httpasm_upstream_post_upload's *stream) once it streams; 0 before, and for a body
    /// posted whole.</summary>
    private nint _stream;

    /// <summary>The piece a body posted whole is lent in, until head() (<see cref="End"/>); null otherwise.</summary>
    private UploadPiece? _whole;

    /// <summary>(C2: Expect: 100-continue) Whether an expecting upload's content may be serialized: true once the
    /// library says the body may come (on_sent with no piece: the server's 100, or the window's end), false once head()
    /// came first (the answer, or a failure) - then the content is never serialized, as .NET's handler never serializes
    /// a content the server refused. Its continuations run on .NET's pool, never on the worker.</summary>
    private readonly TaskCompletionSource<bool> _mayWrite = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>The body's last piece went with the content's last write - a direct one that completed the declared
    /// length (<see cref="LendDirectAsync"/>) - so the content's end lends none (the writer's alone).</summary>
    private bool _lastLent;

    /// <summary>The piece before left with more octets than a small one holds, so the next one is large at once, without a small one whose octets would be copied (the
    /// writer's alone). (C5) Set as each piece leaves (<see cref="Lend"/>); until 2026-12-26 for good, once a write did not fit a small one.</summary>
    private bool _grown;

    /// <summary>A first write posted as the whole body (<see cref="LendWholeAsync"/>): completed with head()'s status
    /// at <see cref="End"/>, when the library no longer reads its memory; null otherwise (under the gate).</summary>
    private TaskCompletionSource<int>? _wholeWrite;

    /// <summary>What the content did wrong, if it failed - its own exception, or its declared length broken: the
    /// request's failure (<see cref="WorkersEngine"/>'s SendUploadAsync reports it).</summary>
    internal Exception? ContentFailure { get; private set; }

    /// <summary>(C5) With a <see cref="ContentFailure"/>: the content had been sent before, and did not write as much again. It can be read once, and what its server refused is gone. False for one that came as far as before and failed
    /// there: that failure is its own, and what became of the request.</summary>
    internal bool FellShort { get; private set; }

    /// <summary>(C5) The octets the content wrote. Footgun: for whoever waited until the content was through; before that it is the writer's alone.</summary>
    internal long Written => _written;

    /// <summary>(C5) A piece left and came back, and has been written over since for all anybody knows: only the content can say again what was in it. Set on the worker, before the request's own end is told.</summary>
    internal bool WentBack { get; private set; }

    /// <summary>
    /// Writes the content into the upload, then lends the last piece. A content that fails or breaks its declared length
    /// ends the request in its worker (its cancel: head() then hears -ECANCELED, and the content's failure is reported).
    /// </summary>
    /// <param name="content">The request's content.</param>
    /// <returns>When the last piece was lent.</returns>
    /// <remarks>(C5) The content has a token of the upload's own, not the send's: once <see cref="HttpClient.SendAsync(HttpRequestMessage)"/> gave the answer, that one is over, and a program that cancels it then - or disposes its source, or whose
    /// timeout runs out - does not mean the content that still goes on beside the answer. Until 2026-12-25 it did.</remarks>
    /// <exception cref="HttpRequestException">The content broke its declared length.</exception>
    /// <exception cref="IOException">The request failed first (<see cref="Over"/>).</exception>
    /// <exception cref="OperationCanceledException">The send was canceled, or the request ended first: its cancel, its answer's end, the engine's stop.</exception>
    /// <exception cref="Exception">Whatever the content's serialization threw.</exception>
    internal async Task WriteAllAsync(HttpContent content)
    {
        var token = _stop.Token;
        try
        {
            // (C2: Expect: 100-continue) The head goes first - posted now - and the content is serialized only once
            // the server's 100 came or the window passed; an answer that came first leaves it unserialized.
            if (expect && !await MayWriteAsync(token).ConfigureAwait(false))
                return;
            var writing = content.CopyToAsync(this, token);
            if (!writing.IsCompleted)
                Volatile.Write(ref _late, Counting());
            await writing.ConfigureAwait(false);
            await EndWritingAsync().ConfigureAwait(false);
            if (_written < before)
                throw new HttpRequestException($"The request's content wrote {_written} octets, and had written {before} when it was sent before.");
            if (declared is { } length && length != _written)
                throw new HttpRequestException($"The request's content wrote {_written} octets, but its Content-Length declared {length}.");
            // The last write completed the declared length and went as the last piece itself: the body is whole.
            if (_lastLent)
                return;
            if (!PostWhole())
            {
                // It streams: the last piece, with what is left (or none).
                _current ??= await TakeAsync(token).ConfigureAwait(false);
                Lend(last: true);
            }
        }
        catch (Exception e)
        {
            // The upload's own end - the request failed, was canceled, the engine stopped, or (C5) its answer ended before the content did - is no content's failure.
            // Anything else is, and the request ends for it rather than waiting for a body that never comes: here when
            // nothing was posted yet, else in its worker (the cancel). (Which came first says it, and not the exception's type: the content heard <see cref="Over"/>'s, but HttpContent.CopyToAsync puts every failure of
            // the stream it writes to into an HttpRequestException, and a program's own content may make anything of it. Until 2026-12-25 the type was asked, so a request's own failure was told as "Error while copying
            // content to a stream", as often as that was heard first, and an answer that a server gave without waiting for the rest of a content was thrown away.)
            if (!IsOver())
            {
                // (C5) As far as before is not short of it: whatever ends the content there each time, its server has nothing to do with it. The refusal may have come between its last write and that end, and then nobody saw the failure the first
                // time. (Until 2026-12-27 the program heard the refusal for it, on a busy machine.) An empty content that says now that it was read already has as much as before, too: with nothing written either time the two look alike, and it counts as
                // short.
                FellShort = _written < before || (_written == 0 && before == 0);
                ContentFailure = e;
                if (!FailUnposted(e))
                    owner.Cancel();
            }
            throw;
        }
        finally
        {
            // (C5) For a content that failed, or was given up: a task of its own may write still, into the piece that goes back to the pool here. The request has ended by now, or was told to, so no write waits for long.
            await EndWritingAsync().ConfigureAwait(false);
            _late?.Dispose();                                               // (one that goes off all the same finds the content ended)
            Finish();
        }
    }

    /// <summary>(C5) The timer behind <see cref="_late"/>, which counts from here on: for the head, where nothing was posted yet, or for what the content wrote before it began to wait.</summary>
    /// <returns>The timer.</returns>
    private Timer Counting()
    {
        // (without the flow of the request and what the program put into it, which would be the timer's as long as it counts)
        if (ExecutionContext.IsFlowSuppressed())
            return Create();
        using (ExecutionContext.SuppressFlow())
            return Create();

        Timer Create() => new(static upload => ((UploadBody)upload!).FlushBeside(), this, Patience, Timeout.Infinite);
    }

    /// <summary>(C5) The send was cancelled: the content's serialization with it, and whatever it waits for. On the caller's thread, as the token's own callbacks run.</summary>
    /// <exception cref="AggregateException">A callback of the program's own, registered with the content's token, threw.</exception>
    internal void Stop() => _stop.Cancel();

    /// <summary>(C5) A flush by somebody other than the content, as if that had flushed: by the timer, on .NET's pool, once <see cref="Patience"/> is over, for what the content wrote or for the head by itself; by the worker, for what a flush left to the next piece that
    /// came back. Whoever is at the stream meanwhile does it as it leaves, so it waits for nobody.</summary>
    private void FlushBeside()
    {
        try
        {
            Flush();
        }
        catch (Exception e) when (TellsOfAnEnd(e))
        {
            // The request is over, which the content hears with its next write.
        }
    }

    /// <summary>(C5) The content is through: nobody new writes, and a write that it did not wait for is waited for here, so that what is left in the piece being filled is this method's caller's alone, for good. At once, where the content wrote as
    /// contents do.</summary>
    /// <returns>When nobody is at the stream any more. Asked again, at once.</returns>
    private async ValueTask EndWritingAsync()
    {
        _writer.Close();
        for (var spin = new SpinWait(); !_writer.TryEnd();)
        {
            if (spin.NextSpinWillYield)
                await Task.Delay(1).ConfigureAwait(false);                  // (such a write may wait for room, as long as the server takes to read)
            else
                spin.SpinOnce();
        }
    }

    /// <summary>(C5) Whoever wrote leaves, and does the flush that somebody asked for meanwhile (<see cref="Flush"/>).</summary>
    private void LeaveWrite()
    {
        while (_writer.LeaveWrite())
            FlushOwed();
    }

    /// <summary>(C5) Whoever flushed leaves, and does the flush that somebody asked for meanwhile.</summary>
    private void LeaveFlush()
    {
        while (_writer.LeaveFlush())
            FlushOwed();
    }

    /// <summary>(C5) The flush that somebody else asked for, by whoever is at the stream.</summary>
    private void FlushOwed()
    {
        try
        {
            FlushHeld();
        }
        catch (Exception e) when (TellsOfAnEnd(e))
        {
            // What the caller itself did went well, and whoever asked for the flush is gone: the next write hears that the request ended.
        }
    }

    /// <summary>
    /// (C5) What a write hears whose request is over. Where the request was cancelled, or its answer ended before the content did, an <see cref="OperationCanceledException"/> with the token that the content was given. Where it failed, that failure, as a read of its
    /// answer has it: an <see cref="IOException"/>, with the server's error code in it where there was one (<see cref="HttpProtocolException"/>). .NET's handler has the same over HTTP/2 and HTTP/3, and what writes on beside an answer goes by it: gRPC's client says of
    /// the first that the call is over, and hands any other exception to its program as it is. It is the upload's own end, never the content's failure (<see cref="IsOver"/>).
    /// </summary>
    /// <param name="status">The library's status (-errno) the upload ended with.</param>
    /// <returns>The exception, to be thrown.</returns>
    /// <remarks>Until 2026-12-25 it was an <see cref="ObjectDisposedException"/> whatever had happened, and a gRPC program whose call ended while it wrote a message got one, when it came at the wrong moment: grpc-dotnet's own tests found it.</remarks>
    private Exception Over(int status)
    {
        if (status == Ecanceled)
            return new TaskCanceledException(Volatile.Read(ref _status) == 0
                ? "The request's answer has ended, and what is written to its content now goes nowhere."
                : "The request was cancelled, and what is written to its content now goes nowhere.", null, _stop.Token);
        var text = $"The request failed, and what is written to its content now goes nowhere: {Errors.Describe(status, origin.Kind)}.";
        return ProtocolErrors.CodeOf(status, origin.Kind) is { } code ? new HttpProtocolException(code, text, null) : new HttpIOException(Errors.KindOf(status), text);
    }

    /// <summary>(C5) Whether an exception is one that a write or a flush hears whose request is over (<see cref="Over"/>), or whose content is (<see cref="OneWriter"/>).</summary>
    /// <param name="e">The exception.</param>
    /// <returns>True for those.</returns>
    private static bool TellsOfAnEnd(Exception e) => e is OperationCanceledException or IOException or ObjectDisposedException;

    /// <summary>(C5) Whether the request failed, by more than a cancel: whoever waited by the content's token, which is cancelled at the request's end whatever that was, has a failure to tell then.</summary>
    /// <param name="status">Its status.</param>
    /// <returns>True where it did.</returns>
    private bool HasFailed(out int status)
    {
        lock (_gate)
            status = _status;
        return status < 0 && status != Ecanceled;
    }

    /// <summary>(C5) Whether the request has its end already: its answer's, or a failure's, which the first piece that comes back without having been sent tells a moment before head() does. A write is refused from then on, so what a content
    /// throws afterwards is what became of that, and no reason for the request to fail: whoever waits for it hears the request's own end.</summary>
    /// <returns>True from the end on, for good.</returns>
    private bool IsOver()
    {
        lock (_gate)
            return _ended || _status < 0;
    }

    /// <summary>Takes octets: copied into pieces, each full one lent; waits for room past the window.</summary>
    /// <param name="buffer">The octets.</param>
    /// <param name="cancellationToken">Cancels a wait for room.</param>
    /// <returns>When every octet is in a piece.</returns>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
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
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>The asynchronous write: a piece taken when none is being filled, then as much copied as fits - or, for a
    /// write of <see cref="DirectSize"/> or more with nothing partial ahead of it, the write's own memory lent
    /// (<see cref="LendDirectAsync"/>).</summary>
    /// <param name="buffer">The octets (not empty).</param>
    /// <param name="token">Cancels a wait for room.</param>
    /// <returns>When every octet is in a piece, or left from the write's own memory.</returns>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
    /// <exception cref="ObjectDisposedException">(C5) The content had ended already.</exception>
    /// <exception cref="InvalidOperationException">(C5) Another write goes on still.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken token)
    {
        _writer.EnterWrite();
        try
        {
            while (!buffer.IsEmpty)
            {
                // A large write goes as it is: the copy into pieces is what such a write costs most (a MemoryStream's
                // CopyToAsync writes its whole buffer at once). A partial piece ahead of it is topped up first (Copy).
                if (buffer.Length >= DirectSize && _current is not { Filled: > 0 })
                {
                    await LendDirectAsync(buffer, token).ConfigureAwait(false);
                    return;
                }
                // A small piece first, unless this upload outgrew them or the write would (Copy grows a small one anyway).
                _current ??= await TakeAsync(token, large: _grown || buffer.Length >= FirstPieceSize).ConfigureAwait(false);
                buffer = buffer[Copy(buffer.Span)..];
            }
        }
        finally
        {
            LeaveWrite();
        }
    }

    /// <summary>
    /// Lends a large write's own memory to the worker - pinned, one piece (a pooled piece's slot and native struct, its
    /// buffer unused) - and completes only once that piece came back: the worker reads the caller's memory until then,
    /// which a stream's write may not outlive. A write that completes the declared length goes as the body's last
    /// piece (HTTPASM_UPSTREAM_PIECE_LAST: no empty last piece after it, one hand-off less). The token cancels the
    /// wait for room only: once lent, the piece's return is awaited even when the request is canceled (the cancel ends
    /// the upload in its worker, which gives it back; so does the engine's stop).
    /// </summary>
    /// <param name="buffer">The write's octets (a piece or more).</param>
    /// <param name="token">Cancels the wait for room.</param>
    /// <returns>When the worker gave the piece back.</returns>
    /// <exception cref="HttpRequestException">The write passes the declared length.</exception>
    /// <exception cref="OperationCanceledException">The request ended (before the lend, or with the piece's return), by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended (before the lend, or with the piece's return), by a failure.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled while waiting for room.</exception>
    private async ValueTask LendDirectAsync(ReadOnlyMemory<byte> buffer, CancellationToken token)
    {
        if (declared is { } length && _written + buffer.Length > length)
            throw new HttpRequestException($"The request's content wrote more octets than its Content-Length declared ({length}).");
        var last = declared is { } whole && _written + buffer.Length == whole;
        // The whole declared body in one first write, nothing posted (an expecting upload is posted at once): one post with
        // the write's memory lent until head(), a kept content's single hand-off, rather than a post and a piece.
        if (last && _written == 0 && !_posted)
        {
            await LendWholeAsync(buffer).ConfigureAwait(false);
            return;
        }
        var piece = _current ?? await TakeAsync(token).ConfigureAwait(false);
        _current = null;
        var back = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        piece.Direct = back;
        // Pinned until the piece came back (the using's end is after the await): the worker reads this memory until then.
        using var pin = buffer.Pin();
        LendFrom(piece, pin, buffer.Length, last);
        _written += buffer.Length;
        _lastLent = last;
        var status = await back.Task.ConfigureAwait(false);
        if (status < 0)
            throw Over(status);
    }

    /// <summary>
    /// Posts the request whole with a first write that is its entire declared body: the write's own memory, pinned, lent
    /// until head() (httpasm_upstream_post_streamed with HTTPASM_UPSTREAM_STREAM_LENT, as <see cref="PostWhole"/> lends a
    /// small body's piece) - one hand-off, and a body the library may send again on another connection - and completes
    /// only at head(), after which the library no longer reads it (<see cref="End"/>). A refusal ends the request here.
    /// </summary>
    /// <param name="buffer">The write: the whole declared body.</param>
    /// <returns>When head() came.</returns>
    /// <exception cref="OperationCanceledException">The request ended before the post, or was cancelled before head() (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The post was refused, or head() came with a failure.</exception>
    private async ValueTask LendWholeAsync(ReadOnlyMemory<byte> buffer)
    {
        var back = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        // Pinned until head() (the using's end is after the await): the library reads this memory until then.
        using var pin = buffer.Pin();
        var refused = PostWholeFrom(back, pin, buffer.Length);
        if (refused != 0)
            throw Over(refused);
        _written += buffer.Length;
        _lastLent = true;
        var status = await back.Task.ConfigureAwait(false);
        if (status < 0)
            throw Over(status);
    }

    /// <summary>The post of <see cref="LendWholeAsync"/>, under the gate: refused once the upload ended; a refusal, or a
    /// failure to post at all, ends the request here as <see cref="PostWhole"/>'s does.</summary>
    /// <param name="back">Completed with head()'s status (<see cref="End"/>).</param>
    /// <param name="pin">The write's memory, pinned until head().</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0 posted, else the refusal (the request failed with it, or had ended).</returns>
    private unsafe int PostWholeFrom(TaskCompletionSource<int> back, MemoryHandle pin, int length)
    {
        lock (_gate)
        {
            if (_ended || _status < 0)
                return _status < 0 ? _status : Ecanceled;
            _posted = true;
            _wholeWrite = back;
            int result;
            try
            {
                result = engine.PostWholeNow(owner, origin, (byte*)pin.Pointer, length);
            }
            catch (Exception e)
            {
                // The head cannot be written, or there is no memory for it: the request's failure, as the post would have been.
                _ended = true;
                _status = Ecanceled;
                _wholeWrite = null;
                owner.Completion?.TrySetException(e);
                return Ecanceled;
            }
            if (result != 0)
            {
                _ended = true;
                _status = result;
                _wholeWrite = null;
                owner.Completion?.TrySetException(new HttpRequestException($"HttpAsm's client engine refused the request: {Errors.Describe(result)}."));
            }
            return result;
        }
    }

    /// <summary>Lends a piece naming the caller's pinned memory (<see cref="LendDirectAsync"/>), under the gate as
    /// <see cref="Lend"/> lends its own - the upload posted first when it was not; a refusal gives the piece back.</summary>
    /// <param name="piece">The piece: its slot and native struct.</param>
    /// <param name="pin">The caller's memory, pinned until the piece's return.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="last">The body's last piece: the write completed the declared length.</param>
    /// <exception cref="OperationCanceledException">The upload ended, or the send was refused, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The upload ended, or the send was refused, by a failure.</exception>
    private unsafe void LendFrom(UploadPiece piece, MemoryHandle pin, int length, bool last)
    {
        int refused;
        lock (_gate)
        {
            if (_ended || _status < 0 || _writerDone)
            {
                refused = _status < 0 ? _status : Ecanceled;
            }
            else if (!_posted && (refused = PostUploadLocked()) != 0)
            {
                // The post itself was refused: the request already failed with it (PostUploadLocked).
            }
            else
            {
                var native = piece.Native;
                native->Octets = (byte*)pin.Pointer;
                native->Length = (nuint)length;
                native->Flags = last ? Native.PieceLast : 0;
                native->Reserved = 0;
                var slot = Array.IndexOf(_lent, null);
                _lent[slot] = piece;
                _out++;
                refused = engine.SendPiece(_stream, native);
                if (refused != 0)
                {
                    _lent[slot] = null;
                    _out--;
                }
            }
        }
        if (refused != 0)
        {
            piece.Direct = null;
            engine.ReturnPiece(piece);
            _room.Release();
            throw Over(refused);
        }
    }

    /// <summary>Takes octets synchronously: a content that writes so blocks while the window is full.</summary>
    /// <param name="buffer">The octets.</param>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
    /// <exception cref="ObjectDisposedException">(C5) The content had ended already.</exception>
    /// <exception cref="InvalidOperationException">(C5) Another write goes on still.</exception>
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (buffer.IsEmpty)
            return;
        _writer.EnterWrite();
        try
        {
            while (!buffer.IsEmpty)
            {
                if (_current is null)
                {
                    _room.Wait();
                    _current = Rented(large: _grown || buffer.Length >= FirstPieceSize);
                }
                buffer = buffer[Copy(buffer)..];
            }
        }
        finally
        {
            LeaveWrite();
        }
    }

    /// <summary>Takes octets synchronously (<see cref="Write(ReadOnlySpan{byte})"/>).</summary>
    /// <param name="buffer">The array.</param>
    /// <param name="offset">The first octet's index.</param>
    /// <param name="count">The octets' count.</param>
    /// <exception cref="HttpRequestException">The content wrote past its declared length.</exception>
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    /// <summary>A flush sends what was written: the piece being filled is lent now, partial (an interactive content's
    /// octets leave when it says so, not when a piece fills) - the upload posted first when it was not - or (C5), with <see cref="FlushesOut"/> pieces out, as soon as one of them is back. (C5) Before the first octet it sends the request's head by itself, as with .NET's handler: who flushes with nothing to say yet wants the server to hear of the
    /// request, for it may speak first. gRPC's clients open every stream of messages so. (C5) Beside a write - a timer's flush, a worker's - it is the writer who does it, as it leaves (<see cref="OneWriter"/>).</summary>
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
    public override void Flush()
    {
        if (!_writer.TryEnterFlush())
            return;
        try
        {
            FlushHeld();
        }
        finally
        {
            LeaveFlush();
        }
    }

    /// <summary>The flush itself, by whoever is at the stream: <see cref="Flush"/>, or whoever owes one as it leaves (<see cref="FlushOwed"/>).</summary>
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
    private void FlushHeld()
    {
        if (_current is { Filled: > 0 })
        {
            bool stays;
            lock (_gate)
                stays = _stays = _out >= FlushesOut;                        // (C5: under the gate that Returned takes too: either this sees the place that a piece makes as it comes back, or that sees that something stayed)
            if (!stays)
                Lend(last: false);
            return;
        }
        int refused;
        lock (_gate)
        {
            if (_posted && _status == 0)
                return;                                                 // (its server has heard of it, and there is nothing to send)
            refused = _status < 0 ? _status : PostUploadLocked();
        }
        if (refused != 0)
            throw Over(refused);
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

    /// <summary>Copies what fits of the octets into the piece being filled, which is lent once full - a small piece
    /// they would fill or pass grows first (<see cref="Grow"/>), so a small piece is lent for being full only where (C5) there is no large one for it.</summary>
    /// <param name="octets">The octets (not empty); a piece is being filled.</param>
    /// <returns>How many were taken.</returns>
    /// <exception cref="HttpRequestException">They pass the declared length (nothing taken).</exception>
    /// <exception cref="OperationCanceledException">A full piece could not be lent: the request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">A full piece could not be lent: the request ended, by a failure.</exception>
    private int Copy(ReadOnlySpan<byte> octets)
    {
        var piece = _current!;
        if (piece.Small && octets.Length >= piece.Buffer.Length - piece.Filled)
            piece = Grow(piece);
        var n = Math.Min(octets.Length, piece.Buffer.Length - piece.Filled);
        if (declared is { } length && _written + n > length)
            throw new HttpRequestException($"The request's content wrote more octets than its Content-Length declared ({length}).");
        octets[..n].CopyTo(piece.Buffer.AsSpan(piece.Filled));
        if (piece.Filled == 0)
            Volatile.Read(ref _late)?.Change(Patience, Timeout.Infinite);   // (C5: the first octet of a piece, where the content is one that waits; before it waited for the first time _late counts from there)
        piece.Filled += n;
        _written += n;
        if (piece.Filled == piece.Buffer.Length)
            Lend(last: false);
        return n;
    }

    /// <summary>
    /// Swaps the small piece being filled for a large one, its octets copied over (64 KiB at most): the
    /// same slot of the window, the small piece back to its pool. (C5) The pieces behind it are large at once for as long as they leave with more in them than a small one holds (<see cref="Lend"/>).
    /// </summary>
    /// <param name="small">The piece being filled (<see cref="_current"/>), small and never lent.</param>
    /// <returns>The large piece, now <see cref="_current"/>; or (C5) the small one, where the process has as many large ones as it may.</returns>
    private UploadPiece Grow(UploadPiece small)
    {
        if (engine.RentLargePiece() is not { } large)
            return small;
        small.Buffer.AsSpan(0, small.Filled).CopyTo(large.Buffer);
        large.Filled = small.Filled;
        engine.ReturnPiece(small);
        _current = large;
        return large;
    }

    /// <summary>Waits for room in the window, then takes a piece.</summary>
    /// <param name="token">Cancels the wait.</param>
    /// <param name="large">A large piece (<see cref="PieceSize"/>), if (C5) there is one, or a small one (<see cref="FirstPieceSize"/>:
    /// also for a piece whose buffer goes unused - a direct lend's, an empty last one).</param>
    /// <returns>An empty piece, its slot taken.</returns>
    /// <exception cref="OperationCanceledException">The request ended (the slot given back), by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended (the slot given back), by a failure.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    private async ValueTask<UploadPiece> TakeAsync(CancellationToken token, bool large = false)
    {
        try
        {
            await _room.WaitAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (HasFailed(out var status))
        {
            throw Over(status);
        }
        return Rented(large);
    }

    /// <summary>A piece from the engine's pool for a slot already taken - unless the upload ended, which gives the slot
    /// back and refuses.</summary>
    /// <param name="large">A large piece, if (C5) there is one, or a small one.</param>
    /// <returns>An empty piece.</returns>
    /// <exception cref="OperationCanceledException">The request ended, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended, by a failure.</exception>
    private UploadPiece Rented(bool large)
    {
        int status;
        lock (_gate)
            status = _ended || _status < 0 || _writerDone ? (_status < 0 ? _status : Ecanceled) : 0;
        if (status != 0)
        {
            _room.Release();
            throw Over(status);
        }
        return engine.RentPiece(large);
    }

    /// <summary>Lends the piece being filled to the worker: its fields set, kept among the lent (on_sent's pointer finds
    /// it), and sent under the gate - unless the upload ended or failed, which gives it back and refuses.</summary>
    /// <param name="last">The body's last piece.</param>
    /// <exception cref="OperationCanceledException">The upload ended, or the send was refused, by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The upload ended, or the send was refused, by a failure.</exception>
    private unsafe void Lend(bool last)
    {
        var piece = _current!;
        _current = null;
        _grown = piece.Filled > FirstPieceSize;                             // (C5: a flush, or Patience, sent this one with little in it: the next one will hardly have more)
        int refused;
        lock (_gate)
        {
            _stays = false;                                                 // (C5: whatever stayed in this one goes now; what is written after it nobody has flushed)
            if (_ended || _status < 0 || _writerDone)
            {
                refused = _status < 0 ? _status : Ecanceled;
            }
            else if (!_posted && (refused = PostUploadLocked()) != 0)
            {
                // The post itself was refused: the request already failed with it (PostUploadLocked).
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
                refused = engine.SendPiece(_stream, native);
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
            throw Over(refused);
        }
    }

    /// <summary>on_sent, on the worker: a lent piece came back - to the pool, its slot freed (a waiting writer goes on) -
    /// and a failure's status kept; (C5) what a flush left for want of a place goes in this one's; the handle's reference goes with the last piece once the writer ended. Never
    /// throws.</summary>
    /// <param name="native">The native piece given back.</param>
    /// <param name="status">0 sent, below 0 the upload's end without it.</param>
    internal unsafe void Returned(HttpAsmUploadPiece* native, int status)
    {
        UploadPiece? piece = null;
        bool settle, goes;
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
            WentBack |= status >= 0;
            settle = SettlesLocked();
            goes = _stays && _out < FlushesOut && _status == 0 && !_ended;  // (over, it goes nowhere, and an exception would say so on this thread: the content's next write hears it)
        }
        if (piece is not null)
        {
            // A direct piece's writer waits for exactly this: the worker no longer reads its memory.
            if (piece.Direct is { } back)
            {
                piece.Direct = null;
                back.TrySetResult(status);
            }
            engine.ReturnPiece(piece);
            _room.Release();
        }
        if (goes)
            FlushBeside();
        if (settle)
            owner.ReleaseHandle();
    }

    /// <summary>The request's head() came (OnHead), its answer or its failure, or (C5) the final status of an answer's body. Nothing is sent
    /// after the end; a writer still writing is refused at its next piece. A body posted whole is the caller's
    /// again with the head: a small one's piece goes back to the pool, a first write posted whole (<see cref="LendWholeAsync"/>)
    /// returns; (Expect) a content not serialized yet never will be.</summary>
    /// <param name="status">0 for an answer, else the failure.</param>
    /// <param name="goesOn">(C5) The answer's body streams, so this is not the end yet: the content may go on beside it until that body's own end, which comes here too.</param>
    internal void End(int status, bool goesOn = false)
    {
        UploadPiece? whole;
        TaskCompletionSource<int>? wholeWrite;
        bool unheard;
        lock (_gate)
        {
            if (!goesOn)
                _ended = true;
            unheard = !goesOn && !_writerDone && _wholeWrite is null && _whole is null;     // (a body that was posted whole is through with its content, or its one write is told below)
            if (status < 0 && _status == 0)
                _status = status;
            whole = _whole;
            _whole = null;
            wholeWrite = _wholeWrite;
            _wholeWrite = null;
        }
        if (whole is not null)
        {
            // A body posted whole: the library read it last before head() (HTTPASM_UPSTREAM_STREAM_LENT).
            engine.ReturnPiece(whole);
            _room.Release();
        }
        // A first write posted whole (LendWholeAsync) waits for exactly this: the library no longer reads its memory.
        wholeWrite?.TrySetResult(status);
        // (C2: Expect: 100-continue) An answer, or a failure, before the word: the content is never serialized.
        _mayWrite.TrySetResult(false);
        // (C5) A content that waits for something of its own - its source, a file, a message to come - hears nothing of the end until its next write: so its token says it. (On .NET's pool: what the program registered with that token may
        // take its time, and this is a worker's thread. What such a callback throws is nobody's to hear.)
        if (unheard)
            ThreadPool.UnsafeQueueUserWorkItem(static upload =>
            {
                try
                {
                    upload._stop.Cancel();
                }
                catch (AggregateException)
                {
                }
            }, this, preferLocal: false);
    }

    /// <summary>
    /// (C2: Expect: 100-continue) Posts the upload at once - its head goes alone, the library holding the body for the
    /// server's word (HTTPASM_REQUEST_EXPECT_CONTINUE) - and waits for that word: on_sent with no piece
    /// (<see cref="Continue"/>), or head() first (<see cref="End"/>). No lazy post here: the head must leave before
    /// the content is serialized, so even a small body streams.
    /// </summary>
    /// <param name="token">Cancels the wait (the request's token: its registration also ends the request in the
    /// worker).</param>
    /// <returns>True when the body may come; false when the request was answered or failed first, or ended before
    /// the post (a cancel), or the post was refused (the request failed with it).</returns>
    /// <exception cref="OperationCanceledException">The token was canceled while waiting.</exception>
    private async ValueTask<bool> MayWriteAsync(CancellationToken token)
    {
        lock (_gate)
        {
            if (_ended || _status < 0)
                return false;
            if (!_posted && PostUploadLocked() != 0)
                return false;
        }
        return await _mayWrite.Task.WaitAsync(token).ConfigureAwait(false);
    }

    /// <summary>(C2: Expect: 100-continue) on_sent with no piece, on the worker: the body may come now - the server's
    /// 100, or the window's end - and the writer serializes the content. Never throws.</summary>
    /// <param name="status">0, the library's only status for it (anything else keeps the content unserialized).</param>
    internal void Continue(int status) => _mayWrite.TrySetResult(status == 0);

    /// <summary>(The lazy post) Posts the request as an upload - it must stream (its first piece full, or a flush) -
    /// under the gate; a refusal, or a failure to post at all, ends the request here.</summary>
    /// <returns>0 posted, else the refusal (the request failed with it).</returns>
    private int PostUploadLocked()
    {
        _posted = true;
        int result;
        try
        {
            result = engine.PostUploadNow(owner, origin, declared, out _stream);
        }
        catch (Exception e)
        {
            // The head cannot be written, or there is no memory for it: the request's failure, as the post would have been.
            _ended = true;
            _status = Ecanceled;
            owner.Completion?.TrySetException(e);
            return Ecanceled;
        }
        if (result != 0)
        {
            _ended = true;
            _status = result;
            owner.Completion?.TrySetException(new HttpRequestException($"HttpAsm's client engine refused the request: {Errors.Describe(result)}."));
        }
        return result;
    }

    /// <summary>(The lazy post) At the content's end: a body never posted - it ended inside its first piece - goes as
    /// one post with that piece lent whole (or no body), held until head(). (C5) Not one that is to go in chunks. A refusal ends the request here.</summary>
    /// <returns>True when posted whole (or the request ended with the post's refusal); false when the upload streams:
    /// its last piece is the caller's to lend.</returns>
    /// <exception cref="OperationCanceledException">The request ended before (a cancel, a failure), by a cancel or its answer's end (<see cref="Over"/>).</exception>
    /// <exception cref="IOException">The request ended before (a cancel, a failure), by a failure.</exception>
    private unsafe bool PostWhole()
    {
        lock (_gate)
        {
            if (_posted)
            {
                if (_ended || _status < 0)
                    throw Over(_status < 0 ? _status : Ecanceled);
                return false;
            }
            if (chunked)
                return false;                                               // (its last piece posts it, as an upload)
            _posted = true;
            _whole = _current;
            _current = null;
            int result;
            try
            {
                result = engine.PostWholeNow(owner, origin, _whole is { } piece ? piece.Address : null, _whole?.Filled ?? 0);
            }
            catch (Exception e)
            {
                _ended = true;
                _status = Ecanceled;
                owner.Completion?.TrySetException(e);
                result = Ecanceled;
            }
            if (result != 0)
            {
                _ended = true;
                _status = result;
                owner.Completion?.TrySetException(new HttpRequestException($"HttpAsm's client engine refused the request: {Errors.Describe(result)}."));
                if (_whole is { } unread)
                {
                    _whole = null;
                    engine.ReturnPiece(unread);
                    _room.Release();
                }
            }
            return true;
        }
    }

    /// <summary>(The lazy post) The request's token, before anything was posted: no request is in a worker, so the
    /// upload ends here and the task is canceled. After the post the cancel is the library's (false).</summary>
    /// <param name="token">The request's token.</param>
    /// <returns>True when it ended the upload here.</returns>
    internal bool CancelUnposted(CancellationToken token)
    {
        lock (_gate)
        {
            if (_posted)
                return false;
            _posted = true;                                                 // never posted now
            _ended = true;
            _status = Ecanceled;
        }
        owner.Completion?.TrySetCanceled(token);
        return true;
    }

    /// <summary>(The lazy post) The content failed before anything was posted: the request ends here with its failure
    /// (SendUploadAsync reports the content's own). After the post it is the worker's to end (false).</summary>
    /// <param name="failure">The content's exception.</param>
    /// <returns>True when it ended the request here.</returns>
    private bool FailUnposted(Exception failure)
    {
        lock (_gate)
        {
            if (_posted)
                return false;
            _posted = true;
            _ended = true;
            _status = Ecanceled;
        }
        owner.Completion?.TrySetException(failure);
        return true;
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
/// (C2's uploads) One pooled piece of an upload: a pinned buffer - <see cref="UploadBody.PieceSize"/> octets, or
/// <see cref="UploadBody.FirstPieceSize"/> for a small one - (the pinned object heap: its address never moves, so it
/// is lent with no GCHandle) and its native httpasm_upstream_piece, which the library writes while the piece is lent.
/// The engine pools each size apart (<see cref="WorkersEngine.RentPiece"/>).
/// </summary>
/// <param name="size">The buffer's octets.</param>
/// <remarks>Footgun: the native part is freed by <see cref="Dispose"/> or the finalizer, never while lent - a lent piece is
/// referenced by its upload's list, the upload by its request's GC handle, so the collector cannot reach a lent one.</remarks>
internal sealed unsafe class UploadPiece(int size) : IDisposable
{
    /// <summary>The native piece the library is lent (48 octets of native memory), or 0 once freed.</summary>
    private nint _native = (nint)NativeMemory.AllocZeroed((nuint)sizeof(HttpAsmUploadPiece));

    /// <summary>The octets, pinned for the piece's life.</summary>
    internal byte[] Buffer { get; } = GC.AllocateUninitializedArray<byte>(size, pinned: true);

    /// <summary>(C5) The large pieces that this process has, in uploads' hands and kept for the next ones, whichever handler's.</summary>
    private static int s_large;

    /// <summary>(C5) Whether this one is among <see cref="s_large"/>.</summary>
    private bool _counted;

    /// <summary>
    /// (C5) How many large pieces a process has at the most: an eighth of the memory that the collector may use - three quarters of a container's, or all of a machine's -, and 256 MiB. An upload has four of them only while its server takes octets more slowly than the
    /// content writes them. Where more than some sixty such uploads go on at once, each has so small a share of the network that small pieces keep it busy.
    /// </summary>
    internal static readonly int LargeMost = (int)Math.Clamp(GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 8 / UploadBody.PieceSize, UploadBody.Window, 256);

    /// <summary>(C5) <see cref="s_large"/>, for tests.</summary>
    internal static int LargeNow => Volatile.Read(ref s_large);

    /// <summary>A small piece (<see cref="UploadBody.FirstPieceSize"/>): an upload's first, grown before it fills.</summary>
    internal bool Small => Buffer.Length < UploadBody.PieceSize;

    /// <summary>(C5) A new large piece, unless the process has <see cref="LargeMost"/> of them.</summary>
    /// <returns>It, or null.</returns>
    /// <exception cref="OutOfMemoryException">There is no memory for it.</exception>
    internal static UploadPiece? TryLarge()
    {
        if (Interlocked.Increment(ref s_large) <= LargeMost)
        {
            try
            {
                return new UploadPiece(UploadBody.PieceSize) { _counted = true };
            }
            catch
            {
                Interlocked.Decrement(ref s_large);                         // (what was made of it is no piece, and the finalizer finds it not counted)
                throw;
            }
        }
        Interlocked.Decrement(ref s_large);
        return null;
    }

    /// <summary>Octets written into <see cref="Buffer"/> so far.</summary>
    internal int Filled { get; set; }

    /// <summary>A direct lend's waiter (<see cref="UploadBody"/>'s LendDirectAsync): completed with the piece's status
    /// when it comes back, the writer's memory no longer read; null for a piece lent with its own buffer.</summary>
    internal TaskCompletionSource<int>? Direct { get; set; }

    /// <summary>The native piece (null once freed).</summary>
    internal HttpAsmUploadPiece* Native => (HttpAsmUploadPiece*)_native;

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

    /// <summary>Frees the native piece if it still is. (C4h) Whoever comes first: an engine that nobody disposed frees its kept pieces on the pool while the finalizer's thread may be at
    /// theirs, for the collector found them together.</summary>
    private void Free()
    {
        if (Interlocked.Exchange(ref _native, 0) is var native and not 0)
        {
            NativeMemory.Free((void*)native);
            if (_counted)
                Interlocked.Decrement(ref s_large);                         // (its octets go with the next collection)
        }
    }
}
