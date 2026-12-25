namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (M5's client, C5) Who is at a request's content: the streams that a content writes itself into (<see cref="UploadBody"/>, <see cref="RequestBody"/>) take one writer at a time, as every stream does, and this is what holds them to it. A second write
/// beside one that goes on is refused by name (<see cref="InvalidOperationException"/>); a flush beside a write - a timer's, that sends what a content wrote so far - is left to the writer, who does it as it leaves; and the content's end
/// waits for a write that nobody waited for.
/// </summary>
/// <remarks>
/// <para>
/// Why it is not the program's business alone: what these streams fill is pooled memory, and the workers' is lent to native code. Until 2026-12-25 two writes at once could lend one piece twice, or fill one that was lent already: a double free ended the
/// process, or another request sent octets that were not its own. A program's mistake may cost it its own request, never somebody else's.
/// </para>
/// <para>
/// Footgun: a mutable struct, to be a field that is not readonly, and never copied. It costs a write two interlocked operations on a line that nobody else has.
/// </para>
/// </remarks>
internal struct OneWriter
{
    /// <summary>Nobody is there.</summary>
    private const int Free = 0;

    /// <summary>A write goes on.</summary>
    private const int Writing = 1;

    /// <summary>A write goes on, and somebody asked for a flush meanwhile: the writer owes it (<see cref="LeaveWrite"/>).</summary>
    private const int WritingFlushOwed = 2;

    /// <summary>A flush goes on: it waits for nothing, so whoever comes meanwhile waits for it awake.</summary>
    private const int Flushing = 3;

    /// <summary>The content ended (<see cref="TryEnd"/>): nobody comes in any more.</summary>
    private const int Ended = 4;

    /// <summary>One of the states above.</summary>
    private int _state;

    /// <summary>The content said that it wrote everything, or failed: no new write is let in, so the end needs to wait for one at the most.</summary>
    private volatile bool _closing;

    /// <summary>A write begins.</summary>
    /// <exception cref="ObjectDisposedException">The content has ended: whatever writes now is a task of its own that nobody waited for. The exception is that of .NET's streams, which such a task may count on to end it.</exception>
    /// <exception cref="InvalidOperationException">Another write goes on: a stream takes one at a time.</exception>
    internal void EnterWrite()
    {
        for (var spin = new SpinWait(); ; spin.SpinOnce())
        {
            if (_closing)
                throw new ObjectDisposedException(null, "The request's content has ended: it completed its serialization, or failed, and what is written after that goes nowhere.");
            switch (Interlocked.CompareExchange(ref _state, Writing, Free))
            {
                case Free:
                    return;
                case Writing or WritingFlushOwed:
                    throw new InvalidOperationException("Another write to the request's content goes on still: a stream takes one writer at a time, so wait for each write before the next.");
            }
            // (a flush, which is over in a moment; or the end, and then _closing says so)
        }
    }

    /// <summary>A write ends, or the flush that its writer owed is done: called again after it, until nothing is owed.</summary>
    /// <returns>True where somebody asked for a flush meanwhile: the caller is still in, flushes, and calls this again.</returns>
    internal bool LeaveWrite()
    {
        if (Interlocked.CompareExchange(ref _state, Free, Writing) == Writing)
            return false;
        Volatile.Write(ref _state, Writing);                                // (WritingFlushOwed: nobody else changes that)
        return true;
    }

    /// <summary>A flush begins, unless somebody else sees to it: the writer who is in, or a flush that goes on already - what was written before this call, was written before that one came in.</summary>
    /// <returns>True where the caller flushes, and then leaves (<see cref="LeaveFlush"/>); false where there is nothing for it to do, behind the content's end too, as with .NET's streams.</returns>
    internal bool TryEnterFlush()
    {
        while (true)
        {
            switch (Interlocked.CompareExchange(ref _state, Flushing, Free))
            {
                case Free:
                    return true;
                case Writing:
                    if (Interlocked.CompareExchange(ref _state, WritingFlushOwed, Writing) == Writing)
                        return false;
                    break;                                                  // (the writer left between the two looks: again)
                default:
                    return false;
            }
        }
    }

    /// <summary>A flush ends.</summary>
    internal void LeaveFlush() => Volatile.Write(ref _state, Free);         // (nobody changes Flushing but whoever set it)

    /// <summary>No new write is let in from here on. The one that goes on may finish.</summary>
    internal void Close() => _closing = true;

    /// <summary>The content's end takes the stream for good, once nobody is in: what the last writer left is the caller's then, and nobody else's any more.</summary>
    /// <returns>False while a write or a flush goes on: ask again.</returns>
    internal bool TryEnd() => Interlocked.CompareExchange(ref _state, Ended, Free) is Free or Ended;
}
