using System.Diagnostics;
using System.Runtime.InteropServices;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (M5's client, C5) One body's decoder (httpasm_decoder_*) in the block of native memory it lives in: rented where the first coded octets came, given back at the content's end, and kept then for the next
/// answers - making a block, and touching its pages for the first time, costs more than decoding a small answer.
/// </summary>
/// <remarks>
/// <para>
/// Native memory, because the decoder holds addresses of its own tables and may never move. The same first size for every coding, so that any kept block serves any answer; gzip and deflate never need
/// more, while br and zstd ask for more as the content comes (<see cref="Decode"/> gives it), as much as their windows hold: 22 MiB and 9 MiB at the most.
/// </para>
/// <para>
/// Kept: one block a processor at the most, none larger than <see cref="MostKept"/>, and none that no answer needed between two full garbage collections (<see cref="Trim"/>).
/// </para>
/// <para>
/// Footgun: not thread-safe, and a decoder given back while a call of <see cref="Decode"/> runs would pull the memory away from under it, which ends the process. Its one user,
/// <see cref="DecompressedStream"/>, lets nobody but the read that holds it give it back. A decoder that nobody can reach any more frees its block in its finalizer.
/// </para>
/// </remarks>
internal sealed unsafe class ContentDecoder
{
    /// <summary>The largest block that is kept, in octets. A larger one goes back to the system with its answer, which costs that answer a page fault for every 4 KiB of it: little beside decoding as much
    /// content as made it grow.</summary>
    internal const int MostKept = 1024 * 1024;

    /// <summary>The octets a new block has: what the coding that begins with the most begins with (zstd's, 129,536). Asked of the library once, at the first coded answer.</summary>
    private static readonly nuint s_firstSize = FirstSize();

    /// <summary>The kept decoders, a place for each processor.</summary>
    private static readonly Place[] s_kept = new Place[Environment.ProcessorCount];

    /// <summary>The block; null once freed.</summary>
    private byte* _block;

    /// <summary>The block's octets.</summary>
    private nuint _size;

    /// <summary>Whether a full collection found the decoder kept: the next one that finds it so frees it.</summary>
    private bool _idle;

    /// <summary>One place of <see cref="s_kept"/>, on a cache line of its own: two processors that rent and give back at once would otherwise pull one line back and forth. (Explicit, for the runtime does as
    /// it likes with the size of a sequential structure that holds a reference.)</summary>
    [StructLayout(LayoutKind.Explicit, Size = 64)]
    private struct Place
    {
        /// <summary>The decoder kept here, or null.</summary>
        [FieldOffset(0)]
        internal ContentDecoder? Decoder;
    }

    /// <summary>Lets every full collection from here on look at the kept decoders (<see cref="FullCollection"/>).</summary>
    static ContentDecoder() => _ = new FullCollection();

    /// <summary>A decoder with a block of its own.</summary>
    /// <exception cref="OutOfMemoryException">The system has no memory for it.</exception>
    private ContentDecoder()
    {
        _block = (byte*)NativeMemory.Alloc(s_firstSize);
        _size = s_firstSize;
    }

    /// <summary>The octets of the largest first block among the codings.</summary>
    /// <returns>The octets.</returns>
    private static nuint FirstSize()
    {
        nuint most = 0;
        for (var coding = Native.CodingGzip; coding <= Native.CodingZstd; coding++)
            most = nuint.Max(most, Native.DecoderLeastRoom(coding));
        return most;
    }

    /// <summary>A decoder ready for one body: a kept one, else a new one. It is the caller's until <see cref="Return"/>.</summary>
    /// <param name="coding">The body's coding (<see cref="Native.CodingGzip"/> to <see cref="Native.CodingZstd"/>).</param>
    /// <returns>The decoder, at the body's beginning.</returns>
    /// <exception cref="OutOfMemoryException">None was kept, and the system has no memory for a new one.</exception>
    internal static ContentDecoder Rent(uint coding)
    {
        var decoder = Take() ?? new ContentDecoder();
        // A block that an earlier body grew is used whole: the next one like it asks for nothing.
        var refused = Native.DecoderInit(decoder._block, decoder._size, coding);
        Debug.Assert(refused == 0, "a known coding, and never less room than it begins with");
        return decoder;
    }

    /// <summary>Takes a kept decoder: this processor's, whose octets its cache may still hold, else another's.</summary>
    /// <returns>The decoder, or null when none is kept.</returns>
    private static ContentDecoder? Take()
    {
        var places = s_kept;
        var first = Thread.GetCurrentProcessorId() % places.Length;
        for (var i = 0; i < places.Length; i++)
        {
            ref var place = ref places[(first + i) % places.Length].Decoder;
            // Looked at before it is exchanged, for an exchange takes the line from whoever has it. Another thread may be quicker, and then the next place is asked.
            if (Volatile.Read(ref place) is not null && Interlocked.Exchange(ref place, null) is { } kept)
                return kept;
        }
        return null;
    }

    /// <summary>
    /// Decodes as far as the input and the room go. Where the decoder asks for a larger block it gets it here, so a caller never sees <see cref="Native.DecoderRoom"/>.
    /// </summary>
    /// <param name="input">What came of the body and was not used yet; may be empty after <see cref="Native.DecoderOutput"/>.</param>
    /// <param name="room">Where the content goes.</param>
    /// <param name="used">How many octets of <paramref name="input"/> the decoder took: they are not to be given again.</param>
    /// <param name="made">How many octets of content are in <paramref name="room"/>, with an error as well: every one that came before the fault.</param>
    /// <returns><see cref="Native.DecoderInput"/>, <see cref="Native.DecoderOutput"/>, <see cref="Native.DecoderDone"/>, or an error, negated.</returns>
    /// <exception cref="OutOfMemoryException">The system has no memory for the larger block. Footgun: the body cannot go on after it, for nobody knows then what this call had used and made; the decoder may
    /// still be given back.</exception>
    internal int Decode(ReadOnlySpan<byte> input, Span<byte> room, out int used, out int made)
    {
        fixed (byte* i = input)
        fixed (byte* o = room)
        {
            HttpAsmDecoderIo io;
            io.In = i;
            io.InLeft = (nuint)input.Length;
            io.Out = o;
            io.OutLeft = (nuint)room.Length;
            int answer;
            // What the decoder had not used when it asked is still in io, so the same call goes on in the new block.
            while ((answer = Native.DecoderDecode(_block, &io)) == Native.DecoderRoom)
                Grow();
            used = input.Length - (int)io.InLeft;
            made = room.Length - (int)io.OutLeft;
            // The block is this object's, and nothing below needs the object: without this its finalizer could free the block under the call.
            GC.KeepAlive(this);
            return answer;
        }
    }

    /// <summary>Carries the decoder into a block as large as it asks for, and frees the old one.</summary>
    /// <exception cref="OutOfMemoryException">The system has no memory for it; the decoder stays where it is.</exception>
    private void Grow()
    {
        var wanted = Native.DecoderWanted(_block);
        var larger = (byte*)NativeMemory.Alloc(wanted);
        var refused = Native.DecoderMove(larger, wanted, _block);
        Debug.Assert(refused == 0, "as much room as it asked for");
        var old = _block;
        _block = larger;
        _size = wanted;
        NativeMemory.Free(old);
    }

    /// <summary>Gives the decoder back, wherever its body stands: kept for another answer when there is a place for it and it is not too large, else freed. Footgun: nothing may use it after this, for the next
    /// answer has it already.</summary>
    internal void Return()
    {
        if (_size <= MostKept)
        {
            _idle = false;
            if (Keep())
                return;
        }
        Free();
    }

    /// <summary>Puts the decoder into a free place: this processor's, else another's.</summary>
    /// <returns>False when every place is taken: as many decoders are kept as there are processors to decode with.</returns>
    private bool Keep()
    {
        var places = s_kept;
        var first = Thread.GetCurrentProcessorId() % places.Length;
        for (var i = 0; i < places.Length; i++)
        {
            ref var place = ref places[(first + i) % places.Length].Decoder;
            if (Volatile.Read(ref place) is null && Interlocked.CompareExchange(ref place, this, null) is null)
                return true;
        }
        return false;
    }

    /// <summary>Frees the block; the finalizer has nothing left to do.</summary>
    private void Free()
    {
        NativeMemory.Free(_block);
        _block = null;
        GC.SuppressFinalize(this);
    }

    /// <summary>Frees the block of a decoder that nobody gave back: its answer was forgotten in the middle of its content.</summary>
    ~ContentDecoder() => NativeMemory.Free(_block);

    /// <summary>
    /// After a full garbage collection: frees the kept decoders that were kept already at the one before and that no answer needed since. So a process that goes on decoding gives nothing up, and one that
    /// decoded once does not hold the memory for good - as .NET's own array pool does it.
    /// </summary>
    internal static void Trim()
    {
        foreach (ref var entry in s_kept.AsSpan())
        {
            // Taken out while it is looked at: an answer that wants one meanwhile finds another, or makes one.
            if (Interlocked.Exchange(ref entry.Decoder, null) is not { } kept)
                continue;
            if (kept._idle)
            {
                kept.Free();
                continue;
            }
            kept._idle = true;
            if (Interlocked.CompareExchange(ref entry.Decoder, kept, null) is not null)
                kept.Free();
        }
    }

    /// <summary>How many decoders are kept and how many octets they hold, for the tests.</summary>
    /// <returns>Both, true of the moment only.</returns>
    internal static (int Count, long Octets) Kept()
    {
        var (count, octets) = (0, 0L);
        foreach (ref var entry in s_kept.AsSpan())
        {
            if (Volatile.Read(ref entry.Decoder) is not { } kept)
                continue;
            count++;
            octets += (long)kept._size;
        }
        return (count, octets);
    }

    /// <summary>
    /// Calls <see cref="Trim"/> after every full collection: nobody holds the one object of this class, so each collection of its generation finds it and runs its finalizer, which registers it again, and it is
    /// in the oldest generation from its second collection on. .NET's own way (its Gen2GcCallback), which is not public.
    /// </summary>
    private sealed class FullCollection
    {
        /// <summary>A collection ran.</summary>
        ~FullCollection()
        {
            Trim();
            GC.ReRegisterForFinalize(this);
        }
    }
}
