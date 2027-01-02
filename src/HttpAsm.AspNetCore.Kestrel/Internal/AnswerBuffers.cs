using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HttpAsm.AspNetCore.Kestrel.Interop;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Memory that an answer of <see cref="AnswerBuffers.Least"/> octets and more is written into, and that the library sends it from. It lies still for as long as it is there, in the heap whose
/// objects the collector never moves: so no handle has to hold it down for each answer, and no collection has to walk around it.
/// </summary>
internal sealed unsafe class AnswerBuffer
{
    /// <summary>The octets behind a body's room: the number that the library makes 1 once it is done with the body (<see cref="Over"/>), and four that keep the rooms' ends even.</summary>
    internal const int Behind = 8;

    /// <summary>The array. Footgun: its last <see cref="Behind"/> octets are not the body's; what an app is given ends at <see cref="Room"/>.</summary>
    internal readonly byte[] Octets;

    /// <summary>Its first octet, as the library takes it.</summary>
    internal readonly byte* First;

    /// <summary>How many octets a body may have in it.</summary>
    internal readonly int Room;

    /// <summary>Which of the pool's sizes it has (<see cref="AnswerBuffers.Sizes"/>), or that many where it is larger than any: such a one is used once.</summary>
    internal readonly int Size;

    /// <summary>Whether somebody else may have it behind the answer that is in it now. False: the app has memory in it that it never counted and may still write to, so nobody gets it again but the
    /// collector.</summary>
    internal bool Again;

    /// <summary>The next one in the same list.</summary>
    internal AnswerBuffer? Next;

    /// <summary>A new one, with whatever was in that memory before.</summary>
    /// <param name="octets">The array's length, a multiple of eight.</param>
    /// <param name="size">Its size among the pool's.</param>
    /// <exception cref="OutOfMemoryException">There is no memory for it.</exception>
    internal AnswerBuffer(int octets, int size)
    {
        Octets = GC.AllocateUninitializedArray<byte>(octets, pinned: true);
        First = (byte*)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(Octets));
        Room = octets - Behind;
        Size = size;
    }

    /// <summary>The number that says whether the library is done with the body: 0 from before it is lent until then, and 1 from then on, written on a worker's thread.</summary>
    internal uint* Over => (uint*)(First + Room);

    /// <summary>Makes it ready to be lent as a part of an answer: nobody is done with it, and whoever needs one has it behind that.</summary>
    /// <returns>Where the library is to say that it is done (<see cref="Over"/>). Footgun: whoever lends it says so to its pool where the library is not done at once (<see cref="AnswerBuffers.IsOut"/>).</returns>
    internal uint* Lend()
    {
        *Over = 0;                              // (nobody else writes it: the library's store for the loan before is over since the buffer was found so)
        Again = true;
        return Over;
    }

    /// <summary>Whether the library is done with what was lent to it, as it is at once with all that it has copied.</summary>
    internal bool IsOver => Volatile.Read(ref *Over) != 0;
}

/// <summary>
/// A lane's memory for larger answers. The library sends each from where the app wrote it (httpasm_exchange_respond_borrowed), and the memory is nobody else's until it says that nothing reads it any
/// more; then it is the next answer's.
/// </summary>
/// <remarks>
/// <para>What that saves: a copied body is copied once more inside the library on the worker, and twice where another thread than the worker answers, as a ring's taker does, with a block of the
/// allocator's for it. What a loan costs does not grow with the answer.</para>
/// <para>A pool of its own, for the shared one has thirty-two arrays of a size for each processor, and an HTTP/2 connection alone may have more answers under way than that: each one more was made
/// anew and collected, which cost more than the copy (2026-12-30: an answer of 4 KiB in JSON 1.19 times what it had).</para>
/// <para>The library says that it is done with a number that becomes 1, and wakes nobody: a worker never calls .NET, for which all its connections would wait. So somebody has to look. Who asks for memory
/// looks at the buffers that have been out longest until one is over and the next is not (<see cref="Few"/>), so that a busy server's go round by themselves, and a timer looks at all of them once a
/// second (<see cref="Dispatcher.LookLater"/>), or the last ones would stay out until the next large answer.</para>
/// <para>Footgun: a client that reads slowly keeps its answer's memory for as long as it reads, and that has up to twice the octets that were written. (A copy had just those.)</para>
/// </remarks>
/// <param name="dispatcher">Whose timer looks after them.</param>
internal sealed class AnswerBuffers(Dispatcher dispatcher)
{
    /// <summary>The shortest body that is lent. Whether a copy would do better the library decides by itself, for it knows where the copy goes (HA_LOAN_LEAST_FAR): it lends none that is shorter.</summary>
    internal const int Least = 1024;

    /// <summary>The shortest part of an answer that is lent. The library copies all that are shorter.</summary>
    internal const int LeastPart = 4096;

    /// <summary>How many sizes there are, each twice the one before, from <see cref="Smallest"/> to a gibibyte. What does not fit into the last is made to measure, and used once.</summary>
    internal const int Sizes = 19;

    /// <summary>The first size, a page: smaller ones would save nothing, for there are a few tens of them at the most.</summary>
    private const int Smallest = 4096;

    /// <summary>At how many of those that are out one looks at the most that asks for memory. Each answer adds one, so of the four one is over in the long run: beside every three that slow clients
    /// still read, one waits here that is done with.</summary>
    internal const int Few = 4;

    /// <summary>What lies here unused for so many of the timer's looks goes back to the collector: long enough for a load that comes in waves, and a server that has nothing to do holds nothing.</summary>
    internal const int Patience = 10;

    /// <summary>The longest answer that <see cref="Usual"/> tells of: memory for it is taken for one that turns out short as well.</summary>
    private const int UsualMost = 65536 - AnswerBuffer.Behind;

    /// <summary>Held over the lists. The lane's own thread takes it as a rule, and beside that requests that ended on another one, and the timer.</summary>
    private readonly Lock _lock = new();

    /// <summary>The buffers that nobody has, by their size, the one that came back last first: it is in the processor's caches, if any is.</summary>
    private readonly AnswerBuffer?[] _free = new AnswerBuffer?[Sizes];

    /// <summary>How many there are of each.</summary>
    private readonly int[] _count = new int[Sizes];

    /// <summary>The fewest that there were of each since they were last thinned out: so many nobody has needed since.</summary>
    private readonly int[] _fewest = new int[Sizes];

    /// <summary>The buffers that are out, the one that was looked at longest ago first.</summary>
    private AnswerBuffer? _first;

    /// <summary>The last of them.</summary>
    private AnswerBuffer? _last;

    /// <summary>How many are out.</summary>
    private int _out;

    /// <summary>The timer's looks since the free ones were last thinned out.</summary>
    private int _looks;

    /// <summary>How long this lane's last answer was, or 0 where that was shorter than <see cref="Least"/>: what the next one is likely to need, so that it is written where the library can send it from,
    /// and its memory does not have to grow through every size on the way. Read and written without the lock: a guess that is off costs a copy, or memory that is larger than it need be.</summary>
    internal int Usual { get; private set; }

    /// <summary>Says how long an answer was (<see cref="Usual"/>).</summary>
    /// <param name="length">The octets of its content.</param>
    internal void WasOf(int length)
    {
        int usual = length < Least ? 0 : Math.Min(length, UsualMost);
        if (usual != Usual)                     // (several threads read it: where every answer is as long as the last, nobody takes the line from them)
            Usual = usual;
    }

    /// <summary>How many buffers are out, those among them that the library is done with and that nobody has looked at since. For tests.</summary>
    internal int Out
    {
        get
        {
            lock (_lock)
                return _out;
        }
    }

    /// <summary>Memory for a body.</summary>
    /// <param name="octets">How many octets it has to have room for.</param>
    /// <returns>The buffer, the caller's until <see cref="Return"/>, or until <see cref="Respond"/> has taken it. Footgun: other answers' octets are in it.</returns>
    /// <exception cref="OverflowException">No array is so long.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for a new one.</exception>
    internal AnswerBuffer Rent(int octets)
    {
        int size = SizeOf(octets);
        lock (_lock)
        {
            LookAt(Few, all: false);            // (first: what has just come back is taken next)
            if (size < Sizes && _free[size] is { } buffer)
            {
                _free[size] = buffer.Next;
                buffer.Next = null;
                _count[size]--;
                _fewest[size] = Math.Min(_fewest[size], _count[size]);
                return buffer;
            }
        }
        // (Outside of the lock: a new one may take a collection.)
        return new AnswerBuffer(size < Sizes ? Smallest << size : checked(octets + AnswerBuffer.Behind + 7) & ~7, size);
    }

    /// <summary>Which size a body needs.</summary>
    /// <param name="octets">Its length.</param>
    /// <returns>The smallest that has room for it, or <see cref="Sizes"/>: none has.</returns>
    internal static int SizeOf(int octets) =>
        Math.Clamp(BitOperations.Log2((uint)octets + AnswerBuffer.Behind - 1) + 1 - BitOperations.Log2(Smallest), 0, Sizes);

    /// <summary>Takes a buffer back that nothing was lent of.</summary>
    /// <param name="buffer">The buffer, which nobody may write to any more.</param>
    internal void Return(AnswerBuffer buffer)
    {
        lock (_lock)
            Keep(buffer);
        dispatcher.LookLater();                 // (whoever looks thins out what lies here for nothing)
    }

    /// <summary>Answers an exchange with the first octets of a buffer, which the library sends from where they lie, or copies, whichever is cheaper.</summary>
    /// <param name="exchange">The exchange; answered, and no more to be named, where this returns 0.</param>
    /// <param name="status">The answer's status.</param>
    /// <param name="fields">Its fields, copied before this returns.</param>
    /// <param name="count">How many.</param>
    /// <param name="buffer">The buffer. Footgun: where this returns 0 and <paramref name="kept"/> is false it is not the caller's any more, whatever it is to the app.</param>
    /// <param name="length">How many of its octets are the answer's content.</param>
    /// <param name="again">Whether somebody else may have it behind that (<see cref="AnswerBuffer.Again"/>).</param>
    /// <param name="kept">Whether the buffer is the caller's still: the library is done with it already, as it is with every body that it has copied, or nothing was sent.</param>
    /// <returns>As <see cref="Native.ExchangeRespond"/>: 0, or why nothing was sent.</returns>
    internal unsafe int Respond(nint exchange, ushort status, HttpAsmField* fields, uint count, AnswerBuffer buffer, int length, bool again, out bool kept)
    {
        *buffer.Over = 0;                       // (nobody else writes it: the library's store for the answer before is over since the buffer was found so)
        buffer.Again = again;
        int rc = Native.ExchangeRespondBorrowed(exchange, status, fields, count, buffer.First, (nuint)length, 0, buffer.Over);
        kept = rc != 0 || Volatile.Read(ref *buffer.Over) != 0;
        if (!kept)
            IsOut(buffer);
        return rc;
    }

    /// <summary>Keeps a buffer from the collector, for the library, which reads it until it says otherwise (<see cref="AnswerBuffer.Over"/>), and finds out when that is.</summary>
    /// <param name="buffer">The buffer, lent. Footgun: it is not the caller's any more.</param>
    internal void IsOut(AnswerBuffer buffer)
    {
        lock (_lock)
        {
            PutLast(buffer);
            _out++;
        }
        dispatcher.LookLater();
    }

    /// <summary>The timer's look: at every buffer that is out, and now and then at how many lie here that nobody needs.</summary>
    /// <returns>Whether any is out still, or lies here.</returns>
    internal bool Look()
    {
        lock (_lock)
        {
            LookAt(int.MaxValue, all: true);
            bool thins = ++_looks >= Patience, any = _first is not null;
            if (thins)
                _looks = 0;
            for (int size = 0; size < Sizes; size++)
            {
                if (thins)
                {
                    Thin(size);
                    _fewest[size] = _count[size];
                }
                any |= _count[size] != 0;
            }
            return any;
        }
    }

    /// <summary>Drops as many free buffers of one size as nobody has needed since the last time, those that came back longest ago. For who holds <see cref="_lock"/>.</summary>
    /// <param name="size">The size.</param>
    private void Thin(int size)
    {
        _count[size] -= _fewest[size];
        if (_count[size] == 0)
        {
            _free[size] = null;
            return;
        }
        AnswerBuffer last = _free[size]!;
        for (int kept = 1; kept < _count[size]; kept++)
            last = last.Next!;
        last.Next = null;
    }

    /// <summary>Looks at buffers that are out, those first that nobody has looked at for longest, and takes those back that the library is done with. For who holds <see cref="_lock"/>.</summary>
    /// <param name="most">At how many.</param>
    /// <param name="all">Whether to look at so many whatever they say. Else the first that is still read behind one that is over ends it: they were lent in this order, so those behind it are read too as
    /// a rule, and each look costs a cache line that the worker has written.</param>
    private unsafe void LookAt(int most, bool all)
    {
        bool found = false;
        for (int left = Math.Min(most, _out); left > 0; left--)
        {
            AnswerBuffer buffer = _first!;
            bool over = Volatile.Read(ref *buffer.Over) != 0;
            if (!over && found && !all)
                return;                         // (it stays the first: the next who asks finds it over, most likely)
            _first = buffer.Next;
            if (_first is null)
                _last = null;
            buffer.Next = null;
            if (!over)
            {
                PutLast(buffer);                // (a slow client's: the others are looked at before it is again)
                continue;
            }
            found = true;
            _out--;
            if (buffer.Again)
                Keep(buffer);
        }
    }

    /// <summary>Puts a buffer behind all that are out. For who holds <see cref="_lock"/>.</summary>
    /// <param name="buffer">The buffer, in no list.</param>
    private void PutLast(AnswerBuffer buffer)
    {
        if (_last is null)
            _first = buffer;
        else
            _last.Next = buffer;
        _last = buffer;
    }

    /// <summary>Keeps a buffer for the next answer, unless it was made to measure. For who holds <see cref="_lock"/>.</summary>
    /// <param name="buffer">The buffer, in no list.</param>
    private void Keep(AnswerBuffer buffer)
    {
        if (buffer.Size == Sizes)
            return;
        buffer.Next = _free[buffer.Size];
        _free[buffer.Size] = buffer;
        _count[buffer.Size]++;
    }
}
