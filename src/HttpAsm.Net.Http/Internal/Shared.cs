namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) Something that several hold at the same time, and that ends when the last of them lets go: once, and never before. What a handler has in native memory is freed by nobody else, so whatever is under way keeps what it runs on, whoever
/// disposes what meanwhile.
/// </summary>
/// <remarks>
/// Whoever makes one holds it. No lock: to take hold and to let go are an interlocked operation each, on a line that all its holders write. Footgun: a hold that nobody lets go of keeps it for good, and one that is let go of twice ends it
/// under whoever is still at work.
/// </remarks>
internal abstract class Shared
{
    /// <summary>Where the count stands once it has ended: whoever comes and goes after that leaves it far below 0.</summary>
    private const int Over = int.MinValue / 2;

    /// <summary>How many hold it.</summary>
    private int _holders = 1;

    /// <summary>How many hold it just now, the one who asks among them: it may be another number by the time it is read, so nothing may be ended by it.</summary>
    internal int Holders => Volatile.Read(ref _holders);

    /// <summary>One holder more, who lets go of it by <see cref="LetGo"/>.</summary>
    /// <returns>False: it has ended, or ends just now, and the one who asked does not hold it.</returns>
    internal bool TryHold()
    {
        if (Interlocked.Increment(ref _holders) > 1)
            return true;
        // Nobody held it any more. Whoever was the last may have found this one's count in its way: then this one ends it.
        LetGo();
        return false;
    }

    /// <summary>One holder less. The last one ends it, here and now, on whatever thread that is.</summary>
    internal void LetGo()
    {
        if (Interlocked.Decrement(ref _holders) == 0 && Interlocked.CompareExchange(ref _holders, Over, 0) == 0)
            End();
    }

    /// <summary>Lets go of it where that ends it, and only there.</summary>
    /// <returns>False: others hold it, and so does the one who asked, as before.</returns>
    protected bool TryEnd()
    {
        if (Interlocked.CompareExchange(ref _holders, Over, 1) != 1)
            return false;
        End();
        return true;
    }

    /// <summary>Says that nobody holds it, whatever the count is, and that nobody will: for one that the garbage collector found, whose holders went without a word. It is not ended by this.</summary>
    protected void Forsaken() => Volatile.Write(ref _holders, Over);

    /// <summary>What there is to do at the end: called once, by the last holder. It may be a worker's thread that this runs on, which nothing here may wait for.</summary>
    protected abstract void End();
}
