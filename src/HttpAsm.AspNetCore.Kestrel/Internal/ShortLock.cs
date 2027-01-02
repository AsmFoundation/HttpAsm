using System.Runtime.CompilerServices;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// A lock that is nearly always free, and held for a moment. To take it is one atomic operation, and to let go of it is none: everything that an app does to its answer takes it, five times in a request whose answer is a word. .NET's own <see cref="Lock"/> has an atomic operation each way, and asks the runtime which thread it is on.
/// </summary>
/// <remarks>
/// <para>Who finds it taken turns round for a moment, and then sleeps for up to a millisecond at a time, for nobody is told as it is free. So it is no lock to hold over anything that waits.</para>
/// <para>Footgun: the thread that has it must not take it again. It would wait for itself, for good. So nothing may run under it that is not this server's own: no callback of the app's, and no log of its either.</para>
/// </remarks>
internal sealed class ShortLock
{
    /// <summary>1 while somebody has it.</summary>
    private int _isHeld;

    /// <summary>Takes the lock, once it is free.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void Take()
    {
        if (Interlocked.Exchange(ref _isHeld, 1) != 0)
            Wait();
    }

    /// <summary>The same where somebody has it.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Wait()
    {
        var spin = new SpinWait();
        do
            spin.SpinOnce();
        while (Volatile.Read(ref _isHeld) != 0 || Interlocked.Exchange(ref _isHeld, 1) != 0);
    }

    /// <summary>Lets go of it. For who has taken it: nobody looks whether that is so.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void LetGo() => Volatile.Write(ref _isHeld, 0);
}
