namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) The timer by which an engine looks after what it keeps, and which keeps nothing itself: neither the engine, which its program may forget without disposing it, nor anything of the request that happens to make the engine. A timer is held by the
/// runtime for as long as it is set, with all that it was given.
/// </summary>
internal static class WeakTimer
{
    /// <summary>A timer, not set yet.</summary>
    /// <typeparam name="T">The owner's type.</typeparam>
    /// <param name="owner">Whom it is for. Once nobody else holds it, the timer does nothing any more, and ends with it.</param>
    /// <param name="look">What it does each time, on .NET's pool. Whatever this throws ends the process, for nobody is there to hear it.</param>
    /// <returns>The timer, for its owner to set and to dispose.</returns>
    internal static Timer Create<T>(T owner, Action<T> look)
        where T : class
    {
        // (the flow of a request, and every value that the program put into it, would be the timer's as well)
        if (ExecutionContext.IsFlowSuppressed())
            return Unset(owner, look);
        using (ExecutionContext.SuppressFlow())
            return Unset(owner, look);

        static Timer Unset(T owner, Action<T> look) => new(static state =>
        {
            var (weak, look) = ((WeakReference<T>, Action<T>))state!;
            if (weak.TryGetTarget(out var owner))
                look(owner);
        }, (new WeakReference<T>(owner), look), Timeout.Infinite, Timeout.Infinite);
    }
}
