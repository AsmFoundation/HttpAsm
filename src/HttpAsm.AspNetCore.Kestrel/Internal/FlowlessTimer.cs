namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Makes the server's own timers, outside the flow of whoever starts it. A timer runs in the flow that it was made in: it would hold on to what is in that, the host's own activity say, for the server's life, and what it logs would
/// count as that activity's.
/// </summary>
internal static class FlowlessTimer
{
    /// <summary>Makes a timer, not started.</summary>
    /// <param name="callback">What it does, on a thread of .NET's pool. Footgun: what this throws ends the process.</param>
    /// <param name="state">What it does it to.</param>
    /// <returns>The timer: <see cref="Timer.Change(int, int)"/> starts it. Whoever lets go of it has to dispose it first, or it goes on until somebody collects it.</returns>
    internal static Timer Create(TimerCallback callback, object state)
    {
        bool flows = !ExecutionContext.IsFlowSuppressed();      // (suppressed twice is an error)
        if (flows)
            ExecutionContext.SuppressFlow();
        try
        {
            return new Timer(callback, state, Timeout.Infinite, Timeout.Infinite);
        }
        finally
        {
            if (flows)
                ExecutionContext.RestoreFlow();
        }
    }
}
