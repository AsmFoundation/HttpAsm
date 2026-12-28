using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// A logger that never throws, whatever the app's own does: the framework's passes on what a provider fails with, a full disk's say.
/// </summary>
/// <remarks>
/// The server logs where a request ends, on a worker, on a ring's taker or on .NET's thread pool, and nobody there catches what a log
/// throws: the process would end, and every client's request with it, because one app's failure could not be written down. (Until
/// 2026-12-28 it did. Kestrel lets go of that connection.) What fails here is lost without a word, for the log is where it would be said.
/// </remarks>
/// <param name="inner">The logger that writes.</param>
internal sealed class QuietLogger(ILogger inner) : ILogger
{
    /// <summary>Writes an entry, or does not.</summary>
    /// <typeparam name="TState">What the entry is made of.</typeparam>
    /// <param name="logLevel">Its level.</param>
    /// <param name="eventId">Its id.</param>
    /// <param name="state">What it is made of.</param>
    /// <param name="exception">The exception it is about, or null.</param>
    /// <param name="formatter">Makes its text.</param>
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        try
        {
            inner.Log(logLevel, eventId, state, exception, formatter);
        }
        catch (Exception)
        {
            // (Lost: see the class.)
        }
    }

    /// <summary>Whether entries of a level are written.</summary>
    /// <param name="logLevel">The level.</param>
    /// <returns>What the logger says; false where it fails.</returns>
    public bool IsEnabled(LogLevel logLevel)
    {
        try
        {
            return inner.IsEnabled(logLevel);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Begins a scope. The server begins none by itself.</summary>
    /// <typeparam name="TState">What the scope is made of.</typeparam>
    /// <param name="state">What the scope is made of.</param>
    /// <returns>Its end, or null.</returns>
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => inner.BeginScope(state);
}
