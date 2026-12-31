using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// The app's log as Kestrel's server behind this one has it. What that says of endpoints stands, in its own words and under its own name, so an app's filters and alerts go on working; but for two warnings that
/// would not be true: that an endpoint without HTTPS that asks for HTTP/1.1 and HTTP/2 answers HTTP/1.1 alone. This server answers HTTP/2 there as well.
/// </summary>
/// <param name="factory">The app's log.</param>
internal sealed class KestrelLog(ILoggerFactory factory) : ILoggerFactory
{
    /// <summary>The name under which Kestrel says those two.</summary>
    private const string General = "Microsoft.AspNetCore.Server.Kestrel";

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName)
    {
        ILogger logger = factory.CreateLogger(categoryName);
        return categoryName == General ? new Corrected(logger) : logger;
    }

    /// <inheritdoc/>
    public void AddProvider(ILoggerProvider provider) => factory.AddProvider(provider);

    /// <summary>Nothing: the log is the app's, which goes on using it.</summary>
    public void Dispose() { }

    /// <summary>Kestrel's general log, without what is not so here.</summary>
    /// <param name="logger">The app's logger of that name.</param>
    private sealed class Corrected(ILogger logger) : ILogger
    {
        /// <summary>The endpoint of which Kestrel said last that it goes without HTTP/2 (null: of none). What it says of HTTP/3 there comes right behind that.</summary>
        private object? _withHttp2;

        /// <inheritdoc/>
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => logger.BeginScope(state);

        /// <inheritdoc/>
        public bool IsEnabled(LogLevel logLevel) => logger.IsEnabled(logLevel);

        /// <summary>Passes on what Kestrel says, or what is so instead.</summary>
        /// <typeparam name="TState">What it is made of.</typeparam>
        /// <param name="logLevel">How grave it is.</param>
        /// <param name="eventId">Which of Kestrel's messages it is: the two are known by their names here.</param>
        /// <param name="state">What it is made of.</param>
        /// <param name="exception">What failed, or null.</param>
        /// <param name="formatter">Puts it in words.</param>
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            switch (eventId.Name)
            {
                case "Http2DisabledWithHttp1AndNoTls":
                    _withHttp2 = Endpoint();
                    return;
                case "Http3DisabledWithHttp1AndNoTls" when Endpoint() is { } endpoint && ReferenceEquals(endpoint, _withHttp2):
                    logger.Log(logLevel, eventId, "HTTP/3 is not enabled for {Endpoint}. HTTP/3 requires TLS. Connections to this endpoint will use HTTP/1.1 and HTTP/2.", endpoint);
                    return;
                default:
                    logger.Log(logLevel, eventId, state, exception, formatter);
                    return;
            }

            // The endpoint that a message is about.
            object? Endpoint() => (state as IReadOnlyList<KeyValuePair<string, object?>>)?.FirstOrDefault(static value => value.Key == "Endpoint").Value;
        }
    }
}
