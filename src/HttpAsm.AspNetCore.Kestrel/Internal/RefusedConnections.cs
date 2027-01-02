using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Has the app's log say that a server sends clients away, because as many are connected as there may be (<c>Limits.MaxConcurrentConnections</c>): under Kestrel's name, as the event that it has for that and in its words, so an app's
/// filters and alerts go on working. Once a second at the most, with how many there were, where Kestrel has a line for each: whoever connects often enough would fill the log of a server that has too much to do as it is.
/// </summary>
/// <remarks>
/// <para>The workers count by themselves (<see cref="Native.ServerConnectionsRefused"/>), and their count is looked at here. To be told of each would be a call from a worker into .NET, which waits for as long as a garbage collection takes, and all of that
/// worker's clients with it.</para>
/// <para>Its life is the server's: <see cref="Begin"/> once that is made, <see cref="End"/> once it has stopped. Nothing is read behind that, for the server is freed next.</para>
/// <para>One look at a time: the next one is asked for as the last one ends. While a log stands still (a console that nobody reads), its line waits on one thread of the pool, where a timer that came back by itself would
/// put another beside it each second.</para>
/// </remarks>
/// <param name="name">Says the endpoint's name. Asked for with each line, for an endpoint that takes any port has its name only once it listens.</param>
/// <param name="logger">The app's log, under <see cref="Category"/>.</param>
internal sealed class RefusedConnections(Func<string> name, ILogger logger)
{
    /// <summary>The name under which Kestrel logs what becomes of connections.</summary>
    internal const string Category = "Microsoft.AspNetCore.Server.Kestrel.Connections";

    /// <summary>How long behind one look the next one comes, in milliseconds: so late a line may be, and no two of them are nearer to each other, but for the last one.</summary>
    private const int LookMs = 1000;

    /// <summary>Kestrel's event for a connection that came too late.</summary>
    private static readonly EventId s_rejected = new(24, "ConnectionRejected");

    /// <summary>Where the lines go. It never throws (<see cref="QuietLogger"/>): a timer runs this, and what that throws ends the process.</summary>
    private readonly QuietLogger _logger = new(logger);
    /// <summary>Held while somebody looks: a look that is under way when the server has stopped is waited for.</summary>
    private readonly Lock _looking = new();
    /// <summary>Brings the next look, and is set anew by each (null: not begun).</summary>
    private Timer? _timer;
    /// <summary>The library's server; 0: there is none yet, or none any more. Under <see cref="_looking"/>.</summary>
    private nint _server;
    /// <summary>How many clients the log has heard of. Under <see cref="_looking"/>.</summary>
    private ulong _said;

    /// <summary>Begins to look at a server's count.</summary>
    /// <param name="server">The library's server.</param>
    internal void Begin(nint server)
    {
        lock (_looking)
            _server = server;
        _timer = FlowlessTimer.Create(static state => ((RefusedConnections)state!).Look(isLast: false), this);
        _timer.Change(LookMs, Timeout.Infinite);
    }

    /// <summary>Says what is left to say, and looks no more: for a server that has stopped, and sends nobody away from here on. Once or several times.</summary>
    internal void End()
    {
        Look(isLast: true);
        _timer?.Dispose();
    }

    /// <summary>Writes a line where clients were sent away since the last one.</summary>
    /// <param name="isLast">Whether the server has stopped: nothing is read of it behind this. Otherwise the next look comes in <see cref="LookMs"/>.</param>
    private void Look(bool isLast)
    {
        lock (_looking)
        {
            if (_server == 0)
                return;                     // (a look that the timer had begun already as the last one came)
            ulong refused = Native.ServerConnectionsRefused(_server);
            if (refused != _said)
            {
                // (The number stands behind Kestrel's words, so that who searches the log for these finds them as they are.)
                _logger.LogWarning(s_rejected, "Connections to {Endpoint} rejected because the maximum number of concurrent connections has been reached: {Count}.", name(), refused - _said);
                _said = refused;
            }
            if (isLast)
                _server = 0;
            else
                _timer!.Change(LookMs, Timeout.Infinite);
        }
    }
}
