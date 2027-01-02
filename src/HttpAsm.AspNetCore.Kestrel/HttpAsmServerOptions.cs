using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace HttpAsm.AspNetCore.Kestrel;

/// <summary>
/// The settings of <see cref="HttpAsmServer"/>: Kestrel's, for this is Kestrel's own class, and HttpAsm's beside them. What an app says in <c>ConfigureKestrel</c>, and in the "Kestrel" section
/// of its configuration, stands here as well, so one that moves over from Kestrel keeps its lines. Not sealed, as the owner asked.
/// </summary>
/// <remarks>
/// <para>An app's callbacks run in this order: those for Kestrel (<c>ConfigureKestrel</c>, <c>Configure&lt;KestrelServerOptions&gt;</c>), then those of <c>UseHttpAsm</c>, each group as it was
/// registered. <c>IOptions&lt;KestrelServerOptions&gt;</c> gives the same object.</para>
/// <para>What the server cannot do yet of Kestrel's settings it refuses by name as it starts, and never leaves out without a word: a limit that does not count, or an HTTPS endpoint that is none, is
/// worse than a server that does not start. (Until 2026-12-31 it read none of Kestrel's settings. An HTTPS endpoint in appsettings.json was then served in the clear, on another port.)</para>
/// <para>Footgun: everything here is read as the server starts, but for <see cref="KestrelServerOptions.AllowSynchronousIO"/>, which each request reads.</para>
/// </remarks>
public class HttpAsmServerOptions : KestrelServerOptions
{
    /// <summary>Kestrel's defaults, and HttpAsm's. Made by .NET for the server as the first asks for it; one that an app makes by hand reaches no server.</summary>
    public HttpAsmServerOptions() => Watch = new EndpointWatch(this);

    /// <summary>
    /// Where the app's code runs for each request; <see cref="HttpAsmExecutionModel.SinglethreadDecoupled"/>
    /// by default, which never runs app code on an assembly worker.
    /// </summary>
    public HttpAsmExecutionModel ExecutionModel { get; set; } = HttpAsmExecutionModel.SinglethreadDecoupled;

    /// <summary>
    /// How many assembly workers serve the connections of each endpoint: 0 (the default) means one per CPU the process
    /// may run on, as Kestrel's socket transport sizes its I/O queues. Footgun: Kestrel's endpoints share their queues, and
    /// these do not share their workers yet: an app with many endpoints sets a number.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value set is negative.</exception>
    public int Workers
    {
        get;
        set
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            field = value;
        }
    }

    /// <summary>How the server refuses work it cannot take (the owner's picks of 2026-12-05).</summary>
    public HttpAsmAdmissionOptions Admission { get; } = new();

    /// <summary>
    /// <see cref="HttpAsmExecutionModel.SinglethreadDecoupled"/>: run every request on .NET's thread
    /// pool, as Kestrel does, instead of on its worker's taker thread (false, the default). For apps
    /// that block before their first <c>await</c>: a blocked request then holds one pool thread, and
    /// the pool grows, instead of holding its worker's taker. It costs CPU: P0 measured 2.57x
    /// Kestrel's CPU per request on HTTP/1.1 against the taker's 3.07x (one core). Routes will choose
    /// it one by one once the route registry comes (P1); Inlined ignores it.
    /// </summary>
    public bool OffloadToThreadPool { get; set; }

    /// <summary>
    /// <see cref="HttpAsmExecutionModel.SinglethreadDecoupled"/>: each worker's ring, in requests -
    /// how many a worker holds for its taker before it refuses the next itself, with
    /// <see cref="HttpAsmAdmissionOptions.RejectionStatusCode"/> and
    /// <see cref="HttpAsmAdmissionOptions.RetryAfter"/> over HTTP/1.1 and REFUSED_STREAM over HTTP/2,
    /// before .NET sees it. A power of two from 16 to 65536; 4096 by default (32 KiB a worker).
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value set is not a power of two from 16 to 65536.</exception>
    public int RingSlots
    {
        get => _ringSlots;
        set
        {
            // The library indexes a slot by masking the position (no division per request), so the
            // ring must be a power of two; it refuses anything else at start, where the cause would
            // be further from the setting than here.
            if (value < 16 || value > 65536 || (value & (value - 1)) != 0)
                throw new ArgumentOutOfRangeException(nameof(value), value, "RingSlots must be a power of two from 16 to 65536.");
            _ringSlots = value;
        }
    }

    /// <summary>The value behind <see cref="RingSlots"/>.</summary>
    private int _ringSlots = 4096;

    /// <summary>What sees the endpoints that the app gives these options, whichever way it does.</summary>
    internal EndpointWatch Watch { get; }

    /// <summary>Whether what an app flushes leaves 10 to 20 milliseconds later where the app goes on without waiting for anything (<see cref="Internal.Caretaker"/>). Off for a test that holds in how many pieces an answer comes: on a busy machine the app's thread may rest for longer than that in
    /// the middle of it, and then there is a piece more.</summary>
    internal bool LooksAfterApps { get; set; } = true;

    /// <summary>
    /// Kestrel's ConfigureEndpointDefaults: a callback over each endpoint that is made from here on, before the endpoint's own. The last one counts, in the place of any before it.
    /// </summary>
    /// <remarks>Its own here, for the place that Kestrel keeps for such a callback is the server's: that is how it sees the endpoints. Called on this object as a <see cref="KestrelServerOptions"/>, as
    /// <c>ConfigureKestrel</c> has it, Kestrel's runs instead, and the server finds out behind that callback of the app's. Footgun: endpoints that the very same callback adds behind such a call
    /// the server cannot see, and it does not start: hand that callback to <c>UseHttpAsm</c>, where the same lines work.</remarks>
    /// <param name="configureOptions">Changes an endpoint's settings, its protocols say.</param>
    /// <exception cref="ArgumentNullException"><paramref name="configureOptions"/> is null.</exception>
    public new void ConfigureEndpointDefaults(Action<ListenOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(configureOptions);
        Watch.Defaults = configureOptions;
    }

    /// <summary>
    /// Kestrel's ConfigureHttpsDefaults: a callback over the HTTPS settings of each endpoint that is made from here on, before the endpoint's own (<c>UseHttps(https => ...)</c>, the configuration's certificate). The last
    /// one counts, in the place of any before it.
    /// </summary>
    /// <remarks>Its own here for the reason that <see cref="ConfigureEndpointDefaults"/> has. Called on this object as a <see cref="KestrelServerOptions"/> Kestrel's runs instead, and the server finds out before the next
    /// endpoint uses HTTPS, within the same callback of the app's too. Footgun: on Kestrel as here, settings that an app makes itself and hands to <c>UseHttps(HttpsConnectionAdapterOptions)</c> see no defaults.</remarks>
    /// <param name="configureOptions">Changes the settings, its certificate say.</param>
    /// <exception cref="ArgumentNullException"><paramref name="configureOptions"/> is null.</exception>
    public new void ConfigureHttpsDefaults(Action<HttpsConnectionAdapterOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(configureOptions);
        Watch.Https.Defaults = configureOptions;
    }
}

/// <summary>
/// How the server refuses requests it cannot take now, decided in assembly's thread before .NET runs
/// anything for them (docs/DESIGN.md, section 7: HTTP/1.1 is answered 503 or 429 with Retry-After,
/// HTTP/2 streams are reset with REFUSED_STREAM, so clients may retry them: httpasm_exchange_refuse).
/// </summary>
public sealed class HttpAsmAdmissionOptions
{
    /// <summary>
    /// The most requests in flight (received and not yet answered) at once, over all of the server's endpoints; null (the default)
    /// means no limit and no counting at all.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value set is zero, with which no request would ever be served, or negative.</exception>
    public int? MaxRequestsInFlight
    {
        get;
        set
        {
            if (value <= 0)
                throw new ArgumentOutOfRangeException(nameof(value), value, "MaxRequestsInFlight must be positive, or null for no limit.");
            field = value;
        }
    }

    /// <summary>
    /// The status a refused HTTP/1.1 request gets: 503 by default (RFC 9110 15.6.4: the server is
    /// overloaded), or 429 (RFC 6585 4: this client asked too much); explained by its reason phrase.
    /// HTTP/2 refuses with REFUSED_STREAM instead, whatever this says.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value set is no error, 400 to 599: any other would tell a client that its request was served, or is elsewhere.</exception>
    public int RejectionStatusCode
    {
        get;
        set
        {
            if (value is < 400 or > 599)
                throw new ArgumentOutOfRangeException(nameof(value), value, "RejectionStatusCode must be an error, from 400 to 599.");
            field = value;
        }
    } = 503;

    /// <summary>The Retry-After a refusal carries, in whole seconds, a part of one counting as one; null or zero sends none. One second by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value set is negative, or more than 65,535 seconds (18 hours), which is what the library has room for.</exception>
    public TimeSpan? RetryAfter
    {
        get;
        set
        {
            if (value < TimeSpan.Zero || value > TimeSpan.FromSeconds(ushort.MaxValue))
                throw new ArgumentOutOfRangeException(nameof(value), value, "RetryAfter must be from zero to 65,535 seconds, or null.");
            field = value;
        }
    } = TimeSpan.FromSeconds(1);
}
