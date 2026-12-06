using System.Net;
using System.Net.Sockets;

namespace HttpAsm.AspNetCore.Kestrel;

/// <summary>
/// The settings of <see cref="HttpAsmServer"/>. Kestrel's names and defaults where Kestrel has the
/// setting (the owner's "mirror, no internals", 2026-12-05), and HttpAsm's own beside them. Not
/// sealed, as the owner asked. This is P0's part of the mirror; P1 completes it (Limits, the
/// endpoint and HTTPS defaults, UseHttps, the "Kestrel" configuration section).
/// </summary>
public class HttpAsmServerOptions
{
    /// <summary>The endpoints set with <see cref="Listen(IPAddress, int)"/>, in order.</summary>
    private readonly List<IPEndPoint> _listen = new();

    /// <summary>
    /// Where the app's code runs for each request; <see cref="HttpAsmExecutionModel.SinglethreadDecoupled"/>
    /// by default, which never runs app code on an assembly worker.
    /// </summary>
    public HttpAsmExecutionModel ExecutionModel { get; set; } = HttpAsmExecutionModel.SinglethreadDecoupled;

    /// <summary>
    /// How many assembly workers serve the connections: 0 (the default) means one per CPU the process
    /// may run on, as Kestrel's socket transport sizes its I/O queues.
    /// </summary>
    public int Workers { get; set; }

    /// <summary>
    /// Kestrel's AddServerHeader: whether answers carry "Server: HttpAsm" (true by default, as
    /// Kestrel sends "Server: Kestrel"). An app that sets its own Server field keeps it.
    /// </summary>
    public bool AddServerHeader { get; set; } = true;

    /// <summary>
    /// Kestrel's AllowSynchronousIO: whether the app may read the request and write the answer with
    /// synchronous calls (false by default). On an assembly worker (<see cref="HttpAsmExecutionModel.Inlined"/>
    /// before the first await, <see cref="HttpAsmExecutionModel.Singlethread"/>) a synchronous call
    /// that waits would wait on the worker itself, so streaming bodies (P2) refuse it there whatever
    /// this says.
    /// </summary>
    public bool AllowSynchronousIO { get; set; }

    /// <summary>How the server refuses work it cannot take (the owner's picks of 2026-12-05).</summary>
    public HttpAsmAdmissionOptions Admission { get; } = new();

    /// <summary>
    /// The largest request body the server reads, in octets: past it the answer is 413. The body is
    /// read whole before the app runs until streaming bodies come (P2), so this bounds the memory a
    /// request holds; Kestrel's MaxRequestBodySize defaults to 30,000,000, this to 1 MiB, the
    /// library's own default.
    /// </summary>
    public long MaxRequestBodySize { get; set; } = 1024 * 1024;

    /// <summary>
    /// Kestrel's Listen: serve on this address and port. P0 serves one IPv4 endpoint per server
    /// (several listeners and IPv6 come in P1); a server with other endpoints refuses to start.
    /// </summary>
    /// <param name="address">The address; IPv4 for now.</param>
    /// <param name="port">The port; 0 lets the kernel choose (the bound one is reported to hosting).</param>
    /// <exception cref="ArgumentNullException"><paramref name="address"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="port"/> is not 0 to 65535.</exception>
    /// <exception cref="NotSupportedException"><paramref name="address"/> is IPv6 (P1 adds it).</exception>
    public void Listen(IPAddress address, int port)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 0);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new NotSupportedException($"HttpAsm serves IPv4 endpoints so far; {address} is {address.AddressFamily} (IPv6 comes with P1's listeners)");
        _listen.Add(new IPEndPoint(address, port));
    }

    /// <summary>The endpoints set in code, in the order they were set.</summary>
    internal IReadOnlyList<IPEndPoint> ListenEndpoints => _listen;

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
}

/// <summary>
/// How the server refuses requests it cannot take now, decided in assembly's thread before .NET runs
/// anything for them (docs/DESIGN.md, section 7: HTTP/1.1 is answered 503 or 429 with Retry-After,
/// HTTP/2 streams are reset with REFUSED_STREAM, so clients may retry them: httpasm_exchange_refuse).
/// </summary>
public sealed class HttpAsmAdmissionOptions
{
    /// <summary>
    /// The most requests in flight (received and not yet answered) at once; null (the default)
    /// means no limit and no counting at all.
    /// </summary>
    public int? MaxRequestsInFlight { get; set; }

    /// <summary>
    /// The status a refused HTTP/1.1 request gets: 503 by default (RFC 9110 15.6.4: the server is
    /// overloaded), or 429 (RFC 6585 4: this client asked too much); explained by its reason phrase.
    /// HTTP/2 refuses with REFUSED_STREAM instead, whatever this says.
    /// </summary>
    public int RejectionStatusCode { get; set; } = 503;

    /// <summary>The Retry-After a refusal carries, in whole seconds; null sends none. One second by default.</summary>
    public TimeSpan? RetryAfter { get; set; } = TimeSpan.FromSeconds(1);
}
