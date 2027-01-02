using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// One server of the library's: its workers, which listen on one port at an address of each family at the most, over TCP, over QUIC or over both, and the dispatcher that they hand their requests to. An endpoint of the app's is
/// one of these.
/// </summary>
/// <remarks>
/// Its life: started and listening once it is made (<see cref="Start"/>), stopped (<see cref="StopAsync"/>), freed (<see cref="FreeAsync"/>). The library's memory is touched by nobody behind the last, which is why
/// that waits for every request, and rather leaves the memory where it is than take it from one that is not over.
/// </remarks>
internal sealed class NativeServer
{
    /// <summary>How long a request may take that is not over when the server has stopped, before the server's memory is left where it is for its sake: 5 seconds. Another for tests alone, which it holds for as long.</summary>
    internal static TimeSpan Patience { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>The library's server.</summary>
    private readonly nint _server;
    /// <summary>Where the server logs.</summary>
    private readonly ILogger _logger;
    /// <summary>Has the log say how many clients were sent away; null: nobody ever is.</summary>
    private readonly RefusedConnections? _refused;
    /// <summary>Held while <see cref="_stop"/> and <see cref="_end"/> are set: whoever comes second waits for the same.</summary>
    private readonly Lock _ending = new();
    /// <summary>Keeps the dispatcher alive, and where assembly finds it, while the library has the server.</summary>
    private GCHandle _handle;
    /// <summary>The stop, once somebody has asked for it.</summary>
    private Task? _stop;
    /// <summary>The end, likewise.</summary>
    private Task? _end;

    /// <summary>A server that listens.</summary>
    /// <param name="server">The library's.</param>
    /// <param name="handle">The dispatcher's handle, this one's to free.</param>
    /// <param name="dispatcher">The dispatcher.</param>
    /// <param name="tls">Its TLS; null: it has none.</param>
    /// <param name="refused">Has the log say how many clients were sent away; null: nobody ever is.</param>
    /// <param name="logger">Where the server logs.</param>
    private NativeServer(nint server, GCHandle handle, Dispatcher dispatcher, TlsEndpoint? tls, RefusedConnections? refused, ILogger logger)
    {
        _server = server;
        _handle = handle;
        Tls = tls;
        _logger = logger;
        Dispatcher = dispatcher;
        Port = Native.ServerPort(server);
        _refused = refused;
        refused?.Begin(server);
    }

    /// <summary>What the workers hand their requests to.</summary>
    internal Dispatcher Dispatcher { get; }

    /// <summary>Its TLS, which is this one's to free; null: it has none.</summary>
    internal TlsEndpoint? Tls { get; }

    /// <summary>How many clients' certificates the app is judging now: each answer goes to one of the server's connections, like a request's.</summary>
    private int Judging => Tls?.Judging ?? 0;

    /// <summary>The port that the server listens on: the kernel's choice where 0 was asked for.</summary>
    internal int Port { get; }

    /// <summary>Makes a server and has it listen: its workers serve from here on.</summary>
    /// <remarks>
    /// A port that somebody listens on is refused, as on Kestrel, by asking for it first in the ordinary way. The library's workers share their port among themselves (SO_REUSEPORT), and the kernel lets any program of
    /// the same user into that share: an app that is started twice by mistake would run twice, and each would get half of the clients. (Of UDP's port the library asks by itself.)
    /// </remarks>
    /// <param name="dispatcher">What gets the requests. Its own: a dispatcher has one server.</param>
    /// <param name="options">The app's options, all of which the server can do.</param>
    /// <param name="sockets">The app's settings for Kestrel's sockets, likewise. Of no meaning for an endpoint that has HTTP/3 alone.</param>
    /// <param name="protocols">The versions of HTTP that the endpoint speaks.</param>
    /// <param name="tls">The endpoint's TLS, the server's from here on where one comes of it; null: it has none.</param>
    /// <param name="four">The IPv4 address to listen on; null: none.</param>
    /// <param name="six">The IPv6 address to listen on; null: none. The kernel gives it no IPv4 client.</param>
    /// <param name="port">The port of both; 0: one that is free.</param>
    /// <param name="refused">Has the log say how many clients were sent away; the server's from here on, where one comes of it. Null: nobody ever is.</param>
    /// <param name="logger">Where the server logs.</param>
    /// <returns>The server.</returns>
    /// <exception cref="AddressInUseException">Somebody listens on that port.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise: the machine has no such address, or no IPv6, or the port is not for this user.</exception>
    /// <exception cref="IOException">The library could not make a server: no memory, or no descriptor left.</exception>
    internal static unsafe NativeServer Start(Dispatcher dispatcher, HttpAsmServerOptions options, SocketTransportOptions sockets, HttpProtocols protocols, TlsEndpoint? tls, IPAddress? four, IPAddress? six, int port,
        RefusedConnections? refused, ILogger logger)
    {
        bool overTcp = (protocols & HttpProtocols.Http1AndHttp2) != 0;
        if (port != 0 && overTcp)
        {
            ThrowIfTaken(four, port);
            ThrowIfTaken(six, port);
        }
        NativeServerOptions settings = default;
        // How the library hands requests over: a handler (Inlined) or the rings (SinglethreadDecoupled);
        // the library refuses a server with neither or both.
        switch (dispatcher.Delivery)
        {
            case NativeDelivery.Ring:
                settings.RingSlots = (uint)options.RingSlots;
                // A full ring is refused by the worker itself, with the admission's answer.
                settings.RefusalStatus = (ushort)dispatcher.RefusalStatus;
                settings.RefusalRetryAfter = dispatcher.RefusalRetryAfterSeconds;
                break;
            default:
                settings.Handler = &OnRequest;
                settings.Event = &OnEvent;
                break;
        }
        // Zero is the library's word for its own default, so the least it can be told is one octet; the dispatcher refuses that one (RequestContext.Bind). And no limit is one that no body
        // reaches: the head's octets are added to it.
        settings.MaxBody = options.Limits.MaxRequestBodySize is long most ? (ulong)Math.Max(most, 1) : long.MaxValue / 2;
        settings.Workers = (uint)Math.Max(0, options.Workers);
        // (TCP's connections and QUIC's are counted each by themselves, and each endpoint's: as on Kestrel, where every listener has a count of its own.)
        settings.MaxConnections = options.Limits.MaxConcurrentConnections is long places ? (uint)Math.Min(places, uint.MaxValue) : 0;
        if (overTcp)
        {
            settings.Backlog = BacklogOf(sockets);
            if (!sockets.NoDelay)
                settings.Flags |= Native.ServerNagle;
        }
        // The addresses go in network order: the octets as they are in memory. A family that is not named here does not listen.
        if (four is not null)
        {
            settings.Address4 = BitConverter.ToUInt32(four.GetAddressBytes());
            settings.Flags |= Native.ServerIpv4;
        }
        if (six is not null)
        {
            six.TryWriteBytes(new Span<byte>(settings.Address6, 16), out _);
            settings.ScopeId = (uint)six.ScopeId;
            settings.Flags |= Native.ServerIpv6;
        }
        settings.Limits = HeadLimits(options.Limits);
        settings.Http2 = LimitsOfHttp2(options);
        settings.Times = TimesOf(options.Limits, Debugger.IsAttached);
        settings.Port = (ushort)port;
        // One version of HTTP alone: TLS says so by its own protocols, and without it the library tells the other's clients. (HTTP/3 needs TLS, so in the clear it is as if nobody had named it: Kestrel goes on so as well.)
        if (tls is not null)
            tls.Install(ref settings);
        else
            settings.Flags |= (protocols & HttpProtocols.Http1AndHttp2) switch
            {
                HttpProtocols.Http1 => Native.ServerHttp1Only,
                HttpProtocols.Http2 => Native.ServerHttp2Only,
                _ => 0,
            };

        GCHandle handle = GCHandle.Alloc(dispatcher);
        nint server = 0;
        try
        {
            settings.Context = (void*)GCHandle.ToIntPtr(handle);
            int error = 0;
            server = Native.ServerCreate(&settings, &error);
            if (server == 0)
                throw new IOException($"HttpAsm could not make its server: {Errno(-error)}");
            dispatcher.ListensOn(server, four, six, tls is { AsksClients: true });
            int started = Native.ServerStart(server);
            if (started < 0)
                throw Failure(-started, new IPEndPoint((six ?? four)!, port));
        }
        catch
        {
            if (server != 0)
                Native.ServerDestroy(server);
            handle.Free();
            throw;
        }
        // Ring delivery: the requests wait in the rings until their takers run (after the start, so
        // that a restarted ring is open before its taker looks).
        if (dispatcher.Delivery == NativeDelivery.Ring)
            dispatcher.StartTakers(server);
        return new NativeServer(server, handle, dispatcher, tls, refused, logger);
    }

    /// <summary>How many connections may wait in the kernel until a worker accepts them. Each worker has a socket of its own, and as many may wait at each.</summary>
    /// <param name="sockets">The app's settings for Kestrel's sockets.</param>
    /// <returns>The library's number. Kestrel's default is the library's own, 4,096: an app that wants Kestrel's 512 and no more cannot be told from one that says nothing. Of less than none it is a very large one, as the kernel has it for
    /// Kestrel, which allows net.core.somaxconn at the most.</returns>
    internal static uint BacklogOf(SocketTransportOptions sockets) => sockets.Backlog switch
    {
        DefaultBacklog => 0,
        0 => 1,                         // (0 is the library's word for its own default)
        int waiting => (uint)waiting,
    };

    /// <summary>What Kestrel's <see cref="SocketTransportOptions.Backlog"/> is by itself.</summary>
    private const int DefaultBacklog = 512;

    /// <summary>
    /// How much of an answer may wait for its client before the app's writes wait with it. Kestrel has two settings for that, one of the server's limits and one of the transport's, and at the same value each. The first is the one that its documentation speaks of,
    /// and the second the one that its sockets go by. Here either counts that an app has changed, and the smaller one where it has changed both.
    /// </summary>
    /// <param name="ofAnswers"><see cref="KestrelServerLimits.MaxResponseBufferSize"/>. Null: no limit. 0: each write waits until all of it has left.</param>
    /// <param name="ofTransport">MaxWriteBufferSize of the sockets' options, or of QUIC's. Null or 0: no limit, as there.</param>
    /// <returns>The octets; <see cref="long.MaxValue"/>: no limit.</returns>
    internal static long MostWaiting(long? ofAnswers, long? ofTransport)
    {
        const long byItself = 65_536;
        long answers = ofAnswers ?? long.MaxValue, transport = ofTransport is null or 0 ? long.MaxValue : ofTransport.Value;
        return answers == byItself ? transport : transport == byItself ? answers : Math.Min(answers, transport);
    }

    /// <summary>
    /// What a request's head may take, as Kestrel's limits say it: the request line, all header lines together, how many of them, and over HTTP/2 and HTTP/3 a single name or value. The library's own limits for a head as a whole, and for a
    /// target, are set to what none within these reaches.
    /// </summary>
    /// <param name="limits">The app's limits.</param>
    /// <returns>The library's. Its number of header lines may be more than the library takes (<see cref="Native.MostFields"/>): the server is not started with such, and <see cref="KestrelSettings"/> says so.</returns>
    internal static HttpAsmH1Limits HeadLimits(KestrelServerLimits limits)
    {
        uint line = (uint)limits.MaxRequestLineSize, section = (uint)limits.MaxRequestHeadersTotalSize;
        // (The shortest header has an octet, so there is no room for more of them than for octets: a limit that leaves their number open asks for no more records than that.)
        uint fields = Math.Min((uint)limits.MaxRequestHeaderCount, section);
        // Over HTTP/1.1 a head is its line, its header lines and the empty line, and some empty lines that a client may send before it, which the library counts as well. Over HTTP/2 and HTTP/3 it counts 32 octets on top for each field.
        ulong head = Math.Max((ulong)line + section + 2 + 1_024, section + 32UL * fields);
        return new HttpAsmH1Limits
        {
            MaxHead = (uint)Math.Min(head, uint.MaxValue),
            MaxTarget = line,
            MaxFields = fields,
            MaxLine = line,
            MaxSection = section,
            MaxHttp2Field = (uint)limits.Http2.MaxRequestHeaderFieldSize,
            MaxHttp3Field = (uint)limits.Http3.MaxRequestHeaderFieldSize,
            // Browsers send characters that no URI may hold (fetch("/search?tags=a|b")), and Kestrel answers such a request: an application that moves over
            // from it finds the same. (The library's own default is 400, for its other callers put a target into a URI or a page as it is.)
            Flags = Native.H1RawTargets,
        };
    }

    /// <summary>
    /// What one connection over HTTP/2 may take, as Kestrel's limits say it. All of them are said, the defaults as well, for Kestrel's are not the library's: a client may send 768 KiB ahead on a stream and 1 MiB on a connection, where the library by itself
    /// takes 256 KiB and 16 MiB.
    /// </summary>
    /// <param name="options">The app's options.</param>
    /// <returns>The library's. Its table may be larger than the library takes (<see cref="Native.MostTable"/>): the server is not started with such, and <see cref="KestrelSettings"/> says so.</returns>
    internal static HttpAsmH2Limits LimitsOfHttp2(KestrelServerOptions options)
    {
        Http2Limits limits = options.Limits.Http2;
        uint delay = Milliseconds(limits.KeepAlivePingDelay);
        return new HttpAsmH2Limits
        {
            MaxStreams = (uint)limits.MaxStreamsPerConnection,
            StreamWindow = (uint)limits.InitialStreamWindowSize,
            ConnectionWindow = (uint)limits.InitialConnectionWindowSize,
            MaxFrame = (uint)limits.MaxFrameSize,
            // (None is a word of its own there: a zero takes the library's default.)
            Table = limits.HeaderTableSize == 0 ? Native.H2NoTable : (uint)limits.HeaderTableSize,
            // A client's PING keeps an idle connection, as on Kestrel: gRPC's clients send them for that alone.
            Flags = Native.H2PingIsActivity | (options.AllowResponseHeaderCompression ? 0 : Native.H2PlainFields),
            // (By Kestrel's default no PING is ever sent, and then nobody waits for a sign of life: the library refuses a time for that alone.)
            PingDelayMs = delay == Native.NoLimit ? 0 : delay,
            PingTimeoutMs = delay == Native.NoLimit ? 0 : Milliseconds(limits.KeepAlivePingTimeout),
        };
    }

    /// <summary>
    /// How long clients are waited for, as Kestrel's limits say it, but for the handshake, whose time is the endpoint's (<see cref="TlsEndpoint.Install"/>). All of them are said, the defaults as well, for Kestrel's are not the library's: the library by itself has one window
    /// of a minute for everything.
    /// </summary>
    /// <param name="limits">The app's limits.</param>
    /// <param name="isDebugged">Whether a debugger is attached to this process as the server starts. Then nobody is cut for being slow, as on Kestrel: whoever stands at a breakpoint may be holding the client as well. Footgun: Kestrel asks at each look and the library is told once, so a
    /// debugger that comes later finds the app's limits in force.</param>
    /// <returns>The library's. A rate of less than one octet a second comes out as one: the server is not started with such, and <see cref="KestrelSettings"/> says so.</returns>
    internal static HttpAsmServerTimes TimesOf(KestrelServerLimits limits, bool isDebugged = false)
    {
        if (isDebugged)
            return new HttpAsmServerTimes { KeepAliveMs = Native.NoLimit, HeadMs = Native.NoLimit, BodyRate = Native.NoLimit, AnswerRate = Native.NoLimit };    // (the four that Kestrel names; a handshake has its time all the same)
        (uint bodyRate, uint bodyGrace) = RateOf(limits.MinRequestBodyDataRate);
        (uint answerRate, uint answerGrace) = RateOf(limits.MinResponseDataRate);
        return new HttpAsmServerTimes
        {
            KeepAliveMs = Milliseconds(limits.KeepAliveTimeout),
            HeadMs = Milliseconds(limits.RequestHeadersTimeout),
            BodyRate = bodyRate,
            BodyGraceMs = bodyGrace,
            AnswerRate = answerRate,
            AnswerGraceMs = answerGrace,
        };

        // The library counts whole octets: a fraction is left to the client. What is more than it can say no client keeps.
        static (uint Rate, uint Grace) RateOf(MinDataRate? rate) =>
            rate is null ? (Native.NoLimit, 0) : ((uint)Math.Clamp(Math.Floor(rate.BytesPerSecond), 1, Native.NoLimit - 1), Milliseconds(rate.GracePeriod));
    }

    /// <summary>A time of Kestrel's as the library takes it: in milliseconds, one at the least, for 0 is the library's word for its own default.</summary>
    /// <param name="time">The time, more than none; <see cref="Timeout.InfiniteTimeSpan"/>, or <see cref="TimeSpan.MaxValue"/>, which Kestrel makes of that: no limit.</param>
    /// <returns>The milliseconds; <see cref="Native.NoLimit"/> for no limit, and for seven weeks and more, which the library cannot count.</returns>
    internal static uint Milliseconds(TimeSpan time) =>
        time == Timeout.InfiniteTimeSpan || time.TotalMilliseconds > Native.NoLimit - 1 ? Native.NoLimit : (uint)Math.Max(1, Math.Ceiling(time.TotalMilliseconds));

    /// <summary>Asks the kernel for a port in the ordinary way, and gives it back: it says no where anybody listens there.</summary>
    /// <param name="address">The address; null: none.</param>
    /// <param name="port">The port.</param>
    /// <exception cref="AddressInUseException">Somebody listens there.</exception>
    /// <exception cref="SocketException">Nobody can listen there: no such address, no IPv6, or no right to the port.</exception>
    private static void ThrowIfTaken(IPAddress? address, int port)
    {
        if (address is null)
            return;
        using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            socket.DualMode = false;            // (each family is asked for by itself, as the workers listen)
        try
        {
            socket.Bind(new IPEndPoint(address, port));
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse)
        {
            throw new AddressInUseException(e.Message, e);
        }
    }

    /// <summary>What Kestrel's own listener would throw for a failure to listen: Kestrel goes by the kind, and falls back to one family where the machine has no other.</summary>
    /// <param name="errno">The library's errno, positive.</param>
    /// <param name="endpoint">Where it was to listen.</param>
    /// <returns>The exception.</returns>
    private static Exception Failure(int errno, IPEndPoint endpoint)
    {
        string message = $"Failed to bind to address {endpoint}: {Errno(errno)}";
        return errno switch
        {
            98 => new AddressInUseException(message),                                                   // EADDRINUSE: taken since it was asked for
            99 => new SocketException((int)SocketError.AddressNotAvailable, message),
            97 => new SocketException((int)SocketError.AddressFamilyNotSupported, message),
            13 => new SocketException((int)SocketError.AccessDenied, message),
            24 => new SocketException((int)SocketError.TooManyOpenSockets, message),
            _ => new SocketException((int)SocketError.SocketError, message),
        };
    }

    /// <summary>An errno's name for a message.</summary>
    /// <param name="errno">The positive errno.</param>
    /// <returns>Its text (Marshal's), with the number.</returns>
    private static string Errno(int errno) => $"{Marshal.GetPInvokeErrorMessage(errno)} (errno {errno})";

    /// <summary>
    /// Stops accepting and waits until every request is over, and every client's certificate judged: until its answer has left, for which the library waits up to 5 seconds, and until what goes on behind that is done, the app's OnCompleted
    /// callbacks and hosting's end of the request. Hosting takes the app's services down next, which those still use. Kestrel's stop is so, for its connections close behind their last request. (Until 2026-12-29 this
    /// one was over with the last answer: an audit that an app wrote behind it met services that were gone, or the end of the process.)
    /// </summary>
    /// <param name="cancellationToken">Ends the waiting for what goes on behind the answers; hosting cancels it once its ShutdownTimeout is over, and a request that never ends holds the stop for so long. The
    /// library's own 5 seconds do not heed it yet (P4). Whoever comes second waits as the first one does.</param>
    /// <returns>The stop. It never fails.</returns>
    internal Task StopAsync(CancellationToken cancellationToken)
    {
        lock (_ending)
            return _stop ??= Stop();

        async Task Stop()
        {
            await Task.Run(() =>
            {
                Native.ServerStop(_server);     // (blocks until every worker has exited, so on a thread of the pool)
                _refused?.End();                // (nobody is sent away behind that)
                // A taker goes on until its ring is empty, and only behind that does the count below have every request.
                while (!Dispatcher.JoinTakers(TimeSpan.FromMilliseconds(20)) && !cancellationToken.IsCancellationRequested) { }
            }, CancellationToken.None).ConfigureAwait(false);
            // (Asked again and again: a request that told of its end would do so for all that ever ended, for this one moment in a server's life.)
            while ((Dispatcher.InFlight > 0 || Judging > 0) && !cancellationToken.IsCancellationRequested)
                await Task.Delay(2, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Frees the server, stopped or not, once every request is over and every client's certificate judged. An answer after the free would write freed memory, so a server whose app does not finish one within 5 seconds (<see
    /// cref="Patience"/>) is left allocated, and logged. Under ring delivery the takers end first (the stop closed their rings; they take what was left): a taker waiting in the library reads its ring, which the free releases.
    /// </summary>
    /// <returns>The end. It never fails.</returns>
    internal Task FreeAsync()
    {
        lock (_ending)
            return _end ??= End();

        async Task End()
        {
            await StopAsync(new CancellationToken(canceled: true)).ConfigureAwait(false);
            if (!await Task.Run(() => Dispatcher.JoinTakers(Patience)).ConfigureAwait(false))
            {
                _logger.LogError("A ring's taker was still running {Seconds} seconds after the stop: the native server is left allocated so it cannot read freed memory.", Patience.TotalSeconds);
                return;
            }
            var clock = Stopwatch.StartNew();
            while (Dispatcher.InFlight > 0 || Judging > 0)
            {
                if (clock.Elapsed > Patience)
                {
                    _logger.LogError("{Count} requests were still running, and {Clients} clients' certificates were being judged, {Seconds} seconds after the stop: the native server is left allocated so their answers cannot write freed memory.",
                        Dispatcher.InFlight, Judging, Patience.TotalSeconds);
                    return;
                }
                await Task.Delay(10).ConfigureAwait(false);
            }
            Native.ServerDestroy(_server);
            Dispatcher.ServerIsGone();
            _handle.Free();
            Tls?.Dispose();
        }
    }

    /// <summary>
    /// The native handler: libhttpasm.so calls it on a worker for each complete request, with the
    /// dispatcher's handle as its context. No exception may cross back into assembly, so anything
    /// thrown here answers 500 (harmless if the request was answered already: the library refuses a
    /// second answer).
    /// </summary>
    /// <param name="context">The dispatcher's <see cref="GCHandle"/>.</param>
    /// <param name="exchange">The request's exchange.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnRequest(void* context, nint exchange)
    {
        try
        {
            Unsafe.As<Dispatcher>(GCHandle.FromIntPtr((nint)context).Target!).OnRequest(exchange);
        }
        catch
        {
            Failed(exchange);
        }

        // (By itself: a method that calls the library pays for the call's frame as it begins, this one with each request.)
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void Failed(nint exchange) => Native.ExchangeRespond(exchange, 500, null, 0, null, 0);
    }

    /// <summary>
    /// The library's event function: libhttpasm.so calls it on a worker as its turn ends, once something has happened that a request asked for. No exception may cross back into assembly: where there is no memory to have the app go on, its flush ends with its request.
    /// </summary>
    /// <param name="context">The dispatcher's <see cref="GCHandle"/>.</param>
    /// <param name="word">The request's word (<see cref="EventWords{T}"/>).</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnEvent(void* context, void* word)
    {
        try
        {
            Unsafe.As<Dispatcher>(GCHandle.FromIntPtr((nint)context).Target!).OnEvent((nint)word);
        }
        catch
        {
        }
    }
}
