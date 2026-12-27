using System.Net;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http;

/// <summary>
/// How an <see cref="HttpAsmHandler"/> connects and pools, and what it does for a request above that: redirects, cookies,
/// credentials, proxies, content codings. The names are HttpAsm's own; an application that has settings for
/// <see cref="System.Net.Http.SocketsHttpHandler"/> keeps them under .NET's names in <see cref="SocketsHttpHandlerOptions"/>,
/// which converts to this. A handler copies the options when it is built, so changing this object afterwards changes no
/// handler.
/// </summary>
/// <remarks>
/// <para>
/// One setting for each thing, where 0 or null turns it off, so that no two can disagree. The defaults do what .NET's handler does, but for
/// <see cref="Decompression"/>: compressed answers are asked for and decoded.
/// </para>
/// <para>
/// Like .NET's own handler, no option bounds a response's wait: <see cref="System.Net.Http.HttpClient.Timeout"/> and the request's token do,
/// and either ends the request at once.
/// </para>
/// </remarks>
public sealed class HttpAsmClientOptions
{
    private int _maxConnectionsPerOrigin = int.MaxValue;
    private TimeSpan _connectTimeout = Timeout.InfiniteTimeSpan;

    /// <summary>
    /// The most connections open at once to one origin (scheme, host and port), idle ones included; a request past it
    /// waits for one to come free. Default <see cref="int.MaxValue"/>: a connection for every request in flight, as
    /// .NET's own handler opens by default.
    /// </summary>
    /// <remarks>Footgun: an HTTP/1.1 connection carries one request at a time, so a low limit queues requests behind
    /// slow answers - the wait counts against the caller's timeout, not against <see cref="ConnectTimeout"/>. Behind an
    /// HTTP proxy all http origins share the connections to it, and this is the limit of them together, as in .NET's handler; tunnels
    /// (https origins, SOCKS) count for each origin. (C5) An HTTP/2 or HTTP/3 connection that takes no more requests, past its <see cref="ConnectionLifetime"/> or sent away by its server, stays open for the answers it
    /// still carries, and another opens in its place meanwhile, for no request waits for the end of an answer there. So the server may see one more than the limit for as long as such an answer lasts. Requests that allow other versions of HTTP (<see cref="HttpRequestMessage.Version"/> and its policy) go over other connections, for
    /// a connection offers its server what its requests allow: a program that mixes them has the limit for each kind, where .NET's handler counts all that speak HTTP/1.1 together.
    /// <para>
    /// (C5) Requests over HTTP/1.1 wait for a connection of any of the <see cref="Workers"/>, go in the order they came, and do not ask their contents for an octet before they have one, as with .NET's handler. A request that leaves the protocol to its server (2.0 or 3.0 under
    /// <see cref="HttpVersionPolicy.RequestVersionOrLower"/>, over TLS) is another matter: while the limit gives each worker fewer than 64 connections, one worker carries that origin, for nobody knows before the first answer whether each request takes a connection. Where
    /// the server chooses HTTP/1.1, that worker's one thread is the ceiling: 40,000 small answers a second on a processor of 2013 (December 2026), where .NET's handler has 126,000 over 16 connections and eight CPUs.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 1.</exception>
    public int MaxConnectionsPerOrigin
    {
        get => _maxConnectionsPerOrigin;
        set => _maxConnectionsPerOrigin = value >= 1
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "at least one connection per origin");
    }

    /// <summary>
    /// How long a new connection may take to be established before the request fails; default
    /// <see cref="Timeout.InfiniteTimeSpan"/>, leaving it to the caller's own timeout (an <see cref="HttpClient"/>'s
    /// 100 s by default), as .NET's handler does. A QUIC handshake ends after ten seconds even so, as .NET's does:
    /// an origin that must be HTTP/3 and answers nothing fails its request then. Through a proxy it covers the whole way: the connection to the
    /// proxy, what the proxy asks and hears, the tunnel, and the server's TLS handshake in it. A name that has to be looked up first gets as long again for that,
    /// where .NET's handler counts both together.
    /// </summary>
    /// <remarks>(C5) A connect that hangs and that HTTP/2's or HTTP/3's requests share ends without this too: five seconds after the request that began it was cancelled,
    /// or went over another connection, as .NET's handler ends one. The requests that wait for it hear nothing of that, and begin another.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set to zero, to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or past <see cref="int.MaxValue"/> milliseconds.</exception>
    public TimeSpan ConnectTimeout
    {
        get => _connectTimeout;
        set => _connectTimeout = value == Timeout.InfiniteTimeSpan
                                 || (value > TimeSpan.Zero && value.TotalMilliseconds <= int.MaxValue)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "positive, or Timeout.InfiniteTimeSpan");
    }

    /// <summary>
    /// The event loops the workers engine runs - each with its own pooled connections to every origin it serves - when
    /// that engine carries the requests; 0 (the default) gives one per CPU .NET says the process may use
    /// (<see cref="Environment.ProcessorCount"/>: its affinity mask, and a container's CPU limit besides). More workers
    /// than the cores the process may use only share those cores.
    /// </summary>
    /// <remarks>
    /// <para>(C5) A request over HTTP/1.1 goes to a worker where a connection to its origin idles, if any has one, and
    /// else to the next in turn. So requests one after the other keep to one connection, and as many at once as
    /// connections idle open none, as with .NET's handler, however many workers there are. (C3e) An origin spoken to in
    /// HTTP/2 or HTTP/3 is carried by one worker, over one connection.</para>
    /// <para><see cref="MaxConnectionsPerOrigin"/> is the origin's, however many workers there are: (C5) HTTP/1.1's requests go to all of them within it, and the one worker
    /// of an HTTP/2 or HTTP/3 origin holds it whole. With <see cref="Http2ConnectionPerWorker"/> each worker has an equal share of it.</para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 0 or past 1,024.</exception>
    public int Workers
    {
        get => _workers;
        set => _workers = value is >= 0 and <= 1024
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "0 (one per CPU) to 1,024");
    }

    private int _workers;

    /// <summary>
    /// What carries the requests: <see cref="HttpAsmClientEngine.Workers"/> by default, or <see cref="HttpAsmClientEngine.Blocking"/> for a process
    /// that sends one request at a time - read the footgun on it first.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Set to a value <see cref="HttpAsmClientEngine"/> does not
    /// define.</exception>
    public HttpAsmClientEngine Engine
    {
        get => _engine;
        set => _engine = Enum.IsDefined(value)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "HttpAsmClientEngine.Workers or .Blocking");
    }

    private HttpAsmClientEngine _engine = HttpAsmClientEngine.Workers;

    /// <summary>
    /// How https connections judge the servers they reach: by default, every server's certificate chain must
    /// reach one of the system's trust anchors and name the request's host. The handshake, TLS 1.3 or 1.2, runs in the
    /// engine (<see cref="Engine"/>) like the rest of the exchange, under <see cref="ConnectTimeout"/>.
    /// </summary>
    /// <exception cref="ArgumentNullException">Set to null.</exception>
    public HttpAsmTlsOptions Tls
    {
        get => _tls;
        set => _tls = value ?? throw new ArgumentNullException(nameof(value));
    }

    private HttpAsmTlsOptions _tls = new();

    /// <summary>
    /// How long a connection may wait in the pool between requests before it is closed; default one minute, as
    /// .NET's <c>SocketsHttpHandler.PooledConnectionIdleTimeout</c>. <see cref="TimeSpan.Zero"/>: no connection is
    /// kept for another request (each request asks the server to close, <c>Connection: close</c>);
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or anything past <see cref="int.MaxValue"/> milliseconds (24 days; <see cref="TimeSpan.MaxValue"/> is how programs write "never"): kept until the server closes it or the handler is disposed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// (C5) Over HTTP/1.1 a server's own shorter time counts where its answers say one (<c>Keep-Alive: timeout=N</c>), as
    /// with .NET's handler: from a second before that is over the connection carries no further request, so that none
    /// meets the server's close. One that says a second or less, or <c>max=0</c>, ends its connection behind that answer.
    /// HTTP/2 and HTTP/3 have no such field, and there this option counts by itself; an HTTP/3 connection idles no longer
    /// than QUIC's idle timeout allows either, the shorter of the server's and ours - which is this option's and a second,
    /// 30 seconds at least and ten minutes at most.
    /// </para>
    /// <para>
    /// A connection that the server closed while it idled is found closed before a request is sent on it, and the request
    /// goes over another: that costs a dial. Footgun: a server that does not say its time may close just as a request
    /// comes, and may have acted on it. An idempotent one goes again, unless its content is streamed; any other - a
    /// POST - fails with <see cref="System.Net.Http.HttpRequestError.ResponseEnded"/>. A timeout below that server's own
    /// avoids it.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>.</exception>
    public TimeSpan IdleTimeout
    {
        get => _idleTimeout;
        set => _idleTimeout = PoolWindow(value);
    }

    private TimeSpan _idleTimeout = TimeSpan.FromMinutes(1);

    /// <summary>
    /// How long a connection may be used from its dial: an older one is closed once its request is answered,
    /// never reused; default <see cref="Timeout.InfiniteTimeSpan"/>, as .NET's
    /// <c>SocketsHttpHandler.PooledConnectionLifetime</c>, and what anything past <see cref="int.MaxValue"/> milliseconds means too. Set it to spread a long-lived client's requests over the
    /// instances behind one address (a load balancer's), which a kept connection would otherwise never leave.
    /// <see cref="TimeSpan.Zero"/>: no connection is reused.
    /// </summary>
    /// <remarks>(C5) The instances behind one name are found by it too. A name is looked up once a minute; an address that the answer still has stays in use while connections are open there, though another one stands before it, and
    /// that for this time at the most: then the first address counts again. An address that the answer has no more is left at once, whatever is set here.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>.</exception>
    public TimeSpan ConnectionLifetime
    {
        get => _connectionLifetime;
        set => _connectionLifetime = PoolWindow(value);
    }

    private TimeSpan _connectionLifetime = Timeout.InfiniteTimeSpan;

    /// <summary>
    /// The interface the workers engine's event loops wait on: <see cref="HttpAsmIoBackend.Epoll"/>, the default
    /// (the library's own, chosen by measurement), or <see cref="HttpAsmIoBackend.IoUring"/>,
    /// each worker on its own ring - epoll where the kernel refuses one. The blocking engine makes plain system calls
    /// either way.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Set to a value <see cref="HttpAsmIoBackend"/> does not
    /// define.</exception>
    public HttpAsmIoBackend IoBackend
    {
        get => _ioBackend;
        set => _ioBackend = Enum.IsDefined(value)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "HttpAsmIoBackend.Epoll or .IoUring");
    }

    private HttpAsmIoBackend _ioBackend = DefaultIoBackend;

    /// <summary>(C5) What <see cref="IoBackend"/> is where nobody sets it: epoll, always, in a program. Our tests alone change it, before the first of them, in the run that is to prove io_uring: every handler they make has it then.</summary>
    internal static HttpAsmIoBackend DefaultIoBackend { get; set; } = HttpAsmIoBackend.Epoll;

    /// <summary>
    /// The most of a response body's octets the workers
    /// engine reads and drops to keep its connection when the body is disposed before its end; default 1 MiB, as .NET's
    /// <c>SocketsHttpHandler.MaxResponseDrainSize</c>. A body with more left - known at once from its Content-Length,
    /// met on the way for a chunked one - closes its connection instead, as does a body the close delimits (its end is
    /// the close). 0: nothing is drained, every such connection closed.
    /// </summary>
    /// <remarks>Draining keeps the connection for the next request - no new dial, no new TLS handshake - at the price
    /// of reading what nobody reads: a few octets left are worth it, megabytes are not. A body disposed while a read
    /// of it waits on another thread is cancelled, its connection closed. The blocking engine reads every body whole,
    /// so nothing is left to drain there.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 0.</exception>
    public int MaxResponseDrainSize
    {
        get => _maxResponseDrainSize;
        set => _maxResponseDrainSize = value >= 0
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "zero or more octets");
    }

    private int _maxResponseDrainSize = 1024 * 1024;

    /// <summary>
    /// How long the workers engine may take draining a disposed response body's rest
    /// (<see cref="MaxResponseDrainSize"/>) before it closes the connection instead; default 2 s, as .NET's
    /// <c>SocketsHttpHandler.ResponseDrainTimeout</c>, counted from the disposal: octets that keep coming do not extend
    /// it. <see cref="TimeSpan.Zero"/>: nothing is drained; <see cref="Timeout.InfiniteTimeSpan"/>: about 49 days,
    /// the most the library's window holds - in practice, no limit but the size.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Set to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or past <see cref="int.MaxValue"/> milliseconds.</exception>
    public TimeSpan ResponseDrainTimeout
    {
        get => _responseDrainTimeout;
        set => _responseDrainTimeout = Window(value);
    }

    private TimeSpan _responseDrainTimeout = TimeSpan.FromSeconds(2);

    /// <summary>
    /// How long the workers engine holds the body of a request
    /// that expects 100 (Continue) (<c>HttpRequestMessage.Headers.ExpectContinue</c>): the head goes first, and the body
    /// once the server's 100 came or this passed; default 1 s, as .NET's
    /// <c>SocketsHttpHandler.Expect100ContinueTimeout</c>. <see cref="TimeSpan.Zero"/>: the body follows its head at
    /// once (a millisecond's wait); <see cref="Timeout.InfiniteTimeSpan"/>: about 49 days, the most the library's window
    /// holds - in practice, until the server's word.
    /// </summary>
    /// <remarks>
    /// The wait is the point: a server that refuses the request (a 401, a 413) says so before the body travels, and a
    /// content that does not hold its octets already (a <c>StreamContent</c>, say) is not even serialized until the 100.
    /// Its cost is a round trip per request - and this window per request for a server that never sends a 100 (an
    /// HTTP/1.0 hop). A final answer that comes before the 100 is the request's answer: its body is never sent and the
    /// connection closes after it, where .NET's handler sends a small body, or any body after a success, to keep its
    /// connection. The blocking engine sends no expectation: its bodies go with their heads.
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or past <see cref="int.MaxValue"/> milliseconds.</exception>
    public TimeSpan Expect100ContinueTimeout
    {
        get => _expect100ContinueTimeout;
        set => _expect100ContinueTimeout = Window(value);
    }

    private TimeSpan _expect100ContinueTimeout = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Whether the workers engine may open more HTTP/2 connections to an origin once every one it has carries as
    /// many streams as the server allows (its SETTINGS_MAX_CONCURRENT_STREAMS); default false, as .NET's
    /// <c>SocketsHttpHandler.EnableMultipleHttp2Connections</c>: the requests past the server's limit wait on the open
    /// connection for a stream to end. True: another connection opens for them, within
    /// <see cref="MaxConnectionsPerOrigin"/>'s share.
    /// </summary>
    /// <remarks>An origin's HTTP/2 requests all go to one of the engine's workers by default (one connection per
    /// origin, as .NET's handler keeps), so the connections this option opens are that worker's: they add streams, not
    /// threads - that worker's one thread still carries every one of them - and they count against
    /// <see cref="MaxConnectionsPerOrigin"/> whole. Under <see cref="Http2ConnectionPerWorker"/> each worker opens its
    /// own, within its share. HTTP/1.1 requests take a connection each whatever it says.</remarks>
    public bool EnableMultipleHttp2Connections { get; set; }

    /// <summary>
    /// Whether the workers engine may open more HTTP/3 connections to an origin once every one it has carries as many
    /// streams as the server allows (QUIC's MAX_STREAMS); default false, as .NET's
    /// <c>SocketsHttpHandler.EnableMultipleHttp3Connections</c>: the requests past the server's limit wait on the open
    /// connection for a stream to end. True: another connection opens for them, within
    /// <see cref="MaxConnectionsPerOrigin"/>'s share.
    /// </summary>
    /// <remarks>As <see cref="EnableMultipleHttp2Connections"/>, whose remarks hold here too: the connections add streams, not
    /// threads. RFC 9114 3.3 asks a client for one HTTP/3 connection to an address and port, which the default
    /// keeps.</remarks>
    public bool EnableMultipleHttp3Connections { get; set; }

    /// <summary>
    /// Whether an HTTP/3 connection that resumes a session sends the requests that
    /// wait for it in its very first packets - TLS's early data, 0-RTT -, where the server's tickets allow it: their answers come a
    /// round trip sooner. Default false. Only GET, HEAD, OPTIONS and TRACE without content go so; any other request waits for the
    /// handshake. No counterpart in <see cref="System.Net.Http.SocketsHttpHandler"/>.
    /// </summary>
    /// <remarks>
    /// Footgun: early data can be replayed. Whoever watches the network can record a connection's first packets and send them to the
    /// server again, which may then answer the request twice, or later than it was meant (RFC 8470 2). Set this only for origins where a
    /// GET repeated by a stranger changes nothing that matters. For the rest the caller sees no difference: a server that does not take
    /// the early data has its requests sent again after the handshake; an answer 425 (Too Early) is not returned, its request goes
    /// again then; and where HTTP/3 turns out to be gone the requests go over TCP. It needs
    /// <see cref="HttpAsmTlsOptions.AllowTlsResume"/>, for only a resumed session can carry early data. The blocking engine speaks
    /// HTTP/1.1 alone and ignores it.
    /// </remarks>
    public bool EnableEarlyData { get; set; }

    /// <summary>
    /// How long an HTTP/2 connection may stay silent - nothing at all read from it - before the workers engine
    /// sends a PING to learn whether it still lives; default <see cref="Timeout.InfiniteTimeSpan"/>, no pings, as
    /// .NET's <c>SocketsHttpHandler.KeepAlivePingDelay</c>, and what anything past <see cref="int.MaxValue"/> milliseconds means too. A ping whose ACK does not come within
    /// <see cref="KeepAlivePingTimeout"/> breaks the connection, and <see cref="KeepAlivePingPolicy"/> says whether an
    /// idle connection pings too.
    /// </summary>
    /// <remarks>
    /// Pings find a connection the network lost without a word - an expired NAT entry, a peer that vanished - before a
    /// request waits on it for the caller's whole timeout; they cost a frame each way per silent delay. Any frame from
    /// the server restarts the delay. HTTP/1.1 connections never ping.
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below one second other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>.</exception>
    public TimeSpan KeepAlivePingDelay
    {
        get => _keepAlivePingDelay;
        set => _keepAlivePingDelay = PingWindow(value);
    }

    private TimeSpan _keepAlivePingDelay = Timeout.InfiniteTimeSpan;

    /// <summary>
    /// How long the workers engine waits for a keep-alive ping's ACK (<see cref="KeepAlivePingDelay"/>) before it
    /// takes the connection for broken; default 20 s, as .NET's <c>SocketsHttpHandler.KeepAlivePingTimeout</c>.
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or anything past <see cref="int.MaxValue"/> milliseconds: about 49 days, the most the library's window holds - in practice the ACK
    /// is awaited without end, and no other ping goes meanwhile.
    /// </summary>
    /// <remarks>
    /// Only the ping's ACK ends the wait, as in .NET's handler - other frames do not. A broken connection closes: its
    /// requests fail with an <see cref="HttpRequestException"/>, except the ones a broken connection may send again -
    /// a request of an idempotent method (GET, HEAD, PUT, DELETE, OPTIONS, TRACE), not a streamed upload, whose answer
    /// had not begun, on a connection that had answered before -, which go on a new connection; new requests open one
    /// too. Pings never keep
    /// an unused connection open, and a ping that went is awaited whatever the policy: a connection whose last request
    /// ended before the ACK still breaks when it does not come.
    /// <para>A ping goes behind what waits to be sent, and of an upload some megabytes may. While the server takes any of these its time begins anew, so
    /// that a slow line does not pass for a dead one (.NET's handler counts from when it wrote the ping). A server that is gone takes nothing and is found
    /// within the one time; one whose program hangs while an upload goes out, within two.</para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below one second other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>.</exception>
    public TimeSpan KeepAlivePingTimeout
    {
        get => _keepAlivePingTimeout;
        set => _keepAlivePingTimeout = PingWindow(value);
    }

    private TimeSpan _keepAlivePingTimeout = TimeSpan.FromSeconds(20);

    /// <summary>
    /// When an HTTP/2 connection pings (<see cref="KeepAlivePingDelay"/>): <see cref="HttpKeepAlivePingPolicy.Always"/>,
    /// the default as .NET's <c>SocketsHttpHandler.KeepAlivePingPolicy</c>, while it waits in the pool too;
    /// <see cref="HttpKeepAlivePingPolicy.WithActiveRequests"/> only while a request is open on it.
    /// </summary>
    /// <remarks>Footgun: with a delay set, the default keeps every pooled connection talking - a frame each way per
    /// delay for as long as it idles - yet never keeps it open: <see cref="IdleTimeout"/> still closes it, counted from
    /// its last request. <see cref="HttpKeepAlivePingPolicy.WithActiveRequests"/> spares idle connections the pings
    /// (and finds one the network lost only when a request is on it).</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set to a value <see cref="HttpKeepAlivePingPolicy"/> does not
    /// define.</exception>
    public HttpKeepAlivePingPolicy KeepAlivePingPolicy
    {
        get => _keepAlivePingPolicy;
        set => _keepAlivePingPolicy = Enum.IsDefined(value)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "HttpKeepAlivePingPolicy.Always or .WithActiveRequests");
    }

    /// <summary>.NET's own default (its HttpConnectionSettings): C3c's design assumed WithActiveRequests, and this
    /// class's test against SocketsHttpHandler found Always.</summary>
    private HttpKeepAlivePingPolicy _keepAlivePingPolicy = HttpKeepAlivePingPolicy.Always;

    /// <summary>
    /// Whether every worker of the workers engine sends an HTTP/2 origin's requests over a connection of its own (true),
    /// rather than all of them going to one worker's connection (the default, false): one HTTP/2 connection per origin,
    /// as .NET's own handler keeps and as RFC 9113 9.1 asks of a client. Set it for one origin's large downloads on many
    /// cores: measured on four workers against SocketsHttpHandler (2026-12-19), one connection per worker read
    /// 1 MiB answers 1.29 times faster (1,773 a second against 1,379: four threads read them, not one) at 20% more CPU
    /// an octet, and cost more CPU a request than the default in every other scenario - 1.59 times more on small answers
    /// with many in flight. No counterpart in <see cref="System.Net.Http.SocketsHttpHandler"/>, which has no workers.
    /// </summary>
    /// <remarks>
    /// Under the default,
    /// one worker carries all of an origin's HTTP/2 requests - its thread is their ceiling -, and past the server's
    /// stream limit requests wait for a stream unless <see cref="EnableMultipleHttp2Connections"/> opens more
    /// connections on that worker (within <see cref="MaxConnectionsPerOrigin"/> whole); with this option each worker
    /// keeps its own connections, within its share of <see cref="MaxConnectionsPerOrigin"/>. (C5) A limit without a connection for each worker leaves the default as it is, and so does one with fewer than 64 for each where the
    /// request allows HTTP/1.1 as well (<see cref="HttpVersionPolicy.RequestVersionOrLower"/>), whose connections it has to count. HTTP/1.1 origins are not
    /// affected either way, nor an origin whose server chose HTTP/1.1 when offered h2: from its first such answer on, its
    /// requests go as HTTP/1.1, spread over the workers, as .NET's handler stops offering h2 to it. HTTP/3's requests
    /// follow it too, over a connection an origin or a connection a worker. The blocking engine speaks HTTP/1.1 alone and
    /// ignores it.
    /// Footgun: an origin then sees one connection per worker - against RFC 9113 9.1's "SHOULD NOT open more than one" -,
    /// and a server that limits each client's connections may refuse the ones past its limit.
    /// </remarks>
    public bool Http2ConnectionPerWorker { get; set; }

    /// <summary>
    /// How many redirects a request follows, one after another; 50 by default, as .NET's handler. 0 follows none: a 3xx answer is
    /// handed back as it came, its Location the caller's to read. Past the limit the last 3xx answer is handed back, not an exception.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Handed back too, whatever the limit: a redirect from https to http, one that names a user or another scheme than http and https, and one without a Location.
    /// </para>
    /// <para>
    /// Footgun: a server chooses where a redirect leads. In a program that fetches addresses other people give it, a stranger's answer
    /// can lead to one inside its network that no stranger can reach: set 0 there, and judge each Location before following it.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 0.</exception>
    public int MaxRedirects
    {
        get => _maxRedirects;
        set => _maxRedirects = value >= 0
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "0 (none followed) or more");
    }

    /// <summary>50: SocketsHttpHandler's own.</summary>
    private int _maxRedirects = 50;

    /// <summary>
    /// The cookies: kept from every answer and sent back where they belong, in HttpAsm's own store.
    /// A new one by default, as .NET's handler keeps cookies by default; null keeps none and sends none. Give one store
    /// to several handlers to share what they know, or keep a reference to read a session's cookie.
    /// </summary>
    /// <remarks>
    /// Footgun, .NET's own: one handler sends one set of cookies, whoever asks. A web server that shares a client among its users sends
    /// one user's session with the next user's request: set null there.
    /// </remarks>
    public HttpAsmCookies? Cookies { get; set; } = new();

    /// <summary>
    /// The content codings undone for the caller: gzip, deflate, Brotli and Zstandard, all of them by default,
    /// where .NET's handler undoes none until asked. A request then says that it takes them, and its
    /// answer's content is read as plain octets, without the Content-Encoding and Content-Length that spoke of the coded ones.
    /// <see cref="DecompressionMethods.None"/> asks for none and undoes none.
    /// </summary>
    /// <remarks>
    /// <para>
    /// While nobody set this, what a program did not ask for is kept from surprising it: a request that names its own Accept-Encoding
    /// gets its answer as it came. Once set, whatever to, the rule is .NET's: every answer in one of these codings is decoded,
    /// whatever the request said, and what the request does not name is added to its Accept-Encoding. Either way a request for a range
    /// asks for no coding unless it names one itself, and a part (206) is never decoded: a part of coded octets decodes to nothing.
    /// </para>
    /// <para>
    /// A content that cannot be decoded fails where it is read, and so does one that ends in the middle, which .NET's handler hands over
    /// as if it were whole. While nobody set this, as any broken answer: an <see cref="HttpRequestException"/> from
    /// <see cref="HttpClient"/>'s methods, an <see cref="HttpIOException"/> from the content's stream. Once set, as .NET's handler:
    /// an <see cref="InvalidDataException"/> from both.
    /// </para>
    /// <para>
    /// Footgun: a few coded octets can stand for millions. Nothing is decoded before it is read, so a program that reads a stranger's
    /// answer bounds how much it reads: <see cref="HttpClient.MaxResponseContentBufferSize"/> counts the decoded octets.
    /// </para>
    /// <para>
    /// The type is .NET's; <c>Zstandard</c> is a member of it from .NET 11 on, and 8 under .NET 10, where
    /// <see cref="DecompressionMethods.All"/> means it too.
    /// </para>
    /// </remarks>
    public DecompressionMethods Decompression
    {
        get => _decompression ?? DecompressionMethods.All;
        set => _decompression = value;
    }

    /// <summary>Null while nobody set <see cref="Decompression"/>: the codings are the same as All's, the rule is not.</summary>
    private DecompressionMethods? _decompression;

    /// <summary>(C5) Whether a program chose <see cref="Decompression"/> itself: then .NET's rule holds for a request that names its own
    /// Accept-Encoding.</summary>
    internal bool DecompressionIsSet => _decompression is not null;

    /// <summary>(C5) What the engines write into the head of a request that says nothing of codings itself (<see cref="Internal.RequestScratch.Encode"/>): every coding, while nobody set
    /// <see cref="Decompression"/>; null once somebody did, for the stage then puts them into the request's own message, as .NET's handler does.</summary>
    internal string? AskedCodings => DecompressionIsSet ? null : DecompressionHandler.Everything;

    /// <summary>
    /// What answers a server that asks who is there (401): null, the default, leaves the 401 to the caller. A
    /// <see cref="CredentialCache"/> ties each credential to a place and a scheme.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The strongest scheme is answered that the server offers and these have something for: Negotiate, NTLM, Digest, Basic, the names by which
    /// <see cref="ICredentials.GetCredential"/> is asked. A 401 that comes again after the answer is the response. What was sent never shows in
    /// <see cref="HttpResponseMessage.RequestMessage"/>, so a log of a request shows no password.
    /// </para>
    /// <para>
    /// Footgun, .NET's own: a <see cref="NetworkCredential"/> given here directly is for any server that asks, whoever it is, and one that asks for
    /// Basic is told the password. Only a <see cref="CredentialCache"/> is asked again after a redirect.
    /// </para>
    /// <para>
    /// Footgun, .NET's own: NTLM and Negotiate prove who is at the other end of a connection, and any later request of the handler's may go over it. A
    /// program that asks in the name of several users gives each a handler.
    /// </para>
    /// </remarks>
    public ICredentials? Credentials { get; set; }

    /// <summary>
    /// Whether <see cref="Credentials"/> go with a request before the server asks, once it asked for them at that place: it saves
    /// the 401 and the second request each time. False by default, as in .NET's handler; the first request to a place goes without
    /// either way.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Basic's go with every request in and below the folder of the path that took them; Digest's, which .NET's handler never sends unasked, with every
    /// request to the space that the server named, or to its whole origin. NTLM and Negotiate need no such setting: their connection stays the user's. A
    /// request with an Authorization field of its own goes as it is, where .NET's handler writes over it.
    /// </para>
    /// <para>
    /// What a program takes out of its <see cref="CredentialCache"/> is sent no more. An <see cref="ICredentials"/> of its own is asked at a challenge
    /// alone, so what that one gave goes on being sent until a server refuses it.
    /// </para>
    /// </remarks>
    public bool PreAuthenticate { get; set; }

    /// <summary>
    /// What stands between the handler and the servers: null for nothing. While nobody set it, the system's -
    /// <see cref="HttpClient.DefaultProxy"/>, which reads HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and NO_PROXY - as for .NET's handler.
    /// A <see cref="WebProxy"/> brings its own credentials.
    /// </summary>
    /// <remarks>
    /// <para>
    /// It is asked for each request, a redirect's too, where that one leads (<see cref="IWebProxy.IsBypassed"/>, then <see cref="IWebProxy.GetProxy"/>); the
    /// address it names says how the proxy is spoken to: http, https, socks4, socks4a, socks5 or socks5h, curl's name for the same. The proxy looks the server's name up, not this
    /// machine, except for socks4, which knows addresses alone. HTTP/3 goes through no proxy.
    /// </para>
    /// <para>
    /// Footguns, .NET's own: an <see cref="IWebProxy"/> that throws means no proxy, and the request goes to the server directly; a user and a password in the
    /// proxy's address are not read (set <see cref="IWebProxy.Credentials"/>). An http request that an HTTP proxy passes on can be read and
    /// changed there; an https one cannot, for its TLS connection ends at the server.
    /// </para>
    /// <para>
    /// <see cref="HttpAsmClientEngine.Blocking"/> goes through no proxy: a request that has one before it is refused there.
    /// </para>
    /// </remarks>
    public IWebProxy? Proxy
    {
        get => _proxyIsSet ? _proxy : HttpClient.DefaultProxy;
        set => (_proxy, _proxyIsSet) = (value, true);
    }

    /// <summary>What <see cref="Proxy"/> was set to; nothing while <see cref="_proxyIsSet"/> is false.</summary>
    private IWebProxy? _proxy;

    /// <summary>False until <see cref="Proxy"/> is set: the system's is looked up at the first request, not when options are made.</summary>
    private bool _proxyIsSet;

    /// <summary>(C5) Whether a program chose <see cref="Proxy"/> itself, null included.</summary>
    internal bool ProxyIsSet => _proxyIsSet;

    /// <summary>
    /// What answers a proxy that asks who is there (407, or a SOCKS server's user name and password) and has no credentials of its own
    /// (<see cref="IWebProxy.Credentials"/> null): the system's, whose settings seldom name a user, and one set as <see cref="Proxy"/> without any, as in .NET's
    /// handler. Null, the default: nothing answers it.
    /// </summary>
    /// <remarks>Footgun, .NET's own: which object answers, the proxy's own or this one, is settled at the handler's first request, and another one put into the proxy later
    /// is not seen. A password that has to change while the handler runs belongs in a <see cref="CredentialCache"/>, whose entry can be taken out and put in anew.</remarks>
    public ICredentials? DefaultProxyCredentials { get; set; }

    /// <summary>(C3c) A keep-alive ping's window checked as .NET's handler checks its own - at least one second, or
    /// infinite. (C5: one that is longer than the library's millisecond fields hold is <see cref="IsEndless"/>; it was refused until 2026-12-25.)</summary>
    /// <param name="value">The span.</param>
    /// <returns><paramref name="value"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Below one second other than infinite.</exception>
    private static TimeSpan PingWindow(TimeSpan value) =>
        value == Timeout.InfiniteTimeSpan || value >= TimeSpan.FromSeconds(1)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "at least one second, or Timeout.InfiniteTimeSpan");

    /// <summary>(C1) One of the pool's two windows checked as .NET's handler checks them: zero, infinite, or any positive span. (C5: one that is longer than the library's millisecond fields hold is <see cref="IsEndless"/>; it was refused until
    /// 2026-12-25.)</summary>
    /// <param name="value">The span.</param>
    /// <returns><paramref name="value"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Negative other than infinite.</exception>
    private static TimeSpan PoolWindow(TimeSpan value) =>
        value == Timeout.InfiniteTimeSpan || value >= TimeSpan.Zero
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "zero, positive, or Timeout.InfiniteTimeSpan");

    /// <summary>
    /// (C5) Whether a window has no end that anybody would live to see: it is infinite, or longer than <see cref="int.MaxValue"/> milliseconds, 24 days, which is as far as .NET counts a wait and half of what the library's fields hold.
    /// <see cref="TimeSpan.MaxValue"/> is how many programs write "never"; .NET's handler takes it for the pool's windows and the pings' (its other three it bounds as <see cref="Window"/> does), and so an engine reads it as infinite there.
    /// </summary>
    /// <param name="window">The option's value.</param>
    /// <returns>True: the engine uses what the library's field has for "none".</returns>
    internal static bool IsEndless(TimeSpan window) => window == Timeout.InfiniteTimeSpan || window.TotalMilliseconds > int.MaxValue;

    /// <summary>(C1) A window option's value checked: zero, infinite, or a positive span the library's millisecond
    /// fields hold.</summary>
    /// <param name="value">The span.</param>
    /// <returns><paramref name="value"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Negative other than infinite, or past <see cref="int.MaxValue"/>
    /// milliseconds.</exception>
    private static TimeSpan Window(TimeSpan value) =>
        value == Timeout.InfiniteTimeSpan || (value >= TimeSpan.Zero && value.TotalMilliseconds <= int.MaxValue)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "zero, positive, or Timeout.InfiniteTimeSpan");

    /// <summary>(C1) Whether a connection may carry more than one request: not when either window is zero.</summary>
    internal bool ReusesConnections => _idleTimeout != TimeSpan.Zero && _connectionLifetime != TimeSpan.Zero;

    /// <summary>A copy, so a handler holds values its caller can no longer change (the TLS roots' octets read now).</summary>
    /// <returns>A new options object with the same values.</returns>
    /// <exception cref="ArgumentException"><see cref="Tls"/>'s <see cref="HttpAsmTlsOptions.TrustedRoots"/> is an empty
    /// collection.</exception>
    /// <exception cref="ObjectDisposedException">A certificate among the trusted roots was disposed.</exception>
    internal HttpAsmClientOptions Clone() => new()
    {
        _maxConnectionsPerOrigin = _maxConnectionsPerOrigin,
        _connectTimeout = _connectTimeout,
        _workers = _workers,
        _engine = _engine,
        _tls = _tls.Snapshot(),
        _idleTimeout = _idleTimeout,
        _connectionLifetime = _connectionLifetime,
        _ioBackend = _ioBackend,
        _maxResponseDrainSize = _maxResponseDrainSize,
        _responseDrainTimeout = _responseDrainTimeout,
        _expect100ContinueTimeout = _expect100ContinueTimeout,
        EnableMultipleHttp2Connections = EnableMultipleHttp2Connections,
        EnableMultipleHttp3Connections = EnableMultipleHttp3Connections,
        EnableEarlyData = EnableEarlyData,
        _keepAlivePingDelay = _keepAlivePingDelay,
        _keepAlivePingTimeout = _keepAlivePingTimeout,
        _keepAlivePingPolicy = _keepAlivePingPolicy,
        Http2ConnectionPerWorker = Http2ConnectionPerWorker,
        _maxRedirects = _maxRedirects,
        Cookies = Cookies,                          // the same store: a program reads there what the handler kept
        _decompression = _decompression,
        Credentials = Credentials,                  // the program's own object, asked at each challenge
        PreAuthenticate = PreAuthenticate,
        _proxy = _proxy,
        _proxyIsSet = _proxyIsSet,
        DefaultProxyCredentials = DefaultProxyCredentials,
    };
}

/// <summary>
/// The interfaces the workers engine's event loops can wait on (<see cref="HttpAsmClientOptions.IoBackend"/>): the two that the
/// library's server has, whose default was chosen between them by measurement.
/// </summary>
public enum HttpAsmIoBackend
{
    /// <summary>epoll, the default: one epoll instance per worker, readiness then non-blocking calls.</summary>
    Epoll,

    /// <summary>io_uring: each worker on its own ring (polls and calls submitted in batches); epoll where the kernel
    /// refuses a ring (an old kernel, a container's seccomp profile).</summary>
    IoUring,
}

/// <summary>
/// The engines an <see cref="HttpAsmHandler"/> can carry its requests with, each the cheaper one for its kind of program:
/// <see cref="Workers"/> where requests are in flight together, <see cref="Blocking"/> where one follows the other. Only the first speaks
/// HTTP/2 and HTTP/3, goes through proxies and hands an answer over before all of it is there.
/// </summary>
public enum HttpAsmClientEngine
{
    /// <summary>
    /// HttpAsm's own event loops, the default: each request is handed from the caller's thread to one of the handler's
    /// worker threads, which sends it over that worker's pooled connections and builds the answer there; the caller's
    /// continuation then runs on .NET's thread pool. The cheapest with requests in flight together: with 32 small ones
    /// over HTTP/1.1 in the clear it took 1.2 to 1.7 times less CPU a request than SocketsHttpHandler (two machines, December 2026). One
    /// request at a time in the clear costs 1.1 to 1.2 times SocketsHttpHandler's CPU, since each request crosses to
    /// the worker and back (two thread wake-ups against one).
    /// </summary>
    Workers,

    /// <summary>
    /// The library's blocking HTTP/1.1 client, one per connection, each request's whole exchange one call on a .NET
    /// thread-pool thread: the cheapest when a process sends one request at a time - 1.3 times less CPU a
    /// request than SocketsHttpHandler in the clear, 1.9 times over TLS (December 2026). HTTP/1.1 only, in the clear or over TLS; HTTP/2 and HTTP/3, and the way through a proxy, are
    /// <see cref="Workers"/>' alone: a request that needs one of them throws <see cref="NotSupportedException"/> here.
    /// </summary>
    /// <remarks>
    /// <para>Footgun: every request in flight holds a thread-pool thread for its whole exchange, and the pool adds
    /// threads slowly - with 256 requests waiting 50 ms each on a slow origin, C0 measured 143 completed a second of
    /// the 5,120 the origin allowed, the CPU 1% busy. Choose it only where requests go one at a time.</para>
    /// <para>(C5) Footgun: an answer is read whole before the program sees its head, and held in memory till then. A server can make that 2 GB (<see cref="Array.MaxLength"/>); what is longer fails its request
    /// (<see cref="System.Net.Http.HttpRequestError.ConfigurationLimitExceeded"/>). Neither <see cref="System.Net.Http.HttpClient.MaxResponseContentBufferSize"/> nor reading the answer as a stream makes it less: no
    /// handler hears of the one, and the other begins when all of it is here. Choose <see cref="Workers"/> for servers that are not your own.</para>
    /// </remarks>
    Blocking,
}
