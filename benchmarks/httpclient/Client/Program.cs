// httpclient-bench - phase C0's load program (benchmarks/httpclient/README.md): one client kind against one URL,
// `concurrency` requests in flight for a warm-up, then a timed window; prints what the window completed and the CPU
// the whole process took in it, on one line, for httpclient.sh:
//   <kind> <requests> <octets> <failures> <cpu seconds> <wall seconds> <user seconds> <system seconds>
//   <minor faults> <voluntary switches> <involuntary switches> <allocated octets> <gen0 GCs> <gen1 GCs> <gen2 GCs>
// The last five are the window's from getrusage (every thread of the process, those that ended in it included): they
// say where a kind's CPU went - its own code or the kernel's, fresh pages touched, threads that slept and woke - which
// the cost alone cannot (the first C0 run, 2026-12-14 on worker1, left two of its results unexplained without them).
// Usage: httpclient-bench <kind> <url> <concurrency> <seconds> <expected octets> [warm-up seconds, default 2]
// <url> may list several targets, comma-separated - an absolute URL, then paths on the same origin - which each loop
// cycles through, request after request (C1's mixed scenario: one large answer among small ones). A target's expected
// octets are its /bytes/N's N; a target of another shape expects <expected octets>.
// HTTPCLIENT_BENCH_UPLOAD=N (C1's write side, 2026-12-14): every request is a POST of N octets instead - a
// ByteArrayContent over one shared array, as a caller posts a buffer it holds - whose answer must be N in decimal
// (httpasm-serve's POST /sink counts what came); the octets counted are the uploaded ones, so a per-octet cost is the
// request's side. HTTPCLIENT_BENCH_UPLOAD_CONTENT (M5's client, C2: streamed uploads, 2026-12-18) picks the content:
// bytes (the default, C1's ByteArrayContent), stream (a StreamContent over a MemoryStream of that array: its length
// known, so Content-Length - HttpAsmHandler's workers stream it in pieces) or chunked (a StreamContent over a stream
// that hides its length: chunked for every handler). (C5, 2026-12-26) flushed-M: a content that writes M octets at a time
// and flushes behind each write, as a program does that says something and wants it heard: a stream of gRPC's messages,
// a log. raw sends only bytes.
// HTTPCLIENT_BENCH_EXPECT=1 (C2: Expect: 100-continue, 2026-12-18): every request expects 100 (Continue)
// (DefaultRequestHeaders.ExpectContinue) - its head first, its body after the server's 100 (httpasm-serve sends one
// as its /sink starts reading the body), as .NET's handler and HttpAsmHandler's workers send it; raw is refused.
// Kinds:
//   sockets     HttpClient over .NET's own SocketsHttpHandler, its defaults (the rival).
//   alone       HttpClient over an in-memory handler answering at once: the client's own cost with no network.
//   raw         no HttpClient: raw sockets writing a fixed request and reading Content-Length answers - the floor of
//               .NET's socket I/O for the exchange, no HTTP library at all.
//   blocking    HttpClient over HttpAsmHandler, the library's blocking client on the thread pool
//               (HttpAsmClientEngine.Blocking, opt-in).
//   workers     HttpClient over HttpAsmHandler, HttpAsm's own worker (one, on the process's one CPU) carrying each
//               request posted to it over its pooled connections, answered on the worker (HttpAsmClientEngine.Workers,
//               the default).
//               (M5's client, C2) Since the owner's pick of 2026-12-18 workers streams every body: a read-ahead for
//               the caller's reads, fill reads for HttpClient's buffering. The shapes measured on the way left with the
//               measurement's decisions - workers-push, workers-pull and workers-pullahead with that pick, workers-whole
//               (C1's whole path) with the fill reads' run (benchmarks/results/2026-12-18-1308-httpclient.md); the
//               reports before then have them.
//   workers-perworker (C3e) workers with each worker's own HTTP/2 connection to the origin
//               (HttpAsmClientOptions.Http2ConnectionPerWorker, public since the owner's pick of 2026-12-19): the
//               connection model C3e measured against workers' default, one per origin.
//   workers-multi, sockets-multi (C3e) workers and sockets with EnableMultipleHttp2Connections: more connections past
//               the server's stream limit (sockets-multi has no TLS trust of its own: HTTP/2 in the clear alone).
// C0's third engine, netsockets (.NET's sockets with HttpAsm's HTTP/1.1 codec), was removed by the owner's pick after
// C0 (2026-12-14): the reports before then have it.
// HTTPCLIENT_BENCH_READ=N (C2, 2026-12-18): every request reads its body as a stream instead of whole - GetAsync with
// ResponseHeadersRead, then ReadAsync into one N-octet buffer of the loop's until the end, the octets counted and checked
// against the expected length - as a caller that streams a download does; HTTPCLIENT_BENCH_READ_DELAY_MS=M waits M ms
// after each read (a reader slower than the network). raw has no such mode.
// Every answer is checked: status 200 and exactly the expected octets; anything else counts as a failure, and a run
// with failures is no measurement (httpclient.sh refuses it).
// (C1's https, 2026-12-16) An https:// URL runs over TLS; HTTPCLIENT_BENCH_TRUST names the root every kind trusts
// (makecert's ca.pem, below), raw excepted - it has no TLS.
// (M5's client, C3e, 2026-12-19: C3's plan, "both models against SocketsHttpHandler's HTTP/2") HTTPCLIENT_BENCH_H2=1:
// every request is HTTP/2 alone - version 2.0 under RequestVersionExact, as SocketsHttpHandler and HttpAsmHandler both
// read it: by prior knowledge in the clear (h2c), over ALPN's h2 with TLS -, so no kind falls back to HTTP/1.1 unseen (a
// server that cannot speak it fails every request). raw and blocking speak HTTP/1.1 alone and are refused there.
// HTTPCLIENT_BENCH_WORKERS=N (default 1): the workers kinds' worker count - one on the process's one CPU ("1 core
// everywhere"), or as many as the CPUs httpclient.sh gives the process, where the two connection models differ: workers
// (the default since C3e's measurement: every request of the origin on one worker's one connection, as .NET's own
// handler keeps one) and workers-perworker (HttpAsmClientOptions.Http2ConnectionPerWorker: each worker its own
// connection). With one worker the two are the same work: their ratio is the run's noise.
// (M5's client, C4g, 2026-12-23: C4's plan, "measured against SocketsHttpHandler's HTTP/3") HTTPCLIENT_BENCH_H3=1: every
// request is HTTP/3 alone - version 3.0 under RequestVersionExact -, so no kind falls back to TCP unseen; https alone.
// sockets speaks it through System.Net.Quic, which is msquic: libmsquic.so.2 must be where the loader looks
// (LD_LIBRARY_PATH; httpclient.sh's MSQUIC), and a run without it ends at once, saying so. raw and blocking speak
// HTTP/1.1 alone and are refused there.
// (C5, 2026-12-25) HTTPCLIENT_BENCH_COUNT=<commands>,<answers> (httpclient.sh's COUNT=on): the two named pipes of a perf stat
// that is attached to this process with its events off. It is told to count when the timed window begins and to stop when it
// ends, so its counts are those of the window's requests: neither the start nor the warm-up is in them.
using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;

// (C1's https, 2026-12-16) httpclient-bench makecert <dir>: the https runs' certificates, made where they run (the
// measuring host has .NET but maybe no openssl): <dir>/ca.pem, the root the clients trust; <dir>/server.pem and
// <dir>/server.key, the leaf httpasm-serve presents (P-256, naming localhost and 127.0.0.1, valid a day back and thirty
// ahead). HTTPCLIENT_BENCH_TRUST=<dir>/ca.pem then makes every kind trust that root alone - SocketsHttpHandler through
// its chain policy (CustomRootTrust, no revocation check), HttpAsmHandler through HttpAsmTlsOptions.TrustedRoots - so
// both validate the same chain on every handshake.
if (args is ["makecert", var certDir])
{
    MakeCertificates(certDir);
    return 0;
}
var trustFile = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_TRUST");
using var trustRoot = string.IsNullOrEmpty(trustFile) ? null : X509Certificate2.CreateFromPem(File.ReadAllText(trustFile));

if (args.Length < 5)
{
    Console.Error.WriteLine("usage: httpclient-bench <kind> <url> <concurrency> <seconds> <expected octets> [warm-up seconds]");
    return 2;
}
var kind = args[0];
var concurrency = int.Parse(args[2]);
var seconds = double.Parse(args[3], System.Globalization.CultureInfo.InvariantCulture);
var expected = long.Parse(args[4]);
var warmup = args.Length > 5 ? double.Parse(args[5], System.Globalization.CultureInfo.InvariantCulture) : 2.0;
var upload = long.TryParse(Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_UPLOAD"), out var u) && u > 0 ? u : 0;
// (C2) A stream's reads: their buffer's size (0: the body read whole), and a pause after each.
var readSize = int.TryParse(Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_READ"), out var rs) && rs > 0 ? rs : 0;
var readDelay = int.TryParse(Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_READ_DELAY_MS"), out var rd) && rd > 0 ? rd : 0;
var targets = Target.Parse(args[1], expected, upload);
// The one array every upload sends (its octets are 'u': the server only counts them).
var uploadBody = upload > 0 ? Enumerable.Repeat((byte)'u', checked((int)upload)).ToArray() : [];
// (C2) The upload's content: bytes, stream or chunked; (C5) or messages of so many octets, each flushed (above).
var uploadContent = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_UPLOAD_CONTENT") is { Length: > 0 } c ? c : "bytes";
var message = uploadContent.StartsWith("flushed-", StringComparison.Ordinal) && int.TryParse(uploadContent.AsSpan(8), out var mo) && mo > 0 ? mo : 0;
if (message == 0 && uploadContent is not ("bytes" or "stream" or "chunked"))
{
    Console.Error.WriteLine($"httpclient-bench: HTTPCLIENT_BENCH_UPLOAD_CONTENT={uploadContent}: bytes, stream, chunked or flushed-N");
    return 2;
}
// (C3e) HTTP/2 alone for every request, and the workers kinds' worker count (above).
var http2 = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_H2") == "1";
var workerCount = int.TryParse(Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_WORKERS"), out var wc) && wc > 0 ? wc : 1;
// (C4g) HTTP/3 alone for every request (above).
var http3 = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_H3") == "1";
if ((http2 || http3) && kind is "raw" or "blocking")
{
    Console.Error.WriteLine($"httpclient-bench: {kind} speaks HTTP/1.1 alone - leave it out of an HTTP/2 or HTTP/3 run");
    return 2;
}
if (http3 && (http2 || trustRoot is null))
{
    Console.Error.WriteLine("httpclient-bench: HTTPCLIENT_BENCH_H3 is one version alone, over https with HTTPCLIENT_BENCH_TRUST's root");
    return 2;
}
if (http3 && kind == "sockets" && !(OperatingSystem.IsLinux() && QuicConnection.IsSupported))
{
    // Every request would fail with a PlatformNotSupportedException that names no library.
    Console.Error.WriteLine("httpclient-bench: .NET finds no libmsquic.so.2 it can use, so SocketsHttpHandler has no HTTP/3 here (LD_LIBRARY_PATH)");
    return 2;
}

// (C5) What lies above the connection, set alike for both handlers, so that neither does work the other is spared. HTTPCLIENT_BENCH_DECOMPRESS=1: every
// content coding undone; =default: so too, but by HttpAsmHandler's rule while nobody set its option, which asks for the codings in the request's head and
// leaves its message alone (.NET's handler has no such rule: it is set as for 1). HTTPCLIENT_BENCH_CREDENTIALS=1: a user and a password for any server, sent ahead once a place asked for them
// (PreAuthenticate); =asked: not sent ahead, so that each request is refused first. HTTPCLIENT_BENCH_PROXY=<uri>: every request through that proxy; without it neither handler asks the system for one;
// =default: nothing is set, so both ask the system's for each request, as they do for a program that says nothing of proxies.
// Redirects are followed and cookies kept by both handlers' defaults. HTTPCLIENT_BENCH_CONNECTIONS=N: at most N connections to the server (MaxConnectionsPerServer, MaxConnectionsPerOrigin); without it no limit, as both have by default.
var decompressByDefault = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_DECOMPRESS") == "default";
var decompress = decompressByDefault || Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_DECOMPRESS") == "1";
var ahead = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_CREDENTIALS") == "1";
var credentials = ahead || Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_CREDENTIALS") == "asked" ? new NetworkCredential("bench", "a password of some length") : null;
var systemsProxy = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_PROXY") == "default";
var proxy = !systemsProxy && Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_PROXY") is { Length: > 0 } p ? new WebProxy(p) : null;
var connections = int.TryParse(Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_CONNECTIONS"), out var most) && most > 0 ? most : int.MaxValue;

long requests = 0, octets = 0, failures = 0;
using var stop = new CancellationTokenSource();
// A loop is given its own number: it starts at that target, so several loops spread over a mixed list at once.
Func<int, CancellationToken, Task> loop;
HttpClient? client = null;
switch (kind)
{
    case "sockets":
        // (C1's https) With a trust file, the root alone is trusted, revocation not checked (a private root has no
        // CRL): the same judgement HttpAsmHandler makes, so neither side skips work the other does.
        client = new HttpClient(trustRoot is null
            ? Above(new SocketsHttpHandler())
            : Above(new SocketsHttpHandler
            {
                SslOptions = new SslClientAuthenticationOptions
                {
                    CertificateChainPolicy = new X509ChainPolicy
                    {
                        TrustMode = X509ChainTrustMode.CustomRootTrust,
                        CustomTrustStore = { trustRoot },
                        RevocationMode = X509RevocationMode.NoCheck,
                    },
                },
            }));
        break;
    case "alone":
        client = new HttpClient(new AloneHandler((int)expected));
        break;
    case "blocking":
        client = new HttpClient(new HttpAsmHandler(AboveOurs(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Blocking, Tls = Trust(trustRoot) })));
        break;
    case "workers":
        // One worker by default: the process is held to one CPU ("1 core everywhere"), so a second loop would only
        // share it. (C3e) HTTPCLIENT_BENCH_WORKERS gives one per CPU when the process has more.
        client = new HttpClient(new HttpAsmHandler(AboveOurs(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Workers, Workers = workerCount, Tls = Trust(trustRoot) })));
        break;
    case "workers-perworker":
    case "workers-multi":
        // (C3e) workers-perworker: the HTTP/2 connection model other than the default, measured beside it - every worker
        // sends the origin's requests over a connection of its own (Http2ConnectionPerWorker), where the
        // default posts them all to one worker's one connection (HTTPASM_UPSTREAM_ONE_WORKER), as .NET's handler keeps
        // one. workers-multi: the default model with EnableMultipleHttp2Connections - past the server's stream limit
        // that worker opens more connections, as .NET's handler does under the same option (sockets-multi). HTTP/1.1
        // requests are not affected by either - only an HTTP/2 run (HTTPCLIENT_BENCH_H2) tells them apart.
        client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Engine = HttpAsmClientEngine.Workers,
            Workers = workerCount,
            Tls = Trust(trustRoot),
            Http2ConnectionPerWorker = kind == "workers-perworker",
            EnableMultipleHttp2Connections = kind == "workers-multi",
        }));
        break;
    case "sockets-multi":
        // (C3e) SocketsHttpHandler with EnableMultipleHttp2Connections: more HTTP/2 connections past the server's stream
        // limit - the rival of workers-multi. HTTP/2 runs alone use it (no TLS trust is set: an h2c run).
        client = new HttpClient(new SocketsHttpHandler { EnableMultipleHttp2Connections = true });
        break;
    case "raw":
        // raw writes and reads octets on a plain socket: no TLS (httpclient.sh leaves it out of https runs)
        if (trustRoot is not null)
        {
            Console.Error.WriteLine("httpclient-bench: raw has no TLS - leave it out of an https run");
            return 2;
        }
        break;
    default:
        Console.Error.WriteLine($"httpclient-bench: no kind named {kind}");
        return 2;
}
// (C5) What HTTPCLIENT_BENCH_DECOMPRESS, _CREDENTIALS, _PROXY and _CONNECTIONS ask for, on .NET's handler and on ours: the same settings, whatever either has by default.
SocketsHttpHandler Above(SocketsHttpHandler handler)
{
    handler.MaxConnectionsPerServer = connections;
    handler.AutomaticDecompression = decompress ? DecompressionMethods.All : DecompressionMethods.None;
    (handler.Credentials, handler.PreAuthenticate) = (credentials, ahead);
    if (!systemsProxy)
        (handler.Proxy, handler.UseProxy) = (proxy, proxy is not null);
    return handler;
}
HttpAsmClientOptions AboveOurs(HttpAsmClientOptions options)
{
    options.MaxConnectionsPerOrigin = connections;
    if (!decompressByDefault)
        options.Decompression = decompress ? DecompressionMethods.All : DecompressionMethods.None;
    (options.Credentials, options.PreAuthenticate) = (credentials, ahead);
    if (!systemsProxy)
        options.Proxy = proxy;
    return options;
}
// (C1, 2026-12-16) HTTPCLIENT_BENCH_CLOSE=1: every request carries Connection: close, so each goes on a connection of
// its own - over https, a full handshake and the chain's validation each - for httpclient.sh's connect scenario.
// raw has no such mode (its fixed request keeps the connection).
if (Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_CLOSE") == "1")
{
    if (client is null)
    {
        Console.Error.WriteLine("httpclient-bench: raw keeps its connection - leave it out of the connect scenario");
        return 2;
    }
    client.DefaultRequestHeaders.ConnectionClose = true;
}
// (C3e) HTTP/2 alone: every request HttpClient makes - GetByteArrayAsync's, GetAsync's and PostAsync's take these
// defaults - is version 2.0 that may not go lower (prior knowledge in the clear, ALPN's h2 over TLS), for every handler
// alike. alone answers in memory whatever the version: its floor stays the client's own cost.
// (C4g) and HTTP/3 alone, version 3.0, likewise.
if ((http2 || http3) && client is not null)
{
    client.DefaultRequestVersion = http3 ? HttpVersion.Version30 : HttpVersion.Version20;
    client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
}
// (C2: Expect: 100-continue) Every request expects 100 (Continue): the head first, the body after the server's word.
if (Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_EXPECT") == "1")
{
    if (client is null)
    {
        Console.Error.WriteLine("httpclient-bench: raw sends no expectation - leave it out of an expect scenario");
        return 2;
    }
    client.DefaultRequestHeaders.ExpectContinue = true;
}
if (readSize > 0 && client is null)
{
    Console.Error.WriteLine("httpclient-bench: raw reads bodies whole - leave it out of a stream-reading scenario");
    return 2;
}
if (uploadContent != "bytes" && client is null)
{
    Console.Error.WriteLine("httpclient-bench: raw sends only bytes - leave it out of a streamed-upload scenario");
    return 2;
}
if (client is not null && readSize > 0)
{
    // (C2) A stream-reading caller: the response at its head, the body read in the loop's own buffer as it comes, the
    // octets counted. The buffer is the loop's, made once, as a downloading caller reuses one.
    loop = async (start, token) =>
    {
        var readBuffer = new byte[readSize];
        for (var next = start; !token.IsCancellationRequested; next++)
        {
            var target = targets[next % targets.Length];
            try
            {
                long length = -1;
                using (var response = await client.GetAsync(target.Uri, HttpCompletionOption.ResponseHeadersRead, token))
                {
                    if (response.StatusCode == HttpStatusCode.OK)
                    {
                        await using var stream = await response.Content.ReadAsStreamAsync(token);
                        length = 0;
                        int n;
                        while ((n = await stream.ReadAsync(readBuffer, token)) > 0)
                        {
                            length += n;
                            if (readDelay > 0)
                                await Task.Delay(readDelay, token);
                        }
                    }
                }
                if (length == target.Expected)
                {
                    Interlocked.Increment(ref requests);
                    Interlocked.Add(ref octets, length);
                }
                else
                    Interlocked.Increment(ref failures);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                if (Interlocked.Increment(ref failures) <= 3)
                    Console.Error.WriteLine($"httpclient-bench: {e.GetType().Name}: {e.Message}");
            }
        }
    };
}
else if (client is not null)
{
    // GetByteArrayAsync: the everyday way to read an answer whole, one copy of the body for every handler (it
    // reads the content's stream into an array of the announced length). An upload is PostAsync with the shared
    // array, its answer read the same way and compared with the count it must give.
    loop = async (start, token) =>
    {
        for (var next = start; !token.IsCancellationRequested; next++)
        {
            var target = targets[next % targets.Length];
            try
            {
                byte[] body;
                if (upload > 0)
                {
                    // (C2) The content as HTTPCLIENT_BENCH_UPLOAD_CONTENT says: the shared array itself, or a stream over
                    // it - of known length (a MemoryStream), or hiding it (chunked); (C5) or messages, each flushed.
                    HttpContent content = uploadContent switch
                    {
                        _ when message > 0 => new FlushedContent(uploadBody, message),
                        "stream" => new StreamContent(new MemoryStream(uploadBody, writable: false)),
                        "chunked" => new StreamContent(new HiddenLengthStream(uploadBody)),
                        _ => new ByteArrayContent(uploadBody),
                    };
                    using var response = await client.PostAsync(target.Uri, content, token);
                    body = response.StatusCode == HttpStatusCode.OK ? await response.Content.ReadAsByteArrayAsync(token) : [];
                }
                else
                    body = await client.GetByteArrayAsync(target.Uri, token);
                if (target.Answer is { } answer ? body.AsSpan().SequenceEqual(answer) : body.Length == target.Expected)
                {
                    Interlocked.Increment(ref requests);
                    Interlocked.Add(ref octets, upload > 0 ? upload : body.Length);
                }
                else
                    Interlocked.Increment(ref failures);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                if (Interlocked.Increment(ref failures) <= 3)
                    Console.Error.WriteLine($"httpclient-bench: {e.GetType().Name}: {e.Message}");
            }
        }
    };
}
else
{
    loop = (start, token) => RawLoopAsync(targets, start, token, length =>
    {
        Interlocked.Increment(ref requests);
        Interlocked.Add(ref octets, upload > 0 ? upload : length);
    }, () => Interlocked.Increment(ref failures));
}

// (C5) Before the load begins: perf is attached to the threads there are now, and counts those that they make.
using var counter = Environment.GetEnvironmentVariable("HTTPCLIENT_BENCH_COUNT") is { Length: > 0 } pipes ? new Counter(pipes) : null;
var tasks = Enumerable.Range(0, concurrency).Select(i => Task.Run(() => loop(i, stop.Token))).ToArray();
// The warm-up runs the same load: the JIT's tiers settle and the pools fill before anything is counted.
await Task.Delay(TimeSpan.FromSeconds(warmup));
var process = Process.GetCurrentProcess();
process.Refresh();
var cpu0 = process.TotalProcessorTime;
var usage0 = Usage.Read();
// The managed heap's share of the window: what was allocated, and how many collections of each generation it
// cost - C1's buffer study found a kind's page faults to be the collector freeing and recommitting large-object
// memory, so these say whose allocations drive it.
long allocated0 = GC.GetTotalAllocatedBytes(precise: false);
int gen0Collections0 = GC.CollectionCount(0), gen1Collections0 = GC.CollectionCount(1), gen2Collections0 = GC.CollectionCount(2);
counter?.Tell("enable");
long r0 = Interlocked.Read(ref requests), o0 = Interlocked.Read(ref octets);
var wall = Stopwatch.StartNew();
await Task.Delay(TimeSpan.FromSeconds(seconds));
process.Refresh();
var cpu1 = process.TotalProcessorTime;
var usage1 = Usage.Read();
long allocated1 = GC.GetTotalAllocatedBytes(precise: false);
int gen0Collections1 = GC.CollectionCount(0), gen1Collections1 = GC.CollectionCount(1), gen2Collections1 = GC.CollectionCount(2);
long r1 = Interlocked.Read(ref requests), o1 = Interlocked.Read(ref octets), f1 = Interlocked.Read(ref failures);
var elapsed = wall.Elapsed.TotalSeconds;
counter?.Tell("disable");
stop.Cancel();
try
{
    await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(10));
}
catch (TimeoutException)
{
    // A loop stuck in a request past the window changes nothing measured; the process ends anyway.
}
// Requests, octets and CPU are the window's; failures are the whole run's, the warm-up's included: one failure
// anywhere makes the run no measurement, so none may hide before the window.
Console.WriteLine(string.Create(System.Globalization.CultureInfo.InvariantCulture,
    $"{kind} {r1 - r0} {o1 - o0} {f1} {(cpu1 - cpu0).TotalSeconds:F4} {elapsed:F4} " +
    $"{usage1.User - usage0.User:F4} {usage1.System - usage0.System:F4} {usage1.MinorFaults - usage0.MinorFaults} " +
    $"{usage1.VoluntarySwitches - usage0.VoluntarySwitches} {usage1.InvoluntarySwitches - usage0.InvoluntarySwitches} " +
    $"{allocated1 - allocated0} {gen0Collections1 - gen0Collections0} {gen1Collections1 - gen1Collections0} {gen2Collections1 - gen2Collections0}"));
client?.Dispose();
return 0;

// (C1's https) HttpAsmHandler's TLS options for a run: the trust file's root alone, or the defaults (the system's
// anchors; an http run never reads them).
static HttpAsmTlsOptions Trust(X509Certificate2? root) => new() { TrustedRoots = root is null ? null : [root] };

// (C1's https) makecert's work: a P-256 root, and a P-256 leaf it signs for localhost and 127.0.0.1 (serverAuth),
// written as PEM - ca.pem (the root), server.pem (the leaf), server.key (its PKCS#8 key, which httpasm-serve's --key
// reads). Throws IOException when the directory cannot be written.
static void MakeCertificates(string dir)
{
    Directory.CreateDirectory(dir);
    var now = DateTimeOffset.UtcNow;
    using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var caRequest = new CertificateRequest("CN=httpclient-bench root", caKey, HashAlgorithmName.SHA256);
    caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
    using var ca = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var request = new CertificateRequest("CN=httpclient-bench server", key, HashAlgorithmName.SHA256);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
    var names = new SubjectAlternativeNameBuilder();
    names.AddDnsName("localhost");
    names.AddIpAddress(IPAddress.Loopback);
    request.CertificateExtensions.Add(names.Build());
    request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
    var serial = RandomNumberGenerator.GetBytes(16);
    serial[0] &= 0x7f;                                          // a positive INTEGER
    using var leaf = request.Create(ca, now.AddDays(-1), now.AddDays(30), serial);
    File.WriteAllText(Path.Combine(dir, "ca.pem"), ca.ExportCertificatePem());
    File.WriteAllText(Path.Combine(dir, "server.pem"), leaf.ExportCertificatePem());
    File.WriteAllText(Path.Combine(dir, "server.key"), key.ExportPkcs8PrivateKeyPem());
}

// One raw connection's loop: each target's fixed request written in turn (from the start'th), the answer's head read
// up to its blank line, its Content-Length found by a plain ASCII scan, the body read. No pooling, no parsing beyond
// that: the floor. ok hears each good answer's body length.
static async Task RawLoopAsync(Target[] targets, int start, CancellationToken token, Action<long> ok, Action failed)
{
    var url = targets[0].Uri;
    using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
    await socket.ConnectAsync(new IPEndPoint(IPAddress.Parse(url.Host), url.Port), token);
    var buffer = new byte[Math.Max(65536, targets.Max(t => t.Expected) + 4096)];
    for (var next = start; !token.IsCancellationRequested; next++)
    {
        var (request, expected) = (targets[next % targets.Length].Request, targets[next % targets.Length].Expected);
        try
        {
            await socket.SendAsync(request, SocketFlags.None, token);
            int filled = 0, headEnd = -1;
            while (headEnd < 0)
            {
                var n = await socket.ReceiveAsync(buffer.AsMemory(filled), SocketFlags.None, token);
                if (n == 0)
                    throw new IOException("closed");
                filled += n;
                headEnd = buffer.AsSpan(0, filled).IndexOf("\r\n\r\n"u8);
            }
            var head = Encoding.ASCII.GetString(buffer, 0, headEnd);
            var at = head.IndexOf("Content-Length:", StringComparison.OrdinalIgnoreCase);
            var length = long.Parse(head.AsSpan(at + 15).TrimStart().ToString().Split('\r')[0]);
            var total = headEnd + 4 + length;
            while (filled < total)
            {
                var n = await socket.ReceiveAsync(buffer.AsMemory(filled), SocketFlags.None, token);
                if (n == 0)
                    throw new IOException("closed");
                filled += n;
            }
            var answered = targets[next % targets.Length].Answer is not { } text
                           || buffer.AsSpan(headEnd + 4, (int)length).SequenceEqual(text);
            if (head.StartsWith("HTTP/1.1 200") && length == expected && filled == total && answered)
                ok(length);
            else
                failed();
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return;
        }
        catch (Exception)
        {
            failed();
            return;
        }
    }
}

/// <summary>
/// The process's resource use so far, from getrusage(RUSAGE_SELF): CPU split into the process's own code and the
/// kernel's on its behalf, minor page faults (a fresh page's first touch: a buffer mapped, grown or given back and
/// mapped again), and context switches - voluntary (a thread that blocked: a wait, a read with nothing to read) and
/// involuntary (a thread the scheduler took off the CPU). Every thread of the process is counted, ended ones too, so
/// the difference of two readings is the whole process's, whatever threads came and went between them.
/// </summary>
/// <param name="User">CPU seconds in the process's own code.</param>
/// <param name="System">CPU seconds in the kernel on its behalf (system calls, faults).</param>
/// <param name="MinorFaults">Page faults served without I/O.</param>
/// <param name="VoluntarySwitches">Times a thread gave up the CPU to wait.</param>
/// <param name="InvoluntarySwitches">Times the scheduler took the CPU from a runnable thread.</param>
internal readonly record struct Usage(double User, double System, long MinorFaults, long VoluntarySwitches, long InvoluntarySwitches)
{
    /// <summary>getrusage's RUSAGE_SELF: the calling process, all its threads.</summary>
    private const int RusageSelf = 0;

    /// <summary>
    /// Reads the process's usage now.
    /// </summary>
    /// <returns>The reading.</returns>
    /// <exception cref="InvalidOperationException">getrusage failed (it does not, for RUSAGE_SELF and a valid buffer,
    /// on any Linux; the check keeps a broken reading from passing as zeros).</exception>
    /// <exception cref="DllNotFoundException">Not on Linux with glibc: the bench runs only there (httpclient.sh).</exception>
    internal static Usage Read()
    {
        // struct rusage on x86-64 Linux: two timevals (seconds, microseconds), then fourteen longs - ru_minflt is the
        // fifth of them, ru_nvcsw and ru_nivcsw the last two. 18 longs, 144 octets.
        var r = new long[18];
        if (GetRusage(RusageSelf, r) != 0)
            throw new InvalidOperationException("getrusage failed");
        return new Usage(r[0] + r[1] / 1e6, r[2] + r[3] / 1e6, r[8], r[16], r[17]);
    }

    /// <summary>getrusage(2), from glibc by its soname: the bare name "libc" needs the development package's link
    /// (libc.so), which a measuring host without a compiler lacks (worker1).</summary>
    /// <param name="who">RUSAGE_SELF.</param>
    /// <param name="usage">The 18 longs of struct rusage, filled.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [System.Runtime.InteropServices.DllImport("libc.so.6", EntryPoint = "getrusage")]
    private static extern int GetRusage(int who, [System.Runtime.InteropServices.Out] long[] usage);
}

/// <summary>
/// (C5) A perf stat that counts what this process does, and is told when: its events are off but for the time between "enable" and "disable". What it counted it writes itself, once this process has ended.
/// </summary>
internal sealed class Counter : IDisposable
{
    /// <summary>perf's command pipe: a word and a line feed.</summary>
    private readonly FileStream _commands;

    /// <summary>What perf answers to each command, once it is done: "ack" and a line feed.</summary>
    private readonly FileStream _answers;

    /// <summary>
    /// Opens the two pipes of `perf stat -D -1 --control fifo:COMMANDS,ANSWERS`, and returns once perf is attached to every thread there is: one made while it still was at that would
    /// not be counted, nor any thread that one makes. Waits for good where no perf opens them, which httpclient.sh keeps from happening by trying perf before it begins.
    /// </summary>
    /// <param name="pipes">Their paths, the commands' first, a comma between.</param>
    /// <exception cref="IOException">There is no such pipe, or perf ended while it attached.</exception>
    internal Counter(string pipes)
    {
        var paths = pipes.Split(',');
        _commands = new FileStream(paths[0], FileMode.Open, FileAccess.Write, FileShare.ReadWrite, bufferSize: 0);
        _answers = new FileStream(paths[1], FileMode.Open, FileAccess.Read, FileShare.ReadWrite, bufferSize: 0);
        Tell("ping");                                       // (perf opens the pipes first and attaches then; it answers from the loop that comes after both)
    }

    /// <summary>Tells perf something, and returns once it is done: so what is counted begins and ends where the caller says. It blocks its thread for the time perf takes to wake.</summary>
    /// <param name="command">"enable", "disable" or "ping".</param>
    /// <exception cref="IOException">perf is gone.</exception>
    internal void Tell(string command)
    {
        _commands.Write(Encoding.ASCII.GetBytes(command + "\n"));
        int octet;
        while ((octet = _answers.ReadByte()) != '\n')
        {
            if (octet < 0)
                throw new IOException($"perf ended before it answered \"{command}\"");
        }
    }

    /// <summary>Closes the pipes. perf goes on until this process has ended.</summary>
    public void Dispose()
    {
        _commands.Dispose();
        _answers.Dispose();
    }
}

/// <summary>
/// (C5) A content that writes an array in messages of so many octets and flushes behind each, as a program does that says something and wants it
/// heard. Its length stays its own, as with whoever talks: every handler sends it chunked.
/// </summary>
/// <param name="data">The octets.</param>
/// <param name="message">A message's.</param>
internal sealed class FlushedContent(byte[] data, int message) : HttpContent
{
    /// <summary>Writes and flushes, message after message.</summary>
    /// <param name="stream">The handler's stream.</param>
    /// <param name="context">Unused.</param>
    /// <returns>When the last one was flushed.</returns>
    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        for (var at = 0; at < data.Length; at += message)
        {
            await stream.WriteAsync(data.AsMemory(at, Math.Min(message, data.Length - at)));
            await stream.FlushAsync();
        }
    }

    /// <summary>Tells no length.</summary>
    /// <param name="length">0.</param>
    /// <returns>False.</returns>
    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }
}

/// <summary>
/// (C2's streamed uploads) A read-only stream over an array that hides its length - not seekable - so a StreamContent
/// over it has none, and every handler sends the body chunked; its reads copy as a MemoryStream's do.
/// </summary>
/// <param name="data">The octets.</param>
internal sealed class HiddenLengthStream(byte[] data) : Stream
{
    /// <summary>Octets given so far.</summary>
    private int _at;

    /// <summary>True.</summary>
    public override bool CanRead => true;

    /// <summary>False: the length stays hidden.</summary>
    public override bool CanSeek => false;

    /// <summary>False.</summary>
    public override bool CanWrite => false;

    /// <summary>Not supported (hidden).</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Length => throw new NotSupportedException();

    /// <summary>Not supported (hidden).</summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>Copies the next octets, as many as fit.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="offset">The first index.</param>
    /// <param name="count">The room.</param>
    /// <returns>The octets copied (0 at the end).</returns>
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <summary>Copies the next octets, as many as fit.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <returns>The octets copied (0 at the end).</returns>
    public override int Read(Span<byte> buffer)
    {
        var n = Math.Min(buffer.Length, data.Length - _at);
        data.AsSpan(_at, n).CopyTo(buffer);
        _at += n;
        return n;
    }

    /// <summary>Copies the next octets at once (no I/O).</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="cancellationToken">Unused: nothing waits.</param>
    /// <returns>The octets copied (0 at the end).</returns>
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        new(Read(buffer.Span));

    /// <summary>Nothing to flush.</summary>
    public override void Flush()
    {
    }

    /// <summary>Not supported.</summary>
    /// <param name="offset">Unused.</param>
    /// <param name="origin">Unused.</param>
    /// <returns>Never.</returns>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <summary>Not supported.</summary>
    /// <param name="value">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Not supported.</summary>
    /// <param name="buffer">Unused.</param>
    /// <param name="offset">Unused.</param>
    /// <param name="count">Unused.</param>
    /// <exception cref="NotSupportedException">Always.</exception>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>
/// The in-memory handler: every request answered at once with 200 and the expected octets, no network - what an
/// <see cref="HttpClient"/> costs by itself, the floor any handler adds to.
/// </summary>
/// <param name="length">The answer's octets.</param>
internal sealed class AloneHandler(int length) : HttpMessageHandler
{
    /// <summary>One shared body per answer size: the handler's own cost stays a response object and its content
    /// wrapper. A request for /bytes/N gets N octets (a mixed list's targets), any other the length given.</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, byte[]> _bodies = new();

    /// <summary>Answers a request at once.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Unused: nothing waits.</param>
    /// <returns>A completed task holding the answer.</returns>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // An upload is answered as httpasm-serve's /sink answers it: the content's length in decimal (the content is
        // not read - its length is the client's own share of the cost, its octets the network's).
        if (request.Content is { } content)
        {
            var count = Encoding.ASCII.GetBytes((content.Headers.ContentLength ?? 0).ToString(System.Globalization.CultureInfo.InvariantCulture));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request, Content = new ByteArrayContent(count) });
        }
        var size = (int)Target.ExpectedOf(request.RequestUri!, length);
        var body = _bodies.GetOrAdd(size, static n => Enumerable.Repeat((byte)'x', n).ToArray());
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request, Content = new ByteArrayContent(body) });
    }
}

/// <summary>
/// One target a loop asks for: its URL, the octets its answer must have, and the raw kind's request for it.
/// </summary>
/// <param name="Uri">The absolute URL.</param>
/// <param name="Expected">The answer's octets: /bytes/N's N, or the run's expected octets for any other path.</param>
/// <param name="Request">The raw kind's request octets (GET, the path, Host; for an upload a POST with its body).</param>
/// <param name="Answer">For an upload, the answer's exact octets (the count in decimal); null: only its length is
/// checked.</param>
internal sealed record Target(Uri Uri, long Expected, byte[] Request, byte[]? Answer = null)
{
    /// <summary>The targets of a URL argument: an absolute URL, then optionally more paths on its origin,
    /// comma-separated.</summary>
    /// <param name="list">The argument.</param>
    /// <param name="expected">The run's expected octets, for a path that is not /bytes/N.</param>
    /// <param name="upload">The octets every request uploads (a POST), or 0 for GETs.</param>
    /// <returns>The targets, in their order.</returns>
    /// <exception cref="UriFormatException">The first is not an absolute URL, or a path does not make one with it.</exception>
    internal static Target[] Parse(string list, long expected, long upload = 0)
    {
        var parts = list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var first = new Uri(parts[0]);
        return parts.Select(part =>
        {
            var uri = part == parts[0] ? first : new Uri(first, part);
            if (upload > 0)
            {
                // The server answers the count it received: the answer's octets are known exactly.
                byte[] answer = Encoding.ASCII.GetBytes(upload.ToString(System.Globalization.CultureInfo.InvariantCulture));
                byte[] head = Encoding.ASCII.GetBytes(
                    $"POST {uri.PathAndQuery} HTTP/1.1\r\nHost: {uri.Authority}\r\nContent-Length: {upload}\r\n\r\n");
                byte[] whole = new byte[head.Length + upload];
                head.CopyTo(whole, 0);
                whole.AsSpan(head.Length).Fill((byte)'u');
                return new Target(uri, answer.Length, whole, answer);
            }
            var request = Encoding.ASCII.GetBytes($"GET {uri.PathAndQuery} HTTP/1.1\r\nHost: {uri.Authority}\r\n\r\n");
            return new Target(uri, ExpectedOf(uri, expected), request);
        }).ToArray();
    }

    /// <summary>A URL's expected octets: /bytes/N's N, else the fallback.</summary>
    /// <param name="uri">The URL.</param>
    /// <param name="fallback">The octets for any other path.</param>
    /// <returns>The octets its answer must have.</returns>
    internal static long ExpectedOf(Uri uri, long fallback) =>
        uri.AbsolutePath.StartsWith("/bytes/", StringComparison.Ordinal) && long.TryParse(uri.AbsolutePath.AsSpan(7), out var n)
            ? n
            : fallback;
}
