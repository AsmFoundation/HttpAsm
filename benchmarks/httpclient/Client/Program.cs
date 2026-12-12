// httpclient-bench - phase C0's load program (benchmarks/httpclient/README.md): one client kind against one URL,
// `concurrency` requests in flight for a warm-up, then a timed window; prints what the window completed and the CPU
// the whole process took in it, on one line, for httpclient.sh:
//   <kind> <requests> <octets> <failures> <cpu seconds> <wall seconds>
// Usage: httpclient-bench <kind> <url> <concurrency> <seconds> <expected octets> [warm-up seconds, default 2]
// Kinds:
//   sockets     HttpClient over .NET's own SocketsHttpHandler, its defaults (the rival).
//   alone       HttpClient over an in-memory handler answering at once: the client's own cost with no network.
//   raw         no HttpClient: raw sockets writing a fixed request and reading Content-Length answers - the floor of
//               .NET's socket I/O for the exchange, no HTTP library at all.
//   blocking    HttpClient over HttpAsmHandler, the library's blocking client on the thread pool (C0 engine).
//   netsockets  HttpClient over HttpAsmHandler, .NET's sockets with HttpAsm's HTTP/1.1 codec (C0 engine).
//   workers     HttpClient over HttpAsmHandler, HttpAsm's own worker (one, on the process's one CPU) carrying each
//               request posted to it over its pooled connections, answered on the worker (C0 engine).
// Every answer is checked: status 200 and exactly the expected octets; anything else counts as a failure, and a run
// with failures is no measurement (httpclient.sh refuses it).
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http;

if (args.Length < 5)
{
    Console.Error.WriteLine("usage: httpclient-bench <kind> <url> <concurrency> <seconds> <expected octets> [warm-up seconds]");
    return 2;
}
var kind = args[0];
var url = new Uri(args[1]);
var concurrency = int.Parse(args[2]);
var seconds = double.Parse(args[3], System.Globalization.CultureInfo.InvariantCulture);
var expected = long.Parse(args[4]);
var warmup = args.Length > 5 ? double.Parse(args[5], System.Globalization.CultureInfo.InvariantCulture) : 2.0;

long requests = 0, octets = 0, failures = 0;
using var stop = new CancellationTokenSource();
Func<CancellationToken, Task> loop;
HttpClient? client = null;
switch (kind)
{
    case "sockets":
        client = new HttpClient(new SocketsHttpHandler());
        break;
    case "alone":
        client = new HttpClient(new AloneHandler((int)expected));
        break;
    case "blocking":
        client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = ClientEngineKind.Blocking }));
        break;
    case "netsockets":
        client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = ClientEngineKind.Sockets }));
        break;
    case "workers":
        // One worker: the process is held to one CPU ("1 core everywhere"), so a second loop would only share it.
        client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = ClientEngineKind.Workers, Workers = 1 }));
        break;
    case "raw":
        break;
    default:
        Console.Error.WriteLine($"httpclient-bench: no kind named {kind}");
        return 2;
}
if (client is not null)
{
    // GetByteArrayAsync: the everyday way to read an answer whole, one copy of the body for every handler (it
    // reads the content's stream into an array of the announced length).
    loop = async token =>
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                var body = await client.GetByteArrayAsync(url, token);
                if (body.Length == expected)
                {
                    Interlocked.Increment(ref requests);
                    Interlocked.Add(ref octets, body.Length);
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
    var request = Encoding.ASCII.GetBytes($"GET {url.PathAndQuery} HTTP/1.1\r\nHost: {url.Authority}\r\n\r\n");
    loop = token => RawLoopAsync(url, request, expected, token, () =>
    {
        Interlocked.Increment(ref requests);
        Interlocked.Add(ref octets, expected);
    }, () => Interlocked.Increment(ref failures));
}

var tasks = Enumerable.Range(0, concurrency).Select(_ => Task.Run(() => loop(stop.Token))).ToArray();
// The warm-up runs the same load: the JIT's tiers settle and the pools fill before anything is counted.
await Task.Delay(TimeSpan.FromSeconds(warmup));
var process = Process.GetCurrentProcess();
process.Refresh();
var cpu0 = process.TotalProcessorTime;
long r0 = Interlocked.Read(ref requests), o0 = Interlocked.Read(ref octets);
var wall = Stopwatch.StartNew();
await Task.Delay(TimeSpan.FromSeconds(seconds));
process.Refresh();
var cpu1 = process.TotalProcessorTime;
long r1 = Interlocked.Read(ref requests), o1 = Interlocked.Read(ref octets), f1 = Interlocked.Read(ref failures);
var elapsed = wall.Elapsed.TotalSeconds;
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
    $"{kind} {r1 - r0} {o1 - o0} {f1} {(cpu1 - cpu0).TotalSeconds:F4} {elapsed:F4}"));
client?.Dispose();
return 0;

// One raw connection's loop: the fixed request written, the answer's head read up to its blank line, its
// Content-Length found by a plain ASCII scan, the body read. No pooling, no parsing beyond that: the floor.
static async Task RawLoopAsync(Uri url, byte[] request, long expected, CancellationToken token, Action ok, Action failed)
{
    using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
    await socket.ConnectAsync(new IPEndPoint(IPAddress.Parse(url.Host), url.Port), token);
    var buffer = new byte[Math.Max(65536, expected + 4096)];
    while (!token.IsCancellationRequested)
    {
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
            if (head.StartsWith("HTTP/1.1 200") && length == expected && filled == total)
                ok();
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
/// The in-memory handler: every request answered at once with 200 and the expected octets, no network - what an
/// <see cref="HttpClient"/> costs by itself, the floor any handler adds to.
/// </summary>
/// <param name="length">The answer's octets.</param>
internal sealed class AloneHandler(int length) : HttpMessageHandler
{
    /// <summary>One shared body: the handler's own cost stays a response object and its content wrapper.</summary>
    private readonly byte[] _body = Enumerable.Repeat((byte)'x', length).ToArray();

    /// <summary>Answers a request at once.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Unused: nothing waits.</param>
    /// <returns>A completed task holding the answer.</returns>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request, Content = new ByteArrayContent(_body) });
}
