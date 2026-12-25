using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Many requests at once, each of which ends in one of the ways there are - answered, turned away, broken off, cut, never answered; given up while it waits, while its content is written, while its answer is read; read to
/// its end, in part, not at all, disposed by somebody else or by nobody -, while the garbage collector moves whatever is not held. Three things are held: nothing hangs, what a program is given is its own answer's, and when all is over
/// nobody keeps anything of any request.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="HttpClientStreamScenarioTests"/> has the same ends one by one and says what must come of each, as .NET's handler has it. Here nobody looks at what came of one, but at what is left behind: a handle that no way out frees keeps its
/// request, and with it the program's message, content and answer, which a weak reference to each finds; memory that is lent to a worker and not held, or given back twice, is another request's by then, which the octets tell.
/// </para>
/// <para>
/// HTTPASM_STORM=COUNT has it run so many requests each time in the place of <see cref="Requests"/>: 1,500 took a minute for all eight rows on a machine with sixteen processors, December 2026.
/// </para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientStormTests : IDisposable
{
    /// <summary>Requests in a storm, and how many of them are under way at the same time.</summary>
    private const int Requests = 600, AtOnce = 48;

    /// <summary>Connections to the one server, and the streams it allows over each: fewer than <see cref="AtOnce"/>, so that requests wait for one, and are given up there too.</summary>
    private const int Connections = 12, Streams = 20;

    /// <summary>How long one request may take, all that it waits for included: the longest wait here is some milliseconds, and the machine may be busy.</summary>
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);

    /// <summary>What the server shows over HTTP/3.</summary>
    private readonly TlsTestPki pki = new();

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>Frees the certificates.</summary>
    public void Dispose() => pki.Dispose();

    /// <summary>How the server ends an answer, by lot.</summary>
    private enum Fate
    {
        /// <summary>Whole.</summary>
        Whole,

        /// <summary>Broken off in the middle.</summary>
        Broken,

        /// <summary>Held in the middle: only the client can end it.</summary>
        Held,

        /// <summary>Not even its head comes.</summary>
        Silent,

        /// <summary>Elsewhere (307): the content goes again.</summary>
        Moved,

        /// <summary>Whole, and before the request's content was read, of which the server wants no more.</summary>
        Early,

        /// <summary>Turned away once before anybody looked at it (HTTP/1.1: the connection closes without an answer).</summary>
        Refused,
    }

    /// <summary>What becomes of a request, by its number alone, so that the server and the program know the same of it.</summary>
    /// <param name="Seed">The number.</param>
    /// <param name="Fate">How its answer ends.</param>
    /// <param name="Size">The octets of its answer's content.</param>
    /// <param name="At">Where that breaks off or is held, among those that are sent.</param>
    private sealed record Story(int Seed, Fate Fate, int Size, int At)
    {
        /// <summary>Whether its answer's content is sent in gzip.</summary>
        public bool IsCoded => Seed % 4 == 1;

        /// <summary>Whether the server, where it asks who is there, asks here.</summary>
        public bool IsAsked => Seed % 3 == 1;

        /// <summary>The story of a number.</summary>
        /// <param name="seed">It.</param>
        /// <returns>The story.</returns>
        public static Story Of(int seed)
        {
            var random = new Random(seed);
            int size = random.Next(6) switch { 0 => 0, 1 => 1, 2 => random.Next(200), 3 => random.Next(20_000), 4 => random.Next(120_000), _ => random.Next(400_000) };
            Fate fate = random.Next(12) switch { 0 => Fate.Broken, 1 => Fate.Held, 2 => Fate.Silent, 3 => Fate.Moved, 4 => Fate.Early, 5 => Fate.Refused, _ => Fate.Whole };
            return new Story(seed, fate, size, random.Next(size + 1));
        }

        /// <summary>The answer's content: other octets for every request.</summary>
        /// <returns>It.</returns>
        public byte[] Content() => Octets(Seed, Size);

        /// <summary>The content as it is sent.</summary>
        /// <returns>It, or what gzip makes of it.</returns>
        public byte[] Sent()
        {
            byte[] content = Content();
            if (!IsCoded)
            {
                return content;
            }

            var coded = new MemoryStream();
            using (var gzip = new GZipStream(coded, CompressionLevel.Fastest))
            {
                gzip.Write(content);
            }

            return coded.ToArray();
        }
    }

    /// <summary>Octets that say whose they are.</summary>
    /// <param name="seed">The request's number.</param>
    /// <param name="count">How many.</param>
    /// <returns>They.</returns>
    private static byte[] Octets(int seed, int count)
    {
        byte[] octets = new byte[count];
        new Random(seed ^ 0x5EED).NextBytes(octets);
        if (seed % 4 == 1)
        {
            for (int i = 0; i < octets.Length; i++)
            {
                octets[i] &= 0x0F;                                          // (so that gzip has something to do)
            }
        }

        return octets;
    }

    /// <summary>A storm over each protocol and with each engine.</summary>
    /// <param name="version">The version: 11, 20 or 30.</param>
    /// <param name="engine">The engine.</param>
    /// <param name="asks">Whether the server asks some requests for a password (Digest): the content goes again then, and each request goes through the credentials' stage.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11, HttpAsmClientEngine.Workers, false)]
    [InlineData(11, HttpAsmClientEngine.Workers, true)]
    [InlineData(20, HttpAsmClientEngine.Workers, false)]
    [InlineData(20, HttpAsmClientEngine.Workers, true)]
    [InlineData(30, HttpAsmClientEngine.Workers, false)]
    [InlineData(30, HttpAsmClientEngine.Workers, true)]
    [InlineData(11, HttpAsmClientEngine.Blocking, false)]
    [InlineData(11, HttpAsmClientEngine.Blocking, true)]
    public async Task LeavesNothingBehind(int version, HttpAsmClientEngine engine, bool asks)
    {
        Platform.RequireLinuxX64();
        int count = int.TryParse(Environment.GetEnvironmentVariable("HTTPASM_STORM"), NumberStyles.None, CultureInfo.InvariantCulture, out int asked) ? asked : Requests;
        var wrong = new ConcurrentQueue<string>();
        var script = new StreamScript(version, new StreamSettings { MaxStreams = Streams, Window = 65_535 }, request => PlanOf(request, asks));
        using IDisposable origin = version == 11 ? new RawUpstream((socket, _) => Serve(socket, asks, wrong)) : new ScriptedStreamOrigin(script, version == 30 ? HttpClientHttp3Tests.CredentialOf(pki) : null);
        int port = origin is RawUpstream raw ? raw.Port : ((ScriptedStreamOrigin)origin).Port;
        var options = new HttpAsmClientOptions
        {
            Engine = engine, Workers = 2, MaxConnectionsPerOrigin = Connections, Expect100ContinueTimeout = TimeSpan.FromMilliseconds(20), Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        };
        var place = new Uri($"{(version == 30 ? "https://localhost" : "http://127.0.0.1")}:{port}/");
        if (asks)
        {
            options.Credentials = new CredentialCache { { place, "Digest", new NetworkCredential("ada", "open sesame") } };     // (with their place, for only such are told behind a redirect)
        }

        var handler = new HttpAsmHandler(options);
        using var client = new HttpClient(handler) { BaseAddress = place, Timeout = Timeout.InfiniteTimeSpan };
        var left = new ConcurrentQueue<(string What, WeakReference It)>();

        // What nobody holds is moved, or gone, all the time: also the only way in which an answer that nobody disposed gives its connection back.
        using var over = new CancellationTokenSource();
        Task collecting = Task.Run(async () =>
        {
            while (!over.IsCancellationRequested)
            {
                long began = Environment.TickCount64;
                GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
                await Task.Delay((int)Math.Max(30, 3 * (Environment.TickCount64 - began)), CancellationToken.None);
            }
        }, Ends);
        await Parallel.ForEachAsync(Enumerable.Range(1, count), new ParallelOptions { MaxDegreeOfParallelism = AtOnce, CancellationToken = Ends }, async (seed, _) =>
        {
            var story = Story.Of(seed);
            Task<string?> asking = Task.Run(() => AskAsync(client, story, version, engine, left), Ends);
            if (await Task.WhenAny(asking, Task.Delay(s_patience, Ends)) != asking)
            {
                wrong.Enqueue($"{story}: it hangs");
            }
            else if (await asking is { } what)
            {
                wrong.Enqueue($"{story}: {what}");
            }
        });
        await over.CancelAsync();
        await collecting;
        foreach (StreamRequest request in script.Requests())
        {
            if (Judge([.. request.Content], request.Ended, request.Field("x-size"), request.Field("x-seed")!) is { } what)
            {
                wrong.Enqueue(what);
            }
        }

        (origin as ScriptedStreamOrigin)?.AssertNoFailures();               // (first: where the server died, everything that waits for it "hangs")
        Assert.True(wrong.IsEmpty, $"{wrong.Count} of {count}:\n{string.Join("\n", wrong.Take(30))}");

        // Whatever is still here once nothing is under way any more is kept by somebody. (The last of what each thread did may lie on its stack, or in what it keeps for the next time.)
        (string What, WeakReference It)[] kept = [.. left];
        for (int i = 0; i < 100 && kept.Length > 0; i++)
        {
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            await Task.Delay(20, Ends);
            kept = [.. kept.Where(one => one.It.IsAlive)];
        }

        Assert.True(kept.Length <= 8, $"{kept.Length} of {left.Count} are kept:\n{string.Join("\n", kept.Take(40).Select(one => one.What))}");
        GC.KeepAlive(handler);
    }

    /// <summary>What a server that asks says: a nonce for each request, so that each has a session of its own.</summary>
    /// <param name="story">The request.</param>
    /// <returns>The challenge.</returns>
    private static string Challenge(Story story) => $"Digest realm=\"storm\", nonce=\"{story.Seed}\", qop=\"auth\", algorithm=SHA-256";

    /// <summary>The plan of a request over HTTP/2 or HTTP/3.</summary>
    /// <param name="request">The request.</param>
    /// <param name="asks">Whether the server asks some for a password.</param>
    /// <returns>The plan.</returns>
    private static StreamPlan PlanOf(StreamRequest request, bool asks)
    {
        var story = Story.Of(int.Parse(request.Field("x-seed")!, CultureInfo.InvariantCulture));
        if (asks && story.IsAsked && request.Field("authorization") is null)
        {
            return new StreamPlan(401) { Fields = [("www-authenticate", Challenge(story))], After = story.Seed % 2 == 0 ? 0 : int.MaxValue, Content = new byte[story.Seed % 100] };
        }

        var whole = new StreamPlan(200) { Fields = story.IsCoded ? [("content-encoding", "gzip")] : [], Content = story.Sent(), Trailers = story.Seed % 3 == 0 ? [("x-behind", "last")] : [], Continues = story.Seed % 2 == 0, After = story.Seed % 5 == 0 ? 0 : int.MaxValue };
        return request.Target == "/there" ? whole : story.Fate switch
        {
            Fate.Broken => whole with { End = StreamEnd.Broken, At = story.At },
            Fate.Held => whole with { End = StreamEnd.Held, At = story.At },
            Fate.Silent => whole with { End = StreamEnd.Silent },
            Fate.Moved => new StreamPlan(307) { Fields = [("location", "/there")], After = story.Seed % 2 == 0 ? 0 : int.MaxValue },
            Fate.Early => whole with { After = 0, Stops = true },
            Fate.Refused => whole with { Refusals = 1 },
            _ => whole,
        };
    }

    /// <summary>What the server was sent against what the program's content holds.</summary>
    /// <param name="got">The octets that came.</param>
    /// <param name="ended">Whether they came as if they were all.</param>
    /// <param name="size">The request's X-Size, or null where it has none.</param>
    /// <param name="seed">Its X-Seed.</param>
    /// <returns>What is wrong, or null.</returns>
    private static string? Judge(byte[] got, bool ended, string? size, string seed)
    {
        if (string.IsNullOrEmpty(size))
        {
            return null;
        }

        var story = Story.Of(int.Parse(seed, CultureInfo.InvariantCulture));
        byte[] whole = Octets(-story.Seed, int.Parse(size, CultureInfo.InvariantCulture));
        return !whole.AsSpan().StartsWith(got) ? $"{story}: the server got {got.Length} octets of {size} that are not the content's first"
            : ended && got.Length < whole.Length ? $"{story}: the server got {got.Length} octets of {size} as if they were all" : null;
    }

    /// <summary>One connection of the server of HTTP/1.1, request after request.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="asks">Whether the server asks some for a password.</param>
    /// <param name="wrong">Takes what is wrong with what it was sent.</param>
    /// <exception cref="IOException">The client closed it in the middle of a request.</exception>
    private static void Serve(Socket socket, bool asks, ConcurrentQueue<string> wrong)
    {
        byte[] buffer = new byte[65_536];
        while (true)
        {
            (string head, List<byte> rest) = RawUpstream.ReadHead(socket);
            string[] lines = head.Split("\r\n");
            string Field(string name) => lines.FirstOrDefault(line => line.StartsWith(name + ": ", StringComparison.OrdinalIgnoreCase))?[(name.Length + 2)..] ?? "";
            var story = Story.Of(int.Parse(Field("X-Seed"), CultureInfo.InvariantCulture));
            bool there = lines[0].Contains(" /there ", StringComparison.Ordinal);
            Fate fate = there ? Fate.Whole : story.Fate;
            if (fate == Fate.Refused && story.Seed % 2 == 0)
            {
                return;                                                     // (nothing of it was looked at, for all that anybody knows)
            }

            if (Field("Expect").Length > 0 && story.Seed % 2 == 0)
            {
                socket.Send("HTTP/1.1 100 Continue\r\n\r\n"u8);
            }

            if (fate != Fate.Early)
            {
                byte[]? sent = Field("Transfer-Encoding").Length > 0 ? StreamOrigin.ReadChunked(socket, rest, buffer, []) : ReadExactly(socket, rest, (int)RawUpstream.ContentLength(head));
                if (sent is null)
                {
                    return;
                }

                if (Judge(sent, ended: true, Field("X-Size"), Field("X-Seed")) is { } what)
                {
                    wrong.Enqueue(what);
                }
            }

            if (fate != Fate.Early && asks && story.IsAsked && Field("Authorization").Length == 0)
            {
                socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {Challenge(story)}\r\nContent-Length: {story.Seed % 100}\r\n\r\n{new string('-', story.Seed % 100)}"));
                continue;
            }

            byte[] content = story.Sent();
            string coding = story.IsCoded ? "Content-Encoding: gzip\r\n" : "";
            switch (fate)
            {
                case Fate.Silent:
                    RawUpstream.WaitForClose(socket);
                    return;
                case Fate.Moved:
                    socket.Send("HTTP/1.1 307 Temporary Redirect\r\nLocation: /there\r\nContent-Length: 4\r\n\r\ngone"u8);
                    continue;
                case Fate.Broken or Fate.Held:
                    socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{coding}Content-Length: {content.Length + 1}\r\n\r\n"));
                    socket.Send(content.AsSpan(0, Math.Min(content.Length, story.At)));
                    if (fate == Fate.Held)
                    {
                        RawUpstream.WaitForClose(socket);
                    }

                    return;
                case Fate.Early:
                    socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{coding}Content-Length: {content.Length}\r\nConnection: close\r\n\r\n"));
                    socket.Send(content);
                    socket.Shutdown(SocketShutdown.Send);
                    RawUpstream.WaitForClose(socket);
                    return;
            }

            if (story.Seed % 3 == 0)
            {
                socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{coding}Transfer-Encoding: chunked\r\n\r\n"));
                for (int at = 0; at < content.Length; at += 30_000)
                {
                    byte[] piece = content[at..Math.Min(content.Length, at + 30_000)];
                    socket.Send([.. Encoding.ASCII.GetBytes($"{piece.Length:x}\r\n"), .. piece, .. "\r\n"u8]);
                }

                socket.Send("0\r\nX-Behind: last\r\n\r\n"u8);
            }
            else
            {
                bool close = story.Seed % 7 == 0;
                socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{coding}{(close ? "" : $"Content-Length: {content.Length}\r\n")}\r\n"));
                socket.Send(content);
                if (close)
                {
                    return;                                                 // (a content that ends with its connection)
                }
            }
        }
    }

    /// <summary>Reads a content whose length is known.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="rest">What was read of it with the head.</param>
    /// <param name="length">Its length.</param>
    /// <returns>It; null where the client closed first.</returns>
    private static byte[]? ReadExactly(Socket socket, List<byte> rest, int length)
    {
        byte[] content = new byte[length];
        rest.CopyTo(content);
        for (int at = rest.Count; at < length;)
        {
            int n = socket.Receive(content, at, length - at, SocketFlags.None);
            if (n == 0)
            {
                return null;
            }

            at += n;
        }

        return content;
    }

    /// <summary>One request and what a program does with it, by lot.</summary>
    /// <param name="client">The client.</param>
    /// <param name="story">What the server does.</param>
    /// <param name="version">The version.</param>
    /// <param name="engine">The engine.</param>
    /// <param name="left">Takes what must not be left behind.</param>
    /// <returns>What was wrong, or null.</returns>
    private static async Task<string?> AskAsync(HttpClient client, Story story, int version, HttpAsmClientEngine engine, ConcurrentQueue<(string, WeakReference)> left)
    {
        var random = new Random(~story.Seed);
        bool only = story.Fate is Fate.Held or Fate.Silent;                 // (only the client can end it)
        using var giveUp = CancellationTokenSource.CreateLinkedTokenSource(Ends);
        if (only || random.Next(5) == 0)
        {
            giveUp.CancelAfter(random.Next(30));
        }

        int size = random.Next(5) switch { 0 => 0, 1 => random.Next(500), 2 => random.Next(100_000), _ => random.Next(300_000) };
        string shape = "none";
        var request = new HttpRequestMessage(HttpMethod.Get, "/here") { Version = new Version(version / 10, version % 10), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        if (random.Next(3) > 0)
        {
            request.Method = random.Next(2) == 0 ? HttpMethod.Post : HttpMethod.Put;
            byte[] octets = Octets(-story.Seed, size);
            (shape, request.Content) = random.Next(6) switch
            {
                0 => ("bytes", new ByteArrayContent(octets)),
                1 => ("a stream", new StreamContent(new MemoryStream(octets))),
                2 => ("parts", new MultipartFormDataContent { { new ByteArrayContent(octets), "one" } }),
                3 => ("fails", new Content(octets, random.Next(), size / 2)),
                4 => ("unknown length", new Content(octets, random.Next(), -1, declared: false)),
                _ => ((string, HttpContent))("pieces", new Content(octets, random.Next(), -1)),
            };
            left.Enqueue(($"{story}: its content, {shape} of {size}", new WeakReference(request.Content)));
            if (shape != "parts")
            {
                request.Headers.Add("X-Size", size.ToString(CultureInfo.InvariantCulture));
            }

            if (random.Next(6) == 0)
            {
                request.Headers.ExpectContinue = true;
            }
        }

        request.Headers.Add("X-Seed", story.Seed.ToString(CultureInfo.InvariantCulture));
        left.Enqueue(($"{story}: its message, {shape} of {size}", new WeakReference(request)));
        int reading = random.Next(9);
        string way = $"{shape} of {size}, read in way {reading}, given up {(giveUp.IsCancellationRequested || only ? "perhaps" : "or not")}";
        HttpResponseMessage? response = null;
        try
        {
            HttpCompletionOption option = reading == 0 ? HttpCompletionOption.ResponseContentRead : HttpCompletionOption.ResponseHeadersRead;
            response = reading == 8 ? client.Send(request, option, giveUp.Token) : await client.SendAsync(request, option, giveUp.Token);
            left.Enqueue(($"{story}: its answer, {way}", new WeakReference(response)));
            byte[] whole = story.Content();
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return $"{way}: {response.StatusCode}";
            }

            switch (reading)
            {
                case 0:
                case 1:
                    return Compare(way, await response.Content.ReadAsByteArrayAsync(giveUp.Token), whole, story);
                case 2:
                case 8:
                {
                    var read = new MemoryStream();
                    Stream stream = reading == 8 ? response.Content.ReadAsStream(giveUp.Token) : await response.Content.ReadAsStreamAsync(giveUp.Token);
                    byte[] buffer = new byte[random.Next(3) switch { 0 => 100, 1 => 10_000, _ => 300_000 }];
                    int n;
                    while ((n = reading == 8 && !only ? stream.Read(buffer, 0, buffer.Length) : await stream.ReadAsync(buffer, giveUp.Token)) > 0)
                    {
                        read.Write(buffer, 0, n);
                    }

                    return Compare(way, read.ToArray(), whole, story);
                }

                case 3:
                    return null;                                            // (disposed, unread)
                case 4:
                    response = null;                                        // (forgotten, unread)
                    return null;
                case 5:
                {
                    // Forgotten in the middle.
                    Stream stream = await response.Content.ReadAsStreamAsync(giveUp.Token);
                    byte[] buffer = new byte[random.Next(1, 5_000)];
                    int n = await stream.ReadAsync(buffer, giveUp.Token);
                    response = null;
                    return whole.AsSpan().StartsWith(buffer.AsSpan(0, n)) ? null : $"{way}: another's octets";
                }

                default:
                {
                    // Disposed by somebody else while it is read, or copied to somebody slow.
                    HttpResponseMessage given = response;
                    using var slow = new Slow(random.Next(3));
                    Task reads = reading == 6 ? given.Content.CopyToAsync(slow, giveUp.Token) : ReadAsync(given, slow, giveUp.Token);
                    await Task.Delay(random.Next(4), CancellationToken.None);
                    given.Dispose();
                    try
                    {
                        await reads;
                    }
                    finally
                    {
                        if (!whole.AsSpan().StartsWith(slow.Got.ToArray()))
                        {
                            way += ": another's octets";
                        }
                    }

                    return way.EndsWith("octets", StringComparison.Ordinal) ? way : null;
                }
            }
        }
        catch (Exception e) when (e is not Xunit.Sdk.IAssertionException)
        {
            bool fits = way.EndsWith("octets", StringComparison.Ordinal) ? false : e switch
            {
                OperationCanceledException => giveUp.IsCancellationRequested,
                InvalidDataException => shape == "fails",
                ObjectDisposedException => reading is 6 or 7,
                HttpRequestException or HttpIOException => story.Fate is Fate.Broken or Fate.Refused or Fate.Early || (story.Fate == Fate.Held && reading is 6 or 7) || giveUp.IsCancellationRequested || shape == "fails"
                    || (reading is 6 or 7 && (e.InnerException is ObjectDisposedException || e.InnerException?.InnerException is ObjectDisposedException)),     // (a read under way; a copy, whose failure HttpContent wraps once more)
                _ => false,
            };
            return fits ? null : $"{way}: {e}";
        }
        finally
        {
            response?.Dispose();
        }
    }

    /// <summary>Reads an answer into a stream, by the stream's own reads.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="to">The target.</param>
    /// <param name="token">Cancels it.</param>
    /// <returns>When its end was read.</returns>
    private static async Task ReadAsync(HttpResponseMessage response, Slow to, CancellationToken token)
    {
        Stream stream = await response.Content.ReadAsStreamAsync(token);
        byte[] buffer = new byte[7_000];
        int n;
        while ((n = await stream.ReadAsync(buffer, token)) > 0)
        {
            await to.WriteAsync(buffer.AsMemory(0, n), token);
        }
    }

    /// <summary>What a program read of an answer that came whole against what the server sent.</summary>
    /// <param name="way">What the program did, for the message.</param>
    /// <param name="read">What it read.</param>
    /// <param name="whole">The content.</param>
    /// <param name="story">The request.</param>
    /// <returns>Null where they are the same.</returns>
    private static string? Compare(string way, byte[] read, byte[] whole, Story story) =>
        read.AsSpan().SequenceEqual(whole) && story.Fate is not (Fate.Broken or Fate.Held) ? null
        : $"{way}: read {read.Length} octets as if they were all, which are{(whole.AsSpan().StartsWith(read) ? "" : " not")} its own first ones";

    /// <summary>A content that writes itself piece by piece, waits in between, and may fail.</summary>
    /// <param name="octets">Its octets.</param>
    /// <param name="seed">Says how large its pieces are and when it waits.</param>
    /// <param name="fails">Where it fails; -1: nowhere.</param>
    /// <param name="declared">Whether it says how long it is.</param>
    private sealed class Content(byte[] octets, int seed, int fails, bool declared = true) : HttpContent
    {
        /// <inheritdoc/>
        protected override void SerializeToStream(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            stream.Write(octets, 0, fails >= 0 ? fails : octets.Length);
            if (fails >= 0)
            {
                throw new InvalidDataException("the content fails");
            }
        }

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            var random = new Random(seed);
            for (int at = 0; at < octets.Length;)
            {
                if (fails >= 0 && at >= fails)
                {
                    break;
                }

                if (random.Next(8) == 0)
                {
                    // Octet by octet, a flush behind each: some of them leave, and some stay for the next one that comes back.
                    for (int left = Math.Min(octets.Length - at, random.Next(1, 300)); left > 0; left--)
                    {
                        await stream.WriteAsync(octets.AsMemory(at++, 1), Ends);
                        await stream.FlushAsync(Ends);
                    }

                    continue;
                }

                int size = Math.Min(octets.Length - at, random.Next(1, 70_000));
                if (random.Next(2) == 0)
                {
                    await stream.WriteAsync(octets.AsMemory(at, size), Ends);
                }
                else
                {
                    stream.Write(octets, at, size);
                }

                at += size;
                switch (random.Next(4))
                {
                    case 0: await Task.Delay(random.Next(3), Ends); break;
                    case 1: await Task.Yield(); break;
                    case 2: await stream.FlushAsync(Ends); break;
                }
            }

            if (fails >= 0)
            {
                throw new InvalidDataException("the content fails");
            }
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = declared ? octets.Length : 0;
            return declared;
        }
    }

    /// <summary>A stream that takes its time, and keeps what it got.</summary>
    /// <param name="ms">How long each write takes.</param>
    private sealed class Slow(int ms) : Stream
    {
        /// <summary>What it got.</summary>
        public MemoryStream Got { get; } = new();

        /// <inheritdoc/>
        public override bool CanRead => false;

        /// <inheritdoc/>
        public override bool CanSeek => false;

        /// <inheritdoc/>
        public override bool CanWrite => true;

        /// <inheritdoc/>
        public override long Length => throw new NotSupportedException();

        /// <inheritdoc/>
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        /// <inheritdoc/>
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            // Half of it before the wait and half behind: whoever lends the memory has to hold it until the write is over.
            Got.Write(buffer.Span[..(buffer.Length / 2)]);
            await Task.Delay(ms, cancellationToken);
            Got.Write(buffer.Span[(buffer.Length / 2)..]);
        }

        /// <inheritdoc/>
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count) => Got.Write(buffer, offset, count);

        /// <inheritdoc/>
        public override void Flush()
        {
        }

        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
