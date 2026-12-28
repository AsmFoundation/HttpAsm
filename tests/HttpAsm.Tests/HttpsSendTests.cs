using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What the two clients send over TLS (src/HttpAsm/seal.asm): a large content in whole records, four to a send, and what belongs together in one send. Until 2026-12-26 a mebibyte went
/// in 98 records with a send for each. The server's TLS is .NET's (<see cref="TlsOrigin"/>), which reads the client's records through a <see cref="RecordTap"/>; over HTTP/2 it is our own engine's
/// (<see cref="RawH2Origin"/>). How many sends there were is asked of the server's socket (<see cref="Segments"/>). When a connection gives its buffer back is <see cref="HttpsSendMemoryTests"/>' and tests/native/faults.c's, which
/// follows each block, and there too that a client goes on without memory for one.
/// </summary>
public sealed class HttpsSendTests
{
    /// <summary>A record's content at the most (RFC 9846 5.1), which its sealed octets are always longer than.</summary>
    private const int Whole = 16384;

    /// <summary>A content of three records that one send takes with its head: more than the engine's own output holds.</summary>
    private const int Several = 40_000;

    /// <summary>A content of a mebibyte and a little goes in 64 whole records and one with the rest, whichever version of TLS, whichever client.</summary>
    /// <param name="which">Whose client: the workers' or the blocking one.</param>
    /// <param name="version">The version that the server takes.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, SslProtocols.Tls13)]
    [InlineData(SideBySideHandler.Workers, SslProtocols.Tls12)]
    [InlineData(SideBySideHandler.Blocking, SslProtocols.Tls13)]
    [InlineData(SideBySideHandler.Blocking, SslProtocols.Tls12)]
    public async Task SealsALargeContentIntoWholeRecords(SideBySideHandler which, SslProtocols version)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = UpstreamH2Tests.Pattern((64 * Whole) + 1234);
        var taps = new ConcurrentQueue<RecordTap>();
        using var pki = new TlsTestPki();
        using TlsOrigin origin = Digesting(pki, version, taps);
        using HttpClient client = SideBySide.Client(which, root: pki.Root);
        using HttpResponseMessage answer = await client.PostAsync($"https://127.0.0.1:{origin.Port}/", new ByteArrayContent(content), ct);
        Assert.Equal(UpstreamH2Tests.Digest(content), await answer.Content.ReadAsStringAsync(ct));
        int[] records = Assert.Single(taps).Records;
        Assert.Equal(64, records.Count(octets => octets > Whole));
        Assert.Single(records, octets => octets is > 1234 and <= Whole);
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// The same over HTTP/2, whose frames are sealed as they lie in the output: their nine octets each make the content no longer a multiple of a record's, and the head goes in the first. The server's windows are
    /// open before the content comes, so that nothing but the client says how much goes at once.
    /// </summary>
    [Fact]
    public unsafe void SealsHttp2FramesIntoWholeRecords()
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(64 * Whole);
        string? came = null;
        int whole = 0, others = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((InitialWindow, 1 << 24));
            peer.SendU32(H2Peer.WindowUpdate, 0, 1 << 24);
            H2Request first = peer.Next();
            int before = 0;
            peer.Tls!.Run(p => before = p.Events.Count);                    // (first: the content may be on its way a moment behind the answer)
            peer.Respond(first.Stream, 200, "ready"u8.ToArray());           // (the client has the windows once it has this)
            H2Request request = peer.Next();
            came = UpstreamH2Tests.Digest(request.Body);
            peer.Tls.Run(p =>
            {
                int[] records = [.. p.Events.Skip(before).Where(e => e.Event.Kind == TlsEngine.EventData).Select(e => e.Data.Length)];
                (whole, others) = (records.Count(octets => octets == Whole), records.Count(octets => octets != Whole));
            });
            peer.Respond(request.Stream, 200, "taken"u8.ToArray());
            peer.WaitForClose();
        }, tls: _ => UpstreamH2TlsTests.Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call ready = engine.Send(upstream, "GET", "/");
            ready.Wait();
            H2Call taken = engine.Send(upstream, "POST", "/", content, borrowed: true);
            taken.Wait();
            Assert.Equal(("ready", "taken"), (ready.BodyText, taken.BodyText));
            Assert.Equal(UpstreamH2Tests.Digest(content), came);
            // (a flush ends in a record that is not whole, and there are as many of them as the output, or the socket, was full)
            Assert.True(whole >= 48, $"{whole} whole records and {others} others");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request leaves in one send, its content with its head, where 64 KiB hold both: a small one, whose records go through the engine's own output, and one of several records, the short one at its end among them. (The
    /// small one took two, and the server a wake for each.)
    /// </summary>
    /// <param name="which">Whose client.</param>
    /// <param name="octets">The content's length.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, 1024)]
    [InlineData(SideBySideHandler.Workers, Several)]
    [InlineData(SideBySideHandler.Blocking, 1024)]
    [InlineData(SideBySideHandler.Blocking, Several)]
    public async Task AHeadAndItsContentLeaveInOneSend(SideBySideHandler which, int octets)
    {
        Platform.RequireLinuxX64();
        const int requests = 20;
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = UpstreamH2Tests.Pattern(octets);
        var segments = new ConcurrentQueue<int>();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                byte[] came = TlsOrigin.ReadBody(connection.Stream, head);
                segments.Enqueue(Segments(connection.Socket));
                TlsOrigin.Answer(connection.Stream, Encoding.ASCII.GetBytes(UpstreamH2Tests.Digest(came)));
            }
        });
        using HttpClient client = SideBySide.Client(which, root: pki.Root);
        for (int i = 0; i <= requests; i++)
        {
            using HttpResponseMessage answer = await client.PostAsync($"https://127.0.0.1:{origin.Port}/", new ByteArrayContent(content), ct);
            Assert.Equal(UpstreamH2Tests.Digest(content), await answer.Content.ReadAsStringAsync(ct));
        }

        Assert.Equal(1, origin.Connections);
        AssertOneSendEach(segments);
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// The same for every length around the one at which a content goes into the buffer and no more through the engine's own output: what goes there has to fit with its head and the records' own octets, or its end would have a send to itself.
    /// </summary>
    /// <param name="which">Whose client.</param>
    /// <param name="version">The version that the server takes: its records' own octets are 22 or 29.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, SslProtocols.Tls13)]
    [InlineData(SideBySideHandler.Workers, SslProtocols.Tls12)]
    [InlineData(SideBySideHandler.Blocking, SslProtocols.Tls13)]
    [InlineData(SideBySideHandler.Blocking, SslProtocols.Tls12)]
    public async Task EveryLengthNearTheOutputsLeavesInOneSend(SideBySideHandler which, SslProtocols version)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = UpstreamH2Tests.Pattern(13_000);
        var segments = new ConcurrentQueue<(int Octets, int Segments)>();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                int octets = TlsOrigin.ReadBody(connection.Stream, head).Length;
                segments.Enqueue((octets, Segments(connection.Socket)));
                TlsOrigin.Answer(connection.Stream, "taken"u8.ToArray());
            }
        }, version);
        using HttpClient client = SideBySide.Client(which, root: pki.Root);
        for (int octets = 9_000; octets < content.Length; octets += 16)
        {
            using HttpResponseMessage answer = await client.PostAsync($"https://127.0.0.1:{origin.Port}/", new ByteArrayContent(content, 0, octets), ct);
            Assert.Equal("taken", await answer.Content.ReadAsStringAsync(ct));
        }

        Assert.Equal(1, origin.Connections);
        Assert.Equal(250, segments.Count);
        (int Octets, int Sends)[] others = [.. segments.Zip(segments.Skip(1), (one, next) => (next.Octets, Sends: next.Segments - one.Segments)).Where(each => each.Sends != 1)];
        Assert.True(others.Length <= Twice, $"not in one send: {string.Join(", ", others)}");
        Assert.Empty(origin.Failures);
    }

    /// <summary>The same over HTTP/2: the head's frame and the content's three, sealed into three records, are one send.</summary>
    [Fact]
    public unsafe void AContentsFramesLeaveInOneSend()
    {
        Platform.RequireLinuxX64();
        const int requests = 10;
        byte[] content = UpstreamH2Tests.Pattern(Several);
        var segments = new ConcurrentQueue<int>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((InitialWindow, 1 << 24));
            peer.SendU32(H2Peer.WindowUpdate, 0, 1 << 24);
            peer.Respond(peer.Next().Stream, 200, "ready"u8.ToArray());     // (the client has the windows once it has this)
            for (int i = 0; i <= requests; i++)
            {
                H2Request request = peer.Next();
                peer.Tls!.Run(p => segments.Enqueue(Segments(p.Socket)));
                peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes(UpstreamH2Tests.Digest(request.Body)));
            }

            peer.WaitForClose();
        }, tls: _ => UpstreamH2TlsTests.Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call ready = engine.Send(upstream, "GET", "/");
            ready.Wait();
            Assert.Equal("ready", ready.BodyText);
            for (int i = 0; i <= requests; i++)
            {
                H2Call taken = engine.Send(upstream, "POST", "/", content, borrowed: true);
                taken.Wait();
                Assert.Equal(UpstreamH2Tests.Digest(content), taken.BodyText);
            }

            Assert.Equal(1, origin.Connections);
            AssertOneSendEach(segments);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A message that a content of no declared length flushes leaves in one send: its chunk's size line, its octets and their line's end. (Each of the three had a send of its own.) A large one's line does not go ahead through the engine's own
    /// output either.
    /// </summary>
    /// <param name="octets">Its length.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(100)]
    [InlineData(Several)]
    public async Task AMessageLeavesInOneSend(int octets)
    {
        Platform.RequireLinuxX64();
        const int messages = 20;
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] message = UpstreamH2Tests.Pattern(octets);
        byte[] chunk = [.. Encoding.ASCII.GetBytes($"{octets:x}\r\n"), .. message, .. "\r\n"u8];
        var segments = new ConcurrentQueue<int>();
        using var heard = new SemaphoreSlim(0);
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            Assert.Contains("Transfer-Encoding: chunked", TlsOrigin.ReadHead(connection.Stream), StringComparison.OrdinalIgnoreCase);
            byte[] came = new byte[chunk.Length];
            for (int i = 0; i <= messages; i++)
            {
                connection.Stream.ReadExactly(came);
                Assert.Equal(chunk, came);
                segments.Enqueue(Segments(connection.Socket));
                heard.Release();
            }

            Assert.Equal("0\r\n\r\n", Encoding.ASCII.GetString(ReadOf(connection.Stream, 5)));
            TlsOrigin.Answer(connection.Stream, "heard"u8.ToArray());
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: pki.Root);
        using var content = new Conversation(async stream =>
        {
            for (int i = 0; i <= messages; i++)
            {
                await stream.WriteAsync(message, ct);
                await stream.FlushAsync(ct);
                Assert.True(await heard.WaitAsync(20_000, ct), "the message never came");
            }
        });
        using HttpResponseMessage answer = await client.PostAsync($"https://127.0.0.1:{origin.Port}/", content, ct);
        Assert.Equal("heard", await answer.Content.ReadAsStringAsync(ct));
        Assert.Empty(origin.Failures);
        AssertOneSendEach(segments);
    }

    /// <summary>Pieces of an upload that wait together leave together: as many sends for three of them as for one, all of them lent before the connection was there.</summary>
    /// <remarks>Every send of such a connection is counted, the handshake's two and the head's among them.</remarks>
    [Fact]
    public unsafe void PiecesThatWaitTogetherLeaveTogether()
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(3000);
        int Sends(int pieces)
        {
            int sends = 0;
            using var begin = new ManualResetEventSlim();
            using var pki = new TlsTestPki();
            using var config = new HttpsClientConfig(["http/1.1"]);
            using var origin = new TlsOrigin(pki.Server, connection =>
            {
                string head = TlsOrigin.ReadHead(connection.Stream)!;
                byte[] came = TlsOrigin.ReadBody(connection.Stream, head);
                sends = Segments(connection.Socket);
                TlsOrigin.Answer(connection.Stream, Encoding.ASCII.GetBytes(UpstreamH2Tests.Digest(came)));
            }, below: stream => new RecordTap(stream, begin));
            using var engine = new StreamEngine(workers: 1);
            nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer);
            try
            {
                StreamCall call = engine.PostUpload(upstream, "/", content.Length);
                for (int i = 0, each = content.Length / pieces; i < pieces; i++)
                {
                    Assert.Equal(0, call.Send(content.AsSpan(i * each, each), last: i == pieces - 1));
                }

                TakesAll(engine);
                begin.Set();                                                // (the server reads the client's hello now)
                call.WaitSent(pieces);
                AssertAnswered(call);
                Assert.Empty(origin.Failures);
                return sends;
            }
            finally
            {
                begin.Set();
                Native.UpstreamDestroy(upstream);
            }
        }

        int Least(int pieces) => Enumerable.Range(0, 3).Min(_ => Sends(pieces));     // (a segment that TCP sent twice is not in the least of three)
        Assert.Equal(Least(1), Least(3));
    }

    /// <summary>
    /// Pieces of every size that wait together arrive in their order, whichever of them go through the engine's own output and which through the buffer: a large one behind a small one waits for that one to leave, and a small one behind
    /// a large one goes into the buffer with it.
    /// </summary>
    [Fact]
    public unsafe void PiecesOfEverySizeKeepTheirOrder()
    {
        Platform.RequireLinuxX64();
        int[] sizes = [100, 40_000, 1, 20_000, 3_000, 70_000, 10];
        byte[] content = UpstreamH2Tests.Pattern(sizes.Sum());
        string? came = null;
        using var begin = new ManualResetEventSlim();
        using var pki = new TlsTestPki();
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            string head = TlsOrigin.ReadHead(connection.Stream)!;
            came = UpstreamH2Tests.Digest(TlsOrigin.ReadBody(connection.Stream, head));
            TlsOrigin.Answer(connection.Stream, "taken"u8.ToArray());
        }, below: stream => new RecordTap(stream, begin));
        using var engine = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer);
        try
        {
            StreamCall call = engine.PostUpload(upstream, "/", content.Length);
            for (int i = 0, at = 0; i < sizes.Length; at += sizes[i++])
            {
                Assert.Equal(0, call.Send(content.AsSpan(at, sizes[i]), last: i == sizes.Length - 1));
            }

            TakesAll(engine);
            begin.Set();                                                    // (the server reads the client's hello now)
            call.WaitSent(sizes.Length);
            AssertAnswered(call);
            Assert.Equal(UpstreamH2Tests.Digest(content), came);
            Assert.Empty(origin.Failures);
        }
        finally
        {
            begin.Set();
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The octets are right where the socket takes a part of what is sent, again and again: a server with little room that reads a little at a time. The buffer's records go on from where they stopped, and the next ones are
    /// sealed only behind them.
    /// </summary>
    /// <param name="which">Whose client.</param>
    /// <param name="chunked">Whether the content names no length.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.Workers, true)]
    [InlineData(SideBySideHandler.Blocking, false)]
    public async Task GoesOnWhereTheSocketTookAPart(SideBySideHandler which, bool chunked)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = UpstreamH2Tests.Pattern((5 << 20) + 77);
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                byte[] came = TlsOrigin.ReadBody(connection.Stream, head);
                TlsOrigin.Answer(connection.Stream, Encoding.ASCII.GetBytes(UpstreamH2Tests.Digest(came)));
            }
        }, below: stream => new RecordTap(stream, most: 7000), receiveBuffer: 8192);
        using HttpClient client = SideBySide.Client(which, root: pki.Root);
        using HttpContent body = chunked
            ? new Conversation(async stream =>
            {
                for (int at = 0; at < content.Length; at += 300_000)
                {
                    await stream.WriteAsync(content.AsMemory(at, Math.Min(300_000, content.Length - at)), ct);
                }
            })
            : new ByteArrayContent(content);
        using HttpResponseMessage answer = await client.PostAsync($"https://127.0.0.1:{origin.Port}/", body, ct);
        Assert.Equal(UpstreamH2Tests.Digest(content), await answer.Content.ReadAsStringAsync(ct));
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// A server that asks for a new key while the client's records wait for it to read on (RFC 9846 4.7.3): the client's KeyUpdate comes behind them, though it was made in the engine's own output and they lie in the buffer. In any
    /// other order the server opens them with the wrong key. Over HTTP/2, where a client reads while it sends.
    /// </summary>
    [Fact]
    public unsafe void AnswersAKeyUpdateBehindTheRecordsThatWait()
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(8 << 20);                  // (more than both sockets hold)
        string? came = null;
        int updates = 0;
        using var server = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("h2"), peer =>
        {
            Assert.True(peer.Handshake());
            byte[] window = [1, 0, 0, 0];
            peer.Write([.. H2Peer.Frame(H2Peer.Settings, 0, 0, [0, InitialWindow, .. window]), .. H2Peer.Frame(H2Peer.WindowUpdate, 0, 0, window)]);
            for (int i = 0; i < 3; i++)
            {
                Pause.AtLeast(200);                                         // the client sends until its socket is full, and reads what comes
                Assert.Equal(0, peer.Tls.KeyUpdate(request: true));
                peer.Flush();
                Pause.AtLeast(100);
                int before = peer.Plain.Count;
                Assert.True(peer.Pump(p => p.Plain.Count > before + 500_000), "the content did not go on");
            }

            came = UpstreamH2Tests.Digest(ContentOf(peer));
            updates = peer.Events.Count(e => e.Event.Kind == TlsEngine.EventNone);
            peer.Write([.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndStream | H2Peer.EndHeaders, 1, [0x88])]);     // (:status 200)
            peer.WaitForEnd();
        });
        using var config = new HttpsClientConfig(["h2"]);
        using (var engine = new H2Engine())
        {
            nint upstream = Upstream(server.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
            try
            {
                H2Call call = engine.Send(upstream, "POST", "/", content, borrowed: true);
                call.Wait();
                Assert.Equal((0, 200), (call.Error, call.Status));
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }

        server.Dispose();
        Assert.Empty(server.Errors);
        Assert.Equal(UpstreamH2Tests.Digest(content), came);
        Assert.True(updates >= 3, $"the client changed its key {updates} times");
    }

    /// <summary>
    /// The same under two layers, where the proxy asks for a new key and the origin does (RFC 9846 4.7.3) while the client's records wait for a proxy that reads nothing. The origin's layer has its answer to say, and the proxy's takes nothing
    /// into its buffer, for its own answer lies behind it in the engine's output: so all of it waits, and goes in the order in which it was sealed. Otherwise one of the two would open records with the wrong key. The worker has time for others
    /// meanwhile: it does not try again and again.
    /// </summary>
    /// <remarks>So a lower layer comes to have no room while the socket has none either (utls_layer_flush's .room). A request's octets do not bring that about, for they stay unsealed as long as records wait; it takes something that an engine
    /// queues by itself. Both sockets keep a few KiB, and the proxy stops in the midst of the content: so the last flush, of up to 64 KiB, left a rest in the lower layer. Then the client's is made wide, that rest leaves at once, and there is room
    /// for the answer above. Until 2026-12-28 both were as wide as the kernel makes them, for 8 MiB of content. It calls such a socket writable once a third is free: a client that had emptied its layers into one waited there, with nothing in them
    /// and with room for both answers, and in five runs of six the edge was not met. The coverage gate had it by luck.</remarks>
    [Fact]
    public unsafe void AnswersTwoKeyUpdatesUnderTwoLayers()
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(1 << 20);
        string? came = null;
        int updates = 0, outer = 0;
        using var asks = new ManualResetEventSlim();
        using var waits = new ManualResetEventSlim();                       // both answers wait in the client
        using var served = new ManualResetEventSlim();                      // and its worker has served another origin
        using var server = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("h2"), peer =>
        {
            Assert.True(peer.Handshake());
            byte[] window = [1, 0, 0, 0];
            peer.Write([.. H2Peer.Frame(H2Peer.Settings, 0, 0, [0, InitialWindow, .. window]), .. H2Peer.Frame(H2Peer.WindowUpdate, 0, 0, window)]);
            Assert.True(peer.Pump(_ => asks.IsSet, 40_000), "the proxy never asked");       // (it reads on: the proxy may be at a send to it)
            int before = Quiet(peer);
            Assert.Equal(0, peer.Tls.KeyUpdate(request: true));
            peer.Flush();
            came = UpstreamH2Tests.Digest(ContentOf(peer));
            updates = Quiet(peer) - before;
            peer.Write([.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndStream | H2Peer.EndHeaders, 1, [0x88])]);     // (:status 200)
            peer.WaitForEnd();
        });
        using var proxy = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("http/1.1"), peer =>
        {
            Assert.True(peer.Handshake());
            _ = peer.ReadRequest();
            peer.Write("HTTP/1.1 200 Connection established\r\n\r\n");
            using var origin = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            origin.Connect(IPAddress.Loopback, server.Port);
            byte[] back = new byte[1 << 16];
            int passed = 0;
            void Relay(Func<bool> until)
            {
                while (!until())
                {
                    _ = peer.Pump(p => p.Plain.Count > 0, 2);
                    if (peer.Plain.Count > 0)
                    {
                        passed += peer.Plain.Count;
                        origin.Send(CollectionsMarshal.AsSpan(peer.Plain));
                        peer.Plain.Clear();
                    }

                    while (origin.Poll(0, SelectMode.SelectRead) && origin.Receive(back) is var octets and > 0)
                    {
                        peer.Write(back.AsSpan(0, octets));
                    }
                }
            }

            int client = OwnSocket.To(((IPEndPoint)peer.Socket.LocalEndPoint!).Port, ((IPEndPoint)peer.Socket.RemoteEndPoint!).Port);
            OwnSocket.Narrow(client);
            Relay(() => passed > 500_000);                                  // (its own count: the origin's thread may be late to say that it has as much)
            Assert.True(SpinWait.SpinUntil(() => OwnSocket.IsFull(client), 20_000), "the client's socket was never full");
            int before = Quiet(peer);
            Assert.Equal(0, peer.Tls.KeyUpdate(request: true));
            peer.Flush();
            OwnSocket.AwaitRead(peer.Socket);                               // (its answer lies behind the records that wait)
            asks.Set();
            peer.Write(back.AsSpan(0, origin.Receive(back)));
            OwnSocket.AwaitRead(peer.Socket);
            Pause.AtLeast(50);                                              // (it has read both, and its answers wait)
            waits.Set();
            Assert.True(served.Wait(20_000), "the client's worker served nobody else");
            OwnSocket.Widen(client);
            Relay(() => peer.Ended);
            outer = Quiet(peer) - before;
        }, receiveBuffer: 8_192);
        using var inside = new HttpsClientConfig(["h2"]);
        using var around = new HttpsClientConfig(["http/1.1"]);
        using (var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, OriginTls = inside, ProxyTls = around }.Open())
        using (var beside = new ScriptedUpstream(_ => UpstreamReply.Ok("beside")))
        using (var engine = new H2Engine())
        {
            nint other = Upstream(beside.Port, 0, null);
            try
            {
                H2Call call = engine.Send(upstream.Pointer, "POST", "/", content, borrowed: true);
                Assert.True(waits.Wait(40_000, TestContext.Current.CancellationToken), "the answers never waited");
                H2Call meanwhile = engine.Send(other, "GET", "/");
                meanwhile.Wait(10_000);
                Assert.Equal((0, 200), (meanwhile.Error, meanwhile.Status));
                served.Set();
                call.Wait(60_000);
                Assert.Equal((0, 200), (call.Error, call.Status));
            }
            finally
            {
                served.Set();                                               // (a worker that turns in circles for want of room gets some, and can be stopped)
                Native.UpstreamDestroy(other);
            }
        }

        proxy.Dispose();
        server.Dispose();
        Assert.Empty(proxy.Errors);
        Assert.Empty(server.Errors);
        Assert.Equal(UpstreamH2Tests.Digest(content), came);
        Assert.Equal((1, 1), (updates, outer));

        // The records so far that brought a peer nothing: a KeyUpdate is one.
        static int Quiet(EngineTlsPeer peer) => peer.Events.Count(e => e.Event.Kind == TlsEngine.EventNone);
    }

    /// <summary>
    /// An origin's PINGs under two layers, while the proxy reads nothing. The proxy's layer has a buffer full of the content's records, and its socket takes none of them. So the answers wait behind what is left of the content, not sealed yet, and
    /// come behind those records, every one of them and in the order in which they were asked for.
    /// </summary>
    /// <remarks>It was made on 2026-12-26 for a lower layer that has no room while its socket has none either, and was believed to come there until its own marks were looked at. As long as records wait no frame is sealed, so that is
    /// <see cref="AnswersTwoKeyUpdatesUnderTwoLayers"/>'s part.</remarks>
    [Fact]
    public unsafe void AnswersPingsBehindTheRecordsOfTwoLayers()
    {
        Platform.RequireLinuxX64();
        const int Pings = 40;
        byte[] content = UpstreamH2Tests.Pattern(8 << 20);                  // (more than the client's socket and the proxy's hold: 4 MiB and some KiB)
        string? came = null;
        long[] acknowledged = [];
        using var begun = new ManualResetEventSlim();
        using var full = new ManualResetEventSlim();
        using var server = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("h2"), peer =>
        {
            Assert.True(peer.Handshake());
            byte[] window = [1, 0, 0, 0];
            peer.Write([.. H2Peer.Frame(H2Peer.Settings, 0, 0, [0, InitialWindow, .. window]), .. H2Peer.Frame(H2Peer.WindowUpdate, 0, 0, window)]);
            Assert.True(peer.Pump(p => p.Plain.Count > 500_000), "the content did not begin");
            begun.Set();
            Assert.True(peer.Pump(_ => full.IsSet, 30_000), "the client's socket was never full");
            peer.Write([.. Enumerable.Range(0, Pings).SelectMany(i => H2Peer.Frame(H2Peer.Ping, 0, 0, BitConverter.GetBytes((long)i)))]);
            came = UpstreamH2Tests.Digest(ContentOf(peer));
            _ = peer.Pump(p => Acknowledged(p).Length == Pings, 5_000);
            acknowledged = Acknowledged(peer);
            peer.Write([.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndStream | H2Peer.EndHeaders, 1, [0x88])]);     // (:status 200)
            peer.WaitForEnd();
        });
        using var proxy = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("http/1.1"), peer =>
        {
            Assert.True(peer.Handshake());
            _ = peer.ReadRequest();
            peer.Write("HTTP/1.1 200 Connection established\r\n\r\n");
            using var origin = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            origin.Connect(IPAddress.Loopback, server.Port);
            Relay(peer, origin, () => begun.IsSet);
            int client = OwnSocket.To(((IPEndPoint)peer.Socket.LocalEndPoint!).Port, ((IPEndPoint)peer.Socket.RemoteEndPoint!).Port);
            Assert.True(SpinWait.SpinUntil(() => OwnSocket.IsFull(client), 20_000), "the client's socket was never full");
            full.Set();
            byte[] pings = new byte[4_096];
            peer.Write(pings.AsSpan(0, origin.Receive(pings)));             // for a client that can say nothing just now
            OwnSocket.AwaitRead(peer.Socket);
            Pause.AtLeast(50);                                              // (it has read them, and answers)
            Relay(peer, origin, () => peer.Ended);
        }, receiveBuffer: 8_192);
        using var inside = new HttpsClientConfig(["h2"]);
        using var around = new HttpsClientConfig(["http/1.1"]);
        using (var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, OriginTls = inside, ProxyTls = around }.Open())
        using (var engine = new H2Engine())
        {
            H2Call call = engine.Send(upstream.Pointer, "POST", "/", content, borrowed: true);
            call.Wait(60_000);
            Assert.Equal((0, 200), (call.Error, call.Status));
        }

        proxy.Dispose();
        server.Dispose();
        Assert.Empty(proxy.Errors);
        Assert.Empty(server.Errors);
        Assert.Equal(UpstreamH2Tests.Digest(content), came);
        Assert.Equal(Enumerable.Range(0, Pings).Select(i => (long)i), acknowledged);
    }

    /// <summary>A proxy's part in a tunnel: what its client says goes to the origin, and what the origin says comes back.</summary>
    /// <param name="peer">The client's connection, its CONNECT answered.</param>
    /// <param name="origin">The origin's.</param>
    /// <param name="until">When it is enough: asked before each look at the two.</param>
    /// <exception cref="SocketException">Either connection broke off.</exception>
    private static void Relay(EngineTlsPeer peer, Socket origin, Func<bool> until)
    {
        byte[] back = new byte[1 << 16];
        while (!until())
        {
            _ = peer.Pump(p => p.Plain.Count > 0, 2);
            if (peer.Plain.Count > 0)
            {
                origin.Send(CollectionsMarshal.AsSpan(peer.Plain));
                peer.Plain.Clear();
            }

            while (origin.Poll(0, SelectMode.SelectRead) && origin.Receive(back) is var octets and > 0)
            {
                peer.Write(back.AsSpan(0, octets));
            }
        }
    }

    /// <summary>The PINGs that a client has acknowledged so far, by the number each carries.</summary>
    /// <param name="peer">Its HTTP/2 connection, from the preface on.</param>
    /// <returns>The numbers, in the order in which they came.</returns>
    private static long[] Acknowledged(EngineTlsPeer peer)
    {
        var numbers = new List<long>();
        ReadOnlySpan<byte> plain = CollectionsMarshal.AsSpan(peer.Plain);
        for (int at = 24; plain.Length - at >= 9;)                          // (behind the preface)
        {
            int length = plain[at] << 16 | plain[at + 1] << 8 | plain[at + 2];
            if (plain.Length - at < 9 + length)
            {
                break;
            }

            if (plain[at + 3] == H2Peer.Ping && (plain[at + 4] & H2Peer.Ack) != 0)
            {
                numbers.Add(BitConverter.ToInt64(plain[(at + 9)..]));
            }

            at += 9 + length;
        }

        return [.. numbers];
    }

    /// <summary>
    /// A content whose answer came first, through a proxy that speaks TLS itself: as the client's worker stops, the end of it lies in a record of the lower layer, the proxy's, and nowhere above. The stop waits for that too, and the origin gets
    /// the content whole.
    /// </summary>
    /// <remarks>The record has to stay there until the proxy reads, so both sockets keep a few KiB, and the end of the content is longer than they have left. (Until 2026-12-26 the proxy's was as wide as the kernel makes them, and one look at the
    /// client's told that it was full. A look that fell into a write found it so with room for everything: the proxy's kernel had it all, and the stop was over at the client's next look at it, in 291 ms, twice in a hundred runs of the suite.)</remarks>
    [Fact]
    public unsafe void DeliversAnAnsweredContentUnderTwoLayers()
    {
        Platform.RequireLinuxX64();
        byte[] piece = UpstreamH2Tests.Pattern(4_000), end = UpstreamH2Tests.Pattern(10_800);
        string? came = null;
        using var windows = new ManualResetEventSlim();                     // the client knows how much it may send
        using var quiet = new ManualResetEventSlim();                       // the proxy reads nothing of the client's any more
        using var said = new ManualResetEventSlim();                        // the client has all of the content
        using var goesOn = new ManualResetEventSlim();                      // the proxy reads again
        using var server = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("h2"), peer =>
        {
            Assert.True(peer.Handshake());
            byte[] window = [1, 0, 0, 0];
            peer.Write([.. H2Peer.Frame(H2Peer.Settings, 0, 0, [0, InitialWindow, .. window]), .. H2Peer.Frame(H2Peer.WindowUpdate, 0, 0, window)]);
            Assert.True(peer.Pump(p => CollectionsMarshal.AsSpan(p.Plain).IndexOf((ReadOnlySpan<byte>)[0, 0, 0, H2Peer.Settings, 1, 0, 0, 0, 0]) >= 24), "the client acknowledged no SETTINGS");
            windows.Set();
            Assert.True(said.Wait(20_000), "the client never had all of it");
            peer.Write([.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndStream | H2Peer.EndHeaders, 1, [0x88])]);     // (:status 200, before it has read the content)
            came = UpstreamH2Tests.Digest(ContentOf(peer));
            peer.WaitForEnd();
        });
        using var proxy = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("http/1.1"), peer =>
        {
            Assert.True(peer.Handshake());
            _ = peer.ReadRequest();
            peer.Write("HTTP/1.1 200 Connection established\r\n\r\n");
            using var origin = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            origin.Connect(IPAddress.Loopback, server.Port);
            byte[] back = new byte[1 << 16];
            void Relay(bool fromTheClient, Func<bool> until)
            {
                while (!until())
                {
                    if (fromTheClient)
                    {
                        _ = peer.Pump(p => p.Plain.Count > 0, 2);
                        if (peer.Plain.Count > 0)
                        {
                            origin.Send(CollectionsMarshal.AsSpan(peer.Plain));
                            peer.Plain.Clear();
                        }
                    }

                    if (origin.Poll(2_000, SelectMode.SelectRead) && origin.Receive(back) is var octets and > 0)
                    {
                        peer.Write(back.AsSpan(0, octets));
                    }
                }
            }

            Relay(true, () => windows.IsSet);
            quiet.Set();
            Relay(false, () => goesOn.IsSet);
            Relay(true, () => peer.Ended);
        }, receiveBuffer: 4_096);
        using var inside = new HttpsClientConfig(["h2"]);
        using var around = new HttpsClientConfig(["http/1.1"]);
        var content = new List<byte>();
        long stopped;
        using (var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, OriginTls = inside, ProxyTls = around }.Open())
        using (var streams = new StreamEngine(workers: 1))
        {
            StreamCall call = streams.PostUpload(upstream.Pointer, "/up", length: null);
            Assert.True(quiet.Wait(20_000, TestContext.Current.CancellationToken), "the tunnel never opened");
            int socket = OwnSocket.To(proxy.Port);
            OwnSocket.Narrow(socket);
            int pieces = 0;
            do
            {
                Assert.InRange(pieces, 0, 2_000);
                Assert.Equal(0, call.Send(piece));
                content.AddRange(piece);
                call.WaitSent(++pieces);
                Pause.AtLeast(5);                                           // (it leaves the output at the end of the turn that took it)
            }
            while (!OwnSocket.IsFull(socket));
            Assert.Equal(0, call.Send(end, last: true));
            content.AddRange(end);
            call.WaitSent(pieces + 1);
            said.Set();
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));

            var clock = Stopwatch.StartNew();
            var reads = new Thread(() =>
            {
                Pause.AtLeast(700);
                goesOn.Set();
            });
            reads.Start();
            streams.Dispose();
            stopped = clock.ElapsedMilliseconds;
            Assert.True(reads.Join(20_000));
        }

        proxy.Dispose();
        server.Dispose();
        Assert.Empty(proxy.Errors);
        Assert.Empty(server.Errors);
        Assert.Equal(UpstreamH2Tests.Digest([.. content]), came);
        Assert.InRange(stopped, 600, 4_500);                                // (it waited for the proxy, and not to its grace's end)
    }

    /// <summary>
    /// A request that is given up while records of its content wait for the socket leaves them. No stream is open then, and the buffer goes back once it is empty, not sooner: what the server reads afterwards is whole, and the next request goes
    /// over the same connection.
    /// </summary>
    [Fact]
    public unsafe void ACancelLeavesTheRecordsThatWait()
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(8 << 20);                  // (more than both sockets hold)
        using var open = new ManualResetEventSlim();
        using var cancelled = new ManualResetEventSlim();
        using var server = new EngineTlsServer(() => UpstreamH2TlsTests.Engine("h2"), peer =>
        {
            Assert.True(peer.Handshake());
            byte[] window = [1, 0, 0, 0];
            peer.Write([.. H2Peer.Frame(H2Peer.Settings, 0, 0, [0, InitialWindow, .. window]), .. H2Peer.Frame(H2Peer.WindowUpdate, 0, 0, window)]);
            open.Set();
            Assert.True(cancelled.Wait(20_000), "the test never went on");
            int at = 24;                                                    // (the preface)
            bool Second(EngineTlsPeer p)
            {
                ReadOnlySpan<byte> plain = CollectionsMarshal.AsSpan(p.Plain);
                while (plain.Length - at >= 9)
                {
                    if (plain[at + 3] == H2Peer.Headers && plain[at + 8] == 3)
                    {
                        return true;
                    }

                    int next = at + 9 + (plain[at] << 16 | plain[at + 1] << 8 | plain[at + 2]);
                    if (next > plain.Length)
                    {
                        return false;
                    }

                    at = next;
                }

                return false;
            }

            Assert.True(peer.Pump(Second, 20_000), $"the second request never came behind {peer.Plain.Count} octets");
            peer.Write([.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndStream | H2Peer.EndHeaders, 3, [0x88])]);     // (:status 200)
            peer.WaitForEnd();
        });
        using var config = new HttpsClientConfig(["h2"]);
        using (var engine = new H2Engine())
        {
            nint upstream = Upstream(server.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
            try
            {
                H2Call given = engine.Send(upstream, "POST", "/", content, borrowed: true);
                Assert.True(open.Wait(20_000, TestContext.Current.CancellationToken), "the server never had the connection");
                int client = OwnSocket.To(server.Port);
                Assert.True(SpinWait.SpinUntil(() => OwnSocket.IsFull(client), 20_000), "the client's socket was never full");     // (given up before its head left, it has no stream, and the next request takes the number 1: so it went inside gVisor, 200 ms behind the post)
                Assert.Equal(0, engine.Cancel(given));
                given.Wait();
                Assert.True(given.Error < 0, "the content was gone before the request was given up");
                cancelled.Set();
                H2Call next = engine.Send(upstream, "GET", "/");
                next.Wait();
                Assert.Equal((0, 200), (next.Error, next.Status));
            }
            finally
            {
                cancelled.Set();
                Native.UpstreamDestroy(upstream);
            }
        }

        server.Dispose();
        Assert.Empty(server.Errors);
    }

    /// <summary>
    /// A server's record_size_limit is kept (RFC 8449): where a record may hold 64 octets, a whole one's place in the buffer takes as many of them as it has room for, and the content arrives as it was.
    /// </summary>
    [Fact]
    public unsafe void KeepsAServersRecordSizeLimit()
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(100_000);
        string? came = null;
        int most = 0;
        using var origin = new RawUpstream((socket, _) =>
        {
            using var server = new Tls12TestServer("p256") { RecordSizeLimit = 64 };
            void Take()
            {
                byte[] header = Exactly(socket, 5);
                server.Take([.. header, .. Exactly(socket, BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3)))]);
            }

            Take();
            socket.Send(server.Flight());
            while (!server.ClientFinished)
            {
                Take();
            }

            socket.Send(server.Finish());
            int head = 0, octets = 0, taken = 0;
            while (head == 0 || octets < head + content.Length)
            {
                Take();
                for (; taken < server.Data.Count; taken++)
                {
                    octets += server.Data[taken].Length;
                }

                if (head == 0)
                {
                    int end = server.Data.SelectMany(d => d).ToArray().AsSpan().IndexOf("\r\n\r\n"u8);
                    head = end < 0 ? 0 : end + 4;
                }
            }

            came = UpstreamH2Tests.Digest([.. server.Data.SelectMany(d => d).Skip(head)]);
            most = server.Data.Max(d => d.Length);
            socket.Send(server.SealData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ntaken"u8.ToArray()));
            RawUpstream.WaitForClose(socket);
        });
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/", content, borrowed: true);
            call.Wait();
            Assert.Equal((0, "taken"), (call.Error, call.BodyText));
            Assert.Equal(UpstreamH2Tests.Digest(content), came);
            Assert.Equal(64, most);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>What a client's one HTTP/2 request has for a content, read to its end.</summary>
    /// <param name="peer">The connection, its handshake done.</param>
    /// <returns>The content.</returns>
    private static byte[] ContentOf(EngineTlsPeer peer)
    {
        var content = new MemoryStream();
        int at = 24;                                                        // (the preface)
        bool whole = false;
        bool Next(EngineTlsPeer p)
        {
            ReadOnlySpan<byte> plain = CollectionsMarshal.AsSpan(p.Plain);
            while (plain.Length - at >= 9)
            {
                int length = plain[at] << 16 | plain[at + 1] << 8 | plain[at + 2];
                if (plain.Length - at < 9 + length)
                {
                    break;
                }

                if (plain[at + 3] == H2Peer.Data)
                {
                    content.Write(plain.Slice(at + 9, length));
                    whole |= (plain[at + 4] & H2Peer.EndStream) != 0;
                }

                at += 9 + length;
            }

            return whole;
        }

        Assert.True(peer.Pump(Next, 20_000), $"the content broke off at {content.Length} octets");
        return content.ToArray();
    }

    /// <summary>So many octets of a socket.</summary>
    /// <param name="socket">The socket.</param>
    /// <param name="count">How many.</param>
    /// <returns>The octets.</returns>
    /// <exception cref="IOException">The other side ended first.</exception>
    private static byte[] Exactly(Socket socket, int count)
    {
        byte[] octets = new byte[count];
        for (int at = 0; at < count;)
        {
            int came = socket.Receive(octets, at, count - at, SocketFlags.None);
            at += came > 0 ? came : throw new IOException("the client closed inside a record");
        }

        return octets;
    }

    /// <summary>
    /// Inside a proxy's TLS the server's records are the proxy's content: both layers seal whole ones, and a mebibyte arrives as it was. (Four whole records of the inner layer are 88 octets longer than what they hold, which is a
    /// fifth record of the outer one.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SealsWholeRecordsInsideAProxysTls()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = UpstreamH2Tests.Pattern(64 * Whole);
        var taps = new ConcurrentQueue<RecordTap>();
        using var pki = new TlsTestPki(["origin.test", "localhost"]);
        using TlsOrigin origin = Digesting(pki, SslProtocols.Tls13, taps);
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port, pki.Server);
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through, "https", host: "localhost"), pki.Root);
        using HttpResponseMessage answer = await client.PostAsync("https://origin.test/", new ByteArrayContent(content), ct);
        Assert.Equal(UpstreamH2Tests.Digest(content), await answer.Content.ReadAsStringAsync(ct));
        Assert.Equal(64, Assert.Single(taps).Records.Count(octets => octets > Whole));
        origin.Dispose();
        through.AssertNoFailures();
    }

    /// <summary>
    /// Nor is the outer layer behind: the three records that a content comes to inside leave in one send to the proxy, for all of them are its content. (Taken for little, each part of them that the engine's own output holds would have a send.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AContentInsideAProxysTlsLeavesInOneSend()
    {
        Platform.RequireLinuxX64();
        const int requests = 20;
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = UpstreamH2Tests.Pattern(Several);
        var segments = new ConcurrentQueue<int>();
        Socket? there = null;
        using var pki = new TlsTestPki(["origin.test", "localhost"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                byte[] came = TlsOrigin.ReadBody(connection.Stream, head);
                segments.Enqueue(Segments(there!));                         // (whatever is here came through that one first)
                TlsOrigin.Answer(connection.Stream, Encoding.ASCII.GetBytes(UpstreamH2Tests.Digest(came)));
            }
        });
        using var through = new ScriptedProxy(hop =>
        {
            Assert.NotNull(hop.ReadHead());
            there = hop.Socket;
            hop.Send("HTTP/1.1 200 Connection established\r\n\r\n");
            hop.Relay(origin.Port);
        }, pki.Server);
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through, "https", host: "localhost"), pki.Root);
        for (int i = 0; i <= requests; i++)
        {
            using HttpResponseMessage answer = await client.PostAsync("https://origin.test/", new ByteArrayContent(content), ct);
            Assert.Equal(UpstreamH2Tests.Digest(content), await answer.Content.ReadAsStringAsync(ct));
        }

        Assert.Equal((1, 1), (through.Connections, origin.Connections));
        AssertOneSendEach(segments);
        Assert.Empty(origin.Failures);
        origin.Dispose();
        through.AssertNoFailures();
    }

    /// <summary>SETTINGS_INITIAL_WINDOW_SIZE (RFC 9113 6.5.2).</summary>
    private const int InitialWindow = 4;

    /// <summary>An origin that answers each request with the digest of its content, its client's records counted.</summary>
    /// <param name="pki">Its certificate's maker.</param>
    /// <param name="version">The version of TLS that it takes.</param>
    /// <param name="taps">Gets each connection's tap.</param>
    /// <returns>The origin.</returns>
    private static TlsOrigin Digesting(TlsTestPki pki, SslProtocols version, ConcurrentQueue<RecordTap> taps) => new(pki.Server, connection =>
    {
        while (TlsOrigin.ReadHead(connection.Stream) is { } head)
        {
            byte[] came = TlsOrigin.ReadBody(connection.Stream, head);
            TlsOrigin.Answer(connection.Stream, Encoding.ASCII.GetBytes(UpstreamH2Tests.Digest(came)));
        }
    }, version, below: stream =>
    {
        var tap = new RecordTap(stream);
        taps.Enqueue(tap);
        return tap;
    });

    /// <summary>An upstream of one member on 127.0.0.1.</summary>
    /// <param name="port">Its port.</param>
    /// <param name="flags">Its kind.</param>
    /// <param name="config">Its TLS configuration.</param>
    /// <returns>The upstream, for the caller to destroy.</returns>
    /// <exception cref="InvalidOperationException">The library refused it.</exception>
    internal static unsafe nint Upstream(int port, uint flags, TlsClientConfig* config)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port), Flags = flags };
        var settings = new UpstreamOptions { Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast, Tls = config };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&settings, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }

    /// <summary>
    /// Waits until an engine's one worker has taken all that was posted to it. It takes posts and pieces in their order, so it has the ones before once it says of one more, to a port that nobody listens at, that this failed.
    /// </summary>
    /// <param name="engine">The engine, of one worker.</param>
    private static unsafe void TakesAll(StreamEngine engine)
    {
        using var closed = new TcpClosedPort();
        nint upstream = Upstream(closed.Port, 0, null);
        try
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            Assert.True(call.HeadError < 0, $"a port that nobody listens at answered {call.Status}");
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Asserts that a call was answered with a 200, and reads what it was answered: a stream that nobody ends would hold the engine's stop for its whole grace, five seconds.</summary>
    /// <param name="call">The call.</param>
    private static void AssertAnswered(StreamCall call)
    {
        call.WaitHead();
        Assert.Equal((0, 200), (call.HeadError, call.Status));
        if (call.Stream != 0)
        {
            Assert.Equal(1, call.ReadToEnd(4096));
        }
    }

    /// <summary>
    /// The segments with octets in them that a socket got so far (TCP_INFO's tcpi_data_segs_in). On the loopback device each send of up to 65,483 octets is one, whoever is how slow: so they count the other side's sends, but for
    /// one that TCP sent again (<see cref="Twice"/>).
    /// </summary>
    /// <param name="socket">The socket.</param>
    /// <returns>Their number.</returns>
    private static int Segments(Socket socket)
    {
        Span<byte> info = stackalloc byte[232];
        int length = socket.GetRawSocketOption(6, 11, info);                // IPPROTO_TCP, TCP_INFO
        Assert.True(length >= 156, $"this kernel's TCP_INFO has {length} octets");
        return BinaryPrimitives.ReadInt32LittleEndian(info[152..]);
    }

    /// <summary>
    /// How many requests of a test's may have come in two segments though the client sent them once. TCP sends the last segment again where its acknowledgment is late (a tail loss probe, RFC 8985 7), as from a server that has nothing to say back,
    /// on a machine that has more to do than it can; and the socket counts both. (Measured on 2026-12-26 beside six loops that never rest: 57 in 360 rounds of <see cref="AMessageLeavesInOneSend"/>, and none with net.ipv4.tcp_early_retrans at 0.)
    /// What the client itself cuts in two, it cuts each time.
    /// </summary>
    private const int Twice = 2;

    /// <summary>Asserts that each of a test's requests came in one send, all but <see cref="Twice"/> at the most.</summary>
    /// <param name="segments">What <see cref="Segments"/> said behind each of them; the first is where the count begins.</param>
    private static void AssertOneSendEach(IReadOnlyCollection<int> segments)
    {
        int[] sends = [.. segments.Zip(segments.Skip(1), (one, next) => next - one)];
        Assert.True(sends.Length >= 10 && sends.Count(each => each != 1) <= Twice, $"the sends of each request: {string.Join(", ", sends)}");
    }

    /// <summary>So many octets of a stream.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="count">How many.</param>
    /// <returns>The octets.</returns>
    private static byte[] ReadOf(Stream stream, int count)
    {
        byte[] octets = new byte[count];
        stream.ReadExactly(octets);
        return octets;
    }

    /// <summary>A content of no declared length that writes itself.</summary>
    /// <param name="writes">What it writes.</param>
    private sealed class Conversation(Func<Stream, Task> writes) : HttpContent
    {
        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => writes(stream);

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}

/// <summary>
/// (M5's client, C5) That a connection's buffer for whole records (src/HttpAsm/seal.asm) goes, counted at the library's own calls (<see cref="OwnHeap"/>): the whole process's, so these run beside no other test.
/// </summary>
/// <remarks>
/// Whether a connection that waits for its answer, or for its writer, still has its buffer is asked in tests/native/faults.c (seal_gone), which follows each block.
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class HttpsSendMemoryTests
{
    /// <summary>What each connection sends: more than the engine's own output takes at once.</summary>
    private const int Octets = 100_000;

    /// <summary>How often each state is looked at.</summary>
    private const int Rounds = 7;

    /// <summary>
    /// A connection over HTTP/2 keeps its buffer while a stream is open, for the next content may come at any time, and gives it back with the last of them: seen in what 40 connections let go of when the one request that still waited on
    /// each is answered.
    /// </summary>
    [Fact]
    public unsafe void GivesItBackOnceNoStreamIsOpen()
    {
        Platform.RequireLinuxX64();
        const int connections = 40;
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var heap = new OwnHeap();
        byte[] content = UpstreamH2Tests.Pattern(Octets);
        ManualResetEventSlim[] go = [.. Enumerable.Range(0, Rounds + 1).Select(_ => new ManualResetEventSlim())];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 1 << 24));                                   // (SETTINGS_INITIAL_WINDOW_SIZE)
            peer.SendU32(H2Peer.WindowUpdate, 0, 1 << 24);
            foreach (ManualResetEventSlim each in go)
            {
                H2Request waits = peer.Next();
                peer.Respond(peer.Next().Stream, 200, "taken"u8.ToArray());
                Assert.True(each.Wait(20_000, ct), "the test never went on");
                peer.Respond(waits.Stream, 200, "at last"u8.ToArray());
            }

            peer.WaitForClose();
        }, tls: _ => UpstreamH2TlsTests.Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint[] upstreams = [.. Enumerable.Range(0, connections).Select(_ => HttpsSendTests.Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer))];
        var gone = new List<long>();
        try
        {
            foreach (ManualResetEventSlim each in go)
            {
                H2Call[] waiting = [.. upstreams.Select(upstream => engine.Send(upstream, "GET", "/"))];
                H2Call[] posted = [.. upstreams.Select(upstream => engine.Send(upstream, "POST", "/", content, borrowed: true))];
                foreach (H2Call call in posted)
                {
                    call.Wait();
                    Assert.Equal("taken", call.BodyText);
                }

                long busy = heap.InUse;
                each.Set();
                foreach (H2Call call in waiting)
                {
                    call.Wait();
                    Assert.Equal("at last", call.BodyText);
                }

                Pause.AtLeast(50);                                          // (the turn that told the last answer ends)
                gone.Add((busy - heap.InUse) / connections);
            }

            Assert.True(gone.Skip(1).Order().ElementAt(Rounds / 2) > 50_000, $"a connection with nothing left to do let go of {string.Join(", ", gone)} octets");
            Assert.Equal(connections, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Array.ForEach(go, each => each.Set());
            foreach (nint upstream in upstreams)
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }

    /// <summary>A connection that breaks while its records wait for the socket takes the buffer with it: rounds of eight that a server resets in the middle of a content leave nothing.</summary>
    [Fact]
    public unsafe void ABrokenConnectionTakesItsBufferWithIt()
    {
        Platform.RequireLinuxX64();
        const int connections = 8;
        byte[] content = UpstreamH2Tests.Pattern(8 << 20);                  // (more than both sockets hold)
        GCHandle pinned = GCHandle.Alloc(content, GCHandleType.Pinned);     // (lent to the library until the calls' ends)
        using var pki = new TlsTestPki();
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            _ = TlsOrigin.ReadHead(connection.Stream);
            Pause.AtLeast(100);                                             // (the client's socket is full by then, and its buffer has records)
            connection.Socket.LingerState = new LingerOption(true, 0);
            connection.Socket.Close();
        }, receiveBuffer: 8192);
        using var engine = new StreamEngine(workers: 1);
        nint upstream = HttpsSendTests.Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer);
        try
        {
            HeapRounds.AssertNoGrowth(connections * 20, () =>           // (malloc's smallest block has 24 octets)
            {
                StreamCall[] calls = [.. Enumerable.Range(0, connections).Select(_ => engine.Post(upstream, "/", pull: true, body: content, lent: true))];
                foreach (StreamCall call in calls)
                {
                    call.WaitHead();
                    Assert.True(call.HeadError < 0, $"a request whose connection was reset heard {call.HeadError}, {call.Status}");
                }
            });
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
            pinned.Free();
        }
    }
}

/// <summary>
/// The stream under a server's TLS: it notes how long each record of application data is that the client sends (from TLS 1.3 on its last handshake message is one too, a short one), and may hold the first of them back, or give out a
/// few octets at a time.
/// </summary>
/// <param name="below">The connection's stream.</param>
/// <param name="begin">What the first read waits for; null: nothing.</param>
/// <param name="most">The octets that one read gives at the most, after a little rest; 0: whatever it asks for, at once.</param>
/// <param name="perSecond">The octets a second that all reads together give at the most; 0: any. Of the reads that wait alone (<see cref="Read(Span{byte})"/>).</param>
internal sealed class RecordTap(Stream below, ManualResetEventSlim? begin = null, int most = 0, int perSecond = 0) : Stream
{
    /// <summary>Since its first read at a pace, or null.</summary>
    private Stopwatch? since;

    /// <summary>The octets read at that pace.</summary>
    private long paced;

    /// <summary>The records' lengths, as their headers have them.</summary>
    private readonly List<int> records = [];

    /// <summary>The header that is being read.</summary>
    private readonly byte[] header = new byte[5];

    /// <summary>How much of it there is.</summary>
    private int inHeader;

    /// <summary>The octets that the record behind the last header still has.</summary>
    private int left;

    /// <summary>The lengths so far of the client's records of application data, sealed as they are.</summary>
    public int[] Records
    {
        get
        {
            lock (records)
            {
                return [.. records];
            }
        }
    }

    /// <inheritdoc/>
    public override bool CanRead => true;

    /// <inheritdoc/>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override bool CanWrite => true;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <inheritdoc/>
    public override int Read(Span<byte> buffer)
    {
        begin?.Wait(20_000);
        if (most > 0 && buffer.Length > most)
        {
            Thread.SpinWait(200);
            buffer = buffer[..most];
        }

        since ??= Stopwatch.StartNew();
        while (perSecond > 0 && paced > since.ElapsedMilliseconds * perSecond / 1_000)
        {
            Thread.Sleep(5);                                                // (what it fell behind it makes up)
        }

        int count = below.Read(buffer);
        paced += count;
        Look(buffer[..count]);
        return count;
    }

    /// <inheritdoc/>
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int count = await below.ReadAsync(buffer, cancellationToken);
        Look(buffer.Span[..count]);
        return count;
    }

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => below.Write(buffer, offset, count);

    /// <inheritdoc/>
    public override void Write(ReadOnlySpan<byte> buffer) => below.Write(buffer);

    /// <inheritdoc/>
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => below.WriteAsync(buffer, cancellationToken);

    /// <inheritdoc/>
    public override void Flush() => below.Flush();

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            below.Dispose();
        }

        base.Dispose(disposing);
    }

    /// <summary>Reads the records' headers out of octets that go by.</summary>
    /// <param name="octets">The next ones.</param>
    private void Look(ReadOnlySpan<byte> octets)
    {
        while (!octets.IsEmpty)
        {
            if (left > 0)
            {
                int skipped = Math.Min(left, octets.Length);
                left -= skipped;
                octets = octets[skipped..];
                continue;
            }

            header[inHeader++] = octets[0];
            octets = octets[1..];
            if (inHeader < header.Length)
            {
                continue;
            }

            inHeader = 0;
            left = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
            if (header[0] == 23)                                            // application data (RFC 9846 5.1)
            {
                lock (records)
                {
                    records.Add(left);
                }
            }
        }
    }
}
