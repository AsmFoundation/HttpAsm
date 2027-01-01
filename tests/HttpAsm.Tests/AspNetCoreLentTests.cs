using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;

namespace HttpAsm.Tests;

/// <summary>
/// Large answers of the ASP.NET Core server, whose buffers it lends to the library instead of having them copied: each comes as its app wrote it, whoever else is answered
/// meanwhile, and its buffer is the pool's again behind it, however it ended.
/// </summary>
/// <remarks>
/// A buffer that came back too early would be the next answer's while its first client still reads, and one that never came back a leak of as many octets as the answer had: neither is
/// seen by a test of one request. So every content here has octets of its own, and each test ends with the count of what is out (<see cref="HttpAsmServer.LentBuffers"/>).
/// Over HTTP/3 a buffer is out for longer: until the client has said that it has the octets, for whatever is lost on the way is sent from there again.
/// Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.
/// </remarks>
/// <param name="certificates">The certificate of the servers that speak HTTP/3.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreLentTests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>More than a socket on the loopback takes by itself, whatever Linux makes of its buffers: a client that does not read holds a part of it back.</summary>
    private const int Huge = 16 << 20;

    /// <summary>Every way the server runs an app, as in <see cref="AspNetCoreServerTests.Models"/>.</summary>
    public static TheoryData<string> Models => AspNetCoreServerTests.Models;

    /// <summary>The same, over each version of HTTP.</summary>
    public static TheoryData<string, int> ModelsAndVersions => new()
    {
        { "inlined", 1 }, { "inlined", 2 }, { "inlined", 3 }, { "ring", 1 }, { "ring", 2 }, { "ring", 3 }, { "ringpool", 1 }, { "ringpool", 2 }, { "ringpool", 3 },
    };

    /// <summary>The same, over TCP and over QUIC, where a client that does not read is told by something else: the kernel's buffers here, and there QUIC's own windows.</summary>
    public static TheoryData<string, bool> ModelsAndTransports => new()
    {
        { "inlined", false }, { "inlined", true }, { "ring", false }, { "ring", true }, { "ringpool", false }, { "ringpool", true },
    };

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Many answers at once, of lengths about the bound from which on they are lent and about those at which the buffer grows, written whole or in pieces, on the request's own thread or another: every
    /// client gets its own.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <param name="version">Which version of HTTP the clients speak: over 2 and 3 the answers of one connection go out in turns.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(ModelsAndVersions))]
    public async Task EachComesAsItWasWritten(string model, int version)
    {
        Platform.RequireLinuxX64();
        int[] lengths =
            [500, 1_023, 1_024, 2_000, 4_088, 4_089, 4_097, 8_184, 8_185, 16_377, 32_768, 65_528, 65_529, 100_000, 300_000, 1 << 20, (1 << 20) + 1, 3_000_000, 1_500];
        CancellationToken ct = Ct;
        await using Host host = await StartAsync(model, workers: 2, app => app.MapGet("/{length:int}/{salt:int}", async (HttpContext context, int length, int salt) =>
        {
            byte[] content = Lent.Octets(length, salt);
            if (salt % 3 == 0)
                await Task.Yield();                                         // (its context goes back to the pool behind the answer, and does not stay with the thread)
            if (salt % 2 == 0)
            {
                context.Response.ContentLength = length;
                await context.Response.Body.WriteAsync(content, ct);
                return;
            }
            for (int at = 0; at < length;)
            {
                Memory<byte> room = context.Response.BodyWriter.GetMemory(1000);
                int piece = Math.Min(Math.Min(room.Length, 7919), length - at);
                content.AsMemory(at, piece).CopyTo(room);
                context.Response.BodyWriter.Advance(piece);
                at += piece;
                if (salt % 4 == 1)
                    await context.Response.BodyWriter.FlushAsync(ct);
            }
        }), overQuic: version == 3);
        // (Over HTTP/3 HttpAsm's own client: .NET's needs Microsoft's msquic, which few machines have.)
        using HttpMessageHandler way = version == 3 ? new HttpAsmHandler(new HttpAsmClientOptions { Tls = new HttpAsmTlsOptions { TrustedRoots = [certificates.All.Own] } })
            : new SocketsHttpHandler { EnableMultipleHttp2Connections = false };
        using var client = new HttpClient(way)
        {
            BaseAddress = new Uri(version == 3 ? $"https://localhost:{host.Port}" : $"http://127.0.0.1:{host.Port}"),
            DefaultRequestVersion = version switch { 3 => HttpVersion.Version30, 2 => HttpVersion.Version20, _ => HttpVersion.Version11 },
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        int asked = 0;
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            for (int salt; (salt = Interlocked.Increment(ref asked)) <= 330;)
            {
                int length = lengths[salt % lengths.Length];
                byte[] came = await client.GetByteArrayAsync($"/{length}/{salt}", ct);
                Assert.True(came.AsSpan().SequenceEqual(Lent.Octets(length, salt)), $"{length} octets of request {salt} came as {came.Length}, or as another's");
            }
        }, ct)));
        host.AssertAllBack();
    }

    /// <summary>
    /// A buffer is nobody else's for as long as its client has not all of it: the pool does not give it out, and answers that are written meanwhile are not in it. Behind the answer
    /// it goes back.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <param name="overQuic">Whether the clients come over HTTP/3.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(ModelsAndTransports))]
    public async Task ABufferIsNobodyElsesUntilItsAnswerHasLeft(string model, bool overQuic)
    {
        Platform.RequireLinuxX64();
        byte[]? slow = null;
        int shared = 0;
        await using Host host = await StartAsync(model, workers: 1, app => app.Run(context =>
        {
            int salt = context.Request.Path == "/slow" ? 1 : 2;
            byte[] buffer = Write(context, Lent.Octets(Huge, salt));
            if (salt == 1)
                slow = buffer;
            else if (ReferenceEquals(buffer, slow))
                shared++;
            return Task.CompletedTask;
        }), overQuic);
        using var reader = new Idler(host, "/slow");
        for (int i = 0; i < (overQuic ? 3 : 6); i++)
        {
            using var other = new Idler(host, "/other", lent: 2);
            Assert.True(other.Read().AsSpan().SequenceEqual(Lent.Octets(Huge, 2)), "another answer was not its own");
        }
        Assert.Equal(0, shared);
        Assert.True(reader.Read().AsSpan().SequenceEqual(Lent.Octets(Huge, 1)), "the slow client's answer was written over");
        reader.AssertAllBack();
    }

    /// <summary>A client that leaves in the middle of its answer keeps nothing of the app's: the buffer comes back without it. So it does where the client has taken its time before, and the timer has looked in vain.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <param name="overQuic">Whether the client comes over HTTP/3.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(ModelsAndTransports))]
    public async Task AClientThatLeavesGivesItsBufferBack(string model, bool overQuic)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(model, workers: 1, app => app.Run(context =>
        {
            Write(context, Lent.Octets(Huge, 3));
            return Task.CompletedTask;
        }), overQuic);
        for (int round = 0; round < 3; round++)
        {
            using var reader = new Idler(host, "/");
            if (round == 2)
                Pause.AtLeast(2_200);                                           // (nobody else asks for memory, so the timer alone looks: twice by now)
            reader.Leave();
            host.AssertAllBack();
        }
    }

    /// <summary>Over HTTP/3 a client may want no more of one answer and stay: that answer's buffer comes back, and the next answer of the same connection comes whole.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task WhoWantsNoMoreOfAnAnswerGivesItsBufferBackAndStays(string model)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(model, workers: 1, app => app.Run(context =>
        {
            Write(context, Lent.Octets(context.Request.Path == "/short" ? 100_000 : Huge, 10));
            return Task.CompletedTask;
        }), overQuic: true);
        using var reader = new Idler(host, "/");
        for (int round = 0; round < 3; round++)
        {
            reader.Refuse();
            Assert.True(reader.Ask("/short").AsSpan().SequenceEqual(Lent.Octets(100_000, 10)), "the next answer was not its own");
            reader.AssertAllBack();
            reader.Begin("/");
        }
    }

    /// <summary>
    /// The buffers of a busy server go round: who rents one for a large answer gets the one that has just left, mostly in the processor's caches still, and no new one for each.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TheBuffersOfABusyServerGoRound()
    {
        Platform.RequireLinuxX64();
        var buffers = new HashSet<byte[]>(ReferenceEqualityComparer.Instance);
        await using Host host = await StartAsync("inlined", workers: 1, app => app.Run(context =>
        {
            buffers.Add(Write(context, Lent.Octets(100_000, 4)));
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        for (int i = 0; i < 100; i++)
        {
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(100_000, connection.ReadResponse().Body.Length);
        }
        // (One; and a second where the timer looked first, whose thread the pool then gives it to.)
        Assert.InRange(buffers.Count, 1, 5);
        host.AssertAllBack();
    }

    /// <summary>
    /// Memory in which the app has a part still that it never counted is nobody's again, for the app may still write there. Here that would be the next answer's: in whatever the answer was written, and however it was let go of.
    /// </summary>
    /// <param name="method">The method: a HEAD's content is not sent, so its memory is let go of where the request ends, and not lent.</param>
    /// <param name="length">The answer's length: 100 octets are in an array of the shared pool's, the others in one of the lane's.</param>
    /// <param name="grows">Whether the app asks for more behind that than there is room for, so that its answer grows out of the memory in question.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("GET", 100_000, false)]
    [InlineData("GET", 100, false)]
    [InlineData("HEAD", 5_000, false)]
    [InlineData("HEAD", 5_000, true)]
    [InlineData("HEAD", 100, true)]
    public async Task ABufferThatTheAppMayStillWriteToIsNobodysAgain(string method, int length, bool grows)
    {
        Platform.RequireLinuxX64();
        byte[]? kept = null;
        bool again = false;
        Memory<byte> given = default;
        await using Host host = await StartAsync("inlined", workers: 1, app => app.Run(context =>
        {
            byte[] buffer = Write(context, Lent.Octets(length, 5));
            if (context.Request.Path == "/keeps")
            {
                kept = buffer;
                given = context.Response.BodyWriter.GetMemory(64);
                Assert.True(MemoryMarshal.TryGetArray(given, out ArraySegment<byte> part) && ReferenceEquals(part.Array, kept), "the memory is somewhere else, so this proved nothing");
                if (grows)
                {
                    Assert.NotSame(kept, Write(context, new byte[200_000]));
                }
                return Task.CompletedTask;
            }
            again |= ReferenceEquals(buffer, kept);
            given.Span.Fill((byte)'X');
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        for (int round = 0; round < 20; round++)
        {
            foreach (string path in (string[])["/keeps", "/"])
            {
                connection.Send($"{method} {path} HTTP/1.1\r\nHost: t\r\n\r\n");
                RawResponse answer = connection.ReadResponse(head: method == "HEAD");
                Assert.Equal((200, $"{length + (grows && path == "/keeps" ? 200_000 : 0)}"), (answer.Status, answer.Field("Content-Length")));
                Assert.True(method == "HEAD" || answer.Body.AsSpan().SequenceEqual(Lent.Octets(length, 5)), "the answer has octets that somebody else wrote");
            }
        }
        Assert.False(again, "an answer got memory that the app of another one may still write to");
        host.AssertAllBack();
    }

    /// <summary>
    /// What an app counts that it wrote elsewhere is no other client's: one that was given a little memory, then asked for more and counts what it wrote into the first gets zeros into its answer, where the larger memory is what another answer
    /// was sent from.
    /// </summary>
    /// <remarks>Such an app is mistaken, for whoever asks anew has to write anew. The harm must not be another client's.</remarks>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WhatAnotherClientWasSentIsInNoAnswer()
    {
        Platform.RequireLinuxX64();
        byte[] secret = [.. Enumerable.Repeat((byte)'S', 100_000)];
        byte[]? theirs = null;
        bool same = false;
        await using Host host = await StartAsync("inlined", workers: 1, app => app.Run(context =>
        {
            if (context.Request.Path == "/secret")
            {
                theirs = Write(context, secret);
                return Task.CompletedTask;
            }
            context.Response.BodyWriter.GetMemory(1000).Span[..1000].Fill((byte)'m');
            Assert.True(MemoryMarshal.TryGetArray(context.Response.BodyWriter.GetMemory(100_000), out ArraySegment<byte> larger));
            same = ReferenceEquals(larger.Array, theirs);
            context.Response.BodyWriter.Advance(1000);
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        connection.Send("GET /secret HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(secret, connection.ReadResponse().Body);
        host.AssertAllBack();
        connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        byte[] body = connection.ReadResponse().Body;
        Assert.True(same, "the larger memory was not the one of the answer before, so this proved nothing");
        Assert.Equal(new byte[1000], body);
    }

    /// <summary>
    /// An answer that is written in small pieces begins in memory as large as the last one's, and grows into it through every size only where the last one was short. How long a HEAD's content would be says nothing: none is sent. And what an answer
    /// grew out of is there for the next one: thirty rounds take no more memory than two.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnAnswerBeginsWithWhatTheLastOneNeeded()
    {
        Platform.RequireLinuxX64();
        var through = new List<byte[]>();
        await using Host host = await StartAsync("inlined", workers: 1, app => app.MapMethods("/{length:int}", ["GET", "HEAD"], (HttpContext context, int length) =>
        {
            byte[] content = Lent.Octets(length, 8);
            for (int at = 0, piece; at < length; at += piece)
            {
                piece = Math.Min(1000, length - at);
                byte[] into = Write(context, content.AsSpan(at, piece).ToArray());
                if (through.Count == 0 || !ReferenceEquals(through[^1], into))
                    through.Add(into);
            }
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        var all = new HashSet<byte[]>(ReferenceEqualityComparer.Instance);
        for (int round = 0; round < 30; round++)
        {
            foreach ((string method, int length, int[] sizes) in ((string, int, int[])[])
                     [
                         ("GET", 20_000, [4096, 8192, 16_384, 32_768]),         // (the first of them, or behind a short one)
                         ("GET", 20_000, [32_768]),
                         ("GET", 500, [32_768]),                                // (nobody knows yet that it is a short one)
                         ("HEAD", 100_000, [32_768, 65_536, 131_072]),          // (from what stayed with the thread, and what is so large does not)
                         ("GET", 500, [4096]),
                     ])
            {
                through.Clear();
                connection.Send($"{method} /{length} HTTP/1.1\r\nHost: t\r\n\r\n");
                RawResponse answer = connection.ReadResponse(head: method == "HEAD");
                Assert.Equal((200, $"{length}"), (answer.Status, answer.Field("Content-Length")));
                Assert.True(method == "HEAD" || answer.Body.AsSpan().SequenceEqual(Lent.Octets(length, 8)), $"{length} octets came as others");
                Assert.Equal(sizes, through.Select(array => array.Length));
                all.UnionWith(through);
            }
        }
        Assert.InRange(all.Count, 6, 20);                                       // (one of each size, and a few more: where the last answer's had not come back yet, or the shared pool's array had another user meanwhile)
        host.AssertAllBack();
    }

    /// <summary>What the library copies because it is short is not out for a moment: its memory stays with its thread for the next answer.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WhatIsCopiedIsNotLent()
    {
        Platform.RequireLinuxX64();
        var buffers = new HashSet<byte[]>(ReferenceEqualityComparer.Instance);
        await using Host host = await StartAsync("inlined", workers: 1, app => app.Run(context =>
        {
            buffers.Add(Write(context, Lent.Octets(5_000, 9)));
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        for (int i = 0; i < 20; i++)
        {
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.True(connection.ReadResponse().Body.AsSpan().SequenceEqual(Lent.Octets(5_000, 9)));
            Assert.Equal(0, host.Server.LentBuffers);
        }
        Assert.Single(buffers);
    }

    /// <summary>
    /// What is not sent is not lent: neither what an app wrote that fails behind it, nor an answer that the library refuses, a 200 to CONNECT, for that would open a tunnel. Both are a 500, and the next one is itself again. And a HEAD's large
    /// content, which nobody sends, stays here, whatever length the app has announced.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task WhatIsNotSentIsNotLent(string model)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(model, workers: 1, app => app.Run(context =>
        {
            if (context.Request.Path == "/long")
                context.Response.ContentLength = 5_000_000_000;
            Write(context, Lent.Octets(200_000, 6));
            if (context.Request.Path == "/bad")
                context.Response.Headers["X-Bad"] = "two\nlines";
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        for (int round = 0; round < 20; round++)
        {
            connection.Send("GET /bad HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse failed = connection.ReadResponse();
            using var tunnel = new RawConnection(host.Port);                    // (one of its own: the server closes it behind whatever answer CONNECT gets)
            tunnel.Send("CONNECT t:80 HTTP/1.1\r\nHost: t:80\r\n\r\n");
            RawResponse refused = tunnel.ReadResponse();
            Assert.Equal((500, 0, 500, 0), (failed.Status, failed.Body.Length, refused.Status, refused.Body.Length));
            foreach ((string path, string length) in ((string, string)[])[("/", "200000"), ("/long", "5000000000")])
            {
                connection.Send($"HEAD {path} HTTP/1.1\r\nHost: t\r\n\r\n");
                RawResponse head = connection.ReadResponse(head: true);
                Assert.Equal((200, length), (head.Status, head.Field("Content-Length")));
            }
            Assert.Equal(0, host.Server.LentBuffers);
        }
        connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.True(connection.ReadResponse().Body.AsSpan().SequenceEqual(Lent.Octets(200_000, 6)));
        host.AssertAllBack();
    }

    /// <summary>So it is over HTTP/3, where every one of them is asked for on the same connection.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task WhatIsNotSentOverHttp3IsNotLent(string model)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(model, workers: 1, app => app.Run(context =>
        {
            if (context.Request.Path == "/long")
                context.Response.ContentLength = 5_000_000_000;
            Write(context, Lent.Octets(200_000, 6));
            if (context.Request.Path == "/bad")
                context.Response.Headers["X-Bad"] = "two\nlines";
            return Task.CompletedTask;
        }), overQuic: true);
        using Http3Visitor visitor = Http3Visitor.Connect(host.Port);
        for (int round = 0; round < 20; round++)
        {
            H3Answer failed = visitor.Ask("GET", "/bad"), refused = visitor.Wire.Exchange([new(":method", "CONNECT"), new(":authority", "t:80")]);
            Assert.Equal((500, 0, 500, 0), (failed.Code, failed.Body.Length, refused.Code, refused.Body.Length));
            foreach ((string path, string length) in ((string, string)[])[("/", "200000"), ("/long", "5000000000")])
            {
                H3Answer head = visitor.Ask("HEAD", path);
                Assert.Equal((200, length, 0), (head.Code, head.Field("content-length"), head.Body.Length));
            }
            Assert.Equal(0, host.Server.LentBuffers);
        }
        Assert.True(visitor.Ask("GET", "/").Body.AsSpan().SequenceEqual(Lent.Octets(200_000, 6)));
        host.AssertAllBack(visitor);
    }

    /// <summary>
    /// A server that ends while a client still reads takes the buffer back from the library: its stop waits five seconds for the client, and the end of the server is the end of the loan.
    /// </summary>
    /// <param name="overQuic">Whether the client comes over HTTP/3.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServerThatEndsTakesItsBuffersBack(bool overQuic)
    {
        Platform.RequireLinuxX64();
        Host host = await StartAsync("ring", workers: 1, app => app.Run(context =>
        {
            Write(context, Lent.Octets(Huge, 7));
            return Task.CompletedTask;
        }), overQuic);
        using var reader = new Idler(host, "/");
        await host.DisposeAsync();
        Assert.Equal(0, host.Server.LentBuffers);
    }

    // ---- the server ----------------------------------------------------------------------------------------

    /// <summary>Writes an answer's content through its writer, in one piece, and says in which array it lies.</summary>
    /// <param name="context">The request.</param>
    /// <param name="content">The content.</param>
    /// <returns>The buffer that the server keeps the answer in.</returns>
    private static byte[] Write(HttpContext context, byte[] content)
    {
        Memory<byte> room = context.Response.BodyWriter.GetMemory(content.Length);
        Assert.True(MemoryMarshal.TryGetArray(room, out ArraySegment<byte> buffer), "the memory is no array, so this proved nothing");
        content.CopyTo(room);
        context.Response.BodyWriter.Advance(content.Length);
        return buffer.Array!;
    }

    /// <summary>
    /// A client that asks for a huge answer and takes none of it until it is told to, so that the server has to keep the rest: over TCP it does not read, with a small buffer of the kernel's; over HTTP/3 it opens no window beyond its first
    /// ones, 256 KiB a stream. Once it is made its answer's buffer is out.
    /// </summary>
    private sealed class Idler : IDisposable
    {
        /// <summary>The app.</summary>
        private readonly Host _host;

        /// <summary>The connection of one over TCP, or null.</summary>
        private readonly RawConnection? _overTcp;

        /// <summary>The connection of one over HTTP/3, or null.</summary>
        private readonly Http3Visitor? _overQuic;

        /// <summary>The request's stream, over HTTP/3.</summary>
        private ulong _stream;

        /// <summary>Asks, and waits until the answer's buffer is lent.</summary>
        /// <param name="host">The app, which says over what it is spoken to.</param>
        /// <param name="path">What is asked for.</param>
        /// <param name="lent">How many buffers are out then, with those of others.</param>
        public Idler(Host host, string path, int lent = 1)
        {
            _host = host;
            if (host.IsOverQuic)
            {
                _overQuic = Http3Visitor.Connect(host.Port);
                Begin(path, lent);
                return;
            }
            _overTcp = new RawConnection(host.Port, receiveBuffer: 4096);
            _overTcp.Send($"GET {path} HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.True(SpinWait.SpinUntil(() => host.Server.LentBuffers == lent, 5000), "the answer's buffer was not lent, so this proved nothing");
        }

        /// <summary>Asks for another huge answer on the same connection, over HTTP/3, and takes none of it.</summary>
        /// <param name="path">What is asked for.</param>
        /// <param name="lent">How many buffers are out then.</param>
        public void Begin(string path, int lent = 1)
        {
            QuicUdpClient quic = _overQuic!.Wire.Quic;
            quic.Connection.AutoConsume = false;
            _stream = _overQuic.Wire.Send(H3Client.Request("GET", path));
            quic.Pump(() => _host.Server.LentBuffers == lent && quic.Connection.DeliveredLength(_stream) > 0, 10_000, "the answer whose buffer is lent");
        }

        /// <summary>Takes the whole answer.</summary>
        /// <returns>Its content.</returns>
        public byte[] Read()
        {
            if (_overTcp is not null)
                return _overTcp.ReadResponse().Body;
            QuicEndpoint quic = _overQuic!.Wire.Quic.Connection;
            Assert.Equal(0, quic.Consumed(_stream, (ulong)quic.DeliveredLength(_stream)));
            quic.AutoConsume = true;
            return _overQuic.Wire.Await(_stream, 60_000).Body;
        }

        /// <summary>Says over HTTP/3 that it wants no more of the answer (STOP_SENDING, as a browser does whose user goes on), and stays until its buffer is back.</summary>
        public void Refuse()
        {
            QuicUdpClient quic = _overQuic!.Wire.Quic;
            Assert.Equal(0, quic.Connection.StopStream(_stream, H3Codes.RequestCancelled));
            quic.Pump(() => _host.Server.LentBuffers == 0, 10_000, "the buffer of the answer that is not wanted any more");
        }

        /// <summary>Asks for something else on the same connection, over HTTP/3, and takes it.</summary>
        /// <param name="path">What is asked for.</param>
        /// <returns>The content.</returns>
        public byte[] Ask(string path)
        {
            _overQuic!.Wire.Quic.Connection.AutoConsume = true;
            return _overQuic.Ask("GET", path).Body;
        }

        /// <summary>Stays, and has what was lent come back (<see cref="Host.AssertAllBack"/>).</summary>
        public void AssertAllBack() => _host.AssertAllBack(_overQuic);

        /// <summary>Leaves in the middle: a reset over TCP, and over HTTP/3 a close.</summary>
        public void Leave()
        {
            _overTcp?.Abort();
            _overQuic?.Dispose();
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            _overTcp?.Dispose();
            _overQuic?.Dispose();
        }
    }

    /// <summary>An app on this server.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Port">Its port.</param>
    /// <param name="Server">Its server.</param>
    /// <param name="IsOverQuic">Whether it speaks HTTP/3, over HTTPS; else the older ones in the clear.</param>
    private sealed record Host(WebApplication App, int Port, HttpAsmServer Server, bool IsOverQuic) : IAsyncDisposable
    {
        /// <summary>Every buffer that was lent comes back by itself, within a second or two of the last answer: the timer looks for them.</summary>
        /// <param name="visitor">
        /// A client over HTTP/3 that stays, which then runs meanwhile; null: there is none. Over QUIC an answer is the server's until its last packet is acknowledged, for it may have to be sent again. Where that packet came alone a client says so up to
        /// 25 ms later, and the tests' own client does nothing while nobody runs it: until 2027-01-01 the buffer of such an answer stayed out for as long as the test waited for it, once in some hundred runs.
        /// </param>
        public void AssertAllBack(Http3Visitor? visitor = null)
        {
            if (visitor is not null)
            {
                visitor.Wire.Quic.Pump(() => Server.LentBuffers == 0, 10_000, "the last buffer that was lent");
                return;
            }
            var clock = Stopwatch.StartNew();
            Assert.True(SpinWait.SpinUntil(() => Server.LentBuffers == 0, 10_000), $"{Server.LentBuffers} buffers were still out after {clock.ElapsedMilliseconds} ms");
        }

        /// <summary>Stops the app and frees its server.</summary>
        /// <returns>The stop.</returns>
        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
    }

    /// <summary>Starts an app on this server.</summary>
    /// <param name="model">The model: "inlined"; else SinglethreadDecoupled, "ringpool" with OffloadToThreadPool.</param>
    /// <param name="workers">How many workers.</param>
    /// <param name="map">Makes the app.</param>
    /// <param name="overQuic">Whether it speaks HTTP/3, over HTTPS; else the older ones in the clear.</param>
    /// <returns>The app, started.</returns>
    /// <exception cref="Exception">Whatever starting it throws.</exception>
    private async Task<Host> StartAsync(string model, int workers, Action<WebApplication> map, bool overQuic = false)
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseHttpAsm(options =>
        {
            if (overQuic)
                options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificates.All.Own).Protocols = HttpProtocols.Http3);
            else
                options.Listen(IPAddress.Loopback, 0);
            options.Workers = workers;
            options.ExecutionModel = model == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
            options.OffloadToThreadPool = model == "ringpool";
        });
        WebApplication app = builder.Build();
        map(app);
        await app.StartAsync(Ct);
        var server = (HttpAsmServer)app.Services.GetRequiredService<IServer>();
        return new Host(app, new Uri(server.Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port, server, overQuic);
    }
}
