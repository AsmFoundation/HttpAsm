using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 6b) The server's QUIC datapath end to end: a server with options.quic on loopback, its UDP sockets beside its
/// TCP listeners, and clients of the library's own QUIC connection over real UDP sockets (<see cref="QuicUdpClient"/>)
/// speaking hq-interop - HTTP/0.9 over QUIC, the first application the server runs: a request reaches the handler as a
/// request of version 9, and its answer's body comes back on the stream with its FIN, any other status as the stream's
/// reset with the status as its code. Every test runs on both backends (tests/run-linux.sh: epoll, then io_uring).
/// </summary>
public sealed class QuicServerTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EADDRINUSE.</summary>
    private const int Eaddrinuse = -98;

    /// <summary>hq.asm's HQ_ERROR: the code a malformed request's stream is reset with (H3_GENERAL_PROTOCOL_ERROR's value).</summary>
    private const ulong HqError = 0x100;

    /// <summary>hq.asm's HQ_CANCELLED: the code the server's side is reset with when the client reset its request
    /// (H3_REQUEST_CANCELLED's value).</summary>
    private const ulong HqCancelled = 0x10c;

    /// <summary>CRYPTO_ERROR(no_application_protocol): a connection whose ALPN chose a protocol the server does not run.</summary>
    private const ulong NoApplicationProtocol = 0x100 + 120;

    /// <summary>Whether <see cref="ScriptedRandom"/> fails every draw (the start-refusal test's switch; the class's tests run
    /// one at a time).</summary>
    private static volatile bool randomFails;

    /// <summary>The library's random source (httpasm_tls_random), which <see cref="ScriptedRandom"/> draws from.</summary>
    private static unsafe delegate* unmanaged<void*, byte*, nuint, int> libraryRandom;

    /// <summary>A client world speaking hq-interop (dispose it after the clients made with it).</summary>
    /// <returns>The world.</returns>
    internal static QuicWorld HqWorld() => new(Protocols.List(QuicServerConfig.HqInterop));

    /// <summary>A client configuration whose max_ack_delay is 8 seconds: the server's probe timeout for that connection is
    /// then at least that (RFC 9002 6.2.1 adds the peer's max_ack_delay), so any datagram of the server's lost on the way
    /// shows as a wait of seconds - and a closing period (3 PTOs) as half a minute. A test that must see nothing lost, or
    /// no closing period waited out, takes it.</summary>
    /// <param name="c">The client's QUIC configuration, before its init.</param>
    private static unsafe void LongAckDelay(QuicConfig* c)
    {
        c->Params.MaxAckDelay = 8000;
        c->Params.Present |= 1UL << 0x0b;                           // (max_ack_delay's present bit: its ID)
    }

    /// <summary><see cref="LongAckDelay"/> as a delegate, for an async test: converting the method group names a pointer
    /// type, which only an unsafe context may (CS0214), and an async method's body cannot be one; the delegate itself is a
    /// safe type to pass.</summary>
    private static readonly unsafe QuicConfigSetter LongAckDelaySetter = LongAckDelay;

    /// <summary>A request is answered: the handler sees HTTP/0.9's request (GET, the target, version 9, no fields, no body,
    /// no authority or scheme), and the client the body with the stream's FIN.</summary>
    [Fact]
    public void Get_AnswersTheBodyWithTheFin()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        Assert.Equal(0, quic.Answer);
        Exchange? seen = null;
        bool pointers = false;
        using var server = new TestServer(x =>
        {
            seen = x;
            pointers = ExchangeTests.PointsAtBodyAndTrailers(x);    // hq-interop has neither: still valid pointers
            x.Respond(200, "hello " + x.Target);
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        (byte[] body, bool fin, ulong? reset) = client.Get("/x");
        Assert.True(pointers);
        Assert.Null(reset);
        Assert.True(fin);
        Assert.Equal("hello /x", Encoding.ASCII.GetString(body));
        Assert.NotNull(seen);
        Assert.Equal("GET", seen!.Method);
        Assert.Equal("/x", seen.Target);
        Assert.Equal(9, seen.Version);
        Assert.Null(seen.Authority);
        Assert.Null(seen.Scheme);
        Assert.Empty(seen.Fields);
        Assert.Empty(seen.Body);
        Assert.Empty(seen.Trailers);
        client.Close();
    }

    /// <summary>The TCP side is unchanged beside QUIC: the same server answers HTTP/1.1 on its TCP listener and hq-interop
    /// on its UDP socket, on the one port.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task ServesTcpAndQuicOnOnePort()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, $"{x.Version} {x.Target}"), workers: 2, edit: quic.Options());
        using var http = new HttpClient { BaseAddress = server.Address };
        Assert.Equal("11 /tcp", await http.GetStringAsync("/tcp", TestContext.Current.CancellationToken));
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal("9 /udp", Encoding.ASCII.GetString(client.Get("/udp").Body));
    }

    /// <summary>A status other than 2xx has no status line to go in (HTTP/0.9): the stream is reset with the status as
    /// its code - a 404, a refusal's 503 - and so is a request whose handler returned without an answer (500). An interim
    /// status, or one past 599, is refused as HTTP/2's later path refuses it, and the exchange may be answered again.</summary>
    [Fact]
    public void ResetsTheStreamWithAStatusOtherThan2xx()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var answers = new ConcurrentDictionary<string, int>();
        using var server = new TestServer(x =>
        {
            switch (x.Target)
            {
                case "/missing":
                    x.Respond(404, "not here");
                    break;
                case "/refused":
                    answers["refuse"] = x.Refuse(503, 7);
                    break;
                case "/interim":
                    answers["100"] = x.Respond(100);
                    answers["600"] = x.Respond(600);
                    answers["204"] = x.Respond(204);
                    break;
                case "/nothing":
                    break;                                          // returns unanswered: reset with 500
                default:
                    x.Respond(201, "created");
                    break;
            }
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal(404UL, client.Get("/missing").Reset);
        Assert.Equal(503UL, client.Get("/refused").Reset);
        Assert.Equal(0, answers["refuse"]);
        Assert.Equal(500UL, client.Get("/nothing").Reset);
        (byte[] body, bool fin, ulong? reset) = client.Get("/interim");
        Assert.Null(reset);
        Assert.True(fin);
        Assert.Empty(body);                                         // 204: a 2xx, its empty body and the FIN
        int rule = ErrorRule.Of(ParseError.Status);
        Assert.Equal(rule, answers["100"]);
        Assert.Equal(rule, answers["600"]);
        Assert.Equal(0, answers["204"]);
        Assert.Equal("created", Encoding.ASCII.GetString(client.Get("/made").Body));
    }

    /// <summary>A request line that is not "GET /target" - another method, no target, a target with a control octet - is
    /// no request to dispatch: its stream is reset with HQ_ERROR (and asked to stop when its FIN has not come), and the
    /// handler never sees it; the connection goes on serving.</summary>
    /// <param name="line">The malformed line.</param>
    [Theory]
    [InlineData("POST /x\r\n")]
    [InlineData("GET\r\n")]
    [InlineData("GET x\r\n")]
    [InlineData("GETS /x\r\n")]
    [InlineData("GEXX/x\r\n")]
    [InlineData("GET\t/x\r\n")]
    [InlineData("GET /a b\r\n")]
    [InlineData("get /x\r\n")]
    [InlineData("\r\n")]
    public void RefusesAMalformedRequestLine(string line)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        int calls = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref calls);
            x.Respond(200, "ok");
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        long stream = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)stream, Encoding.ASCII.GetBytes(line), fin: true));
        client.Pump(() => client.Answered((ulong)stream), what: "the reset");
        Assert.Equal(HqError, client.Answer((ulong)stream).Reset);
        Assert.Equal(0, calls);
        Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/next").Body));
    }

    /// <summary>A request line arriving in pieces (one octet a write, the FIN after the line), ending with a lone LF, or
    /// ended by the FIN without any line end, is gathered whole; octets after the line until the FIN are ignored (HTTP/0.9
    /// has no request body). A line that outgrows the stream's own room (HQ_INLINE, 192 octets) after its first piece is
    /// carried into the grown buffer whole; octets on a unidirectional stream of the client's are taken and ignored (only
    /// a client's bidirectional stream carries a request).</summary>
    [Fact]
    public void GathersARequestLineAcrossWrites()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var seen = new ConcurrentQueue<string>();
        using var server = new TestServer(x =>
        {
            seen.Enqueue(x.Target);
            x.Respond(200, x.Target);
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        long uni = client.Connection.OpenStream(unidirectional: true);
        Assert.Equal(0, client.Connection.Write((ulong)uni, "GET /never-a-request\r\n"u8.ToArray(), fin: true));
        client.Flush();
        string grown = "/" + new string('g', 299);
        long pieces = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)pieces, Encoding.ASCII.GetBytes("GET " + grown[..100])));
        client.Flush();
        client.Run(50);                                             // the first piece taken into the stream's own room
        Assert.Equal(0, client.Connection.Write((ulong)pieces, Encoding.ASCII.GetBytes(grown[100..] + "\r\n"), fin: true));
        client.Pump(() => client.Answered((ulong)pieces), what: "the grown line's answer");
        Assert.Equal(grown, Encoding.ASCII.GetString(client.Answer((ulong)pieces).Body));
        long stream = client.Connection.OpenStream();
        foreach (byte b in "GET /pieces\r\nignored after the line"u8.ToArray())
        {
            Assert.Equal(0, client.Connection.Write((ulong)stream, [b]));
            client.Flush();
        }

        Assert.Equal(0, client.Connection.Write((ulong)stream, [], fin: true));
        client.Pump(() => client.Answered((ulong)stream), what: "the answer");
        Assert.Equal("/pieces", Encoding.ASCII.GetString(client.Answer((ulong)stream).Body));

        long lf = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)lf, "GET /lf\n"u8.ToArray(), fin: true));
        long bare = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)bare, "GET /fin-ended"u8.ToArray(), fin: true));
        client.Pump(() => client.Answered((ulong)lf) && client.Answered((ulong)bare), what: "both answers");
        Assert.Equal("/lf", Encoding.ASCII.GetString(client.Answer((ulong)lf).Body));
        Assert.Equal("/fin-ended", Encoding.ASCII.GetString(client.Answer((ulong)bare).Body));
        Assert.DoesNotContain("/never-a-request", seen);            // the unidirectional stream's line: no request
    }

    /// <summary>A request line of 8,196 octets (a target of 8,192) is taken - past the stream's inline room, so its buffer
    /// grows - and one octet more is refused as too long (reset with HQ_ERROR).</summary>
    [Fact]
    public void TakesALongLineAndRefusesOneTooLong()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, x.Target.Length.ToString()), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        string target = "/" + new string('a', 8191);
        Assert.Equal("8192", Encoding.ASCII.GetString(client.Get(target).Body));
        Assert.Equal(HqError, client.Get(target + "aaaaa").Reset);
    }

    /// <summary>Many requests at once on one connection, each on its own stream, all answered with their own bodies.</summary>
    [Fact]
    public void AnswersManyStreamsAtOnce()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "answer " + x.Target), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        ulong[] streams = [.. Enumerable.Range(0, 50).Select(i => client.Request($"/s{i}"))];
        client.Pump(() => streams.All(client.Answered), timeoutMs: 10000, what: "50 answers");
        for (int i = 0; i < streams.Length; i++)
        {
            Assert.Equal($"answer /s{i}", Encoding.ASCII.GetString(client.Answer(streams[i]).Body));
        }
    }

    /// <summary>A large answer (4 MiB) crosses whole: the connection's congestion window and pacer, the server's datagram
    /// trains (UDP_SEGMENT), and flow control opened by the client as it consumes.</summary>
    [Fact]
    public void SendsALargeAnswerWhole()
    {
        Platform.RequireLinuxX64();
        byte[] big = new byte[4 << 20];
        new Random(6).NextBytes(big);
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, big), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        (byte[] body, bool fin, ulong? reset) = client.Get("/big", timeoutMs: 30000);
        Assert.Null(reset);
        Assert.True(fin);
        Assert.True(big.AsSpan().SequenceEqual(body));
    }

    /// <summary>A deferred exchange is answered from another thread: the answer is posted to the connection's worker and
    /// written there; answering again is refused (-EINVAL).</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task AnswersADeferredExchangeFromAnotherThread()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            deferred.SetResult(x);
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        ulong stream = client.Request("/later");
        client.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
        Exchange held = await deferred.Task;
        int[] answers = await Task.Run(() => new[] { held.Respond(200, "from another thread"), held.Respond(200, "twice") },
            TestContext.Current.CancellationToken);
        Assert.Equal(0, answers[0]);
        Assert.Equal(Einval, answers[1]);
        client.Pump(() => client.Answered(stream), what: "the answer");
        Assert.Equal("from another thread", Encoding.ASCII.GetString(client.Answer(stream).Body));
    }

    /// <summary>A request whose FIN comes after its line, in a frame of its own, while the exchange is deferred: the FIN
    /// is taken and the stream kept for the answer still to come (hq.asm's hq_settle leaves a stream owed an answer -
    /// HQS_DEFERRED - where it is), and the answer, when it comes, is written with its FIN. The client writes the line
    /// with no FIN, waits until the handler deferred it, then writes the FIN alone. (Reached by chance before, when a
    /// client's FIN happened to leave in a datagram after its line's - which a coverage run may or may not see.)</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task WaitsForADeferredAnswerWhenTheFinComesAfterTheLine()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            deferred.SetResult(x);
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        long opened = client.Connection.OpenStream();
        Assert.True(opened >= 0);
        ulong stream = (ulong)opened;
        Assert.Equal(0, client.Connection.Write(stream, Encoding.ASCII.GetBytes("GET /fin-later\r\n")));
        client.Flush();
        client.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
        Assert.Equal(0, client.Connection.Write(stream, [], fin: true));   // the FIN alone, the exchange deferred
        client.Flush();
        client.Run(100);                                            // taken by the server: the stream kept, still owed
        Exchange held = await deferred.Task;
        Assert.Equal(0, await Task.Run(() => held.Respond(200, "after the fin"), TestContext.Current.CancellationToken));
        client.Pump(() => client.Answered(stream), what: "the answer");
        (byte[] body, bool fin, ulong? reset) = client.Answer(stream);
        Assert.Null(reset);
        Assert.True(fin);
        Assert.Equal("after the fin", Encoding.ASCII.GetString(body));
    }

    /// <summary>A deferred exchange whose client reset its stream meanwhile: the answer, when it comes, is dropped (the
    /// stream was detached), and the connection serves on - its other exchange still owed among them, so that a stop then
    /// waits for it (the dropped answer's stream, off the connection's list since its reset, leaves the list as it was)
    /// and closes the connection once it is answered.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task DropsTheAnswerOfAStreamTheClientAbandoned()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        var deferred = new ConcurrentDictionary<string, Exchange>();
        using var server = new TestServer(x =>
        {
            if (x.Target is "/abandoned" or "/owed")
            {
                x.Defer();
                deferred[x.Target] = x;
                return;
            }

            x.Respond(200, "still serving");
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        ulong stream = client.Request("/abandoned");
        ulong owed = client.Request("/owed");
        client.Pump(() => deferred.Count == 2, what: "both deferrals");
        // No answer wanted: STOP_SENDING, which the server's core answers with its side reset - which our client, having
        // stopped the stream itself, does not report (its part just ends) - so the client runs a while to let it land.
        Assert.Equal(0, client.Connection.StopStream(stream, 9));
        client.Run(300);
        Assert.Equal(0, await Task.Run(() => deferred["/abandoned"].Respond(200, "too late"), ct));   // dropped
        Assert.Equal("still serving", Encoding.ASCII.GetString(client.Get("/next").Body));
        Assert.Empty(client.Connection.Delivered(stream).Data);

        Task stop = server.StopInBackground(ct);
        client.Run(300);
        Assert.Null(client.Closed);                                 // held for the exchange still owed
        Assert.Equal(0, await Task.Run(() => deferred["/owed"].Respond(200, "owed"), ct));
        client.Pump(() => client.Answered(owed) && client.Closed is not null, what: "the owed answer, then the close");
        Assert.Equal("owed", Encoding.ASCII.GetString(client.Answer(owed).Body));
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    /// <summary>A client that resets its request (RESET_STREAM) while the answer is owed by another thread gets the server's
    /// side reset too, with HQ_CANCELLED (H3_REQUEST_CANCELLED's value): nothing more goes on the stream, the answer that
    /// comes later is dropped, and the connection serves on.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task ResetsItsSideWhenTheClientResetsTheRequest()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/cancelled")
            {
                x.Defer();
                deferred.SetResult(x);
                return;
            }

            x.Respond(200, "still serving");
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        // The line whole but no FIN: dispatched at its LF, and the request side still the client's to reset.
        long stream = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)stream, "GET /cancelled\r\n"u8.ToArray()));
        client.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
        Assert.Equal(0, client.Connection.ResetStream((ulong)stream, 5));
        client.Pump(() => client.Answered((ulong)stream), what: "the server's reset");
        Assert.Equal(HqCancelled, client.Answer((ulong)stream).Reset);
        Exchange held = await deferred.Task;
        Assert.Equal(0, held.Respond(200, "dropped"));
        Assert.Equal("still serving", Encoding.ASCII.GetString(client.Get("/next").Body));
    }

    /// <summary>A client that resets its request while a large answer is on its way: the server stops it - its side reset
    /// with HQ_CANCELLED, so the answer's copy goes only once the core gave its buffers back - the client gets less than
    /// the whole answer and the reset, and the connection serves on.</summary>
    [Fact]
    public void StopsAnAnswerInFlightWhenTheClientResetsTheRequest()
    {
        Platform.RequireLinuxX64();
        byte[] big = new byte[8 << 20];
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, x.Target == "/big" ? big : "small"u8.ToArray()), workers: 1,
            edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        long stream = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)stream, "GET /big\r\n"u8.ToArray()));
        client.Pump(() => client.Connection.Delivered((ulong)stream).Data.Length >= 64 << 10, what: "the answer's start");
        Assert.Equal(0, client.Connection.ResetStream((ulong)stream, 5));
        client.Pump(() => client.Answered((ulong)stream), timeoutMs: 10000, what: "the server's reset");
        (byte[] body, bool fin, ulong? reset) = client.Answer((ulong)stream);
        Assert.Equal(HqCancelled, reset);
        Assert.False(fin);
        Assert.True(body.Length < big.Length);
        Assert.Equal("small", Encoding.ASCII.GetString(client.Get("/next").Body));
    }

    /// <summary>Deferred exchanges whose connection ended meanwhile (the client closed): the connection stays as a zombie
    /// until the last answer comes - the first answer of two leaves it held for the second -, each answer dropped, the last
    /// freeing it; the server serves new connections as before.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]                                  // again under glibc's checked allocator (run_heap)
    public async Task FreesAZombieConnectionWhenItsAnswerComes()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var held = new ConcurrentQueue<Exchange>();
        using var server = new TestServer(x =>
        {
            if (x.Target.StartsWith("/held", StringComparison.Ordinal))
            {
                x.Defer();
                held.Enqueue(x);
                return;
            }

            x.Respond(200, "new");
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using (var client = new QuicUdpClient(world, server.Port))
        {
            Assert.True(client.Connect());
            client.Request("/held1");
            client.Request("/held2");
            client.Pump(() => held.Count == 2, what: "both deferrals");
            client.Close();
        }

        Pause.AtLeast(300);                                         // the server's draining ends its connection
        Exchange[] owed = [.. held];
        Assert.Equal(0, await Task.Run(() => owed[0].Respond(200, "for nobody"), TestContext.Current.CancellationToken));
        Pause.AtLeast(50);                                          // taken: the zombie still owed the second
        Assert.Equal(0, await Task.Run(() => owed[1].Respond(200, "for nobody"), TestContext.Current.CancellationToken));
        using var next = new QuicUdpClient(world, server.Port);
        Assert.True(next.Connect());
        Assert.Equal("new", Encoding.ASCII.GetString(next.Get("/").Body));
    }

    /// <summary>httpasm_exchange_tls of a QUIC exchange is the QUIC connection's TLS state: ALPN reads "hq-interop".</summary>
    [Fact]
    public unsafe void GivesTheExchangeTheConnectionsTls()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        string? alpn = null;
        using var server = new TestServer(x =>
        {
            nint tls = Native.ExchangeTls(x.Pointer);
            if (tls != 0)
            {
                byte* name = null;
                nuint n = Native.Tls13Alpn((TlsConnection*)tls, &name);
                alpn = Encoding.ASCII.GetString(name, (int)n);
            }

            x.Respond(200, "ok");
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/").Body));
        Assert.Equal("hq-interop", alpn);
    }

    /// <summary>Ring delivery serves QUIC as it serves TCP: each request deferred by the worker and published into its
    /// ring, taken and answered by the taker thread.</summary>
    [Fact]
    public void DeliversQuicRequestsThroughTheRing()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = DeliveryServer.Ringed(16, edit: quic.Options());
        Thread taker = server.StartTaker(x => x.Respond(200, $"ring {x.Version} {x.Target}"));
        using var world = HqWorld();
        using (var client = new QuicUdpClient(world, server.Port))
        {
            Assert.True(client.Connect());
            ulong[] streams = [.. Enumerable.Range(0, 10).Select(i => client.Request($"/r{i}"))];
            client.Pump(() => streams.All(client.Answered), what: "10 answers");
            for (int i = 0; i < streams.Length; i++)
            {
                Assert.Equal($"ring 9 /r{i}", Encoding.ASCII.GetString(client.Answer(streams[i]).Body));
            }

            client.Close();
        }

        server.Stop();
        Assert.True(taker.Join(5000));
    }

    /// <summary>A request that finds its worker's ring full is refused at once as the ring refuses: over hq-interop its
    /// stream is reset with the refusal's status; the requests the ring took are answered once the taker runs.</summary>
    [Fact]
    public void RefusesQuicRequestsPastAFullRing()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = DeliveryServer.Ringed(16, refusalStatus: 429, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        ulong[] streams = [.. Enumerable.Range(0, 20).Select(i => client.Request($"/f{i}"))];
        client.Pump(() => streams.Count(client.Answered) >= 4, what: "the refusals");
        Assert.Equal(4, streams.Count(s => client.Answer(s).Reset == 429));
        Thread taker = server.StartTaker(x => x.Respond(200, "taken"));
        client.Pump(() => streams.All(client.Answered), what: "the rest");
        Assert.Equal(16, streams.Count(s => Encoding.ASCII.GetString(client.Answer(s).Body) == "taken"));
        client.Close();
        server.Stop();
        Assert.True(taker.Join(5000));
    }

    /// <summary>Many clients at once on a server of four workers: each connection's IDs name the worker that owns it, the
    /// steering program sends each client's datagrams there, and every request is answered - on more than one worker.</summary>
    [Fact]
    public void ServesManyConnectionsAcrossWorkers()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var threads = new ConcurrentDictionary<int, byte>();
        using var server = new TestServer(x =>
        {
            threads[Environment.CurrentManagedThreadId] = 0;
            x.Respond(200, x.Target);
        }, workers: 4, edit: quic.Options());
        using var world = HqWorld();
        var clients = Enumerable.Range(0, 24).Select(_ => new QuicUdpClient(world, server.Port)).ToList();
        try
        {
            for (int i = 0; i < clients.Count; i++)
            {
                Assert.True(clients[i].Connect());
                Assert.Equal($"/c{i}", Encoding.ASCII.GetString(clients[i].Get($"/c{i}").Body));
            }

            Assert.True(threads.Count > 1, $"every connection on one worker ({threads.Count})");
        }
        finally
        {
            clients.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// A datagram that reaches a worker other than its connection's owner is handed over. Two connections on one client
    /// socket (one 4-tuple), owned by different workers (each's first request tells its worker's thread): a request of the
    /// second rides in a UDP_SEGMENT train behind a datagram of the first, so the SO_REUSEPORT group gives the whole train
    /// to the first's worker - which finds no connection for the second's ID, sees it names another worker, and hands it
    /// over. The second's answer then comes from its own worker without the client ever sending the request again (its
    /// timers stopped: nothing is retransmitted), which only the hand-over can explain. The train also exercises the
    /// receive side's GRO split (one message, its segment size in a cmsg). Then a flood of 1,071 datagrams for the second
    /// while its worker is busy in a handler: QD_STRAYS (1,024) wait for it, the rest dropped (qd_hand_over's bound), and
    /// once free it takes them (noise: none opens) and serves on.
    /// </summary>
    [Fact]
    public void HandsADatagramForAnotherWorkersConnectionOver()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        var threads = new ConcurrentDictionary<string, int>();
        using var entered = new ManualResetEventSlim();
        using var server = new TestServer(x =>
        {
            threads[x.Target[..Math.Min(x.Target.Length, 16)]] = Environment.CurrentManagedThreadId;
            if (x.Target == "/block")
            {
                entered.Set();
                Thread.Sleep(300);                                  // the worker busy: it takes no hand-over meanwhile
            }

            x.Respond(200, x.Target[..Math.Min(x.Target.Length, 16)]);
        }, workers: 2, edit: quic.Options());
        using var world = HqWorld();
        using var mux = new QuicUdpMux(server.Port);
        // Connections until two have different owners (each lands on worker 0 or 1 by its ID: 2^-n odds of all on one).
        QuicUdpClient? first = null, second = null;
        for (int i = 0; i < 32 && second is null; i++)
        {
            QuicUdpClient c = mux.Add(world);
            mux.Pump(() => c.Connected, what: $"connection {i}'s handshake");
            ulong s = c.Request($"/who{i}");
            mux.Pump(() => c.Answered(s), what: $"connection {i}'s first answer");
            int owner = threads[$"/who{i}"];
            if (first is null)
            {
                first = c;
                continue;
            }

            if (owner != threads["/who0"])
            {
                second = c;
            }
        }

        Assert.NotNull(second);
        int secondIndex = mux.Clients.IndexOf(second!);
        // The first's datagram: a long request line, so it is the larger and leads the train; the second's after it.
        ulong big = first!.Request("/" + new string('a', 1000));
        ulong small = second!.Request("/handed-over");
        List<byte[]> a = first.Due();
        List<byte[]> b = second.Due();
        Assert.NotEmpty(a);
        Assert.NotEmpty(b);
        foreach (byte[] d in a[..^1].Concat(b[..^1]))
        {
            mux.Socket.SendTo(d, mux.Server);                        // anything else due: sent alone
        }

        Assert.True(b[^1].Length <= a[^1].Length, $"{b[^1].Length} > {a[^1].Length}");
        Assert.True(GsoTrain.Send(mux.Socket, mux.Server, [a[^1], b[^1]]) > 0);
        mux.Pump(() => first.Answered(big) && second.Answered(small), what: "both answers through the train", timers: false);
        Assert.Equal("/handed-over", Encoding.ASCII.GetString(second.Answer(small).Body));
        Assert.Equal(threads[$"/who{secondIndex}"], threads["/handed-over"]);   // on the second's own worker

        // A flood for the second's connection behind trains the first's ID leads, while the second's worker is busy (its
        // handler asleep): the first's worker hands datagrams over until QD_STRAYS (1,024) wait there and drops the rest;
        // the second's worker takes them once free - noise under its ID, none opens - and serves on.
        byte[] firstId = a[^1][1..9], secondId = b[^1][1..9];      // short headers: the server's IDs after the first octet
        ulong blocked = second.Request("/block");
        mux.Pump(() => entered.IsSet, what: "the second's worker in its handler");
        for (int t = 0; t < 17; t++)
        {
            List<byte[]> train = [[0x41, .. firstId, .. RandomBytes(91)]];
            for (int i = 0; i < 63; i++)
            {
                train.Add([0x41, .. secondId, .. RandomBytes(91)]);
            }

            Assert.True(GsoTrain.Send(mux.Socket, mux.Server, train) > 0);
        }

        mux.Pump(() => second.Answered(blocked), timeoutMs: 10000, what: "the busy worker's answer");
        ulong after = second.Request("/after-the-flood");
        mux.Pump(() => second.Answered(after), what: "an answer after the flood");
        Assert.Equal("/after-the-flood", Encoding.ASCII.GetString(second.Answer(after).Body));
    }

    /// <summary>IPv6 beside IPv4: a server listening on both families serves a QUIC client over ::1 and one over 127.0.0.1
    /// (each family its own UDP socket per worker, its own SO_REUSEPORT group, steered alike).</summary>
    [Fact]
    public unsafe void ServesQuicOverBothFamilies()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        TestServer.OptionsEdit quicEdit = quic.Options();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 2, edit: (ref ServerOptions o) =>
        {
            quicEdit(ref o);
            o.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
            o.Address6[15] = 1;                                      // ::1
        });
        using var world = HqWorld();
        using var six = new QuicUdpClient(world, server.Port, ipv6: true);
        Assert.True(six.Connect());
        Assert.Equal("/over6", Encoding.ASCII.GetString(six.Get("/over6").Body));
        using var four = new QuicUdpClient(world, server.Port);
        Assert.True(four.Connect());
        Assert.Equal("/over4", Encoding.ASCII.GetString(four.Get("/over4").Body));
    }

    /// <summary>HTTPASM_SERVER_QUIC_RETRY: every new connection is sent a Retry first (a long header of type 3 as the
    /// server's first datagram), then connects with its token and is served. An Initial whose Destination ID is under 8
    /// octets - no client's first (RFC 9000 7.2) - gets no Retry (httpasm_quic_send_retry refuses it) and nothing else.
    /// (M4 step 12a) RFC 9001 4.3-1's MAY, taken: such a server makes no connection - holds no partial ClientHello - for an
    /// address that no token has validated (true of clients that bring a token since 2026-12-30:
    /// <see cref="ATokenThatProvesNothingIsAskedForARetry"/>).</summary>
    [Fact]
    [Requirement("RFC9001-4.3-1")]
    public void AsksEveryClientForARetryWhenTold()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "after retry"), workers: 1, flags: ServerIo.QuicRetry,
            edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.True(IsRetry(client.Received[0]), $"the first datagram is {client.Received[0][0]:x2}");
        Assert.Equal("after retry", Encoding.ASCII.GetString(client.Get("/").Body));
        using var raw = new RawUdp(server.Port);
        raw.Send(LongHeader(0xC0, QuicApi.V1, [1, 2, 3, 4, 5], 1200));    // an Initial, its ID 5 octets
        Assert.Empty(raw.Receive(300));
    }

    /// <summary>A long header packet of a type and version with this Destination Connection ID, no Source ID, an empty token
    /// (an Initial's), its Length field naming the rest of the datagram, padded to a size: octets the server's header
    /// reading takes (httpasm_quic_header reads no further) though no key opens them.</summary>
    /// <param name="first">The first octet: 0xC0 an Initial, 0xE0 a Handshake (the long form, the fixed bit, the type).</param>
    /// <param name="version">The version.</param>
    /// <param name="dcid">The Destination Connection ID (0-20 octets for versions 1 and 2).</param>
    /// <param name="size">The datagram's octets (at least the header's and 2 more).</param>
    /// <returns>The datagram.</returns>
    internal static byte[] LongHeader(byte first, uint version, byte[] dcid, int size)
    {
        byte[] d = new byte[size];
        int at = 0;
        d[at++] = first;
        d[at++] = (byte)(version >> 24);
        d[at++] = (byte)(version >> 16);
        d[at++] = (byte)(version >> 8);
        d[at++] = (byte)version;
        d[at++] = (byte)dcid.Length;
        dcid.CopyTo(d, at);
        at += dcid.Length;
        d[at++] = 0;                                                // no Source ID
        if ((first & 0x30) == 0)
        {
            d[at++] = 0;                                            // an Initial's token: none
        }

        int rest = size - at - 2;                                   // the Length field's 2 octets, then the rest
        d[at++] = (byte)(0x40 | (rest >> 8));
        d[at++] = (byte)rest;
        RandomBytes(size - at).CopyTo(d, at);                       // the packet number and payload: noise
        return d;
    }

    /// <summary>options.quic_retry_above: with one handshake in progress on the worker and a limit of 1, the next client's
    /// first Initial gets a Retry (the first got none), and both connect; their handshakes over, the count is back at 0,
    /// and a third client gets no Retry.</summary>
    [Fact]
    public void AsksForARetryPastTheHandshakesAllowed()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(retryAbove: 1));
        using var world = HqWorld();
        using var pending = new QuicUdpClient(world, server.Port);
        // Its first Initial alone, and the server's answer left unread: the server's handshake stays in progress (the
        // client's Finished never goes), so the worker holds one handshake when the next client comes.
        pending.Flush();
        Assert.True(pending.Socket.Poll(2_000_000, SelectMode.SelectRead), "the server answered no Initial");
        using var next = new QuicUdpClient(world, server.Port);
        Assert.True(next.Connect());
        Assert.True(IsRetry(next.Received[0]));
        Assert.True(pending.Connect());
        Assert.False(IsRetry(pending.Received[0]));
        Assert.Equal("ok", Encoding.ASCII.GetString(next.Get("/").Body));
        Assert.Equal("ok", Encoding.ASCII.GetString(pending.Get("/").Body));
        // both handshakes over, the worker holds none in progress: the third client gets no Retry
        using var third = new QuicUdpClient(world, server.Port);
        Assert.True(third.Connect());
        Assert.False(IsRetry(third.Received[0]));
    }

    /// <summary>(2026-12-30) With nothing said of Retries a server that has a token key asks for them by itself, once the handshakes in
    /// progress hold half of the places that established connections leave: so many clients, rounded up, begin without one, the next is asked,
    /// and gets in and is served while the others hold theirs. Of the places that are left, not of the cap: beside 600 established connections of
    /// 1,024 whoever invents addresses would have the other 424 before 512 handshakes came together.</summary>
    /// <param name="connections">options.quic_connections.</param>
    /// <param name="established">How many clients connect first, and stay.</param>
    /// <param name="unasked">How many handshakes the server then lets begin without a Retry.</param>
    [Theory]
    [InlineData(2, 0, 1)]
    [InlineData(4, 0, 2)]
    [InlineData(5, 0, 3)]
    [InlineData(6, 3, 2)]
    [InlineData(6, 4, 1)]
    public void AsksForARetryByItselfOnceHalfFull(int connections, int established, int unasked)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(connections: (uint)connections));
        using var world = HqWorld();
        List<QuicUdpClient> clients = [];
        try
        {
            for (int i = 0; i < established; i++)
            {
                clients.Add(new QuicUdpClient(world, server.Port));
                Assert.True(clients[^1].Connect());
                Assert.False(IsRetry(clients[^1].Received[0]), $"the connection {i + 1} was asked for a Retry");
                // (answered: so its handshake is over for the server too, which counts it among the established from here on)
                Assert.Equal("ok", Encoding.ASCII.GetString(clients[^1].Get("/").Body));
            }

            for (int i = 0; i < unasked; i++)
            {
                clients.Add(new QuicUdpClient(world, server.Port));
                Assert.False(IsRetry(FirstAnswer(clients[^1])), $"the handshake {i + 1} was asked for a Retry");
            }

            var next = new QuicUdpClient(world, server.Port);
            clients.Add(next);
            Assert.True(IsRetry(FirstAnswer(next)), $"beside {unasked} handshakes the next one was not asked for a Retry");
            Assert.True(next.Connect());
            Assert.Equal("ok", Encoding.ASCII.GetString(next.Get("/").Body));
        }
        finally
        {
            clients.ForEach(c => c.Dispose());
        }
    }

    /// <summary>(2026-12-30) A token is worth what it proves. Whichever way a server comes to ask - every client, by its flag or by its configuration's;
    /// past a number of handshakes; by itself, half full -, a client with one octet in the token field is asked for a Retry as one without a token is,
    /// and gets in by it; and one that brings the token of an earlier connection from its address gets in without. Until then any octet in that field
    /// went past every one of them: a server that asked every client held what an invented address had sent it, until its idle timeout. A server that
    /// has no reason to ask yet asks for no token's sake: it serves the client at once, its address unproven.</summary>
    /// <param name="asks">The way the server comes to ask.</param>
    /// <param name="asked">Whether it asks the client whose token proves nothing.</param>
    [Theory]
    [InlineData("every client", true)]
    [InlineData("every client, by the configuration", true)]
    [InlineData("past a number", true)]
    [InlineData("by itself", true)]
    [InlineData("nobody yet", false)]
    [Requirement("RFC9000-8.1.3-10#2", "RFC9000-8.1.3-10#3")]
    public unsafe void ATokenThatProvesNothingIsAskedForARetry(string asks, bool asked)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(configure: c => c->Flags |= asks == "every client, by the configuration" ? QuicApi.CfRetry : 0);
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, flags: asks == "every client" ? ServerIo.QuicRetry : (ushort)0,
            edit: quic.Options(connections: asked ? 6u : 12u, retryAbove: asks == "past a number" ? 3u : 0));
        using var world = HqWorld();
        using var earlier = new QuicUdpClient(world, server.Port);
        Assert.True(earlier.Connect());
        earlier.Pump(() => earlier.Connection.Events.Any(e => e.Kind == QuicApi.EventNewToken), what: "the server's NEW_TOKEN");
        byte[] token = earlier.Connection.Events.First(e => e.Kind == QuicApi.EventNewToken).Data!;
        Assert.Equal("ok", Encoding.ASCII.GetString(earlier.Get("/").Body));    // (its handshake is over for the server too)
        List<QuicUdpClient> strangers = [];
        try
        {
            // three handshakes under way, for the servers that count: one connection of six stands, so three fill half of what it leaves
            for (int i = 0; i < 3; i++)
            {
                strangers.Add(new QuicUdpClient(world, server.Port));
                _ = FirstAnswer(strangers[^1]);
            }

            using var garbage = new QuicUdpClient(world, server.Port);
            Assert.Equal(0, garbage.Connection.SetToken([0x5a]));
            Assert.True(garbage.Connect());
            Assert.True(IsRetry(garbage.Received[0]) == asked, asked ? "an octet in the token field went past the Retry" : "a Retry without a reason");
            Assert.Equal("ok", Encoding.ASCII.GetString(garbage.Get("/").Body));

            using var known = new QuicUdpClient(world, server.Port);
            Assert.Equal(0, known.Connection.SetToken(token));
            Assert.True(known.Connect());
            Assert.False(IsRetry(known.Received[0]), "a token that proves its address was asked for another");
            Assert.Equal("ok", Encoding.ASCII.GetString(known.Get("/").Body));
        }
        finally
        {
            strangers.ForEach(c => c.Dispose());
        }
    }

    /// <summary>(2026-12-30) Three times as many first packets as a worker has places, each well formed and from an address that never answers again.
    /// Where nothing was said of Retries a real client gets in all the same, by way of one, also when each of the others has an octet in its token field.
    /// Told never to ask (HTTPASM_QUIC_RETRY_NEVER, which needs no token key), or with no key to ask by, the server has no place left and refuses it, as every
    /// server did until then: that shows that the flood is one.</summary>
    /// <param name="retryAbove">options.quic_retry_above.</param>
    /// <param name="tokenKey">Whether the configuration has a token key.</param>
    /// <param name="tokens">Whether the flood's packets carry a token, which proves nothing.</param>
    /// <param name="served">Whether the real client gets in.</param>
    [Theory]
    [InlineData(0u, true, false, true)]
    [InlineData(0u, true, true, true)]
    [InlineData(0u, false, false, false)]
    [InlineData(ServerIo.QuicRetryNever, true, false, false)]
    [InlineData(ServerIo.QuicRetryNever, false, false, false)]
    public void AFloodOfFirstPacketsLeavesRoomForWhoProvesAnAddress(uint retryAbove, bool tokenKey, bool tokens, bool served)
    {
        Platform.RequireLinuxX64();
        const int places = 6;
        using var quic = new QuicServerConfig(tokenKey: tokenKey);
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(connections: places, retryAbove: retryAbove));
        using var world = HqWorld();
        List<QuicUdpClient> strangers = [];
        try
        {
            for (int i = 0; i < 3 * places; i++)
            {
                strangers.Add(new QuicUdpClient(world, server.Port));
                Assert.Equal(0, tokens ? strangers[^1].Connection.SetToken([0x5a]) : 0);
                _ = FirstAnswer(strangers[^1]);     // (a handshake's flight, a Retry or a refusal: each is judged before the next comes)
            }

            using var client = new QuicUdpClient(world, server.Port);
            Assert.Equal(served, client.Connect());
            if (served)
            {
                Assert.True(IsRetry(client.Received[0]));
                Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/").Body));
            }
            else
            {
                Assert.Equal((0x02UL, QuicApi.EfPeer), (client.Closed!.A, client.Closed.Flags & QuicApi.EfPeer));   // CONNECTION_REFUSED
            }
        }
        finally
        {
            strangers.ForEach(c => c.Dispose());
        }
    }

    /// <summary>Sends a client's first datagrams and looks at the first one that the server answers with, which stays in the socket: the
    /// client has not read it, so its handshake goes no further until it is pumped.</summary>
    /// <param name="client">The client, just made.</param>
    /// <returns>The datagram.</returns>
    private static byte[] FirstAnswer(QuicUdpClient client)
    {
        client.Flush();
        Assert.True(client.Socket.Poll(5_000_000, SelectMode.SelectRead), "the server answered no Initial");
        byte[] datagram = new byte[65536];
        return datagram[..client.Socket.Receive(datagram, SocketFlags.Peek)];
    }

    /// <summary>Whether a datagram is a version 1 Retry: a long header (0x80), the fixed bit, type 3.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <returns>True for a Retry.</returns>
    private static bool IsRetry(byte[] datagram) => (datagram[0] & 0xF0) == 0xF0;

    /// <summary>options.quic_connections caps a worker's connections: past it a client's first Initial is refused at once -
    /// (M4 step 12a) an Initial of the server's with CONNECTION_CLOSE, CONNECTION_REFUSED (RFC 9000 5.2.2-5), where it was
    /// dropped before and the client sent it again into silence - so the client ends with the server's error; once a
    /// connection has gone, a new client connects and is served (the gone one's slot frees when its closing period has run:
    /// a client that comes before is refused in turn, and the next tries).</summary>
    [Fact]
    [Requirement("RFC9000-5.2.2-5")]
    public void RefusesFirstDatagramsPastTheConnectionCap()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(connections: 1));
        using var world = HqWorld();
        using var held = new QuicUdpClient(world, server.Port);
        Assert.True(held.Connect());
        using var refused = new QuicUdpClient(world, server.Port);
        refused.Pump(() => refused.Closed is not null, timeoutMs: 5000, what: "the refusal");
        Assert.Equal((0x02UL, QuicApi.EfPeer), (refused.Closed!.A, refused.Closed.Flags & QuicApi.EfPeer));
        held.Close();
        List<QuicUdpClient> clients = [];
        try
        {
            QuicUdpClient? later = null;
            for (int i = 0; i < 40 && later is null; i++)
            {
                var next = new QuicUdpClient(world, server.Port);
                clients.Add(next);
                if (next.Connect(timeoutMs: 2000))
                {
                    later = next;
                }
                else
                {
                    Assert.Equal(0x02UL, next.Closed!.A);           // refused while the slot is still held
                    held.TakeFor(100);
                }
            }

            Assert.NotNull(later);
            Assert.Equal("ok", Encoding.ASCII.GetString(later!.Get("/").Body));
        }
        finally
        {
            clients.ForEach(c => c.Dispose());
        }
    }

    /// <summary>(M5's client, C5) A hello of two datagrams, as a browser's is with its post-quantum key share: a server at its cap
    /// refuses the first, and has room again as the second comes. That is refused too, and the next client is served at once.
    /// Until 2026-12-27 the second opened a connection, for a client that had been told to go, and held the only slot for the idle
    /// timeout of 30 s (<see cref="RefusesFirstDatagramsPastTheConnectionCap"/> met that once in 36 passes of the suite on CI's
    /// machines). The seconds here are the last five clients' of 67 refused one after the other: a worker remembers 64, so these
    /// five have the end of its list and its beginning.</summary>
    [Fact]
    [Requirement("RFC9000-5.2.2-5")]
    public void RefusesTheRestOfAHelloThatItRefused()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; !Round(); attempt++)
        {
            Assert.True(attempt < 10, "in each of ten rounds the rest came later than the server knows a refused client");
        }

        static bool Round()
        {
            using var quic = new QuicServerConfig();
            using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(connections: 1));
            using var world = HqWorld();
            using var held = new QuicUdpClient(world, server.Port);
            Assert.True(held.Connect());
            using var raw = new RawUdp(server.Port);
            var clock = new Stopwatch();
            List<byte[]> rest = [];
            for (int i = 1; i <= 67; i++)
            {
                using var refused = new QuicUdpClient(world, server.Port);
                List<byte[]> hello = refused.Due();
                Assert.Equal(2, hello.Count);
                if (i > 62)
                {
                    clock.Start();                                  // (from the first of the five on)
                    rest.Add(hello[1]);
                }

                refused.Socket.SendTo(hello[0], raw.Server);
                refused.Pump(() => refused.Closed is not null, what: "the refusal");
                Assert.Equal(0x02UL, refused.Closed!.A);
            }

            held.Close();
            held.TakeFor(200);                                      // (the slot is free some 100 ms behind the close)
            rest.ForEach(raw.Send);
            if (clock.ElapsedMilliseconds >= 450)
            {
                return false;                                       // (a busy machine: the first of them is a stranger again behind 500)
            }

            for (var since = Stopwatch.StartNew(); ; held.TakeFor(50))
            {
                using var next = new QuicUdpClient(world, server.Port);
                if (next.Connect())
                {
                    Assert.Equal("ok", Encoding.ASCII.GetString(next.Get("/").Body));
                    return true;
                }

                Assert.True(since.ElapsedMilliseconds < 5_000, "the only slot went to the rest of a hello that was refused");
            }
        }
    }

    /// <summary>(M5's client, C5) A client that never heard its refusal says its hello again, a probe timeout later (999 ms at first). It is somebody
    /// new to the server 500 ms behind the refusal, and served where there is room: though another client was refused since, for each
    /// has a time of its own, and though it asked in between, while it was known, and was refused for that alone.</summary>
    /// <param name="asksInBetween">Whether it asks in between; else another client is refused then.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-5.2.2-5")]
    public void ServesAClientThatMissedItsRefusal(bool asksInBetween)
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; !Round(asksInBetween); attempt++)
        {
            Assert.True(attempt < 10, "in each of ten rounds the client was refused again");
        }

        static bool Round(bool asksInBetween)
        {
            using var quic = new QuicServerConfig();
            using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(connections: 1));
            using var world = HqWorld();
            using var held = new QuicUdpClient(world, server.Port);
            Assert.True(held.Connect());
            using var raw = new RawUdp(server.Port);
            using var deaf = new QuicUdpClient(world, server.Port);
            List<int> lost = [];
            deaf.DropIncoming = datagram =>
            {
                lost.Add(datagram.Length);
                return true;
            };
            List<byte[]> hello = deaf.Due();                        // (its own timers stand still until it is driven)
            Assert.Equal(2, hello.Count);
            Ask();
            deaf.TakeUntil(() => lost.Count == 2, what: "a refusal for each datagram of its hello");
            var clock = Stopwatch.StartNew();
            if (asksInBetween)
            {
                held.Close();
                held.TakeFor(200);                                  // (the slot is free some 100 ms behind the close)
                Ask();
                deaf.TakeUntil(() => lost.Count >= 4, what: "an answer to each datagram of its hello");
                if (clock.ElapsedMilliseconds >= 450)
                {
                    return false;                                   // (a busy machine: it may have been somebody new already)
                }

                Pause.AtLeast(600 - (int)clock.ElapsedMilliseconds);
                deaf.DropIncoming = null;
                Ask();
            }
            else
            {
                Pause.AtLeast(600);
                using (var refused = new QuicUdpClient(world, server.Port))
                {
                    Assert.False(refused.Connect());
                }

                held.Close();
                held.TakeFor(200);
                deaf.DropIncoming = null;
            }

            Assert.All(lost, length => Assert.True(length < 100, $"{length} octets are no refusal"));
            if (!deaf.Connect())
            {
                Assert.Equal(0x02UL, deaf.Closed!.A);
                return false;                                       // (a busy machine: the slot was not free yet)
            }

            Assert.Equal("ok", Encoding.ASCII.GetString(deaf.Get("/").Body));
            return true;

            void Ask()
            {
                foreach (byte[] datagram in hello)
                {
                    deaf.Socket.SendTo(datagram, raw.Server);
                }
            }
        }
    }

    /// <summary>A long header of a version the server does not accept, in a datagram of 1,200 octets, gets a Version
    /// Negotiation: version 0, the IDs swapped, the server's versions listed; a shorter one gets nothing (RFC 9000 6.1).
    /// (M4 step 12a) RFC 9000 5.2.2-2: answered when the datagram is long enough.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.2.2-2")]
    public void NegotiatesAnUnknownVersion()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        using var raw = new RawUdp(server.Port);
        byte[] dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] scid = [9, 10, 11, 12];
        raw.Send(UnknownVersion(dcid, scid, 1199));
        Assert.Empty(raw.Receive(300));
        raw.Send(UnknownVersion(dcid, scid, 1200));
        List<byte[]> answers = raw.Receive();
        byte[] vn = Assert.Single(answers);
        Assert.NotEqual(0, vn[0] & 0x80);
        Assert.Equal(0u, (uint)(vn[1] << 24 | vn[2] << 16 | vn[3] << 8 | vn[4]));
        Assert.Equal(scid.Length, vn[5]);
        Assert.Equal(scid, vn[6..(6 + scid.Length)]);
        int at = 6 + scid.Length;
        Assert.Equal(dcid.Length, vn[at]);
        Assert.Equal(dcid, vn[(at + 1)..(at + 1 + dcid.Length)]);
        var versions = new List<uint>();
        for (int i = at + 1 + dcid.Length; i + 4 <= vn.Length; i += 4)
        {
            versions.Add((uint)(vn[i] << 24 | vn[i + 1] << 16 | vn[i + 2] << 8 | vn[i + 3]));
        }

        Assert.Contains(QuicApi.V1, versions);
    }

    /// <summary>A long header of version 0x1a2a3a4a (reserved for negotiation) with these IDs, padded to a size.</summary>
    /// <param name="dcid">The Destination Connection ID.</param>
    /// <param name="scid">The Source Connection ID.</param>
    /// <param name="size">The datagram's octets.</param>
    /// <returns>The datagram.</returns>
    private static byte[] UnknownVersion(byte[] dcid, byte[] scid, int size)
    {
        byte[] d = new byte[size];
        d[0] = 0xC0;
        d[1] = 0x1A;
        d[2] = 0x2A;
        d[3] = 0x3A;
        d[4] = 0x4A;
        d[5] = (byte)dcid.Length;
        dcid.CopyTo(d, 6);
        d[6 + dcid.Length] = (byte)scid.Length;
        scid.CopyTo(d, 7 + dcid.Length);
        return d;
    }

    /// <summary>A short header for no connection gets a stateless reset (RFC 9000 10.3): smaller than what it answers,
    /// looking like a short header, ending with the token the reset key gives the ID it named (httpasm_quic_reset_token) -
    /// and none for a datagram too small to answer with a smaller one.</summary>
    [Fact]
    public unsafe void ResetsAShortHeaderForNoConnection()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        using var raw = new RawUdp(server.Port);
        byte[] dcid = [0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8];
        byte[] tiny = [0x40, .. dcid, .. new byte[12]];             // 21 octets: no reset can be smaller and still pass
        raw.Send(tiny);
        Assert.Empty(raw.Receive(300));
        byte[] datagram = [0x41, .. dcid, .. RandomBytes(100)];
        raw.Send(datagram);
        byte[] reset = Assert.Single(raw.Receive());
        Assert.InRange(reset.Length, 21, datagram.Length - 1);
        Assert.Equal(0x40, reset[0] & 0xC0);
        byte[] token = new byte[16];
        fixed (byte* key = quic.ResetKeyOctets)
        fixed (byte* id = dcid)
        fixed (byte* t = token)
        {
            Native.QuicResetToken(key, 32, id, 8, t);
        }

        Assert.Equal(token, reset[^16..]);
    }

    /// <summary>Stateless replies come from a bucket (QD_REPLY_BURST, refilled at QD_REPLY_RATE a second): a flood of
    /// datagrams that each would get a Version Negotiation gets no more than the bucket and its refill allow, so a
    /// spoofed flood makes the server no amplifier.
    /// (M4 step 12a) The bucket is RFC 9000 5.2.2-1#2's and 6.1-3's limit on the Version Negotiation packets sent.
    /// </summary>
    /// <remarks>(M4 step 9d's suite) A flood proves the bucket only once it outran it: more datagrams than the burst and
    /// its refill over the flood's own time can answer. Each flood here goes on until that holds by a margin of 100
    /// (<see cref="Outran"/>), 150 datagrams at least: a fixed 150 took 100 ms on a loaded machine, in which time the
    /// bucket earned enough to answer every one of them, and the test failed with the server right.</remarks>
    [Fact]
    [Requirement("RFC9000-5.2.2-1#2", "RFC9000-6.1-3")]
    public void LimitsStatelessRepliesToTheBucket()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        using var raw = new RawUdp(server.Port);
        var clock = Stopwatch.StartNew();
        int sent = 0;
        for (; !Outran(sent, clock); sent++)
        {
            raw.Send(UnknownVersion([(byte)sent, (byte)(sent >> 8), 3, 4, 5, 6, 7, 8], [9], 1200));
        }

        long sending = clock.ElapsedMilliseconds;
        int replies = raw.Receive(500).Count;
        Assert.InRange(replies, 1, 64 + (int)sending + 50);
        Assert.True(replies < sent, $"{replies} replies to {sent} datagrams in {sending} ms");

        // Refilled since (the half second above: about 500 tokens earned, the bucket full again at 64): a flood of short
        // headers for no connection drains it as the resets go; 20 ms later 40 more datagrams find the bucket holding what
        // those 20 ms earned - fewer than its burst, so it is not full - and get replies from that: the flood and the late
        // datagrams together get no more than a bucket, its refill and the time they took allow.
        // The bucket fills when the worker reads its clock, once a turn. One that the machine held up through the 20 ms has
        // the flood and the late datagrams in a single turn, whose bucket the flood emptied: then once more, the half
        // second behind the last reply having filled it. (Until 2026-12-27 the first time had to show it.)
        byte[] dcid = [0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8];
        bool refilled = false;
        for (int left = 8; !refilled; left--)
        {
            Assert.True(left > 0, "eight floods, and no datagram behind one of them had a reply from what the bucket earned meanwhile");
            clock.Restart();
            int flood = 0;
            for (; !Outran(flood, clock); flood++)
            {
                raw.Send([0x41, .. dcid, .. RandomBytes(60)]);
            }

            Pause.AtLeast(20);
            for (int i = 0; i < 40; i++)
            {
                raw.Send(UnknownVersion([(byte)i, 9, 8, 7, 6, 5, 4, 3], [9], 1200));
            }

            sending = clock.ElapsedMilliseconds;
            List<byte[]> later = raw.Receive(500);
            Assert.InRange(later.Count, 2, 64 + (int)sending + 50);
            // When the flood ended, it and the 40 to come were 140 past what the burst and the refill could answer - 90 past
            // the bound with its 50 of slack. The pause and the 40 then add 20 ms and more, each a reply the bound grants:
            // past 90 ms of them (a starved sender's pause) answering all would no longer break the bound, and the count
            // proves nothing more than the bound did.
            Assert.True(later.Count < flood + 40 || flood + 40 <= 64 + sending + 50,
                $"{later.Count} replies to {flood + 40} datagrams in {sending} ms");
            Assert.Contains(later, d => (d[0] & 0x80) == 0);       // stateless resets (short headers) among them
            refilled = later.Exists(d => (d[0] & 0x80) != 0);      // and Version Negotiations from the refill
        }
    }

    /// <summary>Whether a flood of <see cref="LimitsStatelessRepliesToTheBucket"/> outran the reply bucket: 150 datagrams
    /// at least, and 100 more than the burst (64) and the refill (one a millisecond) over the flood's time so far could
    /// answer - the 50 the test's bound allows past them, and 50 more, so that answering all would break it. A sender
    /// starved by a loaded machine sends on until it holds; one datagram takes microseconds, the refill a millisecond, so
    /// any sender gets there (the cap, 20,000, only ends a flood that never could).</summary>
    /// <param name="sent">The datagrams sent so far.</param>
    /// <param name="clock">The flood's clock, started at its first datagram.</param>
    /// <returns>Whether the flood may end.</returns>
    private static bool Outran(int sent, Stopwatch clock) =>
        sent >= 20_000 || (sent >= 150 && sent > 64 + clock.ElapsedMilliseconds + 100);

    /// <summary>
    /// (2026-12-28) TLS has nothing more to say over QUIC once the handshake is over: a handshake message in a client's 1-RTT CRYPTO stream ends the
    /// connection with unexpected_message (0x010a), a KeyUpdate too (RFC 9001 6-5#2), and one that would be as long as a certificate as much as a short one.
    /// By then the server has room for 64 octets of a message and no more (ha_tls_settle), so it judges a long one by what it is: with the length for its
    /// reason, a KeyUpdate's would have been decode_error (0x0132), as over TCP.
    /// </summary>
    /// <param name="type">The message's type: 24 is a KeyUpdate, 11 a Certificate.</param>
    /// <param name="length">The octets that its header promises; 40 of them are sent at the most.</param>
    [Theory]
    [InlineData(24, 1)]
    [InlineData(24, 1000)]
    [InlineData(11, 1000)]
    [Requirement("RFC9001-6-5#2")]
    public void TakesNoHandshakeMessageOnceTheHandshakeIsOver(byte type, int length)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/").Body));     // (behind the handshake's end at the server too)
        byte[] message = [type, 0, (byte)(length >> 8), (byte)length, .. new byte[Math.Min(length, 40)]];
        client.Forge([0x06, 0x00, (byte)message.Length, .. message]);           // a CRYPTO frame: offset 0, the length, the octets
        client.Pump(() => client.Closed is not null, what: "the server's close");
        Assert.Equal((0x010aUL, QuicApi.EfPeer), (client.Closed!.A, client.Closed.Flags));
    }

    /// <summary>
    /// (2026-12-28) Noise takes no place of a client's: datagrams that have all of a client's first one - its length, a long header of an Initial, a
    /// version, the IDs - but nothing in them that opens have no connection made for them (RFC 9000 5.2.2-7, 5.2-6#2). On a server with one place
    /// a client connects behind forty of them, and is served. (Each of them had that place until the idle timeout before, and the client was told
    /// CONNECTION_REFUSED.)
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.2.2-7", "RFC9000-5.2-6#2")]
    public void KeepsNoConnectionForNoise()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(connections: 1));
        using var world = HqWorld();
        using var raw = new RawUdp(server.Port);
        for (int i = 0; i < 40; i++)
        {
            raw.Send(LongHeader(0xC0, QuicApi.V1, [0xF2, (byte)i, 3, 4, 5, 6, 7, 8], 1200));
        }

        Assert.Empty(raw.Receive(200));                                 // (nor is one answered: nobody asked for anything)
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/").Body));
    }

    /// <summary>
    /// (M4 step 12a) Refusals come from the same bucket as every stateless reply (QD_REPLY_BURST, refilled at QD_REPLY_RATE
    /// a second): past the connection cap - one connection held, the cap one - a flood of client first Initials, each of
    /// which would be refused with CONNECTION_REFUSED (RFC 9000 5.2.2-5), gets no more refusals than the bucket and its
    /// refill over the flood's time allow, so a spoofed flood at a full server makes it no amplifier either. Each refusal
    /// is an Initial of the server's in version 1 (a long header, type Initial). The flood's Initials need no keys: the
    /// cap refuses a first Initial before anything is opened, and the refusal's keys come from its Destination ID alone.
    /// </summary>
    /// <remarks>The flood goes on until it outran the bucket (<see cref="Outran"/>), as
    /// <see cref="LimitsStatelessRepliesToTheBucket"/>'s do.</remarks>
    [Fact]
    [Requirement("RFC9000-5.2.2-5")]
    public void LimitsRefusalsToTheBucket()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options(connections: 1));
        using var world = HqWorld();
        using var held = new QuicUdpClient(world, server.Port);
        Assert.True(held.Connect());
        using var raw = new RawUdp(server.Port);
        var clock = Stopwatch.StartNew();
        int sent = 0;
        for (; !Outran(sent, clock); sent++)
        {
            raw.Send(FirstInitial([0xF1, (byte)sent, (byte)(sent >> 8), 4, 5, 6, 7, 8]));
        }

        long sending = clock.ElapsedMilliseconds;
        List<byte[]> refusals = raw.Receive(500);
        Assert.InRange(refusals.Count, 1, 64 + (int)sending + 50);
        Assert.True(refusals.Count < sent, $"{refusals.Count} refusals of {sent} Initials in {sending} ms");
        Assert.All(refusals, r => Assert.Equal((0xC0, QuicApi.V1), (r[0] & 0xF0, (uint)(r[1] << 24 | r[2] << 16 | r[3] << 8 | r[4]))));
    }

    /// <summary>A client's first Initial in version 1 as a refusal reads it - a long header of type Initial, this Destination
    /// ID, an 8-octet Source ID, no token, a Length that ends the packet at the datagram's end - in a datagram of 1,200
    /// octets, its payload zeros (never opened: past the cap the header alone is read).</summary>
    /// <param name="dcid">The Destination Connection ID (8 octets at least: a client's first, RFC 9000 7.2-3#1).</param>
    /// <returns>The datagram.</returns>
    private static byte[] FirstInitial(byte[] dcid)
    {
        byte[] d = new byte[1200];
        d[0] = 0xC3;
        d[4] = 0x01;
        d[5] = (byte)dcid.Length;
        dcid.CopyTo(d, 6);
        int at = 6 + dcid.Length;
        d[at] = 8;
        new byte[] { 0x5C, 1, 2, 3, 4, 5, 6, 7 }.CopyTo(d, at + 1);
        at += 9;
        d[at] = 0;                                                      // no token
        int length = d.Length - (at + 3);
        d[at + 1] = (byte)(0x40 | (length >> 8));                       // the Length, a 2-octet variable-length integer
        d[at + 2] = (byte)length;
        return d;
    }

    /// <summary>A stop closes an idle QUIC connection at once: the client hears CONNECTION_CLOSE with NO_ERROR, and the stop
    /// returns without waiting out the grace - nor the connection's closing period, which a stopping server never waits
    /// out (the client's max_ack_delay of 8 s makes that period about half a minute: 3 PTOs).
    /// (M4 step 12a) A stopping server closes its sockets, so it ends the closing period early (RFC 9000 10.2-6#1's
    /// MAY, taken).
    /// </summary>
    /// <remarks>The connection is idle only once its answer is acknowledged (a stop lets an answer still unacknowledged
    /// finish), and the same max_ack_delay lets the client hold the acknowledgment of a lone ack-eliciting packet that
    /// long: so the client sends a PING first, whose packet carries the acknowledgment at once.</remarks>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9000-10.2-6#1")]
    public async Task ClosesAnIdleConnectionWhenStopping()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port, configure: LongAckDelaySetter);
        Assert.True(client.Connect());
        Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/").Body));
        Assert.Equal(0, client.Connection.Ping());
        client.Flush();
        client.Run(100);                                            // the acknowledgment taken: nothing left in flight
        var clock = Stopwatch.StartNew();
        Task stop = server.StopInBackground(ct);
        client.Pump(() => client.Closed is not null, what: "the server's close");
        await stop.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(clock.ElapsedMilliseconds < 3000, $"the stop took {clock.ElapsedMilliseconds} ms");
        QuicSeen closed = client.Closed!;
        Assert.Equal(0UL, closed.A);
        Assert.NotEqual(0U, closed.Flags & QuicApi.EfPeer);
    }

    /// <summary>A stop lets an exchange in progress finish: the deferred answer that comes during the grace is written, then
    /// the connection is closed (NO_ERROR) and the stop returns. A client that comes during the grace is refused: a
    /// stopping worker starts no connection - (M4 step 12a) and says so, CONNECTION_REFUSED in an Initial (RFC 9000
    /// 5.2.2-5), where the newcomer heard nothing before.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task LetsAnExchangeInProgressFinishWhenStopping()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            x.Defer();
            deferred.SetResult(x);
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        ulong stream = client.Request("/in-progress");
        client.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
        Task stop = server.StopInBackground(ct);
        client.Run(300);
        Assert.Null(client.Closed);                                 // kept open for its exchange
        Assert.False(stop.IsCompleted);
        using (var late = new QuicUdpClient(world, server.Port))
        {
            // a stopping worker starts no connection: the newcomer is refused at once
            late.Pump(() => late.Closed is not null, timeoutMs: 2000, what: "the refusal");
            Assert.Equal(0x02UL, late.Closed!.A);
        }

        Exchange held = await deferred.Task;
        var clock = Stopwatch.StartNew();
        Assert.Equal(0, held.Respond(200, "finished during the stop"));
        client.Pump(() => client.Answered(stream) && client.Closed is not null, what: "the answer, then the close");
        Assert.Equal("finished during the stop", Encoding.ASCII.GetString(client.Answer(stream).Body));
        Assert.Equal(0UL, client.Closed!.A);
        await stop.WaitAsync(TimeSpan.FromSeconds(5), ct);
        // closed as soon as its exchange ended (the stop's turn-by-turn settle), not at the grace's end 5 s after the stop
        Assert.True(clock.ElapsedMilliseconds < 2500, $"closed {clock.ElapsedMilliseconds} ms after the answer");
    }

    /// <summary>
    /// A stop waits HA_STOP_GRACE_MS (5 s) for an exchange in progress; one never answered is then given up: the client
    /// hears the close (NO_ERROR) and the stop returns. Answered after the stop, the answer waits in the worker's queue for
    /// a worker that is gone; the next start's worker takes it (dropped: its connection a zombie since the stop, freed
    /// now) and QUIC serves on, its steering drawn anew.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]                                  // again under glibc's checked allocator (run_heap)
    public async Task GivesUpAnUnansweredExchangeAtTheGracesEnd()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/held")
            {
                x.Defer();
                deferred.SetResult(x);
                return;
            }

            x.Respond(200, "served");
        }, workers: 2, edit: quic.Options());
        using var world = HqWorld();
        using (var client = new QuicUdpClient(world, server.Port))
        {
            Assert.True(client.Connect());
            client.Request("/held");
            client.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
            var clock = Stopwatch.StartNew();
            Task stop = server.StopInBackground(ct);
            client.Pump(() => client.Closed is not null, timeoutMs: 15000, what: "the close at the grace's end");
            await stop.WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.InRange(clock.ElapsedMilliseconds, 4500, 12000);
            Assert.Equal(0UL, client.Closed!.A);
        }

        Exchange held = await deferred.Task;
        Assert.Equal(0, held.Respond(200, "late"));                 // queued: no worker runs
        Assert.Equal(0, server.Start());
        using var next = new QuicUdpClient(world, server.Port);
        Assert.True(next.Connect());
        Assert.Equal("served", Encoding.ASCII.GetString(next.Get("/").Body));
    }

    /// <summary>Answers that outlive the stop and are never taken by another start are freed with their zombie connection
    /// when the server is destroyed (drain_queues: hq.asm's drop) - two of one connection: the first leaves the zombie for
    /// the second, which frees it.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]                                  // again under glibc's checked allocator (run_heap)
    public async Task FreesAnAnswerLeftAfterTheStopAtDestroy()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        var held = new ConcurrentQueue<Exchange>();
        var server = new TestServer(x =>
        {
            x.Defer();
            held.Enqueue(x);
        }, workers: 1, edit: quic.Options());
        try
        {
            using var world = HqWorld();
            using var client = new QuicUdpClient(world, server.Port);
            Assert.True(client.Connect());
            client.Request("/held1");
            client.Request("/held2");
            client.Pump(() => held.Count == 2, what: "both deferrals");
            client.Close();
            await server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);
            foreach (Exchange x in held)
            {
                Assert.Equal(0, x.Respond(200, "to the queue"));     // both queued: no worker runs
            }
        }
        finally
        {
            server.Dispose();                                       // drain_queues frees both answers, then the zombie
        }
    }

    /// <summary>Stopped and started again, the server serves QUIC on the same port (a start with steering drawn anew, every
    /// worker's ID table emptied and keyed again).</summary>
    /// <remarks>Between a stop and a start the port's UDP side is anybody's (<see cref="HeldPort"/>), and a socket of a test beside this one that asks for any port may be given it: the server moves then, as httpasm.h says of
    /// port 0, and nothing is wrong (CI run 52932529745, 2026-12-31). So a server that moved is let go of and another one tried, up to five times.</remarks>
    [Fact]
    public void ServesQuicAgainAfterARestart()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        for (int attempt = 1; !Restarts(quic, mayMove: attempt < 5); attempt++)
        {
        }
    }

    /// <summary>One attempt of <see cref="ServesQuicAgainAfterARestart"/>: a server that is stopped and started twice, and serves each time.</summary>
    /// <param name="quic">The QUIC configuration.</param>
    /// <param name="mayMove">Whether a server that comes back at another port returns false rather than failing.</param>
    /// <returns>Whether it was at one port all along.</returns>
    private static bool Restarts(QuicServerConfig quic, bool mayMove)
    {
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 3, edit: quic.Options());
        using var world = HqWorld();
        int port = server.Port;
        for (int round = 0; round < 3; round++)
        {
            if (round > 0)
            {
                server.Stop();
                Assert.Equal(0, server.Start());
                if (mayMove && server.Port != port)
                {
                    return false;
                }

                Assert.Equal(port, server.Port);
            }

            using var client = new QuicUdpClient(world, server.Port);
            Assert.True(client.Connect());
            Assert.Equal($"/round{round}", Encoding.ASCII.GetString(client.Get($"/round{round}").Body));
        }

        return true;
    }

    /// <summary>
    /// A server created with port 0 whose UDP side of the kernel's port is taken (another program's UDP socket on it,
    /// which TCP's choice never looks at) closes everything and tries another port: the restart lands on a new one, and
    /// QUIC serves there. A port the caller named is never changed: such a start fails with -EADDRINUSE.
    /// </summary>
    /// <remarks>The port a stop frees may be the kernel's choice at once for another test's server (port 0 there too,
    /// tests running in parallel): the squatter's bind then finds it taken, and the test takes another server's port, up
    /// to five times - the squatter must be this test's own. Under io_uring the port is not free the moment the stop
    /// returns either: the worker's ring is closed with its receive still armed on the UDP socket, and the kernel tears a
    /// ring down asynchronously - the socket, detached from its group, stays bound until then - so the squatter tries
    /// for a while before it counts the port as another's (<see cref="BindFreed"/>). Both failures of this test on CI
    /// (runs 47967025909 at v4 and 48012625490 at v2) were on io_uring, the second five attempts in a row.</remarks>
    [Fact]
    public void TriesAnotherPortWhenTheUdpSideIsTaken()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        for (int attempt = 1; ; attempt++)
        {
            if (Squats(quic, attempt < 5))
            {
                return;
            }
        }
    }

    /// <summary>One attempt of <see cref="TriesAnotherPortWhenTheUdpSideIsTaken"/>: a server, stopped, its port squatted, the
    /// restart and the named port checked.</summary>
    /// <param name="quic">The QUIC configuration.</param>
    /// <param name="mayRetry">Whether a squatter that cannot bind (another test took the port) returns false rather than
    /// failing.</param>
    /// <returns>Whether the attempt ran (false: the port was taken before the squatter came).</returns>
    private static bool Squats(QuicServerConfig quic, bool mayRetry)
    {
        using var server = new TestServer(x => x.Respond(200, "moved"), workers: 2, edit: quic.Options());
        int first = server.Port;
        server.Stop();
        using (var squatter = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            if (!BindFreed(squatter, first, mayRetry))
            {
                return false;                                               // another test's server took it meanwhile
            }

            Assert.Equal(0, server.Start());
            int now = Native.ServerPort(server.Pointer);
            Assert.NotEqual(first, now);
            using var world = HqWorld();
            using var client = new QuicUdpClient(world, now);
            Assert.True(client.Connect());
            Assert.Equal("moved", Encoding.ASCII.GetString(client.Get("/").Body));

            // The same squatter against a port the caller names: the start fails, and nothing is left open.
            TestServer.OptionsEdit quicEdit = quic.Options();
            var named = Assert.Throws<InvalidOperationException>(() => new TestServer(x => x.Respond(200, "never"), workers: 1,
                edit: (ref ServerOptions o) =>
                {
                    quicEdit(ref o);
                    o.Port = (ushort)first;
                }));
            Assert.Contains($"httpasm_server_start: {Eaddrinuse}", named.Message);
        }

        return true;
    }

    /// <summary>
    /// Binds the squatter to the port a stop just freed - no SO_REUSEPORT, so it takes the port's UDP side whole - trying
    /// again every 10 ms for up to 3 seconds while the port is still taken: under io_uring the stopped worker's UDP socket
    /// lives until the kernel's asynchronous teardown of its ring cancels the receive armed on it (a few milliseconds,
    /// longer under the suite's load), on epoll its close frees the port at once. A port still taken after that is held
    /// by a live socket - another test's server, the kernel's choice of port 0 there too.
    /// </summary>
    /// <param name="squatter">The squatter's socket (IPv4 UDP, unbound).</param>
    /// <param name="port">The port the stop freed.</param>
    /// <param name="mayRetry">Whether a port that stays taken returns false (the caller tries another server's port) rather
    /// than failing the test.</param>
    /// <returns>Whether the squatter holds the port.</returns>
    /// <exception cref="SocketException">The bind failed otherwise, or the port stayed taken and no retry is left.</exception>
    private static bool BindFreed(Socket squatter, int port, bool mayRetry)
    {
        long end = Environment.TickCount64 + 3000;
        while (true)
        {
            try
            {
                squatter.Bind(new IPEndPoint(IPAddress.Loopback, port));
                return true;
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse && Environment.TickCount64 < end)
            {
                Thread.Sleep(10);                                           // the ring's teardown has not released it yet
            }
            catch (SocketException e) when (mayRetry && e.SocketErrorCode == SocketError.AddressAlreadyInUse)
            {
                return false;
            }
        }
    }

    /// <summary>
    /// (M4 step 9d's suite, where H3ServerTests.GivesUpAnUnansweredExchangeAtTheGracesEnd once found its first connect's
    /// handshake unanswered for 5 s, "0 datagrams in") A stopping server keeps its UDP sockets in their port's SO_REUSEPORT
    /// group through the stop's grace - its exchanges in progress answer on them - while its TCP listener closes at once.
    /// A server started on that port then - the kernel's choice for another test's port 0, or the port named, as here -
    /// would join the group under the same user, and the kernel's hash would hand a share of new clients' datagrams to
    /// the stopping one, which takes no new connection: before the fix, 4 of 8 clients' handshakes went unanswered (both
    /// backends). Such a start fails with -EADDRINUSE now (udp.asm's udp_port_taken; one that chose its port tries
    /// another, as <see cref="TriesAnotherPortWhenTheUdpSideIsTaken"/> does), and once the stop is over the stopped
    /// server starts on its port again - under io_uring its detached sockets outlive the stop for a while, which the
    /// probe must not count (<see cref="ServesQuicAgainAfterARestart"/> holds that too).
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task RefusesThePortOfAServerStillStopping()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var first = new TestServer(x =>
        {
            if (x.Target == "/held")
            {
                x.Defer();
                deferred.TrySetResult(x);
                return;
            }

            x.Respond(200, "first");
        }, workers: 1, edit: quic.Options());
        int port = first.Port;
        using var world = HqWorld();
        using (var held = new QuicUdpClient(world, port))
        {
            Assert.True(held.Connect());
            ulong stream = held.Request("/held");
            held.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
            Task stop = first.StopInBackground(ct);
            AwaitListenerClosed(port);
            TestServer.OptionsEdit quicEdit = quic.Options();
            var refused = Assert.Throws<InvalidOperationException>(() => new TestServer(x => x.Respond(200, "second"), workers: 1,
                edit: (ref ServerOptions o) =>
                {
                    quicEdit(ref o);
                    o.Port = (ushort)port;
                }));
            Assert.Contains($"httpasm_server_start: {Eaddrinuse}", refused.Message);
            Assert.Equal(0, (await deferred.Task).Respond(200, "late"));
            held.Pump(() => held.Answered(stream) || held.Closed is not null, what: "the held answer");
            await stop.WaitAsync(TimeSpan.FromSeconds(15), ct);
        }

        Assert.Equal(0, first.Start());
        Assert.Equal(port, Native.ServerPort(first.Pointer));
        using var client = new QuicUdpClient(world, port);
        Assert.True(client.Connect());
        Assert.Equal("first", Encoding.ASCII.GetString(client.Get("/").Body));
    }

    /// <summary>
    /// The probe of <see cref="RefusesThePortOfAServerStillStopping"/> for each family, without a server stopping: a UDP
    /// socket of this process with SO_REUSEPORT on the port - a group of the same user, which the server's own sockets
    /// would join - stands for another server's, on 127.0.0.1 or (V6ONLY) on ::1, a server listening on both families
    /// then. A server named to that port fails to start with -EADDRINUSE: its IPv4 side free in the IPv6 case, so the
    /// IPv6 socket's own probe finds it (a device it binds the probe to must be a real one there: udp.asm's
    /// HA_PROBE_IFINDEX). Before the probe either start succeeded, the server's sockets in the stand-in's group. The port
    /// is one no UDP socket held a moment before (a plain bind's choice; the group's SO_REUSEPORT bind to port 0 could have
    /// shared a live server's) - chosen again, ten times at most, when another socket took it before the stand-in's bind:
    /// the suite's classes run side by side, and a closed socket's port is anyone's (seen once, 2026-12-10, in a whole
    /// run: "Address already in use" at the stand-in's own bind, before any server).
    /// </summary>
    /// <param name="ipv6">The stand-in's family: IPv6 (and the server on both families), or IPv4.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public unsafe void RefusesAPortAnotherServersUdpGroupHolds(bool ipv6)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        IPAddress loopback = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        int port = 0;
        Socket? stand = null;
        for (int attempt = 0; stand is null; attempt++)
        {
            using (var plain = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
            {
                plain.Bind(new IPEndPoint(loopback, 0));
                port = ((IPEndPoint)plain.LocalEndPoint!).Port;
            }

            var candidate = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            if (ipv6)
            {
                candidate.DualMode = false;                             // IPV6_V6ONLY, as the server's own
            }

            candidate.SetRawSocketOption(1, 15, BitConverter.GetBytes(1)); // SOL_SOCKET, SO_REUSEPORT: before the bind
            try
            {
                candidate.Bind(new IPEndPoint(loopback, port));
                stand = candidate;
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse && attempt < 9)
            {
                candidate.Dispose();                                    // taken in between: another port
            }
        }

        using Socket group = stand;
        TestServer.OptionsEdit quicEdit = quic.Options();
        var refused = Assert.Throws<InvalidOperationException>(() => new TestServer(x => x.Respond(200, "never"), workers: 1,
            edit: (ref ServerOptions o) =>
            {
                quicEdit(ref o);
                o.Port = (ushort)port;
                if (ipv6)
                {
                    o.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
                    o.Address6[15] = 1;                                 // ::1
                }
            }));
        Assert.Contains($"httpasm_server_start: {Eaddrinuse}", refused.Message);
    }

    /// <summary>Waits until a stopping server's TCP listener on 127.0.0.1 is closed (a connect refused): its stop began,
    /// so its UDP sockets are held for the grace alone.</summary>
    /// <param name="port">The server's port.</param>
    /// <exception cref="TimeoutException">The listener still took connections after 3 s.</exception>
    private static void AwaitListenerClosed(int port)
    {
        long end = Environment.TickCount64 + 3000;
        while (true)
        {
            using var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                tcp.Connect(new IPEndPoint(IPAddress.Loopback, port));
            }
            catch (SocketException)
            {
                return;                                                     // refused: the listener is closed
            }

            if (Environment.TickCount64 > end)
            {
                throw new TimeoutException($"the stopping server's listener on {port} still took connections after 3 s");
            }

            Pause.AtLeast(10);
        }
    }

    /// <summary>Create refuses (-EINVAL) a QUIC configuration a server cannot run: a client's, one without a TLS
    /// configuration, IDs other than the steering's 8 octets, steering already set, a Retry asked for - always or past a
    /// number of handshakes - without a token key, and one httpasm_quic_config_init refuses (version 3: create's trial
    /// init of a worker's copy); and takes 8-octet IDs and the default alike - a length of 0 too, as a caller that never
    /// ran httpasm_quic_config_init hands it (each worker's copy takes 8).</summary>
    /// <param name="flaw">Which flaw the configuration has ("none": none).</param>
    [Theory]
    [InlineData("client")]
    [InlineData("no-tls")]
    [InlineData("cid-4")]
    [InlineData("steered")]
    [InlineData("retry-no-key")]
    [InlineData("retry-above-no-key")]
    [InlineData("version-3")]
    [InlineData("cid-8")]
    [InlineData("cid-default")]
    [InlineData("none")]
    public unsafe void RefusesAQuicConfigurationAServerCannotRun(string flaw)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(tokenKey: !flaw.StartsWith("retry", StringComparison.Ordinal), configure: c =>
        {
            switch (flaw)
            {
                case "cid-4":
                    c->CidLength = 4;
                    break;
                case "cid-8":
                    c->CidLength = 8;
                    break;
            }
        });
        // flaws the configuration's own init would take, made after it: create judges what it is handed
        using var world = HqWorld();
        using var clientSide = new QuicSide(world, server: false);
        switch (flaw)
        {
            case "client":
                // a client's whole configuration, initialized as one - with the server's TLS configuration beside it,
                // so that its role alone is what refuses it (the client's own init takes it as a client's)
                TlsServerConfig* serverTls = quic.Config->TlsServer;
                *quic.Config = *clientSide.Config;
                quic.Config->TlsServer = serverTls;
                break;
            case "no-tls":
                quic.Config->TlsServer = null;
                break;
            case "steered":
                quic.Config->Steer = 3;
                break;
            case "version-3":
                quic.Config->Versions[0] = 3;                       // a version the library does not speak
                break;
            case "cid-default":
                quic.Config->CidLength = 0;                         // as before any httpasm_quic_config_init
                break;
        }

        TestServer.OptionsEdit quicEdit = quic.Options(retryAbove: flaw == "retry-above-no-key" ? 4u : 0u);
        ushort flags = flaw == "retry-no-key" ? ServerIo.QuicRetry : (ushort)0;
        if (flaw is "none" or "cid-8" or "cid-default")
        {
            using var server = new TestServer(x => x.Respond(200, "ok"), workers: 2, flags: flags, edit: quicEdit);
            using var client = new QuicUdpClient(world, server.Port);
            Assert.True(client.Connect());
            return;
        }

        var refused = Assert.Throws<InvalidOperationException>(() =>
            new TestServer(x => x.Respond(200, "never"), workers: 2, flags: flags, edit: quicEdit));
        Assert.Contains($"httpasm_server_create: {Einval}", refused.Message);
    }

    /// <summary>QUIC's options without a QUIC configuration - the Retry flag, a connection cap, a Retry threshold - would
    /// be ignored, so create refuses them (-EINVAL) as it refuses a flag it does not know; with all of them 0 a TCP server
    /// is made as before.</summary>
    /// <param name="option">Which option is set ("none": none).</param>
    [Theory]
    [InlineData("retry-flag")]
    [InlineData("connections")]
    [InlineData("retry-above")]
    [InlineData("none")]
    public unsafe void RefusesQuicOptionsWithoutAConfiguration(string option)
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions
        {
            Handler = DeliveryServer.NoHandler,
            Workers = 1,
            Address4 = DeliveryServer.Loopback,
            Flags = option == "retry-flag" ? ServerIo.QuicRetry : (ushort)0,
            QuicConnections = option == "connections" ? 8u : 0u,
            QuicRetryAbove = option == "retry-above" ? 2u : 0u,
        };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        try
        {
            Assert.Equal(option == "none", server != 0);
            Assert.Equal(option == "none" ? 0 : Einval, error);
        }
        finally
        {
            Native.ServerDestroy(server);                           // never started; NULL does nothing
        }
    }

    /// <summary>A handshake whose ALPN chose a protocol the server's TLS configuration offers but the server does not run
    /// over QUIC (one as long as "hq-interop" that differs from it in an octet, or one that begins with all of
    /// "hq-interop" and goes on - which only the length compare tells apart: mutation testing's E4 of step 6b; and since
    /// M4 step 7c, which serves "h3", one of h3's two octets that is not "h3" - HTTP/2's "h2", which never runs over QUIC
    /// - or one that begins with "h3" and goes on, a draft's "h3-29") is closed with CRYPTO_ERROR(no_application_protocol)
    /// - also when the client's first request comes in the datagram that finishes its handshake (its STREAM event finds no
    /// application either); one offering only "hq-interop" is served.</summary>
    /// <param name="protocol">The protocol the server offers beside "hq-interop", and the client alone.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("h3-29")]
    [InlineData("hq-interoq")]
    [InlineData("hq-interop-2")]
    public void ClosesAConnectionWhoseProtocolItDoesNotRun(string protocol)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: [protocol, "hq-interop"]);
        using var server = new TestServer(x => x.Respond(200, "hq"), workers: 1, edit: quic.Options());
        using (var other = new QuicWorld(Protocols.List([protocol])))
        {
            using (var client = new QuicUdpClient(other, server.Port))
            {
                client.Pump(() => client.Closed is not null, what: "the close");
                Assert.Equal(NoApplicationProtocol, client.Closed!.A);
            }

            using (var eager = new QuicUdpClient(other, server.Port))
            {
                ulong stream = RequestWithFinished(eager, "/eager");
                eager.Pump(() => eager.Closed is not null, what: "the close");
                Assert.Equal(NoApplicationProtocol, eager.Closed!.A);
                Assert.False(eager.Answered(stream));
            }
        }

        using var world = HqWorld();
        using var hq = new QuicUdpClient(world, server.Port);
        Assert.True(hq.Connect());
        Assert.Equal("hq", Encoding.ASCII.GetString(hq.Get("/").Body));
    }

    /// <summary>A request that leaves in the datagram finishing the client's handshake: the client's first flight sent, the
    /// server's flight taken without the client sending anything back (its Finished made, not sent), the request written,
    /// then one flush - the Handshake packet with Finished and the 1-RTT packet with the request coalesced.</summary>
    /// <param name="client">A client whose handshake has not begun.</param>
    /// <param name="target">The request target.</param>
    /// <returns>The request's stream.</returns>
    /// <exception cref="TimeoutException">The server's flight did not come in two seconds.</exception>
    private static ulong RequestWithFinished(QuicUdpClient client, string target)
    {
        client.Flush();                                             // the Initial
        byte[] buffer = new byte[65536];
        long end = Environment.TickCount64 + 2000;
        // the server's flight: until the client holds 1-RTT keys and the server's parameters (a stream can open)
        while (client.Connection.State < QuicApi.StateConnected && Environment.TickCount64 < end)
        {
            if (client.Socket.Poll(50_000, SelectMode.SelectRead))
            {
                while (client.Socket.Available > 0)
                {
                    int n = client.Socket.Receive(buffer);
                    client.Take(buffer[..n]);
                }
            }
        }

        if (client.Connection.State < QuicApi.StateConnected)
        {
            throw new TimeoutException($"the server's flight did not come (state {client.Connection.State})");
        }

        ulong stream = client.Request(target);
        client.Flush();                                             // Finished and the request, coalesced
        return stream;
    }

    /// <summary>A request that comes in the datagram finishing the client's handshake - its Finished and the request
    /// coalesced, so the server's one call reports CONNECTED, then the request's STREAM - is answered.</summary>
    [Fact]
    public void TakesARequestThatComesWithTheClientsFinished()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        ulong stream = RequestWithFinished(client, "/with-finished");
        client.Pump(() => client.Answered(stream), what: "the answer");
        Assert.Equal("/with-finished", Encoding.ASCII.GetString(client.Answer(stream).Body));
    }

    /// <summary>More requests in one datagram than one call reports (QD_EVENTS, 64: 80 requests written before the client
    /// sends, packed into its first datagram) - the core keeps the rest waiting (httpasm_quic_deadline answers 0) and the
    /// driver expires it at once for them - are all answered.</summary>
    [Fact]
    public void TakesMoreRequestsThanOneCallReports()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        ulong[] streams = [.. Enumerable.Range(0, 80).Select(i => client.Request($"/r{i}"))];
        client.Pump(() => streams.All(client.Answered), timeoutMs: 10000, what: "80 answers");
        for (int i = 0; i < streams.Length; i++)
        {
            Assert.Equal($"/r{i}", Encoding.ASCII.GetString(client.Answer(streams[i]).Body));
        }
    }

    /// <summary>
    /// Datagrams for no connection get what their kind calls for, on a server of three workers (one connection live, the
    /// cap at 1: its worker's ID table 16 slots, so lookups meet its IDs): Handshake packets - IDs of 9 octets (no
    /// worker's: the steering reads 8) and of none - are dropped; a version the server does not accept with a 21-octet ID
    /// (the invariants allow 255; no table holds one) gets a Version Negotiation echoing it; short headers with random IDs
    /// get a stateless reset when the ID names one of the three workers, and none when the steering names no worker by it
    /// (an index past the group) - 60 random IDs land on both kinds, sent in UDP_SEGMENT trains so that most reach a worker
    /// their IDs do not name, which hands them to the one they do: a datagram handed over is answered there as that
    /// worker's own, never handed on again.
    /// (M4 step 12a) The Handshake packets are ignored (RFC 9000 5.2.2-6#2) and nothing else of no kind answered goes
    /// on (5.2.2-7); the version decides the Version Negotiation, never the ID's length (17.2.1-8); the resets answer
    /// packets of connections the server no longer holds (9.3.2-3#2, 10.2-7#2's MAY, taken).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.2.2-6#2", "RFC9000-5.2.2-7", "RFC9000-17.2.1-8", "RFC9000-9.3.2-3#2", "RFC9000-10.2-7#2")]
    public void DropsOrAnswersDatagramsForNoConnection()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "live"), workers: 3, edit: quic.Options(connections: 1));
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal("live", Encoding.ASCII.GetString(client.Get("/").Body));
        using var raw = new RawUdp(server.Port);
        for (int i = 0; i < 100; i++)
        {
            raw.Send(LongHeader(0xE0, QuicApi.V1, RandomBytes(9), 1200));
        }

        raw.Send(LongHeader(0xE0, QuicApi.V1, [], 1200));
        Assert.Empty(raw.Receive(300));

        byte[] longId = RandomBytes(21);
        raw.Send(UnknownVersion(longId, [7], 1200));
        byte[] vn = Assert.Single(raw.Receive());
        Assert.Equal(0u, (uint)(vn[1] << 24 | vn[2] << 16 | vn[3] << 8 | vn[4]));
        Assert.Equal(1, vn[5]);                                     // its Destination ID: the datagram's Source ID
        Assert.Equal(21, vn[7]);                                    // its Source ID: the datagram's 21-octet Destination ID
        Assert.Equal(longId, vn[8..29]);

        // (sent as UDP_SEGMENT trains of 10: each train reaches the worker its first ID names, which hands the others over
        // to the workers theirs name - and those, finding no connection either, answer them as their own: never handed on)
        for (int t = 0; t < 6; t++)
        {
            List<byte[]> train = [.. Enumerable.Range(0, 10).Select(_ => (byte[])[0x41, .. RandomBytes(8), .. RandomBytes(60)])];
            Assert.True(GsoTrain.Send(raw.Socket, raw.Server, train) > 0);
        }

        int resets = raw.Receive().Count;
        Assert.InRange(resets, 1, 59);
        Assert.Equal("live", Encoding.ASCII.GetString(client.Get("/still").Body));
    }

    /// <summary>A client speaking QUIC version 2 (RFC 9369) is served by a server that accepts versions 1 and 2, in version
    /// 2 - its Initial's version, the second the server lists.</summary>
    [Fact]
    public unsafe void ServesAVersion2Client()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(configure: c =>
        {
            c->Versions[0] = QuicApi.V1;
            c->Versions[1] = QuicApi.V2;
        });
        using var server = new TestServer(x => x.Respond(200, "over v2"), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port, configure: c =>
        {
            c->Versions[0] = QuicApi.V2;
            c->Version = QuicApi.V2;
        });
        Assert.True(client.Connect());
        Assert.Equal(QuicApi.V2, VersionOf(client.Received[0]));
        Assert.Equal("over v2", Encoding.ASCII.GetString(client.Get("/").Body));
    }

    /// <summary>A client whose first Initial is version 2, offering version 1 too, reaches a server that accepts version 1
    /// alone: the server answers with a Version Negotiation listing version 1 (RFC 9000 6.1) - one for each datagram of
    /// the client's first flight, which its ClientHello may fill two of -, and the client connects in version 1 and is
    /// served.
    /// (M4 step 12a) One Version Negotiation a datagram, never more (RFC 9000 17.2.1-12).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2.1-12")]
    public unsafe void NegotiatesAVersion2ClientDownToVersion1()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "over v1"), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port, configure: c =>
        {
            c->Versions[0] = QuicApi.V2;
            c->Versions[1] = QuicApi.V1;
            c->Version = QuicApi.V2;
        });
        Assert.True(client.Connect());
        Assert.Equal(0u, VersionOf(client.Received[0]));           // the Version Negotiation first
        Assert.Equal(QuicApi.V1, VersionOf(client.Received.First(d => VersionOf(d) != 0)));   // (one VN per v2 Initial)
        Assert.Equal("over v1", Encoding.ASCII.GetString(client.Get("/").Body));
    }

    /// <summary>A long header's version (octets 1-4, big-endian).</summary>
    /// <param name="datagram">A datagram whose first packet has a long header.</param>
    /// <returns>The version.</returns>
    private static uint VersionOf(byte[] datagram) =>
        (uint)(datagram[1] << 24 | datagram[2] << 16 | datagram[3] << 8 | datagram[4]);

    /// <summary>A QUIC configuration's random source that fails while <see cref="randomFails"/> is set and draws from the
    /// library's otherwise. Thread-safe as the library's is: every worker draws through it.</summary>
    /// <param name="context">The configuration's random_context.</param>
    /// <param name="octets">Where the draw goes.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0, or -1 (failed).</returns>
    [System.Runtime.InteropServices.UnmanagedCallersOnly]
    private static unsafe int ScriptedRandom(void* context, byte* octets, nuint length) =>
        randomFails ? -1 : libraryRandom(context, octets, length);

    /// <summary>
    /// A start whose QUIC side cannot begin fails with -EINVAL and leaves nothing running: the random source failing the
    /// steering's multiplier (two workers draw one), and a configuration edited after create so that a worker's copy is
    /// refused (version 3). Each is the start's to report (httpasm_server_start's -EINVAL); with both put right the next
    /// start serves QUIC.
    /// </summary>
    [Fact]
    public unsafe void RefusesAStartWhoseQuicSideCannotBegin()
    {
        Platform.RequireLinuxX64();
        nint library = System.Runtime.InteropServices.NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);
        libraryRandom = (delegate* unmanaged<void*, byte*, nuint, int>)System.Runtime.InteropServices.NativeLibrary.GetExport(
            library, "httpasm_tls_random");
        randomFails = false;
        using var quic = new QuicServerConfig(configure: c => c->Random = &ScriptedRandom);
        using var server = new TestServer(x => x.Respond(200, "begun"), workers: 2, edit: quic.Options());
        server.Stop();
        try
        {
            randomFails = true;
            Assert.Equal(Einval, server.Start());
        }
        finally
        {
            randomFails = false;
        }

        quic.Config->Versions[0] = 3;
        Assert.Equal(Einval, server.Start());
        quic.Config->Versions[0] = QuicApi.V1;
        Assert.Equal(0, server.Start());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, Native.ServerPort(server.Pointer));
        Assert.True(client.Connect());
        Assert.Equal("begun", Encoding.ASCII.GetString(client.Get("/").Body));
    }

    /// <summary>A client whose ALPN names no protocol the server offers is closed with TLS's no_application_protocol
    /// (CRYPTO_ERROR 0x178, RFC 9001 8.1): the TLS layer lets the handshake complete with no protocol agreed, and the
    /// driver, finding none to run at CONNECTED, closes it at once; the server serves the next client.
    /// (M4 step 12a) RFC 9000 7-8: a protocol is negotiated explicitly, or the connection ends.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7-8")]
    public void RefusesAClientWithNoCommonProtocol()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "hq"), workers: 1, edit: quic.Options());
        using (var none = new QuicWorld(Protocols.List(["nope"])))
        using (var client = new QuicUdpClient(none, server.Port))
        {
            client.Pump(() => client.Closed is not null, what: "the refusal");
            Assert.Equal(NoApplicationProtocol, client.Closed!.A);
        }

        using var world = HqWorld();
        using var hq = new QuicUdpClient(world, server.Port);
        Assert.True(hq.Connect());
        Assert.Equal("hq", Encoding.ASCII.GetString(hq.Get("/").Body));
    }

    /// <summary>
    /// A client that moves to a new port twice (connection migration, RFC 9000 9.2) is followed: each move takes a new ID
    /// of the server's and retires the one the path it left used, and the server - its ID table taking each retired ID out
    /// (RETIRED_ID: qd_remove, and the connection's own list: qd_forget, the second one found past another) and the
    /// replacements in (NEW_ID) - answers on the new path each time.
    /// </summary>
    [Fact]
    public unsafe void FollowsAClientThatMovesTwice()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        // IDs to spare both ways: the client issues its own (the harness's clients keep one by default, and a server without
        // an unused ID of the client's sends nothing on a new path: RFC 9000 9.3-2), and holds four of the server's (its
        // active_connection_id_limit), so the second move retires an ID that is not the first the server listed
        using var client = new QuicUdpClient(world, server.Port, configure: c =>
        {
            c->Ids = 4;
            c->Params.ActiveConnectionIdLimit = 4;
            c->Params.Present |= 1UL << 0x0e;                       // (active_connection_id_limit's present bit)
        });
        Assert.True(client.Connect());
        Assert.Equal("/before", Encoding.ASCII.GetString(client.Get("/before").Body));
        using var raw = new RawUdp(server.Port);
        for (int move = 1; move <= 2; move++)
        {
            byte[] left = client.LastDatagram![1..9];               // the server's ID the path left used
            client.Move();
            Assert.Equal($"/after{move}", Encoding.ASCII.GetString(client.Get($"/after{move}").Body));
            client.Run(100);                                        // the retirement reaches the server
            // the retired ID routes nothing now: a short header to it is answered as one for no connection
            raw.Send([0x41, .. left, .. RandomBytes(60)]);
            Assert.Single(raw.Receive(300));
        }

        Assert.Equal("/settled", Encoding.ASCII.GetString(client.Get("/settled").Body));
    }

    /// <summary>The client's original Destination ID routes to its connection until the handshake completes (its Initials
    /// may come again with it), and nothing after: a short header to it is then answered as one for no connection - a
    /// stateless reset.</summary>
    [Fact]
    public void ForgetsTheClientsOriginalIdOnceConnected()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/").Body));
        byte[] first = client.FirstDatagram!;
        byte[] original = first[6..(6 + first[5])];
        using var raw = new RawUdp(server.Port);
        raw.Send([0x41, .. original, .. RandomBytes(60)]);
        Assert.Single(raw.Receive(300));
        Assert.Equal("ok", Encoding.ASCII.GetString(client.Get("/still").Body));
    }

    /// <summary>
    /// A stop closes at once a connection whose answers are all sent and acknowledged even though the client never ended
    /// its side of a request stream (a request line answered before its stream's FIN: hq.asm answers at the line's end) -
    /// that stream holds no exchange in progress. Its client resetting the other such stream after the answer finds the
    /// server's side ended already: nothing more is sent on it.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task ClosesAConnectionWhoseAnswersAreDoneWhenStopping()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        long open = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)open, "GET /left-open\r\n"u8.ToArray()));      // no FIN
        long reset = client.Connection.OpenStream();
        Assert.Equal(0, client.Connection.Write((ulong)reset, "GET /then-reset\r\n"u8.ToArray()));    // no FIN
        client.Pump(() => client.Answered((ulong)open) && client.Answered((ulong)reset), what: "both answers");
        Assert.Equal("/left-open", Encoding.ASCII.GetString(client.Answer((ulong)open).Body));
        client.Run(150);                                            // the client's acknowledgments reach the server
        Assert.Equal(0, client.Connection.ResetStream((ulong)reset, HqCancelled));
        client.Run(150);
        var clock = Stopwatch.StartNew();
        Task stop = server.StopInBackground(ct);
        client.Pump(() => client.Closed is not null, what: "the stop's close");
        await stop.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.True(clock.ElapsedMilliseconds < 3000, $"the stop took {clock.ElapsedMilliseconds} ms");
        Assert.Equal(0UL, client.Closed!.A);
    }

    /// <summary>A client whose first Initial the server's TLS refuses outright - no cipher suite in common: the server's
    /// AES-256-GCM alone, the client's AES-128-GCM alone, its ClientHello whole in that Initial - is answered with a close
    /// (TLS's handshake_failure, CRYPTO_ERROR 0x128): its connection starts already closing (httpasm_quic_accept's -2),
    /// the close goes out with the send pass and the connection ends at once - no handshake counted, no closing period
    /// kept - so on a worker whose cap is one the next client, whose suites meet the server's, is served at once: within
    /// 600 ms, where a connection kept for its closing period (about 3 s, its RTT never measured) would drop that
    /// client's Initials until it ended. (A refusal that comes after accept - a ClientHello in two datagrams, as a hybrid
    /// key share makes it - closes a connection already started, which keeps its closing period, RFC 9000 10.2.)</summary>
    [Fact]
    public unsafe void RefusesAClientWithNoCommonSuite()
    {

        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(tlsSettings: c =>
        {
            c->Suites[0] = 0x1302;                                  // TLS_AES_256_GCM_SHA384
            c->SuiteCount = 1;
        });
        using var server = new TestServer(x => x.Respond(200, "served"), workers: 1, edit: quic.Options(connections: 1));
        using var world = HqWorld();
        using (var client = new QuicUdpClient(world, server.Port, tlsSettings: c =>
        {
            c->Suites[0] = 0x1301;                                  // TLS_AES_128_GCM_SHA256
            c->SuiteCount = 1;
            c->Groups[0] = 0x001d;                                  // x25519 alone: the ClientHello whole in one
            c->GroupCount = 1;                                      // Initial (a hybrid share's takes two, and the
            c->ShareCount = 1;                                      // refusal would come after accept)
        }))
        {
            client.Pump(() => client.Closed is not null, what: "the refusal");
            Assert.Equal(0x100UL + 40, client.Closed!.A);           // CRYPTO_ERROR(handshake_failure)
        }

        using var next = new QuicUdpClient(world, server.Port);
        Assert.True(next.Connect(timeoutMs: 600), "the refused connection still held the cap's one slot");
        Assert.Equal("served", Encoding.ASCII.GetString(next.Get("/").Body));
    }

    /// <summary>
    /// Connections one after another on a worker whose cap is 1 are all served: each connection's five IDs (its
    /// handshake ID, the three it issues to a client that holds four, the client's original one) go in and out of the worker's table as it starts,
    /// completes and ends, and its place is free behind it. (What a removal does to the IDs beside it, and the table's sizes: <see cref="QuicRoutesTests"/>, and tests/fuzz/quic_table.c against a model. Until 2027-01-01
    /// this worker's table had 16 slots, in which IDs met each other, and the test stood for both.)
    /// </summary>
    /// <remarks>
    /// The connection before holds the cap's one slot until its draining ends (three PTOs, RFC 9000 10.2), and since M4
    /// step 12a a client that comes sooner is refused at once - CONNECTION_REFUSED in an Initial (RFC 9000 5.2.2-5) - where
    /// it once sent its Initial again into silence until the slot freed. The pause after each connection outlasts a usual
    /// drain, not every one (measured 2026-12-17 on WSL, every early client refused so): 80 to 135 ms in Release as a
    /// rule, and 196, 274 and 505 ms in 3 of 66 - one RTT sample the test's own thread delayed (a scheduling or GC stall)
    /// raises the server's PTO; and a process's first drain is its longest (its first handshake the slowest: 167 to 176 ms
    /// in the Coverage build against 80 to 132 after it), so this test alone failed at connection 1 in two Release runs of
    /// three, and CI 49999309547's Coverage build refused connection 8. So a refused client is followed by another every
    /// 100 ms, as <see cref="RefusesFirstDatagramsPastTheConnectionCap"/>'s are, for up to 10 s: a refusal is answered
    /// statelessly and touches no ID of the table, and any other end - or a place never freed - still fails the
    /// connection.
    /// </remarks>
    /// <exception cref="Xunit.Sdk.XunitException">A connection ended other than by the cap's refusal, stayed refused for
    /// 100 tries, or was answered with another target.</exception>
    /// <exception cref="TimeoutException">A handshake neither completed nor ended within 10 s.</exception>
    [Fact]
    public unsafe void ServesConnectionsOneAfterAnotherUnderACapOfOne()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: quic.Options(connections: 1));
        using var world = HqWorld();
        for (int i = 0; i < 20; i++)
        {
            for (int attempt = 0; ; attempt++)
            {
                using (var client = new QuicUdpClient(world, server.Port, configure: c =>
                {
                    c->Params.ActiveConnectionIdLimit = 4;
                    c->Params.Present |= 1UL << 0x0e;               // (active_connection_id_limit's present bit)
                }))
                {
                    if (client.Connect(timeoutMs: 10000))
                    {
                        Assert.Equal($"/c{i}", Encoding.ASCII.GetString(client.Get($"/c{i}").Body));
                        client.Close();
                        break;
                    }

                    // Not connected: Connect returns only once the handshake completed or the connection ended, so it
                    // ended - acceptable only as the cap's refusal while the connection before still drains.
                    Assert.True(client.Closed!.A == 0x02 && attempt < 100,
                        $"connection {i}, attempt {attempt}: ended with 0x{client.Closed.A:x}");
                }

                Pause.AtLeast(100);                                 // the drain's rest, before the next client tries
            }

            Pause.AtLeast(200);                                     // a usual drain over: the cap free for the next
        }
    }

    /// <summary>A server listening on every IPv4 address answers each client from the address the client sent to (its
    /// datagrams' IP_PKTINFO source, the local address their PKTINFO cmsg named): a client of 127.0.0.1 that addresses
    /// 127.0.0.2 is answered from 127.0.0.2 - from 127.0.0.1, which the kernel's route would choose, the client would drop
    /// every datagram (RFC 9000 9-6: an address it never sent to) and never connect.</summary>
    [Fact]
    public unsafe void AnswersFromTheAddressTheClientUsed()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        TestServer.OptionsEdit quicEdit = quic.Options();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: (ref ServerOptions o) =>
        {
            quicEdit(ref o);
            o.Flags |= ServerIo.Ipv4;
            o.Address4 = 0;                                         // 0.0.0.0: every IPv4 address
        });
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port, at: IPAddress.Parse("127.0.0.2"));
        Assert.True(client.Connect());
        Assert.Equal("/via-127.0.0.2", Encoding.ASCII.GetString(client.Get("/via-127.0.0.2").Body));
    }

    /// <summary>A server listening on IPv6 alone (the flag, ::1) serves QUIC there: each worker opens its IPv6 UDP socket
    /// only, and the steering program is attached to IPv6's group alone (two workers).</summary>
    [Fact]
    public unsafe void ServesQuicOnIpv6Alone()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        TestServer.OptionsEdit quicEdit = quic.Options();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 2, edit: (ref ServerOptions o) =>
        {
            quicEdit(ref o);
            o.Flags |= ServerIo.Ipv6;
            o.Address6[15] = 1;                                      // ::1
        });
        using var world = HqWorld();
        using var six = new QuicUdpClient(world, server.Port, ipv6: true);
        Assert.True(six.Connect());
        Assert.Equal("/six-alone", Encoding.ASCII.GetString(six.Get("/six-alone").Body));
    }

    /// <summary>
    /// Requests that come over both families while the worker is busy (a TCP handler asleep) are taken in its next turn and
    /// answered together: one send pass, its messages of IPv4 and of IPv6 sent as two runs of the one area (a sendmmsg per
    /// family's run, each on its family's socket).
    /// </summary>
    [Fact]
    public unsafe void AnswersBothFamiliesInOneTurn()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        TestServer.OptionsEdit quicEdit = quic.Options();
        using var entered = new ManualResetEventSlim();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/block")
            {
                entered.Set();
                Thread.Sleep(300);                                  // the worker busy: datagrams queue meanwhile
            }

            x.Respond(200, x.Target);
        }, workers: 1, edit: (ref ServerOptions o) =>
        {
            quicEdit(ref o);
            o.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
            o.Address6[15] = 1;                                      // ::1
        });
        using var world = HqWorld();
        // (each client's long max_ack_delay: a datagram of the send pass's lost - one of the wrong family sent on the
        // other's socket - would come again only seconds later, past the pumps' three)
        using var four = new QuicUdpClient(world, server.Port, configure: LongAckDelay);
        Assert.True(four.Connect());
        using var six = new QuicUdpClient(world, server.Port, ipv6: true, configure: LongAckDelay);
        Assert.True(six.Connect());
        using var tcp = new RawConnection(server.Port);
        tcp.Send("GET /block HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.True(entered.Wait(5000, TestContext.Current.CancellationToken), "the TCP handler did not start");
        ulong s4 = four.Request("/four");
        four.Flush();
        ulong s6 = six.Request("/six");
        six.Flush();
        Assert.Equal("/block", tcp.ReadResponse().Text);
        four.Pump(() => four.Answered(s4), timeoutMs: 3000, what: "the IPv4 answer");
        six.Pump(() => six.Answered(s6), timeoutMs: 3000, what: "the IPv6 answer");
        Assert.Equal("/four", Encoding.ASCII.GetString(four.Answer(s4).Body));
        Assert.Equal("/six", Encoding.ASCII.GetString(six.Answer(s6).Body));
    }

    /// <summary>A handler that defers its exchange and has another thread answer it before the handler returns - the
    /// answer posted while the handler still runs, the exchange posted already when it returns - gets that answer through:
    /// the stream is owed an answer on its way, not one its handler left unanswered (which hq.asm resets with 500).</summary>
    [Fact]
    public void AnswersAnExchangePostedBeforeItsHandlerReturns()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x =>
        {
            x.Defer();
            var answering = new Thread(() => x.Respond(200, "posted first"));
            answering.Start();
            answering.Join();                                       // answered before this handler returns
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        (byte[] body, bool fin, ulong? reset) = client.Get("/posted");
        Assert.Null(reset);
        Assert.True(fin);
        Assert.Equal("posted first", Encoding.ASCII.GetString(body));
        Assert.Equal("posted first", Encoding.ASCII.GetString(client.Get("/again").Body));
    }

    /// <summary>Requests ring delivery published, still in the ring when their connection ends (the client closed before
    /// any taker ran), keep the connection as a zombie until their answers come: a stop begun meanwhile waits for them,
    /// within its grace, and each answer the taker then gives is dropped, the last freeing the zombie and letting the
    /// stop end. Were the ring's requests not counted as owed (mutation testing's Q20 of step 6b), the connection would
    /// be freed at its end, the stop would return at once and the answers would reach freed memory. Run again under
    /// glibc's checked allocator (run_heap, the Heap trait), where a double free or a use after free of the zombie
    /// aborts.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]
    public async Task HoldsARingConnectionThatEndsBeforeItsAnswers()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig();
        using var server = DeliveryServer.Ringed(16, edit: quic.Options());
        using var world = HqWorld();
        using (var client = new QuicUdpClient(world, server.Port))
        {
            Assert.True(client.Connect());
            for (int i = 0; i < 3; i++)
            {
                client.Request($"/ringed{i}");
            }

            client.Run(200);                                        // published into the ring; no taker yet
            client.Close();
        }

        Pause.AtLeast(300);                                         // the server's draining ends the connection: a zombie
        Task stop = server.StopInBackground(ct);
        await Task.WhenAny(stop, Task.Delay(400, ct));
        Assert.False(stop.IsCompleted, "the stop returned with three answers owed");
        Thread taker = server.StartTaker(x => x.Respond(200, "after its end"));
        await stop.WaitAsync(TimeSpan.FromSeconds(4), ct);          // the answers dropped, the zombie freed: well
                                                                    // within the stop's 5 s grace
        Assert.True(taker.Join(5000));                              // the ring stopped and empty: -ECANCELED
    }

    /// <summary>A connection whose client went silent is ended at the server's idle timeout (500 ms here) by the worker's
    /// own timer - no datagram wakes the worker meanwhile -, so a worker at its cap of one takes the Initial the next
    /// client sends after it: the newcomer's first is dropped at the cap, its probe timeout sends it again about a second
    /// later, and it connects well within two and a half seconds.</summary>
    [Fact]
    public unsafe void FreesAnIdleConnectionAtItsIdleTimeout()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(configure: c =>
        {
            c->Params.MaxIdleTimeout = 500;
            c->Params.Present |= 1UL << 0x01;                       // (max_idle_timeout's present bit: its ID)
        });
        using var server = new TestServer(x => x.Respond(200, "served"), workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var silent = new QuicUdpClient(world, server.Port);
        Assert.True(silent.Connect());
        Assert.Equal("served", Encoding.ASCII.GetString(silent.Get("/").Body));
        using var next = new QuicUdpClient(world, server.Port);    // the silent one is never pumped again
        Assert.True(next.Connect(timeoutMs: 2500), "the silent connection was not ended at its idle timeout");
        Assert.Equal("served", Encoding.ASCII.GetString(next.Get("/").Body));
    }

    /// <summary>
    /// A socket drained of a full batch - its 32 messages taken, the next receive finding none (EAGAIN) - is read on as
    /// before: a drain is no failure, and the UDP sockets do not rest (ha_udp_rest is for a receive failing past EAGAIN).
    /// The worker busy in a TCP handler while exactly 32 datagrams queue (Handshake packets of no connection, dropped, their
    /// sizes rising octet by octet so that GRO joins none; the QUIC client quiet since a pump after its handshake, so none
    /// of its own joins them), a request 10 ms after the worker is free is answered within 80 ms of that: a rest would last
    /// 100 (mutation testing's U5 of step 6b).
    /// </summary>
    /// <remarks>The best of five times: a busy machine takes its time over any of them, a rest would hold every one. (Until
    /// 2026-12-27 it had to be the first, within 50 ms.)</remarks>
    [Fact]
    public void DoesNotRestWhenASocketDrains()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig();
        using var entered = new ManualResetEventSlim();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/block")
            {
                entered.Set();
                Thread.Sleep(300);                                  // the worker busy: the datagrams queue meanwhile
            }

            x.Respond(200, x.Target);
        }, workers: 1, edit: quic.Options());
        using var world = HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        using var raw = new RawUdp(server.Port);
        using var tcp = new RawConnection(server.Port);
        long best = long.MaxValue;
        for (int left = 5; left > 0 && best >= 80; left--)
        {
            client.Run(100);                                        // its acknowledgments sent: quiet until pumped again
            entered.Reset();
            tcp.Send("GET /block HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.True(entered.Wait(5000, TestContext.Current.CancellationToken), "the TCP handler did not start");
            for (int i = 0; i < 32; i++)
            {
                raw.Send(LongHeader(0xE0, QuicApi.V1, RandomBytes(8), 1200 + i));
            }

            Assert.Equal("/block", tcp.ReadResponse().Text);
            var clock = Stopwatch.StartNew();                       // (the worker is free, and drains the socket now)
            Pause.AtLeast(10);
            Assert.Equal("/prompt", Encoding.ASCII.GetString(client.Get("/prompt").Body));
            best = Math.Min(best, clock.ElapsedMilliseconds);
        }

        Assert.True(best < 80, $"answered {best} ms after the worker was free, the best of five times");
    }

    /// <summary>
    /// An idle worker sleeps until its earliest timer, whichever side's: a connection over QUIC whose next timer is its
    /// idle timeout (1.5 s, the server's), one over TCP whose next is its own (2 s), and in the 450 ms before the first
    /// comes due the worker blocks no more than a few times. Each wait's timeout changes units on its way to the kernel -
    /// the TCP side's milliseconds into microseconds, the wait's microseconds into epoll_pwait2's timespec or io_uring's
    /// nanoseconds - and a conversion a thousand times short (mutation testing's V3, V7 and G2 of step 6b) wakes the worker
    /// hundreds of times in that window, each wake finding nothing due and waiting again: the same outcome, at a cost no
    /// other test sees. Counted as the worker's voluntary context switches (each wait that blocks is one), the worker
    /// found as the thread the server's start made while this test's thread carried a name of its own (a clone inherits
    /// its creator's comm).
    /// </summary>
    /// <remarks>The window's place: from 650 ms after the client's last packet (its PING, which acknowledges the answer
    /// at once, so the server has nothing in flight and no probe timer), for 450 ms - the QUIC timer then 850 to 400 ms
    /// away, below the second where epoll_pwait2's timespec holds it in nanoseconds alone, the TCP one about half a second
    /// further.</remarks>
    [Fact]
    public unsafe void SleepsUntilItsEarliestTimer()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(configure: c =>
        {
            c->Params.MaxIdleTimeout = 1500;
            c->Params.Present |= 1UL << 0x01;                       // (max_idle_timeout's present bit: its ID)
        });
        int self = Native.Gettid();
        string comm = $"/proc/self/task/{self}/comm";
        string name = File.ReadAllText(comm).TrimEnd('\n');
        TestServer server;
        File.WriteAllText(comm, WakeName);                          // the server's workers inherit it at their clone
        try
        {
            server = new TestServer(x => x.Respond(200, "awake"), workers: 1, idleMs: 2000, edit: quic.Options());
        }
        finally
        {
            File.WriteAllText(comm, name);                          // this thread's own name back, whatever the start did
        }

        using (server)
        {
            int[] workers = [.. Directory.GetDirectories("/proc/self/task")
                .Select(d => int.Parse(Path.GetFileName(d), System.Globalization.CultureInfo.InvariantCulture))
                .Where(t => t != self && ThreadName(t) == WakeName)];
            Assert.NotEmpty(workers);
            using var world = HqWorld();
            using var client = new QuicUdpClient(world, server.Port);
            Assert.True(client.Connect());
            using var tcp = new RawConnection(server.Port);
            tcp.Send("GET /tcp HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("awake", tcp.ReadResponse().Text);         // the TCP connection idle from here: 2 s to its end
            Assert.Equal("awake", Encoding.ASCII.GetString(client.Get("/quic").Body));
            Assert.Equal(0, client.Connection.Ping());
            client.Flush();
            var clock = Stopwatch.StartNew();
            client.Run(100);                                        // the server's acknowledgment of the PING taken
            Pause.AtLeast(Math.Max(0, 650 - (int)clock.ElapsedMilliseconds));
            long before = VoluntarySwitches(workers);
            Pause.AtLeast(450);
            long woke = VoluntarySwitches(workers) - before;
            Assert.True(woke < 20, $"the worker blocked {woke} times in 450 ms with no timer due");
        }
    }

    /// <summary>The name <see cref="SleepsUntilItsEarliestTimer"/> gives its thread while the server starts (a comm holds
    /// 15 octets).</summary>
    private const string WakeName = "hqwake";

    /// <summary>A thread's name (its comm), or null when the thread ended meanwhile.</summary>
    /// <param name="tid">The thread, by its /proc/self/task entry.</param>
    /// <returns>The name, or null.</returns>
    private static string? ThreadName(int tid)
    {
        try
        {
            return File.ReadAllText($"/proc/self/task/{tid}/comm").TrimEnd('\n');
        }
        catch (IOException)
        {
            return null;                                            // ended between the listing and the read
        }
    }

    /// <summary>The voluntary context switches of some threads, summed: each time one blocked (a wait that slept).</summary>
    /// <param name="tids">The threads, by their /proc/self/task entries.</param>
    /// <returns>The sum.</returns>
    /// <exception cref="IOException">A thread ended (its status gone) - a worker of a running server never does.</exception>
    /// <exception cref="InvalidOperationException">A status without the line (a kernel without it).</exception>
    private static long VoluntarySwitches(int[] tids)
    {
        long sum = 0;
        foreach (int tid in tids)
        {
            string line = File.ReadLines($"/proc/self/task/{tid}/status").FirstOrDefault(l => l.StartsWith("voluntary_ctxt_switches:", StringComparison.Ordinal))
                ?? throw new InvalidOperationException($"thread {tid}: no voluntary_ctxt_switches in its status");
            sum += long.Parse(line.AsSpan("voluntary_ctxt_switches:".Length).Trim(), System.Globalization.CultureInfo.InvariantCulture);
        }

        return sum;
    }

    /// <summary>Random octets.</summary>
    /// <param name="count">How many.</param>
    /// <returns>The octets.</returns>
    private static byte[] RandomBytes(int count)
    {
        byte[] b = new byte[count];
        Random.Shared.NextBytes(b);
        return b;
    }
}

/// <summary>
/// (M4 step 6b) What the QUIC server leaves of the C library's heap, counted across a scenario at the library's own calls
/// (<see cref="OwnHeap"/>). These tests run alone (<see cref="SerialCollection"/>): every other test's servers would be in
/// the count, and their passing allocations - 43 MiB beside one of these tests in a full run of 2026-12-08, the coverage
/// gate's - drown what a scenario leaves.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class QuicServerHeapTests
{
    /// <summary>
    /// Every zombie connection a stop leaves - 64 here, each owing one answer its client will never read - is freed with
    /// its answer when the server is destroyed (drain_queues: hq.asm's drop), whatever the TCP side's way with its own:
    /// the library holds what it held before the server was made, within less than one of them. A QUIC answer taken the
    /// TCP side's way at destroy (mutation testing's V14 of step 6b: the completion's kind not looked at) would leave
    /// every zombie - its connection's memory, about 260 KiB each, 17 MiB in all - or crash on the HTTP/2 stream it is
    /// not.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task FreesEveryZombieAtDestroy()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        const int Zombies = 64;
        using var heap = new OwnHeap();
        using var quic = new QuicServerConfig();
        using var world = QuicServerTests.HqWorld();
        var held = new ConcurrentQueue<Exchange>();
        long before = Settled(heap);
        var server = new TestServer(x =>
        {
            x.Defer();
            held.Enqueue(x);
        }, workers: 1, edit: quic.Options());
        try
        {
            for (int i = 0; i < Zombies; i++)
            {
                using var client = new QuicUdpClient(world, server.Port);
                Assert.True(client.Connect());
                client.Request($"/held{i}");
                client.Pump(() => held.Count == i + 1, what: $"deferral {i}");
                client.Close();
            }

            Pause.AtLeast(300);                                     // the server's draining ends them: zombies all
            await server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);
            foreach (Exchange x in held)
            {
                Assert.Equal(0, x.Respond(200, "to the queue"));     // queued: no worker runs
            }
        }
        finally
        {
            server.Dispose();                                       // drain_queues frees the answers, then the zombies
        }

        long after = Settled(heap);
        Assert.True(after < before + 200_000, $"the library held {after - before} octets more after the server than before it");
    }

    /// <summary>Each answer's copy (hq.asm keeps the body until the client acknowledges the stream's FIN) is freed once
    /// acknowledged: 100 answers of 256 KiB leave the library with less than one of them above what it held (copies never
    /// freed, mutation testing's Q12 of step 6b, leave 25 MiB).</summary>
    [Fact]
    public void FreesEveryAnswersCopy()
    {
        Platform.RequireLinuxX64();
        byte[] body = new byte[256 << 10];
        using var heap = new OwnHeap();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x => x.Respond(200, body), workers: 1, edit: quic.Options());
        using var world = QuicServerTests.HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        Assert.Equal(body.Length, client.Get("/warm", timeoutMs: 10000).Body.Length);
        client.Run(100);
        long before = Settled(heap);
        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(body.Length, client.Get($"/a{i}", timeoutMs: 10000).Body.Length);
        }

        client.Run(200);                                            // the last acknowledgments reach the server
        long after = Settled(heap);
        Assert.True(after < before + 200_000, $"the library's memory grew by {after - before} octets");
    }

    /// <summary>The library's memory at its lowest over ten samples 30 ms apart: what a worker is about to free is in one
    /// sample and not in a later one, what a server keeps for good stays in every sample.</summary>
    /// <param name="heap">The count.</param>
    /// <returns>The octets (<see cref="OwnHeap.InUse"/>).</returns>
    private static long Settled(OwnHeap heap)
    {
        long least = long.MaxValue;
        for (int i = 0; i < 10; i++)
        {
            least = Math.Min(least, heap.InUse);
            Thread.Sleep(30);
        }

        return least;
    }
}
