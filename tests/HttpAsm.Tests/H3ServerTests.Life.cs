using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>(M4 step 7c) The engine across a connection's life: the stop's GOAWAY (RFC 9114 5.2) and close, answers that
/// outlive their connection (zombies) or their worker (the queues drained at destroy), answers after a connection error,
/// 0-RTT requests, and the edges of the streams' own bookkeeping.</summary>
public sealed partial class H3ServerTests
{
    /// <summary>A stop sends GOAWAY first, naming the first request stream not processed (RFC9114-5.2-6; the stream past
    /// the highest one served), and once the client acknowledged it - no exchange left - closes the connection with
    /// H3_NO_ERROR as the application's error (RFC9114-5.2-11#2); a connection that served nothing names stream 0
    /// (5.2-1). (M4 step 12a) The GOAWAY before the close is RFC 9114 5.3-2's MAY, taken.</summary>
    /// <param name="served">Whether a request was served before the stop.</param>
    /// <returns>A task.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9114-3.3-5")]
    [Requirement("RFC9114-5.2-1")]
    [Requirement("RFC9114-5.2-6")]
    [Requirement("RFC9114-5.2-11#1")]
    [Requirement("RFC9114-5.3-2")]
    [Requirement("RFC9114-5.2-11#2")]
    public async Task SendsGoawayThenClosesWhenStopping(bool served)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        if (served)
        {
            Assert.Equal("ok", client.Exchange(H3Client.Request("GET", "/")).Text);
        }

        client.AwaitSettings();
        Task stop = server.StopInBackground(ct);
        client.Quic.Pump(() => client.Closed is not null, what: "the server's close");
        await stop.WaitAsync(TimeSpan.FromSeconds(5), ct);
        H3Seen goaway = Assert.Single(client.ServerControl().Events, e => e.Event == H3.EventFrame && e.Type == H3.Goaway);
        Assert.Equal(served ? 4UL : 0UL, goaway.Value);
        Assert.Equal((ulong)H3Codes.NoError, client.Closed!.A);
        Assert.NotEqual(0u, client.Closed.Flags & QuicApi.EfApplication);
    }

    /// <summary>A stop lets an exchange in progress finish - its deferred answer written during the grace - and rejects
    /// every request at or past its GOAWAY with H3_REQUEST_REJECTED (RFC9114-5.2-2#1, #2: unprocessed, the client may
    /// retry it elsewhere); then it closes (H3_NO_ERROR).</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-5.2-2#1")]
    [Requirement("RFC9114-5.2-2#2")]
    [Requirement("RFC9114-5.2-5.1.3")]
    public async Task FinishesItsExchangeAndRejectsNewRequestsWhenStopping()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = H3Config();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref calls);
            x.Defer();
            deferred.SetResult(x);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong held = client.Send(H3Client.Request("GET", "/in-progress"));
        client.Quic.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
        client.AwaitSettings();                                     // the control stream came: the GOAWAY will follow on it
        Task stop = server.StopInBackground(ct);
        client.Quic.Pump(() => client.ServerControl().Events.Any(e => e.Type == H3.Goaway), what: "the GOAWAY");
        Assert.Equal(held + 4, client.ServerControl().Events.Single(e => e.Type == H3.Goaway).Value);
        // A request past the GOAWAY, its body still to come (its head without the FIN): refused both ways - our side reset
        // and its sending stopped, each with H3_REQUEST_REJECTED (RFC9114-4.1.1-3; a whole request's stop the core sends no
        // more, which is why this one's head comes alone: mutation testing's P6 of step 7c dropped the stop) - and
        // cancelled for the client's encoder, nothing of it decoded (RFC 9204 4.4.2: P7 dropped the cancellation).
        ulong late = client.NewStream();
        client.Write(late, client.Headers(late, H3Client.Request("POST", "/late")));
        H3Answer rejected = client.Await(late);
        Assert.Equal((ulong)H3Codes.RequestRejected, rejected.Reset);
        client.Quic.Pump(() => client.Answer(late).Stopped is not null, what: "the STOP_SENDING");
        Assert.Equal((ulong)H3Codes.RequestRejected, client.Answer(late).Stopped);
        AwaitCancellation(client, late);
        Assert.Null(client.Closed);                                 // kept open for its exchange
        Assert.Equal(0, (await deferred.Task).Respond(200, "finished during the stop"));
        client.Quic.Pump(() => client.Answered(held) && client.Closed is not null, what: "the answer, then the close");
        Assert.Equal("finished during the stop", client.Answer(held).Text);
        Assert.Equal((ulong)H3Codes.NoError, client.Closed!.A);
        await stop.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(1, calls);
    }

    /// <summary>QUIC opens streams in any order (RFC 9000 3.2: stream 8's first octets may come before stream 0's): the
    /// GOAWAY a stop sends names the stream past the highest request the server took, not past the last one to arrive -
    /// requests 0 and 4, arriving after 8, are below it and processed, and a client that read a lower identifier would
    /// retry request 8, which the server processed (RFC9114-5.2-6: the GOAWAY tells which requests may have been).</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-5.2-6")]
    public async Task NamesTheStreamPastTheHighestRequestInItsGoaway()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = H3Config();
        var held = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/eight")
            {
                x.Defer();                                          // the stop waits for it: the GOAWAY goes first
                held.SetResult(x);
            }
            else
            {
                x.Respond(200, x.Target);
            }
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        client.AwaitSettings();
        ulong zero = client.NewStream(), four = client.NewStream(), eight = client.NewStream();
        client.Write(eight, client.Headers(eight, H3Client.Request("GET", "/eight")), fin: true);
        client.Quic.Pump(() => held.Task.IsCompleted, what: "the request on stream 8, first to arrive");
        client.Write(zero, client.Headers(zero, H3Client.Request("GET", "/zero")), fin: true);
        client.Write(four, client.Headers(four, H3Client.Request("GET", "/four")), fin: true);
        Assert.Equal("/zero", client.Await(zero).Text);
        Assert.Equal("/four", client.Await(four).Text);
        Task stop = server.StopInBackground(ct);
        client.Quic.Pump(() => client.ServerControl().Events.Any(e => e.Type == H3.Goaway), what: "the GOAWAY");
        Assert.Equal(eight + 4, client.ServerControl().Events.Single(e => e.Type == H3.Goaway).Value);
        Assert.Equal(0, (await held.Task).Respond(200, "/eight"));
        client.Quic.Pump(() => client.Answered(eight) && client.Closed is not null, what: "the answer, then the close");
        Assert.Equal("/eight", client.Answer(eight).Text);
        await stop.WaitAsync(TimeSpan.FromSeconds(5), ct);
    }

    /// <summary>An exchange never answered is given up at the stop's grace end (5 s): the client hears the close
    /// (H3_NO_ERROR). Answered after the stop, the answer waits for a worker; the next start's worker takes it - its
    /// connection a zombie since the stop, freed now - and HTTP/3 serves on.</summary>
    /// <remarks>Run again under glibc's checked allocator (run_heap: the "Heap" trait).</remarks>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]
    public async Task GivesUpAnUnansweredExchangeAtTheGracesEnd()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = H3Config();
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
        }, workers: 1, edit: quic.Options());
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect());
            client.Send(H3Client.Request("GET", "/held"));
            client.Quic.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
            var clock = Stopwatch.StartNew();
            Task stop = server.StopInBackground(ct);
            client.Quic.Pump(() => client.Closed is not null, timeoutMs: 15000, what: "the close at the grace's end");
            await stop.WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.InRange(clock.ElapsedMilliseconds, 4500, 12000);
            Assert.Equal((ulong)H3Codes.NoError, client.Closed!.A);
        }

        Assert.Equal(0, (await deferred.Task).Respond(200, "late"));   // queued: no worker runs
        Assert.Equal(0, server.Start());
        using var next = new H3Client(server.Port);
        Assert.True(next.Connect());
        Assert.Equal("served", next.Exchange(H3Client.Request("GET", "/")).Text);
    }

    /// <summary>A connection the client closed while two answers were owed stays a zombie for them: the first answer is
    /// dropped (its stream detached at the connection's end) and keeps it for the second, which frees it.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]
    public async Task FreesAZombieConnectionWhenItsAnswersCome()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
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
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect());
            client.Send(H3Client.Request("GET", "/held1"));
            client.Send(H3Client.Request("GET", "/held2"));
            client.Quic.Pump(() => held.Count == 2, what: "both deferrals");
            client.Quic.Close();
        }

        Pause.AtLeast(300);                                         // the server's draining ends its connection
        Exchange[] owed = [.. held];
        Assert.Equal(0, await Task.Run(() => owed[0].Respond(200, "for nobody"), TestContext.Current.CancellationToken));
        Pause.AtLeast(50);
        Assert.Equal(0, await Task.Run(() => owed[1].Respond(200, "for nobody"), TestContext.Current.CancellationToken));
        using var next = new H3Client(server.Port);
        Assert.True(next.Connect());
        Assert.Equal("new", next.Exchange(H3Client.Request("GET", "/")).Text);
    }

    /// <summary>Answers that outlive the stop and are never taken by another start are freed with their zombie connection
    /// when the server is destroyed (drain_queues: h3.asm's drop) - two of one connection: the first leaves the zombie for
    /// the second, which frees it.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]
    public async Task FreesAnswersLeftAfterTheStopAtDestroy()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var quic = H3Config();
        var held = new ConcurrentQueue<Exchange>();
        var server = new TestServer(x =>
        {
            x.Defer();
            held.Enqueue(x);
        }, workers: 1, edit: quic.Options());
        try
        {
            using var client = new H3Client(server.Port);
            Assert.True(client.Connect());
            client.Send(H3Client.Request("GET", "/held1"));
            client.Send(H3Client.Request("GET", "/held2"));
            client.Quic.Pump(() => held.Count == 2, what: "both deferrals");
            client.Quic.Close();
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

    /// <summary>An answer owed when the connection failed (a connection error closing it, its closing period kept long by
    /// the client's max_ack_delay) finds the stream taking no write: it is dropped, the block freed.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task DropsAnAnswerAfterAConnectionError()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var deferred = new TaskCompletionSource<Exchange>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            x.Defer();
            deferred.SetResult(x);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: LongAckDelaySetter);
        Assert.True(client.Connect());
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => deferred.Task.IsCompleted, what: "the deferral");
        client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings()));   // a second control stream
        Assert.Equal((ulong)H3Codes.StreamCreationError, client.AwaitClose().A);
        Assert.Equal(0, await Task.Run(() => deferred.Task.Result.Respond(200, "too late"), TestContext.Current.CancellationToken));
        client.Quic.Run(100);
        Assert.Equal(0, client.Answer(stream).Code);
    }

    /// <summary>The answers that carry no content: 205 (only with no body: RFC9110-15.3.6-3) and 304 have no DATA, 304 no
    /// content-length; a deferred answer may be given once - a second is refused (-EINVAL).</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task AnswersWithoutContentAndOnce()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var later = new BlockingCollection<Exchange>();
        var codes = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            switch (x.Target)
            {
                case "/205":
                    codes.Enqueue(x.Respond(205));
                    break;
                case "/304":
                    codes.Enqueue(x.Respond(304));
                    break;
                default:
                    Assert.Equal(0, x.Defer());
                    later.Add(x);
                    break;
            }
        }, workers: 1, edit: quic.Options());
        Task answering = Task.Run(() =>
        {
            foreach (Exchange x in later.GetConsumingEnumerable())
            {
                codes.Enqueue(x.Respond(205));
                codes.Enqueue(x.Respond(200, "again"));
            }
        }, TestContext.Current.CancellationToken);
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect());
            H3Answer reset = client.Exchange(H3Client.Request("GET", "/205"));
            Assert.Equal(205, reset.Code);
            Assert.Equal([H3.Headers], reset.Frames);
            Assert.Equal("0", reset.Field("content-length"));
            H3Answer notModified = client.Exchange(H3Client.Request("GET", "/304"));
            Assert.Equal(304, notModified.Code);
            Assert.Null(notModified.Field("content-length"));
            H3Answer later205 = client.Exchange(H3Client.Request("GET", "/later"));
            Assert.Equal(205, later205.Code);
        }

        later.CompleteAdding();
        await answering;
        Assert.Equal([0, 0, 0, -22], codes.ToArray());
    }

    /// <summary>The client's three settings this side knows are each taken (RFC 9114 7.2.4.1, RFC 9204 5): the QPACK
    /// table and blocked streams for the server's encoder (which uses the static table alone: they bind nothing), the field
    /// section limit for its answers.</summary>
    [Fact]
    [Requirement("RFC9114-7.2.4-9")]
    [Requirement("RFC9114-7.2.4.1-3#2")]
    public void TakesEverySettingItKnows()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, "ok", ("x-pad", new string('p', 100))), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect((H3.QpackMaxTableCapacity, 1024), (H3.QpackBlockedStreams, 8), (H3.MaxFieldSectionSize, 4000),
            (H3.Grease(9), 1234)));
        Assert.Equal("ok", client.Exchange(H3Client.Request("GET", "/")).Text);
    }

    /// <summary>The peer's unidirectional streams leave the engine's list from anywhere in it: one whose type never
    /// completed ends (its FIN) behind a newer one, and one whose type never completed is reset - no error either way
    /// (RFC9114-6.2-10).</summary>
    [Fact]
    [Requirement("RFC9114-6.2-10")]
    public unsafe void ForgetsUnidirectionalStreamsBeforeTheirType()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config(c => c->Params.InitialMaxStreamsUni = 8);
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: c => c->Params.InitialMaxStreamsUni = 8);
        Assert.True(client.Connect());
        ulong older = client.OpenUni([0x40]);                       // a two-octet type's first octet
        client.Quic.Flush();
        client.Quic.Run(30);
        ulong newer = client.OpenUni([0x40]);
        client.Quic.Flush();
        client.Quic.Run(30);
        client.Write(older, [], fin: true);                         // freed from behind the newer one
        client.Quic.Flush();
        client.Quic.Run(30);
        Assert.Equal(0, client.Quic.Connection.ResetStream(newer, 0x21));
        client.Quic.Run(30);
        Assert.Null(client.Closed);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);
    }

    /// <summary>An instruction the QPACK streams refuse, cut so its error comes when its octets join those that waited - the
    /// encoder stream's tail (QPACK_ENCODER_STREAM_ERROR), the decoder stream's hold (QPACK_DECODER_STREAM_ERROR).</summary>
    /// <param name="type">Which of the client's QPACK streams.</param>
    /// <param name="code">The connection error.</param>
    [Theory]
    [InlineData(H3.EncoderStream, H3Codes.QpackEncoderStreamError)]
    [InlineData(H3.DecoderStream, H3Codes.QpackDecoderStreamError)]
    public void RefusesAnInstructionCompletedAcrossEvents(ulong type, int code)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        // A capacity of 5,000 (past the server's 4,096), or a Section Acknowledgment of stream 5,000 (nothing outstanding):
        // each 3 octets, its first alone in an event.
        byte[] instruction = type == H3.EncoderStream ? QpackWire.SetCapacity(5000) : QpackWire.Integer(5000, 7, 0x80);
        ulong stream = client.OpenUni(H3Wire.Join(H3Wire.Varint(type), instruction[..1]));
        client.Quic.Flush();
        client.Quic.Run(30);
        client.Write(stream, instruction[1..]);
        Assert.Equal((ulong)code, client.AwaitClose().A);
    }

    /// <summary>What is still the engine's when a connection fails is freed at its end: our decoder stream's writes not
    /// acknowledged yet (the client never read the server's datagrams before its error).</summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void FreesTheDecoderStreamsWritesAtTheEnd()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, dynamicTable: 4096);
        Assert.True(client.Connect());
        client.AwaitSettings();
        client.Encoder.Settings(4096, 16);                         // the client may reference what it just inserted
        ulong stream = client.Send(H3Client.Request("GET", "/", ("x-new", "inserted")));
        client.Quic.Flush();
        // The answer reaches the client's socket - the server decoded the section and wrote its acknowledgment - unread.
        Assert.True(client.Quic.Socket.Poll(2_000_000, SelectMode.SelectRead));
        client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings()));
        client.Quic.Flush();
        Assert.Equal((ulong)H3Codes.StreamCreationError, client.AwaitClose().A);
        _ = stream;
    }

    /// <summary>What comes after a connection error in the same datagram is ignored: a second STREAM event (two second
    /// control streams), a second STOP_SENDING (on both the server's critical streams) - and, above all, a request: one
    /// whole GET after the error's frame (the core sends the streams in the order their data came, so the error's comes
    /// first) reaches no handler; nor does one whose own trailers break the connection - a section that would block,
    /// QPACK_DECOMPRESSION_FAILED - with its FIN in the same event: its head was taken and the reader sits at a frame's
    /// end, yet nothing is ended or dispatched once the connection failed (mutation testing's D3 of step 7c ended and
    /// dispatched it; the same check stops the GET of E2's mutant, which hands the event on).</summary>
    /// <param name="what">What the datagram carries: "streams", "stops", "request" or "trailers".</param>
    [Theory]
    [InlineData("streams")]
    [InlineData("stops")]
    [InlineData("request")]
    [InlineData("trailers")]
    public unsafe void IgnoresWhatFollowsAConnectionError(string what)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config(c => c->Params.InitialMaxStreamsUni = 8);
        int calls = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref calls);
            x.Respond(200);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: c => c->Params.InitialMaxStreamsUni = 8);
        Assert.True(client.Connect());
        client.AwaitSettings();
        client.Quic.Run(30);
        int code = H3Codes.StreamCreationError;
        switch (what)
        {
            case "stops":
                foreach (ulong ours in client.ServerStreams().Keys)
                {
                    Assert.Equal(0, client.Quic.Connection.StopStream(ours, H3Codes.NoError));
                }

                code = H3Codes.ClosedCriticalStream;
                break;
            case "streams":
                client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings()));
                client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings()));
                break;
            case "request":
                client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings()));
                client.Send(H3Client.Request("GET", "/after-the-error"));
                break;
            default:
                // A head, a body, then trailers whose section's prefix asks for an insertion the server never had
                // (Required Insert Count 1: encoded 2 against 128 entries' range) - it would block - and the FIN, all one
                // STREAM event.
                ulong stream = client.NewStream();
                client.Write(stream, H3Wire.Join(client.Headers(stream, H3Client.Request("POST", "/with-trailers")),
                    H3Wire.Frame(H3.Data, "body"u8),
                    H3Wire.Frame(H3.Headers, H3Wire.Join(QpackWire.Prefix(2, false, 0), QpackWire.Indexed(false, 0)))), fin: true);
                code = H3Codes.QpackDecompressionFailed;
                break;
        }

        client.Quic.Flush();                                        // one datagram
        Assert.Equal((ulong)code, client.AwaitClose().A);
        Assert.Equal(0, Volatile.Read(ref calls));
    }

    /// <summary>A request in 0-RTT (a resumed connection's early data, RFC 9001 4.6) reaches the handler marked
    /// HTTPASM_REQUEST_EARLY_DATA - replayable, for the handler to judge (RFC 8470; RFC9114-10.9-1: the TLS replay filter
    /// applies first) - with its control stream's SETTINGS sent early too; so does one whose body came in a later 0-RTT
    /// datagram than its head (the body's early octets change nothing: the head marked it); a request sent after the
    /// handshake is not marked.</summary>
    [Fact]
    [Requirement("RFC9114-10.9-1")]
    [Requirement("RFC9114-7.2.4.2-8#1")]
    public void MarksARequestThatCameIn0Rtt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        world.Tickets.UseRealTime();
        using var quic = new QuicServerConfig(protocols: ["h3"], tlsSettings: world.Tickets.ServerSettings(0xFFFFFFFF));
        var flags = new ConcurrentQueue<(string Target, uint Flags, string Body)>();
        using var server = new TestServer(x =>
        {
            flags.Enqueue((x.Target, x.Flags, System.Text.Encoding.ASCII.GetString(x.Body)));
            x.Respond(200, x.Target);
        }, workers: 1, edit: quic.Options());
        byte[] session;
        using (var first = new H3Client(server.Port, world: world))
        {
            Assert.True(first.Connect());
            Assert.Equal("/first", first.Exchange(H3Client.Request("GET", "/first")).Text);
            // the session saved as its ticket came (the harness's Sessions): the ticket's octets lie in the datagram that
            // carried it, gone by the time the pump returns
            first.Quic.Pump(() => first.Quic.Connection.Sessions.Count > 0, what: "a ticket");
            session = first.Quic.Connection.Sessions[0];
        }

        using var resumed = new H3Client(server.Port, world: world, session: session, early: true);
        resumed.OpenControl();
        ulong early = resumed.Send(H3Client.Request("GET", "/early"));
        // A POST whose head goes in the first flight's 0-RTT and its body in a datagram after it, both before the client
        // reads a thing (so before the handshake can complete: 0-RTT is the only way its stream data can go) - the body's
        // STREAM event comes marked early after the head was taken.
        ulong post = resumed.NewStream();
        resumed.Write(post, resumed.Headers(post, H3Client.Request("POST", "/early-post")));
        resumed.Quic.Flush();
        int sent = resumed.Quic.Sent;
        resumed.Write(post, H3Wire.Frame(H3.Data, "body"u8.ToArray()), fin: true);
        resumed.Quic.Flush();
        Assert.True(resumed.Quic.Sent > sent, "the body's datagram did not go before the handshake");
        Assert.Equal(QuicApi.StateHandshake, resumed.Quic.Connection.State);
        resumed.Quic.Pump(() => resumed.Quic.Connected || resumed.Closed is not null, what: "the resumed handshake");
        QuicSeen connected = resumed.Quic.Connection.Events.First(e => e.Kind == QuicApi.EventConnected);
        Assert.True((connected.Flags & QuicApi.EfEarly) != 0, $"the server refused the 0-RTT data: CONNECTED's flags 0x{connected.Flags:x}");
        H3Answer answer = resumed.Await(early);
        Assert.Equal("/early", answer.Text);
        Assert.Equal("/early-post", resumed.Await(post).Text);
        Assert.Equal("/after", resumed.Exchange(H3Client.Request("GET", "/after")).Text);
        Dictionary<string, (uint Flags, string Body)> seen = flags.ToDictionary(f => f.Target, f => (f.Flags, f.Body));
        Assert.NotEqual(0u, seen["/early"].Flags & 0x0100);        // HTTPASM_REQUEST_EARLY_DATA
        Assert.NotEqual(0u, seen["/early-post"].Flags & 0x0100);
        Assert.Equal("body", seen["/early-post"].Body);
        Assert.Equal(0u, seen["/after"].Flags & 0x0100);
        Assert.Equal(0u, seen["/first"].Flags & 0x0100);
    }

    /// <summary>
    /// The server's 0-RTT is bound to its HTTP/3 settings (each worker's QUIC configuration carries them as the
    /// early-data context, quic_driver.asm): a ticket of a server whose field section limit (max_head) was 4,096 resumes a
    /// server restarted with 2,048 - the same ticket keys, the same QUIC configuration - without its early data: the
    /// client's 0-RTT is REJECTED (its request, lost with it, goes again after the handshake, unmarked), since the
    /// settings it remembered allowed field sections the new server refuses (RFC9114-7.2.4.2-7; 8#2: an accepted
    /// 0-RTT's SETTINGS reduce no limit). Restarted with the same 4,096, the server takes the 0-RTT - its SETTINGS the
    /// same values, QPACK's table capacity among them (RFC9204-3.2.3-2#2) - and every setting it sends differs from its
    /// default or says the engine's promise (RFC9114-7.2.4.2-8#3).
    /// </summary>
    [Fact]
    [Requirement("RFC9114-7.2.4.2-7")]
    [Requirement("RFC9114-7.2.4.2-8#2")]
    [Requirement("RFC9114-7.2.4.2-8#3")]
    [Requirement("RFC9204-3.2.3-2#1")]
    [Requirement("RFC9204-3.2.3-2#2")]
    public void RefusesEarlyDataAfterItsSettingsChanged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        world.Tickets.UseRealTime();
        using var quic = new QuicServerConfig(protocols: ["h3"], tlsSettings: world.Tickets.ServerSettings(0xFFFFFFFF));
        var flags = new ConcurrentQueue<(string Target, uint Flags)>();
        Action<Exchange> handler = x =>
        {
            flags.Enqueue((x.Target, x.Flags));
            x.Respond(200, x.Target);
        };
        byte[] session;
        Dictionary<ulong, ulong> issued;
        using (var server = new TestServer(handler, workers: 1, limits: new H1Limits { MaxHead = 4096 }, edit: quic.Options()))
        using (var first = new H3Client(server.Port, world: world))
        {
            Assert.True(first.Connect());
            Assert.Equal("/first", first.Exchange(H3Client.Request("GET", "/first")).Text);
            first.Quic.Pump(() => first.Quic.Connection.Sessions.Count > 0, what: "a ticket");
            session = first.Quic.Connection.Sessions[0];
            first.AwaitSettings();
            issued = first.ServerSettings();
            first.Quic.Close();                                     // gone for good: the stop waits for no GOAWAY's ack
        }

        // Each setting the server sends that the reader knows: QPACK's capacity (non-default), the field section limit
        // (non-default), QPACK's blocked streams (the default 0, stated) - nothing that differs from its default left out
        // (the reserved one, which the reader passes over unreported, is all else the frame carries).
        Assert.Equal(4096UL, issued[0x01]);
        Assert.Equal(4096UL, issued[0x06]);
        Assert.Equal(0UL, issued[0x07]);
        Assert.Equal(3, issued.Count);

        using (var smaller = new TestServer(handler, workers: 1, limits: new H1Limits { MaxHead = 2048 }, edit: quic.Options()))
        using (var resumed = new H3Client(smaller.Port, world: world, session: session, early: true))
        {
            resumed.OpenControl();
            resumed.Send(H3Client.Request("GET", "/refused-early"));
            resumed.Quic.Pump(() => resumed.Quic.Connected || resumed.Closed is not null, what: "the resumed handshake");
            QuicSeen connected = resumed.Quic.Connection.Events.First(e => e.Kind == QuicApi.EventConnected);
            Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, connected.Flags);
            // the rejected 0-RTT took its streams with it (RFC 9001 4.6.2): the control stream and the request again
            resumed.OpenControl();
            Assert.Equal("/again", resumed.Exchange(H3Client.Request("GET", "/again")).Text);
            resumed.AwaitSettings();
            Assert.Equal(2048UL, resumed.ServerSettings()[0x06]);
            resumed.Quic.Close();
        }

        using (var same = new TestServer(handler, workers: 1, limits: new H1Limits { MaxHead = 4096 }, edit: quic.Options()))
        using (var resumed = new H3Client(same.Port, world: world, session: session, early: true))
        {
            resumed.OpenControl();
            ulong early = resumed.Send(H3Client.Request("GET", "/taken-early"));
            resumed.Quic.Pump(() => resumed.Quic.Connected || resumed.Closed is not null, what: "the resumed handshake");
            QuicSeen connected = resumed.Quic.Connection.Events.First(e => e.Kind == QuicApi.EventConnected);
            Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, connected.Flags);
            Assert.Equal("/taken-early", resumed.Await(early).Text);
            resumed.AwaitSettings();
            Dictionary<ulong, ulong> settings = resumed.ServerSettings();
            Assert.Equal(issued[0x01], settings[0x01]);
            Assert.Equal(issued[0x06], settings[0x06]);
            Assert.Equal(issued[0x07], settings[0x07]);
            resumed.Quic.Close();
        }

        Dictionary<string, uint> seen = flags.ToDictionary(f => f.Target, f => f.Flags);
        Assert.False(seen.ContainsKey("/refused-early"));
        Assert.Equal(0u, seen["/again"] & 0x0100);
        Assert.NotEqual(0u, seen["/taken-early"] & 0x0100);             // HTTPASM_REQUEST_EARLY_DATA
    }

    /// <summary><see cref="QuicServerTests"/>' LongAckDelay as a delegate: a client whose max_ack_delay is 8 seconds keeps
    /// the server's closing period (3 PTOs, the peer's max_ack_delay among them) long enough for an answer to come
    /// during it.</summary>
    private static readonly unsafe QuicConfigSetter LongAckDelaySetter = c =>
    {
        c->Params.MaxAckDelay = 8000;
        c->Params.Present |= 1UL << 0x0b;
    };
}
