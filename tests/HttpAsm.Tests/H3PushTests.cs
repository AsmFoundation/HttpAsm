// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Collections.Concurrent;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 8b) HTTP/3 server push (RFC 9114 4.6): httpasm_exchange_push promises a response on the exchange's request
/// stream - PUSH_PROMISE with the next push ID and the promised request's field section - and the promised exchange is
/// answered like any other, its response on a push stream of its own (type 0x01, the push ID, then HEADERS and DATA). The
/// client allows pushes with MAX_PUSH_ID and refuses them with CANCEL_PUSH, STOP_SENDING or its GOAWAY; the server says
/// with CANCEL_PUSH which promises it will not keep. Stream IDs: the server's control stream is 3, its QPACK decoder
/// stream 7, so its push streams are 11, 15, 19 ... in the order promised.
/// </summary>
public sealed class H3PushTests
{
    /// <summary>HTTPASM_REQUEST_PUSHED (httpasm.h).</summary>
    private const uint RequestPushed = 0x0200;

    /// <summary>The pushes the server holds a connection at once (HA_H3_PUSHES, driver.inc).</summary>
    private const int OwnPushLimit = 32;

    /// <summary>The server's push stream for the n-th push stream it opened (its control and decoder streams are 3 and
    /// 7).</summary>
    /// <param name="n">0 for the first push stream.</param>
    /// <returns>The stream ID.</returns>
    private static ulong PushStream(int n) => 11 + 4 * (ulong)n;

    /// <summary>A server configuration offering "h3", with room for pushes: 64 streams of its own at once (its control and
    /// decoder streams and the push streams), and the writes a stream may keep unacknowledged.</summary>
    /// <param name="segments">config.segments (0: the library's 8).</param>
    /// <returns>The configuration.</returns>
    private static unsafe QuicServerConfig PushConfig(uint segments = 0) => new(protocols: ["h3"], configure: c =>
    {
        c->Streams = 64;
        if (segments != 0)
        {
            c->Segments = segments;
        }
    });

    /// <summary>A client that lets the server open unidirectional streams of its own: its control and decoder streams and
    /// push streams.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="uni">The unidirectional streams the server may open at once (3: its two, and one push stream).</param>
    /// <returns>The client (not connected).</returns>
    private static unsafe H3Client PushClient(int port, ulong uni = 64) =>
        new(port, configure: c => c->Params.InitialMaxStreamsUni = uni);

    /// <summary>Connects and allows pushes up to a push ID, waiting until the server took the MAX_PUSH_ID (its
    /// acknowledgment), so the next request may be pushed on.</summary>
    /// <param name="client">The client.</param>
    /// <param name="maxPushId">The largest push ID allowed.</param>
    /// <param name="settings">The client's SETTINGS (none: every setting at its default).</param>
    /// <exception cref="TimeoutException">The handshake or the acknowledgment did not come in time.</exception>
    private static void Ready(H3Client client, ulong maxPushId, params (ulong Id, ulong Value)[] settings)
    {
        Assert.True(client.Connect(settings));
        client.AllowPushes(maxPushId);
        client.AwaitControlTaken();
    }

    /// <summary>
    /// A handler that pushes a stylesheet before answering the page: the PUSH_PROMISE goes on the page's request stream
    /// before its HEADERS, in the answer's one write (RFC9114-4.6-12; 4.1-8#1), with push ID 0 - the first, within the
    /// client's MAX_PUSH_ID (4.6-3#1, 7.2.5-5#1) - and a complete request: :method GET (safe and cacheable, 4.6-7),
    /// :scheme and :authority the page's own (an authority the client took the server for: 4.6-9#1), :path, then the
    /// caller's field lower-cased; the pushed response comes on push stream 11, its header the type 0x01 and push ID 0
    /// (6.2.2, 6.2.2-6#1), then HEADERS, DATA and the FIN. The promised exchange's view is that request, version 30, marked
    /// pushed, with no body and no trailers.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.6-3#1", "RFC9114-4.6-7", "RFC9114-4.6-9#1", "RFC9114-4.6-12", "RFC9114-4.1-8#1",
        "RFC9114-7.2.5-5#1", "RFC9114-6.2.2-6#1")]
    public void PromisesBeforeTheAnswer()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        Exchange? promised = null;
        using var server = new TestServer(x =>
        {
            promised = x.Push("GET", "/style.css", fields: ("Accept", "text/css"));
            Assert.NotNull(promised);
            Assert.Equal(0, promised.Respond(200, "body{}", ("content-type", "text/css")));
            x.Respond(200, "<html>");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        H3Answer page = client.Await(stream);
        Assert.Equal(200, page.Code);
        Assert.Equal("<html>", page.Text);
        Assert.Equal([H3.PushPromise, H3.Headers, H3.Data], page.Frames);
        var promise = Assert.Single(client.Promises(stream));
        Assert.Equal(0UL, promise.PushId);
        Assert.Equal([(":method", "GET"), (":scheme", "https"), (":authority", "localhost"), (":path", "/style.css"), ("accept", "text/css")],
            promise.Request.Select(f => (f.Name, f.Value)));
        H3Answer style = client.AwaitPush(0);
        Assert.True(style.Fin);
        Assert.Equal(200, style.Code);
        Assert.Equal("body{}", style.Text);
        Assert.Equal("text/css", style.Field("content-type"));
        Assert.Equal([H3.Headers, H3.Data], style.Frames);
        Assert.Equal(PushStream(0), client.PushStreams()[0]);

        Assert.NotNull(promised);
        Assert.Equal(("GET", "/style.css", "localhost", "https", 30), (promised.Method, promised.Target, promised.Authority, promised.Scheme, promised.Version));
        Assert.Equal(RequestPushed, promised.Flags & RequestPushed);
        Assert.Equal([("accept", "text/css")], promised.Fields.Select(f => (f.Name, f.Value)));
        Assert.Empty(promised.Body);
        Assert.Empty(promised.Trailers);
        Assert.Empty(client.ServerCancels());
    }

    /// <summary>Push IDs go 0, 1, 2 ... in the order promised, across the client's requests (RFC9114-4.6-3#1, never reused:
    /// 7.2.5-7); each push stream names its own once (6.2.2-6#1) and carries its own promised request's answer.</summary>
    [Fact]
    [Requirement("RFC9114-4.6-3#1", "RFC9114-7.2.5-7", "RFC9114-6.2.2-6#1")]
    public void NumbersPushesFromZeroInOrder()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        using var server = new TestServer(x =>
        {
            foreach (string n in new[] { "1", "2" })
            {
                Exchange? p = x.Push("GET", x.Target + n);
                Assert.NotNull(p);
                p.Respond(200, "pushed " + x.Target + n);
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong a = client.Send(H3Client.Request("GET", "/a"));
        Assert.Equal(200, client.Await(a).Code);
        ulong b = client.Send(H3Client.Request("GET", "/b"));
        Assert.Equal(200, client.Await(b).Code);
        Assert.Equal([0UL, 1UL], client.Promises(a).Select(p => p.PushId));
        Assert.Equal([2UL, 3UL], client.Promises(b).Select(p => p.PushId));
        Assert.Equal(["pushed /a1", "pushed /a2", "pushed /b1", "pushed /b2"], Enumerable.Range(0, 4).Select(i => client.AwaitPush((ulong)i).Text));
        Dictionary<ulong, ulong> streams = client.PushStreams();
        Assert.Equal(4, streams.Values.Distinct().Count());
        Assert.Equal(Enumerable.Range(0, 4).Select(PushStream), Enumerable.Range(0, 4).Select(i => streams[(ulong)i]));
    }

    /// <summary>No push before the client's MAX_PUSH_ID (RFC 9114 4.6: the server cannot push until it came), nor past it
    /// (7.2.5-5#1): the push answers NULL, nothing is written, and each later MAX_PUSH_ID allows the push IDs up to it.
    /// The server sends no MAX_PUSH_ID of its own (7.2.7-3#1: the frame is the client's).</summary>
    [Fact]
    [Requirement("RFC9114-7.2.5-5#1", "RFC9114-7.2.7-3#1")]
    public void PushesNothingBeforeMaxPushIdOrPastIt()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var taken = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            int n = 0;
            for (int i = 0; i < 3; i++)
            {
                Exchange? p = x.Push("GET", "/p" + i);
                if (p is not null)
                {
                    n++;
                    p.Respond(200, "pushed");
                }
            }

            taken.Enqueue(n);
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Assert.True(client.Connect());

        ulong before = client.Send(H3Client.Request("GET", "/before"));
        Assert.Equal(200, client.Await(before).Code);
        client.AllowPushes(0);
        client.AwaitControlTaken();
        ulong one = client.Send(H3Client.Request("GET", "/one"));
        Assert.Equal(200, client.Await(one).Code);
        client.AllowPushes(2);
        client.AwaitControlTaken();
        ulong two = client.Send(H3Client.Request("GET", "/two"));
        Assert.Equal(200, client.Await(two).Code);

        Assert.Equal([0, 1, 2], taken);
        Assert.Empty(client.Promises(before));
        Assert.Equal([0UL], client.Promises(one).Select(p => p.PushId));
        Assert.Equal([1UL, 2UL], client.Promises(two).Select(p => p.PushId));
        Assert.Equal([H3.Headers, H3.Data], client.Await(before).Frames);
        Assert.DoesNotContain(client.ServerControl().Events, e => e.Event == H3.EventFrame && e.Type == H3.MaxPushId);
    }

    /// <summary>After the client's GOAWAY no push is promised (RFC9114-5.2-3#1): the handler's push answers NULL, and the
    /// page is answered as ever.</summary>
    [Fact]
    [Requirement("RFC9114-5.2-3#1")]
    public void PromisesNothingAfterTheClientsGoaway()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var taken = new ConcurrentQueue<bool>();
        using var server = new TestServer(x =>
        {
            taken.Enqueue(x.PushRaw("GET", "/late") != 0);
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        client.Goaway(9);
        client.AwaitControlTaken();

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        Assert.Equal([false], taken);
        Assert.Empty(client.Promises(stream));
    }

    /// <summary>The client's GOAWAY rejects every push at or past its push ID (RFC 9114 5.2: it will not process them):
    /// push 1's stream is reset with H3_REQUEST_CANCELLED - it carried nothing yet, so the client sees an untyped stream
    /// reset - and its answer, given later, is dropped; push 0, below the ID, is answered.</summary>
    [Fact]
    [Requirement("RFC9114-5.2-2#1", "RFC9114-6.2-10")]
    public void EndsThePushesTheClientsGoawayRejects()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var held = new ConcurrentQueue<Exchange>();
        using var server = new TestServer(x =>
        {
            foreach (string path in new[] { "/zero", "/one" })
            {
                Exchange? p = x.Push("GET", path);
                Assert.NotNull(p);
                Assert.Equal(0, p.Defer());
                held.Enqueue(p);
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        Assert.Equal([0UL, 1UL], client.Promises(stream).Select(p => p.PushId));

        client.Goaway(1);
        client.AwaitControlTaken();
        client.Quic.Pump(() => client.ResetOf(PushStream(1)) is not null, what: "push 1's reset");
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(PushStream(1)));
        Exchange[] promised = [.. held];
        Assert.Equal(0, promised[0].Respond(200, "zero"));
        Assert.Equal(0, promised[1].Respond(200, "one"));       // dropped: its push was rejected
        Assert.Equal("zero", client.AwaitPush(0).Text);
        Assert.False(client.PushStreams().ContainsKey(1));
        Assert.Null(client.ResetOf(PushStream(0)));
        Assert.Empty(client.ServerCancels());                     // the client said it first
    }

    /// <summary>A promise the handler leaves neither answered nor deferred will not be kept: the server says so with
    /// CANCEL_PUSH on its control stream (RFC9114-7.2.3-3) and resets the push stream it opened for it (H3_REQUEST_CANCELLED);
    /// the page is answered as ever.</summary>
    [Fact]
    [Requirement("RFC9114-7.2.3-3")]
    public void CancelsAPromiseLeftUnanswered()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        using var server = new TestServer(x =>
        {
            Assert.NotNull(x.Push("GET", "/forgotten"));
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        Assert.Equal([0UL], client.Promises(stream).Select(p => p.PushId));
        client.Quic.Pump(() => client.ServerCancels().Count > 0 && client.ResetOf(PushStream(0)) is not null, what: "the cancellation");
        Assert.Equal([0UL], client.ServerCancels());
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(PushStream(0)));
        Assert.False(client.PushStreams().ContainsKey(0));
    }

    /// <summary>httpasm_exchange_refuse on a promised exchange cancels the push - CANCEL_PUSH, its push stream reset with
    /// H3_REQUEST_CANCELLED - rather than reset it with REQUEST_REJECTED's "send it again" (the client never sent it), from
    /// the handler as from another thread after a defer.</summary>
    /// <param name="where">"handler" or "thread".</param>
    [Theory]
    [InlineData("handler")]
    [InlineData("thread")]
    [Requirement("RFC9114-7.2.3-3")]
    public void RefusingAPromiseCancelsIt(string where)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        var refused = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/refused");
            Assert.NotNull(p);
            if (where == "handler")
            {
                refused.Enqueue(p.Refuse(503));
            }
            else
            {
                Assert.Equal(0, p.Defer());
                _ = Task.Factory.StartNew(() => refused.Enqueue(p.Refuse(503)), ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        client.Quic.Pump(() => client.ServerCancels().Count > 0 && client.ResetOf(PushStream(0)) is not null, what: "the cancellation");
        Assert.Equal([0], refused);
        Assert.Equal([0UL], client.ServerCancels());
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(PushStream(0)));
    }

    /// <summary>The client's CANCEL_PUSH of a promise not answered yet (RFC 9114 7.2.3): the server opens nothing more
    /// for it - its push stream, opened at the promise, is reset untyped (H3_REQUEST_CANCELLED) - and the answer the
    /// promised exchange gives later is dropped (respond answers 0, as for a reset stream); no CANCEL_PUSH comes back, and
    /// the connection goes on. The push is found among the connection's streams by its push ID, among push streams alone:
    /// a request in progress newer on the list (a request stream's push ID field is 0 too) is passed by and answered, and
    /// so is push 1, newer and owed too, whose answer still comes. A CANCEL_PUSH of a push already answered whole - its
    /// stream freed once its answer was acknowledged - finds nothing and changes nothing (7.2.3-2#3's "no action").</summary>
    /// <remarks>Tagged Heap=checked: a cancelled push whose owed answer then came found its stream freed if the push was
    /// not held as owed - the checked allocator sees that write after free.</remarks>
    [Fact]
    [Trait("Heap", "checked")]
    [Requirement("RFC9114-7.2.3-2#1", "RFC9114-7.2.3-2#2", "RFC9114-7.2.3-2#3")]
    public void TakesTheClientsCancelPush()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var owed = new List<Exchange>();
        Exchange? hold = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/hold")
            {
                Assert.Equal(0, x.Defer());
                hold = x;
                return;
            }

            if (x.Target == "/ping")
            {
                x.Respond(200, "pong");
                return;
            }

            if (x.Target == "/owed")
            {
                foreach (string path in new[] { "/zero", "/one" })
                {
                    Exchange? p = x.Push("GET", path);
                    Assert.NotNull(p);
                    Assert.Equal(0, p.Defer());
                    owed.Add(p);
                }
            }
            else
            {
                x.Push("GET", x.Target + "/pushed")?.Respond(200, "answered");
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong first = client.Send(H3Client.Request("GET", "/owed"));
        Assert.Equal(200, client.Await(first).Code);
        ulong held = client.Send(H3Client.Request("GET", "/hold"));
        client.Quic.Pump(() => hold is not null, what: "the held request's handler");
        client.CancelPush(0);
        client.AwaitControlTaken();
        client.Quic.Pump(() => client.ResetOf(PushStream(0)) is not null, what: "push 0's reset");
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(PushStream(0)));
        Assert.Equal(0, owed[0].Respond(200, "dropped"));
        Assert.Equal(0, owed[1].Respond(200, "one"));
        Assert.Equal("one", client.AwaitPush(1).Text);
        Assert.Null(client.ResetOf(PushStream(1)));
        Assert.Equal(0, hold!.Respond(200, "held"));
        Assert.Equal("held", client.Await(held).Text);

        ulong second = client.Send(H3Client.Request("GET", "/done"));
        Assert.Equal(200, client.Await(second).Code);
        Assert.Equal("answered", client.AwaitPush(2).Text);
        // The acknowledgment of push 2's answer went no later than this request, which the server answered only after
        // taking it: push 2's stream is gone from the connection's list when its CANCEL_PUSH comes.
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        client.CancelPush(2);
        client.AwaitControlTaken();
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        Assert.Null(client.Closed);
        Assert.False(client.PushStreams().ContainsKey(0));
        Assert.Empty(client.ServerCancels());
    }

    /// <summary>A CANCEL_PUSH may name only a push ID promised already: the next one - within MAX_PUSH_ID but no
    /// PUSH_PROMISE mentioned it (RFC9114-7.2.3-8) - or one past MAX_PUSH_ID (7.2.3-7) is a connection error H3_ID_ERROR,
    /// once a push was promised as before any.</summary>
    /// <param name="pushId">The push ID the client cancels (push 0 was promised).</param>
    [Theory]
    [InlineData(1UL)]
    [InlineData(10UL)]
    [Requirement("RFC9114-7.2.3-7", "RFC9114-7.2.3-8")]
    public void RefusesACancelPushOfNoPromise(ulong pushId)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        using var server = new TestServer(x =>
        {
            x.Push("GET", "/style.css")?.Respond(200, "body{}");
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);

        client.CancelPush(pushId);
        Assert.Equal((ulong)H3Codes.IdError, client.AwaitClose().A);
    }

    /// <summary>The client's STOP_SENDING on a push stream (RFC9114-7.2.3-4#2's way to refuse a push already coming): the
    /// server resets its side - the rest of the pushed body is never sent, its answer's block freed - and the push stream
    /// is over: with room for one push stream alone (the client's three unidirectional streams), the next push goes on a
    /// new stream once the reset ended stream 11 for the client too, and the connection goes on. (The client hears nothing
    /// more of a stream it stopped, the reset included: the core's promise - so the new push is the proof.)</summary>
    [Fact]
    [Requirement("RFC9114-7.2.3-4#2")]
    public void TakesTheClientsStopSendingOnAPush()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        byte[] big = new byte[1 << 20];                              // past the push stream's window: it waits for credit
        using var server = new TestServer(x =>
        {
            if (x.Target == "/big")
            {
                x.Push("GET", "/big.bin")?.Respond(200, big);
            }
            else if (x.Target == "/next")
            {
                x.Push("GET", "/small")?.Respond(200, "small");
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port, uni: 3);
        Ready(client, 9);
        ulong stream = client.Send(H3Client.Request("GET", "/big"));
        Assert.Equal(200, client.Await(stream).Code);
        client.Quic.Pump(() => client.PushStreams().ContainsKey(0), what: "push 0's stream");

        Assert.Equal(0, client.Quic.Connection.StopStream(PushStream(0), H3Codes.RequestCancelled));
        // Two round trips: the server's RESET_STREAM came no later than the first answer (the STOP_SENDING went no later
        // than its request), and the MAX_STREAMS the client then owes went no later than the second request.
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        Assert.True(client.Quic.Connection.Delivered(PushStream(0)).Data.Length < big.Length);
        ulong next = client.Send(H3Client.Request("GET", "/next"));
        Assert.Equal(200, client.Await(next).Code);
        Assert.Equal([1UL], client.Promises(next).Select(p => p.PushId));
        Assert.Equal("small", client.AwaitPush(1).Text);
        Assert.Equal(PushStream(1), client.PushStreams()[1]);
        Assert.Null(client.Closed);
    }

    /// <summary>The server's own limit: 32 push streams a connection at once (HA_H3_PUSHES), whatever MAX_PUSH_ID and the
    /// client's unidirectional streams allow - the 33rd push answers NULL; the 32 promised are all answered. The limit
    /// counts pushes in progress, not pushes made: once all 32 ended (their answers acknowledged whole), the next request
    /// promises 32 again.</summary>
    [Fact]
    public void HoldsItsOwnPushLimit()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var held = new ConcurrentQueue<Exchange>();
        var refused = new ConcurrentQueue<bool>();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/ping")
            {
                x.Respond(200, "pong");
                return;
            }

            for (int i = 0; i < OwnPushLimit; i++)
            {
                Exchange? p = x.Push("GET", x.Target + "/p" + i);
                Assert.NotNull(p);
                Assert.Equal(0, p.Defer());
                held.Enqueue(p);
            }

            refused.Enqueue(x.PushRaw("GET", "/one-too-many") == 0);
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 100);

        for (int round = 0; round < 2; round++)
        {
            ulong stream = client.Send(H3Client.Request("GET", round == 0 ? "/first" : "/again"));
            Assert.Equal(200, client.Await(stream).Code);
            ulong from = (ulong)(round * OwnPushLimit);
            Assert.Equal(Enumerable.Range(0, OwnPushLimit).Select(i => from + (ulong)i), client.Promises(stream).Select(p => p.PushId));
            int n = 0;
            while (held.TryDequeue(out Exchange? p))
            {
                Assert.Equal(0, p.Respond(200, "pushed " + n++));
            }

            Assert.Equal(Enumerable.Range(0, OwnPushLimit).Select(i => "pushed " + i),
                Enumerable.Range(0, OwnPushLimit).Select(i => client.AwaitPush(from + (ulong)i).Text));
            // The client's acknowledgments of those answers went no later than this request, which the server answered
            // only after taking them: the 32 push streams have ended on its side before the next round.
            Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        }

        Assert.Equal([true, true], refused);
    }

    /// <summary>A push needs a stream the client lets the server open: with three unidirectional streams (the control and
    /// QPACK decoder streams, and one push stream) a second push at once answers NULL - nothing written - and once the
    /// first push stream ended and the client allowed another (MAX_STREAMS), pushes go again.</summary>
    [Fact]
    public void KeepsWithinTheClientsUnidirectionalStreams()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var taken = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            if (x.Target != "/ping")
            {
                int n = 0;
                for (int i = 0; i < 2; i++)
                {
                    Exchange? p = x.Push("GET", x.Target + i);
                    if (p is not null)
                    {
                        n++;
                        p.Respond(200, "pushed " + x.Target + i);
                    }
                }

                taken.Enqueue(n);
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port, uni: 3);
        Ready(client, 9);

        ulong a = client.Send(H3Client.Request("GET", "/a"));
        Assert.Equal(200, client.Await(a).Code);
        Assert.Equal("pushed /a0", client.AwaitPush(0).Text);
        // The client consumed push 0's stream whole, so it allows one more (MAX_STREAMS): that frame went in a packet no
        // later than this request's, which the server answered only after taking both.
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        ulong b = client.Send(H3Client.Request("GET", "/b"));
        Assert.Equal(200, client.Await(b).Code);
        Assert.Equal("pushed /b0", client.AwaitPush(1).Text);

        Assert.Equal([1, 1], taken);
        Assert.Equal([0UL], client.Promises(a).Select(p => p.PushId));
        Assert.Equal([1UL], client.Promises(b).Select(p => p.PushId));
    }

    /// <summary>
    /// What is no promise is refused - NULL, nothing written: a method neither GET nor HEAD (RFC9114-4.6-7: safe and
    /// cacheable alone), content announced (Content-Length, Expect), a field HTTP/3's request rules refuse (a connection-
    /// specific one, TE other than trailers, a pseudo-field, a value with a CR), a missing or empty method, target,
    /// authority or scheme, an authority with userinfo, a target with a space. A HEAD is a promise, and field names are
    /// lower-cased as they go. Nor does a push go on an exchange already answered, or on a promised one.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.6-7")]
    public void RefusesWhatIsNoPromise()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var refused = new ConcurrentQueue<string>();
        using var server = new TestServer(x =>
        {
            void Refused(string label, nint p)
            {
                if (p != 0)
                {
                    refused.Enqueue("taken: " + label);
                }
            }

            Refused("POST", x.PushRaw("POST", "/x"));
            Refused("PUT", x.PushRaw("PUT", "/x"));
            Refused("get", x.PushRaw("get", "/x"));
            Refused("content-length", x.PushRaw("GET", "/x", fields: ("content-length", "0")));
            Refused("expect", x.PushRaw("GET", "/x", fields: ("expect", "100-continue")));
            Refused("connection", x.PushRaw("GET", "/x", fields: ("connection", "keep-alive")));
            Refused("te", x.PushRaw("GET", "/x", fields: ("te", "gzip")));
            Refused("pseudo", x.PushRaw("GET", "/x", fields: (":status", "200")));
            Refused("cr", x.PushRaw("GET", "/x", fields: ("x-bad", "a\rb")));
            Refused("no method", x.PushRaw(null, "/x"));
            Refused("no target", x.PushRaw("GET", null));
            Refused("empty method", x.PushRaw("", "/x"));
            Refused("empty target", x.PushRaw("GET", ""));
            Refused("empty authority", x.PushRaw("GET", "/x", authority: ""));
            Refused("empty scheme", x.PushRaw("GET", "/x", scheme: ""));
            Refused("userinfo", x.PushRaw("GET", "/x", authority: "user@localhost"));
            Refused("space", x.PushRaw("GET", "/x y"));
            Exchange? head = x.Push("HEAD", "/head", fields: ("Accept-Encoding", "gzip"));
            Assert.NotNull(head);
            Refused("on a promised exchange", head.PushRaw("GET", "/nested"));
            head.Respond(200, "ignored for HEAD");
            x.Respond(200, "page");
            Refused("answered", x.PushRaw("GET", "/late"));
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 99);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        Assert.Empty(refused);
        var promise = Assert.Single(client.Promises(stream));
        Assert.Equal(0UL, promise.PushId);
        Assert.Equal([(":method", "HEAD"), (":scheme", "https"), (":authority", "localhost"), (":path", "/head"), ("accept-encoding", "gzip")],
            promise.Request.Select(f => (f.Name, f.Value)));
        H3Answer head = client.AwaitPush(0);
        Assert.Equal(200, head.Code);
        Assert.Empty(head.Body);
        Assert.Equal("16", head.Field("content-length"));          // what GET would send
    }

    /// <summary>A promise names the authority and scheme the caller gives (a server authoritative for more than one origin
    /// may push for each: RFC9114-4.6-9#1 makes that the caller's duty) in place of the request's own.</summary>
    [Fact]
    [Requirement("RFC9114-4.6-9#1")]
    public void NamesTheCallersAuthorityAndScheme()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        using var server = new TestServer(x =>
        {
            x.Push("GET", "/logo.png", authority: "static.example", scheme: "https")?.Respond(200, "png");
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        var promise = Assert.Single(client.Promises(stream));
        Assert.Equal([(":method", "GET"), (":scheme", "https"), (":authority", "static.example"), (":path", "/logo.png")],
            promise.Request.Select(f => (f.Name, f.Value)));
        Assert.Equal("png", client.AwaitPush(0).Text);
    }

    /// <summary>A promise made in the handler and deferred there is answered later from another thread: the page goes at
    /// once, the PUSH_PROMISE before its HEADERS, and the pushed answer when its thread gives it.</summary>
    [Fact]
    public void AnswersAPromiseFromAnotherThread()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        var gate = new ManualResetEventSlim();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/later");
            Assert.NotNull(p);
            Assert.Equal(0, p.Defer());
            _ = Task.Factory.StartNew(() =>
            {
                gate.Wait(ct);
                p.Respond(200, "later");
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        H3Answer page = client.Await(stream);
        Assert.Equal(200, page.Code);
        Assert.Equal([H3.PushPromise, H3.Headers, H3.Data], page.Frames);
        client.Quic.Run(100);
        Assert.False(client.PushStreams().ContainsKey(0));      // the pushed answer waits for its thread
        gate.Set();
        Assert.Equal("later", client.AwaitPush(0).Text);
    }

    /// <summary>Pushes from another thread after the page's defer: each promise is posted, the worker adding it before any
    /// answer posted after it - the page's own among them, so every PUSH_PROMISE precedes the page's HEADERS
    /// (RFC9114-4.6-12) - and the promised exchanges come back deferred, answered from that thread too.</summary>
    [Fact]
    [Requirement("RFC9114-4.6-12")]
    public void PushesFromAnotherThread()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        var flags = new ConcurrentQueue<uint>();
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            _ = Task.Factory.StartNew(() =>
            {
                Exchange? a = x.Push("GET", "/a");
                Exchange? b = x.Push("GET", "/b");
                Assert.NotNull(a);
                Assert.NotNull(b);
                flags.Enqueue(a.Flags);
                a.Respond(200, "a");
                b.Respond(200, "b");
                x.Respond(200, "page");
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        H3Answer page = client.Await(stream);
        Assert.Equal(200, page.Code);
        Assert.Equal([H3.PushPromise, H3.PushPromise, H3.Headers, H3.Data], page.Frames);
        Assert.Equal([0UL, 1UL], client.Promises(stream).Select(p => p.PushId));
        Assert.Equal("a", client.AwaitPush(0).Text);
        Assert.Equal("b", client.AwaitPush(1).Text);
        Assert.Equal(RequestPushed, Assert.Single(flags) & RequestPushed);
    }

    /// <summary>A handler that pushes and then defers its page leaves no answer to carry the PUSH_PROMISE frames: they go
    /// as one write when it returns - the client has them before the page's answer, which comes when its thread gives it.</summary>
    [Fact]
    [Requirement("RFC9114-4.1-8#1")]
    public void WritesPromisesWhenTheHandlerDefers()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            x.Push("GET", "/one")?.Respond(200, "one");
            x.Push("GET", "/two")?.Respond(200, "two");
            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => client.Promises(stream).Count == 2, what: "the promises before the page");
        Assert.False(client.Answered(stream));
        Assert.Equal("one", client.AwaitPush(0).Text);
        Assert.Equal(0, page!.Respond(200, "page"));
        H3Answer answer = client.Await(stream);
        Assert.Equal("page", answer.Text);
        Assert.Equal([H3.PushPromise, H3.PushPromise, H3.Headers, H3.Data], answer.Frames);
        Assert.Equal("two", client.AwaitPush(1).Text);
    }

    /// <summary>A promise whose request's field section passes the client's SETTINGS_MAX_FIELD_SECTION_SIZE is not made
    /// (RFC9114-4.2.2-2: the client would refuse it) - NULL, nothing written; one within it is.</summary>
    [Fact]
    [Requirement("RFC9114-4.2.2-2")]
    public void PromisesWithinTheClientsFieldSectionLimit()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var taken = new ConcurrentQueue<bool>();
        using var server = new TestServer(x =>
        {
            taken.Enqueue(x.PushRaw("GET", "/big", fields: ("x-big", new string('b', 300))) != 0);
            x.Push("GET", "/small")?.Respond(200, "small");
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9, (H3.MaxFieldSectionSize, 400));

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        Assert.Equal([false], taken);
        Assert.Equal(["/small"], client.Promises(stream).Select(p => p.Request.Single(f => f.Name == ":path").Value));
        Assert.Equal("small", client.AwaitPush(0).Text);
    }

    /// <summary>A refused request takes its pushes with it: the handler defers, pushes twice from its own thread (posted),
    /// then refuses the page - the request stream is reset with H3_REQUEST_REJECTED before its PUSH_PROMISE frames could
    /// be known to have arrived, so both pushes are cancelled (CANCEL_PUSH 0 and 1, their push streams reset), and the
    /// answers their exchanges give later are dropped.</summary>
    [Fact]
    [Requirement("RFC9114-7.2.3-3")]
    public void CancelsThePushesOfARefusedRequest()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var held = new ConcurrentQueue<Exchange>();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/after")
            {
                x.Respond(200, "after");
                return;
            }

            Assert.Equal(0, x.Defer());
            foreach (string path in new[] { "/a", "/b" })
            {
                Exchange? p = x.Push("GET", path);
                Assert.NotNull(p);
                held.Enqueue(p);
            }

            Assert.Equal(0, x.Refuse(503));
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        H3Answer page = client.Await(stream);
        Assert.Equal((ulong)H3Codes.RequestRejected, page.Reset);
        client.Quic.Pump(() => client.ServerCancels().Count == 2, what: "both cancellations");
        Assert.Equal([0UL, 1UL], client.ServerCancels().Order());   // (the list's order: newest first)
        foreach (Exchange p in held)
        {
            Assert.Equal(0, p.Respond(200, "dropped"));
        }

        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/after")).Code);
        Assert.Empty(client.PushStreams());
    }

    /// <summary>A request the client stops (STOP_SENDING) before its answer takes its pushes with it - the client wants the
    /// answer no more, and a PUSH_PROMISE on the stopped stream may never arrive: both pushes are cancelled (CANCEL_PUSH,
    /// their push streams reset) and the answers given later, the page's too, are dropped.</summary>
    [Fact]
    [Requirement("RFC9114-7.2.3-3")]
    public void CancelsThePushesOfAStoppedRequest()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        var held = new ConcurrentQueue<Exchange>();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/after")
            {
                x.Respond(200, "after");
                return;
            }

            foreach (string path in new[] { "/a", "/b" })
            {
                Exchange? p = x.Push("GET", path);
                Assert.NotNull(p);
                Assert.Equal(0, p.Defer());
                held.Enqueue(p);
            }

            Assert.Equal(0, x.Defer());
            held.Enqueue(x);
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => client.Promises(stream).Count == 2, what: "the promises");
        Assert.Equal(0, client.Quic.Connection.StopStream(stream, H3Codes.RequestCancelled));
        client.Quic.Pump(() => client.ServerCancels().Count == 2, what: "both cancellations");
        Assert.Equal([0UL, 1UL], client.ServerCancels().Order());   // (the list's order: newest first)
        foreach (Exchange p in held)
        {
            Assert.Equal(0, p.Respond(200, "dropped"));
        }

        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/after")).Code);
        Assert.Empty(client.PushStreams());
    }

    /// <summary>A stopping server promises nothing: its GOAWAY went (nothing new begins), so a push posted then from
    /// another thread is detached by the worker - its answer dropped - while the page it was made on is answered and the
    /// stop ends.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task PromisesNothingWhileStopping()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => page is not null, what: "the page's handler");

        Task stop = server.StopInBackground(ct);
        client.Quic.Pump(() => client.ServerControl().Events.Any(e => e.Event == H3.EventFrame && e.Type == H3.Goaway), what: "the server's GOAWAY");
        Exchange? promise = page!.Push("GET", "/late");
        Assert.NotNull(promise);                                   // posted: the worker detaches it
        Assert.Equal(0, promise.Respond(200, "dropped"));
        Assert.Equal(0, page.Respond(200, "page"));
        Assert.Equal("page", client.Await(stream).Text);
        Assert.Empty(client.Promises(stream));
        client.Quic.Pump(() => client.Closed is not null, what: "the stop's close");
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    /// <summary>Ten pushes posted at once on a server that keeps two writes a stream unacknowledged (config.segments 2):
    /// one PUSH_PROMISE chunk is in flight at a time, the rest gathered until its acknowledgment or carried by the page's
    /// answer, so the request stream never needs a third write - every promise arrives, before the page's HEADERS, and
    /// every push is answered.</summary>
    [Fact]
    [Requirement("RFC9114-4.6-12")]
    public void GathersPromisesWithinTwoWritesAStream()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig(segments: 2);
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            _ = Task.Factory.StartNew(() =>
            {
                List<Exchange> promised = [];
                for (int i = 0; i < 10; i++)
                {
                    Exchange? p = x.Push("GET", "/p" + i);
                    Assert.NotNull(p);
                    promised.Add(p);
                }

                for (int i = 0; i < promised.Count; i++)
                {
                    promised[i].Respond(200, "pushed " + i);
                }

                x.Respond(200, "page");
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 99);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        H3Answer page = client.Await(stream, 10000);
        Assert.Equal("page", page.Text);
        Assert.Equal([.. Enumerable.Repeat(H3.PushPromise, 10), H3.Headers, H3.Data], page.Frames);
        Assert.Equal(Enumerable.Range(0, 10).Select(i => (ulong)i), client.Promises(stream).Select(p => p.PushId));
        Assert.Equal(Enumerable.Range(0, 10).Select(i => "pushed " + i), Enumerable.Range(0, 10).Select(i => client.AwaitPush((ulong)i).Text));
    }

    /// <summary>Posted promises go out on their own - not with the page's answer: the page deferred, a thread pushes three
    /// (each posted; the worker writes the first at once and gathers the rest until that write is acknowledged, which
    /// writes them), and the client holds all three PUSH_PROMISE frames while the page is still owed; the page's answer
    /// comes after them.</summary>
    [Fact]
    [Requirement("RFC9114-4.6-12")]
    public void WritesPostedPromisesBeforeThePage()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            page = x;
            _ = Task.Factory.StartNew(() =>
            {
                for (int i = 0; i < 3; i++)
                {
                    x.Push("GET", "/p" + i)?.Respond(200, "pushed " + i);
                }
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => client.Promises(stream).Count == 3, what: "the three promises before the page");
        Assert.False(client.Answered(stream));
        Assert.Equal(0, page!.Respond(200, "page"));
        H3Answer answer = client.Await(stream);
        Assert.Equal([H3.PushPromise, H3.PushPromise, H3.PushPromise, H3.Headers, H3.Data], answer.Frames);
        Assert.Equal(["pushed 0", "pushed 1", "pushed 2"], Enumerable.Range(0, 3).Select(i => client.AwaitPush((ulong)i).Text));
    }

    /// <summary>A large posted promise - a 30,000-octet field, so its PUSH_PROMISE chunk crosses many packets and is
    /// acknowledged in parts - is held in flight until acknowledged whole, the small promise posted after it waiting
    /// meanwhile and written by that last acknowledgment; both arrive before the page, and both pushes are answered.</summary>
    [Fact]
    [Requirement("RFC9114-4.6-12")]
    public void WritesALargePostedPromiseInParts()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        Exchange? page = null;
        string large = new('L', 30000);
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            page = x;
            _ = Task.Factory.StartNew(() =>
            {
                x.Push("GET", "/large", fields: ("x-large", large))?.Respond(200, "large");
                x.Push("GET", "/small")?.Respond(200, "small");
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => client.Promises(stream).Count == 2, what: "both promises before the page");
        var promises = client.Promises(stream);
        Assert.Equal(large, promises[0].Request.Single(f => f.Name == "x-large").Value);
        Assert.Equal("/small", promises[1].Request.Single(f => f.Name == ":path").Value);
        Assert.False(client.Answered(stream));
        Assert.Equal(0, page!.Respond(200, "page"));
        Assert.Equal("page", client.Await(stream).Text);
        Assert.Equal("large", client.AwaitPush(0).Text);
        Assert.Equal("small", client.AwaitPush(1).Text);
    }

    /// <summary>A stopping server closes a connection once its exchanges end - its pushes among them: one answered whole
    /// (its answer acknowledged), one the client stopped (STOP_SENDING: the core reset our side, and the engine let the
    /// push go) - well inside the stop's grace (H3ServerTests' StopPromptly measure: under 2.5 s). A push stream the
    /// engine kept would hold the connection open for the whole grace.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task ClosesPromptlyOnceItsPushesEnd()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        byte[] big = new byte[1 << 20];                              // past the push stream's window: it waits for credit
        using var server = new TestServer(x =>
        {
            if (x.Target == "/")
            {
                x.Push("GET", "/small")?.Respond(200, "small");
                x.Push("GET", "/big")?.Respond(200, big);
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        Assert.Equal("small", client.AwaitPush(0).Text);
        client.Quic.Pump(() => client.PushStreams().ContainsKey(1), what: "push 1's stream");
        Assert.Equal(0, client.Quic.Connection.StopStream(PushStream(1), H3Codes.RequestCancelled));
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);    // the stop taken meanwhile

        var clock = System.Diagnostics.Stopwatch.StartNew();
        Task stop = server.StopInBackground(ct);
        client.Quic.Pump(() => client.Closed is not null, what: "the stop's close");
        long closed = clock.ElapsedMilliseconds;
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal((ulong)H3Codes.NoError, client.Closed!.A);
        Assert.True(closed < 2500, $"the close took {closed} ms: a push stream held it");
    }

    /// <summary>A push posted after the client stopped the request it names is no promise: the request stream's side is
    /// over (STOP_SENDING), so the worker refuses the promise - no push ID taken, no push stream opened, nothing to
    /// cancel - and detaches the promised exchange, whose answer is dropped.</summary>
    [Fact]
    public void PromisesNothingOnAStoppedRequest()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/ping")
            {
                x.Respond(200, "pong");
                return;
            }

            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => page is not null, what: "the page's handler");
        Assert.Equal(0, client.Quic.Connection.StopStream(stream, H3Codes.RequestCancelled));
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);    // the stop taken meanwhile

        Exchange? promise = page!.Push("GET", "/late");
        Assert.NotNull(promise);                                   // posted: the worker refuses it
        Assert.Equal(0, promise.Respond(200, "dropped"));
        Assert.Equal(0, page.Respond(200, "dropped"));
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        Assert.Empty(client.PushStreams());
        Assert.Empty(client.ServerCancels());
    }

    /// <summary>The client's GOAWAY naming push ID 0 rejects every push (RFC 9114 5.2) - and only pushes: a request in
    /// progress (its stream's push ID field 0 too) is left alone and answered.</summary>
    [Fact]
    [Requirement("RFC9114-5.2-2#1")]
    public void KeepsRequestsWhenTheClientsGoawayRejectsEveryPush()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        Exchange? promised = null;
        Exchange? hold = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/hold")
            {
                Assert.Equal(0, x.Defer());
                hold = x;
                return;
            }

            promised = x.Push("GET", "/owed");
            Assert.NotNull(promised);
            Assert.Equal(0, promised.Defer());
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);
        ulong held = client.Send(H3Client.Request("GET", "/hold"));
        client.Quic.Pump(() => hold is not null, what: "the held request's handler");

        client.Goaway(0);
        client.AwaitControlTaken();
        client.Quic.Pump(() => client.ResetOf(PushStream(0)) is not null, what: "push 0's reset");
        Assert.Equal(0, promised!.Respond(200, "dropped"));
        Assert.Equal(0, hold!.Respond(200, "held"));
        H3Answer answer = client.Await(held);
        Assert.Null(answer.Reset);
        Assert.Equal("held", answer.Text);
    }

    /// <summary>Thirty-two promises left unanswered at once: thirty-two CANCEL_PUSH frames (RFC9114-7.2.3-3), the first
    /// written at once and the rest gathered while it is in flight - past the gathering chunk's first room (64 octets:
    /// 31 frames of 3), which grows - and written when it is acknowledged: every push ID cancelled once.</summary>
    /// <remarks>Tagged Heap=checked: a frame written past the chunk's room is a heap overflow the checked allocator sees.</remarks>
    [Fact]
    [Trait("Heap", "checked")]
    [Requirement("RFC9114-7.2.3-3")]
    public void CancelsThirtyTwoPromisesLeftUnanswered()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/")
            {
                for (int i = 0; i < OwnPushLimit; i++)
                {
                    Assert.NotNull(x.Push("GET", "/forgotten" + i));
                }
            }

            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 100);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        client.Quic.Pump(() => client.ServerCancels().Count == OwnPushLimit, what: "every cancellation");
        Assert.Equal(Enumerable.Range(0, OwnPushLimit).Select(i => (ulong)i), client.ServerCancels().Order());
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/after")).Code);
        Assert.Null(client.Closed);
    }

    /// <summary>From another thread, a push on a promised exchange - one deferred in its handler - answers NULL at once
    /// (only a client's request pushes), and an invalid promise (POST) answers NULL with the exchange left answerable:
    /// neither posts anything for the worker to refuse later.</summary>
    [Fact]
    public void RefusesPushesFromAnotherThreadAtOnce()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        var results = new ConcurrentQueue<string>();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/style.css");
            Assert.NotNull(p);
            Assert.Equal(0, p.Defer());
            Assert.Equal(0, x.Defer());
            _ = Task.Factory.StartNew(() =>
            {
                results.Enqueue("nested " + (p.PushRaw("GET", "/nested") == 0 ? "null" : "taken"));
                results.Enqueue("post " + (x.PushRaw("POST", "/no") == 0 ? "null" : "taken"));
                results.Enqueue("promised answered " + p.Respond(200, "body{}"));
                results.Enqueue("page answered " + x.Respond(200, "page"));
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal("page", client.Await(stream).Text);
        Assert.Equal("body{}", client.AwaitPush(0).Text);
        Assert.Equal(["nested null", "post null", "promised answered 0", "page answered 0"], results);
        Assert.Equal([0UL], client.Promises(stream).Select(p => p.PushId));
    }

    /// <summary>The client's CANCEL_PUSH of a promise posted from another thread, before its answer: the push stream is
    /// reset, the promised exchange - owed from the post on - is detached, and its answer, given after, is dropped and
    /// frees it.</summary>
    /// <remarks>Tagged Heap=checked: a posted promise not held as owed would be freed by the cancel, and its answer would
    /// then write to freed memory - which the checked allocator sees.</remarks>
    [Fact]
    [Trait("Heap", "checked")]
    [Requirement("RFC9114-7.2.3-2#2")]
    public void TakesTheClientsCancelPushOfAPostedPromise()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => page is not null, what: "the page's handler");

        Exchange? promise = page!.Push("GET", "/posted");
        Assert.NotNull(promise);
        client.Quic.Pump(() => client.Promises(stream).Count == 1, what: "the promise");
        client.CancelPush(0);
        client.AwaitControlTaken();
        client.Quic.Pump(() => client.ResetOf(PushStream(0)) is not null, what: "push 0's reset");
        Assert.Equal(0, promise.Respond(200, "dropped"));
        Assert.Equal(0, page.Respond(200, "page"));
        Assert.Equal("page", client.Await(stream).Text);
        Assert.False(client.PushStreams().ContainsKey(0));
    }

    /// <summary>A promised request's field flagged NEVER_INDEXED keeps QPACK's 'N' bit in the PUSH_PROMISE's section (RFC
    /// 9204 4.5.4: a sensitive value an intermediary must not index), as an answer's does; its neighbour without the flag
    /// has none.</summary>
    [Fact]
    [Requirement("RFC9204-4.5.4-3#1")]
    public void KeepsTheNeverIndexedFlagOfAPromisedField()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        using var server = new TestServer(x =>
        {
            x.PushFlagged("GET", "/secret", ("X-Secret", "s3cr3t", (ushort)Abi.FieldNeverIndexed), ("X-Plain", "plain", (ushort)0))
                ?.Respond(200, "secret");
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        ulong stream = client.Send(H3Client.Request("GET", "/"));
        Assert.Equal(200, client.Await(stream).Code);
        var promise = Assert.Single(client.Promises(stream));
        HpackField secret = promise.Request.Single(f => f.Name == "x-secret");
        HpackField plain = promise.Request.Single(f => f.Name == "x-plain");
        Assert.Equal(Abi.FieldNeverIndexed, secret.Flags & Abi.FieldNeverIndexed);
        Assert.Equal(0, plain.Flags & Abi.FieldNeverIndexed);
    }

    /// <summary>
    /// (M4 step 8c) A push's acknowledgment the core queued in the same packet as the event that ends the push is ignored,
    /// not taken for our control stream's. The client's one packet acknowledges, in sending order, the request stream's
    /// posted PUSH_PROMISE and then the push's whole answer, and stops the request (STOP_SENDING): the core tells the
    /// request's STOP_SENDING first - the request stream joined its list of streams with news first, with the
    /// acknowledgment of the earlier packet - and the push's ACKED after it, both queued before the engine reads either.
    /// The stop ends the request unfinished, so its push is cancelled (CANCEL_PUSH 0: its answer not acknowledged as far
    /// as the engine then knows) and the push stream freed; the ACKED that follows names a stream the engine holds nothing
    /// of. Taken for the control stream's - 8b's first reading of our streams' events, by elimination - its count would
    /// free the CANCEL_PUSH chunk just written while still in flight: the server's datagrams are lost here for a moment,
    /// so the frame goes again, from the chunk.
    /// </summary>
    /// <remarks>Tagged Heap=checked: run_heap's allocator fills freed memory with 0xA5 (MALLOC_PERTURB_), so a chunk freed
    /// early would go again as 0xA5 octets instead of the CANCEL_PUSH, and the client would never read push 0's
    /// cancellation. The client holds its acknowledgments with <see cref="QuicUdpClient.TakeUntil"/> until its stop, so
    /// the stop and the ACK go in one packet, the ACK first (the core's order: the request's STOP_SENDING cannot come
    /// before the push's acknowledgment in one packet of ours, only through the request's earlier packet).</remarks>
    [Fact]
    [Trait("Heap", "checked")]
    [Requirement("RFC9114-7.2.3-3")]
    public void IgnoresALateAcknowledgmentOfACancelledPush()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig();
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/ping")
            {
                x.Respond(200, "pong");
                return;
            }

            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => page is not null, what: "the page's handler");

        // From here the client sends nothing until its stop: the promise's packet, then the answer's, are taken and owed
        // an acknowledgment - the promise's posted first and waited for, so the two never share a packet.
        Exchange? promise = page!.Push("GET", "/style.css");
        Assert.NotNull(promise);
        client.Quic.TakeUntil(() => client.Promises(stream).Count == 1, what: "the posted PUSH_PROMISE");
        string body = new('p', 600);                                // its count past the control stream's few dozen octets
        Assert.Equal(0, promise.Respond(200, body));
        client.Quic.TakeUntil(() => client.PushAnswer(0) is { Fin: true }, what: "the push's whole answer");

        Assert.Equal(0, client.Quic.Connection.StopStream(stream, H3Codes.RequestCancelled));
        int sent = client.Quic.Sent;
        client.Quic.Flush();
        Assert.Equal(sent + 1, client.Quic.Sent);                   // one packet: the ACK of both, then the STOP_SENDING

        // Everything the server sends in the next 20 ms is lost - its answer to that packet, the CANCEL_PUSH's first
        // sending among it - so the frame comes again from its chunk (the server's loss recovery: a probe after ~26 ms).
        ulong until = QuicUdpClient.Now + 20_000;
        client.Quic.DropIncoming = _ => QuicUdpClient.Now < until;
        client.Quic.Pump(() => client.ServerCancels().Count > 0, what: "the CANCEL_PUSH, sent again");
        client.Quic.DropIncoming = null;
        Assert.NotEqual(0, client.Quic.Dropped);
        Assert.Equal([0UL], client.ServerCancels());
        Assert.Equal(body, client.PushAnswer(0)!.Text);
        Assert.Equal(0, page.Respond(200, "page"));                 // owed still: dropped, its detached stream freed
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        Assert.Null(client.Closed);
    }

    /// <summary>
    /// (M4 step 8c) When neither an answer nor the 500 standing in for it fits the client's SETTINGS_MAX_FIELD_SECTION_SIZE
    /// - 190 octets as RFC 9114 4.2.2 counts them: a promise's four pseudo-fields count 176 and fit, a small answer's
    /// three fields 154, the 500's four 209 - the stream fails (H3_INTERNAL_ERROR) and its pushes go with it. /a's handler
    /// promises push 0 and answers it, then answers the page with a field past the limit (refused to it) and returns: the
    /// 500 is refused too, so the request stream is reset, and push 0 - tied to it, its PUSH_PROMISE never written - is
    /// cancelled (CANCEL_PUSH 0) and its stream reset before its answer went. /b's handler promises push 1, defers it and
    /// answers the page; a thread then answers push 1 past the limit: the worker refuses that answer and its 500, so the
    /// push stream fails as a request stream does - CANCEL_PUSH 1 first (RFC9114-7.2.3-3: the stream carried nothing yet,
    /// so its reset alone would name no push), then its reset with H3_INTERNAL_ERROR.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-4.2.2-2")]
    [Requirement("RFC9114-7.2.3-3")]
    public async Task CancelsPushesWhenNothingFitsTheClientsFieldSectionLimit()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        string big = new('b', 100);
        int tooLarge = -(0x3000 + (int)ParseError.HeadTooLarge);    // -(HTTPASM_ERROR_RULE + the rule): refused to the caller
        var codes = new ConcurrentQueue<int>();
        Task? answering = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/a")
            {
                Exchange? p = x.Push("GET", "/x");
                Assert.NotNull(p);
                codes.Enqueue(p.Respond(200, "pushed"));
                codes.Enqueue(x.Respond(200, "page", ("x-big", big)));
            }
            else if (x.Target == "/b")
            {
                Exchange? p = x.Push("GET", "/x");
                Assert.NotNull(p);
                Assert.Equal(0, p.Defer());
                codes.Enqueue(x.Respond(200, "page"));
                answering = Task.Factory.StartNew(() => codes.Enqueue(p.Respond(200, "pushed", ("x-big", big))), ct,
                    TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }
            else
            {
                x.Respond(200, "pong");
            }
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9, (H3.MaxFieldSectionSize, 190));

        H3Answer a = client.Await(client.Send(H3Client.Request("GET", "/a")));
        Assert.Equal((ulong)H3Codes.InternalError, a.Reset);
        Assert.Empty(a.Frames);                                     // nothing of the page, nor its promise, went
        client.Quic.Pump(() => client.ServerCancels().Count == 1 && client.ResetOf(PushStream(0)) is not null,
            what: "push 0's cancellation");
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(PushStream(0)));
        Assert.Null(client.PushAnswer(0));                          // reset before anything of it was sent

        ulong b = client.Send(H3Client.Request("GET", "/b"));
        H3Answer page = client.Await(b);
        Assert.Equal("page", page.Text);
        Assert.Equal([1UL], client.Promises(b).Select(p => p.PushId));
        client.Quic.Pump(() => client.ServerCancels().Count == 2 && client.ResetOf(PushStream(1)) is not null,
            what: "push 1's failure");
        Assert.Equal([0UL, 1UL], client.ServerCancels());
        Assert.Equal((ulong)H3Codes.InternalError, client.ResetOf(PushStream(1)));
        Assert.Null(client.PushAnswer(1));
        await answering!.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal([0, tooLarge, 0, 0], codes);                   // the posted answer taken: the worker refused it
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);
        Assert.Null(client.Closed);
    }

    /// <summary>
    /// (M4 step 8c) A posted promise waits for a segment: on a server of one segment a stream (config.segments 1), a
    /// request that asked for 100 (Continue) holds its stream's segment with the 100 until the client acknowledges it -
    /// the head came alone and the body after, and the client acknowledges nothing meanwhile - so the PUSH_PROMISE a
    /// thread posts on the deferred page is refused its write (no segment free) and waits, while the push's answer goes
    /// on its own stream; the client's acknowledgment of the 100 writes the promise, and the page's answer comes after it.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.6-12")]
    public void WritesAPostedPromiseOnceTheContinueIsAcknowledged()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = PushConfig(segments: 1);
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/ping")
            {
                x.Respond(200, "pong");
                return;
            }

            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);

        // The head alone, then the body in a datagram of its own: 100 (Continue) is owed only before the body begins.
        ulong stream = client.NewStream();
        client.Write(stream, client.Headers(stream, H3Client.Request("POST", "/upload", ("expect", "100-continue"))));
        client.Quic.Flush();
        client.Write(stream, H3Wire.Frame(H3.Data, "body"u8.ToArray()), fin: true);
        client.Quic.Flush();
        client.Quic.TakeUntil(() => page is not null && client.Answer(stream).Interim.Count == 1,
            what: "the 100 and the page's handler");

        Exchange? promise = page!.Push("GET", "/style.css");
        Assert.NotNull(promise);                                    // posted: the 100 holds the stream's one segment
        Assert.Equal(0, promise.Respond(200, "body{}"));            // posted after it: on a stream of its own
        client.Quic.TakeUntil(() => client.PushAnswer(0) is { Fin: true }, what: "the push's answer");
        Assert.Empty(client.Promises(stream));                      // taken before the answer, still waiting

        client.Quic.Pump(() => client.Promises(stream).Count == 1, what: "the promise, once the 100 is acknowledged");
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/ping")).Code);     // the promise's acknowledgment taken
        Assert.Equal(0, page.Respond(200, "page"));
        H3Answer answer = client.Await(stream);
        Assert.Equal([100], answer.Interim);
        Assert.Equal([H3.Headers, H3.PushPromise, H3.Headers, H3.Data], answer.Frames);
        Assert.Equal("page", answer.Text);
        Assert.Equal("body{}", client.PushAnswer(0)!.Text);
    }

    /// <summary>
    /// (M4 step 8c) A CANCEL_PUSH waits for a segment on the control stream: on a server of one segment a stream
    /// (config.segments 1), the stop's GOAWAY holds the control stream's segment until the client acknowledges it, so a
    /// push refused meanwhile - httpasm_exchange_refuse from the test's thread on a deferred promise - has its CANCEL_PUSH
    /// refused the write, waiting, while its push stream is reset at once; the GOAWAY's acknowledgment writes it. The stop
    /// then ends once the page is answered.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-7.2.3-3")]
    public async Task WritesACancelPushOnceTheGoawayIsAcknowledged()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig(segments: 1);
        Exchange? page = null, promise = null;
        using var server = new TestServer(x =>
        {
            promise = x.Push("GET", "/style.css");
            Assert.NotNull(promise);
            Assert.Equal(0, promise.Defer());
            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1, edit: quic.Options());
        using H3Client client = PushClient(server.Port);
        Ready(client, 9);
        client.AwaitSettings();                                     // the control stream came: the GOAWAY will follow on it
        ulong stream = client.Send(H3Client.Request("GET", "/"));
        client.Quic.Pump(() => page is not null && client.Promises(stream).Count == 1, what: "the page and its promise");

        Task stop = server.StopInBackground(ct);
        client.Quic.TakeUntil(() => client.ServerControl().Events.Any(e => e.Type == H3.Goaway), what: "the GOAWAY");
        Assert.Equal(0, promise!.Refuse(503));                      // posted: its CANCEL_PUSH finds the GOAWAY's segment taken
        client.Quic.TakeUntil(() => client.ResetOf(PushStream(0)) is not null, what: "the push stream's reset");
        Assert.Empty(client.ServerCancels());

        client.Quic.Pump(() => client.ServerCancels().Count == 1, what: "the CANCEL_PUSH, once the GOAWAY is acknowledged");
        Assert.Equal([0UL], client.ServerCancels());
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(PushStream(0)));
        Assert.Equal(0, page!.Respond(200, "page"));
        Assert.Equal("page", client.Await(stream).Text);
        client.Quic.Pump(() => client.Closed is not null, what: "the stop's close");
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal((ulong)H3Codes.NoError, client.Closed!.A);
    }

    /// <summary>
    /// A push made after the stop, on an exchange deferred across it: the stop's grace ended with the page owed, so the
    /// connection is a zombie and the worker is gone - the promise, the promised exchange's answer and the page's answer
    /// all wait in its queue until the server is destroyed. drain_queues takes them in posting order: the promise counts
    /// the promised answer owed and detaches its stream (ha_h3_promised, the connection a zombie), that answer frees the
    /// stream (ha_h3_drop), the page's frees its own and then the zombie, once.
    /// </summary>
    /// <remarks>Tagged Heap=checked, so run-linux.sh's run_heap runs it again under glibc's checked allocator: a promise
    /// taken for an answer would free the zombie at its first answer, which the next would read and free again.</remarks>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]
    public async Task DrainsAPromiseMadeAfterTheStop()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using QuicServerConfig quic = PushConfig();
        Exchange? parked = null;
        var server = new TestServer(x =>
        {
            parked = x;
            x.Defer();
        }, workers: 1, edit: quic.Options());
        try
        {
            using H3Client client = PushClient(server.Port);
            client.LeaveOpen = true;                                // the client gone: the stop's grace ends with the page owed
            Ready(client, 9);
            client.Send(H3Client.Request("GET", "/page"));
            client.Quic.Pump(() => parked is not null, what: "the page's handler");
            Pause.AtLeast(50);                                      // its handler's Defer returned

            await server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);

            Exchange? promise = parked!.Push("GET", "/style.css");
            Assert.NotNull(promise);                                // posted: no worker runs to judge it
            Assert.Equal(0, promise.Respond(200, "body{}"));        // queued behind the promise
            Assert.Equal(0, parked.Respond(200, "page"));           // queued last
        }
        finally
        {
            server.Dispose();                                       // drain_queues: the promise, both answers, the zombie
        }
    }
}
