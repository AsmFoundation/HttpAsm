// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using static HttpAsm.Tests.H2Connection;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 8) HTTP/2 server push (RFC 9113 8.4): httpasm_exchange_push promises a response on the exchange's stream -
/// PUSH_PROMISE with the promised request's field block, under a new even stream id - and the promised exchange is
/// answered like any other, its response on the promised stream. Every frame the server sends is held to the sending
/// rules by <see cref="H2Connection"/> (a PUSH_PROMISE only on a stream the client opened and the server has not ended,
/// never after the client's ENABLE_PUSH 0 took effect, its promised id even and rising; pushed streams within the
/// client's concurrency limit), so every test here proves those too.
/// </summary>
public sealed class H2PushTests
{
    /// <summary>HTTPASM_REQUEST_PUSHED (httpasm.h).</summary>
    private const uint RequestPushed = 0x0200;

    /// <summary>SETTINGS_ENABLE_PUSH's, SETTINGS_MAX_CONCURRENT_STREAMS's and SETTINGS_INITIAL_WINDOW_SIZE's identifiers
    /// (RFC 9113 6.5.2).</summary>
    private const int EnablePush = 2, MaxConcurrentStreams = 3, InitialWindowSize = 4;

    /// <summary>The pushes the server holds a connection at once (HA_H2_PUSHES, driver.inc).</summary>
    private const int OwnPushLimit = 32;

    /// <summary>A GOAWAY's payload: last stream 0, NO_ERROR.</summary>
    private static readonly byte[] Goodbye = new byte[8];

    /// <summary>
    /// A handler that pushes a stylesheet before answering the page: the PUSH_PROMISE goes on the page's stream before its
    /// answer (RFC9113-8.4.1-5), promising stream 2 - even, a new stream of the server's (5.1.1, 6.6) - with a complete
    /// request: :method GET (safe and cacheable), :scheme and :authority the page's own (the authority one the client
    /// took the server for: 8.4-8), :path, then the caller's field lower-cased; the pushed response comes on stream 2. The
    /// promised exchange's view is that request, version 20, marked pushed, with no body and no trailers. (The client's
    /// rules hold the rest: no padding, so its octets are trivially zero (6.6-4.8#1); nothing but HEADERS on the promised
    /// stream until its HEADERS went (5.1-7.4.4: "reserved (local)").)
    /// </summary>
    /// <remarks>(M4 step 8c) Tagged Heap=checked: its handler answers the promise at once, which closes the promised
    /// stream while the handler still runs (a promised stream has no request to wait for: HSF_END_RECEIVED from its
    /// making), and HSF_IN_HANDLER makes that close detach it for h2_settle to free after the handler. Mutation testing's
    /// PU7 left the stream unmarked: freed at once, still on h2.promises, which h2_settle then walked - freed memory that
    /// only the checked allocator's MALLOC_PERTURB_ makes visible (a fault, or a second free). Exchange copies the
    /// request when it is made, so nothing this test reads afterwards is the library's.</remarks>
    [Fact]
    [Trait("Heap", "checked")]
    [Requirement("RFC9113-8.4-5#1", "RFC9113-8.4-8#1", "RFC9113-8.4.1-4#1", "RFC9113-8.4.1-4#2", "RFC9113-8.4.1-5",
        "RFC9113-8.4.1-8", "RFC9113-6.6-4.4", "RFC9113-6.6-4.8#1", "RFC9113-6.6-7#1", "RFC9113-6.6-11#1", "RFC9113-6.6-11#2",
        "RFC9113-5.1.1-1#2", "RFC9113-5.1.1-2#1", "RFC9113-5.1-7.4.4")]
    public void PromisesBeforeTheAnswer()
    {
        Platform.RequireLinuxX64();
        Exchange? promised = null;
        using var server = new TestServer(x =>
        {
            promised = x.Push("GET", "/style.css", fields: ("Accept", "text/css"));
            Assert.NotNull(promised);
            Assert.Equal(0, promised.Respond(200, "body{}", ("content-type", "text/css")));
            x.Respond(200, "<html>");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        H2Frame first = c.Expect(PushPromise);
        Assert.Equal(1, first.Stream);
        Assert.Equal([2], c.PromiseOrder);
        Assert.Equal(1, c.PromisedOn[2]);
        Assert.Equal([(":method", "GET"), (":scheme", "http"), (":authority", "127.0.0.1"), (":path", "/style.css"), ("accept", "text/css")],
            c.Promised[2].Select(f => (f.Name, f.Value)));
        H2Response page = c.ReadResponse(1);
        Assert.Equal(200, page.Status);
        Assert.Equal("<html>", Encoding.UTF8.GetString(page.Body));
        H2Response style = c.ReadResponse(2);
        Assert.Equal(200, style.Status);
        Assert.Equal("body{}", Encoding.UTF8.GetString(style.Body));
        Assert.Equal("text/css", style.Fields.Single(f => f.Name == "content-type").Value);

        Assert.NotNull(promised);
        Assert.Equal(("GET", "/style.css", "127.0.0.1", "http", 20), (promised.Method, promised.Target, promised.Authority, promised.Scheme, promised.Version));
        Assert.Equal(RequestPushed, promised.Flags & RequestPushed);
        Assert.Equal([("accept", "text/css")], promised.Fields.Select(f => (f.Name, f.Value)));
        Assert.Empty(promised.Body);
        Assert.Empty(promised.Trailers);
    }

    /// <summary>Promised streams are numbered 2, 4, 6 ... in the order promised, across the client's streams - each a valid
    /// new stream of the server's, above every one before (RFC9113-5.1.1-2#1, 6.6-4.4) - and each answers its own
    /// promised request.</summary>
    [Fact]
    [Requirement("RFC9113-5.1.1-2#1", "RFC9113-6.6-4.4", "RFC9113-6.6-11#3")]
    public void NumbersPromisedStreamsEvenAndRising()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            int pushes = x.Target == "/three" ? 3 : 1;
            for (int i = 0; i < pushes; i++)
            {
                Exchange? p = x.Push("GET", $"{x.Target}/{i}");
                Assert.NotNull(p);
                p.Respond(200, p.Target);
            }

            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/three");
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendRequest(3, path: "/one");
        Assert.Equal(200, c.ReadResponse(3).Status);
        Assert.Equal([2, 4, 6, 8], c.PromiseOrder);
        Assert.Equal([1, 1, 1, 3], c.PromiseOrder.Select(id => c.PromisedOn[id]));
        foreach (int id in c.PromiseOrder)
        {
            Assert.Equal(c.Promised[id].Single(f => f.Name == ":path").Value, Encoding.UTF8.GetString(c.ReadResponse(id).Body));
        }
    }

    /// <summary>
    /// A client that disabled push (SETTINGS_ENABLE_PUSH 0) gets no PUSH_PROMISE (RFC9113-6.5.2-2.4.1#1, 6.6-9#1): from its
    /// first SETTINGS, or from a later one - applied before the frames after it, so a request sent after the SETTINGS
    /// is pushed nothing - and pushes resume when it turns push on again. The handler's push answers NULL meanwhile, and
    /// the request is answered as ever.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.5.2-2.4.1#1", "RFC9113-6.6-9#1")]
    public void PromisesNothingWhileTheClientRefusesPush()
    {
        Platform.RequireLinuxX64();
        var pushed = new ConcurrentQueue<bool>();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/style.css");
            pushed.Enqueue(p is not null);
            p?.Respond(200, "css");
            x.Respond(200, "page");
        }, workers: 1);

        using (var off = new H2Connection(server.Port, true, (EnablePush, 0u)))
        {
            off.SendRequest(1);
            Assert.Equal(200, off.ReadResponse(1).Status);
            Assert.Empty(off.PromiseOrder);
        }

        using var c = new H2Connection(server.Port);
        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendSettings((EnablePush, 0u));
        c.SendRequest(3);
        Assert.Equal(200, c.ReadResponse(3).Status);
        c.SendSettings((EnablePush, 1u));
        c.SendRequest(5);
        Assert.Equal(200, c.ReadResponse(5).Status);
        Assert.Equal([false, true, false, true], pushed);
        Assert.Equal([2, 4], c.PromiseOrder);
        Assert.Equal([1, 5], c.PromiseOrder.Select(id => c.PromisedOn[id]));
    }

    /// <summary>
    /// The client's SETTINGS_MAX_CONCURRENT_STREAMS bounds the streams the server opens (RFC9113-5.1.2-3#1, 8.4.2): with 1,
    /// a second push while the first is promised and unanswered is refused - a promised stream counts, as it opens at its
    /// HEADERS -, and once the first is answered and ended the next is taken; with 0, none is.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.1.2-3#1")]
    public void KeepsWithinTheClientsStreamLimit()
    {
        Platform.RequireLinuxX64();
        var pushed = new ConcurrentQueue<bool>();
        using var server = new TestServer(x =>
        {
            Exchange? a = x.Push("GET", "/a");
            pushed.Enqueue(a is not null);
            Exchange? b = x.Push("GET", "/b");
            pushed.Enqueue(b is not null);
            b?.Respond(200, "b");
            a?.Respond(200, "a");                      // ends the first promised stream (a short body: no window waits)
            Exchange? c = x.Push("GET", "/c");
            pushed.Enqueue(c is not null);
            c?.Respond(200, "c");
            x.Respond(200, "page");
        }, workers: 1);

        using (var one = new H2Connection(server.Port, true, (MaxConcurrentStreams, 1u)))
        {
            one.SendRequest(1);
            Assert.Equal(200, one.ReadResponse(1).Status);
            Assert.Equal([2, 4], one.PromiseOrder);
            Assert.Equal(["/a", "/c"], one.PromiseOrder.Select(id => one.Promised[id].Single(f => f.Name == ":path").Value));
            Assert.Equal("a", Encoding.UTF8.GetString(one.ReadResponse(2).Body));
            Assert.Equal("c", Encoding.UTF8.GetString(one.ReadResponse(4).Body));
        }

        using (var none = new H2Connection(server.Port, true, (MaxConcurrentStreams, 0u)))
        {
            none.SendRequest(1);
            Assert.Equal(200, none.ReadResponse(1).Status);
            Assert.Empty(none.PromiseOrder);
        }

        Assert.Equal([true, false, true, false, false, false], pushed);
    }

    /// <summary>
    /// The server's own limit: 32 promised streams a connection at once (HA_H2_PUSHES), whatever the client allows - the
    /// 33rd push is refused while the 32 wait for their answers - and the client's own streams keep their room meanwhile:
    /// 100 of them deferred beside the 32 pushes are all taken (none REFUSED_STREAM), the 101st refused as ever. Once the
    /// pushes are answered and ended, pushing works again.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.1.2-3#2")]
    public void HoldsItsOwnPushLimitBesideTheClientsStreams()
    {
        Platform.RequireLinuxX64();
        var held = new ConcurrentQueue<Exchange>();
        var pushedLater = new ConcurrentQueue<bool>();
        int refusedPushes = 0;
        using var server = new TestServer(x =>
        {
            switch (x.Target)
            {
                case "/many":
                    for (int i = 0; i <= OwnPushLimit; i++)
                    {
                        Exchange? p = x.Push("GET", $"/r{i}");
                        if (p is null)
                        {
                            refusedPushes++;
                            continue;
                        }

                        Assert.Equal(0, p.Defer());
                        held.Enqueue(p);
                    }

                    x.Respond(200, "many");
                    break;
                case "/hold":
                    Assert.Equal(0, x.Defer());
                    held.Enqueue(x);
                    break;
                default:
                    Exchange? after = x.Push("GET", "/after");
                    pushedLater.Enqueue(after is not null);
                    after?.Respond(200, "after");
                    x.Respond(200, "page");
                    break;
            }
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/many");
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Equal(1, refusedPushes);
        Assert.Equal(OwnPushLimit, c.PromiseOrder.Count);
        for (int i = 0; i < 100; i++)
        {
            c.SendRequest(3 + 2 * i, path: "/hold");
        }

        Assert.True(SpinWait.SpinUntil(() => held.Count == OwnPushLimit + 100, TimeSpan.FromSeconds(10)), $"{held.Count} held");
        c.SendRequest(203, path: "/hold");
        Assert.Equal(RefusedStream, c.ExpectReset(203));
        foreach (Exchange x in held)
        {
            Assert.Equal(0, x.Respond(200, "done"));
        }

        foreach (int id in c.PromiseOrder)
        {
            Assert.Equal("done", Encoding.UTF8.GetString(c.ReadResponse(id).Body));
        }

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(200, c.ReadResponse(3 + 2 * i).Status);
        }

        c.SendRequest(205);
        Assert.Equal(200, c.ReadResponse(205).Status);
        Assert.Equal([true], pushedLater);
    }

    /// <summary>
    /// After the client's GOAWAY no stream of the server's opens (RFC 9113 6.8): a push in the handler of a request the
    /// client sent before it is refused, and a promise posted from another thread meanwhile is cancelled by the worker -
    /// no PUSH_PROMISE goes, the promised exchange's answer is dropped - while the requests themselves are answered.
    /// </summary>
    [Fact]
    public void PromisesNothingAfterTheClientsGoaway()
    {
        Platform.RequireLinuxX64();
        var pushed = new ConcurrentQueue<bool>();
        Exchange? parked = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/park")
            {
                Assert.Equal(0, x.Defer());
                parked = x;
                return;
            }

            Exchange? p = x.Push("GET", "/in-handler");
            pushed.Enqueue(p is not null);
            p?.Respond(200, "never");
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        // A request whose handler runs after the GOAWAY: its HEADERS before, its END_STREAM after.
        c.SendRequest(1, endStream: false);
        c.SendRequest(3, path: "/park");
        c.SendFrame(GoAway, 0, 0, Goodbye);
        c.SendFrame(Data, EndStream, 1, []);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.True(SpinWait.SpinUntil(() => parked is not null, TimeSpan.FromSeconds(10)));
        Exchange? late = parked!.Push("GET", "/posted");
        Assert.NotNull(late);                           // posted: the worker refuses it, not this thread
        Assert.Equal(0, late.Respond(200, "dropped"));
        Assert.Equal(0, parked.Respond(200, "parked"));
        Assert.Equal("parked", Encoding.UTF8.GetString(c.ReadResponse(3).Body));
        Assert.Equal([false], pushed);
        Assert.Empty(c.PromiseOrder);
    }

    /// <summary>
    /// What is no promise is refused before anything is sent (NULL, no PUSH_PROMISE): a method that is not safe and
    /// cacheable - POST, PUT, a lower-case "get" (methods are case-sensitive: not GET) - (RFC9113-8.4-5#1, 8.4.1-4#2); a
    /// request announcing content (Content-Length, even 0) or expecting a 100 (RFC 9113 8.4: a promise has no content); a
    /// field the request rules refuse - a connection-specific one, TE other than "trailers", a pseudo-field among the
    /// fields, a value with a CR - (8.4.1-4#1: a valid and complete request); a missing or empty method, target,
    /// authority or scheme, an authority with userinfo, a target with a space. A HEAD is a promise, and field names are
    /// lower-cased as they go. Nor does a push go on an exchange already answered, or on a promised one (only a client's
    /// request pushes).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.4-5#1", "RFC9113-8.4.1-4#1", "RFC9113-8.4.1-4#2")]
    public void RefusesWhatIsNoPromise()
    {
        Platform.RequireLinuxX64();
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
            Refused("userinfo", x.PushRaw("GET", "/x", authority: "user@127.0.0.1"));
            Refused("space", x.PushRaw("GET", "/x y"));
            Exchange? head = x.Push("HEAD", "/head", fields: ("Accept-Encoding", "gzip"));
            Assert.NotNull(head);
            Refused("on a promised exchange", head.PushRaw("GET", "/nested"));
            head.Respond(200, "ignored for HEAD");
            x.Respond(200, "page");
            Refused("answered", x.PushRaw("GET", "/late"));
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Empty(refused);
        Assert.Equal([2], c.PromiseOrder);
        Assert.Equal([(":method", "HEAD"), (":scheme", "http"), (":authority", "127.0.0.1"), (":path", "/head"), ("accept-encoding", "gzip")],
            c.Promised[2].Select(f => (f.Name, f.Value)));
        H2Response head = c.ReadResponse(2);
        Assert.Equal(200, head.Status);
        Assert.Empty(head.Body);
    }

    /// <summary>A promise names the authority and scheme the caller gives (a server authoritative for more than one origin
    /// may push for each: RFC9113-8.4-8#1 makes that the caller's duty) in place of the request's own.</summary>
    [Fact]
    [Requirement("RFC9113-8.4-8#1")]
    public void NamesTheCallersAuthorityAndScheme()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/font.woff2", "static.example:8443", "https");
            Assert.NotNull(p);
            Assert.Equal(("static.example:8443", "https"), (p.Authority, p.Scheme));
            p.Respond(200, "font");
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Equal([(":method", "GET"), (":scheme", "https"), (":authority", "static.example:8443"), (":path", "/font.woff2")],
            c.Promised[2].Select(f => (f.Name, f.Value)));
        Assert.Equal("font", Encoding.UTF8.GetString(c.ReadResponse(2).Body));
    }

    /// <summary>A promised exchange deferred in the handler is answered later from another thread, as any deferred one: the
    /// promise went before the page's answer, and the pushed response follows whenever it comes.</summary>
    [Fact]
    public void AnswersAPromiseFromAnotherThread()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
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
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Equal([2], c.PromiseOrder);
        Assert.True(c.QuietFor(100));                   // the pushed answer waits for its thread
        gate.Set();
        Assert.Equal("later", Encoding.UTF8.GetString(c.ReadResponse(2).Body));
    }

    /// <summary>
    /// A push from another thread after a defer: the promise is posted, the worker writing it before every answer posted
    /// after it - the page's own among them, so the PUSH_PROMISE still precedes the page's HEADERS (RFC9113-8.4.1-5) - and
    /// the promised exchange comes back deferred, answered from that thread too.
    /// </summary>
    /// <exception cref="IOException">The server closed the connection before the four frames came.</exception>
    [Fact]
    [Requirement("RFC9113-8.4.1-5")]
    public void PushesFromAnotherThread()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var results = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            _ = Task.Factory.StartNew(() =>
            {
                Exchange? p = x.Push("GET", "/posted", fields: ("x-from", "thread"));
                results.Enqueue(p is null ? -1 : 0);
                if (p is not null)
                {
                    Assert.Equal(RequestPushed, p.Flags & RequestPushed);
                    results.Enqueue(p.Defer());             // deferred already: -EINVAL
                    results.Enqueue(x.Respond(200, "page"));
                    results.Enqueue(p.Respond(200, "posted"));
                }
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        var order = new List<(int Type, int Stream)>();
        while (order.Count(f => (f.Type is Headers or Data)) < 4)
        {
            H2Frame frame = c.ReadFrame() ?? throw new IOException("closed");
            if (frame.Type is PushPromise or Headers or Data)
            {
                order.Add((frame.Type, frame.Stream));
            }
        }

        Assert.Equal((PushPromise, 1), order[0]);
        Assert.Equal([(":method", "GET"), (":scheme", "http"), (":authority", "127.0.0.1"), (":path", "/posted"), ("x-from", "thread")],
            c.Promised[2].Select(f => (f.Name, f.Value)));
        Assert.True(SpinWait.SpinUntil(() => results.Count == 4, TimeSpan.FromSeconds(10)));
        Assert.Equal([0, -22, 0, 0], results);
    }

    /// <summary>A promised exchange the handler neither answers nor defers is cancelled when the handler returns - the
    /// promise will not be kept: RST_STREAM CANCEL on its stream (RFC 9113 8.4.2) - and the page is answered.</summary>
    [Fact]
    public void CancelsAPromiseLeftUnanswered()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            Assert.NotNull(x.Push("GET", "/forgotten"));
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);    // answered in the handler: before the cancel
        Assert.Equal(Cancel, BinaryPrimitives.ReadUInt32BigEndian(c.ExpectOn(RstStream, 2).Payload));
        c.SendRequest(3);                               // the connection goes on
        Assert.Equal(200, c.ReadResponse(3).Status);
    }

    /// <summary>httpasm_exchange_refuse on a promised exchange cancels the push (RST_STREAM CANCEL: REFUSED_STREAM's "send
    /// it again" means nothing for a request the client never sent), in the handler and from another thread.</summary>
    [Fact]
    public void RefusingAPromiseCancelsIt()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x =>
        {
            Exchange? now = x.Push("GET", "/now");
            Assert.NotNull(now);
            Assert.Equal(0, now.Refuse(503));
            Exchange? later = x.Push("GET", "/later");
            Assert.NotNull(later);
            Assert.Equal(0, later.Defer());
            _ = Task.Factory.StartNew(() => later.Refuse(503), ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Equal(Cancel, BinaryPrimitives.ReadUInt32BigEndian(c.ExpectOn(RstStream, 2).Payload));
        Assert.Equal(Cancel, BinaryPrimitives.ReadUInt32BigEndian(c.ExpectOn(RstStream, 4).Payload));
    }

    /// <summary>
    /// A client refusing a push resets its stream (RFC 9113 8.4.2: CANCEL, for a resource it holds already): the stream
    /// closes, an answer still owed to it is dropped (respond answers 0, nothing goes), and such resets are no flood -
    /// 200 of them, more than the rapid-reset rule's floor of 128 and more than half the streams the client opened, end
    /// nothing (the rule counts the client's own streams' resets alone: a push's frees a slot of the server's).
    /// </summary>
    [Fact]
    public void TakesTheClientsRefusalOfAPush()
    {
        Platform.RequireLinuxX64();
        var held = new ConcurrentQueue<Exchange>();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/refused");
            Assert.NotNull(p);
            if (x.Target == "/defer")
            {
                Assert.Equal(0, p.Defer());
                held.Enqueue(p);
            }
            else
            {
                p.Respond(200, new byte[1000]);         // waits for window: 10 octets go
            }

            x.Respond(200, "ok");
        }, workers: 1);
        using var c = new H2Connection(server.Port, true, (InitialWindowSize, 10u));

        c.SendRequest(1, path: "/defer");
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendU32(RstStream, 2, Cancel);
        c.SendRequest(3);                               // after the reset: the server took it before this request
        Assert.Equal(200, c.ReadResponse(3).Status);
        Assert.True(held.TryDequeue(out Exchange? dropped));
        Assert.Equal(0, dropped.Respond(200, "dropped"));
        for (int i = 0; i < 200; i++)
        {
            int stream = 5 + 2 * i;
            c.SendRequest(stream);
            Assert.Equal(200, c.ReadResponse(stream).Status);
            c.SendU32(RstStream, c.PromiseOrder[^1], Cancel);
        }

        c.SendRequest(405);
        Assert.Equal(200, c.ReadResponse(405).Status);
        Assert.Equal(203, c.PromiseOrder.Count);        // one push for each of the 203 requests
        Assert.Null(c.LastGoAwayStream);
    }

    /// <summary>
    /// The client's frames on a promised stream, as its states say (RFC 9113 5.1): "reserved (local)" - promised, not
    /// answered yet - takes WINDOW_UPDATE and PRIORITY (5.1-7.4.5#1), and DATA there is a connection error PROTOCOL_ERROR
    /// (5.1-7.4.5#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.1-7.4.5#1", "RFC9113-5.1-7.4.5#2")]
    public void RefusesDataOnAReservedStream()
    {
        Platform.RequireLinuxX64();
        var held = new ConcurrentQueue<Exchange>();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/reserved");
            Assert.NotNull(p);
            Assert.Equal(0, p.Defer());
            held.Enqueue(p);
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendU32(WindowUpdate, 2, 100);
        c.SendFrame(Priority, 0, 2, [0, 0, 0, 1, 16]);
        c.SendFrame(Ping, 0, 0, new byte[8]);
        Assert.Equal(Ping, c.Expect(Ping).Type);        // both taken: the connection lives
        c.SendFrame(Data, 0, 2, [1, 2, 3]);
        Assert.Equal(ProtocolError, c.ExpectGoAway());
        Assert.True(held.TryDequeue(out Exchange? p));
        Assert.Equal(0, p.Respond(200, "dropped"));
    }

    /// <summary>A promised stream whose HEADERS went is half-closed (remote) for the server: DATA on it is a stream error
    /// STREAM_CLOSED (RFC9113-5.1-7.12.2), as on a finished request's stream, and the connection goes on.</summary>
    [Fact]
    [Requirement("RFC9113-5.1-7.12.2")]
    public void RefusesDataOnAnAnsweringPushedStream()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/answering");
            Assert.NotNull(p);
            p.Respond(200, new byte[100]);              // HEADERS, 10 octets of DATA, the rest waits for window
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port, true, (InitialWindowSize, 10u));

        c.SendRequest(1);
        Assert.Equal(Headers, c.ExpectOn(Headers, 2).Type);
        c.SendFrame(Data, 0, 2, [1]);
        Assert.Equal(StreamClosed, BinaryPrimitives.ReadUInt32BigEndian(c.ExpectOn(RstStream, 2).Payload));
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendRequest(3);
        Assert.Equal(200, c.ReadResponse(3).Status);
    }

    /// <summary>
    /// Frames on an even stream the server never promised are on an idle stream (RFC 9113 5.1: ids only rise, so every
    /// even id at or past the next promise is idle): WINDOW_UPDATE and RST_STREAM there are connection errors
    /// PROTOCOL_ERROR (5.1-7.2.4#1), as they were before push for every even id past the client's last stream - and a
    /// HEADERS on an even id is the client opening a server's stream, a PROTOCOL_ERROR too (5.1.1-1#1). An even stream
    /// promised and closed since is no idle one: its WINDOW_UPDATE and RST_STREAM are a closed stream's, nothing - which
    /// a PING's answer proves before the idle stream's frame goes (M4 step 8c: mutation testing's HI3 inverted the even
    /// ids' rule, so stream 2's frames drew the GOAWAY, and the last GOAWAY this test reads passed it all the same).
    /// </summary>
    /// <param name="frame">Which frame on the idle even stream.</param>
    [Theory]
    [InlineData("window")]
    [InlineData("reset")]
    [InlineData("headers")]
    [Requirement("RFC9113-5.1-7.2.4#1")]
    public void RefusesFramesOnIdleEvenStreams(string frame)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/one");
            Assert.NotNull(p);
            p.Respond(200, "one");
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Equal("one", Encoding.UTF8.GetString(c.ReadResponse(2).Body));
        c.SendU32(WindowUpdate, 2, 100);                // a closed promised stream: frames in flight are fine
        c.SendU32(RstStream, 2, Cancel);
        c.SendFrame(Ping, 0, 0, new byte[8]);           // the connection goes on: the PING's answer comes, no GOAWAY first
        Assert.NotEqual(0, c.Expect(Ping, 0).Flags & Ack);
        switch (frame)
        {
            case "window":
                c.SendU32(WindowUpdate, 4, 100);
                break;
            case "reset":
                c.SendU32(RstStream, 4, Cancel);
                break;
            default:
                c.SendFrame(Headers, EndHeaders | EndStream, 4, c.RequestBlock());
                break;
        }

        Assert.Equal(ProtocolError, c.ExpectGoAway());
    }

    /// <summary>A pushed body is flow-controlled as any answer's: on the promised stream's own window (the client's
    /// SETTINGS_INITIAL_WINDOW_SIZE), the rest sent as the client's WINDOW_UPDATE for that stream opens it.</summary>
    [Fact]
    public void FlowControlsAPushedBody()
    {
        Platform.RequireLinuxX64();
        byte[] body = [.. Enumerable.Range(0, 25).Select(i => (byte)i)];
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/body");
            Assert.NotNull(p);
            p.Respond(200, body);
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port, true, (InitialWindowSize, 10u));

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        H2Frame first = c.ExpectOn(Data, 2);           // read past by stream 1's response: kept for stream 2
        Assert.Equal(body[..10], first.Payload);
        Assert.Equal(0, first.Flags & EndStream);
        c.SendU32(WindowUpdate, 2, 15);
        H2Frame rest = c.ExpectOn(Data, 2);
        Assert.Equal(body[10..], rest.Payload);
        Assert.Equal(EndStream, rest.Flags & EndStream);
    }

    /// <summary>A promise whose field block passes the client's frame size goes on as CONTINUATION frames on the same
    /// stream - here two, the first not the last - nothing between them (RFC9113-6.6-6.4.2#1, 4.3), and decodes
    /// whole.</summary>
    [Fact]
    [Requirement("RFC9113-6.6-6.4.2#1")]
    public void ContinuesALargePromise()
    {
        Platform.RequireLinuxX64();
        string big = new('v', 40000);                   // past two frames of 16,384: PUSH_PROMISE and two CONTINUATIONs
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/big", fields: ("x-big", big));
            Assert.NotNull(p);
            p.Respond(200, "big");
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        H2Frame promise = c.Expect(PushPromise, 1);
        Assert.Equal(0, promise.Flags & EndHeaders);
        H2Frame middle = c.Expect(Continuation, 1);
        Assert.Equal(0, middle.Flags & EndHeaders);
        H2Frame continuation = c.Expect(Continuation, 1);
        Assert.Equal(EndHeaders, continuation.Flags & EndHeaders);
        Assert.Equal(big, c.Promised[2].Single(f => f.Name == "x-big").Value);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Equal("big", Encoding.UTF8.GetString(c.ReadResponse(2).Body));
    }

    /// <summary>A client's PUSH_PROMISE is a connection error PROTOCOL_ERROR whatever its stream (RFC9113-8.4-10: a client
    /// cannot push) - on stream 0 too, which RFC9113-6.6-7#2 makes one for any recipient.</summary>
    /// <param name="stream">The stream the client's PUSH_PROMISE names: 0, or a request's.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [Requirement("RFC9113-6.6-7#2", "RFC9113-8.4-10")]
    public void RefusesAClientsPushPromise(int stream)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "page"), workers: 1);
        using var c = new H2Connection(server.Port);

        if (stream != 0)
        {
            c.SendRequest(stream, endStream: false);
        }

        c.SendFrame(PushPromise, EndHeaders, stream, [0, 0, 0, 2, 0x82]);  // promising stream 2: ":method GET", indexed
        Assert.Equal(ProtocolError, c.ExpectGoAway());
    }

    /// <summary>HTTP/1.1 has no push: httpasm_exchange_push answers NULL, and the request is answered as ever.</summary>
    [Fact]
    public void PushesNothingOverHttp11()
    {
        Platform.RequireLinuxX64();
        var pushed = new ConcurrentQueue<bool>();
        using var server = new TestServer(x =>
        {
            pushed.Enqueue(x.PushRaw("GET", "/style.css") != 0);
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        Assert.Equal([false], pushed);
    }

    /// <summary>hq-interop (HTTP/0.9 over QUIC) has no push either - whether the promise borrows the request's origin (an
    /// hq-interop request names none, so that one has nothing to borrow) or names its own, when only the version can
    /// refuse it - and a call with no promised request is refused on any version (NULL). Over HTTP/2 both promises are
    /// made, and both, left unanswered, are cancelled (RST_STREAM CANCEL on streams 2 and 4).</summary>
    /// <remarks>(M4 step 8c) The promise naming its own origin is mutation testing's X3: without httpasm_exchange_push's
    /// version check an hq-interop exchange went on to HTTP/2's push - its hq stream read as an HTTP/2 stream, its QUIC
    /// connection as a TCP one - which the borrowed-origin promise never reached (ha_push_block refused it first).</remarks>
    [Fact]
    public unsafe void PushesNothingOverHqInteropOrWithoutARequest()
    {
        Platform.RequireLinuxX64();
        var pushed = new ConcurrentQueue<bool>();
        using var quic = new QuicServerConfig();
        using var server = new TestServer(x =>
        {
            pushed.Enqueue(x.PushRaw("GET", "/style.css") != 0);
            pushed.Enqueue(x.PushRaw("GET", "/style.css", "localhost", "http") != 0);
            pushed.Enqueue(Native.ExchangePush(x.Pointer, null) != 0);
            x.Respond(200, "page");
        }, workers: 1, edit: quic.Options());
        using (var world = QuicServerTests.HqWorld())
        using (var client = new QuicUdpClient(world, server.Port))
        {
            Assert.True(client.Connect());
            Assert.Equal("page", Encoding.ASCII.GetString(client.Get("/").Body));
            client.Close();
        }

        using var c = new H2Connection(server.Port);
        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.Equal([false, false, false, true, true, false], pushed);
        var reset = new HashSet<int>();                             // the HTTP/2 pushes: unanswered, both cancelled
        while (reset.Count < 2)
        {
            H2Frame frame = c.ReadFrame() ?? throw new IOException("the server closed before both pushes' resets");
            if (frame.Type == RstStream)
            {
                Assert.Equal(Cancel, BinaryPrimitives.ReadUInt32BigEndian(frame.Payload));
                reset.Add(frame.Stream);
            }
        }

        Assert.Equal([2, 4], reset.Order());
    }

    /// <summary>
    /// A promise names an origin (RFC9113-8.4-8#1): one asked on a request that names no authority (a scheme with no
    /// mandatory authority, neither :authority nor Host) or no scheme (CONNECT) has none to borrow, and is refused unless
    /// the caller names it - then it is taken. And a promised request whose field count names records it does not give is
    /// refused before anything is read.
    /// </summary>
    /// <param name="kind">"no authority", "connect" or "records".</param>
    [Theory]
    [InlineData("no authority")]
    [InlineData("connect")]
    [InlineData("records")]
    public unsafe void RefusesAPromiseWithNoOriginOrRecords(string kind)
    {
        Platform.RequireLinuxX64();
        var results = new ConcurrentQueue<string>();
        using var server = new TestServer(x =>
        {
            results.Enqueue(x.PushRaw("GET", "/p") == 0 ? "refused" : "taken");
            switch (kind)
            {
                case "no authority":
                    Exchange? named = x.Push("GET", "/p", authority: "origin.example");
                    results.Enqueue(named is null ? "refused" : "taken");
                    named?.Respond(200, "named");
                    break;
                case "records":
                    byte[] get = "GET"u8.ToArray(), path = "/p"u8.ToArray();
                    fixed (byte* m = get, t = path)
                    {
                        var request = new HttpRequest { Method = m, MethodLength = 3, Target = t, TargetLength = 2, FieldCount = 1 };
                        results.Enqueue(Native.ExchangePush(x.Pointer, &request) == 0 ? "refused" : "taken");
                    }

                    break;
            }

            x.Respond(kind == "connect" ? 501 : 200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        (string, string)[] head = kind switch
        {
            "no authority" => [(":method", "GET"), (":scheme", "foo"), (":path", "/x")],
            "connect" => [(":method", "CONNECT"), (":authority", "origin.example:443")],
            _ => [(":method", "GET"), (":scheme", "http"), (":path", "/x"), (":authority", "origin.example")],
        };
        c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block(head));
        Assert.Equal(kind == "connect" ? 501 : 200, c.ReadResponse(1).Status);
        string[] expected = kind switch
        {
            "no authority" => ["refused", "taken"],
            "connect" => ["refused"],
            _ => ["taken", "refused"],
        };
        Assert.Equal(expected, results);
    }

    /// <summary>A push from another thread checks what it holds first: a promise the rules refuse is NULL there and then -
    /// nothing posted - and the exchange it was asked on stays answerable.</summary>
    [Fact]
    public void RefusesAnInvalidPromiseFromAnotherThread()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var results = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            _ = Task.Factory.StartNew(() =>
            {
                results.Enqueue(x.PushRaw("POST", "/no") == 0 ? 0 : 1);
                results.Enqueue(x.Respond(200, "page"));
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.True(SpinWait.SpinUntil(() => results.Count == 2, TimeSpan.FromSeconds(10)));
        Assert.Equal([0, 0], results);
        Assert.Empty(c.PromiseOrder);
    }

    /// <summary>
    /// A push posted from another thread after the client reset the stream it names (or after the client left - its TCP
    /// connection reset, so the connection is a zombie, kept for the answers it is owed; a half-close would not do: a
    /// finished send is no client gone, and its answers still go) is no promise: the worker detaches the promised exchange
    /// without writing anything, and its answer, when it comes, is dropped (respond answers 0), as the reset stream's own
    /// is; the server goes on serving.
    /// </summary>
    /// <param name="how">"reset": the client resets the stream; "close": the client resets its TCP connection.</param>
    [Theory]
    [InlineData("reset")]
    [InlineData("close")]
    public void DetachesAPromiseWhoseStreamWentAway(string how)
    {
        Platform.RequireLinuxX64();
        Exchange? parked = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/park")
            {
                Assert.Equal(0, x.Defer());
                parked = x;
                return;
            }

            x.Respond(200, "page");
        }, workers: 1);
        var c = new H2Connection(server.Port);
        try
        {
            c.SendRequest(1, path: "/park");
            Assert.True(SpinWait.SpinUntil(() => parked is not null, TimeSpan.FromSeconds(10)));
            if (how == "reset")
            {
                c.SendU32(RstStream, 1, Cancel);
            }
            else
            {
                c.Abort();                              // RST: the client gone for good
            }

            Pause.AtLeast(200);                         // the reset taken, or the close: the connection a zombie
            Exchange? promise = parked!.Push("GET", "/late");
            Assert.NotNull(promise);                    // posted: the worker detaches it
            Assert.Equal(0, promise.Respond(200, "dropped"));
            Assert.Equal(0, parked.Respond(200, "dropped"));
            if (how == "reset")
            {
                c.SendRequest(3);
                Assert.Equal(200, c.ReadResponse(3).Status);
                Assert.Empty(c.PromiseOrder);
            }
        }
        finally
        {
            c.Dispose();
        }

        using var next = new H2Connection(server.Port);
        next.SendRequest(1);
        Assert.Equal(200, next.ReadResponse(1).Status);
    }

    /// <summary>A promised request's field flagged NEVER_INDEXED keeps HPACK's never-indexed literal in the PUSH_PROMISE's
    /// field block (RFC 7541 6.2.3: a sensitive value an intermediary must not index), as an answer's does; its neighbour
    /// without the flag has none. (Mutation testing of step 8c: ha_push_block's flags copy had no test.)</summary>
    [Fact]
    [Requirement("RFC7541-6.2.3-p6#1")]
    public void KeepsTheNeverIndexedFlagOfAPromisedField()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            x.PushFlagged("GET", "/secret", ("X-Secret", "s3cr3t", (ushort)Abi.FieldNeverIndexed), ("X-Plain", "plain", (ushort)0))
                ?.Respond(200, "secret");
            x.Respond(200, "page");
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        IReadOnlyList<HpackField> promised = c.Promised[2];
        Assert.Equal(Abi.FieldNeverIndexed, promised.Single(f => f.Name == "x-secret").Flags & Abi.FieldNeverIndexed);
        Assert.Equal(0, promised.Single(f => f.Name == "x-plain").Flags & Abi.FieldNeverIndexed);
        Assert.Equal("secret", Encoding.UTF8.GetString(c.ReadResponse(2).Body));
    }

    /// <summary>The client's RST_STREAM of a promise posted from another thread, before its answer: the promised stream -
    /// owed an answer from the post on - is detached, not freed, and its answer, given after, is dropped and frees it; the
    /// page is answered as ever.</summary>
    /// <remarks>Tagged Heap=checked: a posted promise not held as owed would be freed by the reset, and its answer would
    /// then write to freed memory - which the checked allocator sees.</remarks>
    [Fact]
    [Trait("Heap", "checked")]
    public void TakesTheClientsResetOfAPostedPromise()
    {
        Platform.RequireLinuxX64();
        Exchange? page = null;
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            page = x;
        }, workers: 1);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.True(SpinWait.SpinUntil(() => page is not null, TimeSpan.FromSeconds(10)));
        Exchange? promise = page!.Push("GET", "/posted");
        Assert.NotNull(promise);
        c.ExpectOn(PushPromise, 1);
        c.SendU32(RstStream, 2, Cancel);
        Pause.AtLeast(100);                             // the reset taken: the promised stream detached
        Assert.Equal(0, promise.Respond(200, "dropped"));
        Assert.Equal(0, page.Respond(200, "page"));
        Assert.Equal("page", Encoding.UTF8.GetString(c.ReadResponse(1).Body));
    }

    /// <summary>
    /// A push made after the stop, on an exchange deferred across it: the stop's grace ended with the page owed, so the
    /// connection is a zombie, and the worker is gone - the promise, the promised exchange's answer and the page's answer
    /// all wait in its queue until the server is destroyed. drain_queues takes them in posting order: the promise counts
    /// the promised answer owed and detaches its stream (ha_h2_promised, the connection a zombie), that answer frees the
    /// stream, the page's frees its detached stream and then the zombie, once.
    /// </summary>
    /// <remarks>
    /// Found in M4 step 8b, reading the completion paths for HTTP/3's promise: drain_queues took a promise for an answer -
    /// one owed answer counted down too many, so the zombie was freed at the promise while two answers still waited, which
    /// read it and freed it again - and took the queue newest first, so a promised exchange's answer came before its
    /// promise. Tagged Heap=checked, so run-linux.sh's run_heap runs it again under glibc's checked allocator, where the
    /// double free aborts the process (the plain allocator lets it pass).
    /// </remarks>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]
    public async Task DrainsAPromiseMadeAfterTheStop()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        Exchange? parked = null;
        var server = new TestServer(x =>
        {
            parked = x;
            x.Defer();
        }, workers: 1);
        try
        {
            using var c = new H2Connection(server.Port);
            c.SendRequest(1, path: "/page");
            Assert.True(SpinWait.SpinUntil(() => parked is not null, 5000), "the page deferred");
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

    /// <summary>
    /// (M4 step 8c) A promise owed an answer counts as one the connection owes (conn.deferred), as a deferred page does -
    /// one its handler deferred ("handler") and one posted from another thread onto a deferred page ("thread"): once
    /// every answer went, the count is back to 0, so the client's FIN ends the connection - GOAWAY (NO_ERROR, last
    /// stream 1), then the close. Mutation testing's HT3 (h2_settle) and PM1 (ha_h2_promised) dropped the count: the
    /// answers took it below 0, and the connection stayed open after the FIN for good - which the GOAWAY's read tells,
    /// its socket's timeout ending it.
    /// </summary>
    /// <param name="where">"handler" or "thread": where the promise is made.</param>
    [Theory]
    [InlineData("handler")]
    [InlineData("thread")]
    public void ClosesAfterTheClientsFinOnceItsPromisesAreAnswered(string where)
    {
        Platform.RequireLinuxX64();
        Exchange? page = null, promise = null;
        using var server = new TestServer(x =>
        {
            if (where == "handler")
            {
                promise = x.Push("GET", "/later");
                Assert.NotNull(promise);
                Assert.Equal(0, promise.Defer());
                x.Respond(200, "page");
            }
            else
            {
                Assert.Equal(0, x.Defer());
            }

            page = x;
        }, workers: 1);
        using var c = new H2Connection(server.Port);
        c.SendRequest(1);
        if (where == "handler")
        {
            Assert.Equal(200, c.ReadResponse(1).Status);
        }
        else
        {
            Assert.True(SpinWait.SpinUntil(() => page is not null, 5000), "the page's handler");
            promise = page!.Push("GET", "/later");                  // posted from this thread
            Assert.NotNull(promise);
        }

        Assert.Equal(0, promise!.Respond(200, "later"));            // from this thread: posted
        Assert.Equal("later", Encoding.UTF8.GetString(c.ReadResponse(2).Body));
        if (where == "thread")
        {
            Assert.Equal(0, page!.Respond(200, "page"));
            Assert.Equal(200, c.ReadResponse(1).Status);
        }

        c.ShutdownSend();                                           // the client's FIN: nothing more comes
        Assert.Equal((1u, NoError, 8), c.ReadGoAway());
        Assert.Null(c.ReadFrame());                                 // then the close
    }

    /// <summary>
    /// (M4 step 8c) A pushed answer is judged by the sweep as any answer is (Http2FrameTests.CancelsAnswersStuckOnTheir-
    /// Windows, RFC9113-10.5-6#1): while the client opens promised stream 2's window step by step - 20,000 octets every
    /// 100 ms, far past the 240 a second a stream must keep - it is never reset across several 300 ms windows; once the
    /// client stops opening it, it is reset CANCEL within a few. Requests of another target keep the connection busy, so
    /// the sweep runs (h2_touch). Mutation testing's PR13 left a promised stream's first window starting at the clock's 0
    /// (judged stuck at the first sweep, however fast it moved); HT5 left it marked as in its handler after the handler
    /// returned (the sweep passed it over for good - a client that never reads its pushes would pin the server's copies of
    /// their bodies).
    /// </summary>
    /// <remarks>A client that a busy machine holds up opens nothing and asks nothing, and the server is right to end its push, or the
    /// connection: a round in which this one was silent for two thirds of a window proves neither side wrong, and another
    /// one follows. (Until 2026-12-27 the first had to do.)</remarks>
    [Fact]
    [Requirement("RFC9113-10.5-6#1")]
    public void SweepsAPushOnlyOnceItStalls()
    {
        Platform.RequireLinuxX64();
        byte[] big = new byte[400_000];
        using var server = new TestServer(x =>
        {
            if (x.Target == "/")
            {
                x.Push("GET", "/big")?.Respond(200, big);
            }

            x.Respond(200, "page");
        }, workers: 1, idleMs: 300);
        for (int left = 8; !MovesThenStalls(server.Port, big.Length, last: left == 1); left--)
        {
        }
    }

    /// <summary>One round of <see cref="SweepsAPushOnlyOnceItStalls"/>: a client whose promised stream moves for a second, then no more.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="whole">The pushed body's octets.</param>
    /// <param name="last">The round has to show it.</param>
    /// <returns>False: the machine held the client up for so long that nothing moved in a window of the server's, and there are rounds left.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The moving push was reset, or the stalled one never.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">The server closed the connection, to a client that had not been silent, or in the last round.</exception>
    private static bool MovesThenStalls(int port, int whole, bool last)
    {
        const int Late = 200;                                       // ms, of a window's 300
        using var c = new H2Connection(port);
        c.SendRequest(1);
        c.SendU32(WindowUpdate, 0, 0x7FFF0000);                    // the connection's window is never the limit
        int id = 3, pushed = 0;
        bool reset = false;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        long before = 0, silent = 0;
        void Speaks()                                               // (called where the client is about to send: how long it had not)
        {
            silent = Math.Max(silent, clock.ElapsedMilliseconds - before);
            before = clock.ElapsedMilliseconds;
        }

        try
        {
            while (clock.ElapsedMilliseconds < 1000)                // moving: about ten steps of 20,000 octets
            {
                Speaks();
                c.SendU32(WindowUpdate, 2, 20_000);
                c.SendRequest(id, path: "/busy");
                id += 2;
                foreach (H2Frame frame in c.FramesWithin(100))
                {
                    if (frame.Stream == 2 && frame.Type == Data)
                    {
                        pushed += frame.Payload.Length;
                    }
                    else if (frame.Stream == 2 && frame.Type == RstStream)
                    {
                        reset = true;
                    }
                }
            }

            if (reset && !last && silent >= Late)
            {
                return false;
            }

            Assert.False(reset, $"a moving push was reset, though its client was never silent for longer than {silent} ms");
            Assert.True(pushed > 65_535, $"the push moved {pushed} octets");
            Assert.True(pushed < whole, "the push ended before it could stall");
            var stalled = System.Diagnostics.Stopwatch.StartNew();
            while (!reset && stalled.ElapsedMilliseconds < 3000)    // stalled: its window opened no more
            {
                Speaks();
                c.SendRequest(id, path: "/busy");
                id += 2;
                foreach (H2Frame frame in c.FramesWithin(50))
                {
                    if (frame.Stream == 2 && frame.Type == RstStream)
                    {
                        Assert.Equal(Cancel, BinaryPrimitives.ReadUInt32BigEndian(frame.Payload));
                        reset = true;
                    }
                }
            }
        }
        catch (System.Net.Sockets.SocketException) when (!last && silent >= Late)
        {
            return false;                                           // (the connection had been idle for a window, and was closed)
        }

        Assert.True(reset, "the stalled push was never reset");
        return true;
    }

    /// <summary>(M4 step 8c) From another thread, a push on a promised exchange - one deferred in its handler - answers
    /// NULL at once (only a client's request pushes: a PUSH_PROMISE goes on a stream the client opened, RFC9113-8.4.1-1),
    /// and an invalid promise (POST) answers NULL with the exchange left answerable: neither posts anything for the worker
    /// to refuse later. HTTP/3's twin is H3PushTests.RefusesPushesFromAnotherThreadAtOnce; mutation testing's PU1 dropped
    /// ha_h2_push's first check, and the nested promise was posted, its caller told it was made.</summary>
    /// <remarks>(M4 step 9d's CI run 48320160478, twice on io_uring) The page's answer can reach the client before the
    /// thread that gave it returns from Respond and records it: the results are read once that thread ended.</remarks>
    /// <returns>A task.</returns>
    /// <exception cref="TimeoutException">The thread that answered was not started, or did not end, within 5 s.</exception>
    [Fact]
    public async Task RefusesPushesFromAnotherThreadAtOnce()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var results = new ConcurrentQueue<string>();
        var side = new TaskCompletionSource<Task>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            Exchange? p = x.Push("GET", "/style.css");
            Assert.NotNull(p);
            Assert.Equal(0, p.Defer());
            Assert.Equal(0, x.Defer());
            side.TrySetResult(Task.Factory.StartNew(() =>
            {
                results.Enqueue("nested " + (p.PushRaw("GET", "/nested") == 0 ? "null" : "taken"));
                results.Enqueue("post " + (x.PushRaw("POST", "/no") == 0 ? "null" : "taken"));
                results.Enqueue("promised answered " + p.Respond(200, "body{}"));
                results.Enqueue("page answered " + x.Respond(200, "page"));
            }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default));
        }, workers: 1);
        using var c = new H2Connection(server.Port);
        c.SendRequest(1);
        Assert.Equal("page", Encoding.UTF8.GetString(c.ReadResponse(1).Body));
        Assert.Equal("body{}", Encoding.UTF8.GetString(c.ReadResponse(2).Body));
        Task answering = await side.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await answering.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Equal(["nested null", "post null", "promised answered 0", "page answered 0"], results);
        Assert.Equal([2], c.PromiseOrder);
    }
}
