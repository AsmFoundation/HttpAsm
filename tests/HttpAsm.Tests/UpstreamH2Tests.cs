using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3a step 1: the owner's picks of 2026-12-18, "C3, HTTP/2" and "Measure both") An upstream member marked
/// HTTPASM_UPSTREAM_MEMBER_H2C speaks HTTP/2 in the clear by prior knowledge: each worker keeps one connection to it and
/// sends every request as a stream there, its head through HPACK, its content within the server's windows, its answer
/// delivered whole at the stream's end. Proven against the library's own HTTP/2 server and a raw origin that sends each
/// frame the rules name (<see cref="RawH2Origin"/>): the preface and SETTINGS, multiplexing, the request's fields as
/// HTTP/2 has them, content within the windows, trailers, interim answers, PING, GOAWAY, RST_STREAM, the stream limit,
/// CONTINUATION both ways, padding, the connection's errors (GOAWAY sent, the requests failed) and the stream's
/// (RST_STREAM sent, its request failed), the keep-alive and the response window, cancels, and what is refused until
/// C3a's later steps and C3b (uploads, CONNECT, TLS with H2C). (C3a step 2) A streamed post's answer streams: pushed,
/// paused and resumed, pulled and fill reads, the end before the reader (a detached record), failures behind the
/// octets held, drains, cancels, the stop, many slow readers at once, the window granted at the reader's pace (every
/// WINDOW_UPDATE checked) and raised to 1 MiB for an answer held whole, and no response window while a reader waits.
/// Heap=checked (2026-12-19): CI runs the class again under glibc's checked allocator (tests/run-linux.sh's run_heap),
/// every free checked - CI 50395704487's coverage pass aborted once with "double free or corruption (out)" on step 1's
/// code, no test named; that allocator under gdb then named the cause, the tests' own (HpackTable.Dispose freed a
/// table twice when RawH2Origin's serving thread and the test's thread disposed a peer at once - fixed in Hpack.cs).
/// (C3a step 4) RawH2Origin serves over TLS too (<see cref="TlsBridge"/>): UpstreamH2TlsTests. (C3a step 5) The tests name
/// the RFC 9113 client rows of the registry they prove ([Requirement]), and three more prove the rest a test can: an
/// answer kept when the server follows it with RST_STREAM(NO_ERROR) (8.1), several authorities and none on one
/// connection (9.1.1, 8.3.1), and unprocessed POSTs sent again (8.7). (C3b) Uploads and Expect: 100-continue are
/// carried now - UpstreamH2UploadTests -, CONNECT alone stays refused.
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe class UpstreamH2Tests
{
    /// <summary>-ECONNRESET: the server closed the connection under the request, and gave no code.</summary>
    private const int Econnreset = -104;

    /// <summary>-EAGAIN: every server said that it had not processed the request.</summary>
    private const int Eagain = -11;

    /// <summary>-ETIMEDOUT: the response window passed.</summary>
    private const int Etimedout = -110;

    /// <summary>-ECANCELED: the request was cancelled.</summary>
    private const int Ecanceled = -125;

    /// <summary>-EOPNOTSUPP: not carried over HTTP/2 yet.</summary>
    private const int Eopnotsupp = -95;

    /// <summary>-EMSGSIZE: the answer passed max_response_bytes.</summary>
    private const int Emsgsize = -90;

    /// <summary>-EINVAL: create refused the options.</summary>
    private const int Einval = -22;

    /// <summary>HTTPASM_ERROR_RULE: an HTTP rule broken, as an error code (-(RULE + the rule)).</summary>
    private const int Rule = 0x3000;

    /// <summary>
    /// Create takes an H2C member - beside a plain one in the same upstream too - and refuses TLS with H2C (3: HTTP/2
    /// over TLS is C3a's step 4) and any flag past them.
    /// </summary>
    [Fact]
    public void CreateTakesH2cMembers()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(0, Create(UpstreamAbi.MemberH2c));
        Assert.Equal(Einval, Create(UpstreamAbi.MemberH2c | UpstreamAbi.MemberTls));
        Assert.Equal(Einval, Create(4));

        var members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(1), Flags = UpstreamAbi.MemberH2c };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(2), Flags = UpstreamAbi.MemberPlain };
        var options = new UpstreamOptions { Members = members, MemberCount = 2 };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.NotEqual(0, upstream);
        Native.UpstreamDestroy(upstream);
    }

    /// <summary>
    /// A GET to the library's own HTTP/2 server: the server sees an HTTP/2 request (version 20) with the method, the
    /// path, the authority from the request's Host and its fields; done() gets the answer whole - status, fields, body.
    /// </summary>
    [Fact]
    public void AnswersFromTheLibrarysOwnServer()
    {
        Platform.RequireLinuxX64();
        string seen = "";
        using var server = new TestServer(x =>
        {
            seen = $"{x.Version} {x.Method} {x.Target} {x.Authority} {x.Field("x-test")}";
            x.Respond(200, "hello over h2", ("x-answer", "yes"));
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(server.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/path?q=1", fields: [("X-Test", "abc")]);
            call.Wait();
            Assert.Equal(0, call.Error);
            Assert.Equal(200, call.Status);
            Assert.Equal("hello over h2", call.BodyText);
            Assert.Equal("yes", call.Field("x-answer"));
            Assert.Equal(20, call.Version);
            Assert.Equal("20 GET /path?q=1 post.test abc", seen);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Forty requests posted at once to one worker go as forty streams on one connection: the raw origin takes them
    /// all before it answers any, answers them last to first, and every request gets its own answer.
    /// </summary>
    [Fact]
    public void MultiplexesRequestsOnOneConnection()
    {
        Platform.RequireLinuxX64();
        const int count = 40;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            var requests = new List<H2Request>();
            while (requests.Count < count)
            {
                requests.Add(peer.Next());
            }

            requests.Reverse();
            foreach (H2Request request in requests)
            {
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(request.Pseudo(":path")));
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call[] calls = [.. Enumerable.Range(0, count).Select(i => engine.Send(upstream, "GET", $"/r{i}"))];
            for (int i = 0; i < count; i++)
            {
                calls[i].Wait();
                Assert.Equal(0, calls[i].Error);
                Assert.Equal(200, calls[i].Status);
                Assert.Equal($"/r{i}", calls[i].BodyText);
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The request's fields as HTTP/2 has them (RFC 9113 8.2, 8.3): the four pseudo-fields first - :method, :scheme
    /// http, :authority from Host, :path -, every name lower-cased, Host and the one connection-specific field a head
    /// can hold left out (the writer's own Connection: close for HTTPASM_REQUEST_CLOSE: the writer refuses a caller's
    /// Connection, Keep-Alive, Proxy-Connection and Upgrade), the rest as given, (M5's client, C5) TE: trailers with them and without
    /// the connection option that HTTP/1.1 needs beside it; and the client's preface: SETTINGS
    /// with push off, its stream window - (C3a step 2) 65,536 octets: httpasm.h's one input (64 KiB) of a streamed body -
    /// and header list limit, and the connection window raised to 16 MiB.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.3.1-2.3.2#1", "RFC9113-8.3.1-2.3.3#1", "RFC9113-8.2.2-2#1", "RFC9113-8.2.2-2#2")]
    public void SendsTheRequestsFieldsAsHttp2Has()
    {
        Platform.RequireLinuxX64();
        H2Request? request = null;
        IReadOnlyDictionary<int, uint>? settings = null;
        uint connectionWindow = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            settings = peer.Handshake();
            request = peer.ReadRequest();
            connectionWindow = peer.ConnectionWindowGranted;
            peer.Respond(request!.Stream, 204, []);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "OPTIONS", "/q?x=1", requestFlags: Abi.RequestClose, fields:
                [("Accept", "text/plain"), ("TE", "trailers"), ("X-Mixed-Case", "Value Kept")]);
            call.Wait();
            Assert.Equal(0, call.Error);
            Assert.Equal(204, call.Status);
            Assert.NotNull(request);
            Assert.Equal(
                [":method: OPTIONS", ":scheme: http", ":authority: post.test", ":path: /q?x=1", "accept: text/plain",
                 "te: trailers", "x-mixed-case: Value Kept"],
                request!.Fields.Select(f => f.ToString()));
            Assert.Equal(0u, settings![2]);                         // ENABLE_PUSH off
            Assert.Equal(65536u, settings[4]);                      // INITIAL_WINDOW_SIZE: 64 KiB a stream (step 2)
            Assert.Equal(65536u, settings[6]);                      // MAX_HEADER_LIST_SIZE
            Assert.Equal((16u << 20) - 65535, connectionWindow);   // the connection's window raised to 16 MiB
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request's content goes as DATA within the server's windows - its stream's and the connection's, 65,535 each
    /// until the origin grants more - and waits for WINDOW_UPDATE when they shut: the origin takes 300,000 octets,
    /// copied and lent, granting each piece back only after it read it, and answers their length and digest.
    /// </summary>
    /// <param name="borrowed">The body lent (httpasm_upstream_post_borrowed), or copied.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SendsContentWithinTheWindows(bool borrowed)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(300_000);
        int largestUnacked = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int stream = 0, taken = 0, unacked = 0;
            var octets = new List<byte>();
            while (true)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Headers)
                {
                    stream = frame.Stream;
                }
                else if (frame.Type == H2Peer.Data)
                {
                    octets.AddRange(frame.Payload);
                    taken += frame.Payload.Length;
                    unacked += frame.Payload.Length;
                    largestUnacked = Math.Max(largestUnacked, unacked);
                    if ((frame.Flags & H2Peer.EndStream) != 0)
                    {
                        break;
                    }

                    if (unacked >= 65535)
                    {
                        // Everything the windows allowed came: only now is more granted.
                        peer.SendU32(H2Peer.WindowUpdate, 0, (uint)unacked);
                        peer.SendU32(H2Peer.WindowUpdate, stream, (uint)unacked);
                        unacked = 0;
                    }
                }
            }

            peer.Respond(stream, 200, Encoding.Latin1.GetBytes($"{taken}|{Digest([.. octets])}"));
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/upload", body, borrowed);
            call.Wait();
            Assert.Equal(0, call.Error);
            Assert.Equal($"{body.Length}|{Digest(body)}", call.BodyText);
            Assert.True(largestUnacked <= 65535, $"{largestUnacked} octets came past the windows");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An answer in pieces - its head across HEADERS (padded, with priority fields) and two CONTINUATION frames, its
    /// body in four DATA frames (one empty, one padded), interim 103 and 100 answers before the head, trailers after
    /// the body - arrives whole, the interim ones dropped, the trailers delivered apart.
    /// </summary>
    [Fact]
    public void AssemblesAnAnswerSentInPieces()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            int s = request.Stream;
            peer.SendHeaders(s, false, (":status", "103"), ("link", "</a.css>; rel=preload"));
            peer.SendHeaders(s, false, (":status", "100"));
            byte[] head = peer.Block((":status", "200"), ("x-long", new string('v', 3000)), ("x-after", "yes"));
            // The head's first frame padded (2 octets) and with the (deprecated) priority fields, both taken off.
            peer.SendFrame(H2Peer.Headers, H2Peer.Padded | H2Peer.PriorityFlag, s, [2, 0, 0, 0, 0, 16, .. head[..1000], 0, 0]);
            peer.SendFrame(H2Peer.Continuation, 0, s, head[1000..2000]);
            peer.SendFrame(H2Peer.Continuation, H2Peer.EndHeaders, s, head[2000..]);
            peer.SendFrame(H2Peer.Data, 0, s, []);                 // an empty DATA: nothing to add
            peer.SendFrame(H2Peer.Data, 0, s, "one "u8);
            peer.SendFrame(H2Peer.Data, H2Peer.Padded, s, [3, .. "two "u8, 0, 0, 0]);
            peer.SendFrame(H2Peer.Data, 0, s, "three"u8);
            peer.SendHeaders(s, true, ("x-trailer", "done"));
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/pieces");
            call.Wait();
            Assert.Equal(0, call.Error);
            Assert.Equal(200, call.Status);
            Assert.Equal("one two three", call.BodyText);
            Assert.Equal(new string('v', 3000), call.Field("x-long"));
            Assert.Equal("yes", call.Field("x-after"));
            Assert.Equal(["x-trailer: done"], call.Trailers);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The server's PING is answered with its own octets and ACK (RFC 9113 6.7), while a request is open on the
    /// connection, which then completes as any.
    /// </summary>
    [Fact]
    public void AnswersPing()
    {
        Platform.RequireLinuxX64();
        byte[]? answer = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            peer.SendFrame(H2Peer.Ping, 0, 0, "12345678"u8);
            H2Frame frame = peer.ExpectFrame(H2Peer.Ping);
            Assert.Equal(H2Peer.Ack, frame.Flags);
            answer = frame.Payload;
            peer.Respond(request.Stream, 200, "pong"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/ping");
            call.Wait();
            Assert.Equal("pong", call.BodyText);
            Assert.Equal("12345678"u8.ToArray(), answer);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// GOAWAY with three streams open and a last stream id of the first (RFC 9113 6.8): the first is answered on this
    /// connection, the two the server did not take go again on a new one - two connections in all, every request
    /// answered, the second connection's streams numbered from 1 again.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.7-4")]
    public void SendsTheStreamsGoAwayDidNotTakeAgain()
    {
        Platform.RequireLinuxX64();
        var secondStreams = new ConcurrentBag<int>();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            if (index == 1)
            {
                var requests = new List<H2Request>();
                while (requests.Count < 3)
                {
                    requests.Add(peer.Next());
                }

                int first = requests.Min(r => r.Stream);
                peer.SendGoAway(first, 0);
                peer.Respond(first, 200, Encoding.Latin1.GetBytes("first:" + requests.Single(r => r.Stream == first).Pseudo(":path")));
                peer.WaitForClose();
                return;
            }

            for (int i = 0; i < 2; i++)
            {
                H2Request request = peer.Next();
                secondStreams.Add(request.Stream);
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes("second:" + request.Pseudo(":path")));
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call[] calls = [engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b"), engine.Send(upstream, "GET", "/c")];
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal(0, call.Error);
            }

            Assert.Equal(["first:/a", "second:/b", "second:/c"], calls.Select(c => c.BodyText).Order());
            Assert.Equal(2, origin.Connections);
            Assert.Equal([1, 3], secondStreams.Order());
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// RST_STREAM(REFUSED_STREAM) says the server did not process the request (RFC 9113 8.7): it goes again, on the
    /// same connection as a new stream, and is answered; any other code fails its request with that code, and the
    /// connection's other streams are answered as usual.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.7-4")]
    public void RetriesARefusedStreamAndFailsAResetOne()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            var requests = new List<H2Request>();
            while (requests.Count < 3)
            {
                requests.Add(peer.Next());
            }

            H2Request refused = requests.Single(r => r.Pseudo(":path") == "/refused");
            H2Request reset = requests.Single(r => r.Pseudo(":path") == "/reset");
            H2Request plain = requests.Single(r => r.Pseudo(":path") == "/plain");
            peer.SendU32(H2Peer.RstStream, refused.Stream, H2Peer.RefusedStream);
            peer.SendU32(H2Peer.RstStream, reset.Stream, H2Peer.InternalError);
            H2Request again = peer.Next();
            Assert.Equal("/refused", again.Pseudo(":path"));
            Assert.True(again.Stream > plain.Stream);
            peer.Respond(again.Stream, 200, "again"u8.ToArray());
            peer.Respond(plain.Stream, 200, "plain"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call refusedCall = engine.Send(upstream, "GET", "/refused");
            H2Call resetCall = engine.Send(upstream, "GET", "/reset");
            H2Call plainCall = engine.Send(upstream, "GET", "/plain");
            refusedCall.Wait();
            resetCall.Wait();
            plainCall.Wait();
            Assert.Equal("again", refusedCall.BodyText);
            Assert.Equal(CodeError.Reset(H2Peer.InternalError), resetCall.Error);
            Assert.Equal("plain", plainCall.BodyText);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 5, RFC 9113 8.1) A server may answer before a request's content ended, then ask the client to stop
    /// sending it with RST_STREAM(NO_ERROR): the answer stands - done() hears it whole, nothing discarded - and the
    /// client has cut its own content short with RST_STREAM(CANCEL), the answer being final. 200,000 octets cannot all
    /// go before the answer: the origin grants nothing past the first 65,535 until it has answered.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.1-11#2")]
    public void KeepsAnAnswerTheServerFollowsWithNoError()
    {
        Platform.RequireLinuxX64();
        var resets = new ConcurrentQueue<uint>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.RstStream && frame.Payload.Length == 4)
                {
                    resets.Enqueue(BinaryPrimitives.ReadUInt32BigEndian(frame.Payload));
                }
            };
            peer.Handshake();
            H2Frame head = peer.ExpectFrame(H2Peer.Headers);       // the request's head, its content still to come
            peer.SendHeaders(head.Stream, false, (":status", "200"), ("content-length", "5"));
            peer.SendData(head.Stream, "early"u8, true);
            peer.SendU32(H2Peer.RstStream, head.Stream, H2Peer.NoError);
            peer.WaitForClose();                                    // grants what came meanwhile: the stream is gone
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/upload", Pattern(200_000));
            call.Wait();
            Assert.Equal(0, call.Error);
            Assert.Equal(200, call.Status);
            Assert.Equal("early", call.BodyText);
            Assert.True(SpinWait.SpinUntil(() => resets.Contains(H2Peer.Cancel), 5_000), "the client's RST_STREAM(CANCEL) never came");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 5, RFC 9113 9.1.1, 8.3.1) One connection carries requests of several authorities, each stream with its
    /// own: a.test and b.test go as :authority on the member's one connection, and a request naming none goes with no
    /// :authority at all - never an empty one -, and no Host field beside any of them.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.1.1-1", "RFC9113-8.3.1-2.3.2#1", "RFC9113-8.3.1-2.3.2#2", "RFC9113-8.3.1-2.3.3#1")]
    public void CarriesEveryAuthorityOnItsConnection()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                // What the stream named, as the origin decoded it: its :authority (or none), and whether a Host came too.
                string named = request.Get(":authority") ?? "(none)";
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(named + (request.Get("host") is null ? "" : " +host")));
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            string?[] authorities = ["a.test", "b.test", null];
            var answers = new List<string>();
            foreach (string? authority in authorities)
            {
                H2Call call = engine.Send(upstream, "GET", "/", authority: authority);
                call.Wait();
                Assert.Equal(0, call.Error);
                answers.Add(call.BodyText);
            }

            Assert.Equal(["a.test", "b.test", "(none)"], answers);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) A server that says of a request each time that it did not process it: the request goes again three times, whatever its method and its content whole, and the fourth such
    /// word ends it with -EAGAIN. (It had gone again as fast as the server answered, until the try window closed.) REFUSED_STREAM, four times on one connection, which serves the next request;
    /// and a GOAWAY that takes no stream, on four connections, the next request's a fifth.
    /// </summary>
    /// <param name="goAway">The server answers with GOAWAY rather than with RST_STREAM.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9113-8.7-4")]
    public void GivesUpARequestThatNoServerProcesses(bool goAway)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(5000);
        var asked = new ConcurrentQueue<string>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/next")
                {
                    peer.Respond(request.Stream, 200, "served"u8.ToArray());
                    continue;
                }

                asked.Enqueue($"{request.Pseudo(":method")} {Digest(request.Body)}");
                if (goAway)
                {
                    peer.SendGoAway(0, H2Peer.NoError);
                    peer.WaitForClose();
                    return;
                }

                peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call never = engine.Send(upstream, "POST", "/never", body);
            never.Wait();
            Assert.Equal(Eagain, never.Error);
            Assert.Equal(Enumerable.Repeat($"POST {Digest(body)}", 4), asked);
            H2Call next = engine.Send(upstream, "GET", "/next");
            next.Wait();
            Assert.Equal((0, "served"), (next.Error, next.BodyText));
            Assert.Equal(goAway ? 5 : 1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) -EAGAIN promises that no server did anything with a request. One whose connection broke under it goes again, where its method may, but what that server had done with it by then
    /// nobody knows: refused by every other it ends with -ECONNRESET, whether one had refused it before that or none. (The fuzzer h3_client found it told -EAGAIN.)
    /// </summary>
    /// <param name="refusedBefore">The server refuses it once before the connection breaks under it.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PromisesNothingForAServerThatLeft(bool refusedBefore)
    {
        Platform.RequireLinuxX64();
        int asked = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/first")
                {
                    peer.Respond(request.Stream, 200, "served"u8.ToArray());
                    continue;
                }

                if (++asked == (refusedBefore ? 2 : 1))
                {
                    return;                                 // (the connection closes, and says nothing of the request)
                }

                peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal("served", first.BodyText);
            H2Call again = engine.Send(upstream, "GET", "/again");
            again.Wait();
            Assert.Equal((Econnreset, 5), (again.Error, asked));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) The same where the connection that broke spoke HTTP/1.1. Of a group of two, asked in turn, the server of HTTP/1.1 answers one request, takes the next and is gone for good; the one of HTTP/2 refuses that
    /// four times.
    /// </summary>
    [Fact]
    public void PromisesNothingForAServerOfHttp1ThatLeft()
    {
        Platform.RequireLinuxX64();
        int refused = 0;
        using var refuses = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                refused += request.Pseudo(":path") == "/again" ? 1 : 0;
                peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
            }
        });
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        bool taken = false;
        var leaves = new Thread(() =>
        {
            using Socket socket = listener.AcceptSocket();
            listener.Stop();
            OriginPorts.AwaitRefusal(port);                 // (whoever dials again is refused)
            _ = RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nserved"u8);
            taken = RawUpstream.TryReadHead(socket, out string head, out _) && head.StartsWith("GET /again ", StringComparison.Ordinal);
        });
        leaves.Start();
        var group = stackalloc UpstreamMember[2];
        group[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(port) };
        group[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(refuses.Port), Flags = UpstreamAbi.MemberH2c };
        var options = new UpstreamOptions { Members = group, MemberCount = 2, Policy = UpstreamAbi.RoundRobin };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.NotEqual(0, upstream);
        try
        {
            using var engine = new H2Engine();
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal((0, "served"), (first.Error, first.BodyText));
            H2Call again = engine.Send(upstream, "GET", "/again");
            again.Wait();
            Assert.Equal((Econnreset, 4), (again.Error, refused));
            leaves.Join();
            Assert.True(taken);
            refuses.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) The three times more are of what servers said, not of the servers that were not there: a request that found four members of its group dead is refused by the fifth
    /// three times, and answered at the fourth.
    /// </summary>
    [Fact]
    public void CountsWhatServersSaidAlone()
    {
        Platform.RequireLinuxX64();
        int asked = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (++asked < 4)
                {
                    peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
                    continue;
                }

                peer.Respond(request.Stream, 200, "served"u8.ToArray());
            }
        });
        const int members = 5;
        var group = stackalloc UpstreamMember[members];
        for (int i = 0; i < members; i++)
        {
            group[i] = new UpstreamMember { Address = HttpAsmAddress.Loopback(i < members - 1 ? ScriptedUpstream.ClosedPort() : origin.Port), Flags = UpstreamAbi.MemberH2c };
        }

        var options = new UpstreamOptions { Members = group, MemberCount = members };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.NotEqual(0, upstream);
        try
        {
            using var engine = new H2Engine();
            H2Call call = engine.Send(upstream, "GET", "/");
            call.Wait();
            Assert.Equal((0, "served"), (call.Error, call.BodyText));
            Assert.Equal(4, asked);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) A server may take its time to say that it did not process a request, each time longer than the try window: it is asked three times more all the same, for what it says is what counts. (Until 2026-12-25 it was asked once.)
    /// </summary>
    [Fact]
    public void AsksAgainHoweverLongTheServerTakesToRefuse()
    {
        Platform.RequireLinuxX64();
        int asked = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                asked++;
                Pause.AtLeast(200);
                peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { TryDurationMs = 100 });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/");
            call.Wait();
            Assert.Equal(Eagain, call.Error);
            Assert.Equal(4, asked);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) A request that waited for a stream was tried nowhere, however long that took: when its connection takes no more, by a GOAWAY or by its end, it goes over the next one, whatever its method. (Until 2026-12-25 it failed where it
    /// had waited longer than the try window, which is five seconds in the HttpClient handler.)
    /// </summary>
    /// <param name="says">The server sends a GOAWAY and answers the stream it has; else it closes the connection without a word, and the request on it had its try window.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MovesWhatWaitedToTheNextConnection(bool says)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, number) =>
        {
            peer.Handshake((3, 1));                                         // SETTINGS_MAX_CONCURRENT_STREAMS
            if (number == 1)
            {
                peer.Respond(peer.Next().Stream, 200, "first"u8.ToArray());
                H2Request held = peer.Next();
                Pause.AtLeast(300);
                if (!says)
                {
                    return;
                }

                peer.SendGoAway(held.Stream, H2Peer.NoError);
                peer.Respond(held.Stream, 200, "held"u8.ToArray());
                peer.WaitForClose();
                return;
            }

            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(request.Pseudo(":path")));
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { TryDurationMs = 100 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal((0, "first"), (first.Error, first.BodyText));
            H2Call held = engine.Send(upstream, "GET", "/held");
            H2Call[] waits = [.. Enumerable.Range(0, 5).Select(i => engine.Send(upstream, "POST", $"/{i}", "content"u8.ToArray()))];
            held.Wait();
            Assert.Equal(says ? (0, "held") : (Econnreset, ""), (held.Error, held.BodyText));
            for (int i = 0; i < waits.Length; i++)
            {
                waits[i].Wait();
                Assert.Equal((i, 0, $"/{i}"), (i, waits[i].Error, waits[i].BodyText));
            }

            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) Nor does its wait count against a request that had its stream at last and lost it: the connection, which had answered others, closes under it without a word, so a GET goes again (RFC 9110 9.2.2), however long ago it came.
    /// </summary>
    [Fact]
    public void SendsAgainWhatWaitedForTheStreamItLost()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, number) =>
        {
            peer.Handshake((3, 1));                                         // SETTINGS_MAX_CONCURRENT_STREAMS
            while (peer.ReadRequest() is { } request)
            {
                string path = request.Pseudo(":path")!;
                if (path == "/held")
                {
                    Pause.AtLeast(300);
                }
                else if (path == "/waits" && number == 1)
                {
                    return;                                                 // (and the connection closes)
                }

                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{number} {path}"));
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { TryDurationMs = 100 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");          // (its answer comes behind the server's SETTINGS)
            first.Wait();
            H2Call held = engine.Send(upstream, "GET", "/held"), waits = engine.Send(upstream, "GET", "/waits");
            held.Wait();
            waits.Wait();
            Assert.Equal(("1 /first", "1 /held", 0, "2 /waits"), (first.BodyText, held.BodyText, waits.Error, waits.BodyText));
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) The window begins once: a GET whose connections close under it, one after the other and each 60 ms behind it, goes again over the next while its first 100 ms last, and hears the failure then. Four connections that had
    /// answered before are there for it.
    /// </summary>
    [Fact]
    public void BeginsItsTryWindowOnce()
    {
        Platform.RequireLinuxX64();
        const int Open = 4;
        int lost = 0;
        using var held = new Holds();
        using var origin = new RawH2Origin((peer, index) => ServeHeld(peer, index, held, request =>
        {
            if (request.Pseudo(":path") != "/lost")
            {
                return true;
            }

            Interlocked.Increment(ref lost);
            Pause.AtLeast(60);
            return false;
        }));
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = Open, TryDurationMs = 100 });
        try
        {
            H2Call[] all = new H2Call[Open];
            for (int i = 0; i < Open; i++)
            {
                all[i] = engine.Send(upstream, "GET", $"/held/{i}");
                Assert.Equal(i + 1, held.Arrived($"/held/{i}"));
            }

            for (int i = 0; i < Open; i++)
            {
                held.Release($"/held/{i}");
                all[i].Wait();
                Assert.Equal((0, $"{i + 1} /held/{i}"), (all[i].Error, all[i].BodyText));
            }

            H2Call call = engine.Send(upstream, "GET", "/lost");
            call.Wait();
            Assert.Equal(Econnreset, call.Error);
            Assert.InRange(lost, 1, 2);                                     // (twice, unless this machine took 100 ms for the first)
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) So does one that was tried before: its connection to the first member broke under it, it waited for a stream at the second for longer than its try window, and that one's GOAWAY sends it on. What it met before the wait says
    /// nothing against another connection.
    /// </summary>
    [Fact]
    public void MovesWhatWasTriedAndWaitedThenToTheNextConnection()
    {
        Platform.RequireLinuxX64();
        using var broken = new RawH2Origin((peer, number) =>
        {
            peer.Handshake((3, 1));
            while (peer.ReadRequest() is { } request)
            {
                if (number == 1 && request.Pseudo(":path") == "/tried")
                {
                    return;                                                 // (the connection closes under it)
                }

                peer.Respond(request.Stream, 200, "one"u8.ToArray());
            }
        });
        using var full = new RawH2Origin((peer, number) =>
        {
            peer.Handshake((3, 1));
            while (peer.ReadRequest() is { } request)
            {
                if (number == 1 && request.Pseudo(":path") == "/held")
                {
                    Pause.AtLeast(400);
                    peer.SendGoAway(request.Stream, H2Peer.NoError);
                }

                peer.Respond(request.Stream, 200, "two"u8.ToArray());
            }
        });
        UpstreamMember* group = stackalloc UpstreamMember[2];
        group[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(broken.Port), Flags = UpstreamAbi.MemberH2c };
        group[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(full.Port), Flags = UpstreamAbi.MemberH2c };
        var options = new UpstreamOptions { Members = group, MemberCount = 2, Policy = UpstreamAbi.RoundRobin, TryDurationMs = 150 };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.NotEqual(0, upstream);
        try
        {
            using var engine = new H2Engine();
            foreach (string body in new[] { "one", "two", "one" })          // (each member's turn; the next one is the second's)
            {
                H2Call warm = engine.Send(upstream, "GET", "/warm");
                warm.Wait();
                Assert.Equal((0, body), (warm.Error, warm.BodyText));
            }

            H2Call held = engine.Send(upstream, "GET", "/held");
            Pause.AtLeast(50);
            H2Call tried = engine.Send(upstream, "GET", "/tried");
            held.Wait();
            tried.Wait();
            Assert.Equal((0, "two", 0), (held.Error, held.BodyText, tried.Error));
            Assert.Contains(tried.BodyText, new[] { "one", "two" });
            broken.AssertNoFailures();
            full.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) A burst goes whole through a server that retires each connection after its twentieth request, as nginx does after its thousandth: what waits moves from one to the next for as long as that takes, here some ten times the try
    /// window. (What had begun there and was left out is counted: UH2_UNSERVED_AGAIN times. The client begins up to a hundred streams on a new connection before it has heard how many there may be.)
    /// </summary>
    [Fact]
    public void GoesThroughAServerThatRetiresItsConnections()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                         // SETTINGS_MAX_CONCURRENT_STREAMS
            for (int i = 1; i <= 20 && peer.ReadRequest() is { } request; i++)
            {
                Pause.AtLeast(10);
                if (i == 20)
                {
                    peer.SendGoAway(request.Stream, H2Peer.NoError);
                }

                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(request.Pseudo(":path")));
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { TryDurationMs = 60 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");          // (its answer comes behind the server's SETTINGS: from here on one goes at a time)
            first.Wait();
            Assert.Equal((0, "/first"), (first.Error, first.BodyText));
            H2Call[] calls = [.. Enumerable.Range(0, 59).Select(i => engine.Send(upstream, "POST", $"/{i}", "content"u8.ToArray()))];
            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal((i, 0, $"/{i}"), (i, calls[i].Error, calls[i].BodyText));
            }

            Assert.Equal(3, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) The interim answers before one final answer have one list's bound together, 64 KiB as SETTINGS_MAX_HEADER_LIST_SIZE counts them (RFC 9113 6.5.2): eight of 8 KiB pass,
    /// for every request anew; with one octet more the request ends (HEAD_TOO_LARGE), its stream cancelled, and the connection serves the next. So does one whose server sends nothing but
    /// interim answers: what comes of them behind the end is dropped.
    /// </summary>
    [Fact]
    public void BoundsInterimAnswersTogether()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                int stream = request.Stream;
                string path = request.Pseudo(":path");
                if (path == "/ever")
                {
                    for (int i = 0; i < 5_000; i++)
                    {
                        peer.SendHeaders(stream, false, (":status", "102"));
                    }
                }
                else
                {
                    // An interim answer's list: ":status" and its three digits, 42 octets as counted, then "x-h" with 35 and its value's.
                    for (int i = 0; i < 8; i++)
                    {
                        peer.SendHeaders(stream, false, (":status", "103"), ("x-h", new string('v', 8192 - 42 - 35 + (path == "/past" && i == 7 ? 1 : 0))));
                    }

                    if (path != "/past")
                    {
                        peer.Respond(stream, 200, "final"u8.ToArray());
                        continue;
                    }
                }

                H2Frame reset = peer.ExpectFrame(H2Peer.RstStream);
                Assert.Equal((stream, H2Peer.Cancel), (reset.Stream, BinaryPrimitives.ReadUInt32BigEndian(reset.Payload)));
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            foreach ((string path, int error, string body) in new[] { ("/a", 0, "final"), ("/b", 0, "final"), ("/past", -(Rule + 13), ""), ("/c", 0, "final"), ("/ever", -(Rule + 13), ""), ("/d", 0, "final") })
            {
                H2Call call = engine.Send(upstream, "GET", path);
                call.Wait();
                Assert.True((call.Error, call.BodyText) == (error, body), $"{path}: {call.Error}, \"{call.BodyText}\"");
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 5, RFC 9113 8.7) Requests the server did not process have not failed, whatever their method: a POST
    /// with content refused with RST_STREAM(REFUSED_STREAM) goes again as a new stream of the same connection and is
    /// answered, its content whole; a POST on a stream past GOAWAY's last stream id goes again on a new connection and is
    /// answered too.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.7-4")]
    public void SendsUnprocessedRequestsAgainWhateverTheirMethod()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(5000);
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            if (index == 1)
            {
                H2Request refused = peer.Next();                    // /refused: not processed
                peer.SendU32(H2Peer.RstStream, refused.Stream, H2Peer.RefusedStream);
                H2Request again = peer.Next();                      // the same request, a new stream
                Assert.Equal("/refused", again.Pseudo(":path"));
                Assert.True(again.Stream > refused.Stream);
                peer.Respond(again.Stream, 200, Encoding.Latin1.GetBytes($"{again.Pseudo(":path")} {again.Body.Length}|{Digest(again.Body)}"));
                H2Request past = peer.Next();                       // /past, then a last stream id short of it
                Assert.Equal("/past", past.Pseudo(":path"));
                peer.SendGoAway(again.Stream, H2Peer.NoError);
                peer.WaitForClose();
                return;
            }

            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Pseudo(":path")} {request.Body.Length}|{Digest(request.Body)}"));
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call refused = engine.Send(upstream, "POST", "/refused", body);
            refused.Wait();
            Assert.Equal(0, refused.Error);
            Assert.Equal($"/refused {body.Length}|{Digest(body)}", refused.BodyText);
            H2Call past = engine.Send(upstream, "POST", "/past", body);
            past.Wait();
            Assert.Equal(0, past.Error);
            Assert.Equal($"/past {body.Length}|{Digest(body)}", past.BodyText);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The server's SETTINGS_MAX_CONCURRENT_STREAMS (2) holds the rest of seven requests on the connection's queue: never
    /// more than two streams open at once, each answer letting the next start, every request answered on one connection.
    /// (A first request is answered before the seven: a client sends its first requests without waiting for the server's
    /// SETTINGS, RFC 9113 3.4, so only then does it know the limit.)
    /// </summary>
    [Fact]
    public void KeepsWithinTheServersStreamLimit()
    {
        Platform.RequireLinuxX64();
        int most = 0;
        var warmed = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 2));
            H2Request warm = peer.Next();
            peer.Respond(warm.Stream, 200, "warm"u8.ToArray());
            warmed.Wait(10_000);
            var open = new Queue<H2Request>();
            int answered = 0;
            while (answered < 7)
            {
                while (open.Count < 2 && peer.TryReadRequest(open.Count == 0 ? 5000 : 200) is { } request)
                {
                    open.Enqueue(request);
                }

                most = Math.Max(most, open.Count);
                H2Request next = open.Dequeue();
                peer.Respond(next.Stream, 200, Encoding.Latin1.GetBytes(next.Pseudo(":path")));
                answered++;
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.Equal("warm", warm.BodyText);
            H2Call[] calls = [.. Enumerable.Range(0, 7).Select(i => engine.Send(upstream, "GET", $"/s{i}"))];
            warmed.Set();
            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal($"/s{i}", calls[i].BodyText);
            }

            Assert.Equal(2, most);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 3) HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS (.NET's EnableMultipleHttp2Connections): past the
    /// server's MAX_CONCURRENT_STREAMS (1, learnt from a first request) a second request opens another connection and both
    /// are answered at once; without the flag the second waits for a stream on the one connection.
    /// </summary>
    /// <param name="multiple">The upstream carries the flag.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OpensAnotherConnectionPastTheStreamLimit(bool multiple)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") != "/warm")
                {
                    Pause.AtLeast(300);                             // both requests' answers overlap when they can
                }

                peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes(request.Pseudo(":path")));
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | (multiple ? UpstreamAbi.MultipleHttp2Connections : 0) });
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.Equal("/warm", warm.BodyText);
            H2Call a = engine.Send(upstream, "GET", "/a");
            H2Call b = engine.Send(upstream, "GET", "/b");
            a.Wait();
            b.Wait();
            Assert.Equal("/a", a.BodyText);
            Assert.Equal("/b", b.BodyText);
            Assert.Equal(multiple ? 2 : 1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) 250 requests at once for a server that is new: until it said its limit a hundred of them are streams, however many it allows, for the 101st would be refused by one that allows a hundred, and an upload whose pieces went back
    /// to their caller could not go again. Its SETTINGS free the rest: all of them where it names no limit, or one that is higher; as many as streams end where it allows no more; and with
    /// HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS a second connection takes the next hundred, and a third the last fifty, before anything was answered. (Until 2026-12-25 every request was a stream at once, and a second connection that
    /// was given more than its server's limit opened no third.)
    /// </summary>
    /// <param name="limit">What the server allows; null: it does not say.</param>
    /// <param name="multiple">The flag.</param>
    /// <param name="connections">The connections that it takes.</param>
    /// <param name="late">Only the first hundred come before the connection is open; the others once those are streams, and before the SETTINGS.</param>
    [Theory]
    [InlineData(null, false, 1, false)]
    [InlineData(200, false, 1, false)]
    [InlineData(100, false, 1, false)]
    [InlineData(null, true, 1, false)]
    [InlineData(200, true, 2, false)]
    [InlineData(100, true, 3, false)]
    [InlineData(null, true, 1, true)]
    [InlineData(100, true, 3, true)]
    public void OpensAHundredStreamsUntilItKnowsTheLimit(int? limit, bool multiple, int connections, bool late)
    {
        Platform.RequireLinuxX64();
        const int Requests = 250;
        using var all = new CountdownEvent(Requests);
        using var origin = new RawH2Origin((peer, index) =>
        {
            int most = limit ?? Requests, mine = multiple ? Math.Min(most, Requests - most * (index - 1)) : Requests;     // (the streams at once, and those in all)
            var streams = new List<int>();
            void Take(int count)
            {
                while (streams.Count < count)
                {
                    streams.Add(peer.ExpectFrame(H2Peer.Headers).Stream);
                    all.Signal();
                }
            }

            peer.ReadPreface();
            Take(Math.Min(100, mine));
            Assert.True(peer.NoFrameFor(H2Peer.Headers, 200), $"connection {index} opened more streams before it knew how many it may");
            peer.SendSettings(limit is null ? [] : [(3, (uint)most)]);
            Take(Math.Min(most, mine));
            Assert.True(peer.NoFrameFor(H2Peer.Headers, 200), $"connection {index} opened more streams than it may");
            Assert.True(!multiple || all.Wait(20_000), "some requests found no connection");
            for (int next = 0; next < mine; next++)
            {
                peer.Respond(streams[next], 200, "ok"u8.ToArray());
                Take(Math.Min(streams.Count + 1, mine));                            // (the stream that ended is the next one's)
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | (multiple ? UpstreamAbi.MultipleHttp2Connections : 0) });
        try
        {
            var calls = new List<H2Call>();
            using (engine.Gather())
            {
                calls.AddRange(Enumerable.Range(0, late ? 100 : Requests).Select(_ => engine.Send(upstream, "GET", "/")));
            }

            if (late)
            {
                Assert.True(SpinWait.SpinUntil(() => all.CurrentCount <= Requests - 100, 10_000), "the first hundred never were streams");
                calls.AddRange(Enumerable.Range(0, Requests - 100).Select(_ => engine.Send(upstream, "GET", "/")));
            }

            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal((0, "ok"), (call.Error, call.BodyText));
            }

            Assert.Equal(connections, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) The first SETTINGS end the hundred streams that a client opens unasked, and later ones that say nothing of the streams leave their limit as it was (RFC 9113 6.5: each parameter replaces its own value, and no other): one at a time
    /// here, before and after.
    /// </summary>
    [Fact]
    public void KeepsTheStreamLimitThroughOtherSettings()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                         // SETTINGS_MAX_CONCURRENT_STREAMS
            peer.Respond(peer.Next().Stream, 200, "first"u8.ToArray());
            peer.SendSettings((4, 70_000));                                 // SETTINGS_INITIAL_WINDOW_SIZE
            peer.Sync();
            H2Request one = peer.Next();
            Assert.True(peer.NoFrameFor(H2Peer.Headers, 200), "a second stream beside the only one that the server allows");
            peer.Respond(one.Stream, 200, "one"u8.ToArray());
            peer.Respond(peer.Next().Stream, 200, "two"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/");
            first.Wait();
            H2Call one = engine.Send(upstream, "GET", "/"), two = engine.Send(upstream, "GET", "/");
            one.Wait();
            two.Wait();
            Assert.Equal(("first", "one", "two"), (first.BodyText, one.BodyText, two.BodyText));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C4d) Past max_connections, two here of one stream each, a request waits on one of them, but for either: the first stream that ends
    /// takes it, though the one it waits behind goes on. (An answer may stream for hours.) And where the other connection closes instead,
    /// its request answered or lost with it, one is dialled in its place. Then all of it once more, over the queues that were taken from.
    /// </summary>
    /// <param name="second">What becomes of the second connection: "answers", "goes away" once it answered, or "closes".</param>
    [Theory]
    [InlineData("answers")]
    [InlineData("goes away")]
    [InlineData("closes")]
    public void TakesWhatWaitsBehindAnotherConnectionsStream(string second)
    {
        Platform.RequireLinuxX64();
        using var held = new Holds();
        using var origin = new RawH2Origin((peer, index) => ServeHeld(peer, index, held, request =>
        {
            if (second == "goes away" && request.Pseudo(":path") == "/held/2")
            {
                peer.SendGoAway(request.Stream, H2Peer.NoError);
            }

            return second != "closes" || request.Pseudo(":path") != "/held/2";
        }));
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = 2 });
        try
        {
            int by = second == "answers" ? 2 : 3;                   // the connection that takes what waits
            H2Call one = engine.Send(upstream, "GET", "/held/1");
            Assert.Equal(1, held.Arrived("/held/1"));
            H2Call two = engine.Send(upstream, "GET", "/held/2");
            Assert.Equal(2, held.Arrived("/held/2"));
            H2Call[] wait = [.. Enumerable.Range(3, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            Pause.AtLeast(100);
            Assert.All(wait, call => Assert.Equal(-1, call.Status));
            held.Release("/held/2");
            two.Wait();
            Assert.Equal(second == "closes" ? (-104, "") : (0, "2 /held/2"), (two.Error, two.BodyText));
            for (int i = 0; i < 3; i++)
            {
                wait[i].Wait();
                Assert.Equal((0, $"{by} /{i + 3}"), (wait[i].Error, wait[i].BodyText));
            }

            Assert.Equal((-1, by), (one.Status, origin.Connections));
            held.Release("/held/1");
            one.Wait();
            Assert.Equal((0, "1 /held/1"), (one.Error, one.BodyText));

            // Again, over the same two connections: the first is the first again, and what waits behind it is not lost.
            H2Call three = engine.Send(upstream, "GET", "/held/3");
            Assert.Equal(1, held.Arrived("/held/3"));
            H2Call four = engine.Send(upstream, "GET", "/held/4");
            Assert.Equal(by, held.Arrived("/held/4"));
            wait = [.. Enumerable.Range(6, 2).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            Pause.AtLeast(100);
            Assert.All(wait, call => Assert.Equal(-1, call.Status));
            held.Release("/held/4");
            for (int i = 0; i < 2; i++)
            {
                wait[i].Wait();
                Assert.Equal((0, $"{by} /{i + 6}"), (wait[i].Error, wait[i].BodyText));
            }

            four.Wait();
            Assert.Equal(-1, three.Status);
            held.Release("/held/3");
            three.Wait();
            Assert.Equal((0, $"{by} /held/4", 0, "1 /held/3", by), (four.Error, four.BodyText, three.Error, three.BodyText, origin.Connections));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C4d) ... whichever connection they wait on: three of one stream each here, nothing waiting behind the first any more - that request
    /// was cancelled -, one behind the second, when the third's stream ends, or it closes.
    /// </summary>
    /// <param name="closes">The third connection closes.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TakesWhatWaitsBehindTheSecondConnection(bool closes)
    {
        Platform.RequireLinuxX64();
        using var held = new Holds();
        using var origin = new RawH2Origin((peer, index) => ServeHeld(peer, index, held, request => !closes || request.Pseudo(":path") != "/held/3"));
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = 3 });
        try
        {
            var streams = new List<H2Call>();
            for (int i = 1; i <= 3; i++)
            {
                streams.Add(engine.Send(upstream, "GET", $"/held/{i}"));
                Assert.Equal(i, held.Arrived($"/held/{i}"));
            }

            H2Call first = engine.Send(upstream, "GET", "/first"), second = engine.Send(upstream, "GET", "/second");
            Pause.AtLeast(50);
            Assert.Equal(0, engine.Cancel(first));
            first.Wait();
            Assert.Equal((-125, -1), (first.Error, second.Status));
            held.Release("/held/3");
            second.Wait();
            Assert.Equal((0, $"{(closes ? 4 : 3)} /second"), (second.Error, second.BodyText));
            Assert.Equal((-1, -1, closes ? 4 : 3), (streams[0].Status, streams[1].Status, origin.Connections));
            held.Release("/held/1");
            held.Release("/held/2");
            Assert.All(streams, call => call.Wait());
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C4d) A connection past its lifetime takes no request more, one that waits on another connection among them: when its last stream
    /// ends it closes. (C5) Nor does it hold a place until then. Of the two that the member may have, the first is past its lifetime with an answer on it and the second has its one stream taken: the next request has a third at once,
    /// and the one behind that waits, past the end of the first, for a stream of the others.
    /// </summary>
    /// <remarks>Where the second is past its lifetime too, by a machine that was late, it holds no place either: such a round says nothing and is made again. (Until 2026-12-27 the third request waited for the first one's end.)</remarks>
    [Fact]
    public void ClosesWhatIsPastItsLifetimeThoughOthersWait()
    {
        Platform.RequireLinuxX64();
        const int Lifetime = 500;
        for (int attempt = 1; ; attempt++)
        {
            using var held = new Holds();
            using var origin = new RawH2Origin((peer, index) => ServeHeld(peer, index, held, _ => true));
            using var engine = new H2Engine();
            nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = 2, LifetimeMs = Lifetime });
            try
            {
                H2Call one = engine.Send(upstream, "GET", "/held/1");
                Assert.Equal(1, held.Arrived("/held/1"));
                Pause.AtLeast(300);
                var young = Stopwatch.StartNew();
                H2Call two = engine.Send(upstream, "GET", "/held/2");
                Assert.Equal(2, held.Arrived("/held/2"));
                Pause.AtLeast(250);                                 // (the first past it, the second not)
                H2Call three = engine.Send(upstream, "GET", "/held/3");
                Assert.Equal((3, -1), (held.Arrived("/held/3"), one.Status));      // (what holds an answer lets go after ten seconds)
                H2Call four = engine.Send(upstream, "GET", "/4");
                held.Release("/held/1");
                one.Wait();
                Pause.AtLeast(50);
                int answered = four.Status;
                held.Release("/held/3");
                three.Wait();
                four.Wait();
                bool late = young.ElapsedMilliseconds >= Lifetime && attempt < 10;
                Assert.Equal((0, "1 /held/1", 0, "3 /held/3", 0), (one.Error, one.BodyText, three.Error, three.BodyText, four.Error));
                Assert.True(late || (answered, four.BodyText, origin.Connections) == (-1, "3 /4", 3),
                    $"/4 was answered with {answered} while both connections were full, then with {four.BodyText}, over {origin.Connections} connections");
                Assert.Equal(-1, two.Status);
                held.Release("/held/2");
                two.Wait();
                Assert.Equal((0, "2 /held/2"), (two.Error, two.BodyText));
                origin.AssertNoFailures();
                if (!late)
                {
                    return;
                }
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }

    /// <summary>
    /// (C5) Nothing waits for the end of an answer on a connection that takes no more requests, though the member may have no more than that one: its server sent it away (GOAWAY), or it is past its lifetime, and the answer on it lasts, as an event
    /// stream's does. The next request has another connection at once, and the one after it goes over the same: of those that take requests there is one.
    /// </summary>
    /// <remarks>Until 2026-12-27 requests waited for that answer's end where the server had sent the connection away: for ever, at a limit of one, though the connection had carried both till then.</remarks>
    /// <param name="sentAway">By a GOAWAY; else its lifetime is over.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9113-6.8-3")]
    public void WaitsForNoAnswerOfAConnectionThatTakesNoMore(bool sentAway)
    {
        Platform.RequireLinuxX64();
        using var held = new Holds();
        using var origin = new RawH2Origin((peer, index) => ServeSentAway(peer, index, held, sentAway));
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { MaxConnections = 1, LifetimeMs = sentAway ? 0u : 300u });
        try
        {
            H2Call one = engine.Send(upstream, "GET", "/held");
            Assert.Equal(1, held.Arrived("/held"));
            Pause.AtLeast(sentAway ? 1 : 350);
            H2Call two = engine.Send(upstream, "GET", "/2"), three = engine.Send(upstream, "GET", "/3");
            two.Wait();
            three.Wait();
            Assert.Equal((0, "2 /2", 0, -1), (two.Error, two.BodyText, three.Error, one.Status));
            if (sentAway)                                           // (else a late machine may have the second one's lifetime over as well)
            {
                Assert.Equal(("2 /3", 2), (three.BodyText, origin.Connections));
            }

            held.Release("/held");
            one.Wait();
            Assert.Equal((0, "1 /held"), (one.Error, one.BodyText));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) Such a connection holds no place among several either: of the two that the member may have, the first was sent away with an answer on it and the second has its one stream taken, and the next request has a third at once. The one behind
    /// that waits: two take requests.
    /// </summary>
    [Fact]
    public void CountsNoConnectionThatWasSentAwayAmongSeveral()
    {
        Platform.RequireLinuxX64();
        using var held = new Holds();
        using var origin = new RawH2Origin((peer, index) =>
        {
            if (index == 1)
            {
                ServeSentAway(peer, index, held, sentAway: true);
            }
            else
            {
                ServeHeld(peer, index, held, _ => true);
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = 2 });
        try
        {
            H2Call one = engine.Send(upstream, "GET", "/held");
            Assert.Equal(1, held.Arrived("/held"));
            H2Call two = engine.Send(upstream, "GET", "/held/2");
            Assert.Equal(2, held.Arrived("/held/2"));
            H2Call three = engine.Send(upstream, "GET", "/held/3");
            Assert.Equal((3, -1, -1), (held.Arrived("/held/3"), one.Status, two.Status));
            H2Call four = engine.Send(upstream, "GET", "/4");
            Pause.AtLeast(400);
            Assert.Equal((-1, 3), (four.Status, origin.Connections));
            held.Release("/held/3");
            held.Release("/held/2");
            held.Release("/held");
            H2Call[] all = [one, two, three, four];
            Assert.All(all, call => call.Wait());
            Assert.Equal(("1 /held", "2 /held/2", "3 /held/3"), (one.BodyText, two.BodyText, three.BodyText));
            Assert.Contains(four.BodyText, new[] { "2 /4", "3 /4" });
            Assert.Equal(3, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) So does each of several members that take turns, whichever its place: two have their one connection sent away with an answer on it, and each has another for its share of the requests that follow. (One alone would carry them all until
    /// the other's answer ended.) The first of the three speaks HTTP/1.1, whose connection takes the next request behind its answer: it has no other, and its turns go to the member behind it. And once more, for a connection that closed is off its
    /// own member's count, and no other's.
    /// </summary>
    [Fact]
    public void GivesEveryMemberAConnectionThatTakesRequests()
    {
        Platform.RequireLinuxX64();
        using var held = new Holds();
        int came = 0;
        using var plain = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> _))
            {
                Interlocked.Increment(ref came);
                held.Hold(head.Split(' ', 3)[1], 1);
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain"u8);
            }
        });
        using var first = new RawH2Origin((peer, index) => ServeSentAway(peer, index, held, sentAway: true, name: "a", ref came));
        using var second = new RawH2Origin((peer, index) => ServeSentAway(peer, index, held, sentAway: true, name: "b", ref came));
        using var engine = new H2Engine();
        UpstreamMember* members = stackalloc UpstreamMember[3];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(plain.Port) };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(first.Port), Flags = UpstreamAbi.MemberH2c };
        members[2] = new UpstreamMember { Address = HttpAsmAddress.Loopback(second.Port), Flags = UpstreamAbi.MemberH2c };
        var options = new UpstreamOptions { Members = members, MemberCount = 3, Policy = UpstreamAbi.RoundRobin, MaxConnections = 1 };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.Equal(0, error);
        try
        {
            for (int round = 1; round <= 2; round++)
            {
                string path = $"/held/{round}", a = $"a{round + 1} /", b = $"b{round + 1} /";
                H2Call[] last = [engine.Send(upstream, "GET", path), engine.Send(upstream, "GET", path), engine.Send(upstream, "GET", path)];
                Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref came) == 3 * round, 10_000), "the three requests never came");
                string[] answers = [.. Enumerable.Range(0, 6).Select(_ =>
                {
                    H2Call call = engine.Send(upstream, "GET", "/");
                    call.Wait();
                    Assert.Equal(0, call.Error);
                    return call.BodyText;
                })];
                Assert.Equal([a, a, a, a, b, b], answers.Order(StringComparer.Ordinal));
                Assert.All(last, call => Assert.Equal(-1, call.Status));
                held.Release(path);
                Assert.All(last, call => call.Wait());
                Assert.Equal([$"a{round} {path}", $"b{round} {path}", "plain"], last.Select(call => call.BodyText).Order(StringComparer.Ordinal));
            }

            Assert.Equal((1, 3, 3), (plain.Connections, first.Connections, second.Connections));
            first.AssertNoFailures();
            second.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>(C5) Serves a connection whose request for "/held..." is answered when the test says so, and which may be sent away with it: each answer is the connection's number and the target.</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="index">Its number.</param>
    /// <param name="held">What holds the answer.</param>
    /// <param name="sentAway">A GOAWAY that takes that request in, and the client has read it before the test hears that the request came.</param>
    private static void ServeSentAway(H2Peer peer, int index, Holds held, bool sentAway)
    {
        int came = 0;
        ServeSentAway(peer, index, held, sentAway, "", ref came);
    }

    /// <summary>(C5) The same for a server of a name, which counts the requests for "/held..." that came.</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="index">Its number.</param>
    /// <param name="held">What holds the answer.</param>
    /// <param name="sentAway">Whether the connection is sent away with it.</param>
    /// <param name="name">Its name, before the number in each answer.</param>
    /// <param name="came">Counts them.</param>
    internal static void ServeSentAway(H2Peer peer, int index, Holds held, bool sentAway, string name, ref int came)
    {
        peer.Handshake();
        while (peer.ReadRequest() is { } request)
        {
            string path = request.Pseudo(":path")!;
            if (path.StartsWith("/held", StringComparison.Ordinal))
            {
                if (sentAway)
                {
                    peer.SendGoAway(request.Stream, H2Peer.NoError);
                    peer.Sync();
                }

                Interlocked.Increment(ref came);
                held.Hold(path, index);
            }

            peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"{name}{index} {path}"));
        }
    }

    /// <summary>(C4d) Requests a scripted server holds until the test lets each go.</summary>
    internal sealed class Holds : IDisposable
    {
        /// <summary>The connection each came on, by its target.</summary>
        private readonly BlockingDictionary arrived = new();

        /// <summary>What each waits for.</summary>
        private readonly ConcurrentDictionary<string, ManualResetEventSlim> released = new();

        /// <summary>A server's thread: tells which connection the request came on, and waits until it may be answered (at most ten
        /// seconds: a test that failed meanwhile lets go of nothing).</summary>
        /// <param name="target">The request's target.</param>
        /// <param name="connection">The connection's number.</param>
        public void Hold(string target, int connection)
        {
            arrived.Set(target, connection);
            released.GetOrAdd(target, _ => new ManualResetEventSlim()).Wait(10_000);
        }

        /// <summary>The test: waits until the server holds the request.</summary>
        /// <param name="target">Its target.</param>
        /// <returns>The connection it came on.</returns>
        public int Arrived(string target) => arrived.Wait(target);

        /// <summary>The test: the request may be answered.</summary>
        /// <param name="target">Its target.</param>
        public void Release(string target) => released.GetOrAdd(target, _ => new ManualResetEventSlim()).Set();

        /// <summary>Lets every one go.</summary>
        public void Dispose()
        {
            foreach (ManualResetEventSlim each in released.Values)
            {
                each.Set();                                         // (not disposed: a server's thread may still look at it)
            }
        }

        /// <summary>A dictionary whose reader waits for a key.</summary>
        private sealed class BlockingDictionary
        {
            /// <summary>What was set.</summary>
            private readonly Dictionary<string, int> values = [];

            /// <summary>Sets a key's value.</summary>
            /// <param name="key">The key.</param>
            /// <param name="value">The value.</param>
            public void Set(string key, int value)
            {
                lock (values)
                {
                    values[key] = value;
                    Monitor.PulseAll(values);
                }
            }

            /// <summary>Waits until the key is set, ten seconds at most.</summary>
            /// <param name="key">The key.</param>
            /// <returns>Its value.</returns>
            /// <exception cref="TimeoutException">It was not set.</exception>
            public int Wait(string key)
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                lock (values)
                {
                    int value;
                    while (!values.TryGetValue(key, out value))
                    {
                        if (clock.ElapsedMilliseconds > 10_000 || !Monitor.Wait(values, 10_000))
                        {
                            throw new TimeoutException($"{key} never came");
                        }
                    }

                    return value;
                }
            }
        }
    }

    /// <summary>(C4d) Serves a connection of one stream at a time: a request for "/held/..." is held until the test lets it go; each answer
    /// is the connection's number and the target.</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="index">Its number.</param>
    /// <param name="held">What holds them.</param>
    /// <param name="answers">Runs before each answer: false closes the connection instead.</param>
    internal static void ServeHeld(H2Peer peer, int index, Holds held, Func<H2Request, bool> answers)
    {
        peer.Handshake((3, 1));                                     // SETTINGS_MAX_CONCURRENT_STREAMS 1 ...
        peer.Sync();                                                // ... which the client knows from here on
        while (peer.ReadRequest() is { } request)
        {
            string path = request.Pseudo(":path")!;
            if (path.StartsWith("/held", StringComparison.Ordinal))
            {
                held.Hold(path, index);
            }

            if (!answers(request))
            {
                return;
            }

            peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"{index} {path}"));
        }
    }

    /// <summary>
    /// (C4d) A second connection that the server refuses - nothing listens at its port any more - fails no request and rests no
    /// member: what it was dialled for waits for a stream on the first, whose only one is held here, and is answered there.
    /// </summary>
    /// <param name="failFast">HTTPASM_UPSTREAM_FAIL_FAST, a client's; else a proxy's.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WaitsWhereItIsServedWhenOneMoreIsRefused(bool failFast)
    {
        Platform.RequireLinuxX64();
        using var release = new ManualResetEventSlim();
        var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((3, 1));
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/held")
                {
                    release.Wait(10_000);
                }

                peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"{index} {request.Pseudo(":path")}"));
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with
        {
            Flags = (failFast ? UpstreamAbi.FailFast : 0) | UpstreamAbi.MultipleHttp2Connections, TryDurationMs = 400,
        });
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.Equal("1 /warm", warm.BodyText);
            origin.Refuse();
            H2Call held = engine.Send(upstream, "GET", "/held");
            H2Call more = engine.Send(upstream, "GET", "/more");
            Pause.AtLeast(300);
            H2Call after = engine.Send(upstream, "GET", "/after");
            Pause.AtLeast(300);
            Assert.Equal((-1, -1), (more.Status, after.Status));    // (both wait: neither failed)
            release.Set();
            foreach ((H2Call call, string body) in new[] { (held, "1 /held"), (more, "1 /more"), (after, "1 /after") })
            {
                call.Wait();
                Assert.Equal((0, body), (call.Error, call.BodyText));
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
            origin.Dispose();
        }
    }

    /// <summary>
    /// (C3a step 3) The flag's extra connections stay within max_connections (2): past a limit of one stream each, a second request
    /// opens a second connection; a third and a fourth - both connections full, their limits known - open none, and wait. Each is
    /// answered once by a stream that ended - (C4d) whichever of the two did so first -, and every connection carrying nothing then
    /// closes at its keep-alive (300 ms). The origin holds the first two streams open until both waiting requests were placed, so the
    /// connections are full whatever the machine's pace.
    /// </summary>
    [Fact]
    public void KeepsExtraConnectionsWithinMaxConnections()
    {
        Platform.RequireLinuxX64();
        int closed = 0;
        var secondReady = new ManualResetEventSlim();
        var release = new ManualResetEventSlim();
        var served = new ConcurrentQueue<(int Connection, string Path)>();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((3, 1));
            if (index == 2)
            {
                peer.Sync();                                        // the client took its SETTINGS: its limit is known
                secondReady.Set();
            }

            while (peer.ReadRequest() is { } request)
            {
                string path = request.Pseudo(":path");
                served.Enqueue((index, path));
                if (path is "/1" or "/2")
                {
                    release.Wait(10_000);                           // both connections full until the test lets go
                }

                peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes(path));
            }

            Interlocked.Increment(ref closed);                     // the client closed it
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with
        {
            Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = 2, KeepaliveMs = 300,
        });
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            H2Call first = engine.Send(upstream, "GET", "/1");
            H2Call second = engine.Send(upstream, "GET", "/2");
            Assert.True(secondReady.Wait(10_000, TestContext.Current.CancellationToken), "no second connection came");
            H2Call third = engine.Send(upstream, "GET", "/3");
            H2Call fourth = engine.Send(upstream, "GET", "/4");
            Pause.AtLeast(200);                                     // the worker places both on the queues
            release.Set();
            foreach (H2Call call in new[] { first, second, third, fourth })
            {
                call.Wait();
                Assert.Equal(0, call.Error);
            }

            Assert.Equal(["/1", "/2", "/3", "/4"], new[] { first, second, third, fourth }.Select(c => c.BodyText));
            Assert.Equal(2, origin.Connections);
            Assert.Equal(["/warm", "/1"], served.Where(s => s.Connection == 1).Select(s => s.Path).Take(2));
            Assert.Equal("/2", served.First(s => s.Connection == 2).Path);
            Assert.Equal(["/1", "/2", "/3", "/4", "/warm"], served.Select(s => s.Path).Order(StringComparer.Ordinal));
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref closed) == 2, 5_000), "the idle connections stayed open");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request head larger than the server's frame size (16,384) goes as HEADERS and CONTINUATION frames, END_HEADERS
    /// on the last alone (RFC 9113 6.10), and arrives whole.
    /// </summary>
    [Fact]
    public void SplitsALargeHeadIntoContinuation()
    {
        Platform.RequireLinuxX64();
        var frames = new List<(int Type, int Flags, int Length)>();
        string? value = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.OnFrame = f => frames.Add((f.Type, f.Flags, f.Payload.Length));
            H2Request request = peer.Next();
            value = request.Get("x-big");
            peer.Respond(request.Stream, 200, "ok"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            string big = new('b', 40_000);
            H2Call call = engine.Send(upstream, "GET", "/big", fields: [("X-Big", big)]);
            call.Wait();
            Assert.Equal(0, call.Error);
            Assert.Equal(big, value);
            var block = frames.Where(f => f.Type is H2Peer.Headers or H2Peer.Continuation).ToList();
            Assert.Equal(H2Peer.Headers, block[0].Type);
            Assert.True(block.Count >= 3, $"{block.Count} frames");
            Assert.All(block[1..], f => Assert.Equal(H2Peer.Continuation, f.Type));
            Assert.All(block[..^1], f => Assert.Equal(0, f.Flags & H2Peer.EndHeaders));
            Assert.Equal(H2Peer.EndHeaders, block[^1].Flags & H2Peer.EndHeaders);
            Assert.All(block[..^1], f => Assert.Equal(16384, f.Length));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A cancel ends only its request: its stream is reset (RST_STREAM CANCEL) and done() hears -ECANCELED at once,
    /// while the connection and the other stream go on and are answered; a request still waiting for a stream (the
    /// limit 1 holds it) leaves the queue the same way, never sent.
    /// </summary>
    [Fact]
    public void CancelsOneStreamAlone()
    {
        Platform.RequireLinuxX64();
        var reset = new ManualResetEventSlim();
        uint resetCode = 0;
        var paths = new ConcurrentQueue<string>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 2));
            H2Request warm = peer.Next();                           // the limit known to the client from here
            peer.Respond(warm.Stream, 200, "warm"u8.ToArray());
            H2Request first = peer.Next();
            H2Request second = peer.Next();
            paths.Enqueue(first.Pseudo(":path"));
            paths.Enqueue(second.Pseudo(":path"));
            H2Request cancelled = first.Pseudo(":path") == "/cancel" ? first : second;
            H2Request kept = cancelled == first ? second : first;
            H2Frame rst = peer.ExpectFrame(H2Peer.RstStream);
            Assert.Equal(cancelled.Stream, rst.Stream);
            resetCode = BinaryPrimitives.ReadUInt32BigEndian(rst.Payload);
            reset.Set();
            peer.Respond(kept.Stream, 200, "kept"u8.ToArray());
            // The third, behind the limit until the cancel freed a stream, comes now... unless it was cancelled too.
            while (peer.TryReadRequest(300) is { } more)
            {
                paths.Enqueue(more.Pseudo(":path"));
                peer.Respond(more.Stream, 200, "more"u8.ToArray());
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.Equal("warm", warm.BodyText);
            H2Call cancel = engine.Send(upstream, "GET", "/cancel");
            H2Call kept = engine.Send(upstream, "GET", "/kept");
            H2Call queued = engine.Send(upstream, "GET", "/queued");
            Pause.AtLeast(200);                                     // the first two open, the third waiting
            Assert.Equal(0, engine.Cancel(queued));
            queued.Wait();
            Assert.Equal(Ecanceled, queued.Error);
            Assert.Equal(0, engine.Cancel(cancel));
            cancel.Wait();
            Assert.Equal(Ecanceled, cancel.Error);
            Assert.True(reset.Wait(10_000, TestContext.Current.CancellationToken), "no RST_STREAM came");
            Assert.Equal(H2Peer.Cancel, resetCode);
            kept.Wait();
            Assert.Equal("kept", kept.BodyText);
            Assert.DoesNotContain("/queued", paths);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// CONNECT, which HTTP/2's path does not carry (RFC 9113 8.5: no tunnels here), is refused per request, the
    /// connection unharmed: done() gets -EOPNOTSUPP, and a GET after it on the same connection is answered. (Until C3b
    /// an upload was refused the same way; UpstreamH2UploadTests carries them now.)
    /// </summary>
    [Fact]
    public void RefusesConnect()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "fine"));
        using var engine = new H2Engine();
        nint upstream = Upstream(server.Port);
        try
        {
            H2Call connect = engine.Send(upstream, "CONNECT", "example.com:443");
            connect.Wait();
            Assert.Equal(Eopnotsupp, connect.Error);
            H2Call get = engine.Send(upstream, "GET", "/after");
            get.Wait();
            Assert.Equal("fine", get.BodyText);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) An answer whose HEADERS end its stream is whole at its head, whatever its status: a 200 with
    /// content-length 0 and END_STREAM goes to a streamed post's head() whole - no stream named, its empty body in the
    /// response, on_body never called - and to a whole post's done() as any answer; the stream's window is never
    /// raised for it.
    /// </summary>
    [Fact]
    public void AnswersWholeWhenTheHeadEndsTheStream()
    {
        Platform.RequireLinuxX64();
        IReadOnlyList<uint> grants = [];
        var done = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int streamed = peer.Next().Stream;
            peer.SendHeaders(streamed, true, (":status", "200"), ("content-length", "0"));
            int whole = peer.Next().Stream;
            peer.SendHeaders(whole, true, (":status", "200"), ("content-length", "0"));
            peer.Sync();
            grants = [.. peer.Grants(streamed), .. peer.Grants(whole)];
            done.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/empty", pull: true);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(0, call.Stream);
            Assert.Equal(200, call.Status);
            Assert.Equal("", call.WholeBody);
            StreamCall second = streams.PostWhole(upstream, "/empty-whole");
            second.WaitHead();
            Assert.Equal(200, second.Status);
            Assert.Equal("", second.WholeBody);
            Assert.Empty(call.Calls);
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.Empty(grants);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A streamed post's answer streams over HTTP/2: head() names the stream at the final head - its body
    /// NULL and 0 - and each DATA frame's octets go to on_body as the frame comes, an empty one skipped, status 1 with
    /// the last frame's; every octet taken is granted back once a quarter of the 64 KiB window was: the origin sees one
    /// WINDOW_UPDATE of 16,384 for each full frame taken before the last, none for the last (the stream ended), and none
    /// on the connection beyond the preface's raise (the connection's window is granted as DATA comes, at 8 MiB).
    /// </summary>
    [Fact]
    public void PushesAStreamedBodyFrameByFrame()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(40_000);
        var synced = new ManualResetEventSlim();
        IReadOnlyList<uint> grants = [];
        uint connectionGrants = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "40000"));
            peer.SendData(s, body.AsSpan(0, 16384), false);
            peer.SendData(s, [], false);                            // an empty DATA: nothing to give
            peer.SendData(s, body.AsSpan(16384, 16384), false);
            peer.SendData(s, body.AsSpan(32768), true);
            peer.Sync();
            grants = peer.Grants(s);
            connectionGrants = peer.ConnectionWindowGranted;
            synced.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/pushed", pull: false);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.NotEqual(0, call.Stream);
            Assert.True(call.HeadBodyWasNull);
            Assert.Equal(200, call.Status);
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(body, call.Body);
            Assert.Equal([(16384, 0), (16384, 0), (7232, 1)], call.Calls.Select(c => (c.Length, c.Status)));
            Assert.True(synced.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            Assert.Equal([16384u, 16384u], grants);
            Assert.Equal((16u << 20) - 65535, connectionGrants);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A pushed body that on_body pauses holds the server: no WINDOW_UPDATE goes for it while it is paused,
    /// so the origin can send only the rest of the 64 KiB window - held in the stream's input - and the resume delivers
    /// all of it in one call, granting back everything taken (the pausing call's octets with it) in one WINDOW_UPDATE;
    /// the rest then flows frame by frame. A resume whose delivery pauses again grants nothing until the next resume,
    /// which has nothing held and grants alone.
    /// </summary>
    /// <param name="pauseAgain">on_body pauses the resume's delivery too.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PausesAPushedBodyAndHoldsTheServer(bool pauseAgain)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(100_000);
        var held = new ManualResetEventSlim();
        var pausedAgain = new ManualResetEventSlim();
        var checkedPause = new ManualResetEventSlim();
        var done = new ManualResetEventSlim();
        IReadOnlyList<uint> whilePaused = [], afterResume = [], atTheEnd = [];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "100000"));
            for (int at = 0; at < 65536; at += 16384)
            {
                peer.SendData(s, body.AsSpan(at, 16384), false);    // the whole window: the first frame pauses it
            }

            peer.Sync();
            whilePaused = peer.Grants(s);
            held.Set();
            if (pauseAgain)
            {
                Assert.True(pausedAgain.Wait(10_000), "the resume never paused again");
                peer.Sync();
                afterResume = peer.Grants(s);
                checkedPause.Set();
            }

            peer.SendBody(s, body[65536..], true);                  // as the resume's grant opens the window
            peer.Sync();
            atTheEnd = peer.Grants(s);
            done.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/paused", pull: false,
                push: (_, index) => index == 0 || (pauseAgain && index == 1) ? 1 : 0);
            call.WaitHead();
            Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken), "the origin never filled the window");
            Assert.Equal([16384], call.Calls.Select(c => c.Length));    // paused at the first frame: the rest held
            Assert.Equal(0, call.Resume());
            if (pauseAgain)
            {
                call.WaitCalls(2);                                  // the three frames held, in one call: paused again
                pausedAgain.Set();
                Assert.True(checkedPause.Wait(10_000, TestContext.Current.CancellationToken), "the origin never checked");
                Assert.Equal(0, call.Resume());                     // nothing held: its grant alone
            }

            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(body, call.Body);
            Assert.Equal([(16384, 0), (49152, 0), (16384, 0), (16384, 0), (1696, 1)], call.Calls.Select(c => (c.Length, c.Status)));
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.Empty(whilePaused);
            Assert.Empty(afterResume);
            Assert.Equal([65536u, 16384u, 16384u], atTheEnd);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) The end of a paused body waits for its resume: the stream leaves the connection at END_STREAM and its
    /// record waits detached with the last octets held, and
    /// the resume delivers them with status 1 in one call. The connection, unharmed, carries the next request.
    /// </summary>
    [Fact]
    public void KeepsAPausedBodysEndForItsResume()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(30_000);
        var ended = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "30000"));
            peer.SendData(s, body.AsSpan(0, 16384), false);
            peer.SendData(s, body.AsSpan(16384), true);
            peer.Sync();
            Assert.Empty(peer.Grants(s));                           // paused, then ended: nothing granted
            ended.Set();
            H2Request next = peer.Next();                           // the connection kept: the next request on it
            peer.Respond(next.Stream, 200, "next"u8.ToArray());
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/ends", pull: false, push: (_, index) => index == 0 ? 1 : 0);
            call.WaitHead();
            Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the origin never ended the body");
            Assert.Equal(0, call.Resume());
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(body, call.Body);
            Assert.Equal([(16384, 0), (13616, 1)], call.Calls.Select(c => (c.Length, c.Status)));
            StreamCall next = streams.PostWhole(upstream, "/next");
            next.WaitHead();
            Assert.Equal("next", next.WholeBody);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A pulled body goes into the buffers httpasm_upstream_read lends - every on_body call names the read's
    /// own buffer, never more than its room - as the origin sends within the windows: the stream's 64 KiB, granted back
    /// only for octets a read took, (C4h) or for the room of the read that waits, each grant a quarter of the window or more, all of them together no
    /// more than the body and that room, and no less than what the origin needed past its first window.
    /// </summary>
    [Fact]
    public void PullsAStreamedBodyIntoTheReadersBuffers()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(200_000);
        var done = new ManualResetEventSlim();
        IReadOnlyList<uint> grants = [];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "200000"));
            peer.SendBody(s, body, true);
            peer.Sync();
            grants = peer.Grants(s);
            done.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/pulled", pull: true);
            Assert.Equal(1, call.ReadToEnd(10_000));
            Assert.Equal(body, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer, "an on_body call outside the read's buffer"));
            Assert.All(call.Calls, c => Assert.InRange(c.Length, 0, 10_000));
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.All(grants, g => Assert.True(g >= 16384, $"a grant of {g}"));
            Assert.InRange(grants.Sum(g => (long)g), 200_000 - 65536, 200_000 + 10_000);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) Fill reads (HTTPASM_UPSTREAM_READ_FILL) are answered only once full or at the body's end: the first
    /// takes what the stream held, waits on the server for the rest - (C4h) which may send all the read has room for, at once - and is
    /// answered when the frames that come straight into its buffer fill it; the last gets what is left with status 1.
    /// </summary>
    [Fact]
    public void FillsReadsFromWhatIsHeldAndWhatComes()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(200_000);
        var held = new ManualResetEventSlim();
        var done = new ManualResetEventSlim();
        IReadOnlyList<uint> grants = [];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "200000"));
            peer.SendData(s, body.AsSpan(0, 16384), false);        // held: no read yet
            peer.Sync();
            held.Set();
            peer.ExpectFrame(H2Peer.WindowUpdate);                  // the first read took it, and waits for more
            peer.SendBody(s, body[16384..], true);
            peer.Sync();
            grants = peer.Grants(s);
            done.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/fill", pull: true);
            call.WaitHead();
            Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the first frame");
            Assert.Equal((65536, 0), call.Read(65536, fill: true));
            Assert.Equal((65536, 0), call.Read(65536, fill: true));
            Assert.Equal((65536, 0), call.Read(65536, fill: true));
            Assert.Equal((3392, 1), call.Read(65536, fill: true));
            Assert.Equal(body, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer, "an on_body call outside the read's buffer"));
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.Equal(65536u, grants[0]);                        // the held frame, taken by the first read, and the rest of its room
            Assert.InRange(grants.Sum(g => (long)g), 200_000 - 65536, 4 * 65536);  // (what the last read has room for among them)
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A body whose end came before its reader took it outlives its connection: at END_STREAM the stream
    /// leaves the connection, which closes at the server's GOAWAY (nothing open on it), and the record waits detached
    /// with what it holds until the reads take it, the last with status 1.
    /// </summary>
    [Fact]
    public void ReadsTheRestOfABodyThatEndedFirst()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(50_000);
        var closed = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "50000"));
            peer.SendData(s, body.AsSpan(0, 16384), false);
            peer.SendData(s, body.AsSpan(16384, 16384), false);
            peer.SendData(s, body.AsSpan(32768, 16384), false);    // (each frame within our 16,384-octet frame size)
            peer.SendData(s, body.AsSpan(49152), true);
            peer.SendGoAway(s, H2Peer.NoError);                      // no new stream: the client closes, nothing open
            peer.WaitForClose();
            closed.Set();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/ended", pull: true);
            call.WaitHead();
            Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the connection stayed open");
            Assert.Equal((20000, 0), call.Read(20_000));
            Assert.Equal((20000, 0), call.Read(20_000));
            Assert.Equal((10000, 1), call.Read(20_000));
            Assert.Equal(body, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer, "an on_body call outside the read's buffer"));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C4h) A cancel ends a streamed answer as long as its final status was not told: also one whose end, or failure, came before its reader took what it holds, so that no
    /// connection carries it any more. on_body hears -ECANCELED at once and the rest is dropped. The cancel had found nothing there, and its caller waited for good, the record kept
    /// with its octets (tests/fuzz/h2_reads.c found it). Three such answers wait: each cancel ends its own, wherever it stands among them.
    /// </summary>
    /// <param name="mode">"pulled": no read was made; "read": one was answered with a part; "paused": a pushed body paused by its first octets; "reset": the server reset the stream
    /// behind its octets, which nobody read.</param>
    [Theory]
    [InlineData("pulled")]
    [InlineData("read")]
    [InlineData("paused")]
    [InlineData("reset")]
    public void CancelsAStreamWhoseEndCameFirst(string mode)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            for (int i = 0; i < 3; i++)
            {
                int s = peer.Next().Stream;
                peer.SendHeaders(s, false, (":status", "200"));
                peer.SendData(s, Pattern(1_000), false);
                peer.SendData(s, Pattern(2_000), mode != "reset");
                if (mode == "reset")
                {
                    peer.SendU32(H2Peer.RstStream, s, H2Peer.Cancel);
                }
            }

            peer.Respond(peer.Next().Stream, 200, "their ends came before this"u8.ToArray());
            peer.Respond(peer.Next().Stream, 200, "after"u8.ToArray());
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall[] calls = [.. Enumerable.Range(0, 3).Select(i => streams.Post(upstream, $"/{i}", pull: mode != "paused", push: (_, _) => 1))];
            StreamCall marker = streams.PostWhole(upstream, "/marker");
            marker.WaitHead();
            Assert.Equal("their ends came before this", marker.WholeBody);
            if (mode == "read")
            {
                Assert.All(calls, call => Assert.Equal((700, 0), call.Read(700)));
            }

            foreach (int i in new[] { 1, 0, 2 })
            {
                int before = calls[i].Calls.Count;
                Assert.Equal(0, calls[i].Cancel());
                Assert.Equal(Ecanceled, calls[i].WaitEnd());
                Assert.Equal(before + 1, calls[i].Calls.Count);
                Assert.Equal(0, calls[i].Calls[^1].Length);
            }

            Assert.Equal(0, calls[1].Cancel());                     // told its end: a cancel finds nothing now
            StreamCall after = streams.PostWhole(upstream, "/after");
            after.WaitHead();
            Assert.Equal("after", after.WholeBody);                 // (the connection never noticed)
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A failure meets a streamed body's reader where it waits: one that waits on the server hears it at
    /// once (pushed and running: on_body(NULL, 0, the error); a read taken: its buffer, no octets); one that waits on
    /// its caller - paused, or no read taken - hears it after what the stream holds, as it would meet an HTTP/1.1
    /// connection's reset behind the octets the kernel holds. Each mode: the server's RST_STREAM (CANCEL: (C5) the code is
    /// told), or (closed) its connection's end (-ECONNRESET). A read that gets what it wants - any octet, or a fill read's whole room - is answered with
    /// it and the failure left for the next; one short of it gets the failure (a fill read's octets dropped). A resume
    /// delivers the held octets, then the failure on its own - or, paused again by them, at the next resume.
    /// </summary>
    /// <param name="mode">Where the reader waits, and how the failure comes.</param>
    [Theory]
    [InlineData("plain")]
    [InlineData("fill")]
    [InlineData("full-fill")]
    [InlineData("closed")]
    [InlineData("pushed")]
    [InlineData("pushed-on")]
    [InlineData("paused-empty")]
    [InlineData("pushed-now")]
    [InlineData("empty")]
    [InlineData("reading")]
    public void EndsAStreamWithItsFailureBehindItsOctets(string mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        var synced = new ManualResetEventSlim();
        var held = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            if (index == 2)
            {
                peer.Respond(request.Stream, 200, "after"u8.ToArray());  // (closed) the next connection
                peer.WaitForClose();
                return;
            }

            int s = request.Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "100000"));
            if (mode is "paused-empty" or "pushed-now")
            {
                peer.SendData(s, body.AsSpan(0, 16384), false);
            }
            else if (mode == "reading")
            {
                peer.SendData(s, body.AsSpan(0, 16384), false);    // held, then taken by a fill read that waits
                peer.Sync();
                held.Set();
                Assert.Equal(30_000u, BinaryPrimitives.ReadUInt32BigEndian(peer.ExpectFrame(H2Peer.WindowUpdate).Payload));    // (C4h) the read's room
            }
            else if (mode != "empty")
            {
                peer.SendData(s, body.AsSpan(0, 16384), false);
                peer.SendData(s, body.AsSpan(16384), false);
            }

            if (mode == "closed")
            {
                peer.Sync();
                peer.Abort();                                       // the connection's end under the stream
                synced.Set();
                return;
            }

            peer.SendU32(H2Peer.RstStream, s, H2Peer.Cancel);
            peer.Sync();
            synced.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            bool pushed = mode.StartsWith("pushed", StringComparison.Ordinal) || mode == "paused-empty";
            StreamCall call = streams.Post(upstream, "/failed", pull: !pushed, push: (_, index) => mode switch
            {
                "pushed" => index <= 1 ? 1 : 0,
                "pushed-on" or "paused-empty" => index == 0 ? 1 : 0,
                _ => 0,
            });
            call.WaitHead();
            if (mode == "reading")
            {
                Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the frame");
                Assert.Equal(0, call.StartRead(30_000, fill: true));
            }

            Assert.True(synced.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            if (mode == "closed")
            {
                // A request after the connection's end needs a new one: by its answer the end was met.
                StreamCall after = streams.PostWhole(upstream, "/after");
                after.WaitHead();
                Assert.Equal("after", after.WholeBody);
            }

            int failure = mode == "closed" ? Econnreset : CodeError.Reset(H2Peer.Cancel);
            switch (mode)
            {
                case "plain" or "closed":
                    Assert.Equal((15000, 0), call.Read(15_000));
                    Assert.Equal((5000, 0), call.Read(15_000));
                    Assert.Equal((0, failure), call.Read(15_000));
                    break;
                case "fill":
                    Assert.Equal((0, failure), call.Read(30_000, fill: true));
                    break;
                case "full-fill":
                    Assert.Equal((20000, 0), call.Read(20_000, fill: true));
                    Assert.Equal((0, failure), call.Read(100));
                    break;
                case "pushed":
                    Assert.Equal(0, call.Resume());
                    call.WaitCalls(2);                              // the held octets: paused again by them
                    Assert.Null(call.Final);
                    Assert.Equal(0, call.Resume());
                    break;
                case "pushed-on" or "paused-empty":
                    Assert.Equal(0, call.Resume());
                    break;
                case "empty":
                    Assert.Equal((0, failure), call.Read(100));
                    break;
                case "reading":
                    Assert.Equal((0, failure), call.WaitRead());
                    break;
            }

            Assert.Equal(failure, call.WaitEnd());
            (int, int)[] expected = mode switch
            {
                "plain" or "closed" => [(15000, 0), (5000, 0), (0, failure)],
                "full-fill" => [(20000, 0), (0, failure)],
                "pushed" or "pushed-on" => [(16384, 0), (3616, 0), (0, failure)],
                "paused-empty" or "pushed-now" => [(16384, 0), (0, failure)],
                _ => [(0, failure)],
            };
            Assert.Equal(expected, call.Calls.Select(c => (c.Length, c.Status)));
            if (mode == "reading")
            {
                Assert.True(Assert.Single(call.Calls).InReadBuffer, "the read's buffer was not given back");
            }

            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A streamed body that ends short of its content-length is malformed (RFC 9113 8.1.1): its reader hears
    /// -(HTTPASM_ERROR_RULE + CONTENT_LENGTH) - at once when it waits on the server (pushed), after what the stream
    /// holds when it waits on its caller (pulled, no read taken) - and no RST_STREAM goes: the stream is closed both ways.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailsAStreamedBodyCutShortOfItsLength(bool pull)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        var synced = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "30000"));
            peer.SendData(s, body.AsSpan(0, 16384), false);
            peer.SendData(s, body.AsSpan(16384), false);
            peer.SendData(s, [], true);                             // the end, 10,000 octets short
            peer.Sync();
            Assert.True(peer.NoFrameFor(H2Peer.RstStream, 200), "an RST_STREAM came for a closed stream");
            synced.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/short", pull: pull);
            call.WaitHead();
            Assert.True(synced.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            if (pull)
            {
                Assert.Equal((20000, 0), call.Read(30_000));
                Assert.Equal((0, -(Rule + 18)), call.Read(100));
            }

            Assert.Equal(-(Rule + 18), call.WaitEnd());
            Assert.Equal(pull ? [(20000, 0), (0, -(Rule + 18))] : [(16384, 0), (3616, 0), (0, -(Rule + 18))],
                call.Calls.Select(c => (c.Length, c.Status)));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A streamed body's trailers end it, their END_STREAM the body's end - status 1 with the octets held to a pulled read, or (pushed, paused when they came, with
    /// nothing held) on its own at the resume -, and (C5) are told with that.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsAStreamedBodyAtItsTrailers(bool pull)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(1000);
        var synced = new ManualResetEventSlim();
        var heard = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"));
            Assert.True(heard.Wait(10_000), "the head never came");         // (all of it in one read would be a whole answer: UpstreamTrailerTests)
            peer.SendData(s, body, false);
            peer.SendHeaders(s, true, ("x-digest", "abc"));
            peer.Sync();
            synced.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/trailers", pull: pull, push: (_, _) => 1);
            call.WaitHead();
            heard.Set();
            Assert.True(synced.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            if (pull)
            {
                Assert.Equal((1000, 1), call.Read(5000));
            }
            else
            {
                Assert.Equal(0, call.Resume());
            }

            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(body, call.Body);
            Assert.Equal(pull ? [(1000, 1)] : [(1000, 0), (0, 1)], call.Calls.Select(c => (c.Length, c.Status)));
            Assert.Equal(["x-digest: abc"], call.Trailers!);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A server that sends past a stream's window - 64 KiB while its reader takes nothing - breaks flow
    /// control (RFC 9113 6.9.1): the stream is reset with FLOW_CONTROL_ERROR, and its reader gets what the window held,
    /// then that code; the connection carries on.
    /// </summary>
    [Fact]
    public void ResetsAStreamWhoseServerOverrunsItsWindow()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(81_920);
        var synced = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "100000"));
            for (int at = 0; at < body.Length; at += 16384)
            {
                peer.SendData(s, body.AsSpan(at, 16384), false);    // the fifth frame passes the window
            }

            H2Frame reset = peer.ExpectFrame(H2Peer.RstStream);
            Assert.Equal(s, reset.Stream);
            Assert.Equal(H2Peer.FlowControlError, BinaryPrimitives.ReadUInt32BigEndian(reset.Payload));
            synced.Set();
            H2Request next = peer.Next();
            peer.Respond(next.Stream, 200, "next"u8.ToArray());
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/overrun", pull: true);
            call.WaitHead();
            Assert.True(synced.Wait(10_000, TestContext.Current.CancellationToken), "no RST_STREAM came");
            Assert.Equal((65536, 0), call.Read(65536, fill: true));
            Assert.Equal((0, CodeError.Broken(H2Peer.FlowControlError)), call.Read(100));
            Assert.Equal(body[..65536], call.Body);
            StreamCall next = streams.PostWhole(upstream, "/next");
            next.WaitHead();
            Assert.Equal("next", next.WholeBody);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A drain (httpasm_upstream_drain) over HTTP/2 reads nothing: the stream is reset with CANCEL - what it
    /// held dropped - and on_body's final status comes at once, 1, the connection kept for the next request (pulled, and
    /// pushed while paused). A drain made while a read was taken ends the stream as a cancel does, that read answered
    /// -ECANCELED with its buffer. A body whose end came first is only given up - 1, or the failure it waited with -, no
    /// RST_STREAM of ours.
    /// </summary>
    /// <param name="mode">Where the stream is when the drain comes.</param>
    [Theory]
    [InlineData("pulled")]
    [InlineData("pushed")]
    [InlineData("reading")]
    [InlineData("ended")]
    [InlineData("failed")]
    public void DrainsAStreamedBodyAndKeepsItsConnection(string mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        var ready = new ManualResetEventSlim();
        var taken = new ManualResetEventSlim();
        var resets = new ConcurrentQueue<int>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.RstStream)
                {
                    resets.Enqueue(frame.Stream);
                }
            };
            peer.Handshake();
            int s = peer.Next().Stream;
            switch (mode)
            {
                case "ended":
                    peer.SendHeaders(s, false, (":status", "200"), ("content-length", "20000"));
                    peer.SendData(s, body.AsSpan(0, 16384), false);    // (each frame within our frame size)
                    peer.SendData(s, body.AsSpan(16384), true);
                    break;
                case "failed":
                    peer.SendHeaders(s, false, (":status", "200"), ("content-length", "50000"));
                    peer.SendData(s, body.AsSpan(0, 1000), false);
                    peer.SendU32(H2Peer.RstStream, s, H2Peer.Cancel);
                    break;
                default:
                    peer.SendHeaders(s, false, (":status", "200"), ("content-length", "1000000"));
                    peer.SendData(s, body.AsSpan(0, 16384), false);
                    break;
            }

            peer.Sync();
            ready.Set();
            if (mode == "reading")
            {
                peer.ExpectFrame(H2Peer.WindowUpdate);              // the fill read took what was held: it waits
                taken.Set();
            }

            if (mode is "pulled" or "pushed" or "reading")
            {
                H2Frame reset = peer.ExpectFrame(H2Peer.RstStream);
                Assert.Equal(s, reset.Stream);
                Assert.Equal(H2Peer.Cancel, BinaryPrimitives.ReadUInt32BigEndian(reset.Payload));
            }

            H2Request next = peer.Next();
            peer.Respond(next.Stream, 200, "next"u8.ToArray());
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/drain", pull: mode != "pushed", push: (_, _) => 1);
            call.WaitHead();
            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            if (mode == "reading")
            {
                Assert.Equal(0, call.StartRead(30_000, fill: true));
                Assert.True(taken.Wait(10_000, TestContext.Current.CancellationToken), "the read was never taken");
            }

            Assert.Equal(0, call.Drain(1 << 20, 1000));
            int final = call.WaitEnd();
            StreamCall next = streams.PostWhole(upstream, "/next");
            next.WaitHead();
            Assert.Equal("next", next.WholeBody);
            Assert.Equal(1, origin.Connections);
            switch (mode)
            {
                case "pushed":
                    Assert.Equal([(16384, 0), (0, 1)], call.Calls.Select(c => (c.Length, c.Status)));
                    break;
                case "reading":
                    Assert.Equal(Ecanceled, final);
                    Assert.True(Assert.Single(call.Calls).InReadBuffer, "the read's buffer was not given back");
                    break;
                case "failed":
                    Assert.Equal([(0, CodeError.Reset(H2Peer.Cancel))], call.Calls.Select(c => (c.Length, c.Status)));
                    break;
                default:
                    Assert.Equal([(0, 1)], call.Calls.Select(c => (c.Length, c.Status)));
                    break;
            }

            Assert.Equal(mode is "pulled" or "pushed" or "reading" ? 1 : 0, resets.Count);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A cancel (httpasm_upstream_cancel) after the head ends a streamed body at once whatever it holds -
    /// pushed and paused, or pulled with no read taken -: on_body hears -ECANCELED with no octets, the stream is reset
    /// with CANCEL, and the connection carries the next request.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CancelsAStreamedBodyAfterItsHead(bool pull)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(3000);
        var ready = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "1000000"));
            peer.SendData(s, body.AsSpan(0, 1000), false);
            peer.SendData(s, body.AsSpan(1000), false);
            peer.Sync();
            ready.Set();
            H2Frame reset = peer.ExpectFrame(H2Peer.RstStream);
            Assert.Equal(s, reset.Stream);
            Assert.Equal(H2Peer.Cancel, BinaryPrimitives.ReadUInt32BigEndian(reset.Payload));
            H2Request next = peer.Next();
            peer.Respond(next.Stream, 200, "next"u8.ToArray());
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/cancel", pull: pull, push: (_, _) => 1);
            call.WaitHead();
            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            Assert.Equal(0, call.Cancel());
            Assert.Equal(Ecanceled, call.WaitEnd());
            Assert.Equal(pull ? [(0, Ecanceled)] : [(1000, 0), (0, Ecanceled)], call.Calls.Select(c => (c.Length, c.Status)));
            StreamCall next = streams.PostWhole(upstream, "/next");
            next.WaitHead();
            Assert.Equal("next", next.WholeBody);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) The worker's end ends every streamed body still waiting - one paused on its connection (the stop's
    /// grace lets it go on, then it ends with the connection), one whose end came first and waits detached with what it
    /// holds -: each hears -ECANCELED, what it held dropped.
    /// </summary>
    [Fact]
    public void TheStopEndsOpenAndEndedStreams()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(2000);
        var ready = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next(), second = peer.Next();
            (int open, int ended) = first.Pseudo(":path") == "/open" ? (first.Stream, second.Stream) : (second.Stream, first.Stream);
            peer.SendHeaders(open, false, (":status", "200"), ("content-length", "100000"));
            peer.SendData(open, body.AsSpan(0, 1000), false);       // delivered, and paused
            peer.SendData(open, body.AsSpan(1000), false);          // held
            peer.SendHeaders(ended, false, (":status", "200"), ("content-length", "2000"));
            // (C3e) The head read alone first: a whole body right behind it in the same read goes to head() whole
            // (uh2_whole_ahead), and this stream must stream and end while its reader waits.
            peer.Sync();
            peer.SendData(ended, body, true);                       // held, ended: detached
            peer.Sync();
            ready.Set();
            peer.WaitForClose();
        });
        var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall open = streams.Post(upstream, "/open", pull: false, push: (_, _) => 1);
            StreamCall ended = streams.Post(upstream, "/ended", pull: true);
            open.WaitHead();
            ended.WaitHead();
            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            streams.Dispose();
            Assert.Equal(Ecanceled, open.Final);
            Assert.Equal(Ecanceled, ended.Final);
            Assert.Equal([(1000, 0), (0, Ecanceled)], open.Calls.Select(c => (c.Length, c.Status)));
            Assert.Equal([(0, Ecanceled)], ended.Calls.Select(c => (c.Length, c.Status)));
            origin.AssertNoFailures();
        }
        finally
        {
            streams.Dispose();
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) Many streamed bodies on one connection at once, their readers slow and each on its own thread: the
    /// origin sends them frame by frame in turn within every window, so a reader that waits holds only its own stream -
    /// each body whole and in order, every grant a quarter of the window or more.
    /// </summary>
    [Fact]
    public void AnswersManyStreamsAsTheirReadersCome()
    {
        Platform.RequireLinuxX64();
        const int Count = 8;
        byte[][] bodies = [.. Enumerable.Range(0, Count).Select(i => Pattern(300_000 + i * 1000))];
        var done = new ManualResetEventSlim();
        var grants = new List<uint>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            var byStream = new Dictionary<int, byte[]>();
            for (int i = 0; i < Count; i++)
            {
                H2Request request = peer.Next();
                byte[] answer = bodies[int.Parse(request.Pseudo(":path")[3..], System.Globalization.CultureInfo.InvariantCulture)];
                peer.SendHeaders(request.Stream, false, (":status", "200"),
                    ("content-length", answer.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                byStream[request.Stream] = answer;
            }

            peer.SendBodies(byStream);
            peer.Sync();
            foreach (int s in byStream.Keys)
            {
                grants.AddRange(peer.Grants(s));
            }

            done.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall[] calls = [.. Enumerable.Range(0, Count).Select(i => streams.Post(upstream, $"/s/{i}", pull: true))];
            int[] statuses = new int[Count];
            bool over = false;
            var failures = new ConcurrentQueue<Exception>();
            Thread[] readers = [.. calls.Select((call, i) => new Thread(() =>
            {
                try
                {
                    call.WaitHead();
                    int status = 0;
                    while (status == 0 && !Volatile.Read(ref over))
                    {
                        (_, status) = call.Read(1000 + i * 500);
                        Thread.Sleep(1);                            // a slow reader (pacing whatever its length: no Pause)
                    }

                    statuses[i] = status;
                }
                catch (Exception e)
                {
                    failures.Enqueue(e);                            // (never thrown on a thread of its own)
                }
            }) { IsBackground = true })];
            foreach (Thread reader in readers)
            {
                reader.Start();
            }

            UpstreamPinTests.AwaitAll(readers, ref over, "the readers took too long");
            Assert.Empty(failures);
            for (int i = 0; i < Count; i++)
            {
                Assert.Equal(1, statuses[i]);
                Assert.Equal(Digest(bodies[i]), Digest(calls[i].Body));
            }

            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.All(grants, g => Assert.True(g >= 16384, $"a grant of {g}"));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A stream waiting on its caller holds no response window: while every open stream does (pulled, no
    /// read taken), the connection has no timer at all - a reader idle for far longer than the window (300 ms) loses
    /// nothing, and a read answered from what the stream holds starts none -, and only a read that waits on the server
    /// starts it: a server that then sends nothing fails the read with -ETIMEDOUT once the window passed.
    /// </summary>
    [Fact]
    public void HoldsNoResponseWindowWhileItsReaderWaits()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(10_000);
        var ready = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "30000"));
            peer.SendData(s, body, false);
            peer.Sync();
            ready.Set();
            peer.WaitForClose();                                    // nothing more: the waiting read times out
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ResponseTimeoutMs = 300 });
        try
        {
            StreamCall call = streams.Post(upstream, "/idle", pull: true);
            call.WaitHead();
            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            Pause.AtLeast(1000);
            Assert.Null(call.Final);                                // no window while its reader waits
            Assert.Equal((10000, 0), call.Read(30_000));            // from what it holds: still no window
            Pause.AtLeast(700);
            Assert.Null(call.Final);
            var clock = Stopwatch.StartNew();
            Assert.Equal((0, Etimedout), call.Read(30_000));        // waits on the server: the window runs
            Assert.InRange(clock.ElapsedMilliseconds, 250, 5000);
            Assert.Equal(Etimedout, call.WaitEnd());
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) An answer held whole keeps step 1's pace: when its body may pass the stream's 64 KiB - no
    /// content-length, or a longer one - its window is raised to 1 MiB at its head, in one WINDOW_UPDATE of 983,040,
    /// so the origin sends it all without another; a body within 64 KiB gets no update at all.
    /// </summary>
    [Fact]
    public void RaisesTheWindowOfAnAnswerHeldWhole()
    {
        Platform.RequireLinuxX64();
        byte[] large = Pattern(200_000);
        byte[] small = Pattern(1000);
        var seen = new ConcurrentDictionary<string, uint[]>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            for (int i = 0; i < 3; i++)
            {
                H2Request request = peer.Next();
                string path = request.Pseudo(":path");
                int s = request.Stream;
                byte[] answer = path == "/small" ? small : large;
                if (path == "/unsized")
                {
                    peer.SendHeaders(s, false, (":status", "200"));
                }
                else
                {
                    peer.SendHeaders(s, false, (":status", "200"),
                        ("content-length", answer.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                }

                peer.Sync();
                uint[] atHead = [.. peer.Grants(s)];
                peer.SendBody(s, answer, true);
                peer.Sync();
                seen[path] = [.. atHead, uint.MaxValue, .. peer.Grants(s).Skip(atHead.Length)];
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            foreach (string path in new[] { "/unsized", "/sized", "/small" })
            {
                H2Call call = engine.Send(upstream, "GET", path);
                call.Wait();
                Assert.Equal(0, call.Error);
                Assert.Equal(path == "/small" ? small : large, call.Body);
            }

            Assert.True(SpinWait.SpinUntil(() => seen.Count == 3, 10_000), "the origin never finished");
            Assert.Equal([983040u, uint.MaxValue], seen["/unsized"]);   // raised at the head, nothing after
            Assert.Equal([983040u, uint.MaxValue], seen["/sized"]);
            Assert.Equal([uint.MaxValue], seen["/small"]);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2; C4h: in quarters) An answer held whole is granted back as a share of whatever window its stream has: one within
    /// 64 KiB keeps the stream's first window, so a server that pads its frames - padding counts against the window (RFC 9113
    /// 6.9.1) - needs grants before its 60,000 octets of content are through: 60 frames of 1,000 octets and 255 of
    /// padding cost 75,360 octets of window. Granted only at a share of the raised window (256 KiB), it would wait for one
    /// that never comes; granted at a quarter of its own, it is answered whole.
    /// </summary>
    [Fact]
    public void GrantsAPaddedAnswerAtAQuarterOfItsWindow()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(60_000);
        var grants = new List<uint>();
        var done = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "60000"));
            long window = 65536;                                    // the client's SETTINGS_INITIAL_WINDOW_SIZE
            for (int at = 0; at < body.Length; at += 1000)
            {
                const int Cost = 1 + 1000 + 255;                    // the pad length, the data, the padding
                while (window < Cost)
                {
                    H2Frame update = peer.ExpectFrame(H2Peer.WindowUpdate);
                    if (update.Stream == s)
                    {
                        uint increment = BinaryPrimitives.ReadUInt32BigEndian(update.Payload) & 0x7FFFFFFF;
                        grants.Add(increment);
                        window += increment;
                    }
                }

                byte[] payload = new byte[Cost];
                payload[0] = 255;
                body.AsSpan(at, 1000).CopyTo(payload.AsSpan(1));
                peer.SendFrame(H2Peer.Data, H2Peer.Padded | (at + 1000 == body.Length ? H2Peer.EndStream : 0), s, payload);
                window -= Cost;
            }

            done.Set();
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/padded");
            call.Wait();
            Assert.Equal(0, call.Error);
            Assert.Equal(body, call.Body);
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.NotEmpty(grants);
            Assert.All(grants, g => Assert.InRange(g, 16384u, 65536u));    // a quarter of the stream's window, or more
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A fill read waiting on the server takes each frame straight into its buffer: one that does not fill
    /// it leaves it waiting, one that fills it exactly answers it; a frame larger than the room left fills the read and
    /// the rest waits in the stream's input - with END_STREAM, the stream leaves the connection and its record serves the
    /// next read, status 1; and a frame that ends the stream within the room answers the read with status 1. Each read is
    /// known to wait by the grant of what it took first (16,384 held).
    /// </summary>
    /// <param name="lastFits">The last frame fits the waiting read's room (else it overflows into the input).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FillsAWaitingReadFromTheFramesThatCome(bool lastFits)
    {
        Platform.RequireLinuxX64();
        int total = lastFits ? 16384 + 3616 + 16384 + 1000 : 16384 + 3616 + 16384 + 5000;
        byte[] body = Pattern(total);
        var held = new ManualResetEventSlim();
        var firstAnswered = new ManualResetEventSlim();
        var heldAgain = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"),
                ("content-length", total.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            peer.SendData(s, body.AsSpan(0, 16384), false);        // held
            peer.Sync();
            held.Set();
            Assert.Equal(20_000u, BinaryPrimitives.ReadUInt32BigEndian(peer.ExpectFrame(H2Peer.WindowUpdate).Payload));    // (C4h) the read's room
            peer.SendData(s, body.AsSpan(16384, 2000), false);     // into the waiting read: not full yet
            peer.SendData(s, body.AsSpan(18384, 1616), false);     // fills it exactly: answered
            Assert.True(firstAnswered.Wait(10_000), "the first read was never answered");
            peer.SendData(s, body.AsSpan(20000, 16384), false);    // held for the next read
            peer.Sync();
            heldAgain.Set();
            peer.ExpectFrame(H2Peer.WindowUpdate);                  // the next read took it: it waits
            peer.SendData(s, body.AsSpan(36384), true);             // the last: fits, or fills and overflows
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/waiting", pull: true);
            call.WaitHead();
            Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the first frame");
            Assert.Equal((20000, 0), call.Read(20_000, fill: true));
            firstAnswered.Set();
            Assert.True(heldAgain.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the third frame");
            if (lastFits)
            {
                Assert.Equal((17384, 1), call.Read(20_000, fill: true));
            }
            else
            {
                Assert.Equal((17384, 0), call.Read(17_384, fill: true));    // full: the rest held, the end with it
                Assert.Equal((4000, 1), call.Read(10_000));
            }

            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(body, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer, "an on_body call outside the read's buffer"));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) What a stream holds moves down to its input's start when its end has no room: a read takes part of
    /// it (the rest left at the input's end), the window it granted lets more frames come than the end has room for, and
    /// every octet still comes out in order.
    /// </summary>
    [Fact]
    public void MovesWhatAStreamHoldsWhenItsInputsEndIsFull()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(100_000);
        var held = new ManualResetEventSlim();
        var took = new ManualResetEventSlim();
        var heldMore = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "100000"));
            peer.SendData(s, body.AsSpan(0, 16384), false);
            peer.SendData(s, body.AsSpan(16384, 16384), false);
            peer.SendData(s, body.AsSpan(32768, 7232), false);     // 40,000 held
            peer.Sync();
            held.Set();
            Assert.True(took.Wait(10_000), "the read never came");
            Assert.Equal(30000u, BinaryPrimitives.ReadUInt32BigEndian(peer.ExpectFrame(H2Peer.WindowUpdate).Payload));
            for (int at = 40_000; at < 40_000 + 49_152; at += 16384)
            {
                peer.SendData(s, body.AsSpan(at, 16384), false);    // the second one finds the input's end full
            }

            peer.Sync();
            heldMore.Set();
            peer.SendBody(s, body[89_152..], true);
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/moves", pull: true);
            call.WaitHead();
            Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent");
            Assert.Equal((30000, 0), call.Read(30_000));
            took.Set();
            Assert.True(heldMore.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent more");
            int status = 0;
            while (status == 0)
            {
                (_, status) = call.Read(65536);
            }

            Assert.Equal(1, status);
            Assert.Equal(body, call.Body);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) Several bodies whose ends came first wait detached at once, each with its own octets, and leave in
    /// any order as their readers take them: the oldest (last on the worker's list), the newest (its head, another
    /// behind it), then the one left.
    /// </summary>
    [Fact]
    public void KeepsSeveralEndedStreamsApart()
    {
        Platform.RequireLinuxX64();
        string[] paths = ["/a", "/b", "/c"];
        var ready = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            var requests = new Dictionary<string, int>();
            for (int i = 0; i < paths.Length; i++)
            {
                H2Request request = peer.Next();
                requests[request.Pseudo(":path")] = request.Stream;
            }

            foreach (string path in paths)                          // ended in this order: /c heads the list
            {
                byte[] answer = Encoding.ASCII.GetBytes("body of " + path);
                peer.SendHeaders(requests[path], false, (":status", "200"),
                    ("content-length", answer.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                // (C3e) the head read alone first, so the body streams and ends while its reader waits (a whole body
                // behind it in the same read would go to head() whole: uh2_whole_ahead)
                peer.Sync();
                peer.SendData(requests[path], answer, true);
                peer.Sync();
            }

            ready.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            Dictionary<string, StreamCall> calls = paths.ToDictionary(p => p, p => streams.Post(upstream, p, pull: true));
            foreach (StreamCall call in calls.Values)
            {
                call.WaitHead();
            }

            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the origin never ended them");
            foreach (string path in new[] { "/a", "/c", "/b" })
            {
                Assert.Equal((10, 1), calls[path].Read(100));
                Assert.Equal("body of " + path, Encoding.ASCII.GetString(calls[path].Body));
            }

            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A request whose answer streams is never sent again once its head went to head(): a REFUSED_STREAM, or
    /// a GOAWAY below its stream after its head, ends it with that code - its reader hears it at the next read - rather than
    /// posting it again (a second head() would break the contract): the origin sees no second request.
    /// </summary>
    /// <param name="how">The server's word after the head: refused, or goaway.</param>
    [Theory]
    [InlineData("refused")]
    [InlineData("goaway")]
    public void NeverSendsAStreamedRequestAgainAfterItsHead(string how)
    {
        Platform.RequireLinuxX64();
        var synced = new ManualResetEventSlim();
        bool again = false;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "1000"));
            if (how == "refused")
            {
                peer.SendU32(H2Peer.RstStream, s, H2Peer.RefusedStream);
            }
            else
            {
                peer.SendGoAway(0, H2Peer.NoError);
            }

            try
            {
                peer.Sync();
                again = peer.TryReadRequest(300) is not null;
            }
            catch (Exception e) when (how == "goaway" && e is IOException or SocketException)
            {
                // After GOAWAY the client may close at once: its one stream ended with the head and GOAWAY lets the
                // connection carry nothing new, so the PING can find it closed (the coverage run of 2026-12-19 met
                // that, "the origin never synced"). Closed, it sent nothing again on it; a new connection would show
                // in origin.Connections.
            }
            finally
            {
                synced.Set();
            }

            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/once", pull: true);
            call.WaitHead();
            Assert.True(synced.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            Assert.False(again, "the request was sent again");
            Assert.Equal((0, how == "refused" ? CodeError.Reset(H2Peer.RefusedStream) : CodeError.Ended(H2Peer.NoError)), call.Read(100));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A server may answer before a request's content ended (RFC 9113 8.1): head() names the stream at once,
    /// and the content left still goes - a lent body's rest copied into the request's own memory first, since head()
    /// hands a lent body back (HTTPASM_UPSTREAM_STREAM_LENT): the caller overwrites its buffer inside head(), and the
    /// origin still receives the original octets; a copied body's rest goes from the request's own copy.
    /// </summary>
    /// <param name="lent">Lend the body, or have it copied.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void KeepsTheContentGoingWhenItsAnswerComesFirst(bool lent)
    {
        Platform.RequireLinuxX64();
        byte[] original = Pattern(200_000);
        byte[] upload = GC.AllocateArray<byte>(original.Length, pinned: true);
        original.CopyTo(upload, 0);
        byte[]? received = null;
        var done = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.ExpectFrame(H2Peer.Headers).Stream;        // the request's head: answered before its content
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "5"));
            received = peer.Next().Body;                            // the content, granted as it comes
            peer.SendData(s, "hello"u8, true);
            done.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/early", pull: true, body: upload, lent: lent,
                onStream: _ => Array.Fill(upload, (byte)0xEE));      // the caller's again inside head()
            call.WaitHead();
            Assert.Equal(1, call.ReadToEnd(100));
            Assert.Equal("hello", Encoding.ASCII.GetString(call.Body));
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.Equal(Digest(original), Digest(received!));
            origin.AssertNoFailures();
            GC.KeepAlive(upload);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A streamed answer that ends while the request's content is still going is final: the stream is reset
    /// with CANCEL - the rest of the content is not wanted - and the body's last octets come with status 1.
    /// </summary>
    [Fact]
    public void ResetsTheContentWhenTheStreamedAnswerEndsFirst()
    {
        Platform.RequireLinuxX64();
        byte[] upload = Pattern(200_000);
        uint code = 0;
        var done = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;                                 // the content stops at the first windows
            int s = peer.ExpectFrame(H2Peer.Headers).Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "2"));
            peer.SendData(s, "ok"u8, true);
            H2Frame reset = peer.ExpectFrame(H2Peer.RstStream);
            Assert.Equal(s, reset.Stream);
            code = BinaryPrimitives.ReadUInt32BigEndian(reset.Payload);
            done.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/first", pull: false, body: upload);
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal([(2, 1)], call.Calls.Select(c => (c.Length, c.Status)));
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "no RST_STREAM came");
            Assert.Equal(H2Peer.Cancel, code);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A streamed body is not bounded by the upstream's max_response_bytes (it bounds answers held whole: the
    /// reader holds a streamed one): 300,000 octets stream through an upstream whose limit is 1,000.
    /// </summary>
    [Fact]
    public void StreamsABodyPastMaxResponse()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(300_000);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "300000"));
            peer.SendBody(s, body, true);
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { MaxResponse = 1000 });
        try
        {
            StreamCall call = streams.Post(upstream, "/large", pull: true);
            Assert.Equal(1, call.ReadToEnd(65536));
            Assert.Equal(Digest(body), Digest(call.Body));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2) A resume of a pushed stream that is not paused - the caller's slip (httpasm.h: once per pause) - is
    /// harmless: the body goes on as it was.
    /// </summary>
    [Fact]
    public void ResumesAStreamThatIsNotPausedHarmlessly()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        var first = new ManualResetEventSlim();
        var resumed = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "20000"));
            peer.SendData(s, body.AsSpan(0, 10000), false);
            peer.Sync();
            first.Set();
            Assert.True(resumed.Wait(10_000), "the resume never came");
            Pause.AtLeast(200);                                     // the resume taken while the stream is open
            peer.SendData(s, body.AsSpan(10000), true);
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/running", pull: false);
            call.WaitHead();
            Assert.True(first.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent");
            Assert.Equal(0, call.Resume());
            resumed.Set();
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(body, call.Body);
            Assert.Equal([(10000, 0), (10000, 1)], call.Calls.Select(c => (c.Length, c.Status)));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An idle connection closes once the keep-alive passed (300 ms here), and a request after that opens a new one;
    /// a request whose answer never comes fails -ETIMEDOUT once the response window (400 ms) passed with nothing from
    /// the server for any stream.
    /// </summary>
    [Fact]
    public void ClosesIdleAndTimesOutSilentServers()
    {
        Platform.RequireLinuxX64();
        var closed = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            if (index == 1)
            {
                peer.Respond(request.Stream, 200, "first"u8.ToArray());
                peer.WaitForClose();
                closed.Set();
                return;
            }

            peer.WaitForClose();                                    // the second connection's request: never answered
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { KeepaliveMs = 300, ResponseTimeoutMs = 400 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal("first", first.BodyText);
            Assert.True(closed.Wait(5_000, TestContext.Current.CancellationToken), "the idle connection was not closed");
            var clock = Stopwatch.StartNew();
            H2Call second = engine.Send(upstream, "GET", "/silent");
            second.Wait();
            Assert.Equal(Etimedout, second.Error);
            Assert.InRange(clock.ElapsedMilliseconds, 350, 5_000);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 3) Each stream's response window is its own: one the server stalls fails alone, -ETIMEDOUT once its
    /// window (1.5 s) passed - its RST_STREAM CANCEL seen by the origin - while another stream on the same connection,
    /// whose frames come every 100 ms, goes on to its end; the connection stays (one dial).
    /// </summary>
    [Fact]
    public void TimesOutAStalledStreamAloneWhileAnotherMoves()
    {
        Platform.RequireLinuxX64();
        var resets = new ConcurrentQueue<(int Stream, uint Code)>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.RstStream && frame.Payload.Length == 4)
                {
                    resets.Enqueue((frame.Stream, BinaryPrimitives.ReadUInt32BigEndian(frame.Payload)));
                }
            };
            peer.Handshake();
            H2Request first = peer.Next(), second = peer.Next();
            int moving = first.Pseudo(":path") == "/moving" ? first.Stream : second.Stream;
            peer.SendHeaders(moving, false, (":status", "200"));
            for (int i = 0; i < 28; i++)
            {
                Pause.AtLeast(100);                                 // 2.8 s of progress, 100 ms apart, or what a busy machine makes of that: 400 ms were not enough there
                peer.SendData(moving, "x"u8, false);
            }

            peer.SendData(moving, [], true);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { ResponseTimeoutMs = 1_500 });
        try
        {
            var clock = Stopwatch.StartNew();
            H2Call stalled = engine.Send(upstream, "GET", "/stalled");
            H2Call moving = engine.Send(upstream, "GET", "/moving");
            stalled.Wait();
            long stalledAt = clock.ElapsedMilliseconds;
            Assert.Equal(Etimedout, stalled.Error);
            Assert.InRange(stalledAt, 1_450, 4_000);                // its own window, not the moving stream's, which would end it at 4.3 s
            moving.Wait();
            Assert.Equal(0, moving.Error);
            Assert.Equal(new string('x', 28), moving.BodyText);
            Assert.Equal(1, origin.Connections);
            Assert.True(SpinWait.SpinUntil(() => resets.Any(r => r.Code == H2Peer.Cancel), 5_000), "no RST_STREAM CANCEL came");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 3) A connection on which nothing at all came for a stream's whole window is taken for dead, as step 1's
    /// one window took it: the handshake done and a body held by a reader that waits, a request's stream waits on a
    /// server that sends nothing more - at its window's end the connection fails whole: the request -ETIMEDOUT, the held
    /// body's reader its octets then -ETIMEDOUT, and the next request dials anew.
    /// </summary>
    [Fact]
    public void FailsASilentConnectionWhole()
    {
        Platform.RequireLinuxX64();
        byte[] held = Pattern(1000);
        var ready = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            if (index == 1)
            {
                int s = peer.Next().Stream;
                peer.SendHeaders(s, false, (":status", "200"), ("content-length", "100000"));
                peer.SendData(s, held, false);                      // held: its reader reads nothing yet
                peer.Sync();
                ready.Set();
                peer.Next();                                        // the silent request: never answered
                peer.WaitForClose();
                return;
            }

            peer.Respond(peer.Next().Stream, 200, "fresh"u8.ToArray());
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ResponseTimeoutMs = 400 });
        try
        {
            StreamCall body = streams.Post(upstream, "/held", pull: true);
            body.WaitHead();
            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            StreamCall silent = streams.PostWhole(upstream, "/silent");
            silent.WaitHead();
            Assert.Equal(Etimedout, silent.HeadError);
            Assert.Equal((1000, 0), body.Read(5000));               // its octets first
            Assert.Equal((0, Etimedout), body.Read(5000));          // then the connection's end
            StreamCall fresh = streams.PostWhole(upstream, "/fresh");
            fresh.WaitHead();
            Assert.Equal("fresh", fresh.WholeBody);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 3) A request waiting for a stream - the server allows one at a time, and the one open keeps moving - waits
    /// no longer than its response window (1.5 s) from its queueing: it fails -ETIMEDOUT, never sent, while the open
    /// stream goes on to its end. A second request queued 150 ms behind it keeps its own window: still running when the
    /// first's ends (the expiry stops at it), it fails at its own end, 1.5 s from its own queueing, never sent either.
    /// </summary>
    [Fact]
    public void TimesOutARequestWaitingForAStream()
    {
        Platform.RequireLinuxX64();
        bool sentAnyway = false;
        var checkedQueue = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            peer.Respond(peer.Next().Stream, 200, "warm"u8.ToArray());   // the client learns the limit
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"));
            for (int i = 0; i < 25; i++)
            {
                Pause.AtLeast(100);                                 // 2.5 s, moving, or what a busy machine makes of that: a window of 400 ms was over between two of them there
                peer.SendData(s, "y"u8, false);
            }

            peer.SendData(s, [], true);
            sentAnyway = peer.TryReadRequest(600) is not null;
            checkedQueue.Set();
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { ResponseTimeoutMs = 1_500 });
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.Equal("warm", warm.BodyText);
            var clock = Stopwatch.StartNew();
            H2Call open = engine.Send(upstream, "GET", "/open");
            H2Call queued = engine.Send(upstream, "GET", "/queued");
            Pause.AtLeast(150);
            var laterClock = Stopwatch.StartNew();
            H2Call later = engine.Send(upstream, "GET", "/later");
            queued.Wait();
            Assert.Equal(Etimedout, queued.Error);
            Assert.InRange(clock.ElapsedMilliseconds, 1_450, 3_900);
            later.Wait();
            Assert.Equal(Etimedout, later.Error);
            Assert.InRange(laterClock.ElapsedMilliseconds, 1_450, 3_900);    // its own window, not the first's
            open.Wait();
            Assert.Equal(0, open.Error);
            Assert.Equal(new string('y', 25), open.BodyText);
            Assert.True(checkedQueue.Wait(10_000, TestContext.Current.CancellationToken), "the origin never checked");
            Assert.False(sentAnyway, "a queued request was sent after its window ended");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 3) A request waiting for a stream has its window even when no stream waits on the server: the one stream
    /// the server allows is held by a pulled reader that takes nothing (step 2: no window of its own), so the
    /// connection's only window is the queued request's - it fails -ETIMEDOUT at that window's end (400 ms), never sent,
    /// and the held stream keeps its octets for its reader.
    /// </summary>
    [Fact]
    public void TimesOutAQueuedRequestBehindAHeldStream()
    {
        Platform.RequireLinuxX64();
        byte[] held = Pattern(1000);
        bool sentAnyway = false;
        var ready = new ManualResetEventSlim();
        var checkedQueue = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            peer.Respond(peer.Next().Stream, 200, "warm"u8.ToArray());   // the client learns the limit
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "100000"));
            peer.SendData(s, held, false);                          // held: its reader takes no read
            peer.Sync();
            ready.Set();
            sentAnyway = peer.TryReadRequest(1500) is not null;     // the queued request: never sent
            checkedQueue.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ResponseTimeoutMs = 400 });
        try
        {
            StreamCall warm = streams.PostWhole(upstream, "/warm");
            warm.WaitHead();
            Assert.Equal("warm", warm.WholeBody);
            StreamCall body = streams.Post(upstream, "/held", pull: true);
            body.WaitHead();
            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the origin never synced");
            var clock = Stopwatch.StartNew();
            StreamCall queued = streams.PostWhole(upstream, "/queued");
            queued.WaitHead();
            Assert.Equal(Etimedout, queued.HeadError);
            Assert.InRange(clock.ElapsedMilliseconds, 350, 1100);   // its own window: the held stream has none
            Assert.Equal((1000, 0), body.Read(5000));               // the held stream goes on, its octets kept
            Assert.True(checkedQueue.Wait(10_000, TestContext.Current.CancellationToken), "the origin never checked");
            Assert.False(sentAnyway, "the queued request was sent after its window ended");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A connection error of the server's ends the connection with GOAWAY of the matching code, and fails the request on
    /// it with the same code: a frame before the server's SETTINGS (or a SETTINGS ACK first), a frame on an even stream,
    /// PUSH_PROMISE (push was off),
    /// a CONTINUATION with no field block open, a frame past our SETTINGS_MAX_FRAME_SIZE, ENABLE_PUSH 1, a window past
    /// 2^31 - 1, a MAX_FRAME_SIZE out of range, a WINDOW_UPDATE of 0 on the connection, a field block HPACK cannot
    /// decode, DATA on stream 0, SETTINGS of the wrong length; HEADERS on stream 0 or an idle stream, DATA on an even
    /// or idle stream, padding past its frame or with no room for its length (DATA, HEADERS), a HEADERS priority too
    /// short, a field block interrupted by another frame or continued on another stream, a block past 256 KiB
    /// (ENHANCE_YOUR_CALM), PRIORITY or RST_STREAM on stream 0, RST_STREAM on an idle stream or of the wrong length,
    /// SETTINGS on a stream, an ACK with a payload, a MAX_FRAME_SIZE past 2^24 - 1, an INITIAL_WINDOW_SIZE that takes
    /// an open stream's window past 2^31 - 1, PING on a stream or of the wrong length, GOAWAY on a stream or too
    /// short, WINDOW_UPDATE of the wrong length, past the connection's maximum, or on an even or idle stream.
    /// </summary>
    /// <param name="fault">The fault the origin commits, by name.</param>
    /// <param name="code">The GOAWAY code expected.</param>
    [Theory]
    [InlineData("data-before-settings", 0x1u)]
    [InlineData("ack-before-settings", 0x1u)]
    [InlineData("even-stream", 0x1u)]
    [InlineData("push-promise", 0x1u)]
    [InlineData("lone-continuation", 0x1u)]
    [InlineData("frame-too-large", 0x6u)]
    [InlineData("enable-push", 0x1u)]
    [InlineData("window-too-large", 0x3u)]
    [InlineData("frame-size-out-of-range", 0x1u)]
    [InlineData("zero-window-update", 0x1u)]
    [InlineData("bad-hpack", 0x9u)]
    [InlineData("data-on-stream-0", 0x1u)]
    [InlineData("settings-length", 0x6u)]
    [InlineData("headers-on-stream-0", 0x1u)]
    [InlineData("headers-idle-stream", 0x1u)]
    [InlineData("data-even-stream", 0x1u)]
    [InlineData("data-idle-stream", 0x1u)]
    [InlineData("data-pad-too-long", 0x1u)]
    [InlineData("data-pad-empty", 0x1u)]
    [InlineData("headers-pad-too-long", 0x1u)]
    [InlineData("headers-pad-empty", 0x1u)]
    [InlineData("headers-priority-short", 0x1u)]
    [InlineData("interrupted-block", 0x1u)]
    [InlineData("continuation-other-stream", 0x1u)]
    [InlineData("block-too-large", 0xbu)]
    [InlineData("priority-stream-0", 0x1u)]
    [InlineData("rst-stream-0", 0x1u)]
    [InlineData("rst-idle", 0x1u)]
    [InlineData("rst-length", 0x6u)]
    [InlineData("settings-on-stream", 0x1u)]
    [InlineData("settings-ack-payload", 0x6u)]
    [InlineData("frame-size-too-large", 0x1u)]
    [InlineData("stream-window-overflow", 0x3u)]
    [InlineData("ping-on-stream", 0x1u)]
    [InlineData("ping-length", 0x6u)]
    [InlineData("goaway-on-stream", 0x1u)]
    [InlineData("goaway-short", 0x6u)]
    [InlineData("window-length", 0x6u)]
    [InlineData("connection-window-overflow", 0x3u)]
    [InlineData("window-even-stream", 0x1u)]
    [InlineData("window-idle-stream", 0x1u)]
    [Requirement("RFC9113-6.5.2-2.4.1#2", "RFC9113-6.6-9#2", "RFC9113-6.5.2-2.4.3#4")]
    public void EndsTheConnectionOnItsErrors(string fault, uint code)
    {
        Platform.RequireLinuxX64();
        uint? goAway = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            if (fault is "data-before-settings" or "ack-before-settings")
            {
                peer.ReadPreface();
                if (fault == "data-before-settings")
                {
                    peer.SendFrame(H2Peer.Data, 0, 1, "x"u8);      // not SETTINGS first
                }
                else
                {
                    peer.SendFrame(H2Peer.Settings, H2Peer.Ack, 0, []);  // an ACK is no server preface
                }
            }
            else
            {
                peer.Handshake();
                H2Request request = peer.Next();
                switch (fault)
                {
                    case "even-stream":
                        peer.SendHeaders(2, true, (":status", "200"));
                        break;
                    case "push-promise":
                        peer.SendFrame(H2Peer.PushPromise, H2Peer.EndHeaders, request.Stream, [0, 0, 0, 2, .. peer.Block((":method", "GET"))]);
                        break;
                    case "lone-continuation":
                        peer.SendFrame(H2Peer.Continuation, H2Peer.EndHeaders, request.Stream, peer.Block((":status", "200")));
                        break;
                    case "frame-too-large":
                        peer.SendFrame(H2Peer.Data, 0, request.Stream, new byte[16385]);
                        break;
                    case "enable-push":
                        peer.SendSettings((2, 1));
                        break;
                    case "window-too-large":
                        peer.SendSettings((4, 0x80000000));
                        break;
                    case "frame-size-out-of-range":
                        peer.SendSettings((5, 16383));
                        break;
                    case "zero-window-update":
                        peer.SendU32(H2Peer.WindowUpdate, 0, 0);
                        break;
                    case "bad-hpack":
                        peer.SendFrame(H2Peer.Headers, H2Peer.EndHeaders, request.Stream, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]);
                        break;
                    case "data-on-stream-0":
                        peer.SendFrame(H2Peer.Data, 0, 0, "x"u8);
                        break;
                    case "settings-length":
                        peer.SendFrame(H2Peer.Settings, 0, 0, [0, 1, 0]);
                        break;
                    case "headers-on-stream-0":
                        peer.SendFrame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.EndStream, 0, [0x88]);
                        break;
                    case "headers-idle-stream":
                        peer.SendFrame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.EndStream, 99, [0x88]);
                        break;
                    case "data-even-stream":
                        peer.SendFrame(H2Peer.Data, 0, 2, "x"u8);
                        break;
                    case "data-idle-stream":
                        peer.SendFrame(H2Peer.Data, 0, 99, "x"u8);
                        break;
                    case "data-pad-too-long":
                        peer.SendFrame(H2Peer.Data, H2Peer.Padded, request.Stream, [5, 1, 2]);
                        break;
                    case "data-pad-empty":
                        peer.SendFrame(H2Peer.Data, H2Peer.Padded, request.Stream, []);
                        break;
                    case "headers-pad-too-long":
                        peer.SendFrame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.Padded, request.Stream, [9, 0x88]);
                        break;
                    case "headers-pad-empty":
                        peer.SendFrame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.Padded, request.Stream, []);
                        break;
                    case "headers-priority-short":
                        peer.SendFrame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.PriorityFlag, request.Stream, [0, 0, 0]);
                        break;
                    case "interrupted-block":
                        peer.SendFrame(H2Peer.Headers, 0, request.Stream, [0x88]);
                        peer.SendFrame(H2Peer.Data, 0, request.Stream, "x"u8);
                        break;
                    case "continuation-other-stream":
                        peer.SendFrame(H2Peer.Headers, 0, request.Stream, [0x88]);
                        peer.SendFrame(H2Peer.Continuation, H2Peer.EndHeaders, request.Stream + 2, []);
                        break;
                    case "block-too-large":
                        peer.SendFrame(H2Peer.Headers, 0, request.Stream, new byte[16384]);
                        for (int i = 0; i < 16; i++)
                        {
                            peer.SendFrame(H2Peer.Continuation, 0, request.Stream, new byte[16384]);
                        }

                        break;
                    case "priority-stream-0":
                        peer.SendFrame(H2Peer.Priority, 0, 0, [0, 0, 0, 0, 16]);
                        break;
                    case "rst-stream-0":
                        peer.SendU32(H2Peer.RstStream, 0, H2Peer.Cancel);
                        break;
                    case "rst-idle":
                        peer.SendU32(H2Peer.RstStream, 99, H2Peer.Cancel);
                        break;
                    case "rst-length":
                        peer.SendFrame(H2Peer.RstStream, 0, request.Stream, [0, 0, 8]);
                        break;
                    case "settings-on-stream":
                        peer.SendFrame(H2Peer.Settings, 0, 1, []);
                        break;
                    case "settings-ack-payload":
                        peer.SendFrame(H2Peer.Settings, H2Peer.Ack, 0, [0, 0, 0, 0, 0, 0]);
                        break;
                    case "frame-size-too-large":
                        peer.SendSettings((5, 16777216));
                        break;
                    case "stream-window-overflow":
                        // The stream's window to 2^31 - 1 (its 65,535 less the content it sent), then one more by SETTINGS.
                        peer.SendU32(H2Peer.WindowUpdate, request.Stream, 0x7FFFFFFFu - (65535u - (uint)request.Body.Length));
                        peer.SendSettings((4, 65536));
                        break;
                    case "ping-on-stream":
                        peer.SendFrame(H2Peer.Ping, 0, 1, "12345678"u8);
                        break;
                    case "ping-length":
                        peer.SendFrame(H2Peer.Ping, 0, 0, "1234567"u8);
                        break;
                    case "goaway-on-stream":
                        peer.SendFrame(H2Peer.GoAway, 0, 1, [0, 0, 0, 0, 0, 0, 0, 0]);
                        break;
                    case "goaway-short":
                        peer.SendFrame(H2Peer.GoAway, 0, 0, [0, 0, 0, 0, 0, 0, 0]);
                        break;
                    case "window-length":
                        peer.SendFrame(H2Peer.WindowUpdate, 0, 0, [0, 0, 1]);
                        break;
                    case "connection-window-overflow":
                        peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFF);
                        break;
                    case "window-even-stream":
                        peer.SendU32(H2Peer.WindowUpdate, 2, 100);
                        break;
                    case "window-idle-stream":
                        peer.SendU32(H2Peer.WindowUpdate, 99, 100);
                        break;
                }
            }

            goAway = peer.ExpectGoAway();
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/fault", "content"u8.ToArray());
            call.Wait();
            Assert.Equal(CodeError.Broken(code), call.Error);
            Assert.True(SpinWait.SpinUntil(() => goAway is not null, 10_000), "no GOAWAY came");
            Assert.Equal(code, goAway);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A malformed answer fails its request alone (RFC 9113 8.1.1) - RST_STREAM(PROTOCOL_ERROR), the request
    /// -(HTTPASM_ERROR_RULE + the rule), or where no rule of HTTP's names it the reset's code - and the connection serves the next request: no :status, a field
    /// with an upper-case name, a connection-specific field, a body short of or past its content-length, DATA before
    /// the head, an interim answer that ends the stream, 101, trailers that do not end the stream, content on a 204,
    /// trailers with a pseudo-field; and a stream's own errors (RFC 9113 5.4.2): PRIORITY of the wrong length
    /// (FRAME_SIZE_ERROR), a WINDOW_UPDATE of 0 or past the stream window's maximum (PROTOCOL_ERROR,
    /// FLOW_CONTROL_ERROR); and a head past what we take, the stream cancelled: more fields than the records
    /// (TOO_MANY_FIELDS), strings past the space or a list past our SETTINGS_MAX_HEADER_LIST_SIZE (HEAD_TOO_LARGE), a
    /// content-length past max_response_bytes (-EMSGSIZE).
    /// </summary>
    /// <param name="fault">The fault in the answer, by name.</param>
    /// <param name="error">The request's error expected.</param>
    /// <param name="rst">The RST_STREAM code expected (uint.MaxValue: none - the server ended the stream itself).</param>
    [Theory]
    [InlineData("no-status", -(Rule + 35), 0x1u)]
    [InlineData("upper-case-name", -(Rule + 10), 0x1u)]
    [InlineData("connection-field", -(Rule + 36), 0x1u)]
    [InlineData("short-body", -(Rule + 18), uint.MaxValue)]
    [InlineData("long-body", -(Rule + 18), 0x1u)]
    [InlineData("data-before-head", -(CodeError.Protocol + 0x1), 0x1u)]
    [InlineData("interim-ends-stream", -(Rule + 25), 0x1u)]
    [InlineData("switching-protocols", -(Rule + 25), 0x1u)]
    [InlineData("open-trailers", -(CodeError.Protocol + 0x1), 0x1u)]
    [InlineData("content-on-204", -(Rule + 18), 0x1u)]
    [InlineData("trailers-with-pseudo", -(Rule + 34), 0x1u)]
    [InlineData("priority-length", -(CodeError.Protocol + 0x6), 0x6u)]
    [InlineData("window-zero-on-stream", -(CodeError.Protocol + 0x1), 0x1u)]
    [InlineData("stream-window-overflow", -(CodeError.Protocol + 0x3), 0x3u)]
    [InlineData("too-many-fields", -(Rule + 14), 0x8u)]
    [InlineData("strings-too-large", -(Rule + 13), 0x8u)]
    [InlineData("list-too-large", -(Rule + 13), 0x8u)]
    [InlineData("content-length-past-max", Emsgsize, 0x8u)]
    [Requirement("RFC9113-8.1.1-4#2")]
    public void FailsAMalformedAnswerAlone(string fault, int error, uint rst)
    {
        Platform.RequireLinuxX64();
        uint? resetCode = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            int s = request.Stream;
            switch (fault)
            {
                case "no-status":
                    peer.SendHeaders(s, true, ("x-no", "status"));
                    break;
                case "upper-case-name":
                    peer.SendHeaders(s, true, (":status", "200"), ("X-Upper", "no"));
                    break;
                case "connection-field":
                    peer.SendHeaders(s, true, (":status", "200"), ("connection", "close"));
                    break;
                case "short-body":
                    peer.SendHeaders(s, false, (":status", "200"), ("content-length", "10"));
                    peer.SendFrame(H2Peer.Data, H2Peer.EndStream, s, "short"u8);
                    break;
                case "long-body":
                    peer.SendHeaders(s, false, (":status", "200"), ("content-length", "2"));
                    peer.SendFrame(H2Peer.Data, H2Peer.EndStream, s, "longer"u8);
                    break;
                case "data-before-head":
                    peer.SendFrame(H2Peer.Data, H2Peer.EndStream, s, "early"u8);
                    break;
                case "interim-ends-stream":
                    peer.SendHeaders(s, true, (":status", "103"));
                    break;
                case "switching-protocols":
                    peer.SendHeaders(s, false, (":status", "101"));
                    break;
                case "open-trailers":
                    peer.SendHeaders(s, false, (":status", "200"));
                    peer.SendHeaders(s, false, ("x-trailer", "not-the-end"));
                    break;
                case "content-on-204":
                    peer.SendHeaders(s, false, (":status", "204"));
                    peer.SendFrame(H2Peer.Data, H2Peer.EndStream, s, "x"u8);
                    break;
                case "trailers-with-pseudo":
                    peer.SendHeaders(s, false, (":status", "200"));
                    peer.SendHeaders(s, true, (":status", "500"));
                    break;
                case "priority-length":
                    peer.SendFrame(H2Peer.Priority, 0, s, [0, 0, 0, 0]);
                    break;
                case "window-zero-on-stream":
                    peer.SendU32(H2Peer.WindowUpdate, s, 0);
                    break;
                case "stream-window-overflow":
                    peer.SendU32(H2Peer.WindowUpdate, s, 0x7FFFFFFF);
                    break;
                case "too-many-fields":
                    peer.SendHeaders(s, true, [(":status", "200"), .. Enumerable.Range(0, 300).Select(i => ($"x-f{i}", "v"))]);
                    break;
                case "strings-too-large":
                    peer.SendHeaders(s, true, (":status", "200"), ("x-long", new string('v', 70_000)));
                    break;
                case "list-too-large":
                    // 250 records (within the 256) and 59,000 octets of strings (within the 65,536), whose list -
                    // 32 octets a field more - is past the 65,536 our SETTINGS asked for.
                    peer.SendHeaders(s, true, [(":status", "200"), .. Enumerable.Range(0, 250).Select(i => ($"x-f{i:D3}", new string('v', 230)))]);
                    break;
                case "content-length-past-max":
                    peer.SendHeaders(s, false, (":status", "200"), ("content-length", "100000000"));
                    break;
            }

            if (rst != uint.MaxValue)
            {
                // (A short body ended the stream both ways: no reset follows it.)
                H2Frame rst = peer.ExpectFrame(H2Peer.RstStream);
                Assert.Equal(s, rst.Stream);
                resetCode = BinaryPrimitives.ReadUInt32BigEndian(rst.Payload);
            }

            H2Request next = peer.Next();
            peer.Respond(next.Stream, 200, "next"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/malformed");
            call.Wait();
            Assert.Equal(error, call.Error);
            H2Call next = engine.Send(upstream, "GET", "/next");
            next.Wait();
            Assert.Equal("next", next.BodyText);
            if (rst != uint.MaxValue)
            {
                Assert.Equal(rst, resetCode);
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The server closing the connection under an open request (FIN: the read's end) fails it with -ECONNRESET when
    /// the connection never answered before; once it answered one, an idempotent request goes again on a new
    /// connection when the server resets it under the request (RST: the read's error) - as a kept-alive HTTP/1.1
    /// connection's does - and is answered there.
    /// </summary>
    [Fact]
    public void FailsOrRepeatsWhatAClosedConnectionCarried()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            switch (index)
            {
                case 1:
                    peer.ShutdownSend();                            // the first's request: its end comes under it (FIN)
                    peer.WaitForClose();
                    return;
                case 2:
                    peer.Respond(request.Stream, 200, "answered"u8.ToArray());
                    H2Request second = peer.Next();
                    Assert.Equal("/repeat", second.Pseudo(":path"));
                    peer.Abort();                                   // closed under the second: it was answered before
                    return;
                default:
                    peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes("again:" + request.Pseudo(":path")));
                    peer.WaitForClose();
                    return;
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/lost");
            first.Wait();
            Assert.Equal(Econnreset, first.Error);
            H2Call answered = engine.Send(upstream, "GET", "/answered");
            answered.Wait();
            Assert.Equal("answered", answered.BodyText);
            H2Call repeat = engine.Send(upstream, "GET", "/repeat");
            repeat.Wait();
            Assert.Equal(0, repeat.Error);
            Assert.Equal("again:/repeat", repeat.BodyText);
            Assert.Equal(3, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Frames of a stream that is gone - cancelled here, its RST_STREAM sent - are dropped: its HEADERS still decoded
    /// (the decoder's table stays in step: the next answer refers to the entry that dropped head added), its DATA,
    /// WINDOW_UPDATE, PRIORITY of either length and RST_STREAM ignored; an unasked PING ACK and an extension's frame are
    /// ignored too. The other stream's answer arrives as usual.
    /// </summary>
    [Fact]
    public void DropsTheFramesOfAStreamThatIsGone()
    {
        Platform.RequireLinuxX64();
        var both = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next();
            H2Request second = peer.Next();
            H2Request gone = first.Pseudo(":path") == "/gone" ? first : second;
            H2Request kept = gone == first ? second : first;
            both.Set();
            Assert.Equal(gone.Stream, peer.ExpectFrame(H2Peer.RstStream).Stream);
            peer.SendHeaders(gone.Stream, false, (":status", "200"), ("x-dyn", "an indexed value"));
            peer.SendFrame(H2Peer.Data, 0, gone.Stream, "late"u8);
            peer.SendU32(H2Peer.WindowUpdate, gone.Stream, 10);
            peer.SendFrame(H2Peer.Priority, 0, gone.Stream, [0, 0, 0, 0, 16]);
            peer.SendFrame(H2Peer.Priority, 0, gone.Stream, [0, 0, 0, 0]);
            peer.SendU32(H2Peer.RstStream, gone.Stream, H2Peer.Cancel);
            peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, "unasked!"u8);
            peer.SendFrame(0x10, 0, 0, "an extension's"u8);      // a type RFC 9113 does not define: ignored (4.1)
            peer.Respond(kept.Stream, 200, "kept"u8.ToArray(), ("x-dyn", "an indexed value"));
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call gone = engine.Send(upstream, "GET", "/gone");
            H2Call kept = engine.Send(upstream, "GET", "/kept");
            Assert.True(both.Wait(10_000, TestContext.Current.CancellationToken), "the requests never came");
            Assert.Equal(0, engine.Cancel(gone));
            gone.Wait();
            Assert.Equal(Ecanceled, gone.Error);
            kept.Wait();
            Assert.Equal("kept", kept.BodyText);
            Assert.Equal("an indexed value", kept.Field("x-dyn"));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// SETTINGS change what follows them (RFC 9113 6.5.2): HEADER_TABLE_SIZE 0 empties the encoder's table from its
    /// next block on (which then starts with the size update the origin's decoder reads), MAX_FRAME_SIZE 20,000 cuts a
    /// large head at 20,000, ENABLE_PUSH 0 and a MAX_HEADER_LIST_SIZE that has room for it are taken and an unknown setting ignored.
    /// </summary>
    [Fact]
    public void AppliesTheServersSettings()
    {
        Platform.RequireLinuxX64();
        var acknowledged = new ManualResetEventSlim();
        var frames = new List<(int Type, int Length)>();
        string? value = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request warm = peer.Next();
            peer.Respond(warm.Stream, 200, "warm"u8.ToArray());
            peer.AwaitAcknowledgment();                             // (the handshake's SETTINGS': read for the next ones', it let the large request go before the client knew of these, once on CI)
            peer.SendSettings((1, 0), (2, 0), (5, 20000), (6, 50_000), (0x55, 7));
            H2Frame ack = peer.ExpectFrame(H2Peer.Settings);
            Assert.Equal(H2Peer.Ack, ack.Flags);
            acknowledged.Set();
            peer.OnFrame = f => frames.Add((f.Type, f.Payload.Length));
            H2Request big = peer.Next();
            value = big.Get("x-big");
            peer.Respond(big.Stream, 200, "big"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.True(acknowledged.Wait(10_000, TestContext.Current.CancellationToken), "the settings were not acknowledged");
            string big = new('z', 45_000);
            H2Call call = engine.Send(upstream, "GET", "/big", fields: [("X-Big", big)]);
            call.Wait();
            Assert.Equal("big", call.BodyText);
            Assert.Equal(big, value);
            var block = frames.Where(f => f.Type is H2Peer.Headers or H2Peer.Continuation).ToList();
            Assert.Equal([20000, 20000], block[..2].Select(f => f.Length));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// SETTINGS_INITIAL_WINDOW_SIZE moves every open stream's send window by the change (RFC 9113 6.9.2), below 0 too:
    /// with the stream's 65,535 spent, the origin lowers it to 32,768 (the window then -32,767), and the content goes on
    /// only once WINDOW_UPDATE brought it above 0 again - all 300,000 octets arriving in the end.
    /// </summary>
    [Fact]
    public void MovesOpenStreamsWindowsWithTheSetting()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(300_000);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int stream = 0, taken = 0;
            var octets = new List<byte>();
            while (taken < 65535)
            {
                H2Frame frame = peer.NextFrame();
                stream = frame.Type == H2Peer.Headers ? frame.Stream : stream;
                if (frame.Type == H2Peer.Data)
                {
                    octets.AddRange(frame.Payload);
                    taken += frame.Payload.Length;
                }
            }

            peer.SendSettings((4, 32768));
            Assert.True(peer.NoDataFor(150), "content came with the window below 0");
            peer.SendU32(H2Peer.WindowUpdate, 0, 300_000);
            peer.SendU32(H2Peer.WindowUpdate, stream, 32767 + 300_000);
            while (true)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Data)
                {
                    octets.AddRange(frame.Payload);
                    if ((frame.Flags & H2Peer.EndStream) != 0)
                    {
                        break;
                    }
                }
            }

            peer.Respond(stream, 200, Encoding.Latin1.GetBytes($"{octets.Count}|{Digest([.. octets])}"));
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "PUT", "/window", body);
            call.Wait();
            Assert.Equal($"{body.Length}|{Digest(body)}", call.BodyText);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) SETTINGS_INITIAL_WINDOW_SIZE repeated in one frame acts as if its values came one after the other (RFC 9113 6.5.3, 6.9.2): one that takes an open stream's window past 2^31 - 1 for a moment is a
    /// FLOW_CONTROL_ERROR, though the next would bring it back, wherever in the frame it stands; a dip below and back is none, and the stream's answer comes. (The windows move once a frame, by what all of it makes of them; they moved with each value, of which 2,730
    /// fit in a frame.)
    /// </summary>
    /// <param name="values">The frame's values, in order. The stream's window is at 2^31 - 1 while the setting is 65,535.</param>
    /// <param name="error">Whether the frame is a connection error.</param>
    [Theory]
    [InlineData("65536 65535", true)]
    [InlineData("65534 65536 65535", true)]
    [InlineData("0 65536", true)]
    [InlineData("65534 65535", false)]
    [InlineData("65535 0 65534", false)]
    public void TakesRepeatedWindowSettingsInOrder(string values, bool error)
    {
        Platform.RequireLinuxX64();
        uint? goAway = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            peer.SendU32(H2Peer.WindowUpdate, request.Stream, 0x7FFFFFFFu - (65535u - (uint)request.Body.Length));
            peer.SendSettings([.. values.Split(' ').Select(value => (4, uint.Parse(value, System.Globalization.CultureInfo.InvariantCulture)))]);
            if (error)
            {
                goAway = peer.ExpectGoAway();
            }
            else
            {
                peer.Respond(request.Stream, 200, "served"u8.ToArray());
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/windows", "content"u8.ToArray());
            call.Wait();
            if (error)
            {
                Assert.Equal(CodeError.Broken(0x3), call.Error);
                Assert.True(SpinWait.SpinUntil(() => goAway is not null, 10_000), "no GOAWAY came");
                Assert.Equal(0x3u, goAway);
            }
            else
            {
                Assert.Equal("served", call.BodyText);
            }

            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) Of a SETTINGS frame with several INITIAL_WINDOW_SIZEs the last one alone decides how much content goes: with the window at 0 a frame of 50, 0 and 7 lets exactly 7 octets out, and a later 107 the other 93 of a hundred; of two
    /// requests each. (A request before them is answered behind the server's SETTINGS: until those come, a client may send 65,535 octets.)
    /// </summary>
    [Fact]
    public void MovesTheWindowsByWhatAFrameMakesOfThem()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(100);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0));
            peer.Respond(peer.Next().Stream, 200, "the window is known"u8.ToArray());
            peer.AutoGrant = false;
            var octets = new SortedDictionary<int, List<byte>>();
            Take(0);
            Assert.True(peer.NoDataFor(100), "content came with the window at 0");
            peer.SendSettings((4, 50), (4, 0), (4, 7));
            Take(7);
            Assert.True(peer.NoDataFor(100), "more content came than the frame's last value allows");
            peer.SendSettings((4, 107));
            Take(body.Length);
            foreach ((int stream, List<byte> content) in octets)
            {
                peer.Respond(stream, 200, Encoding.Latin1.GetBytes($"{content.Count}|{Digest([.. content])}"));
            }

            peer.WaitForClose();

            // Reads until both requests have come, and so much of each one's content.
            void Take(int each)
            {
                while (octets.Count < 2 || octets.Values.Any(content => content.Count < each))
                {
                    H2Frame frame = peer.NextFrame();
                    if (frame.Type == H2Peer.Headers)
                    {
                        octets.Add(frame.Stream, []);
                    }
                    else if (frame.Type == H2Peer.Data)
                    {
                        octets[frame.Stream].AddRange(frame.Payload);
                        Assert.InRange(octets[frame.Stream].Count, 0, each);
                    }
                }
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal("the window is known", first.BodyText);
            H2Call one = engine.Send(upstream, "PUT", "/one", body), other = engine.Send(upstream, "PUT", "/other", body);
            one.Wait();
            other.Wait();
            Assert.Equal(($"{body.Length}|{Digest(body)}", $"{body.Length}|{Digest(body)}"), (one.BodyText, other.BodyText));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) Three thousand streams open on one connection; half of them end, drawn by lot, the oldest and the youngest among them; as many begin, and then all end, drawn by lot again. One in seven is reset, the others are answered: each request hears its own
    /// end, and all go over the one connection. (A frame finds its stream in a table of 256 buckets: a dozen share each one here, and leave from its front, its middle and its end.)
    /// </summary>
    [Fact]
    public void FindsEachStreamAmongThousands()
    {
        Platform.RequireLinuxX64();
        const int Many = 3000, Again = 1500;
        using var halfway = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 100_000));                                   // SETTINGS_MAX_CONCURRENT_STREAMS
            peer.Respond(peer.Next().Stream, 200, "known"u8.ToArray());
            var random = new Random(1113);
            var open = new List<(int Stream, string Path)>();
            void Take(int count)
            {
                for (int i = 0; i < count; i++)
                {
                    H2Request request = peer.Next();
                    open.Add((request.Stream, request.Pseudo(":path")));
                }
            }

            void End((int Stream, string Path)[] drawn)
            {
                random.Shuffle(drawn);
                foreach ((int stream, string path) in drawn)
                {
                    if (IsReset(path))
                    {
                        peer.SendU32(H2Peer.RstStream, stream, H2Peer.InternalError);
                    }
                    else
                    {
                        peer.Respond(stream, 200, Encoding.ASCII.GetBytes(path));
                    }

                    open.Remove((stream, path));
                }
            }

            Take(Many);
            (int Stream, string Path)[] between = [.. open[1..^1]];
            random.Shuffle(between);
            End([open[0], open[^1], .. between[..(Many / 2 - 2)]]);
            halfway.Set();
            Take(Again);
            End([.. open]);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            engine.Send(upstream, "GET", "/known").Wait();
            var calls = new List<(string Path, H2Call Call)>();
            void Ask(int count)
            {
                for (int i = 0; i < count; i++)
                {
                    string path = $"/{calls.Count}";
                    calls.Add((path, engine.Send(upstream, "GET", path)));
                }
            }

            Ask(Many);
            Assert.True(SpinWait.SpinUntil(() => halfway.IsSet || origin.Failed, 60_000), "the first half did not end");
            origin.AssertNoFailures();                                      // (its connection closed, and every request would go again)
            Ask(Again);
            foreach ((string path, H2Call call) in calls)
            {
                call.Wait();
                Assert.Equal(IsReset(path) ? (path, CodeError.Reset(H2Peer.InternalError), "") : (path, 0, path), (path, call.Error, call.BodyText));
            }

            origin.AssertNoFailures();
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }

        static bool IsReset(string path) => int.Parse(path.AsSpan(1), System.Globalization.CultureInfo.InvariantCulture) % 7 == 0;
    }

    /// <summary>
    /// (M5's client, C5) What a frame costs the worker depends neither on how many streams are open nor on the one it names: with two thousand open, WINDOW_UPDATEs for the first, for one in the middle and for the last cost no more than twenty times what frames do that
    /// nobody has to find a stream for; the least of five times counts, for the machine's noise only adds. (It was some thousand times as much for the last one until 2026-12-25, a walk over all the others: nine octets of a server's and four of credit kept the worker for
    /// microseconds.)
    /// </summary>
    [Fact]
    public void FindsAStreamWithoutAWalk()
    {
        Platform.RequireLinuxX64();
        const int Many = 2000, Frames = 50_000;
        double[] least = [double.MaxValue, double.MaxValue, double.MaxValue, double.MaxValue];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 100_000));
            peer.Respond(peer.Next().Stream, 200, "known"u8.ToArray());
            int[] streams = [.. Enumerable.Range(0, Many).Select(_ => peer.Next().Stream)];
            for (int round = 0; round < 5; round++)
            {
                least[0] = Math.Min(least[0], Time(peer, 0xFA, streams[^1]));   // (a type that nobody knows: read, and passed over)
                least[1] = Math.Min(least[1], Time(peer, H2Peer.WindowUpdate, streams[0]));
                least[2] = Math.Min(least[2], Time(peer, H2Peer.WindowUpdate, streams[Many / 2]));
                least[3] = Math.Min(least[3], Time(peer, H2Peer.WindowUpdate, streams[^1]));
            }

            foreach (int stream in streams)
            {
                peer.Respond(stream, 200, "x"u8.ToArray());
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            engine.Send(upstream, "GET", "/known").Wait();
            H2Call[] calls = [.. Enumerable.Range(0, Many).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal("x", call.BodyText);
            }

            origin.AssertNoFailures();
            Assert.True(least[1..].Max() < 20 * least[0], $"ns a frame: {string.Join(", ", least.Select(ns => ns.ToString("F1", System.Globalization.CultureInfo.InvariantCulture)))} (no stream's, the first's, the middle's, the last's)");
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }

        // The time from the first of these frames, four octets of payload each, to the answer of a PING behind them.
        static double Time(H2Peer peer, int type, int stream)
        {
            byte[] frame = H2Peer.Frame(type, 0, stream, [0, 0, 0, 1]);
            byte[] all = new byte[frame.Length * Frames];
            for (int i = 0; i < Frames; i++)
            {
                frame.CopyTo(all, i * frame.Length);
            }

            var clock = Stopwatch.StartNew();
            peer.SendRaw(all);
            peer.SendFrame(H2Peer.Ping, 0, 0, new byte[8]);
            peer.ExpectFrame(H2Peer.Ping);
            return clock.Elapsed.TotalNanoseconds / Frames;
        }
    }

    /// <summary>
    /// GOAWAY with requests still waiting for a stream (the limit 1 holds two of three): the queue goes to a new
    /// connection with the stream the server did not take, a second GOAWAY naming a higher last stream changes nothing
    /// (RFC 9113 6.8: it may only fall), and the one stream taken is answered where it is.
    /// </summary>
    [Fact]
    public void SendsTheQueueElsewhereOnGoAway()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((3, 1));
            if (index == 1)
            {
                H2Request warm = peer.Next();
                peer.Respond(warm.Stream, 200, "warm"u8.ToArray());
                H2Request first = peer.Next();
                peer.SendGoAway(first.Stream, 0);
                peer.SendGoAway(first.Stream + 10, 0);
                peer.Respond(first.Stream, 200, Encoding.Latin1.GetBytes("first:" + first.Pseudo(":path")));
                peer.WaitForClose();
                return;
            }

            for (int i = 0; i < 2; i++)
            {
                H2Request request = peer.Next();
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes("second:" + request.Pseudo(":path")));
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            H2Call[] calls = [engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b"), engine.Send(upstream, "GET", "/c")];
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal(0, call.Error);
            }

            Assert.Equal(["first:/a", "second:/b", "second:/c"], calls.Select(c => c.BodyText));
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Large answers flow within our windows: 9 MiB on one stream - each 512 KiB of the stream's 1 MiB window granted
    /// back as it is taken, and the connection's 16 MiB once 8 MiB were - and an answer with no content-length, whose
    /// body grows from its first 16 KiB, both arriving whole.
    /// </summary>
    [Fact]
    public void TakesLargeAnswersWithinItsWindows()
    {
        Platform.RequireLinuxX64();
        byte[] large = Pattern(9 << 20);
        byte[] unsized = Pattern(100_000);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next();
            peer.Respond(first.Stream, 200, large);
            H2Request second = peer.Next();
            peer.Respond(second.Stream, 200, unsized, withLength: false);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/large");
            first.Wait();
            Assert.Equal(0, first.Error);
            Assert.Equal(Digest(large), Digest(first.Body));
            H2Call second = engine.Send(upstream, "GET", "/unsized");
            second.Wait();
            Assert.Equal(Digest(unsized), Digest(second.Body));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The answer to HEAD has no content whatever its content-length says (RFC 9110 9.3.2): one that ends with its
    /// HEADERS arrives with an empty body; DATA after a HEAD's head is malformed (RFC 9113 8.1.1) - its request fails,
    /// the stream reset.
    /// </summary>
    [Fact]
    public void AnswersHeadWithoutContent()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next();
            peer.SendHeaders(first.Stream, true, (":status", "200"), ("content-length", "1000"));
            H2Request second = peer.Next();
            peer.SendHeaders(second.Stream, false, (":status", "200"), ("content-length", "5"));
            peer.SendFrame(H2Peer.Data, H2Peer.EndStream, second.Stream, "xxxxx"u8);
            Assert.Equal(H2Peer.ProtocolError, BinaryPrimitives.ReadUInt32BigEndian(peer.ExpectFrame(H2Peer.RstStream).Payload));
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call first = engine.Send(upstream, "HEAD", "/first");
            first.Wait();
            Assert.Equal(0, first.Error);
            Assert.Equal(200, first.Status);
            Assert.Empty(first.Body);
            H2Call second = engine.Send(upstream, "HEAD", "/second");
            second.Wait();
            Assert.Equal(-(Rule + 18), second.Error);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Heads HTTP/2's path cannot carry fail their own request, the connection unharmed: an absolute-form target
    /// (-EOPNOTSUPP: :path takes origin-form), more fields than the parse back takes (-(RULE + TOO_MANY_FIELDS)), names
    /// past the space they are lower-cased into (-(RULE + HEAD_TOO_LARGE)). A request naming no authority goes with no
    /// :authority (its head's Host is empty, RFC 9112 3.2: RFC 9113 8.3.1) and is answered; OPTIONS * goes with :path
    /// "*" and is answered.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.3.1-2.3.2#2")]
    public void RefusesHeadsItCannotCarry()
    {
        Platform.RequireLinuxX64();
        string? target = null;
        string? authority = "unset";
        using var server = new TestServer(x =>
        {
            target = x.Target;
            authority = x.Authority;
            x.Respond(200, x.Target == "*" ? "star" : "no authority");
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(server.Port);
        try
        {
            H2Call absolute = engine.Send(upstream, "GET", "http://x.test/y");
            absolute.Wait();
            Assert.Equal(Eopnotsupp, absolute.Error);
            H2Call many = engine.Send(upstream, "GET", "/many", fields: [.. Enumerable.Range(0, 260).Select(i => ($"x-f{i}", "v"))]);
            many.Wait();
            Assert.Equal(-(Rule + 14), many.Error);
            H2Call names = engine.Send(upstream, "GET", "/names", fields:
                [("x-a" + new string('a', 25_000), "v"), ("x-b" + new string('b', 25_000), "v"), ("x-c" + new string('c', 25_000), "v")]);
            names.Wait();
            Assert.Equal(-(Rule + 13), names.Error);
            H2Call nameless = engine.Send(upstream, "GET", "/nameless", authority: null);
            nameless.Wait();
            Assert.Equal(0, nameless.Error);
            Assert.Equal("no authority", nameless.BodyText);
            Assert.Null(authority);
            H2Call star = engine.Send(upstream, "OPTIONS", "*");
            star.Wait();
            Assert.Equal("star", star.BodyText);
            Assert.Equal("*", target);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Content larger than the sockets hold, to an origin that opened its windows wide and reads nothing for 300 ms:
    /// the send meets a full socket (EAGAIN), the connection waits for room (OUT alone wakes it), the content stops
    /// going into the output past 1 MiB waiting, and all 8 MiB arrive once the origin reads.
    /// </summary>
    [Fact]
    public void WaitsForRoomInTheSocket()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(8 << 20);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));
            peer.AutoGrant = false;                                 // the windows need nothing back: only room wakes it
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
            Pause.AtLeast(300);
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{Digest(request.Body)}"));
            peer.WaitForClose();
        }, receiveBuffer: 65536);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/room", body);
            call.Wait(30_000);
            Assert.Equal(0, call.Error);
            Assert.Equal($"{body.Length}|{Digest(body)}", call.BodyText);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A connection takes requests within its lifetime (lifetime_ms 1,000 here) - a second one on it - and none past it:
    /// idle, it closes when the next one comes, which goes on a new connection.
    /// </summary>
    [Fact]
    public void RetiresAConnectionPastItsLifetime()
    {
        Platform.RequireLinuxX64();
        var closed = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            for (int i = 0; i < (index == 1 ? 2 : 1); i++)
            {
                H2Request request = peer.Next();
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{index}"));
            }

            peer.WaitForClose();
            if (index == 1)
            {
                closed.Set();
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { LifetimeMs = 1000, KeepaliveMs = 10_000 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/1");
            first.Wait();
            Assert.Equal("1", first.BodyText);
            H2Call within = engine.Send(upstream, "GET", "/within");
            within.Wait();
            Assert.Equal("1", within.BodyText);                     // the same connection, within its lifetime
            Pause.AtLeast(1200);
            H2Call second = engine.Send(upstream, "GET", "/2");
            second.Wait();
            Assert.Equal("2", second.BodyText);
            Assert.True(closed.Wait(5_000, TestContext.Current.CancellationToken), "the old connection stayed open");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A connection whose lifetime (150 ms) passed while it carried a stream closes as soon as that stream's answer
    /// came - its keep-alive (10 s) cut to what is left of its lifetime, nothing.
    /// </summary>
    [Fact]
    public void ClosesWhenItsLifetimePassedUnderAStream()
    {
        Platform.RequireLinuxX64();
        var closed = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            Pause.AtLeast(300);
            peer.Respond(request.Stream, 200, "late"u8.ToArray());
            peer.WaitForClose();
            closed.Set();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { LifetimeMs = 150, KeepaliveMs = 10_000 });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/late");
            call.Wait();
            Assert.Equal("late", call.BodyText);
            Assert.True(closed.Wait(3_000, TestContext.Current.CancellationToken), "the connection waited for its keep-alive");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request refused (REFUSED_STREAM) after its connection's lifetime passed goes again on a new connection: the old
    /// one leaves its slot inside its own turn - closing only at that turn's end, once it carries nothing.
    /// </summary>
    [Fact]
    public void RetiresAConnectionInsideItsOwnTurn()
    {
        Platform.RequireLinuxX64();
        var closed = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            if (index == 1)
            {
                Pause.AtLeast(300);
                peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
                peer.WaitForClose();
                closed.Set();
                return;
            }

            peer.Respond(request.Stream, 200, "second"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { LifetimeMs = 150, KeepaliveMs = 10_000 });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/again");
            call.Wait();
            // (Its error and the origin's failures first: a body missing says nothing of why - one class run under load
            // on 2026-12-19 failed here with an empty body, and every run since passed.)
            Assert.True(call.Error == 0, $"the request failed: {call.Error}; {origin.Connections} connections");
            origin.AssertNoFailures();
            Assert.Equal("second", call.BodyText);
            Assert.Equal(2, origin.Connections);
            Assert.True(closed.Wait(5_000, TestContext.Current.CancellationToken), "the old connection stayed open");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The worker's stop: an idle HTTP/2 connection closes at once; one carrying a stream takes no new request and
    /// closes once its answer came within the stop's grace, the request answered.
    /// </summary>
    /// <param name="busy">Whether a request is open when the stop comes.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ClosesWithItsWorkersStop(bool busy)
    {
        Platform.RequireLinuxX64();
        var closed = new ManualResetEventSlim();
        var opened = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            if (busy)
            {
                opened.Set();
                Pause.AtLeast(300);                                 // the stop is under way by now
            }

            peer.Respond(request.Stream, 200, "answered"u8.ToArray());
            peer.WaitForClose();
            closed.Set();
        });
        var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { KeepaliveMs = 10_000 });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/stop");
            if (busy)
            {
                Assert.True(opened.Wait(10_000, TestContext.Current.CancellationToken), "the request never came");
            }
            else
            {
                call.Wait();
            }

            engine.Dispose();                                       // the stop: within its grace, then the end
            call.Wait();
            Assert.Equal("answered", call.BodyText);
            Assert.True(closed.Wait(5_000, TestContext.Current.CancellationToken), "the connection stayed open");
            origin.AssertNoFailures();
        }
        finally
        {
            engine.Dispose();
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request never answered when the worker's stop's grace (5 s) ends is ended with -ECANCELED, never sent again:
    /// the worker is ending.
    /// </summary>
    [Fact]
    public void CancelsWhatTheStopsGraceLeft()
    {
        Platform.RequireLinuxX64();
        var opened = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.Next();
            opened.Set();
            peer.WaitForClose();
        });
        var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/never");
            Assert.True(opened.Wait(10_000, TestContext.Current.CancellationToken), "the request never came");
            engine.Dispose();
            call.Wait();
            Assert.Equal(Ecanceled, call.Error);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            engine.Dispose();
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An upstream no owner holds any more: its pool's idle HTTP/2 connection closes at the worker's next turn (another
    /// upstream's request wakes it), not at its keep-alive's end (10 s).
    /// </summary>
    [Fact]
    public void ClosesWhenItsUpstreamHasNoOwner()
    {
        Platform.RequireLinuxX64();
        var closed = new ManualResetEventSlim();
        using var first = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, "first"u8.ToArray());
            peer.WaitForClose();
            closed.Set();
        });
        using var second = new TestServer(x => x.Respond(200, "second"));
        using var engine = new H2Engine();
        nint orphan = Upstream(first.Port, o => o with { KeepaliveMs = 10_000 });
        nint other = Upstream(second.Port);
        try
        {
            H2Call call = engine.Send(orphan, "GET", "/first");
            call.Wait();
            Assert.Equal("first", call.BodyText);
            Native.UpstreamDestroy(orphan);
            H2Call wake = engine.Send(other, "GET", "/wake");
            wake.Wait();
            Assert.Equal("second", wake.BodyText);
            Assert.True(closed.Wait(3_000, TestContext.Current.CancellationToken), "the orphaned connection waited for its keep-alive");
            first.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(other);
        }
    }

    /// <summary>
    /// A dial nobody answers (the member's accept queue full: the SYN dropped) ends at connect_timeout_ms with every
    /// request waiting on the connection failing ETIMEDOUT (<see cref="DialError"/>): at once under HTTPASM_UPSTREAM_FAIL_FAST, nothing sent
    /// again; without it, once the member rested and each request's try window passed.
    /// </summary>
    /// <param name="failFast">The upstream's HTTPASM_UPSTREAM_FAIL_FAST.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailsWhatWaitedForADialNobodyAnswers(bool failFast)
    {
        Platform.RequireLinuxX64();
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(0);                                                 // an accept queue of one, never accepted
        using var filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        filler.Connect(listener.LocalEndPoint!);                            // it fills the queue: later SYNs are dropped
        using var engine = new H2Engine();
        nint upstream = Upstream(((IPEndPoint)listener.LocalEndPoint!).Port,
            o => o with { ConnectTimeoutMs = 200, TryDurationMs = 300, Flags = failFast ? UpstreamAbi.FailFast : 0 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/1");
            H2Call second = engine.Send(upstream, "GET", "/2");
            first.Wait();
            second.Wait();
            Assert.Equal(DialError.Of(Etimedout), first.Error);
            Assert.Equal(DialError.Of(Etimedout), second.Error);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Phase G's path - a server's handler forwarding its exchange with httpasm_exchange_send - to an H2C upstream: the
    /// answer is relayed to the client over HTTP/1.1 (done() applies it on the exchange's worker), and three requests
    /// one after the other go as three streams on the one HTTP/2 connection to the upstream.
    /// </summary>
    [Fact]
    public void RelaysAnExchangeThroughAnH2cUpstream()
    {
        Platform.RequireLinuxX64();
        var versions = new ConcurrentQueue<int>();
        var ports = new ConcurrentQueue<int>();
        using var origin = new TestServer(x =>
        {
            versions.Enqueue(x.Version);
            HttpAsmAddress peer = default;
            Assert.Equal(0, Native.ExchangePeer(x.Pointer, &peer));
            ports.Enqueue(peer.Port);                               // the connection, told by its client port
            x.Respond(200, "relayed " + x.Target);
        });
        using var forwarder = new Forwarder([origin.Port], o =>
        {
            o.Members[0].Flags = UpstreamAbi.MemberH2c;
            return o;
        });
        using var front = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(front.Port);
        for (int i = 0; i < 3; i++)
        {
            c.Send($"GET /r{i} HTTP/1.1\r\nHost: site.test\r\n\r\n");
            RawResponse response = c.ReadResponse();
            Assert.Equal(200, response.Status);
            Assert.Equal($"relayed /r{i}", response.Text);
        }

        Assert.Equal([0, 0, 0], forwarder.Errors);
        Assert.Equal([20, 20, 20], versions);
        Assert.Single(ports.Distinct());
    }

    /// <summary>
    /// A cancel while the connection still dials (nobody answers its SYN) takes the request off the queue with
    /// -ECANCELED and sends nothing - no frame may go before the preface -; the request left on the queue fails with the
    /// dial's ETIMEDOUT (<see cref="DialError"/>) once connect_timeout_ms passed.
    /// </summary>
    [Fact]
    public void CancelsWhileTheConnectionDials()
    {
        Platform.RequireLinuxX64();
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(0);                                                 // an accept queue of one, never accepted
        using var filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        filler.Connect(listener.LocalEndPoint!);                            // it fills the queue: later SYNs are dropped
        using var engine = new H2Engine();
        nint upstream = Upstream(((IPEndPoint)listener.LocalEndPoint!).Port, o => o with { ConnectTimeoutMs = 600 });
        try
        {
            H2Call cancelled = engine.Send(upstream, "GET", "/cancelled");
            H2Call left = engine.Send(upstream, "GET", "/left");
            Pause.AtLeast(100);                                     // both on the dialling connection's queue
            Assert.Equal(0, engine.Cancel(cancelled));
            cancelled.Wait();
            Assert.Equal(Ecanceled, cancelled.Error);
            left.Wait();
            Assert.Equal(DialError.Of(Etimedout), left.Error);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A cancel of a request already answered finds nothing on the connection and changes nothing: the next request on
    /// it is answered.
    /// </summary>
    [Fact]
    public void CancelOfAnAnsweredRequestFindsNothing()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Target));
        using var engine = new H2Engine();
        nint upstream = Upstream(server.Port);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal(0, engine.Cancel(first));
            H2Call second = engine.Send(upstream, "GET", "/second");
            second.Wait();
            Assert.Equal("/second", second.BodyText);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Frames that come in pieces wait for their rest: a HEADERS frame's header alone, then its payload 100 ms later; a
    /// DATA frame cut after four of its octets.
    /// </summary>
    [Fact]
    public void WaitsForFramesThatComeInPieces()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            byte[] head = H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, request.Stream, peer.Block((":status", "200"), ("content-length", "10")));
            peer.SendRaw(head[..9]);
            Pause.AtLeast(100);
            peer.SendRaw(head[9..]);
            byte[] data = H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, request.Stream, "0123456789"u8.ToArray());
            peer.SendRaw(data[..13]);
            Pause.AtLeast(100);
            peer.SendRaw(data[13..]);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/pieces");
            call.Wait();
            Assert.Equal("0123456789", call.BodyText);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An answer that ends while the request's content is still going (the origin took the window's 65,535 octets and
    /// granted nothing): the rest is not wanted - RST_STREAM(CANCEL) after a whole answer, which done() gets; after a
    /// body short of its content-length, RST_STREAM(PROTOCOL_ERROR), the request failing with the rule.
    /// </summary>
    /// <param name="whole">A whole answer, or one short of its content-length.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void EndsItsContentWhenTheAnswerCameFirst(bool whole)
    {
        Platform.RequireLinuxX64();
        uint code = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int stream = 0, taken = 0;
            while (taken < 65535)
            {
                H2Frame frame = peer.NextFrame();
                stream = frame.Type == H2Peer.Headers ? frame.Stream : stream;
                taken += frame.Type == H2Peer.Data ? frame.Payload.Length : 0;
            }

            if (whole)
            {
                peer.Respond(stream, 200, "early"u8.ToArray());
            }
            else
            {
                peer.SendHeaders(stream, false, (":status", "200"), ("content-length", "10"));
                peer.SendFrame(H2Peer.Data, H2Peer.EndStream, stream, "short"u8);
            }

            code = BinaryPrimitives.ReadUInt32BigEndian(peer.ExpectFrame(H2Peer.RstStream).Payload);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/early", Pattern(300_000));
            call.Wait();
            Assert.Equal(whole ? 0 : -(Rule + 18), call.Error);
            Assert.Equal(whole ? "early" : "", call.BodyText);
            Assert.True(SpinWait.SpinUntil(() => code != 0, 10_000), "no RST_STREAM came");
            Assert.Equal(whole ? H2Peer.Cancel : H2Peer.ProtocolError, code);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A dial refused by the dial's own call (a multicast member: connect answers -ENETUNREACH before any packet leaves)
    /// or by the server's RST (a closed port: -ECONNREFUSED, read from SO_ERROR when the dial ends) fails its request
    /// with that error under HTTPASM_UPSTREAM_FAIL_FAST, at once.
    /// </summary>
    /// <param name="atOnce">The connect itself refuses, or the dial's end reports the refusal.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailsADialRefused(bool atOnce)
    {
        Platform.RequireLinuxX64();
        using var engine = new H2Engine();
        var member = new UpstreamMember
        {
            Address = atOnce ? HttpAsmAddress.FromIpv4(0x010000E0, 80) : HttpAsmAddress.Loopback(ScriptedUpstream.ClosedPort()),
            Flags = UpstreamAbi.MemberH2c,
        };
        var options = new UpstreamOptions { Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.NotEqual(0, upstream);
        try
        {
            var clock = Stopwatch.StartNew();
            H2Call call = engine.Send(upstream, "GET", "/refused");
            call.Wait();
            Assert.Equal(DialError.Of(atOnce ? -101 : -111), call.Error);   // -ENETUNREACH, -ECONNREFUSED
            Assert.True(clock.ElapsedMilliseconds < 1_000, $"the failure took {clock.ElapsedMilliseconds} ms");
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An upstream that loses its last owner while its HTTP/2 connection still dials (nobody answers the SYN) keeps that
    /// connection for the request on its queue: the pool's close at the worker's next turn takes no new request but
    /// leaves the dial going, and the request fails with the dial's ETIMEDOUT (<see cref="DialError"/>) at connect_timeout_ms (fail fast).
    /// </summary>
    [Fact]
    public void KeepsAQueueThroughItsUpstreamsLastOwner()
    {
        Platform.RequireLinuxX64();
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(0);                                                 // an accept queue of one, never accepted
        using var filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        filler.Connect(listener.LocalEndPoint!);                            // it fills the queue: later SYNs are dropped
        using var server = new TestServer(x => x.Respond(200, "awake"));
        using var engine = new H2Engine();
        nint orphan = Upstream(((IPEndPoint)listener.LocalEndPoint!).Port, o => o with { ConnectTimeoutMs = 800 });
        nint other = Upstream(server.Port);
        try
        {
            H2Call queued = engine.Send(orphan, "GET", "/queued");
            Pause.AtLeast(100);                                     // the worker took it: its pool holds the upstream
            Native.UpstreamDestroy(orphan);                         // the last owner gone
            H2Call wake = engine.Send(other, "GET", "/wake");      // a turn of the worker: the orphaned pool is seen
            wake.Wait();
            Assert.Equal("awake", wake.BodyText);
            queued.Wait();
            Assert.Equal(DialError.Of(Etimedout), queued.Error);
        }
        finally
        {
            Native.UpstreamDestroy(other);
        }
    }

    /// <summary>
    /// A server that allows no stream (SETTINGS_MAX_CONCURRENT_STREAMS 0, after a first answer) holds a request on the
    /// connection's queue - nothing of it sent - until a SETTINGS raising the limit lets it start; it is answered then.
    /// </summary>
    [Fact]
    public void WaitsWhileTheServerAllowsNoStream()
    {
        Platform.RequireLinuxX64();
        var ready = new ManualResetEventSlim();
        bool held = false;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request warm = peer.Next();
            peer.Respond(warm.Stream, 200, "warm"u8.ToArray());
            peer.AwaitAcknowledgment();                             // (the handshake's: the next one is that of these)
            peer.SendSettings((3, 0));
            Assert.Equal(H2Peer.Ack, peer.ExpectFrame(H2Peer.Settings).Flags);
            ready.Set();
            held = peer.NoFrameFor(H2Peer.Headers, 300);
            peer.SendSettings((3, 5));
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, "started"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.True(ready.Wait(10_000, TestContext.Current.CancellationToken), "the settings were not acknowledged");
            H2Call call = engine.Send(upstream, "GET", "/held");
            call.Wait();
            Assert.Equal("started", call.BodyText);
            Assert.True(held, "the request went while the server allowed no stream");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) A server that says how large a request's fields may be together (SETTINGS_MAX_HEADER_LIST_SIZE, 1,000 here) is sent none that are larger: that request fails alone with PEER_FIELD_LIMIT, nothing of it sent, and the answer
    /// that another waits for over the same connection comes. One of just that size goes: a field's name and value count and 32 more, the pseudo-fields' too (RFC 9113 6.5.2). What a server said holds for the first requests on the next
    /// connection as well, which leave before its own word; that one names no limit, and then the same request goes. httpasm_upstream_field_limit tells what holds.
    /// </summary>
    [Fact]
    public void KeepsToTheServersFieldLimit()
    {
        Platform.RequireLinuxX64();
        const int limit = 1000;
        using var second = new ManualResetEventSlim();
        using var said = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            void Answer(H2Request request) => peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"{request.Fields.Sum(f => f.Name.Length + f.Value.Length + 32)}"));
            if (index == 1)
            {
                peer.Handshake((6, limit));
                Answer(peer.Next());
                H2Request held = peer.Next();
                Answer(peer.Next());                                        // (the one that is too large would come here)
                Answer(held);
                return;                                                     // and the connection ends
            }

            peer.ReadPreface();                                             // (no frame yet: H2Peer acknowledges the client's SETTINGS as it reads them, and that is no server's first word)
            second.Set();
            Assert.True(said.Wait(10_000), "the test never let the settings go");
            peer.SendSettings();
            Answer(peer.Next());
            Answer(peer.Next());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        (int Error, string Body) Send(int octets)
        {
            H2Call call = engine.Send(upstream, "GET", "/", fields: octets < 0 ? [] : [("x-big", new string('b', octets))]);
            call.Wait();
            return (call.Error, call.BodyText);
        }

        try
        {
            Assert.Equal((ulong.MaxValue, ulong.MaxValue), (Native.UpstreamFieldLimit(upstream, 0), Native.UpstreamFieldLimit(0, 0)));
            (int error, string bare) = Send(-1);                            // (its answer comes behind the server's SETTINGS)
            Assert.Equal(0, error);
            int room = limit - int.Parse(bare) - "x-big".Length - 32;
            Assert.Equal((ulong)limit, Native.UpstreamFieldLimit(upstream, 0));
            Assert.Equal(ulong.MaxValue, Native.UpstreamFieldLimit(upstream, 1));
            H2Call held = engine.Send(upstream, "GET", "/");
            Assert.Equal(ErrorRule.Of(ParseError.PeerFieldLimit), Send(room + 1).Error);
            Assert.Equal((0, $"{limit}"), Send(room));
            held.Wait();
            Assert.Equal((0, bare), (held.Error, held.BodyText));
            Assert.True(SpinWait.SpinUntil(() => Native.UpstreamInUse(upstream) == 0, 10_000), "the connection was kept");

            H2Call early = engine.Send(upstream, "GET", "/");
            Assert.True(second.Wait(10_000, TestContext.Current.CancellationToken), "no second connection was made");
            Assert.Equal(ErrorRule.Of(ParseError.PeerFieldLimit), Send(room + 1).Error);    // its server has said nothing yet
            said.Set();
            early.Wait();
            Assert.Equal((0, bare), (early.Error, early.BodyText));
            Assert.Equal(ulong.MaxValue, Native.UpstreamFieldLimit(upstream, 0));
            Assert.Equal((0, $"{limit + 1}"), Send(room + 1));
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) What each member's server said of the size of a request's fields is that member's alone, wherever it stands in the group: here five, whose servers say 1,000, 2,000 and so on.
    /// </summary>
    [Fact]
    public void KeepsEachMembersFieldLimit()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((6, (uint)(1000 * index)));                      // SETTINGS_MAX_HEADER_LIST_SIZE
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, "ok"u8.ToArray());
            }
        });
        const int members = 5;
        var group = stackalloc UpstreamMember[members];
        for (int i = 0; i < members; i++)
        {
            group[i] = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port), Flags = UpstreamAbi.MemberH2c };
        }

        var options = new UpstreamOptions { Members = group, MemberCount = members, Policy = UpstreamAbi.RoundRobin };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.NotEqual(0, upstream);
        try
        {
            using var engine = new H2Engine();
            for (int i = 0; i < members; i++)
            {
                H2Call call = engine.Send(upstream, "GET", "/");            // (one after the other: each member's turn)
                call.Wait();
                Assert.Equal((0, "ok"), (call.Error, call.BodyText));
            }

            Assert.Equal([1000UL, 2000UL, 3000UL, 4000UL, 5000UL, ulong.MaxValue], Enumerable.Range(0, members + 1).Select(i => Native.UpstreamFieldLimit(upstream, (uint)i)));
            Assert.Equal(members, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) A server that served a request and then takes no more (SETTINGS_MAX_CONCURRENT_STREAMS 0) holds nobody: what waits behind it, for the member has the two connections that it may have,
    /// goes over a new one as soon as the other closes. (Until 2026-12-25 it waited there until its window passed, for the first had no stream open and was taken for a server that allows none yet.)
    /// </summary>
    /// <param name="behind">It waits behind the connection that takes no more; else behind the other one, whose end sends it on.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesAServerThatTakesNoMore(bool behind)
    {
        Platform.RequireLinuxX64();
        using var closed = new ManualResetEventSlim();
        using var waits = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((3, 1));
            H2Request request = peer.Next();
            if (index == 2)
            {
                Assert.True(waits.Wait(10_000), "the third request was not sent");
            }

            peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"{index} {request.Pseudo(":path")}"));
            if (index == 1)
            {
                peer.AwaitAcknowledgment();                         // (the handshake's: the next one is that of these)
                peer.SendSettings((3, 0));
                Assert.Equal(H2Peer.Ack, peer.ExpectFrame(H2Peer.Settings).Flags);
                closed.Set();
            }

            if (index != 2)
            {
                peer.WaitForClose();                            // (the second one's end is this server's)
            }
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = 2 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal("1 /first", first.BodyText);
            Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the settings were not acknowledged");
            H2Call second = engine.Send(upstream, "GET", "/second");
            Assert.True(SpinWait.SpinUntil(() => origin.Connections == 2, 10_000), "no second connection was made");
            Pause.AtLeast(100);                                 // (its one stream is the second request's by now)
            H2Call? other = behind ? engine.Send(upstream, "GET", "/other") : null;     // (the first to wait does so behind the newer connection, the next behind the one with the shorter row)
            Pause.AtLeast(50);
            H2Call third = engine.Send(upstream, "GET", "/third");
            Pause.AtLeast(100);
            if (other is not null)
            {
                Assert.Equal(0, engine.Cancel(other));
                other.Wait();
                Assert.Equal(Ecanceled, other.Error);
            }

            waits.Set();
            foreach ((H2Call call, string body) in new[] { (second, "2 /second"), (third, "3 /third") })
            {
                call.Wait();
                Assert.Equal((0, body), (call.Error, call.BodyText));
            }

            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An answer past max_response_bytes (1,000 here) with no content-length to tell it early fails its request with
    /// -EMSGSIZE as its DATA passes the limit, the stream cancelled (RST_STREAM CANCEL); the connection serves the next.
    /// </summary>
    [Fact]
    public void FailsAnAnswerPastMaxResponse()
    {
        Platform.RequireLinuxX64();
        uint code = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next();
            peer.Respond(first.Stream, 200, Pattern(2000), withLength: false);
            code = BinaryPrimitives.ReadUInt32BigEndian(peer.ExpectFrame(H2Peer.RstStream).Payload);
            H2Request next = peer.Next();
            peer.Respond(next.Stream, 200, "next"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { MaxResponse = 1000 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/large");
            first.Wait();
            Assert.Equal(Emsgsize, first.Error);
            H2Call next = engine.Send(upstream, "GET", "/next");
            next.Wait();
            Assert.Equal("next", next.BodyText);
            Assert.Equal(H2Peer.Cancel, code);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A connection that had answered before breaks (RST) under a request that may not go again: a GET whose answer's
    /// head had come, a POST (not idempotent) - each fails -ECONNRESET, never sent again (one connection in all).
    /// </summary>
    /// <param name="headCame">A GET whose head came, or a POST.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailsWhatMayNotGoAgain(bool headCame)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next();
            peer.Respond(first.Stream, 200, "answered"u8.ToArray());
            H2Request second = peer.Next();
            if (headCame)
            {
                peer.SendHeaders(second.Stream, false, (":status", "200"), ("content-length", "10"));
                Pause.AtLeast(100);                                 // the head taken before the reset
            }

            peer.Abort();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/answered");
            first.Wait();
            Assert.Equal("answered", first.BodyText);
            H2Call second = headCame ? engine.Send(upstream, "GET", "/second") : engine.Send(upstream, "POST", "/second", "content"u8.ToArray());
            second.Wait();
            Assert.Equal(Econnreset, second.Error);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A cancel finds its post among phase G's exchanges on the same HTTP/2 connection - a front server forwarding its
    /// clients' requests (httpasm_exchange_send) to the H2C upstream it also takes posts for - passing over the
    /// exchanges' requests and another post's: open (the stream limit 3: an exchange's stream, a post's, the cancelled
    /// post's, which alone is reset), or queued (the limit 1: an exchange's stream open, another exchange's request, a
    /// post and the cancelled post waiting, which alone leaves the queue, never sent). Every other request is answered.
    /// </summary>
    /// <param name="queued">The cancelled post waits for a stream, or has one.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CancelsAPostAmongExchanges(bool queued)
    {
        Platform.RequireLinuxX64();
        var seen = new SemaphoreSlim(0);
        var cancelled = new ManualResetEventSlim();
        var paths = new ConcurrentQueue<string>();
        uint resetOn = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, queued ? 1u : 3u));
            H2Request warm = peer.Next();
            peer.Respond(warm.Stream, 200, "warm"u8.ToArray());
            var open = new List<H2Request>();
            for (int i = 0; i < (queued ? 1 : 3); i++)
            {
                open.Add(peer.Next());
                seen.Release();
            }

            if (queued)
            {
                cancelled.Wait(10_000);
            }
            else
            {
                H2Frame rst = peer.ExpectFrame(H2Peer.RstStream);
                resetOn = (uint)rst.Stream;
                open.RemoveAll(r => r.Stream == rst.Stream);
            }

            foreach (H2Request request in open)
            {
                paths.Enqueue(request.Pseudo(":path"));
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(request.Pseudo(":path")));
            }

            while (peer.TryReadRequest(500) is { } more)
            {
                paths.Enqueue(more.Pseudo(":path"));
                peer.Respond(more.Stream, 200, Encoding.Latin1.GetBytes(more.Pseudo(":path")));
            }

            peer.WaitForClose();
        });
        using var forwarder = new Forwarder([origin.Port], o =>
        {
            o.Members[0].Flags = UpstreamAbi.MemberH2c;
            return o;
        });
        var front = new TestServer(forwarder.Handle, workers: 1);
        var posted = new List<H2Call>();
        try
        {
            using (var warm = new RawConnection(front.Port))
            {
                warm.Send("GET /warm HTTP/1.1\r\nHost: site.test\r\n\r\n");
                Assert.Equal("warm", warm.ReadResponse().Text);     // the limit known to the client from here
            }

            using var e1 = new RawConnection(front.Port);
            e1.Send("GET /e1 HTTP/1.1\r\nHost: site.test\r\n\r\n");
            Assert.True(seen.Wait(10_000, TestContext.Current.CancellationToken), "the first exchange never came");
            using var e2 = new RawConnection(front.Port);
            if (queued)
            {
                e2.Send("GET /e2 HTTP/1.1\r\nHost: site.test\r\n\r\n");
                Pause.AtLeast(100);                                 // its request on the queue, ahead of the posts
            }

            H2Call other = H2Engine.PostTo(front.Pointer, forwarder.Upstream, "/other");
            posted.Add(other);
            if (!queued)
            {
                Assert.True(seen.Wait(10_000, TestContext.Current.CancellationToken), "the other post never came");
            }

            H2Call target = H2Engine.PostTo(front.Pointer, forwarder.Upstream, "/target");
            posted.Add(target);
            if (!queued)
            {
                Assert.True(seen.Wait(10_000, TestContext.Current.CancellationToken), "the target post never came");
            }
            else
            {
                Pause.AtLeast(100);                                 // both posts on the queue
            }

            Assert.Equal(0, Native.UpstreamCancel(front.Pointer, target.Context));
            target.Wait();
            Assert.Equal(Ecanceled, target.Error);
            cancelled.Set();
            Assert.Equal("/e1", e1.ReadResponse().Text);
            if (queued)
            {
                Assert.Equal("/e2", e2.ReadResponse().Text);
            }

            other.Wait();
            Assert.Equal("/other", other.BodyText);
            Assert.DoesNotContain("/target", paths);
            if (!queued)
            {
                Assert.NotEqual(0u, resetOn);
            }

            origin.AssertNoFailures();
        }
        finally
        {
            front.Dispose();                                        // its workers end first: no done() comes after
            foreach (H2Call call in posted)
            {
                call.Free();
            }
        }
    }

    /// <summary>
    /// (C3e) A streamed post's answer whose body came in the read that brought its head goes to head() whole - no stream,
    /// no on_body -, as an HTTP/1.1 answer whose body came with its head does (uh2_whole_ahead): one DATA frame and its
    /// END_STREAM with a content-length; data, then an empty last DATA, with none; a padded DATA. Pulled and pushed alike,
    /// one connection. Each answer is one write of the origin's, so one read of the client's takes it whole.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AnswersWholeTheBodyThatCameWithItsHead(bool pull)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            for (int i = 0; i < 3; i++)
            {
                H2Request request = peer.Next();
                int s = request.Stream;
                byte[] answer = request.Pseudo(":path") switch
                {
                    "/length" => [.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, peer.Block((":status", "200"), ("content-length", "5"))),
                        .. H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, s, "hello"u8.ToArray())],
                    "/empty-end" => [.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, peer.Block((":status", "200"))),
                        .. H2Peer.Frame(H2Peer.Data, 0, s, "x"u8.ToArray()), .. H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, s, [])],
                    _ => [.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, peer.Block((":status", "200"))),
                        .. H2Peer.Frame(H2Peer.Data, H2Peer.Padded | H2Peer.EndStream, s, [2, (byte)'a', (byte)'b', 0, 0])],
                };
                peer.SendRaw(answer);
            }

            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            foreach ((string path, string body) in new[] { ("/length", "hello"), ("/empty-end", "x"), ("/padded", "ab") })
            {
                StreamCall call = streams.Post(upstream, path, pull, push: (_, _) => 0);
                call.WaitHead();
                Assert.Equal(0, call.HeadError);
                Assert.Equal(200, call.Status);
                Assert.Equal(0, call.Stream);                       // whole: no stream to read
                Assert.Equal(body, call.WholeBody);
                Assert.Empty(call.Calls);                           // and no on_body at all
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3e) What did not all come with its head streams as before - each of uh2_whole_ahead's refusals, one request
    /// each on one connection: the head read alone (a PING behind it); the end not in the read; data in two frames;
    /// another stream's frame between, a HEADERS and then a DATA (two checks: the kind's, and the stream's - CI's
    /// coverage gate missed the second on 2026-12-20, only chance having put a DATA there before); a content-length
    /// the body misses (which then fails the body, as it always did); a frame cut by the read. head() names a stream every time, and the body comes, or fails, through it. (The windows'
    /// refusals cannot be met: a streamed stream's window is 64 KiB at its final head, and the frames after the head all
    /// lie in an input of 64 KiB with the head's frame - their payloads stay below it; the connection's never falls below
    /// 8 MiB less a read. tests/coverage/unreachable.tsv holds both.)
    /// </summary>
    [Fact]
    public void StreamsABodyThatDidNotAllComeWithItsHead()
    {
        Platform.RequireLinuxX64();
        var headSeen = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            byte[] Head(int s, params (string Name, string Value)[] block) => H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, peer.Block(block));
            byte[] Data(int s, int flags, byte[] payload) => H2Peer.Frame(H2Peer.Data, flags, s, payload);
            H2Request request = peer.Next();                        // /apart: the head alone in its read
            peer.SendRaw([.. Head(request.Stream, (":status", "200")), .. H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8])]);
            peer.Sync();
            peer.SendRaw(Data(request.Stream, H2Peer.EndStream, "apart"u8.ToArray()));
            request = peer.Next();                                  // /open: the end not in the read
            peer.SendRaw([.. Head(request.Stream, (":status", "200")), .. Data(request.Stream, 0, "op"u8.ToArray())]);
            peer.Sync();
            peer.SendRaw(Data(request.Stream, H2Peer.EndStream, "en"u8.ToArray()));
            request = peer.Next();                                  // /two: data in two frames
            peer.SendRaw([.. Head(request.Stream, (":status", "200")), .. Data(request.Stream, 0, "tw"u8.ToArray()),
                .. Data(request.Stream, H2Peer.EndStream, "o"u8.ToArray())]);
            H2Request a = peer.Next(), b = peer.Next();              // /other-a, /other-b: b's head between a's head and end
            (a, b) = a.Pseudo(":path") == "/other-a" ? (a, b) : (b, a);
            peer.SendRaw([.. Head(a.Stream, (":status", "200")), .. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.EndStream, b.Stream,
                peer.Block((":status", "204"))), .. Data(a.Stream, H2Peer.EndStream, "aa"u8.ToArray())]);
            H2Request c = peer.Next(), d = peer.Next();              // /data-c, /data-d: d's DATA between c's head and end
            (c, d) = c.Pseudo(":path") == "/data-c" ? (c, d) : (d, c);
            peer.SendRaw(Head(d.Stream, (":status", "200")));       // d streams first: its head read alone
            peer.Sync();
            peer.SendRaw([.. Head(c.Stream, (":status", "200")), .. Data(d.Stream, H2Peer.EndStream, "dd"u8.ToArray()),
                .. Data(c.Stream, H2Peer.EndStream, "cc"u8.ToArray())]);
            request = peer.Next();                                  // /length: a body the content-length misses
            peer.SendRaw([.. Head(request.Stream, (":status", "200"), ("content-length", "5")),
                .. Data(request.Stream, H2Peer.EndStream, "hey"u8.ToArray())]);
            request = peer.Next();                                  // /partial: a frame the read cuts
            byte[] partial = Data(request.Stream, H2Peer.EndStream, "partial"u8.ToArray());
            peer.SendRaw([.. Head(request.Stream, (":status", "200")), .. partial.AsSpan(0, FrameHeaderOctets + 3)]);
            Assert.True(headSeen.Wait(10_000), "the partial answer's head never reached head()");
            peer.SendRaw(partial.AsSpan(FrameHeaderOctets + 3));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            foreach ((string path, string body) in new[] { ("/apart", "apart"), ("/open", "open"), ("/two", "two") })
            {
                StreamCall call = streams.Post(upstream, path, pull: true);
                call.WaitHead();
                Assert.NotEqual(0, call.Stream);                    // streamed, as before C3e
                Assert.Equal(1, call.ReadToEnd(1024));
                Assert.Equal(body, Encoding.ASCII.GetString(call.Body));
            }

            StreamCall otherA = streams.Post(upstream, "/other-a", pull: true);
            StreamCall otherB = streams.Post(upstream, "/other-b", pull: true);
            otherA.WaitHead();
            otherB.WaitHead();
            Assert.NotEqual(0, otherA.Stream);
            Assert.Equal(1, otherA.ReadToEnd(1024));
            Assert.Equal("aa", Encoding.ASCII.GetString(otherA.Body));
            Assert.Equal(204, otherB.Status);                       // its head ended its stream: whole, as always

            StreamCall dataC = streams.Post(upstream, "/data-c", pull: true);
            StreamCall dataD = streams.Post(upstream, "/data-d", pull: true);
            dataC.WaitHead();
            dataD.WaitHead();
            Assert.NotEqual(0, dataC.Stream);                       // d's DATA came right behind its head: streamed
            Assert.Equal(1, dataC.ReadToEnd(1024));
            Assert.Equal("cc", Encoding.ASCII.GetString(dataC.Body));
            Assert.NotEqual(0, dataD.Stream);
            Assert.Equal(1, dataD.ReadToEnd(1024));
            Assert.Equal("dd", Encoding.ASCII.GetString(dataD.Body));

            StreamCall length = streams.Post(upstream, "/length", pull: true);
            length.WaitHead();
            Assert.NotEqual(0, length.Stream);
            Assert.Equal(-(Rule + 18), length.ReadToEnd(1024));     // HTTPASM_ERROR_CONTENT_LENGTH's rule, as before

            StreamCall partial = streams.Post(upstream, "/partial", pull: true);
            partial.WaitHead();
            Assert.NotEqual(0, partial.Stream);
            headSeen.Set();
            Assert.Equal(1, partial.ReadToEnd(1024));
            Assert.Equal("partial", Encoding.ASCII.GetString(partial.Body));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>An HTTP/2 frame's header (RFC 9113 4.1): 9 octets - where a test cuts a frame after it.</summary>
    private const int FrameHeaderOctets = 9;

    /// <summary>
    /// (C3e) The refusals that end the connection stream too, nothing answered from what the frames refuse: a padded DATA
    /// with no room for its pad length, a pad as long as its payload, a frame past our SETTINGS_MAX_FRAME_SIZE - each right
    /// behind the head, each a connection error of the client's (GOAWAY, PROTOCOL_ERROR or FRAME_SIZE_ERROR), the body
    /// failing with the same code after head() named its stream. One connection each.
    /// </summary>
    /// <param name="shape">Which refusal.</param>
    [Theory]
    [InlineData("padded-empty")]
    [InlineData("pad-too-long")]
    [InlineData("frame-too-large")]
    public void StreamsAndFailsWhatTheFramesRefuse(string shape)
    {
        Platform.RequireLinuxX64();
        uint? goaway = null;                                        // the origin's thread writes it once it read the GOAWAY
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            int s = request.Stream;
            byte[] head = H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, peer.Block((":status", "200")));
            byte[] bad = shape switch
            {
                "padded-empty" => H2Peer.Frame(H2Peer.Data, H2Peer.Padded | H2Peer.EndStream, s, []),
                "pad-too-long" => H2Peer.Frame(H2Peer.Data, H2Peer.Padded | H2Peer.EndStream, s, [5, (byte)'x', (byte)'y']),
                _ => H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, s, new byte[20000]),
            };
            peer.SendRaw([.. head, .. bad]);
            goaway = peer.ExpectGoAway();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/bad", pull: true);
            call.WaitHead();
            Assert.NotEqual(0, call.Stream);                        // streamed: nothing whole was taken from those frames
            Assert.Equal(CodeError.Broken(shape == "frame-too-large" ? H2Peer.FrameSizeError : H2Peer.ProtocolError), call.ReadToEnd(1024));
            // The client sends its GOAWAY before it fails the streams, but the origin's thread reads it on its own time:
            // wait for it rather than close the origin under its read (CI met that race: the code never read, the
            // close's error swallowed). As EndsTheConnectionOnItsErrors waits.
            Assert.True(SpinWait.SpinUntil(() => goaway is not null, 10_000), "no GOAWAY came");
            Assert.Equal(shape == "frame-too-large" ? H2Peer.FrameSizeError : H2Peer.ProtocolError, goaway);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3e) An upload whose answer comes, whole, while its own content is still to go - no piece sent yet - streams: head()
    /// whole would be the upload's final status, after which its caller may send nothing, so its record stays until the
    /// streamed body's end, as before (the stream reset with CANCEL there, its content cut short).
    /// </summary>
    [Fact]
    public void StreamsTheAnswerToAnUploadStillGoing()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            // the upload's HEADERS, its body never coming (no piece is sent): answered at once - Next() would wait for
            // the request's END_STREAM
            H2Frame headers;
            do
            {
                headers = peer.NextFrame();
            }
            while (headers.Type != H2Peer.Headers);
            int s = headers.Stream;
            peer.SendRaw([.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, peer.Block((":status", "200"))),
                .. H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, s, "ok"u8.ToArray())]);
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall upload = streams.PostUpload(upstream, "/upload", 3);
            upload.WaitHead();
            Assert.NotEqual(0, upload.Stream);                      // its content still going: streamed
            Assert.Equal(1, upload.ReadToEnd(1024));
            Assert.Equal("ok", Encoding.ASCII.GetString(upload.Body));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3e) Requests that reach a worker in one batch of posts - posted from inside a done() on that worker, so all four
    /// wait on its stack until its turn's end takes them together - join their HTTP/2 connection's queue and start
    /// together when the batch ends (ha_uh2_settle_due: their HEADERS in one flush); each is answered.
    /// </summary>
    [Fact]
    public void StartsABatchOfPostsTogether()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next();
            peer.Respond(first.Stream, 200, "first"u8.ToArray());
            var batch = new List<H2Request>();
            for (int i = 0; i < 4; i++)
            {
                batch.Add(peer.Next());                             // all four come before any is answered
            }

            foreach (H2Request request in batch)
            {
                peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes(request.Pseudo(":path")));
            }

            peer.WaitForClose();
        });
        using var engine = new H2Engine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            var more = new H2Call[4];
            H2Call first = engine.Send(upstream, "GET", "/first", then: _ =>
            {
                for (int i = 0; i < more.Length; i++)
                {
                    more[i] = engine.Send(upstream, "GET", "/more/" + i);
                }
            });
            first.Wait();
            Assert.Equal("first", first.BodyText);
            for (int i = 0; i < more.Length; i++)
            {
                more[i].Wait();
                Assert.Equal("/more/" + i, more[i].BodyText);
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) A connection that a batch of posts gave a request may be gone before the batch is over, and then there is nothing to settle on it (ha_uh2_settle_due). Here its server resets it in the middle of the batch, which the worker cannot know, and the last post is a read of a
    /// body under way there: its turn sends what waits on the connection, the request's HEADERS too, and so meets the reset. The request, of which nothing had left, goes again over a new connection; the body's reader hears of the failure.
    /// </summary>
    /// <remarks>The post between the two holds the worker until the reset has arrived: its address is one that connect(2) itself refuses, so its done() runs inside the batch. (A reset before the batch is no good: on io_uring the worker sees it first.)</remarks>
    [Fact]
    public void SettlesNothingWhereTheConnectionFailedInTheBatch()
    {
        Platform.RequireLinuxX64();
        using var held = new ManualResetEventSlim();
        using var reset = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, number) =>
        {
            peer.Handshake();
            int stream = peer.Next().Stream;
            if (number != 1)
            {
                peer.Respond(stream, 200, "again"u8.ToArray());
                peer.WaitForClose();
                return;
            }

            peer.SendHeaders(stream, false, (":status", "200"));
            peer.SendData(stream, "part"u8, false);
            Assert.True(held.Wait(20_000), "nothing held the worker");
            peer.Abort();
            reset.Set();
        });
        using var engine = new StreamEngine(workers: 1);
        UpstreamMember* broadcast = stackalloc UpstreamMember[1];
        broadcast[0] = new UpstreamMember { Address = HttpAsmAddress.FromIpv4(0xFFFFFFFF, 80) };
        nint nowhere = TestProxy.Upstream(80, o => o with { Members = broadcast, MemberCount = 1, Flags = UpstreamAbi.FailFast });
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall body = engine.Post(upstream, "/body", pull: true);
            body.WaitHead();
            Assert.Equal((4, 0), body.Read(64));
            // The worker's own socket, which it cannot close while it is held. /proc/net/tcp names whatever points at the origin's port: for a minute (TIME_WAIT) also the closed connection of another process's origin that had the same number, and the
            // reset "never arrived" then. (With such a one for every other port of OriginPorts, 12 of 24 runs failed that way.)
            int socket = OwnSocket.To(origin.Port);
            StreamCall? again = null, between = null;
            int read = -1;
            engine.OnWorker(nowhere, () =>                                  // (posted on the worker, the three are one batch)
            {
                again = engine.Post(upstream, "/again", pull: true);
                between = engine.OnWorker(nowhere, () =>
                {
                    held.Set();
                    Assert.True(reset.Wait(20_000), "the origin never reset the connection");
                    UpstreamPinTests.Until(() => OwnSocket.Waits(socket, origin.Port) is null, "the reset never arrived");
                });
                read = body.StartRead(64);
            }).Finish();
            Assert.Equal(0, read);
            between!.Finish();
            Assert.Equal((0, 200), again!.Finish().Outcome);
            Assert.Equal("again", again.Text);
            Assert.Equal(Econnreset, body.WaitEnd());
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
            Native.UpstreamDestroy(nowhere);
        }
    }

    /// <summary>An upstream of one member on 127.0.0.1, marked H2C.</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="change">Changes the options (null: as they are).</param>
    /// <returns>The upstream (the caller destroys it).</returns>
    /// <exception cref="InvalidOperationException">Create refused the options.</exception>
    internal static nint Upstream(int port, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port), Flags = UpstreamAbi.MemberH2c };
        var options = new UpstreamOptions { Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast };
        if (change is not null)
        {
            options = change(options);
        }

        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }

    /// <summary>What create says of one member with these flags (the upstream it makes is destroyed).</summary>
    /// <param name="flags">The member's flags.</param>
    /// <returns>0 when created, else the error.</returns>
    private static int Create(uint flags)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(1), Flags = flags };
        var options = new UpstreamOptions { Members = &member, MemberCount = 1 };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        if (upstream != 0)
        {
            Native.UpstreamDestroy(upstream);
        }

        return upstream != 0 ? 0 : error;
    }

    /// <summary>Octets 0, 1, ... 250, 0, ...: a body whose every offset is told apart within 251.</summary>
    /// <param name="length">Its length.</param>
    /// <returns>The octets.</returns>
    internal static byte[] Pattern(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i % 251))];

    /// <summary>The octets' SHA-256, hex.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The digest.</returns>
    internal static string Digest(byte[] octets) => Convert.ToHexString(SHA256.HashData(octets));
}

/// <summary>A request an origin read: its stream, its fields (pseudo-fields first, as sent) and its content.</summary>
/// <param name="Stream">The stream.</param>
/// <param name="Fields">The decoded fields, in order.</param>
/// <param name="Body">The DATA, concatenated.</param>
internal sealed record H2Request(int Stream, IReadOnlyList<HpackField> Fields, byte[] Body)
{
    /// <summary>A pseudo-field's value.</summary>
    /// <param name="name">Its name, with the colon.</param>
    /// <returns>The value.</returns>
    /// <exception cref="InvalidOperationException">The request has no such pseudo-field.</exception>
    public string Pseudo(string name) => Fields.FirstOrDefault(f => f.Name == name)?.Value ??
        throw new InvalidOperationException($"no {name}");

    /// <summary>A field's value, or null.</summary>
    /// <param name="name">Its name (lower case, as HTTP/2 carries it).</param>
    /// <returns>The value, or null.</returns>
    public string? Get(string name) => Fields.FirstOrDefault(f => f.Name == name)?.Value;
}

/// <summary>
/// An HTTP/2 origin on 127.0.0.1 - in the clear, by prior knowledge - whose every connection a test serves frame by
/// frame (<see cref="H2Peer"/>), each on a thread of its own, numbered from 1 in the order they came. What a serving
/// thread throws is kept (<see cref="AssertNoFailures"/>); its connection closes when it returns. (C3a step 4) Or
/// over TLS: each connection's engine from a factory, by its number, and the peer on the plaintext of a
/// <see cref="TlsBridge"/> (its <see cref="H2Peer.Tls"/>), the protocol ALPN chose kept in order
/// (<see cref="Protocols"/>).
/// </summary>
internal sealed class RawH2Origin : IDisposable
{
    /// <summary>(C3a step 4) Each connection's TLS engine by its number, or null: every connection in the clear.</summary>
    private readonly Func<int, TlsServerHarness>? tls;

    /// <summary>(C3a step 4) Every TLS bridge, closed at <see cref="Dispose"/>.</summary>
    private readonly ConcurrentBag<TlsBridge> bridges = [];

    /// <summary>(C3a step 4) The origin's own monotonic clock, from its creation: when each connection came.</summary>
    private readonly System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();

    /// <summary>The listener.</summary>
    private readonly TcpListener listener;

    /// <summary>The test's code for each connection: the peer, and the connection's number.</summary>
    private readonly Action<H2Peer, int> serve;

    /// <summary>Every peer, closed at <see cref="Dispose"/>.</summary>
    private readonly ConcurrentBag<H2Peer> peers = [];

    /// <summary>What the serving threads threw.</summary>
    private readonly ConcurrentQueue<Exception> failures = new();

    /// <summary>Set by <see cref="Dispose"/>: errors after it are the close's, not the test's.</summary>
    private volatile bool disposed;

    /// <summary>Connections accepted.</summary>
    private int connections;

    /// <summary>Listens on a port of its own (<see cref="OriginPorts"/>: no other test's QUIC server has its number) and accepts in
    /// the background.</summary>
    /// <param name="serve">Serves one connection: the peer and its number (1 for the first).</param>
    /// <param name="receiveBuffer">The accepted sockets' receive buffer, set on the listener (0: the kernel's).</param>
    /// <param name="tls">(C3a step 4) Each connection's TLS engine by its number (the protocols it takes over ALPN
    /// in its configuration), or null for the clear. A connection whose handshake fails is never served: its
    /// <see cref="Protocols"/> entry is "(failed)".</param>
    public RawH2Origin(Action<H2Peer, int> serve, int receiveBuffer = 0, Func<int, TlsServerHarness>? tls = null)
    {
        this.serve = serve;
        this.tls = tls;
        listener = OriginPorts.Bind(port =>
        {
            var made = new TcpListener(IPAddress.Loopback, port);
            try
            {
                if (receiveBuffer > 0)
                {
                    made.Server.ReceiveBufferSize = receiveBuffer;  // before the listen: what accepted sockets offer
                }

                made.Start();
                return made;
            }
            catch (SocketException)
            {
                made.Dispose();
                throw;
            }
        });
        Task.Factory.StartNew(Accept, TaskCreationOptions.LongRunning);
    }

    /// <summary>The port.</summary>
    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    /// <summary>Connections accepted so far.</summary>
    public int Connections => Volatile.Read(ref connections);

    /// <summary>(C3a step 4) Over TLS: the protocol each handshake chose, in the order they ended ("" for none,
    /// "(failed)" for a handshake that did not connect).</summary>
    public ConcurrentQueue<string> Protocols { get; } = new();

    /// <summary>(C3a step 4) When each connection was accepted, by its number: milliseconds of the origin's own
    /// monotonic clock - which of a client's dials waited for what.</summary>
    public ConcurrentDictionary<int, long> AcceptedAt { get; } = new();

    /// <summary>Asserts that no serving thread failed (an assertion of the origin's included).</summary>
    public void AssertNoFailures() => Assert.True(failures.IsEmpty, string.Join("\n", failures));

    /// <summary>Whether a serving thread failed: a test that waits for what the others do can stop waiting then, and <see cref="AssertNoFailures"/> says why.</summary>
    public bool Failed => !failures.IsEmpty;

    /// <summary>(C4c) Stops listening, the connections there are left as they are: a connect to the port is refused from here
    /// on (<see cref="OriginPorts.AwaitRefusal"/>).</summary>
    /// <exception cref="TimeoutException">The port still let clients in five seconds later.</exception>
    public void Refuse()
    {
        int port = Port;
        listener.Stop();
        OriginPorts.AwaitRefusal(port);
    }

    /// <summary>Stops listening and closes every connection (over TLS, the peers first, then their bridges). Footgun: once -
    /// the bridges' native memory is freed each time.</summary>
    public void Dispose()
    {
        disposed = true;
        listener.Stop();
        foreach (H2Peer peer in peers)
        {
            peer.Dispose();
        }

        foreach (TlsBridge bridge in bridges)
        {
            bridge.Dispose();
        }
    }

    /// <summary>Accepts until disposed, each connection served on its own thread.</summary>
    private void Accept()
    {
        while (true)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            catch (Exception e) when (e is InvalidOperationException or SocketException or ObjectDisposedException)
            {
                return;                                             // stopped
            }

            int index = Interlocked.Increment(ref connections);
            AcceptedAt[index] = clock.ElapsedMilliseconds;
            if (tls is not null)
            {
                // (C3a step 4) The handshake on the connection's own thread: one slow handshake holds no accept up.
                Task.Factory.StartNew(() => ServeTls(socket, index), TaskCreationOptions.LongRunning);
                continue;
            }

            var peer = new H2Peer(socket);
            peers.Add(peer);
            Task.Factory.StartNew(() => Serve(peer, index), TaskCreationOptions.LongRunning);
        }
    }

    /// <summary>(C3a step 4) One TLS connection: its handshake (the bridge's), then the test's code on its plaintext -
    /// unless the handshake failed (recorded, nothing served).</summary>
    /// <param name="socket">The accepted socket.</param>
    /// <param name="index">Its number.</param>
    private void ServeTls(Socket socket, int index)
    {
        TlsBridge bridge;
        try
        {
            bridge = new TlsBridge(socket, tls!(index));
        }
        catch (Exception e)
        {
            socket.Dispose();
            if (!disposed)
            {
                failures.Enqueue(e);
            }

            return;
        }

        bridges.Add(bridge);
        Protocols.Enqueue(bridge.Connected ? bridge.Protocol ?? "" : "(failed)");
        if (disposed)
        {
            bridge.Dispose();                                       // (Dispose may have been through the bridges before this handshake ended: its thread would look for its client until the process ends)
            return;
        }

        if (!bridge.Connected)
        {
            return;
        }

        var peer = new H2Peer(bridge.Inner) { Tls = bridge };
        peers.Add(peer);
        Serve(peer, index);
    }

    /// <summary>Runs the test's code for one connection, keeping what it throws, then closes it.</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="index">Its number.</param>
    private void Serve(H2Peer peer, int index)
    {
        try
        {
            serve(peer, index);
        }
        catch (Exception e)
        {
            if (!disposed)
            {
                failures.Enqueue(e);
            }
        }
        finally
        {
            peer.Dispose();
        }
    }
}

/// <summary>
/// One connection of <see cref="RawH2Origin"/>, the server's side: it reads the client's preface and frames and writes
/// exactly the frames a test asks for. Field blocks are encoded and decoded by the library's own HPACK tables (through
/// the C ABI), every block decoded in order so both tables stay in step whatever a test skips. Reading a request
/// answers the client's SETTINGS (ACK) and, unless <see cref="AutoGrant"/> is off, grants every DATA octet back at once
/// (WINDOW_UPDATE on the stream and the connection); frames read while waiting for something else are kept for the next
/// read, in order.
/// </summary>
internal sealed class H2Peer : IDisposable
{
    /// <summary>Frame types (RFC 9113 6).</summary>
    public const int Data = 0, Headers = 1, Priority = 2, RstStream = 3, Settings = 4, PushPromise = 5, Ping = 6, GoAway = 7,
        WindowUpdate = 8, Continuation = 9;

    /// <summary>Flags.</summary>
    public const int EndStream = 0x1, Ack = 0x1, EndHeaders = 0x4, Padded = 0x8, PriorityFlag = 0x20;

    /// <summary>Error codes (RFC 9113 7).</summary>
    public const uint NoError = 0x0, ProtocolError = 0x1, InternalError = 0x2, FlowControlError = 0x3, FrameSizeError = 0x6,
        RefusedStream = 0x7, Cancel = 0x8, CompressionError = 0x9, Http11Required = 0xd;

    /// <summary>The client preface (RFC 9113 3.4).</summary>
    private static readonly byte[] Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();

    /// <summary>The socket.</summary>
    private readonly Socket socket;

    /// <summary>Encodes this side's field blocks.</summary>
    private readonly HpackTable encoder = new(4096);

    /// <summary>Decodes the client's.</summary>
    private readonly HpackTable decoder = new(4096);

    /// <summary>Frames read while waiting for something else, handed out first.</summary>
    private readonly Queue<H2Frame> kept = new();

    /// <summary>Whether a frame read so far acknowledged this side's SETTINGS.</summary>
    private bool acknowledged;

    /// <summary>Each open stream's fields so far (decoded at its block's end).</summary>
    private readonly Dictionary<int, IReadOnlyList<HpackField>> fields = [];

    /// <summary>Each open stream's DATA so far.</summary>
    private readonly Dictionary<int, List<byte>> bodies = [];

    /// <summary>A field block being received across CONTINUATIONs: its stream (0: none) and HEADERS' flags.</summary>
    private int blockStream, blockFlags;

    /// <summary>The block's octets so far.</summary>
    private readonly List<byte> block = [];

    /// <summary>Each stream's window for this side's DATA once a WINDOW_UPDATE moved it (else the client's initial).</summary>
    private readonly Dictionary<int, long> streamWindows = [];

    /// <summary>(C3a step 2) Every WINDOW_UPDATE increment the client sent for each stream, in order: what its reader
    /// took, granted back. Read on the serving thread, so no lock.</summary>
    private readonly Dictionary<int, List<uint>> streamGrants = [];

    /// <summary>(C3a step 2) The PING payloads <see cref="Sync"/> sent, so each wait knows its own answer.</summary>
    private long pings;

    /// <summary>The client's SETTINGS_INITIAL_WINDOW_SIZE: a stream's first window for this side's DATA.</summary>
    private long initialWindow = 65535;

    /// <summary>The connection's window for this side's DATA (65,535, then the client's WINDOW_UPDATEs on stream 0).</summary>
    private long connectionWindow = 65535;

    /// <summary>Received octets not consumed yet: buffer[start..end).</summary>
    private byte[] buffer = new byte[1 << 17];

    /// <summary>The first unconsumed octet.</summary>
    private int start;

    /// <summary>One past the last received octet.</summary>
    private int end;

    /// <summary>Takes an accepted connection.</summary>
    /// <param name="socket">The socket.</param>
    public H2Peer(Socket socket)
    {
        this.socket = socket;
        socket.NoDelay = true;
        socket.ReceiveTimeout = 10_000;
    }

    /// <summary>Grants every DATA octet back at once while reading requests (true by default).</summary>
    public bool AutoGrant { get; set; } = true;

    /// <summary>(C3a step 4) Over TLS (<see cref="RawH2Origin"/>'s factory given): the connection's bridge - its
    /// protocol, and the engine's own acts (<see cref="TlsBridge.Run"/>: a KeyUpdate, close_notify); null in the
    /// clear.</summary>
    public TlsBridge? Tls { get; init; }

    /// <summary>Called with every frame read (null: none).</summary>
    public Action<H2Frame>? OnFrame { get; set; }

    /// <summary>The connection window the client's WINDOW_UPDATEs on stream 0 granted so far.</summary>
    public uint ConnectionWindowGranted { get; private set; }

    /// <summary>Reads the client's preface (the magic).</summary>
    /// <exception cref="IOException">The client sent something else, or closed.</exception>
    public void ReadPreface()
    {
        if (!Fill(Preface.Length) || !buffer.AsSpan(start, Preface.Length).SequenceEqual(Preface))
        {
            throw new IOException("No client preface came.");
        }

        start += Preface.Length;
    }

    /// <summary>The handshake: the client's preface, this side's SETTINGS, the client's SETTINGS (acknowledged).</summary>
    /// <param name="settings">This side's settings.</param>
    /// <returns>The client's settings.</returns>
    /// <exception cref="IOException">The client sent no preface or SETTINGS, or closed.</exception>
    public IReadOnlyDictionary<int, uint> Handshake(params (int Id, uint Value)[] settings)
    {
        ReadPreface();
        SendSettings(settings);
        while (true)
        {
            H2Frame frame = ReadRaw() ?? throw new IOException("No client SETTINGS came.");
            if (frame.Type == Settings && (frame.Flags & Ack) == 0)
            {
                SendFrame(Settings, Ack, 0, []);
                var parsed = new Dictionary<int, uint>();
                for (int i = 0; i + 6 <= frame.Payload.Length; i += 6)
                {
                    parsed[BinaryPrimitives.ReadUInt16BigEndian(frame.Payload.AsSpan(i))] = BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(i + 2));
                }

                if (parsed.TryGetValue(4, out uint window))
                {
                    initialWindow = window;                         // its streams' windows for this side's DATA
                }

                return parsed;
            }

            kept.Enqueue(frame);
        }
    }

    /// <summary>Writes one frame.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="payload">Its payload.</param>
    public void SendFrame(int type, int flags, int stream, ReadOnlySpan<byte> payload)
    {
        byte[] frame = new byte[9 + payload.Length];
        frame[0] = (byte)(payload.Length >> 16);
        frame[1] = (byte)(payload.Length >> 8);
        frame[2] = (byte)payload.Length;
        frame[3] = (byte)type;
        frame[4] = (byte)flags;
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(5), stream);
        payload.CopyTo(frame.AsSpan(9));
        socket.Send(frame);
    }

    /// <summary>Writes a SETTINGS frame.</summary>
    /// <param name="settings">Its settings, in order.</param>
    public void SendSettings(params (int Id, uint Value)[] settings)
    {
        byte[] payload = new byte[settings.Length * 6];
        for (int i = 0; i < settings.Length; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(i * 6), (ushort)settings[i].Id);
            BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(i * 6 + 2), settings[i].Value);
        }

        SendFrame(Settings, 0, 0, payload);
    }

    /// <summary>A frame whose payload is one 32-bit value (RST_STREAM, WINDOW_UPDATE).</summary>
    /// <param name="type">The type.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="value">The value.</param>
    public void SendU32(int type, int stream, uint value)
    {
        byte[] payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, value);
        SendFrame(type, 0, stream, payload);
    }

    /// <summary>GOAWAY with a last stream id and a code.</summary>
    /// <param name="lastStream">The last stream id.</param>
    /// <param name="code">The error code.</param>
    public void SendGoAway(int lastStream, uint code)
    {
        byte[] payload = new byte[8];
        BinaryPrimitives.WriteInt32BigEndian(payload, lastStream);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), code);
        SendFrame(GoAway, 0, 0, payload);
    }

    /// <summary>A field block through this side's encoder (its table changes: send the block, whole, before the next).</summary>
    /// <param name="block">The fields, in order.</param>
    /// <returns>The block.</returns>
    public byte[] Block(params (string Name, string Value)[] block) => encoder.Encode([.. block.Select(f => new HpackField(f.Name, f.Value))]);

    /// <summary>HEADERS with END_HEADERS (and END_STREAM when asked); a block past 16,384 octets (our client's frame size)
    /// goes as HEADERS and CONTINUATION frames, END_HEADERS on the last.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="endStream">Whether it ends the stream.</param>
    /// <param name="block">The fields.</param>
    public void SendHeaders(int stream, bool endStream, params (string Name, string Value)[] block)
    {
        byte[] encoded = Block(block);
        if (encoded.Length <= 16384)
        {
            SendFrame(Headers, EndHeaders | (endStream ? EndStream : 0), stream, encoded);
            return;
        }

        SendFrame(Headers, endStream ? EndStream : 0, stream, encoded.AsSpan(0, 16384));
        for (int at = 16384; at < encoded.Length; at += 16384)
        {
            int n = Math.Min(16384, encoded.Length - at);
            SendFrame(Continuation, at + n == encoded.Length ? EndHeaders : 0, stream, encoded.AsSpan(at, n));
        }
    }

    /// <summary>Writes octets as they are (a frame in pieces, say).</summary>
    /// <param name="octets">The octets.</param>
    public void SendRaw(ReadOnlySpan<byte> octets) => socket.Send(octets);

    /// <summary>A frame's octets, header and payload, for <see cref="SendRaw"/>.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="payload">Its payload.</param>
    /// <returns>The octets.</returns>
    public static byte[] Frame(int type, int flags, int stream, byte[] payload)
    {
        byte[] frame = new byte[9 + payload.Length];
        frame[0] = (byte)(payload.Length >> 16);
        frame[1] = (byte)(payload.Length >> 8);
        frame[2] = (byte)payload.Length;
        frame[3] = (byte)type;
        frame[4] = (byte)flags;
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(5), stream);
        payload.CopyTo(frame.AsSpan(9));
        return frame;
    }

    /// <summary>An answer: HEADERS with :status, content-length (unless told not to) and the fields given, then the body
    /// in DATA frames (<see cref="SendBody"/>: within the client's windows), END_STREAM on the last (on the HEADERS when
    /// there is no body).</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="status">The status.</param>
    /// <param name="body">The body.</param>
    /// <param name="extra">More fields.</param>
    /// <exception cref="IOException">The client closed while the body waited for its windows.</exception>
    public void Respond(int stream, int status, byte[] body, params (string Name, string Value)[] extra) =>
        Respond(stream, status, body, true, extra);

    /// <summary>An answer, as the other overload, with or without a content-length field.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="status">The status.</param>
    /// <param name="body">The body.</param>
    /// <param name="withLength">Whether the head carries content-length.</param>
    /// <param name="extra">More fields.</param>
    /// <exception cref="IOException">The client closed while the body waited for its windows.</exception>
    public void Respond(int stream, int status, byte[] body, bool withLength, params (string Name, string Value)[] extra)
    {
        (string, string)[] head = withLength
            ? [(":status", status.ToString(System.Globalization.CultureInfo.InvariantCulture)),
               ("content-length", body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)), .. extra]
            : [(":status", status.ToString(System.Globalization.CultureInfo.InvariantCulture)), .. extra];
        SendHeaders(stream, body.Length == 0, head);
        if (body.Length > 0)
        {
            SendBody(stream, body, true);
        }
    }

    /// <summary>DATA frames of at most 16,384 octets within the client's windows - the stream's and the connection's
    /// (RFC 9113 6.9.1): while they are shut, frames are read (and kept for later reads) until its WINDOW_UPDATEs open
    /// them.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="body">The octets.</param>
    /// <param name="endStream">END_STREAM on the last frame.</param>
    /// <exception cref="IOException">The client closed while the body waited for its windows.</exception>
    public void SendBody(int stream, byte[] body, bool endStream)
    {
        int at = 0;
        while (at < body.Length)
        {
            long room = Math.Min(connectionWindow, streamWindows.GetValueOrDefault(stream, initialWindow));
            if (room <= 0)
            {
                kept.Enqueue(ReadRaw() ?? throw new IOException("The client closed while this side's DATA waited for its windows."));
                continue;
            }

            int n = (int)Math.Min(Math.Min(16384, body.Length - at), room);
            SendFrame(Data, endStream && at + n == body.Length ? EndStream : 0, stream, body.AsSpan(at, n));
            connectionWindow -= n;
            streamWindows[stream] = streamWindows.GetValueOrDefault(stream, initialWindow) - n;
            at += n;
        }
    }

    /// <summary>(C3a step 2) One DATA frame as it is - not held to the client's windows (a test that overruns one sends
    /// past it on purpose) but counted against them, so a <see cref="SendBody"/> after it keeps to what is left.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="data">The data (empty: an empty DATA).</param>
    /// <param name="endStream">END_STREAM on it.</param>
    public void SendData(int stream, ReadOnlySpan<byte> data, bool endStream)
    {
        SendFrame(Data, endStream ? EndStream : 0, stream, data);
        connectionWindow -= data.Length;
        streamWindows[stream] = streamWindows.GetValueOrDefault(stream, initialWindow) - data.Length;
    }

    /// <summary>(C3a step 2) Several streams' bodies at once, frame by frame in turn - each frame at most 16,384 octets and
    /// within its stream's window and the connection's -, END_STREAM on each body's last; while no stream has room, the
    /// client's frames are read (and kept) until its WINDOW_UPDATEs open one: what a server multiplexing slow readers
    /// sends.</summary>
    /// <param name="bodies">Each stream's body.</param>
    /// <exception cref="IOException">The client closed while the bodies waited for their windows.</exception>
    public void SendBodies(IReadOnlyDictionary<int, byte[]> bodies)
    {
        var sent = bodies.Keys.ToDictionary(s => s, _ => 0);
        while (sent.Any(p => p.Value < bodies[p.Key].Length))
        {
            bool any = false;
            foreach (int stream in bodies.Keys)
            {
                byte[] body = bodies[stream];
                int at = sent[stream];
                long room = Math.Min(connectionWindow, streamWindows.GetValueOrDefault(stream, initialWindow));
                if (at >= body.Length || room <= 0)
                {
                    continue;
                }

                int n = (int)Math.Min(Math.Min(16384, body.Length - at), room);
                SendFrame(Data, at + n == body.Length ? EndStream : 0, stream, body.AsSpan(at, n));
                connectionWindow -= n;
                streamWindows[stream] = streamWindows.GetValueOrDefault(stream, initialWindow) - n;
                sent[stream] = at + n;
                any = true;
            }

            if (!any)
            {
                kept.Enqueue(ReadRaw() ?? throw new IOException("The client closed while the bodies waited for their windows."));
            }
        }
    }

    /// <summary>(C3a step 2) Every WINDOW_UPDATE increment the client sent for a stream so far, in order (frames this side
    /// has read: read on - <see cref="Sync"/>, say - before asking).</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The increments.</returns>
    public IReadOnlyList<uint> Grants(int stream) => streamGrants.TryGetValue(stream, out List<uint>? grants) ? [.. grants] : [];

    /// <summary>(C3a step 2) A round trip: a PING of this side's, then the client's frames read (and kept for later reads)
    /// until its ACK comes - the client has taken every frame sent before it, and answered what it answers at once
    /// (its WINDOW_UPDATEs among them) by then: frames are taken in order, and a turn's output leaves at its end.</summary>
    /// <exception cref="IOException">The client closed first.</exception>
    public void Sync()
    {
        byte[] payload = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(payload, Interlocked.Increment(ref pings));
        SendFrame(Ping, 0, 0, payload);
        var skipped = new List<H2Frame>();
        while (true)
        {
            H2Frame frame = ReadRaw() ?? throw new IOException("The client closed before its PING ACK.");
            if (frame.Type == Ping && (frame.Flags & Ack) != 0 && frame.Payload.AsSpan().SequenceEqual(payload))
            {
                break;
            }

            skipped.Add(frame);
        }

        foreach (H2Frame frame in skipped)
        {
            kept.Enqueue(frame);
        }
    }

    /// <summary>(C5) The fields of a stream whose field block was read, its request whole or not.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The fields, pseudo-fields first, as sent.</returns>
    public IReadOnlyList<HpackField> FieldsOf(int stream) => fields[stream];

    /// <summary>(C5) How many octets of DATA may go to a stream now: what its window and the connection's leave.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The octets; none may go when it is 0 or less.</returns>
    public long Room(int stream) => Math.Min(connectionWindow, streamWindows.GetValueOrDefault(stream, initialWindow));

    /// <summary>(C5) Whether there is something of the client's to read, for a server that has other work than to wait for it.</summary>
    /// <param name="ms">How long it may wait for that.</param>
    /// <returns>True: <see cref="ReadFrame"/> has something - a frame, or the client's close.</returns>
    public bool Comes(int ms) => kept.Count > 0 || start != end || socket.Poll(ms * 1000, SelectMode.SelectRead);

    /// <summary>(C5) The :path of a stream whose field block was read, its request whole or not.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The path.</returns>
    public string Path(int stream) => fields[stream].Single(f => f.Name == ":path").Value;

    /// <summary>Reads one frame (kept ones first), field blocks decoded on the way.</summary>
    /// <returns>The frame, or null when the client closed the connection.</returns>
    /// <exception cref="IOException">A field block of the client's did not decode.</exception>
    public H2Frame? ReadFrame() => kept.Count > 0 ? kept.Dequeue() : ReadRaw();

    /// <summary>The next frame, which must come (as <see cref="ReadFrame"/> reads it).</summary>
    /// <returns>The frame.</returns>
    /// <exception cref="IOException">The client closed first, or a field block of its did not decode.</exception>
    public H2Frame NextFrame() => ReadFrame() ?? throw new IOException("The client closed before a frame came.");

    /// <summary>(M5's client, C5) Reads frames until the client acknowledged this side's SETTINGS, and keeps what else came for the next read, in order. It goes by them from then on (RFC 9113 6.5.3): a test that waits for a time instead has a client
    /// that knows nothing of them yet, on a busy machine.</summary>
    /// <exception cref="IOException">The client closed before it did.</exception>
    public void AwaitAcknowledgment()
    {
        while (!acknowledged)
        {
            kept.Enqueue(ReadRaw() ?? throw new IOException("The client closed before it acknowledged the SETTINGS."));
        }
    }

    /// <summary>(M5's client, C5) Reads frames until they brought so many octets of content, and keeps them for the next read, in order: room for as much of the client's output, and for no more.</summary>
    /// <param name="octets">How many.</param>
    /// <returns>How many they brought: so many, and what else the last of them had.</returns>
    /// <exception cref="IOException">The client closed before so many came.</exception>
    public int ReadAhead(int octets)
    {
        int come = 0;
        while (come < octets)
        {
            H2Frame frame = ReadRaw() ?? throw new IOException("The client closed before so much content came.");
            kept.Enqueue(frame);
            come += frame.Type == Data ? frame.Payload.Length : 0;
        }

        return come;
    }

    /// <summary>Reads frames until one of this type comes (the others kept for later reads, in order).</summary>
    /// <param name="type">The type.</param>
    /// <returns>The frame.</returns>
    /// <exception cref="IOException">The client closed first.</exception>
    public H2Frame ExpectFrame(int type)
    {
        var skipped = new List<H2Frame>();
        while (true)
        {
            H2Frame frame = ReadRaw() ?? throw new IOException($"The client closed before a frame of type {type}.");
            if (frame.Type == type)
            {
                foreach (H2Frame other in skipped)
                {
                    kept.Enqueue(other);
                }

                return frame;
            }

            skipped.Add(frame);
        }
    }

    /// <summary>Reads frames until GOAWAY: its error code.</summary>
    /// <returns>The code.</returns>
    /// <exception cref="IOException">The client closed first.</exception>
    public uint ExpectGoAway() => BinaryPrimitives.ReadUInt32BigEndian(ExpectFrame(GoAway).Payload.AsSpan(4));

    /// <summary>Reads until a request is whole (its stream ended), answering SETTINGS and granting DATA on the way.</summary>
    /// <returns>The request, or null when the client closed first.</returns>
    public H2Request? ReadRequest()
    {
        while (ReadFrame() is { } frame)
        {
            if (Take(frame) is { } request)
            {
                return request;
            }
        }

        return null;
    }

    /// <summary>The next whole request, which must come (as <see cref="ReadRequest"/> reads it).</summary>
    /// <returns>The request.</returns>
    /// <exception cref="IOException">The client closed before a request was whole.</exception>
    public H2Request Next() => ReadRequest() ?? throw new IOException("The client closed before a request was whole.");

    /// <summary>As <see cref="ReadRequest"/>, but only within a time: null when none came by then.</summary>
    /// <param name="ms">The time.</param>
    /// <returns>The request, or null.</returns>
    public H2Request? TryReadRequest(int ms)
    {
        var clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < ms)
        {
            if (kept.Count == 0 && start == end && !socket.Poll(Math.Max(1, (int)(ms - clock.ElapsedMilliseconds)) * 1000, SelectMode.SelectRead))
            {
                return null;
            }

            if (ReadFrame() is not { } frame)
            {
                return null;
            }

            if (Take(frame) is { } request)
            {
                return request;
            }
        }

        return null;
    }

    /// <summary>Whether no DATA frame comes within a time: every frame read meanwhile is kept for later reads.</summary>
    /// <param name="ms">The time.</param>
    /// <returns>True when no DATA came.</returns>
    /// <exception cref="IOException">A field block of the client's did not decode.</exception>
    public bool NoDataFor(int ms) => NoFrameFor(Data, ms);

    /// <summary>Whether no frame of a type comes within a time: every frame read meanwhile is kept for later reads.</summary>
    /// <param name="type">The type.</param>
    /// <param name="ms">The time.</param>
    /// <returns>True when none came.</returns>
    /// <exception cref="IOException">A field block of the client's did not decode.</exception>
    public bool NoFrameFor(int type, int ms)
    {
        var clock = Stopwatch.StartNew();
        var read = new List<H2Frame>();
        bool quiet = true;
        while (clock.ElapsedMilliseconds < ms)
        {
            if (start == end && !socket.Poll(Math.Max(1, (int)(ms - clock.ElapsedMilliseconds)) * 1000, SelectMode.SelectRead))
            {
                break;
            }

            if (ReadRaw() is not { } frame)
            {
                break;
            }

            read.Add(frame);
            quiet &= frame.Type != type;
        }

        foreach (H2Frame frame in read)
        {
            kept.Enqueue(frame);
        }

        return quiet;
    }

    /// <summary>Waits until the client closes the connection (or 30 s pass), reading and answering what comes.</summary>
    public void WaitForClose()
    {
        try
        {
            var clock = Stopwatch.StartNew();
            while (clock.ElapsedMilliseconds < 30_000 && ReadFrame() is { } frame)
            {
                Take(frame);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException)
        {
            // closed under the read: the same end
        }
    }

    /// <summary>Ends this side's sending (FIN): the client reads the connection's end, the socket still open to read.</summary>
    public void ShutdownSend() => socket.Shutdown(SocketShutdown.Send);

    /// <summary>Resets the connection at once (a zero linger: RST, not FIN).</summary>
    public void Abort()
    {
        socket.LingerState = new LingerOption(true, 0);
        socket.Close();
    }

    /// <summary>Closes the socket and frees the tables. Called twice for every peer, and possibly at the same moment: by its
    /// serving thread when the test's code for it returns (RawH2Origin.Serve) and by RawH2Origin.Dispose on the test's
    /// thread - Socket.Dispose and HpackTable.Dispose each act once whatever the callers (2026-12-19: the tables' check
    /// then free did not, and freed one twice - CI 50395704487's "double free or corruption (out)"). A serving thread that is
    /// still at an answer then gets ObjectDisposedException from the tables as from the socket.</summary>
    public void Dispose()
    {
        socket.Dispose();
        encoder.Dispose();
        decoder.Dispose();
    }

    /// <summary>Takes one frame into the request state: SETTINGS acknowledged, DATA granted back (unless
    /// <see cref="AutoGrant"/> is off), a stream's end making its request whole.</summary>
    /// <param name="frame">The frame.</param>
    /// <returns>The request its stream's end made whole, or null.</returns>
    private H2Request? Take(H2Frame frame)
    {
        switch (frame.Type)
        {
            case Settings when (frame.Flags & Ack) == 0:
                SendFrame(Settings, Ack, 0, []);
                return null;
            case Headers when fields.ContainsKey(frame.Stream):
                // trailers: kept with the request's fields
                return (frame.Flags & EndStream) != 0 ? Whole(frame.Stream) : null;
            case Data:
                if (!bodies.TryGetValue(frame.Stream, out List<byte>? octets))
                {
                    octets = bodies[frame.Stream] = [];
                }

                octets.AddRange(frame.Payload);
                if (AutoGrant && frame.Payload.Length > 0)
                {
                    GrantBack(frame);
                }

                return (frame.Flags & EndStream) != 0 ? Whole(frame.Stream) : null;
            default:
                return null;
        }
    }

    /// <summary>
    /// Grants a DATA frame's octets back. To a client that has closed this is said in vain, which is no failure of a test's server: a client that stops waits until this side's kernel has its content, and then closes, with some of it still unread here (RFC 9112 9.6 asks for no more). What it
    /// sent is read to its end all the same, and the read says so if the end is missing. (A send that failed was a failure until 2026-12-26: twice in 1,200 runs beside twelve busy loops.)
    /// </summary>
    /// <param name="frame">The frame.</param>
    private void GrantBack(H2Frame frame)
    {
        try
        {
            SendU32(WindowUpdate, 0, (uint)frame.Payload.Length);
            if ((frame.Flags & EndStream) == 0)
            {
                SendU32(WindowUpdate, frame.Stream, (uint)frame.Payload.Length);
            }
        }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.Shutdown)
        {
            // (ECONNRESET, EPIPE)
        }
    }

    /// <summary>The stream's request, whole: its fields and content, then forgotten.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The request.</returns>
    private H2Request Whole(int stream)
    {
        IReadOnlyList<HpackField> list = fields.GetValueOrDefault(stream) ?? [];
        byte[] body = bodies.TryGetValue(stream, out List<byte>? octets) ? [.. octets] : [];
        fields.Remove(stream);
        bodies.Remove(stream);
        return new H2Request(stream, list, body);
    }

    /// <summary>Reads one frame off the socket; a field block is decoded when it ends (END_HEADERS), into the stream's
    /// fields (a request's head) - its HEADERS frame returned carrying END_STREAM's flag, its CONTINUATIONs too.</summary>
    /// <returns>The frame, or null when the client closed.</returns>
    /// <exception cref="IOException">The client's field block did not decode.</exception>
    private H2Frame? ReadRaw()
    {
        if (!Fill(9))
        {
            return null;
        }

        int length = buffer[start] << 16 | buffer[start + 1] << 8 | buffer[start + 2];
        if (!Fill(9 + length))
        {
            return null;
        }

        int type = buffer[start + 3], flags = buffer[start + 4];
        int stream = BinaryPrimitives.ReadInt32BigEndian(buffer.AsSpan(start + 5)) & 0x7FFFFFFF;
        byte[] payload = buffer.AsSpan(start + 9, length).ToArray();
        start += 9 + length;
        var frame = new H2Frame(type, flags, stream, payload);
        acknowledged |= type == Settings && (flags & Ack) != 0;
        OnFrame?.Invoke(frame);
        if (type == WindowUpdate && payload.Length == 4)
        {
            uint increment = BinaryPrimitives.ReadUInt32BigEndian(payload) & 0x7FFFFFFF;
            if (stream == 0)
            {
                ConnectionWindowGranted += increment;
                connectionWindow += increment;
            }
            else
            {
                streamWindows[stream] = streamWindows.GetValueOrDefault(stream, initialWindow) + increment;
                if (!streamGrants.TryGetValue(stream, out List<uint>? grants))
                {
                    grants = streamGrants[stream] = [];
                }

                grants.Add(increment);                              // (step 2) each grant, as the client's reader took
            }
        }

        if (type == Headers)
        {
            blockStream = stream;
            blockFlags = flags;
            block.Clear();
            int at = 0, pad = 0;
            if ((flags & Padded) != 0)
            {
                pad = payload[0];
                at = 1;
            }

            if ((flags & PriorityFlag) != 0)
            {
                at += 5;
            }

            block.AddRange(payload.AsSpan(at, payload.Length - at - pad).ToArray());
        }
        else if (type == Continuation)
        {
            block.AddRange(payload);
        }

        if ((type is Headers or Continuation) && (flags & EndHeaders) != 0)
        {
            HpackDecoded decoded = decoder.Decode([.. block]);
            if (decoded.Result != 0)
            {
                throw new IOException($"The client's field block did not decode: {decoded.Result}");
            }

            if (!fields.ContainsKey(blockStream))
            {
                fields[blockStream] = decoded.Fields;
            }

            // The block's frame comes back as HEADERS with the block's own flags, so a stream's end on the HEADERS of a
            // block that took CONTINUATIONs still ends it.
            frame = new H2Frame(Headers, blockFlags | EndHeaders, blockStream, payload);
            blockStream = 0;
        }

        return frame;
    }

    /// <summary>(C3a step 4) An HTTP/1.1 request's head, read raw (through its blank line) - a connection whose server
    /// chose http/1.1 over ALPN carries no frames; answer it with <see cref="SendRaw"/>.</summary>
    /// <returns>The head (Latin-1), its blank line included.</returns>
    /// <exception cref="IOException">The client closed before a whole head came.</exception>
    public string ReadHttp11Head()
    {
        while (true)
        {
            int at = buffer.AsSpan(start, end - start).IndexOf("\r\n\r\n"u8);
            if (at >= 0)
            {
                string head = Encoding.Latin1.GetString(buffer, start, at + 4);
                start += at + 4;
                return head;
            }

            if (!Fill(end - start + 1))
            {
                throw new IOException("The client closed before a whole HTTP/1.1 head.");
            }
        }
    }

    /// <summary>Reads until the buffer holds this many unconsumed octets.</summary>
    /// <param name="count">How many.</param>
    /// <returns>False when the client closed first (or reset the connection).</returns>
    private bool Fill(int count)
    {
        if (buffer.Length - start < count)
        {
            Array.Copy(buffer, start, buffer, 0, end - start);
            end -= start;
            start = 0;
            if (buffer.Length < count)
            {
                Array.Resize(ref buffer, count * 2);
            }
        }

        while (end - start < count)
        {
            int n;
            try
            {
                n = socket.Receive(buffer, end, buffer.Length - end, SocketFlags.None);
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted)
            {
                return false;
            }

            if (n == 0)
            {
                return false;
            }

            end += n;
        }

        return true;
    }
}

/// <summary>
/// Posts requests to H2C upstreams from a server that never listens (HTTPASM_SERVER_NO_LISTEN; io_uring in an io_uring
/// run), each answer recorded whole by an <see cref="H2Call"/>. Disposal stops the server first - a request still on
/// its way hears -ECANCELED - and only then frees the calls, so no done() ever finds its call gone.
/// </summary>
internal sealed unsafe class H2Engine : IDisposable
{
    /// <summary>Every call made, freed after the server stopped.</summary>
    private readonly List<H2Call> calls = [];

    /// <summary>Creates and starts the server.</summary>
    /// <param name="workers">Worker threads.</param>
    /// <exception cref="InvalidOperationException">The server could not be created or started.</exception>
    public H2Engine(uint workers = 1)
    {
        var o = new ServerOptions { Flags = (ushort)(ServerIo.NoListen | (TestServer.UringRun ? ServerIo.AskUring : 0)), Workers = workers };
        int error = 0;
        Server = Native.ServerCreate(&o, &error);
        if (Server == 0)
        {
            throw new InvalidOperationException($"httpasm_server_create: {error}");
        }

        if (Native.ServerStart(Server) is var started and not 0)
        {
            Native.ServerDestroy(Server);
            throw new InvalidOperationException($"httpasm_server_start: {started}");
        }
    }

    /// <summary>The native server (0 once disposed).</summary>
    public nint Server { get; private set; }

    /// <summary>Posts a request whose answer comes whole (httpasm_upstream_post, or _borrowed with the body lent: a
    /// copy in native memory the call owns until it is freed).</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="body">The content, or null.</param>
    /// <param name="borrowed">Lend the content rather than have it copied.</param>
    /// <param name="fields">The request's fields.</param>
    /// <param name="requestFlags">The request's HTTPASM_REQUEST_* flags (CLOSE, say).</param>
    /// <param name="authority">The request's authority (Host), or null for none.</param>
    /// <param name="then">(C3e) Runs inside done(), on the worker, after the outcome is recorded and before a waiter
    /// wakes: a request posted from there waits on that worker's stack until its turn's end takes it (a batch of posts
    /// made deterministic).</param>
    /// <returns>The call.</returns>
    /// <exception cref="InvalidOperationException">The post was refused.</exception>
    public H2Call Send(nint upstream, string method, string target, byte[]? body = null, bool borrowed = false,
        (string Name, string Value)[]? fields = null, uint requestFlags = 0, string? authority = "post.test",
        Action<H2Call>? then = null)
    {
        var call = new H2Call { Then = then };
        lock (calls)
        {
            calls.Add(call);
        }

        byte[] text = Encoding.Latin1.GetBytes(method + target + authority);
        body ??= [];
        byte* lent = borrowed && body.Length > 0 ? call.Own(body) : null;
        using var native = new NativeFields(fields ?? []);
        fixed (byte* t = text)
        fixed (byte* b = body)
        {
            var request = new HttpRequest
            {
                Method = t, MethodLength = (uint)method.Length,
                Target = t + method.Length, TargetLength = (uint)target.Length,
                Authority = authority is null ? null : t + method.Length + target.Length, AuthorityLength = (uint)(authority?.Length ?? 0),
                Fields = native.Pointer, FieldCount = native.Count, Flags = requestFlags,
            };
            int result = borrowed
                ? Native.UpstreamPostBorrowed(Server, upstream, &request, lent, (nuint)body.Length, H2Call.Callback, call.Context)
                : Native.UpstreamPost(Server, upstream, &request, b, (nuint)body.Length, H2Call.Callback, call.Context);
            return result == 0 ? call : throw new InvalidOperationException($"httpasm_upstream_post: {result}");
        }
    }

    /// <summary>Posts a GET whose answer comes whole to a server of the caller's (httpasm_upstream_post) - one that runs
    /// a handler too, say, forwarding to the same upstream. The caller frees the call (<see cref="H2Call.Free"/>) once
    /// that server stopped: no done() can come after.</summary>
    /// <param name="server">The server.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>The call.</returns>
    /// <exception cref="InvalidOperationException">The post was refused.</exception>
    public static H2Call PostTo(nint server, nint upstream, string target)
    {
        var call = new H2Call();
        byte[] text = Encoding.Latin1.GetBytes("GET" + target + "post.test");
        fixed (byte* t = text)
        {
            var request = new HttpRequest
            {
                Method = t, MethodLength = 3, Target = t + 3, TargetLength = (uint)target.Length,
                Authority = t + 3 + target.Length, AuthorityLength = 9,
            };
            int result = Native.UpstreamPost(server, upstream, &request, null, 0, H2Call.Callback, call.Context);
            if (result != 0)
            {
                call.Free();
                throw new InvalidOperationException($"httpasm_upstream_post: {result}");
            }
        }

        return call;
    }

    /// <summary>Cancels a call's request (httpasm_upstream_cancel).</summary>
    /// <param name="call">The call.</param>
    /// <returns>What the cancel returned.</returns>
    public int Cancel(H2Call call) => Native.UpstreamCancel(Server, call.Context);

    /// <summary>
    /// (M5's client, C4g) Holds the engine's one worker inside a callback until the result is disposed: what is posted meanwhile waits on its stack, and
    /// it takes all of it as one batch. For a test whose requests must reach their connection together: a worker may run between two posts, and does
    /// on a CPU of its own.
    /// </summary>
    /// <returns>What lets the worker go on when disposed.</returns>
    /// <exception cref="InvalidOperationException">The upstream that goes nowhere could not be made, or the post was refused.</exception>
    public IDisposable Gather()
    {
        // (A member no TCP connects to, a multicast address: the dial is refused at once, on the worker, and its done() is where it is held.)
        var member = new UpstreamMember { Address = HttpAsmAddress.FromIpv4(0x010000E0, 80) };
        var options = new UpstreamOptions { Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast };
        int error = 0;
        nint nowhere = Native.UpstreamCreate(&options, &error);
        if (nowhere == 0)
        {
            throw new InvalidOperationException($"httpasm_upstream_create: {error}");
        }

        var held = new Held(nowhere);
        Send(nowhere, "GET", "/", then: _ => held.Stay());
        held.Await();
        return held;
    }

    /// <summary>A worker held by <see cref="Gather"/>.</summary>
    /// <param name="nowhere">The upstream whose request holds it, destroyed when the worker goes on.</param>
    private sealed class Held(nint nowhere) : IDisposable
    {
        /// <summary>Set once the worker is in the callback.</summary>
        private readonly ManualResetEventSlim held = new();

        /// <summary>Set when it may go on.</summary>
        private readonly ManualResetEventSlim released = new();

        /// <summary>The callback: the worker waits here, 20 seconds at most, so that a test that fails meanwhile ends all the same.</summary>
        public void Stay()
        {
            held.Set();
            released.Wait(20_000);
        }

        /// <summary>Waits until the worker is held.</summary>
        public void Await() => Assert.True(held.Wait(20_000), "the worker was never held");

        /// <summary>Lets the worker go on.</summary>
        public void Dispose()
        {
            released.Set();
            Native.UpstreamDestroy(nowhere);
        }
    }

    /// <summary>Stops and destroys the server, then frees every call.</summary>
    public void Dispose()
    {
        if (Server != 0)
        {
            Native.ServerDestroy(Server);
            Server = 0;
        }

        lock (calls)
        {
            foreach (H2Call call in calls)
            {
                call.Free();
            }

            calls.Clear();
        }
    }
}

/// <summary>One request's outcome as done() gave it: the error, or the answer's status, version, fields, body and
/// trailers, copied out inside done() (the library's memory is gone after it).</summary>
internal sealed unsafe class H2Call
{
    /// <summary>Set when done() ran.</summary>
    private readonly ManualResetEventSlim done = new();

    /// <summary>This call, for done()'s context.</summary>
    private GCHandle handle;

    /// <summary>A lent body's native copy, or null.</summary>
    private byte* owned;

    /// <summary>Makes the call and its handle.</summary>
    public H2Call() => handle = GCHandle.Alloc(this);

    /// <summary>The handle, as done()'s context.</summary>
    public nint Context => GCHandle.ToIntPtr(handle);

    /// <summary>done()'s callback.</summary>
    public static nint Callback => (nint)(delegate* unmanaged[Cdecl]<nint, nint, ClientResponse*, int, void>)&OnDone;

    /// <summary>done()'s error (0: answered).</summary>
    public int Error { get; private set; }

    /// <summary>The answer's status, or -1.</summary>
    public int Status { get; private set; } = -1;

    /// <summary>The answer's version (20 over HTTP/2).</summary>
    public int Version { get; private set; }

    /// <summary>(C3c step 3) The managed id of the thread done() ran on - a worker's own thread, the same for every
    /// done() that worker runs: which worker carried the post.</summary>
    public int Thread { get; private set; }

    /// <summary>(C3e) The scheduling policy of the thread done() ran on (sched_getscheduler(0): 0 SCHED_OTHER, 3
    /// SCHED_BATCH), or -1 before done().</summary>
    public int Policy { get; private set; } = -1;

    /// <summary>(C3e) Runs inside done() on the worker, once the outcome is recorded (<see cref="H2Engine.Send"/>'s
    /// then), before a waiter wakes.</summary>
    public Action<H2Call>? Then { get; init; }

    /// <summary>(C3e) sched_getscheduler(2): a thread's scheduling policy (0 for the calling one).</summary>
    /// <param name="pid">The thread, or 0: the caller.</param>
    /// <returns>Its policy (SCHED_OTHER 0, SCHED_BATCH 3, ...), or -1.</returns>
    [DllImport("libc", EntryPoint = "sched_getscheduler")]
    internal static extern int SchedGetScheduler(int pid);

    /// <summary>The answer's fields, "name: value".</summary>
    public List<string> Fields { get; } = [];

    /// <summary>The answer's trailers, "name: value".</summary>
    public List<string> Trailers { get; } = [];

    /// <summary>The answer's body.</summary>
    public byte[] Body { get; private set; } = [];

    /// <summary>The body as Latin-1 text.</summary>
    public string BodyText => Encoding.Latin1.GetString(Body);

    /// <summary>A field's value, or null.</summary>
    /// <param name="name">Its name.</param>
    /// <returns>The value, or null.</returns>
    public string? Field(string name) =>
        Fields.Select(f => f.Split(": ", 2)).FirstOrDefault(p => p[0] == name) is { } pair ? pair[1] : null;

    /// <summary>Waits for done().</summary>
    /// <param name="ms">How long.</param>
    public void Wait(int ms = 20_000) => Assert.True(done.Wait(ms), "done() never came");

    /// <summary>Whether done() is over, for a test that has more to say of a call that stays out than <see cref="Wait"/> has. <see cref="Status"/> and <see cref="Error"/> do not tell it: they are written first, the body after them.</summary>
    public bool Over => done.IsSet;

    /// <summary>A native copy of a body to lend, freed with the call.</summary>
    /// <param name="body">The body.</param>
    /// <returns>The copy.</returns>
    public byte* Own(byte[] body)
    {
        owned = (byte*)NativeMemory.Alloc((nuint)body.Length);
        body.CopyTo(new Span<byte>(owned, body.Length));
        return owned;
    }

    /// <summary>Frees the handle and a lent body (after the server stopped: no done() can come any more).</summary>
    public void Free()
    {
        if (handle.IsAllocated)
        {
            handle.Free();
        }

        NativeMemory.Free(owned);
        owned = null;
    }

    /// <summary>done(): copies the outcome out. On the worker.</summary>
    /// <param name="context">The call's handle.</param>
    /// <param name="exchange">No exchange (a post's).</param>
    /// <param name="response">The answer, or null.</param>
    /// <param name="error">0, or the failure.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDone(nint context, nint exchange, ClientResponse* response, int error)
    {
        if (GCHandle.FromIntPtr(context).Target is not H2Call call)
        {
            return;
        }

        call.Error = error;
        call.Thread = Environment.CurrentManagedThreadId;
        call.Policy = SchedGetScheduler(0);
        if (response is not null)
        {
            call.Status = response->Head.Status;
            call.Version = response->Head.Version;
            for (uint i = 0; i < response->Head.FieldCount; i++)
            {
                call.Fields.Add(Text(response->Head.Fields[i]));
            }

            for (uint i = 0; i < response->TrailerCount; i++)
            {
                call.Trailers.Add(Text(response->Trailers[i]));
            }

            call.Body = new ReadOnlySpan<byte>(response->Body, (int)response->BodyLength).ToArray();
        }

        // (C3e) The test's own step inside done(), on the worker - a post made here waits for the turn's end - before the
        // waiter wakes, so what it posted is in place by then.
        call.Then?.Invoke(call);
        call.done.Set();
    }

    /// <summary>A field as "name: value".</summary>
    /// <param name="field">The field.</param>
    /// <returns>The text.</returns>
    private static string Text(HttpField field) =>
        Encoding.Latin1.GetString(field.Name, (int)field.NameLength) + ": " + Encoding.Latin1.GetString(field.Value, (int)field.ValueLength);
}
