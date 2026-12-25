using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's merge of phase G, 2026-12-12: the coverage gate's gaps.) Phase G's upstream client (upstream.asm) on the paths
/// its first tests never took - each driven by a posted request (httpasm_upstream_post: no listening server and no
/// client connection, so one request steers one path): answers that arrive in pieces, malformed and oversized answers,
/// connections the upstream closes or resets at each stage, a dial refused at once and one nobody answers, a request
/// larger than the sockets' buffers, a kept-alive connection found dead, the round-robin policy's wrap, the order of
/// the worker's timers, a pool whose upstream no one holds, and the worker's end with requests still waiting - and,
/// through a server and its forwarder, the exchange's paths: the refusals of httpasm_exchange_send, a done() that sends
/// on again or leaves its exchange unanswered, a 304 relayed. Every test runs on both backends (tests/run-linux.sh).
/// </summary>
public sealed unsafe class UpstreamPathTests
{
    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>-ECONNREFUSED.</summary>
    private const int Econnrefused = -111;

    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>-ECONNRESET.</summary>
    private const int Econnreset = -104;

    /// <summary>-EMSGSIZE: an answer past max_response.</summary>
    private const int Emsgsize = -90;

    /// <summary>-EPIPE: a write to a connection the peer reset (MSG_NOSIGNAL: no signal, the error).</summary>
    private const int Epipe = -32;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>224.0.0.1 (all systems, multicast) in network byte order: Linux refuses a TCP connect to it at once
    /// (tcp_v4_connect: -ENETUNREACH for a multicast or broadcast route), before any packet leaves.</summary>
    private const uint Multicast = 0x010000E0;

    /// <summary>
    /// Answers that arrive in pieces, each in a read of its own: the parser stops at each piece's end and resumes in
    /// the state it reached - inside the head, inside a Content-Length body, inside a chunked body (a chunk's data,
    /// its CRLF and the next size line cut apart) and its trailers, and inside a body the close delimits. Each comes
    /// back whole.
    /// </summary>
    [Fact]
    public void ResumesAnAnswerThatComesInPieces()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Target switch
        {
            "/head" => UpstreamReply.InPieces(40, "HTTP/1.1 200 OK\r\nContent-Le", "ngth: 2\r\n\r\nok"),
            "/length" => UpstreamReply.InPieces(40, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nab", "cd", "ef"),
            "/chunked" => UpstreamReply.InPieces(40, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "3\r\nab", "c",
                "\r\n4\r", "\nwxyz\r\n0\r\n", "X-T: 1\r\n", "\r\n"),
            _ => UpstreamReply.InPieces(40, "HTTP/1.1 200 OK\r\n\r\nfirst ", "second") with { Close = true },
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            string[] targets = ["/head", "/length", "/chunked", "/close"];
            string[] bodies = ["ok", "abcdef", "abcwxyz", "first second"];
            for (int i = 0; i < targets.Length; i++)
            {
                Assert.Equal(0, engine.Post(up, "GET", targets[i]));
                PostEngine.Done done = engine.Wait(1)[0];
                Assert.Equal(0, done.Error);
                Assert.Equal(bodies[i], done.Body);
            }
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (M5's client, C5) The interim answers before one final answer have a head's bound together, 64 KiB: eight of 8 KiB pass, for each request on the connection anew; with one octet more the
    /// request ends (HEAD_TOO_LARGE) and the connection with it, for its framing is no use any more. So does one whose server sends nothing but interim answers: it had been read for as long as the
    /// response window lasts, at full speed.
    /// </summary>
    [Fact]
    public void BoundsInterimAnswersTogether()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> _))
            {
                string target = head.Split(' ')[1];
                if (target == "/ever")
                {
                    byte[] many = Encoding.Latin1.GetBytes(string.Concat(Enumerable.Repeat("HTTP/1.1 102 Processing\r\n\r\n", 1_000)));
                    while (true)
                    {
                        socket.Send(many);                                  // (until the client closes: the socket's error ends this thread)
                    }
                }

                socket.Send(Interim(65_536 + (target == "/past" ? 1 : 0), 8));
                if (target != "/past")
                {
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal"u8);
                }
            }
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var outcomes = new List<PostEngine.Done>();
            foreach (string target in new[] { "/a", "/b", "/past", "/c", "/ever", "/d" })
            {
                Assert.Equal(0, engine.Post(up, "GET", target));
                outcomes.Add(engine.Wait(1)[0]);
            }

            int tooLarge = ErrorRule.Of(ParseError.HeadTooLarge);
            Assert.Equal([0, 0, tooLarge, 0, tooLarge, 0], outcomes.Select(o => o.Error));
            Assert.All(outcomes.Where(o => o.Error == 0), o => Assert.Equal("final", o.Body));
            Assert.Equal(3, origin.Connections);                            // (each that failed closed its own)
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>Interim answers of so many octets in all.</summary>
    /// <param name="octets">Their octets together.</param>
    /// <param name="heads">How many answers: the first ones are as long as each other, and the last takes what is left.</param>
    /// <returns>The octets, for one send.</returns>
    internal static byte[] Interim(int octets, int heads)
    {
        const string start = "HTTP/1.1 103 Early Hints\r\nX-H: ", end = "\r\n\r\n";
        int each = octets / heads;
        return Encoding.Latin1.GetBytes(string.Concat(Enumerable.Range(0, heads)
            .Select(i => (i < heads - 1 ? each : octets - each * (heads - 1)) - start.Length - end.Length)
            .Select(value => start + new string('v', value) + end)));
    }

    /// <summary>
    /// Answers the client cannot take fail their request in done(), each with its reason: a malformed status-line
    /// (the parser's rule), a malformed chunk size, a trailer line without its colon, a 2xx to CONNECT (a tunnel, never
    /// carried here), and a chunked body and one the close delimits that grow past max_response (-EMSGSIZE). A status
    /// below 100 is a final answer of its own (RFC 9110 15: an unrecognized code is treated as its class).
    /// </summary>
    [Fact]
    public void RefusesAnswersItCannotTake()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Target switch
        {
            "/status" => UpstreamReply.Raw("HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n"),
            "/chunk" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"),
            "/trailer" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nno colon\r\n\r\n"),
            "a.test:443" => UpstreamReply.Raw("HTTP/1.1 200 Connection established\r\n\r\n"),
            "/big-chunked" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n14\r\n01234567890123456789\r\n0\r\n\r\n"),
            "/big-close" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\n\r\n01234567890123456789", close: true),
            _ => UpstreamReply.Raw("HTTP/1.1 099 Odd\r\nContent-Length: 2\r\n\r\nhm"),
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port, o => o with { MaxResponse = 10 });
        try
        {
            (string Method, string Target)[] asks =
                [("GET", "/status"), ("GET", "/chunk"), ("GET", "/trailer"), ("CONNECT", "a.test:443"), ("GET", "/big-chunked"),
                 ("GET", "/big-close"), ("GET", "/odd")];
            var outcomes = new List<PostEngine.Done>();
            foreach ((string method, string target) in asks)
            {
                Assert.Equal(0, engine.Post(up, method, target));
                outcomes.Add(engine.Wait(1)[0]);
            }

            Assert.True(outcomes[0].Error < 0, $"a malformed status-line: {outcomes[0].Error}");
            Assert.Equal(ErrorRule.Of(ParseError.Chunk), outcomes[1].Error);
            Assert.True(outcomes[2].Error < 0, $"a trailer without its colon: {outcomes[2].Error}");
            Assert.Equal(ErrorRule.Of(ParseError.Status), outcomes[3].Error);
            Assert.Equal(Emsgsize, outcomes[4].Error);
            Assert.Equal(Emsgsize, outcomes[5].Error);
            Assert.Equal(0, outcomes[6].Error);
            Assert.Equal(99, outcomes[6].Status);
            Assert.Equal("hm", outcomes[6].Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// The input grows for answers whose size the head does not give: a 200 KB chunked body (decoded in place as it
    /// grows) and a 200 KB body the close delimits - each grown by doubling up to the answer's bound, unlike a
    /// Content-Length body's, which grows once to the message's end - and both again at 3 MiB, which pass the mapping
    /// threshold on the way: doubled on the heap to 1 MiB, moved once into a mapping of 2 MiB, then grown by mremap
    /// (since 2026-12-14 the only answers that reach mremap: a Content-Length body's input is made its size at once).
    /// </summary>
    [Fact]
    public void GrowsTheInputForAnswersOfUnknownSize()
    {
        Platform.RequireLinuxX64();
        string body = new('g', 200_000);
        string large = string.Create(3 << 20, 0, static (span, _) =>
        {
            for (int i = 0; i < span.Length; i++)
            {
                span[i] = (char)('a' + i % 26);
            }
        });
        using var upstream = new ScriptedUpstream(r => r.Target switch
        {
            "/chunked" => UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body.Length:x}\r\n{body}\r\n0\r\n\r\n"),
            "/chunked-large" => UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{large.Length:x}\r\n{large}\r\n0\r\n\r\n"),
            "/close-large" => UpstreamReply.Raw($"HTTP/1.1 200 OK\r\n\r\n{large}", close: true),
            _ => UpstreamReply.Raw($"HTTP/1.1 200 OK\r\n\r\n{body}", close: true),
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/chunked"));
            Assert.Equal(body, engine.Wait(1)[0].Body);
            Assert.Equal(0, engine.Post(up, "GET", "/close"));
            Assert.Equal(body, engine.Wait(1)[0].Body);
            Assert.Equal(0, engine.Post(up, "GET", "/chunked-large"));
            Assert.True(engine.Wait(1)[0].Body == large, "the 3 MiB chunked body's octets");
            Assert.Equal(0, engine.Post(up, "GET", "/close-large"));
            Assert.True(engine.Wait(1)[0].Body == large, "the 3 MiB body the close delimits");
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (M5's C1 buffer study, 2026-12-14: the owner's "dynamic buffer that increases up to 16MB ... and over time
    /// shrinks") The input a kept connection holds between answers, every branch of it on one connection: a
    /// Content-Length answer's input grows once, straight to the message (2 MiB: a mapping); an answer that used it in
    /// earnest keeps it for the next, which reuses its pages, and so does a small answer within the second after; a
    /// small answer more than a second later finds it unused and gives it back for 16 KiB - a mapping, and then a heap
    /// block (100 KB) the same way; an input past 16 MiB (17 MiB) goes back at once; a 16 KiB input stays. Every answer
    /// comes back whole, octet for octet, whatever the input did before it, and all of them over the one connection.
    /// </summary>
    [Fact]
    public void KeepsTheInputWhileItIsInUseAndGivesItBackAfter()
    {
        Platform.RequireLinuxX64();
        // Octet i of a body is i mod 251 (a prime: no power of two lines it up), so a body read into a reused or a
        // moved input shows any octet out of place.
        static string Body(int n) => string.Create(n, 0, static (span, _) =>
        {
            for (int i = 0; i < span.Length; i++)
            {
                span[i] = (char)(i % 251);
            }
        });
        using var upstream = new ScriptedUpstream(r =>
        {
            int n = int.Parse(r.Target.AsSpan(1), CultureInfo.InvariantCulture);
            return UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n{Body(n)}");
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            void Get(int n)
            {
                Assert.Equal(0, engine.Post(up, "GET", $"/{n}"));
                PostEngine.Done done = engine.Wait(1)[0];
                Assert.Equal(0, done.Error);
                Assert.Equal(n, done.Body.Length);
                Assert.True(done.Body == Body(n), $"the {n}-octet answer's octets");
            }

            Get(2 << 20);           // grows once to the message, a mapping; used in earnest: kept
            Get(2 << 20);           // the kept input carries it, no growth
            Get(8);                 // a small answer within the second: the input stays
            Pause.AtLeast(1100);
            Get(8);                 // more than a second unused: the mapping goes back for 16 KiB
            Get(100_000);           // grows once, a heap block this time; kept
            Pause.AtLeast(1100);
            Get(8);                 // unused for a second: the heap block goes back too
            Get(17 << 20);          // past 16 MiB: back at once, used or not
            Get(8);                 // a 16 KiB input stays as it is
            Assert.Equal(1, upstream.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A connection the upstream closes in the middle of an answer fails its request with -ECONNRESET, whatever state
    /// the answer reached: a reset after part of the head (the read's error), a close after part of a Content-Length
    /// body (the end of the stream where the body was not over). Neither is repeated: part of the answer came.
    /// </summary>
    [Fact]
    public void FailsAnAnswerCutShort()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Target switch
        {
            "/head" => new UpstreamReply(null, Close: true) { Pieces = [Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nContent-")], CloseAfterMs = 100, Reset = true },
            _ => new UpstreamReply(null, Close: true) { Pieces = [Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")], CloseAfterMs = 100 },
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/head"));
            Assert.Equal(Econnreset, engine.Wait(1)[0].Error);
            Assert.Equal(0, engine.Post(up, "GET", "/body"));
            Assert.Equal(Econnreset, engine.Wait(1)[0].Error);
            Assert.Equal(2, upstream.Requests.Count);                      // neither was sent again
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A kept-alive connection the upstream closes while it idles is retired when the worker hears the close, and the
    /// next request dials anew. With two idle connections to the member, the older one - not the idle list's head -
    /// is the one closed and unlinked; the newer one carries the next request.
    /// </summary>
    [Fact]
    public void RetiresAnIdleConnectionTheUpstreamClosed()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Target switch
        {
            "/older" => UpstreamReply.Ok("older") with { Close = true, CloseAfterMs = 500 },
            "/newer" => UpstreamReply.Ok("newer", delayMs: 150),
            _ => UpstreamReply.Ok("next " + r.Connection),
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port, o => o with { KeepaliveMs = 60_000 });
        try
        {
            // Both at once: two connections. /older is answered first and idles; /newer idles after it (the list's
            // head); then the upstream closes /older's connection.
            Assert.Equal(0, engine.Post(up, "GET", "/older"));
            Assert.Equal(0, engine.Post(up, "GET", "/newer"));
            Assert.All(engine.Wait(2), d => Assert.Equal(200, d.Status));
            Assert.Equal(2, upstream.Connections);
            int newer = upstream.Requests.Single(r => r.Target == "/newer").Connection;
            Pause.AtLeast(900);                                             // /older's close came (500 ms) and was heard
            Assert.Equal(0, engine.Post(up, "GET", "/next"));
            Assert.Equal($"next {newer}", engine.Wait(1)[0].Body);
            Assert.Equal(2, upstream.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A kept-alive connection idle past keepalive_ms is closed by its own timer (the upstream sees the close), and the
    /// next request dials anew. (CI's coverage run of ci-m5-c0 never met this timer: every other test ends before an
    /// idle connection's default 5 s.)
    /// </summary>
    [Fact]
    public void ClosesAnIdleConnectionAtItsKeepAlive()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port, o => o with { KeepaliveMs = 100 });
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/first"));
            Assert.Equal(200, engine.Wait(1)[0].Status);
            Assert.True(SpinWait.SpinUntil(() => upstream.PeerCloses == 1, 10_000), "the idle connection never closed");
            Assert.Equal(0, engine.Post(up, "GET", "/second"));
            Assert.Equal(200, engine.Wait(1)[0].Status);
            Assert.Equal(2, upstream.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A kept-alive connection that closed while the worker was busy is found dead by the peek before reuse - the
    /// close not yet reported by the wait - and closed; the request dials a new connection. The first request's done()
    /// holds the worker 150 ms (the upstream's close arrives meanwhile) and posts the second, which the turn's end
    /// places before the next wait.
    /// </summary>
    [Fact]
    public void ClosesAKeptConnectionFoundDeadBeforeReuse()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Target == "/first" ? UpstreamReply.Ok("1") with { Close = true } : UpstreamReply.Ok("2"));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            int posted = 0;
            engine.AfterDone = d =>
            {
                if (d.Body == "1" && Interlocked.Exchange(ref posted, 1) == 0)
                {
                    Pause.AtLeast(150);
                    Assert.Equal(0, engine.Post(up, "GET", "/second"));
                }
            };
            Assert.Equal(0, engine.Post(up, "GET", "/first"));
            PostEngine.Done[] done = engine.Wait(2);
            Assert.Equal(["1", "2"], done.Select(d => d.Body));
            Assert.Empty(engine.AfterDoneFailures);
            Assert.Equal(2, upstream.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A request that asked to close (HTTPASM_REQUEST_CLOSE) closes its connection after the answer, though the answer
    /// would keep it: the upstream hears the close, and the next request dials anew.
    /// </summary>
    [Fact]
    public void ClosesTheConnectionARequestAskedToClose()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            Assert.Equal(0, engine.PostFlagged(up, "GET", "/close", Abi.RequestClose));
            Assert.Equal(200, engine.Wait(1)[0].Status);
            Assert.True(SpinWait.SpinUntil(() => upstream.PeerCloses == 1, 10_000));
            Assert.Equal("close", upstream.Requests.Single().Header("Connection"));
            Assert.Equal(0, engine.Post(up, "GET", "/next"));
            Assert.Equal(200, engine.Wait(1)[0].Status);
            Assert.Equal(2, upstream.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// An answer past the input's mapping threshold (1 MiB) that closes its connection: the input, a mapping of its
    /// own by then, is unmapped as the connection is freed (not given back first, as an idling connection's is).
    /// </summary>
    [Fact]
    public void FreesTheMappedInputOfAConnectionThatCloses()
    {
        Platform.RequireLinuxX64();
        string big = new('m', 2 * 1024 * 1024);
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok(big, "Connection: close"));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/big"));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal(200, done.Status);
            Assert.Equal(big.Length, done.Body.Length);
            Assert.True(SpinWait.SpinUntil(() => upstream.PeerCloses == 1, 10_000));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A member whose dial is refused at once - connect(2) fails before any packet leaves, as it does for a multicast
    /// address - rests, and the request goes on to the next member, which answers.
    /// </summary>
    [Fact]
    public void DialsPastAMemberRefusedAtOnce()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("second member"));
        using var engine = new PostEngine(workers: 1);
        nint up = Upstream([(Multicast, 80), (Loopback, upstream.Port)]);
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/"));
            Assert.Equal("second member", engine.Wait(1)[0].Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (M5's client, C5) A member whose dial is refused at once each time, and whose rest is over before the next: the request fails as its window closes, try_duration_ms behind the first time, and no later one begins it anew.
    /// </summary>
    [Fact]
    public void GivesUpAMemberRefusedAtOnceEachTime()
    {
        Platform.RequireLinuxX64();
        using var engine = new PostEngine(workers: 1);
        nint up = Upstream([(Multicast, 80)], o => o with { FailDurationMs = 50, TryDurationMs = 600 });
        try
        {
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, engine.Post(up, "GET", "/"));
            Assert.Equal(DialError.Of(-111), engine.Wait(1)[0].Error);      // ECONNREFUSED
            Assert.InRange(clock.ElapsedMilliseconds, 500, 5_000);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (M5's client, C1) HTTPASM_UPSTREAM_FAIL_FAST: a dial refused at once (a multicast address: connect(2) fails
    /// before any packet leaves) and one refused later (a closed port: SO_ERROR after the wait) each fail their request
    /// at once with their own error, and no member rests - a second request dials again and fails the same way, at
    /// once, where without the flag it would wait the try window for a resting member and fail with -ECONNREFUSED.
    /// </summary>
    /// <param name="atOnce">True: the multicast member (refused at once); false: a closed loopback port.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailsFastWithTheDialsOwnError(bool atOnce)
    {
        Platform.RequireLinuxX64();
        using var engine = new PostEngine(workers: 1);
        var member = atOnce ? (Multicast, 80) : (Loopback, ScriptedUpstream.ClosedPort());
        nint up = Upstream([member], o => o with { Flags = UpstreamAbi.FailFast });
        try
        {
            for (int i = 0; i < 2; i++)
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                Assert.Equal(0, engine.Post(up, "GET", $"/{i}"));
                var done = Assert.Single(engine.Wait(1));
                Assert.Equal(DialError.Of(atOnce ? -101 : -111), done.Error);   // -ENETUNREACH, -ECONNREFUSED
                Assert.True(clock.ElapsedMilliseconds < 1_000, $"the failure took {clock.ElapsedMilliseconds} ms");
            }
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// Round robin starts each pick at the next member in turn and wraps past the last: with the second member resting
    /// (its dial refused), a pick that starts there wraps to the first. Every request is answered by the first member.
    /// </summary>
    [Fact]
    public void RoundRobinWrapsPastARestingMember()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("first member"));
        using var engine = new PostEngine(workers: 1);
        nint up = Upstream([(Loopback, upstream.Port), (Loopback, ScriptedUpstream.ClosedPort())], o => o with { Policy = UpstreamAbi.RoundRobin });
        try
        {
            for (int i = 0; i < 4; i++)
            {
                Assert.Equal(0, engine.Post(up, "GET", $"/{i}"));
                Assert.Equal("first member", engine.Wait(1)[0].Body);
            }
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A dial nobody answers - the member's listener has its accept queue full, so the kernel drops the SYN - ends at
    /// connect_timeout_ms as the member's fault: it rests, and with no other member the request fails with the
    /// dial's -ETIMEDOUT once its try window passed.
    /// </summary>
    [Fact]
    public void TimesOutADialNobodyAnswers()
    {
        Platform.RequireLinuxX64();
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(0);                                                 // an accept queue of one, never accepted
        using var filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        filler.Connect(listener.LocalEndPoint!);                            // it fills the queue: later SYNs are dropped
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(((IPEndPoint)listener.LocalEndPoint!).Port, o => o with { ConnectTimeoutMs = 200, TryDurationMs = 300 });
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/"));
            Assert.Equal(DialError.Of(Etimedout), engine.Wait(1)[0].Error);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A request larger than the sockets' buffers, to an upstream that reads nothing for 300 ms: the write fills the
    /// socket (EAGAIN), the connection waits for room, and the rest leaves as the upstream reads - every octet arrives.
    /// </summary>
    [Fact]
    public void WritesARequestLargerThanTheSocketsBuffers()
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            Pause.AtLeast(300);
            (string head, List<byte> rest) = RawUpstream.ReadHead(socket);
            long length = RawUpstream.ContentLength(head);
            RawUpstream.Drain(socket, rest, length);
            string text = length.ToString(CultureInfo.InvariantCulture);
            socket.Send(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}"));
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            byte[] body = new byte[16 * 1024 * 1024];
            Assert.Equal(0, engine.PostRaw(engine.Server, up, "POST", "/big", body, (nuint)body.Length));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal(0, done.Error);
            Assert.Equal(body.Length.ToString(CultureInfo.InvariantCulture), done.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (M5's client, C5) A request has the time it needs to leave, so long as it moves: 24 MiB to a server that takes 2.4 seconds over them pass where a dial, or an idle connection, has one. (Until 2026-12-25 the connection's
    /// timer was still the one of what it did before: what was left of the dial's time ended a request on a new connection, what was left of the keep-alive's one on a connection that had idled, -ETIMEDOUT in the middle of its content.)
    /// </summary>
    /// <param name="reused">Over a connection that had carried a request before.</param>
    /// <param name="lent">The content lent rather than copied.</param>
    /// <param name="tls">Over TLS.</param>
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    public void GivesARequestTheTimeItNeedsToLeave(bool reused, bool lent, bool tls)
    {
        Platform.RequireLinuxX64();
        static void Serve(Socket socket, Stream stream)
        {
            socket.ReceiveBufferSize = 65536;                               // (a kernel that takes megabytes ahead would hide the wait from the client)
            byte[] piece = new byte[65536];
            while (TlsOrigin.ReadHead(stream) is { } head)
            {
                long left = RawUpstream.ContentLength(head);
                for (int taken = 0; left > 0;)
                {
                    int n = stream.Read(piece, 0, (int)Math.Min(piece.Length, left));
                    if (n == 0)
                    {
                        return;
                    }

                    left -= n;
                    taken += n;
                    if (taken >= 1 << 20)
                    {
                        taken = 0;
                        Pause.AtLeast(100);
                    }
                }

                TlsOrigin.Answer(stream, "all"u8.ToArray());
            }
        }

        using var pki = new TlsTestPki();
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var secure = new TlsOrigin(pki.Server, c => Serve(c.Socket, c.Stream));
        using var clear = new RawUpstream((socket, _) => Serve(socket, new NetworkStream(socket)));
        using var engine = new PostEngine(workers: 1);
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(tls ? secure.Port : clear.Port), Flags = tls ? UpstreamAbi.MemberTls : UpstreamAbi.MemberPlain };
        UpstreamMember* only = &member;                                     // (a lambda takes no local's address)
        // (the dial has its whole time where that is not what is asked: a TLS handshake takes long on a machine with much to do)
        nint up = Upstream([], o => o with { Members = only, MemberCount = 1, Tls = tls ? config.Pointer : null, ConnectTimeoutMs = reused ? 10_000u : 1000, KeepaliveMs = 1000 });
        try
        {
            if (reused)
            {
                Assert.Equal(0, engine.Post(up, "GET", "/first"));
                Assert.Equal((0, "all"), Told(engine.Wait(1)[0]));
            }

            byte[] body = GC.AllocateArray<byte>(24 << 20, pinned: true);
            Assert.Equal(0, lent ? engine.PostLent(up, "POST", "/slow", body) : engine.PostRaw(engine.Server, up, "POST", "/slow", body, (nuint)body.Length));
            Assert.Equal((0, "all"), Told(engine.Wait(1)[0]));
            GC.KeepAlive(body);
            Assert.Equal(1, tls ? secure.Connections : clear.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }

        static (int Error, string Body) Told(PostEngine.Done done) => (done.Error, done.Body);
    }

    /// <summary>
    /// An upstream that resets the connection while a large request is still leaving: a POST on a new connection
    /// fails with the write's error (part of it left, and a POST is never repeated); a PUT on a reused connection is
    /// sent again on another (RFC 9112 9.3.1: an idempotent request on a reused connection), and answered there.
    /// </summary>
    [Fact]
    public void FailsOrRepeatsARequestResetWhileLeaving()
    {
        Platform.RequireLinuxX64();
        int resets = 0;
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> rest))
            {
                string target = head.Split(' ')[1];
                if (target.StartsWith("/reset", StringComparison.Ordinal) && Interlocked.Increment(ref resets) is 1 or 2)
                {
                    socket.LingerState = new LingerOption(true, 0);         // an RST, the body still coming
                    return;
                }

                RawUpstream.Drain(socket, rest, RawUpstream.ContentLength(head));
                string text = target.StartsWith("/reset", StringComparison.Ordinal) ? "repeated" : "warm";
                socket.Send(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}"));
            }
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            byte[] body = new byte[16 * 1024 * 1024];
            Assert.Equal(0, engine.PostRaw(engine.Server, up, "POST", "/reset-post", body, (nuint)body.Length));
            int error = engine.Wait(1)[0].Error;
            Assert.True(error is Econnreset or Epipe, $"the POST's error: {error}");

            Assert.Equal(0, engine.Post(up, "GET", "/warm"));
            Assert.Equal("warm", engine.Wait(1)[0].Body);
            Assert.Equal(0, engine.PostRaw(engine.Server, up, "PUT", "/reset-put", body, (nuint)body.Length));
            PostEngine.Done put = engine.Wait(1)[0];
            Assert.Equal(0, put.Error);
            Assert.Equal("repeated", put.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>A pinned array of n octets that tells one place from another (octet i is i mod 251): a body to lend,
    /// which stays where it is until the test drops it.</summary>
    /// <param name="n">Its length.</param>
    /// <returns>The pinned array.</returns>
    private static byte[] LentPattern(int n)
    {
        byte[] body = GC.AllocateArray<byte>(n, pinned: true);
        for (int i = 0; i < n; i++)
        {
            body[i] = (byte)(i % 251);
        }

        return body;
    }

    /// <summary>
    /// (C1's write side) A lent body larger than the sockets' buffers (httpasm_upstream_post_borrowed), to an upstream
    /// that reads nothing for 300 ms: the head's block and the body leave in one sendmsg until the socket is full
    /// (EAGAIN), and the rest of the body from the lent memory as the upstream reads - the body's own octets, checked
    /// by their SHA-256 at the upstream.
    /// </summary>
    [Fact]
    public void WritesALentBodyLargerThanTheSocketsBuffers()
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            Pause.AtLeast(300);
            (string head, List<byte> rest) = RawUpstream.ReadHead(socket);
            string digest = RawUpstream.Digest(socket, rest, RawUpstream.ContentLength(head));
            socket.Send(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {digest.Length}\r\n\r\n{digest}"));
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            byte[] body = LentPattern(16 * 1024 * 1024);
            Assert.Equal(0, engine.PostLent(up, "POST", "/big", body));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal(0, done.Error);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(body)), done.Body);
            GC.KeepAlive(body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (C1's write side) FailsOrRepeatsARequestResetWhileLeaving with the bodies lent: the POST cut off while leaving
    /// fails with the write's error, and the PUT on a reused connection is sent again on another from the lent memory's
    /// start - its head and its whole body again, checked by the body's SHA-256 where it is answered.
    /// </summary>
    [Fact]
    public void FailsOrRepeatsALentRequestResetWhileLeaving()
    {
        Platform.RequireLinuxX64();
        int resets = 0;
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> rest))
            {
                string target = head.Split(' ')[1];
                if (target.StartsWith("/reset", StringComparison.Ordinal) && Interlocked.Increment(ref resets) is 1 or 2)
                {
                    socket.LingerState = new LingerOption(true, 0);         // an RST, the body still coming
                    return;
                }

                string digest = RawUpstream.Digest(socket, rest, RawUpstream.ContentLength(head));
                string text = target.StartsWith("/reset", StringComparison.Ordinal) ? "repeated " + digest : "warm";
                socket.Send(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}"));
            }
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            byte[] body = LentPattern(16 * 1024 * 1024);
            Assert.Equal(0, engine.PostLent(up, "POST", "/reset-post", body));
            int error = engine.Wait(1)[0].Error;
            Assert.True(error is Econnreset or Epipe, $"the POST's error: {error}");

            Assert.Equal(0, engine.Post(up, "GET", "/warm"));
            Assert.Equal("warm", engine.Wait(1)[0].Body);
            Assert.Equal(0, engine.PostLent(up, "PUT", "/reset-put", body));
            PostEngine.Done put = engine.Wait(1)[0];
            Assert.Equal(0, put.Error);
            Assert.Equal("repeated " + Convert.ToHexString(SHA256.HashData(body)), put.Body);
            GC.KeepAlive(body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (C1's write side) A lent post's head is serialized alone into a block of its own, which grows like any head's
    /// past its first 1 KiB guess (a 3,000-octet field here) with no room kept for the body; a lent post of no body
    /// (null, length 0) is framed as any POST without one (Content-Length: 0).
    /// </summary>
    [Fact]
    public void SerializesALentPostsHeadAlone()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Ok($"{(r.Header("X-Long") ?? "").Length} {r.Header("Content-Length")} {Encoding.Latin1.GetString(r.Body)}"));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            byte[] body = LentPattern(5);
            Assert.Equal(0, engine.PostLent(up, "POST", "/long", body, ("X-Long", new string('v', 3000))));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal(0, done.Error);
            Assert.Equal("3000 5 " + Encoding.Latin1.GetString(body), done.Body);

            Assert.Equal(0, engine.PostLent(up, "POST", "/empty", null));
            done = engine.Wait(1)[0];
            Assert.Equal(0, done.Error);
            Assert.Equal("0 0 ", done.Body);
            GC.KeepAlive(body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// The worker sleeps until its earliest timer, whichever kind comes first: here a response timeout (100 ms) before
    /// the tick of a request waiting for a resting member - the timeout fires first, the waiting request ends at its
    /// try window.
    /// </summary>
    [Fact]
    public void WakesForTheEarliestOfItsTimers()
    {
        Platform.RequireLinuxX64();
        using var quiet = new ScriptedUpstream(_ => UpstreamReply.Quiet);
        using var engine = new PostEngine(workers: 1);
        nint refusing = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { TryDurationMs = 600, FailDurationMs = 10_000 });
        nint silent = TestProxy.Upstream(quiet.Port, o => o with { ResponseTimeoutMs = 100 });
        try
        {
            Assert.Equal(0, engine.Post(refusing, "GET", "/waits"));
            Assert.Equal(0, engine.Post(silent, "GET", "/times-out"));
            PostEngine.Done[] done = engine.Wait(2);
            Assert.Equal(Etimedout, done[0].Error);                         // the response timeout, first
            Assert.Equal(DialError.Of(Econnrefused), done[1].Error);        // the waiting one, at its window's end
        }
        finally
        {
            Native.UpstreamDestroy(refusing);
            Native.UpstreamDestroy(silent);
        }
    }

    /// <summary>
    /// An upstream released while one of its requests still waits for a member: the worker's pool for it stays until the
    /// request ends (it fails at its try window, in done()), and goes then.
    /// </summary>
    [Fact]
    public void FinishesTheWaitingRequestsOfAnUpstreamNoOneHolds()
    {
        Platform.RequireLinuxX64();
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { TryDurationMs = 500, FailDurationMs = 10_000 });
        Assert.Equal(0, engine.Post(up, "GET", "/"));
        Native.UpstreamDestroy(up);                                         // no owner left: only the worker's pool
        Assert.Equal(DialError.Of(Econnrefused), engine.Wait(1)[0].Error);
    }

    /// <summary>
    /// A request still waiting for a member when the worker ends - nothing in flight holds the stop - ends with
    /// -ECANCELED in done(), and the stop does not wait for its try window.
    /// </summary>
    [Fact]
    public void CancelsTheRequestsStillWaitingWhenTheWorkerEnds()
    {
        Platform.RequireLinuxX64();
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { TryDurationMs = 30_000, FailDurationMs = 60_000 });
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/"));
            Pause.AtLeast(200);                                             // refused, resting, waiting
            long start = Environment.TickCount64;
            Native.ServerStop(engine.Server);
            Assert.True(Environment.TickCount64 - start < 3000, "the stop waited for the try window");
            Assert.Equal(Ecanceled, engine.Wait(1)[0].Error);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// httpasm_exchange_send refuses (-EINVAL) what it cannot send - a NULL exchange, upstream, request or done, a body
    /// pointer missing for its length - and touches nothing: the handler then forwards the same exchange, answered.
    /// </summary>
    [Fact]
    public void SendRefusesWhatItCannotSend()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("still forwarded"));
        using var forwarder = new Forwarder([upstream.Port]) { ProbeRefusals = true };
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("still forwarded", c.ReadResponse().Text);
        Assert.Equal([Einval, Einval, Einval, Einval, Einval], forwarder.Refusals);
    }

    /// <summary>
    /// A done() may send its exchange on again instead of answering: the exchange goes upstream once more (to another
    /// upstream here), and the next done() answers it with the second upstream's answer.
    /// </summary>
    [Fact]
    public void DoneSendsItsExchangeOnAgain()
    {
        Platform.RequireLinuxX64();
        using var first = new ScriptedUpstream(_ => UpstreamReply.Ok("first"));
        using var second = new ScriptedUpstream(_ => UpstreamReply.Ok("second"));
        nint secondUp = TestProxy.Upstream(second.Port);
        try
        {
            using var forwarder = new Forwarder([first.Port]) { Mode = ForwarderDone.SendAgain, SecondUpstream = secondUp };
            using var server = new TestServer(forwarder.Handle, workers: 1);
            using var c = new RawConnection(server.Port);

            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("second", c.ReadResponse().Text);
            Assert.Equal([0], forwarder.SendsAgain);
            Assert.Equal([0, 0], forwarder.Errors);
            Assert.Equal("/again", second.Requests.Single().Target);
        }
        finally
        {
            Native.UpstreamDestroy(secondUp);
        }
    }

    /// <summary>
    /// A done() that neither answers nor sends on leaves its exchange deferred: the client waits, and the answer may come
    /// later from any thread - here the test's own.
    /// </summary>
    [Fact]
    public void DoneMayLeaveItsExchangeForLater()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("unused"));
        using var forwarder = new Forwarder([upstream.Port]) { Mode = ForwarderDone.LeaveDeferred };
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.True(SpinWait.SpinUntil(() => forwarder.LeftExchange != 0, 10_000));
        byte[] text = Encoding.Latin1.GetBytes("answered later");
        fixed (byte* t = text)
        {
            Assert.Equal(0, Native.ExchangeRespond(forwarder.LeftExchange, 201, null, 0, t, (nuint)text.Length));
        }

        RawResponse response = c.ReadResponse();
        Assert.Equal(201, response.Status);
        Assert.Equal("answered later", response.Text);
    }

    /// <summary>
    /// A 304 relayed from the upstream: the answer sends no body (RFC 9110 15.4.5), whatever octets the relay offers -
    /// httpasm_exchange_respond decides so for 304 as it does for 204, 1xx and a HEAD's answer.
    /// </summary>
    [Fact]
    public void RelaysANotModifiedWithoutABody()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Raw("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\nIf-None-Match: \"v1\"\r\n\r\n");
        RawResponse response = c.ReadResponse(head: true);
        Assert.Equal(304, response.Status);
        Assert.Equal("\"v1\"", response.Field("ETag"));
        c.Send("GET / HTTP/1.1\r\nHost: t\r\nIf-None-Match: \"v1\"\r\n\r\n");     // the connection is still in step
        Assert.Equal(304, c.ReadResponse(head: true).Status);
    }

    /// <summary>An upstream with these members (address in network byte order, port) and settings.</summary>
    /// <param name="members">The members, in order.</param>
    /// <param name="change">Returns the options with settings changed (null: every default).</param>
    /// <returns>The upstream (the caller destroys it).</returns>
    /// <exception cref="InvalidOperationException">httpasm_upstream_create refused.</exception>
    private static nint Upstream((uint Address, int Port)[] members, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        UpstreamMember* records = stackalloc UpstreamMember[members.Length];
        for (int i = 0; i < members.Length; i++)
        {
            // (2026-12-18) the member's httpasm_address, from the tests' network-order IPv4 uints
            records[i] = new UpstreamMember { Address = HttpAsmAddress.FromIpv4(members[i].Address, members[i].Port) };
        }

        var options = new UpstreamOptions { Members = records, MemberCount = (uint)members.Length };
        if (change is not null)
        {
            options = change(options);
        }

        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }
}

/// <summary>
/// An upstream on 127.0.0.1 whose every connection a test serves by hand, for what <see cref="ScriptedUpstream"/>
/// cannot do: read nothing for a while (so a large request fills the sockets' buffers), or reset a connection while a
/// request is still arriving. Each connection runs the test's code on a thread of its own and is closed when it
/// returns (a reset when it set a zero linger).
/// </summary>
internal sealed class RawUpstream : IDisposable
{
    /// <summary>The listener: on 127.0.0.1, or (2026-12-18) the address the constructor was given.</summary>
    private readonly TcpListener listener;

    /// <summary>Every accepted socket, closed by Dispose.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>The test's code for one connection: the socket, and its number (1 for the first).</summary>
    private readonly Action<Socket, int> serve;

    /// <summary>Connections accepted so far.</summary>
    private int connections;

    /// <summary>Starts listening and accepting.</summary>
    /// <param name="serve">Serves one connection (on its own thread); a socket error or a disposed socket ends it quietly.</param>
    /// <param name="at">(2026-12-18, one address type everywhere) Where to listen: 127.0.0.1 by default, or ::1 for the
    /// clients' IPv6 tests.</param>
    public RawUpstream(Action<Socket, int> serve, IPAddress? at = null)
    {
        this.serve = serve;
        listener = new TcpListener(at ?? IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task.Factory.StartNew(Accept, TaskCreationOptions.LongRunning);
    }

    /// <summary>The port it listens on.</summary>
    public int Port { get; }

    /// <summary>How many connections it accepted.</summary>
    public int Connections => Volatile.Read(ref connections);

    /// <summary>Reads one request's head (through its CRLF CRLF).</summary>
    /// <param name="socket">The connection.</param>
    /// <returns>The head (without the blank line) and the octets read past it.</returns>
    /// <exception cref="IOException">The connection ended first.</exception>
    public static (string Head, List<byte> Remainder) ReadHead(Socket socket) =>
        TryReadHead(socket, out string head, out List<byte> rest) ? (head, rest) : throw new IOException("the connection ended before a head");

    /// <summary>Reads one request's head, or learns that the connection ended first.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="head">The head (without the blank line).</param>
    /// <param name="rest">The octets read past it.</param>
    /// <returns>False when the connection ended before a whole head.</returns>
    public static bool TryReadHead(Socket socket, out string head, out List<byte> rest)
    {
        var input = new List<byte>();
        byte[] buffer = new byte[65536];
        while (true)
        {
            for (int i = 0; i + 3 < input.Count; i++)
            {
                if (input[i] == '\r' && input[i + 1] == '\n' && input[i + 2] == '\r' && input[i + 3] == '\n')
                {
                    head = Encoding.Latin1.GetString(input.GetRange(0, i).ToArray());
                    rest = input.GetRange(i + 4, input.Count - i - 4);
                    return true;
                }
            }

            int n = socket.Receive(buffer);
            if (n == 0)
            {
                head = "";
                rest = [];
                return false;
            }

            input.AddRange(buffer.AsSpan(0, n).ToArray());
        }
    }

    /// <summary>A head's Content-Length, or 0 without one.</summary>
    /// <param name="head">The head.</param>
    /// <returns>The length.</returns>
    public static long ContentLength(string head)
    {
        foreach (string line in head.Split("\r\n").Skip(1))
        {
            int colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon > 0 && string.Equals(line[..colon].Trim(), "Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                return long.Parse(line[(colon + 1)..].Trim(), CultureInfo.InvariantCulture);
            }
        }

        return 0;
    }

    /// <summary>(C1's write side) Reads a body and gives its SHA-256 (hex): the octets already read count first - so a
    /// lent body is checked octet for octet without holding it.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="rest">The octets read past the head.</param>
    /// <param name="length">The body's length.</param>
    /// <returns>Its SHA-256, upper-case hex.</returns>
    /// <exception cref="IOException">The connection ended first.</exception>
    public static string Digest(Socket socket, List<byte> rest, long length)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(rest.ToArray());
        long left = length - rest.Count;
        byte[] buffer = new byte[1 << 20];
        while (left > 0)
        {
            int n = socket.Receive(buffer, (int)Math.Min(buffer.Length, left), SocketFlags.None);
            if (n == 0)
            {
                throw new IOException("the connection ended inside the body");
            }

            hash.AppendData(buffer, 0, n);
            left -= n;
        }

        return Convert.ToHexString(hash.GetHashAndReset());
    }

    /// <summary>Reads and drops a body: the octets already read count first.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="rest">The octets read past the head.</param>
    /// <param name="length">The body's length.</param>
    /// <exception cref="IOException">The connection ended first.</exception>
    public static void Drain(Socket socket, List<byte> rest, long length)
    {
        long left = length - rest.Count;
        byte[] buffer = new byte[1 << 20];
        while (left > 0)
        {
            int n = socket.Receive(buffer, (int)Math.Min(buffer.Length, left), SocketFlags.None);
            if (n == 0)
            {
                throw new IOException("the connection ended inside the body");
            }

            left -= n;
        }
    }

    /// <summary>Waits until the other side closes (or the upstream is disposed).</summary>
    /// <param name="socket">The connection.</param>
    public static void WaitForClose(Socket socket)
    {
        byte[] buffer = new byte[4096];
        while (socket.Receive(buffer) > 0)
        {
        }
    }

    /// <summary>Stops listening and closes every connection.</summary>
    public void Dispose()
    {
        listener.Stop();
        foreach (Socket socket in sockets)
        {
            socket.Dispose();
        }
    }

    /// <summary>Accepts until disposed, serving each connection on its own thread.</summary>
    private void Accept()
    {
        while (true)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            // (2026-12-16) a Stop between AcceptSocket's check that the listener is active and its read of the socket,
            // which the Stop has nulled: an NRE, as HttpsHarness's EngineTlsServer met once
            catch (Exception e) when (e is InvalidOperationException or SocketException or ObjectDisposedException or NullReferenceException)
            {
                return;                                                 // stopped
            }

            int index = Interlocked.Increment(ref connections);
            sockets.Add(socket);
            Task.Factory.StartNew(() =>
            {
                try
                {
                    serve(socket, index);
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException)
                {
                    // The client closed, or the test ended: nothing more to serve.
                }
                finally
                {
                    socket.Dispose();
                }
            }, TaskCreationOptions.LongRunning);
        }
    }
}
