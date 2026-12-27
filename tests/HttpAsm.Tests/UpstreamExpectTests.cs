using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-18, "The rest of C2": Expect: 100-continue - "the head first, the body
/// after the server's 100 or a timeout, as .NET's handler") A post whose request carries HTTPASM_REQUEST_EXPECT_CONTINUE
/// and content sends its head alone, with Expect: 100-continue, and its body only once the server's 100 (Continue) came
/// or the upstream's expect_timeout_ms passed; a final answer that comes first is the request's answer - its body never
/// sent, its connection closed after it. Every way a post hands over its body (copied, borrowed, streamed, lent, an
/// upload of known and of unknown length), the window's end and its default, the interim answers that are not the
/// server's word, a 100 split across reads or come too late, a 100 and a final answer together, a connection that ends
/// while the body is held (the request failed, or repeated where it may be), an upload's pieces held then refused, TLS,
/// and requests without content (no expectation): each against a raw origin that watches what came when.
/// </summary>
public sealed unsafe class UpstreamExpectTests
{
    /// <summary>-ECANCELED: a piece of an upload whose body a final answer refused.</summary>
    private const int Ecanceled = -125;

    /// <summary>-ECONNRESET: the connection ended before the answer.</summary>
    private const int Econnreset = -104;

    /// <summary>How a test's request hands its body to the library.</summary>
    public enum Mode
    {
        /// <summary>httpasm_upstream_post: the body copied.</summary>
        Copied,

        /// <summary>httpasm_upstream_post_borrowed: the body lent until done().</summary>
        Borrowed,

        /// <summary>httpasm_upstream_post_streamed: the body copied, the answer pulled.</summary>
        Streamed,

        /// <summary>httpasm_upstream_post_streamed with HTTPASM_UPSTREAM_STREAM_LENT.</summary>
        Lent,

        /// <summary>httpasm_upstream_post_upload of a known length: the body in three pieces.</summary>
        Upload,

        /// <summary>httpasm_upstream_post_upload of an unknown length: chunked, in three pieces.</summary>
        Chunked,
    }

    /// <summary>
    /// Every post holds its body for the server's word: the origin gets the head, with Expect: 100-continue, and then
    /// nothing for 300 ms - the window is 30 s, so only the 100 can release the body - and the body, octet for octet,
    /// only after it sends the 100. An upload hears on_sent's pieceless call first (the body may come), then each of its
    /// pieces - sent at once after the post, and held until then - back in order.
    /// </summary>
    /// <param name="mode">How the body is handed over.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Borrowed)]
    [InlineData(Mode.Streamed)]
    [InlineData(Mode.Lent)]
    [InlineData(Mode.Upload)]
    [InlineData(Mode.Chunked)]
    [Requirement("RFC9110-10.1.1-11.2")]
    public void SendsTheBodyOnlyAfterTheServersContinue(Mode mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(300_000);
        int early = -1;
        using var origin = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            Volatile.Write(ref early, rest.Count + Quiet(socket, 300));
            socket.Send("HTTP/1.1 100 Continue\r\n\r\n"u8);
            AnswerBody(socket, head, rest);
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = Post(engine, up, mode, body);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(200, call.Status);
            Assert.Equal($"100-continue|{Digest(body)}", AnswerOf(call));
            Assert.Equal(0, Volatile.Read(ref early));
            if (mode is Mode.Upload or Mode.Chunked)
            {
                Assert.Equal([(-1, 0), (0, 0), (1, 0), (2, 0)], call.SentPieces);
            }
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A server that never sends a 100 gets the body anyway once the window passed - 250 ms set, and 1 s by default
    /// (expect_timeout_ms 0, .NET's Expect100ContinueTimeout) - not sooner: measured from the post to the body's first
    /// octet, for an origin on a busy machine sees the head late. An upload hears on_sent's pieceless call at the
    /// window's end.
    /// </summary>
    /// <param name="mode">How the body is handed over.</param>
    /// <param name="windowMs">The upstream's expect_timeout_ms (0: its default).</param>
    [Theory]
    [InlineData(Mode.Copied, 250)]
    [InlineData(Mode.Upload, 250)]
    [InlineData(Mode.Copied, 0)]
    [Requirement("RFC9110-10.1.1-11.3#1", "RFC9110-10.1.1-11.3#2")]
    public void SendsTheBodyWhenTheWindowPasses(Mode mode, uint windowMs)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(50_000);
        long came = -1;
        var clock = Stopwatch.StartNew();
        using var origin = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            if (rest.Count == 0)
            {
                byte[] first = new byte[65536];
                int n = socket.Receive(first);
                rest.AddRange(first.AsSpan(0, n).ToArray());
            }

            Volatile.Write(ref came, clock.ElapsedMilliseconds);
            AnswerBody(socket, head, rest);
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = windowMs });
        try
        {
            long posted = clock.ElapsedMilliseconds;
            StreamCall call = Post(engine, up, mode, body);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal($"100-continue|{Digest(body)}", AnswerOf(call));
            long window = windowMs == 0 ? 1000 : windowMs;
            long after = Volatile.Read(ref came) - posted;
            Assert.True(after >= window - 50 && after < window + 10_000, $"the body came {after} ms after the post, the window {window} ms");
            if (mode == Mode.Upload)
            {
                Assert.Equal((-1, 0), call.SentPieces[0]);
            }
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A final answer that comes before the server's 100 is the request's answer: a 413 whole with its head, or its head
    /// first and its body 100 ms later. The body is never sent - the origin reads nothing more until the connection
    /// closes, which it does after the answer (the server may still wait for that body). An upload hears no pieceless
    /// on_sent: its two pieces held go back with -ECANCELED, and a piece sent while the answer's body is still on its
    /// way goes back with -ECANCELED too. (The origin answers once the test's pieces are lent: a send after the upload's
    /// final status - a whole answer is one - is the caller's mistake, its record freed by then.)
    /// </summary>
    /// <param name="mode">How the body is handed over.</param>
    /// <param name="bodyLater">The answer's body comes after its head (a streamed answer for the pulled posts).</param>
    [Theory]
    [InlineData(Mode.Copied, false)]
    [InlineData(Mode.Copied, true)]
    [InlineData(Mode.Borrowed, false)]
    [InlineData(Mode.Lent, true)]
    [InlineData(Mode.Upload, false)]
    [InlineData(Mode.Upload, true)]
    public void RefusesTheBodyWhenAFinalAnswerComesFirst(Mode mode, bool bodyLater)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(100_000);
        int after = -1;
        var closed = new ManualResetEventSlim();
        var go = new ManualResetEventSlim();
        var lent = new ManualResetEventSlim();
        using var origin = new RawUpstream((socket, _) =>
        {
            var (_, rest) = RawUpstream.ReadHead(socket);
            lent.Wait(20_000);                                              // (the test's pieces are lent first)
            socket.Send(Encoding.ASCII.GetBytes("HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\n\r\n" + (bodyLater ? "" : "nope")));
            if (bodyLater)
            {
                if (mode == Mode.Upload)
                {
                    go.Wait(20_000);                                        // (the test's late piece goes first)
                }
                else
                {
                    Pause.AtLeast(100);                                     // (a whole answer's done() waits for it)
                }

                socket.Send("nope"u8);
            }

            Volatile.Write(ref after, rest.Count + ReadUntilClose(socket));
            closed.Set();
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = Post(engine, up, mode, body, sendPieces: 2);
            lent.Set();
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(413, call.Status);
            if (bodyLater && mode == Mode.Upload)
            {
                // The answer's body is still on its way: the upload is not final, so a piece may still be sent - and
                // goes back at once, its body refused.
                Assert.Equal(0, call.Send(body.AsSpan(0, 10)));
                call.WaitSent(3);
            }

            go.Set();
            Assert.Equal("nope", AnswerOf(call));
            Assert.True(closed.Wait(20_000, TestContext.Current.CancellationToken), "the connection stayed open after a refused body");
            Assert.Equal(0, Volatile.Read(ref after));
            if (mode == Mode.Upload)
            {
                Assert.False(call.Continued);
                List<(int Piece, int Status)> sent = call.SentPieces;
                Assert.Equal(bodyLater ? 3 : 2, sent.Count);
                Assert.All(sent, p => Assert.Equal(Ecanceled, p.Status));
            }
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// Only a 100 is the server's word: a 102 (Processing) before it leaves the body held (nothing comes for 200 ms),
    /// and so does a 100 whose first octets came alone ("HTTP/1.1 10", 200 ms before the rest) - the read goes on until
    /// it is whole, and then the body goes.
    /// </summary>
    [Fact]
    public void WaitsThroughInterimAnswersThatAreNotTheWord()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        int early = -1;
        using var origin = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 102 Processing\r\n\r\n"u8);
            int first = Quiet(socket, 200);
            socket.Send("HTTP/1.1 10"u8);
            int second = Quiet(socket, 200);
            Volatile.Write(ref early, rest.Count + first + second);
            socket.Send("0 Continue\r\n\r\n"u8);
            AnswerBody(socket, head, rest);
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = Post(engine, up, Mode.Copied, body);
            call.WaitHead();
            Assert.Equal(200, call.Status);
            Assert.Equal($"100-continue|{Digest(body)}", AnswerOf(call));
            Assert.Equal(0, Volatile.Read(ref early));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A 100 that comes after the window already sent the body - here with the final answer, after the whole body was
    /// read - is only dropped: the answer is the 200 behind it.
    /// </summary>
    [Fact]
    public void DropsA100ThatComesAfterTheWindow()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        using var origin = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            string digest = RawUpstream.Digest(socket, rest, RawUpstream.ContentLength(head));
            string text = $"late|{digest}";
            socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}"));
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = 100 });
        try
        {
            StreamCall call = Post(engine, up, Mode.Copied, body);
            call.WaitHead();
            Assert.Equal(200, call.Status);
            Assert.Equal($"late|{Digest(body)}", call.WholeBody);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A 100 and a final answer in one read - a server that says continue and then refuses at once - is a final answer
    /// first: the 417 is the request's answer, the body is never sent, and the connection closes after it.
    /// </summary>
    [Fact]
    public void TakesA100AndAFinalAnswerTogetherAsTheAnswer()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        int after = -1;
        var closed = new ManualResetEventSlim();
        using var origin = new RawUpstream((socket, _) =>
        {
            var (_, rest) = RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n"u8);
            Volatile.Write(ref after, rest.Count + ReadUntilClose(socket));
            closed.Set();
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = Post(engine, up, Mode.Copied, body);
            call.WaitHead();
            Assert.Equal(417, call.Status);
            Assert.True(closed.Wait(20_000, TestContext.Current.CancellationToken), "the connection stayed open after a refused body");
            Assert.Equal(0, Volatile.Read(ref after));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A connection that ends while the body is held: a POST fails (-ECONNRESET) and is not repeated; a PUT on a reused
    /// connection - idempotent, nothing of an answer come - is repeated on a new one, which holds its body again for the
    /// 100 and answers; a PUT whose answer had begun ("HTTP/1.1 1") fails, not repeated. The origin counts the
    /// connections.
    /// </summary>
    /// <param name="method">The held request's method.</param>
    /// <param name="partial">The origin sends part of an interim answer before it closes.</param>
    /// <param name="repeated">Whether the request goes again on a second connection.</param>
    [Theory]
    [InlineData("POST", false, false)]
    [InlineData("PUT", false, true)]
    [InlineData("PUT", true, false)]
    public void EndsOrRepeatsARequestWhoseConnectionEndsWhileHeld(string method, bool partial, bool repeated)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        using var origin = new RawUpstream((socket, number) =>
        {
            if (number == 1)
            {
                // The first connection: a GET answered and kept alive, then the held request's head - and the end.
                var (_, firstRest) = RawUpstream.ReadHead(socket);
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
                var (_, _) = TryHead(socket, firstRest);
                if (partial)
                {
                    socket.Send("HTTP/1.1 1"u8);
                }

                socket.Shutdown(SocketShutdown.Both);
                return;
            }

            var (head, rest) = RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 100 Continue\r\n\r\n"u8);
            AnswerBody(socket, head, rest);
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall get = engine.PostWhole(up, "/");
            get.WaitHead();
            Assert.Equal("ok", get.WholeBody);
            StreamCall call = Post(engine, up, Mode.Copied, body, method: method);
            call.WaitHead();
            if (repeated)
            {
                Assert.Equal(0, call.HeadError);
                Assert.Equal($"100-continue|{Digest(body)}", AnswerOf(call));
                Assert.Equal(2, origin.Connections);
            }
            else
            {
                Assert.Equal(Econnreset, call.HeadError);
                Assert.Equal(1, origin.Connections);
            }
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// Over TLS the head is sealed alone, its body held: the origin's read for the body's first octet is still waiting
    /// 300 ms after the head, and completes only after its 100 - then the body, octet for octet, for a copied post and
    /// for an upload.
    /// </summary>
    /// <param name="mode">How the body is handed over.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Upload)]
    public void HoldsTheBodyOverTls(Mode mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(100_000);
        bool early = true;
        using var pki = new TlsTestPki();
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            // The origin's thread stops quietly where the client went wrong: the test's own assertions then fail.
            if (TlsOrigin.ReadHead(c.Stream) is not { } head)
            {
                return;
            }

            byte[] first = new byte[1];
            int got = 0;
            var arrived = new ManualResetEventSlim();
            var reader = new Thread(() =>
            {
                got = c.Stream.Read(first, 0, 1);
                arrived.Set();
            }) { IsBackground = true };
            reader.Start();
            Volatile.Write(ref early, arrived.Wait(300));
            c.Stream.Write("HTTP/1.1 100 Continue\r\n\r\n"u8);
            c.Stream.Flush();
            if (!arrived.Wait(20_000) || got != 1)
            {
                return;
            }

            byte[] rest = new byte[RawUpstream.ContentLength(head) - 1];
            c.Stream.ReadExactly(rest);
            TlsOrigin.Answer(c.Stream, Encoding.ASCII.GetBytes($"{Header(head, "Expect")}|{Digest([.. first, .. rest])}"));
            TlsOrigin.ReadHead(c.Stream);
        }, alpn: [SslApplicationProtocol.Http11]);
        using var engine = new StreamEngine(workers: 1);
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port), Flags = UpstreamAbi.MemberTls };
        var settings = new UpstreamOptions { Members = &member, MemberCount = 1, Tls = config.Pointer, ExpectTimeoutMs = 30_000 };
        int error = 0;
        nint up = Native.UpstreamCreate(&settings, &error);
        Assert.NotEqual(0, up);
        try
        {
            StreamCall call = Post(engine, up, mode, body);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal($"100-continue|{Digest(body)}", AnswerOf(call));
            Assert.False(Volatile.Read(ref early), "a body octet came before the 100");
            Assert.Empty(origin.Failures);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// No expectation without content (RFC 9110 10.1.1: a client must not send one): a GET with the flag, a POST of no
    /// octets (Content-Length: 0) and an upload of length 0 go without Expect - and without a wait: the window is 30 s,
    /// and each is answered at once.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-10.1.1-11.1")]
    public void SendsNoExpectationWithoutContent()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, _) =>
        {
            byte[] input = [];
            while (TryHead(socket, [.. input]) is { Head: { } head } read)
            {
                input = [.. read.Remainder];
                string text = $"{Header(head, "Expect")}|{Header(head, "Content-Length")}";
                socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}"));
            }
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            var clock = Stopwatch.StartNew();
            StreamCall get = engine.Post(up, "/get", pull: true, expect: true);
            get.WaitHead();
            Assert.Equal("|", AnswerOf(get));
            StreamCall empty = engine.PostBody(up, "POST", "/empty", [], borrowed: false, Abi.RequestExpectContinue);
            empty.WaitHead();
            Assert.Equal("|0", empty.WholeBody);
            StreamCall upload = engine.PostUpload(up, "/upload", 0, expect: true);
            Assert.Equal(0, upload.Send([], last: true));
            upload.WaitHead();
            Assert.Equal("|0", upload.WholeBody);
            Assert.Equal([(0, 0)], upload.SentPieces);
            Assert.True(clock.ElapsedMilliseconds < 10_000, "a request without content waited for a word");
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>A body of n octets: octet i is i mod 251.</summary>
    /// <param name="n">Its length.</param>
    /// <returns>The octets.</returns>
    private static byte[] Pattern(int n)
    {
        byte[] body = new byte[n];
        for (int i = 0; i < n; i++)
        {
            body[i] = (byte)(i % 251);
        }

        return body;
    }

    /// <summary>A body's SHA-256, upper-case hex (as <see cref="RawUpstream.Digest"/> gives it).</summary>
    /// <param name="body">The body.</param>
    /// <returns>The hex digest.</returns>
    private static string Digest(byte[] body) => Convert.ToHexString(SHA256.HashData(body));

    /// <summary>Posts a POST (or another method) expecting 100 (Continue), its body handed over as the mode says; an
    /// upload's pieces - three, or the given number - are sent at once after the post (held until the server's word).</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="mode">How the body is handed over.</param>
    /// <param name="body">The body.</param>
    /// <param name="method">The method.</param>
    /// <param name="sendPieces">An upload's pieces sent: 3 (the body whole, the last one last), or 2 (two thirds of it,
    /// neither last: the rest never needed, for a refusal).</param>
    /// <returns>The call.</returns>
    private static StreamCall Post(StreamEngine engine, nint upstream, Mode mode, byte[] body, string method = "POST", int sendPieces = 3)
    {
        switch (mode)
        {
            case Mode.Copied:
            case Mode.Borrowed:
                return engine.PostBody(upstream, method, "/up", body, mode == Mode.Borrowed, Abi.RequestExpectContinue);
            case Mode.Streamed:
                return engine.Post(upstream, "/up", pull: true, body: body, expect: true, method: method);
            case Mode.Lent:
                // A lent body stays put until head(): an array of the pinned object heap never moves - and the call holds
                // it, or the collector frees it while the worker still reads it (a run on 2026-12-18 sent a changed body).
                byte[] pinned = GC.AllocateUninitializedArray<byte>(body.Length, pinned: true);
                body.CopyTo(pinned, 0);
                StreamCall lent = engine.Post(upstream, "/up", pull: true, body: pinned, lent: true, expect: true, method: method);
                lent.Keep(pinned);
                return lent;
            default:
                StreamCall call = engine.PostUpload(upstream, "/up", mode == Mode.Upload ? body.Length : null, method: method, expect: true);
                int third = body.Length / 3;
                Assert.Equal(0, call.Send(body.AsSpan(0, third)));
                Assert.Equal(0, call.Send(body.AsSpan(third, third)));
                if (sendPieces == 3)
                {
                    Assert.Equal(0, call.Send(body.AsSpan(2 * third), last: true));
                }

                return call;
        }
    }

    /// <summary>The octets that arrive within a while (0 when the client sends nothing); stops early at the end of the
    /// stream.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="ms">How long to watch.</param>
    /// <returns>The octets read.</returns>
    private static int Quiet(Socket socket, int ms)
    {
        int count = 0;
        byte[] buffer = new byte[65536];
        var clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < ms)
        {
            int left = (int)(ms - clock.ElapsedMilliseconds);
            if (left <= 0 || !socket.Poll(left * 1000, SelectMode.SelectRead))
            {
                break;
            }

            int n = socket.Receive(buffer);
            if (n == 0)
            {
                break;
            }

            count += n;
        }

        return count;
    }

    /// <summary>Reads until the client closes, counting the octets.</summary>
    /// <param name="socket">The connection.</param>
    /// <returns>The octets that came before the end.</returns>
    private static int ReadUntilClose(Socket socket)
    {
        int count = 0;
        byte[] buffer = new byte[65536];
        try
        {
            int n;
            while ((n = socket.Receive(buffer)) > 0)
            {
                count += n;
            }
        }
        catch (SocketException)
        {
            // A reset is a close too.
        }

        return count;
    }

    /// <summary>Reads a request's body - its Content-Length's octets, or chunked - and answers 200 with
    /// "Expect's value|the body's SHA-256".</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="head">The request's head.</param>
    /// <param name="rest">The octets read past the head.</param>
    /// <exception cref="IOException">The connection ended inside the body.</exception>
    private static void AnswerBody(Socket socket, string head, List<byte> rest)
    {
        string digest;
        if (Header(head, "Transfer-Encoding") == "chunked")
        {
            byte[] chunked = StreamOrigin.ReadChunked(socket, rest, new byte[65536], []) ?? throw new IOException("the connection ended inside the body");
            digest = Digest(chunked);
        }
        else
        {
            digest = RawUpstream.Digest(socket, rest, RawUpstream.ContentLength(head));
        }

        string text = $"{Header(head, "Expect")}|{digest}";
        socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {text.Length}\r\n\r\n{text}"));
    }

    /// <summary>A head field's value (the first of that name), or null.</summary>
    /// <param name="head">The head.</param>
    /// <param name="name">The field's name.</param>
    /// <returns>Its value, trimmed, or null.</returns>
    private static string? Header(string head, string name)
    {
        foreach (string line in head.Split("\r\n").Skip(1))
        {
            int colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon > 0 && string.Equals(line[..colon].Trim(), name, StringComparison.OrdinalIgnoreCase))
            {
                return line[(colon + 1)..].Trim();
            }
        }

        return null;
    }

    /// <summary>Reads the next request's head, the octets already read counted first; (null, []) when the client closed
    /// first.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="input">The octets already read past the last head.</param>
    /// <returns>The head (without its blank line) and the octets read past it.</returns>
    private static (string? Head, List<byte> Remainder) TryHead(Socket socket, List<byte> input)
    {
        byte[] buffer = new byte[65536];
        while (true)
        {
            for (int i = 0; i + 3 < input.Count; i++)
            {
                if (input[i] == '\r' && input[i + 1] == '\n' && input[i + 2] == '\r' && input[i + 3] == '\n')
                {
                    return (Encoding.Latin1.GetString(input.GetRange(0, i).ToArray()), input.GetRange(i + 4, input.Count - i - 4));
                }
            }

            int n;
            try
            {
                n = socket.Receive(buffer);
            }
            catch (SocketException)
            {
                n = 0;
            }

            if (n == 0)
            {
                return (null, []);
            }

            input.AddRange(buffer.AsSpan(0, n).ToArray());
        }
    }

    /// <summary>An answer's body as text, however it came: whole with its head (head()'s, or done()'s), or - a pulled
    /// answer whose body came after its head, as over TLS in a record of its own - read to its end.</summary>
    /// <param name="call">The call, its head come.</param>
    /// <returns>The body.</returns>
    private static string? AnswerOf(StreamCall call) =>
        call.Stream != 0 ? Encoding.ASCII.GetString(ReadAll(call)) : call.WholeBody;

    /// <summary>A pulled answer's body read to its end (reads of 64 KiB).</summary>
    /// <param name="call">The call, its head come with a stream.</param>
    /// <returns>The body.</returns>
    private static byte[] ReadAll(StreamCall call)
    {
        Assert.Equal(1, call.ReadToEnd(65536));
        return call.Body;
    }
}
