using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M5's client, phase C2 (the owner's pick of 2026-12-18, "The rest of C2": streamed uploads): a post whose request body
/// follows it in pieces (httpasm_upstream_post_upload, httpasm_upstream_send), each piece the caller's memory lent until
/// on_sent gives it back - framed by the body's length or chunked, written in the order sent as the pieces come, the
/// connection waiting for nothing between them. The origins decode chunked bodies (<see cref="StreamOrigin"/>,
/// <see cref="TlsOrigin"/>) and can hold a body's reading at the test's word, so a socket fills exactly when a test means
/// it to; a worker held in another stream's on_body lets several posts land on its stack together. Every test runs on
/// both backends (tests/run-linux.sh).
/// </summary>
public sealed unsafe class UpstreamUploadTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-ECANCELED: a cancel's, or a stop's; a piece that reached an upload already ended.</summary>
    private const int Ecanceled = -125;

    /// <summary>-EMSGSIZE: a body longer or shorter than its declared length.</summary>
    private const int Emsgsize = -90;

    /// <summary>
    /// A body of known length in three pieces: the head says Content-Length (and nothing of chunked), the origin gets
    /// every octet in order, each piece comes back with status 0 in the order sent - on the worker, never the sender's
    /// thread - and the answer comes whole once the last piece left.
    /// </summary>
    [Fact]
    public void SendsABodyOfKnownLengthInPieces()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(60 * 1024, 30);
        using var origin = new StreamOrigin(AnswerTheLength);
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.PostUpload(up, "/up", data.Length);
            Assert.Equal(0, call.Send(data.AsSpan(0, 10_000)));
            Assert.Equal(0, call.Send(data.AsSpan(10_000, 20_000)));
            Assert.Equal(0, call.Send(data.AsSpan(30_000), last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(200, call.Status);
            Assert.Equal(Text(data.Length), call.WholeBody);
            Assert.Equal([(0, 0), (1, 0), (2, 0)], call.SentPieces);
            UpstreamRequest request = Assert.Single(origin.Requests);
            Assert.Equal("POST", request.Method);
            Assert.Equal(Text(data.Length), request.Header("Content-Length"));
            Assert.Null(request.Header("Transfer-Encoding"));
            Assert.Equal(data, request.Body);
            Assert.DoesNotContain(Environment.CurrentManagedThreadId, call.Threads);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A body of unknown length goes chunked: one chunk for each piece with octets, none for an empty piece (a chunk of 0
    /// would end the body), and the last chunk after the last piece - which has octets of its own, or none.
    /// </summary>
    /// <param name="lastHasOctets">The last piece carries the body's last octets, or is empty after them.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SendsAChunkedBodyInPieces(bool lastHasOctets)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(9000, 31);
        using var origin = new StreamOrigin(AnswerTheLength);
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.PostUpload(up, "/up", null);
            Assert.Equal(0, call.Send(data.AsSpan(0, 1000)));
            Assert.Equal(0, call.Send([]));
            Assert.Equal(0, call.Send(data.AsSpan(1000, 5000)));
            if (lastHasOctets)
            {
                Assert.Equal(0, call.Send(data.AsSpan(6000), last: true));
            }
            else
            {
                Assert.Equal(0, call.Send(data.AsSpan(6000)));
                Assert.Equal(0, call.Send([], last: true));
            }

            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(Text(data.Length), call.WholeBody);
            Assert.All(call.SentPieces, p => Assert.Equal(0, p.Status));
            Assert.Equal(lastHasOctets ? 4 : 5, call.SentPieces.Count);
            UpstreamRequest request = Assert.Single(origin.Requests);
            Assert.Equal("chunked", request.Header("Transfer-Encoding"));
            Assert.Null(request.Header("Content-Length"));
            Assert.Equal(data, request.Body);
            Assert.Equal([1000, 5000, 3000], Assert.Single(origin.ChunkSizes));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// Between pieces the connection waits for nothing, with no timer: an upload starved for three response timeouts'
    /// length goes on when its next piece comes, on the same connection, and its answer is read in its window as ever.
    /// </summary>
    [Fact]
    public void WaitsForItsNextPieceWithNoTimer()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(1500, 32);
        using var origin = new StreamOrigin(AnswerTheLength);
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ResponseTimeoutMs = 300 });
        try
        {
            var call = engine.PostUpload(up, "/up", null);
            Assert.Equal(0, call.Send(data.AsSpan(0, 1000)));
            call.WaitSent(1);                                               // written: the upload starves next
            Pause.AtLeast(1000);
            Assert.Equal(-1, call.Status);                                  // no head(): nothing timed it out
            Assert.Equal(0, call.Send(data.AsSpan(1000), last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(Text(data.Length), call.WholeBody);
            Assert.Equal(data, Assert.Single(origin.Requests).Body);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A socket that fills - the origin reads nothing of the body until the test says - leaves the pieces lent until their
    /// octets left (the last ones do not come back early), and the upload goes on as the origin reads: every octet in
    /// order, of a known length or chunked.
    /// </summary>
    /// <param name="chunked">An unknown length (chunked), or a known one.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WaitsOnAFullSocket(bool chunked)
    {
        Platform.RequireLinuxX64();
        const int piece = 1 << 20;
        byte[] data = Data(24 * piece, 33);
        var gate = new Gate();
        using var origin = new StreamOrigin(AnswerTheLength) { BodyGate = gate };
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.PostUpload(up, "/up", chunked ? null : data.Length);
            for (int at = 0; at < data.Length; at += piece)
            {
                Assert.Equal(0, call.Send(data.AsSpan(at, piece), last: at + piece == data.Length));
            }

            Pause.AtLeast(300);                                             // the socket full by now
            Assert.InRange(call.SentPieces.Count, 0, 23);                   // the last pieces still lent
            gate.Open();
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(Text(data.Length), call.WholeBody);
            Assert.Equal(data, Assert.Single(origin.Requests).Body);
            Assert.Equal(Enumerable.Range(0, 24).Select(i => (i, 0)), call.SentPieces);
        }
        finally
        {
            gate.Open();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A body that breaks its declared length fails with -EMSGSIZE - a piece past the length left, or a last piece short
    /// of it: the pieces the upload holds come back with that status (the first one, written, with 0), head() hears it,
    /// and the connection closes - the next request dials anew.
    /// </summary>
    /// <param name="longer">The last piece passes the length, or falls short of it.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailsABodyThatBreaksItsLength(bool longer)
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, request) =>
        {
            Send(socket, Head(5), "after"u8);
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.PostUpload(up, "/up", 1000);
            Assert.Equal(0, call.Send(Data(600, 34)));
            Assert.Equal(0, call.Send(Data(longer ? 600 : 300, 35), last: true));
            call.WaitHead();
            Assert.Equal(Emsgsize, call.HeadError);
            Assert.Equal(0, call.Stream);
            Assert.Equal([(0, 0), (1, Emsgsize)], call.SentPieces);
            var next = engine.PostWhole(up, "/next");
            next.WaitHead();
            Assert.Equal("after", next.WholeBody);
            Assert.Equal(2, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// While the worker is held in another stream's on_body: a piece sent after the last one is given back -EINVAL, the
    /// upload unharmed; a cancel and then two pieces - all taken after the hold, in that order - end that upload once
    /// (head() hears -ECANCELED) and give both pieces back -ECANCELED as they are taken, the record freed with the last.
    /// </summary>
    [Fact]
    public void GivesBackPiecesThatComeTooLate()
    {
        Platform.RequireLinuxX64();
        var hold = new Gate();
        var held = new ManualResetEventSlim();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/pushed")
            {
                Send(socket, Head(100_000), Data(1000, 36));
                return StreamOrigin.Next.Hold;
            }

            return AnswerTheLength(socket, request);
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var whole = engine.PostUpload(up, "/whole", null);
            var late = engine.PostUpload(up, "/late", null);
            var pushed = engine.Post(up, "/pushed", pull: false, push: (_, _) =>
            {
                held.Set();
                hold.Pass();                                                // the worker is held here
                return 1;
            });
            Assert.True(held.Wait(20_000, TestContext.Current.CancellationToken), "the pushed stream's on_body never ran");

            Assert.Equal(0, whole.Send("abc"u8, last: true));
            Assert.Equal(0, whole.Send("def"u8));                           // after the last: the caller's mistake
            Assert.Equal(0, late.Cancel());
            Assert.Equal(0, late.Send("x"u8));
            Assert.Equal(0, late.Send("y"u8, last: true));
            hold.Open();

            whole.WaitHead();
            Assert.Equal(0, whole.HeadError);
            Assert.Equal("3", whole.WholeBody);
            Assert.Equal([(0, 0), (1, Einval)], whole.SentPieces.OrderBy(p => p.Piece));
            late.WaitHead();
            Assert.Equal(Ecanceled, late.HeadError);
            late.WaitSent(2);
            Assert.Equal([(0, Ecanceled), (1, Ecanceled)], late.SentPieces);
            Assert.Equal(0, pushed.Cancel());
            Assert.Equal(Ecanceled, pushed.WaitEnd());
        }
        finally
        {
            hold.Open();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// The stop ends every upload: one starved for pieces after its first one left, and one posted - with its piece -
    /// from another stream's final on_body during the stop, which the stop's end takes off the posts' stack (never
    /// taken as a post): head() hears -ECANCELED each time, and every piece comes back, none lost.
    /// </summary>
    [Fact]
    public void TheStopGivesEveryPieceBack()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, request) =>
        {
            Send(socket, Head(100_000), Data(1000, 37));
            return StreamOrigin.Next.Hold;
        });
        var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var starved = engine.PostUpload(up, "/starved", null);
            Assert.Equal(0, starved.Send("first"u8));
            starved.WaitSent(1);
            var held = engine.Post(up, "/held", pull: true);
            held.WaitHead();
            StreamCall? late = null;
            int lateSend = 1;
            held.OnFinal = _ =>
            {
                late = engine.PostUpload(up, "/late", null);
                lateSend = late.Send("z"u8, last: true);
            };

            engine.Dispose();

            Assert.Equal(Ecanceled, starved.HeadError);
            Assert.Equal([(0, 0)], starved.SentPieces);
            Assert.Equal(Ecanceled, held.Final);
            Assert.NotNull(late);
            Assert.Equal(0, lateSend);                                      // pushed onto the stack, still open
            Assert.Equal(Ecanceled, late!.HeadError);
            Assert.Equal([(0, Ecanceled)], late.SentPieces);
            Assert.Equal(0, StreamCall.Orphans);
        }
        finally
        {
            engine.Dispose();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// An upload whose answer streams: head() names the very handle the sends took, and the answer's body is pulled
    /// through it once the last piece left.
    /// </summary>
    [Fact]
    public void UploadsThenStreamsTheAnswer()
    {
        Platform.RequireLinuxX64();
        byte[] answer = Data(300 * 1024, 38);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(answer.Length), answer.AsSpan(0, 1000));
            more.Pass();
            socket.Send(answer.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.PostUpload(up, "/up", 5);
            Assert.Equal(0, call.Send("hello"u8, last: true));
            call.WaitHead();
            Assert.Equal(call.Upload, call.Stream);
            more.Open();
            Assert.Equal(1, call.ReadToEnd(65536));
            Assert.Equal(answer, call.Body);
            Assert.Equal("hello"u8.ToArray(), Assert.Single(origin.Requests).Body);
        }
        finally
        {
            more.Open();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// An upload is never sent again once it began to leave, even on a reused connection with an idempotent method: the
    /// origin answers one request on its connection, then reads the upload's head and resets - the next piece's write
    /// fails, and the upload with it (its piece back with the connection's error), with no second connection.
    /// </summary>
    [Fact]
    public void NeverSendsAnUploadAgainOnceItBegan()
    {
        Platform.RequireLinuxX64();
        var reset = new ManualResetEventSlim();
        using var origin = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
            RawUpstream.ReadHead(socket);                                   // the upload's head
            socket.LingerState = new LingerOption(true, 0);
            socket.Close();                                                 // a reset
            reset.Set();
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var first = engine.PostWhole(up, "/first");
            first.WaitHead();
            Assert.Equal("ok", first.WholeBody);
            var call = engine.PostUpload(up, "/up", null, method: "PUT");
            Assert.True(reset.Wait(20_000, TestContext.Current.CancellationToken), "the origin never reset");
            Pause.AtLeast(100);                                             // the reset in the client's kernel
            Assert.Equal(0, call.Send(Data(64 * 1024, 39), last: true));
            call.WaitHead();
            Assert.True(call.HeadError < 0, $"head() heard {call.HeadError}");
            var (piece, status) = Assert.Single(call.SentPieces);
            Assert.Equal(0, piece);
            Assert.Equal(call.HeadError, status);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// Over TLS each piece is sealed into records - and given back once sealed - and the records flushed before the
    /// answer is read: a chunked body of a dozen pieces arrives whole, the socket filling on the way while the origin
    /// reads nothing of the body.
    /// </summary>
    [Fact]
    public void UploadsOverTls()
    {
        Platform.RequireLinuxX64();
        const int piece = 1 << 20;
        byte[] data = Data(12 * piece, 40);
        var gate = new Gate();
        using var pki = new TlsTestPki();
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            while (TlsOrigin.ReadHead(c.Stream) is { } head)
            {
                gate.Pass();                                                // the body is read only when the test says
                byte[] body = TlsOrigin.ReadBody(c.Stream, head);
                TlsOrigin.Answer(c.Stream, Encoding.ASCII.GetBytes(Convert.ToHexString(SHA256.HashData(body))));
            }
        }, alpn: [SslApplicationProtocol.Http11]);
        using var engine = new StreamEngine(workers: 1);
        nint up = TlsUpstream(origin.Port, config.Pointer);
        try
        {
            var call = engine.PostUpload(up, "/up", null);
            for (int at = 0; at < data.Length; at += piece)
            {
                Assert.Equal(0, call.Send(data.AsSpan(at, piece), last: at + piece == data.Length));
            }

            Pause.AtLeast(300);
            Assert.InRange(call.SentPieces.Count, 0, 11);                   // the last pieces still lent
            gate.Open();
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            // The origin writes the answer's head and body as two records: the body may stream after its head.
            string answer = call.Stream == 0 ? call.WholeBody! : ReadAnswer(call);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(data)), answer);
            Assert.Equal(Enumerable.Range(0, 12).Select(i => (i, 0)), call.SentPieces);
            Assert.Empty(origin.Failures);
        }
        finally
        {
            gate.Open();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (The coverage gate, 2026-12-18) An upload whose answer is pushed - no HTTPASM_UPSTREAM_STREAM_PULL - goes as a
    /// pulled one does: its pieces written in order, each given back with status 0, the answer whole with its head.
    /// </summary>
    [Fact]
    public void UploadsWithAPushedAnswer()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(30_000, 42);
        using var origin = new StreamOrigin(AnswerTheLength);
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.PostUpload(up, "/up", data.Length, pull: false);
            Assert.Equal(0, call.Send(data.AsSpan(0, 10_000)));
            Assert.Equal(0, call.Send(data.AsSpan(10_000), last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(Text(data.Length), call.WholeBody);
            Assert.Equal([(0, 0), (1, 0)], call.SentPieces);
            Assert.Equal(data, Assert.Single(origin.Requests).Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (The coverage gate, 2026-12-18) A TLS upload whose origin goes away mid-body - it reads the head and, once every
    /// piece was sent, closes with the body unread, which its kernel answers with a reset - fails at the next flush of
    /// sealed records: head() hears the connection's error, and every one of the twelve pieces comes back - those sealed
    /// before with 0, those the upload held with that error, those still on their way to the worker with -ECANCELED.
    /// (The origin waits for the last send: a send after the upload's final status is the caller's mistake - its record
    /// is freed by then, so the send would touch freed memory.)
    /// </summary>
    [Fact]
    public void FailsATlsUploadWhoseConnectionEnds()
    {
        Platform.RequireLinuxX64();
        const int piece = 1 << 20;
        byte[] data = Data(12 * piece, 43);
        var sent = new ManualResetEventSlim();
        using var pki = new TlsTestPki();
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            TlsOrigin.ReadHead(c.Stream);
            sent.Wait(20_000);                                              // (every piece lent: the close may come)
        }, alpn: [SslApplicationProtocol.Http11]);
        using var engine = new StreamEngine(workers: 1);
        nint up = TlsUpstream(origin.Port, config.Pointer);
        try
        {
            var call = engine.PostUpload(up, "/up", null);
            for (int at = 0; at < data.Length; at += piece)
            {
                Assert.Equal(0, call.Send(data.AsSpan(at, piece), last: at + piece == data.Length));
            }

            sent.Set();
            call.WaitHead();
            Assert.True(call.HeadError < 0, $"head() heard {call.HeadError}");
            call.WaitSent(12);
            // 0 sealed before the reset, head()'s error held when the upload failed, -ECANCELED still on its way to the
            // worker then (taken after the upload ended).
            Assert.All(call.SentPieces, p => Assert.True(p.Status == 0 || p.Status == call.HeadError || p.Status == Ecanceled,
                $"piece {p.Piece}: {p.Status}"));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// What cannot be uploaded is refused at once, nothing posted or lent: a post with a NULL server, upstream, request,
    /// head, on_body, on_sent or stream, or a flag but HTTPASM_UPSTREAM_STREAM_PULL (-EINVAL; *stream NULL); a server not
    /// started (-ECANCELED); a send with a NULL server, stream or piece, to a stream that is no upload, or with a piece
    /// whose flags, reserved field or octets are wrong (-EINVAL). The upload refused sends then ends with an empty last
    /// piece, answered.
    /// </summary>
    [Fact]
    public void RefusesWhatCannotBeUploaded()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/streamed")
            {
                Send(socket, Head(100_000), Data(1000, 41));
                return StreamOrigin.Next.Hold;
            }

            return AnswerTheLength(socket, request);
        });
        using var engine = new StreamEngine(workers: 1);
        using var stopped = new StreamEngine(workers: 1, start: false);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            // The piece's layout is the library's (httpasm_struct_size 104): 48 octets.
            Assert.Equal((uint)sizeof(UploadPiece), Native.StructSize(UploadAbi.PieceStruct));
            Assert.Equal(48u, Native.StructSize(UploadAbi.PieceStruct));
            Assert.Equal(Einval, engine.PostUploadRaw(0, up, "/", 0, 0, UploadParts.All));
            Assert.Equal(Einval, engine.PostUploadRaw(engine.Server, 0, "/", 0, 0, UploadParts.All));
            Assert.Equal(Einval, engine.PostUploadRaw(engine.Server, up, null, 0, 0, UploadParts.All));
            Assert.Equal(Einval, engine.PostUploadRaw(engine.Server, up, "/", 0, 0, UploadParts.All & ~UploadParts.Head));
            Assert.Equal(Einval, engine.PostUploadRaw(engine.Server, up, "/", 0, 0, UploadParts.All & ~UploadParts.OnBody));
            Assert.Equal(Einval, engine.PostUploadRaw(engine.Server, up, "/", 0, 0, UploadParts.All & ~UploadParts.OnSent));
            Assert.Equal(Einval, engine.PostUploadRaw(engine.Server, up, "/", 0, 0, UploadParts.All & ~UploadParts.Stream));
            Assert.Equal(Einval, engine.PostUploadRaw(engine.Server, up, "/", 0, StreamAbi.Lent, UploadParts.All));
            Assert.Equal(Ecanceled, stopped.PostUploadRaw(stopped.Server, up, "/", 0, 0, UploadParts.All));
            // (The coverage gate, 2026-12-18) A request its writer refuses - a target with a space - is refused too,
            // nothing posted: the writer's own -HTTPASM_ERROR_*, *stream NULL (PostUploadRaw checks it).
            int refused = engine.PostUploadRaw(engine.Server, up, "/a b", 0, 0, UploadParts.All);
            Assert.True(refused < 0 && refused != Einval && refused != Ecanceled, $"httpasm_upstream_post_upload: {refused}");

            var call = engine.PostUpload(up, "/up", null);
            var piece = new UploadPiece { Length = 0 };
            Assert.Equal(Einval, Native.UpstreamSend(0, call.Upload, &piece));
            Assert.Equal(Einval, Native.UpstreamSend(engine.Server, 0, &piece));
            Assert.Equal(Einval, Native.UpstreamSend(engine.Server, call.Upload, null));
            var streamed = engine.Post(up, "/streamed", pull: true);
            streamed.WaitHead();
            Assert.Equal(Einval, Native.UpstreamSend(engine.Server, streamed.Stream, &piece));     // no upload
            var flagged = new UploadPiece { Flags = 2 };
            Assert.Equal(Einval, Native.UpstreamSend(engine.Server, call.Upload, &flagged));
            var reserved = new UploadPiece { Reserved = 1 };
            Assert.Equal(Einval, Native.UpstreamSend(engine.Server, call.Upload, &reserved));
            var missing = new UploadPiece { Length = 5 };
            Assert.Equal(Einval, Native.UpstreamSend(engine.Server, call.Upload, &missing));       // no octets
            Assert.Equal(0, call.Send([], last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal("0", call.WholeBody);
            Assert.Equal([(0, 0)], call.SentPieces);
            Assert.Equal(0, streamed.Cancel());
            Assert.Equal(Ecanceled, streamed.WaitEnd());
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>The origins' usual answer: 200 with the request body's length as its text.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="request">The request read.</param>
    /// <returns>Serve: the connection reads the next request.</returns>
    private static StreamOrigin.Next AnswerTheLength(Socket socket, UpstreamRequest request)
    {
        byte[] answer = Encoding.ASCII.GetBytes(Text(request.Body.Length));
        Send(socket, Head(answer.Length), answer);
        return StreamOrigin.Next.Serve;
    }

    /// <summary>An answer whose body streams after its head, read to its end (pulled) as text.</summary>
    /// <param name="call">The call, its head come with a stream.</param>
    /// <returns>The body's text.</returns>
    private static string ReadAnswer(StreamCall call)
    {
        Assert.Equal(1, call.ReadToEnd(4096));
        return Encoding.ASCII.GetString(call.Body);
    }

    /// <summary>An upstream of one TLS member on 127.0.0.1 under a client configuration.</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="config">The configuration (it outlives the upstream).</param>
    /// <returns>The upstream (the caller destroys it).</returns>
    /// <exception cref="InvalidOperationException">create refused.</exception>
    private static nint TlsUpstream(int port, TlsClientConfig* config)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port), Flags = UpstreamAbi.MemberTls };
        var settings = new UpstreamOptions { Members = &member, MemberCount = 1, Tls = config };
        int error = 0;
        var upstream = Native.UpstreamCreate(&settings, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }

    /// <summary>A number as invariant text.</summary>
    /// <param name="value">The number.</param>
    /// <returns>Its digits.</returns>
    private static string Text(int value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>Deterministic octets, different for every seed.</summary>
    /// <param name="length">How many.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The octets.</returns>
    private static byte[] Data(int length, int seed)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    /// <summary>A 200's head with a Content-Length.</summary>
    /// <param name="length">The body's length.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Head(int length) => Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");

    /// <summary>Sends pieces as one write: they reach the client together (one segment on loopback when small).</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="first">The first piece.</param>
    /// <param name="second">The second, or empty.</param>
    private static void Send(Socket socket, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second = default)
    {
        byte[] all = [.. first, .. second];
        socket.Send(all);
    }
}

/// <summary>The parts of httpasm_upstream_post_upload's arguments a refusal test may leave NULL.</summary>
[Flags]
internal enum UploadParts
{
    /// <summary>None of them.</summary>
    None = 0,

    /// <summary>head().</summary>
    Head = 1,

    /// <summary>on_body.</summary>
    OnBody = 2,

    /// <summary>on_sent.</summary>
    OnSent = 4,

    /// <summary>The stream's out pointer.</summary>
    Stream = 8,

    /// <summary>Every one of them.</summary>
    All = Head | OnBody | OnSent | Stream,
}
