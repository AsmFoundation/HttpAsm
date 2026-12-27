using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using static HttpAsm.Tests.UpstreamH2Tests;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3b: C3's plan, "request bodies") An upload (httpasm_upstream_post_upload) to an HTTP/2 member is a
/// stream whose pieces go as DATA frames as they come - copied into frames within the stream's and the connection's
/// windows, each given back once in them, the last ending the stream (an empty DATA frame for an empty last piece) - and
/// Expect: 100-continue holds a request's content, a whole body or an upload's pieces, until the server's 100 or the
/// upstream's expect_timeout_ms, a final answer first refusing it with the connection kept. Proven against a raw origin
/// that writes and reads each frame (<see cref="RawH2Origin"/>) and the library's own HTTP/2 server: both framings
/// (known length: content-length; unknown: neither it nor Transfer-Encoding), pieces held while the windows are shut,
/// an upload starved for pieces under a short response window while another stream moves, a content that takes longer to
/// leave than that window is while its server says nothing, empty pieces, a length
/// broken both ways, every end of a stream with pieces held (a cancel, the server's reset, the connection's end, the
/// answer's end by its body or its HEADERS, and after a streamed answer's head its reset and its drain), an answer
/// streaming while its upload goes (both ways at once), REFUSED_STREAM before and after a piece went back; the 100
/// releasing a whole body and an upload, the window releasing them, a 103 that is not the word, a final answer first,
/// three expectations released out of order on one connection, and one held through another stream's timeout.
/// Heap=checked: CI runs the class again under glibc's checked allocator (tests/run-linux.sh's run_heap).
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe class UpstreamH2UploadTests
{
    /// <summary>-ECONNRESET: the connection ended under the stream, and the server gave no code.</summary>
    private const int Econnreset = -104;

    /// <summary>-ECANCELED: a cancel, or a piece no longer wanted.</summary>
    private const int Ecanceled = -125;

    /// <summary>-EAGAIN: the server said that it did not process the request.</summary>
    private const int Eagain = -11;

    /// <summary>-EMSGSIZE: an upload's pieces broke its length.</summary>
    private const int Emsgsize = -90;

    /// <summary>How a test hands its content to the library.</summary>
    public enum Mode
    {
        /// <summary>httpasm_upstream_post: a whole body, copied.</summary>
        Copied,

        /// <summary>httpasm_upstream_post_upload of a known length, in three pieces.</summary>
        Upload,
    }

    /// <summary>
    /// An upload's pieces arrive whole and in order as DATA frames, each piece larger than the server's 65,535-octet
    /// windows (the origin grants each frame back as it reads it), and each goes back to its caller with 0. A known
    /// length goes as content-length; an unknown one sends neither content-length nor Transfer-Encoding (RFC 9113
    /// 8.2.2: DATA and END_STREAM frame the body).
    /// </summary>
    /// <param name="known">The body's length given, or unknown (the writer's chunked).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9113-8.2.2-1#1")]
    public void CarriesAnUploadInPieces(bool known)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(200_000);
        H2Request? seen = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            seen = request;
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{Digest(request.Body)}"));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", known ? body.Length : null);
            Assert.Equal(0, call.Send(body.AsSpan(0, 70_000)));
            Assert.Equal(0, call.Send(body.AsSpan(70_000, 70_000)));
            Assert.Equal(0, call.Send(body.AsSpan(140_000), last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(200, call.Status);
            Assert.Equal($"{body.Length}|{Digest(body)}", AnswerOf(call));
            call.WaitSent(3);
            Assert.Equal([(0, 0), (1, 0), (2, 0)], call.SentPieces);
            Assert.Equal(known ? body.Length.ToString() : null, seen!.Get("content-length"));
            Assert.Null(seen.Get("transfer-encoding"));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A piece goes back only once all of its octets are in frames: a 100,000-octet last piece meets the server's
    /// 65,535-octet windows, and while the origin grants nothing it stays the library's - no on_sent for 300 ms after
    /// the windows filled -; granted, the rest is framed, the piece comes back with 0, and the body arrives whole.
    /// </summary>
    [Fact]
    public void HoldsEachPieceUntilItIsInFrames()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(100_000);
        var windowsFull = new ManualResetEventSlim();
        var checkedHeld = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            var octets = new List<byte>();
            bool granted = false;
            while (true)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type != H2Peer.Data || frame.Stream != stream)
                {
                    continue;
                }

                octets.AddRange(frame.Payload);
                if ((frame.Flags & H2Peer.EndStream) != 0)
                {
                    break;
                }

                if (!granted && octets.Count >= 65_535)
                {
                    // Both windows used up: the client holds the rest, and the test checks the piece is still its.
                    windowsFull.Set();
                    Assert.True(checkedHeld.Wait(10_000), "the test never checked the piece");
                    peer.SendU32(H2Peer.WindowUpdate, 0, 1 << 20);
                    peer.SendU32(H2Peer.WindowUpdate, stream, 1 << 20);
                    granted = true;
                }
            }

            peer.Respond(stream, 200, Encoding.Latin1.GetBytes($"{octets.Count}|{Digest([.. octets])}"));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", body.Length);
            Assert.Equal(0, call.Send(body, last: true));
            Assert.True(windowsFull.Wait(10_000, TestContext.Current.CancellationToken), "the windows never filled");
            bool givenBack = SpinWait.SpinUntil(() => call.SentPieces.Count > 0, 300);
            checkedHeld.Set();
            Assert.False(givenBack, "the piece came back before all of it was in frames");
            call.WaitHead();
            Assert.Equal(200, call.Status);
            Assert.Equal($"{body.Length}|{Digest(body)}", AnswerOf(call));
            Assert.Equal([(0, 0)], call.SentPieces);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An upload out of pieces waits on its caller with no response window (as C2's HTTP/1.1 upload does): a response
    /// timeout of 300 ms, and its next piece 800 ms later, yet it is answered. Meanwhile the connection carries another
    /// stream - a GET posted while the upload waits is answered at once - and its own frames.
    /// </summary>
    [Fact]
    public void WaitsForItsNextPieceWithNoTimer()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Pseudo(":path")} {Encoding.Latin1.GetString(request.Body)}"));
            }
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ResponseTimeoutMs = 300 });
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send("first "u8));
            call.WaitSent(1);
            StreamCall get = streams.Post(upstream, "/meanwhile", pull: true);
            get.WaitHead();
            Assert.Equal(0, get.HeadError);
            Assert.Equal("/meanwhile ", AnswerOf(get));
            Pause.AtLeast(800);
            // No head yet - a window that ran while the upload starved would have failed it by now (-ETIMEDOUT): no
            // piece may follow that final status (httpasm.h), so it is checked before the last one goes.
            Assert.Equal(-1, call.Status);
            Assert.Equal(0, call.HeadError);
            Assert.Equal(0, call.Send("last"u8, last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal("/up first last", AnswerOf(call));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) A content has the time it needs, so long as it moves: 32 MiB to a server that takes 3.2 seconds over them pass where the response window
    /// is one and a half. This server opened its windows wide at once and says nothing before its answer, so no WINDOW_UPDATE tells that it takes the
    /// content; the socket alone does. (Until 2026-12-25 such a content had one window for all of its way, from its HEADERS: -ETIMEDOUT in the middle
    /// of it, and the connection, on which nothing had been heard for as long, was closed under every other stream.)
    /// </summary>
    /// <param name="mode">A whole body copied, or an upload in three pieces.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Upload)]
    public void GivesAContentTheTimeItNeedsToLeave(Mode mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(32 << 20);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.AutoGrant = false;
            peer.Handshake((4, int.MaxValue));                      // SETTINGS_INITIAL_WINDOW_SIZE, the largest there is
            peer.SendU32(H2Peer.WindowUpdate, 0, int.MaxValue - 65_535);
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            int stream = 0;
            int taken = 0;
            for (bool more = true; more;)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type != H2Peer.Data)
                {
                    continue;
                }

                stream = frame.Stream;
                digest.AppendData(frame.Payload);
                taken += frame.Payload.Length;
                more = (frame.Flags & H2Peer.EndStream) == 0;
                if (taken >= 1 << 20)
                {
                    taken = 0;
                    Pause.AtLeast(100);
                }
            }

            peer.Respond(stream, 200, Encoding.Latin1.GetBytes(Convert.ToHexString(digest.GetHashAndReset())));
            peer.WaitForClose();
        }, receiveBuffer: 65_536);                                  // (a kernel that takes megabytes ahead would hide the wait from the client)
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ResponseTimeoutMs = 1500 });
        try
        {
            StreamCall call;
            if (mode == Mode.Copied)
            {
                call = streams.PostBody(upstream, "POST", "/up", body, false, 0);
            }
            else
            {
                call = streams.PostUpload(upstream, "/up", body.Length);
                int third = body.Length / 3;
                Assert.Equal(0, call.Send(body.AsSpan(0, third)));
                Assert.Equal(0, call.Send(body.AsSpan(third, third)));
                Assert.Equal(0, call.Send(body.AsSpan(2 * third), last: true));
            }

            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(Digest(body), AnswerOf(call));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Empty pieces: one before the last goes back at once and adds no frame; an empty last piece ends the stream with an
    /// empty DATA frame carrying END_STREAM. The origin sees the frames exactly: "abc", "def", then the empty END_STREAM
    /// (or "abc", then "def" ending it when the last piece has octets).
    /// </summary>
    /// <param name="emptyLast">The last piece is empty (else "def" is the last).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FramesEmptyPiecesAsTheyMean(bool emptyLast)
    {
        Platform.RequireLinuxX64();
        var frames = new ConcurrentQueue<(int Length, bool End)>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.Data)
                {
                    frames.Enqueue((frame.Payload.Length, (frame.Flags & H2Peer.EndStream) != 0));
                }
            };
            peer.Handshake();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, request.Body);
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send("abc"u8));
            Assert.Equal(0, call.Send([]));
            Assert.Equal(0, call.Send("def"u8, last: !emptyLast));
            if (emptyLast)
            {
                Assert.Equal(0, call.Send([], last: true));
            }

            call.WaitHead();
            Assert.Equal("abcdef", AnswerOf(call));
            call.WaitSent(emptyLast ? 4 : 3);
            Assert.All(call.SentPieces, p => Assert.Equal(0, p.Status));
            (int, bool)[] expected = emptyLast ? [(3, false), (3, false), (0, true)] : [(3, false), (3, true)];
            Assert.Equal(expected, frames.ToArray());
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A known length holds over HTTP/2 as over HTTP/1.1: a piece past what is left, or a last piece short of it, fails
    /// the upload with -EMSGSIZE - the piece back with it, head() hearing it -, and only the stream ends (RST_STREAM
    /// CANCEL): a GET after it is answered on the same connection.
    /// </summary>
    /// <param name="longer">The piece passes the length (else the last piece falls short of it).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailsAnUploadThatBreaksItsLength(bool longer)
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
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, "after"u8.ToArray());
            }
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", 10);
            Assert.Equal(0, longer ? call.Send(Pattern(12)) : call.Send(Pattern(5), last: true));
            call.WaitHead();
            Assert.Equal(Emsgsize, call.HeadError);
            call.WaitSent(1);
            Assert.Equal([(0, Emsgsize)], call.SentPieces);
            Assert.True(SpinWait.SpinUntil(() => resets.Contains(H2Peer.Cancel), 5_000), "no RST_STREAM(CANCEL) came");
            StreamCall get = streams.Post(upstream, "/after", pull: true);
            get.WaitHead();
            Assert.Equal("after", AnswerOf(get));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Every end of a stream with a piece held gives it back with that end's status, and a piece sent later goes back
    /// -ECANCELED: a cancel (httpasm_upstream_cancel: -ECANCELED), the server's RST_STREAM(INTERNAL_ERROR)
    /// (its code), the connection's end (-ECONNRESET). The piece - 100,000 octets - is held because the origin grants
    /// nothing: its first 65,535 octets are in frames when the end comes.
    /// </summary>
    /// <param name="end">How the stream ends: "cancel", "reset" or "close".</param>
    /// <param name="error">The status the piece and head() get.</param>
    [Theory]
    [InlineData("cancel", Ecanceled)]
    [InlineData("reset", -(CodeError.StreamReset + 0x2))]
    [InlineData("close", Econnreset)]
    public void GivesHeldPiecesBackWhenItsStreamEnds(string end, int error)
    {
        Platform.RequireLinuxX64();
        var windowsFull = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            int got = 0;
            while (got < 65_535)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Data && frame.Stream == stream)
                {
                    got += frame.Payload.Length;
                }
            }

            windowsFull.Set();
            if (end == "reset")
            {
                peer.SendU32(H2Peer.RstStream, stream, H2Peer.InternalError);
            }
            else if (end == "close")
            {
                return;                                             // the serve's end closes the connection
            }

            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", 100_000);
            Assert.Equal(0, call.Send(Pattern(100_000), last: true));
            Assert.True(windowsFull.Wait(10_000, TestContext.Current.CancellationToken), "the windows never filled");
            if (end == "cancel")
            {
                Assert.Equal(0, call.Cancel());
            }

            call.WaitHead();
            Assert.Equal(error, call.HeadError);
            call.WaitSent(1);
            Assert.Equal([(0, error)], call.SentPieces);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Both ways at once: the origin answers the upload's HEADERS at once and echoes each DATA frame as it comes, so the
    /// answer's head reaches head() before any piece is sent, and each piece's echo is read back before the next piece
    /// goes - the upload and its answer on one stream, interleaved - until the last piece's END_STREAM ends both.
    /// </summary>
    [Fact]
    public void StreamsItsAnswerWhileTheUploadGoes()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            peer.SendHeaders(stream, false, (":status", "200"));    // the answer's head, before any content
            while (true)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type != H2Peer.Data || frame.Stream != stream)
                {
                    continue;
                }

                bool last = (frame.Flags & H2Peer.EndStream) != 0;
                if (frame.Payload.Length > 0)
                {
                    peer.SendU32(H2Peer.WindowUpdate, 0, (uint)frame.Payload.Length);
                    if (!last)
                    {
                        peer.SendU32(H2Peer.WindowUpdate, stream, (uint)frame.Payload.Length);
                    }
                }

                peer.SendData(stream, frame.Payload, last);         // its echo; the last frame ends the answer too
                if (last)
                {
                    break;
                }
            }

            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/echo", null);
            call.WaitHead();
            Assert.Equal(200, call.Status);
            Assert.NotEqual(0, call.Stream);
            Assert.Equal(0, call.Send("hello"u8));
            Assert.Equal((5, 0), call.Read(64));
            Assert.Equal(0, call.Send(" world"u8, last: true));
            Assert.Equal(1, call.ReadToEnd(64));
            Assert.Equal("hello world", Encoding.ASCII.GetString(call.Body));
            Assert.Equal([(0, 0), (1, 0)], call.SentPieces);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An answer that ends while its upload still goes cuts the upload short (RFC 9113 8.1): the client resets its
    /// stream with CANCEL, the piece it held - 70,000 octets, part of it beyond the windows the origin never granted -
    /// goes back -ECANCELED, and so does a piece sent afterwards; the answer itself stands, and the connection serves
    /// the next request. The answer streams (a 200 whose body ends the stream), or is whole at its head (a 413 whose
    /// HEADERS end it: head() gets it whole, the upload's final status - no piece may follow it).
    /// </summary>
    /// <param name="headEnds">The answer's HEADERS end the stream (else its DATA does).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CutsTheUploadShortWhenItsAnswerEndsFirst(bool headEnds)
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
            peer.AutoGrant = false;
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            int got = 0;
            while (got < 65_535)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Data && frame.Stream == stream)
                {
                    got += frame.Payload.Length;
                }
            }

            if (headEnds)
            {
                peer.SendHeaders(stream, true, (":status", "413"));   // whole at its head, 34,465 octets unsent
            }
            else
            {
                peer.Respond(stream, 200, "done"u8.ToArray());      // whole, with 34,465 octets of the upload unsent
            }

            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, "next"u8.ToArray());
            }
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", 130_000);
            Assert.Equal(0, call.Send(Pattern(30_000)));
            Assert.Equal(0, call.Send(Pattern(70_000)));
            call.WaitHead();
            Assert.Equal(headEnds ? 413 : 200, call.Status);
            call.WaitSent(2);
            Assert.Equal([(0, 0), (1, Ecanceled)], call.SentPieces);
            if (headEnds)
            {
                Assert.Equal(0, call.Stream);                     // whole: the upload's final status came with it
                Assert.Equal("", call.WholeBody);
            }
            else
            {
                // A piece sent after the answer's end and before its final status (the body is not read yet: the
                // record waits for its reader) goes back -ECANCELED. (After the final status no send may come at all:
                // httpasm.h.)
                Assert.Equal(0, call.Send(Pattern(30_000), last: true));
                call.WaitSent(3);
                Assert.Equal((2, Ecanceled), call.SentPieces[2]);
                Assert.Equal("done", AnswerOf(call));
            }

            Assert.True(SpinWait.SpinUntil(() => resets.Contains(H2Peer.Cancel), 5_000), "no RST_STREAM(CANCEL) came");
            StreamCall get = streams.Post(upstream, "/next", pull: true);
            get.WaitHead();
            Assert.Equal("next", AnswerOf(get));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// REFUSED_STREAM says the server did not process the stream (RFC 9113 8.7), but an upload goes again only while none
    /// of its pieces went back - a piece given back is its caller's, and the body could not go again whole. Before any
    /// went back (the server's initial window 0: nothing of the piece could be framed) the upload goes again as a new
    /// stream and is answered, its body whole; once its pieces went back (the whole body in frames, then the refusal) it
    /// ends -EAGAIN, with no second HEADERS: (C5) its caller may send it again, and hears so, by a GOAWAY that leaves the stream out as well.
    /// Until 2026-12-25 the code told it, and of a GOAWAY's nobody could say whether the server had taken the request.
    /// </summary>
    /// <param name="pieceBack">A piece went back before the refusal.</param>
    /// <param name="leftOut">The refusal is a GOAWAY whose last stream comes before this one.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void SendsARefusedUploadAgainOnlyWhileNoPieceWentBack(bool pieceBack, bool leftOut)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(5000);
        var heads = new ConcurrentQueue<int>();
        var firstIn = new ManualResetEventSlim();
        var refuseNow = new ManualResetEventSlim();
        var windowShut = new ManualResetEventSlim();
        var piecesSent = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.Headers)
                {
                    heads.Enqueue(frame.Stream);
                }
            };
            if (!pieceBack)
            {
                // SETTINGS_INITIAL_WINDOW_SIZE 0: no DATA until granted. The client may start its stream before our
                // SETTINGS reach it, so its ACK of them is waited for (with its HEADERS, in either order): from there its
                // stream's window is 0, and no piece sent after can be framed before the refusal.
                peer.Handshake((4, 0));
                bool acked = false;
                int refused = 0;
                while (!acked || refused == 0)
                {
                    H2Frame frame = peer.NextFrame();
                    if (frame.Type == H2Peer.Settings && (frame.Flags & H2Peer.Ack) != 0)
                    {
                        acked = true;
                    }
                    else if (frame.Type == H2Peer.Headers)
                    {
                        refused = frame.Stream;
                    }
                }

                windowShut.Set();
                Assert.True(piecesSent.Wait(10_000), "the test never sent its pieces");
                Pause.AtLeast(100);                                 // the worker takes the first piece meanwhile
                peer.SendU32(H2Peer.RstStream, refused, H2Peer.RefusedStream);
                int again = 0;
                while (again == 0)
                {
                    H2Frame frame = peer.NextFrame();
                    if (frame.Type == H2Peer.Headers)
                    {
                        again = frame.Stream;
                    }
                }

                Assert.True(again > refused);
                peer.SendU32(H2Peer.WindowUpdate, again, 1 << 20);  // now its content may go
                H2Request request = peer.Next();
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{Digest(request.Body)}"));
                peer.WaitForClose();
                return;
            }

            // The whole body comes first - both pieces in frames, back to their caller - and only then the refusal.
            peer.Handshake();
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            int got = 0;
            while (got < body.Length)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Data && frame.Stream == stream)
                {
                    got += frame.Payload.Length;
                }
            }

            firstIn.Set();
            Assert.True(refuseNow.Wait(10_000), "the test never let the origin refuse");
            if (leftOut)
            {
                peer.SendGoAway(0, H2Peer.NoError);
            }
            else
            {
                peer.SendU32(H2Peer.RstStream, stream, H2Peer.RefusedStream);
            }

            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", body.Length);
            if (!pieceBack)
            {
                Assert.True(windowShut.Wait(10_000, TestContext.Current.CancellationToken), "the origin never shut the window");
                Assert.Equal(0, call.Send(body.AsSpan(0, 2000)));
                Assert.Equal(0, call.Send(body.AsSpan(2000), last: true));
                piecesSent.Set();
                call.WaitHead();
                Assert.Equal(0, call.HeadError);
                Assert.Equal($"{body.Length}|{Digest(body)}", AnswerOf(call));
                Assert.Equal([(0, 0), (1, 0)], call.SentPieces);
                Assert.Equal(2, heads.Count);
            }
            else
            {
                Assert.Equal(0, call.Send(body.AsSpan(0, 2000)));
                Assert.Equal(0, call.Send(body.AsSpan(2000), last: true));
                Assert.True(firstIn.Wait(10_000, TestContext.Current.CancellationToken), "the body never arrived");
                call.WaitSent(2);                                   // both in frames whole: back, 0
                refuseNow.Set();
                call.WaitHead();
                Assert.Equal(Eagain, call.HeadError);
                Assert.Equal([(0, 0), (1, 0)], call.SentPieces);
                Assert.Single(heads);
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
    /// (M5's client, C5) What comes of an upload's content while its request waits to ask its server once more (uh2_unserved: 160 ms behind the third refusal) goes with that: the server refused the head three times, before anything of the content was
    /// there, and takes the fourth with all of it.
    /// </summary>
    [Fact]
    public void KeepsAContentThatComesBetweenARefusalAndTheNextTry()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(5000);
        using var refusedThrice = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            for (int i = 0; i < 3; i++)
            {
                peer.SendU32(H2Peer.RstStream, peer.ExpectFrame(H2Peer.Headers).Stream, H2Peer.RefusedStream);
            }

            refusedThrice.Set();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{Digest(request.Body)}"));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", body.Length);
            Assert.True(refusedThrice.Wait(10_000, TestContext.Current.CancellationToken), "the origin never saw it three times");
            Pause.AtLeast(20);
            Assert.Equal(0, call.Send(body.AsSpan(0, 2000)));
            Assert.Equal(0, call.Send(body.AsSpan(2000), last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal($"{body.Length}|{Digest(body)}", AnswerOf(call));
            Assert.Equal([(0, 0), (1, 0)], call.SentPieces);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Expect: 100-continue holds a request's content until the server's 100 (C3's plan, C3b: "the HEADERS first, DATA
    /// after a 100"): the origin gets the HEADERS - with expect: 100-continue - and no DATA for 300 ms (the window is 30
    /// s: only the 100 can release it), then the content, whole, after its 100. An upload hears on_sent's pieceless call
    /// first (its body may come), then each piece - sent at once after the post, and held until then - back in order.
    /// </summary>
    /// <param name="mode">A whole body copied, or an upload in three pieces.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Upload)]
    [Requirement("RFC9110-10.1.1-11.2")]
    public void HoldsTheContentUntilThe100(Mode mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(90_000);
        bool quiet = false;
        string? expectation = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            quiet = peer.NoDataFor(300);
            peer.SendHeaders(stream, false, (":status", "100"));
            H2Request request = peer.Next();
            expectation = request.Get("expect");
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{Digest(request.Body)}"));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = Post(streams, upstream, mode, body);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(200, call.Status);
            Assert.Equal($"{body.Length}|{Digest(body)}", AnswerOf(call));
            Assert.True(quiet, "content came before the 100");
            Assert.Equal("100-continue", expectation);
            if (mode == Mode.Upload)
            {
                call.WaitSent(4);
                Assert.Equal([(-1, 0), (0, 0), (1, 0), (2, 0)], call.SentPieces);
            }

            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that never sends a 100 gets the content once the expectation's window passed - 250 ms - and not sooner:
    /// the origin's first DATA timed from the post, after the HEADERS. An upload hears on_sent's pieceless call at the
    /// window's end.
    /// </summary>
    /// <param name="mode">A whole body copied, or an upload in three pieces.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Upload)]
    [Requirement("RFC9110-10.1.1-11.3#1", "RFC9110-10.1.1-11.3#2")]
    public void SendsTheContentWhenTheWindowPasses(Mode mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(30_000);
        long headAt = -1, dataAt = -1;
        var clock = Stopwatch.StartNew();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.Headers && headAt < 0)
                {
                    headAt = clock.ElapsedMilliseconds;
                }
                else if (frame.Type == H2Peer.Data && dataAt < 0)
                {
                    dataAt = clock.ElapsedMilliseconds;
                }
            };
            peer.Handshake();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{Digest(request.Body)}"));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ExpectTimeoutMs = 250 });
        try
        {
            long postedAt = clock.ElapsedMilliseconds;
            StreamCall call = Post(streams, upstream, mode, body);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal($"{body.Length}|{Digest(body)}", AnswerOf(call));
            // The window is 250 ms of the worker's clock from the stream's start, which comes after the post: timed from
            // the post on this process's clock, the content's arrival can only come later than the window's end - a late
            // read of it lengthens the wait, never shortens it (10 ms of slack for the worker's clock, read once a turn).
            // Timed from the origin's read of the HEADERS, as until C3d step 3, a late read of those shortened it: 186 to
            // 239 ms in the local coverage gate's passes on a loaded PC, bounds of 240 and then 200 both met. Content
            // sent at once comes within a few ms of the HEADERS.
            long waited = Volatile.Read(ref dataAt) - postedAt;
            Assert.True(Volatile.Read(ref headAt) >= 0 && Volatile.Read(ref dataAt) >= Volatile.Read(ref headAt), "the HEADERS first");     // (within one millisecond, where the server's thread was held up for the whole window)
            Assert.True(waited >= 240, $"the content came {waited} ms after the post");
            if (mode == Mode.Upload)
            {
                call.WaitSent(4);
                Assert.Equal((-1, 0), call.SentPieces[0]);
            }

            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Only a 100 is the server's word: a 103 (Early Hints) first leaves the content held - no DATA for 300 ms after it,
    /// the window 30 s -, and the 100 after it releases the content.
    /// </summary>
    [Fact]
    public void WaitsThroughAn103()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        bool quiet = false;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            peer.SendHeaders(stream, false, (":status", "103"), ("link", "</a.css>; rel=preload"));
            quiet = peer.NoDataFor(300);
            peer.SendHeaders(stream, false, (":status", "100"));
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(Digest(request.Body)));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = Post(streams, upstream, Mode.Copied, body);
            call.WaitHead();
            Assert.Equal(Digest(body), AnswerOf(call));
            Assert.True(quiet, "content came after the 103");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A final answer before the 100 refuses the content: no DATA ever goes on the stream - nor while the answer's body
    /// is still to come, 100 ms after its head -, an upload's pieces go back -ECANCELED with no pieceless on_sent, the
    /// answer is the request's (417 and its body), the stream is reset with CANCEL at the answer's end - and, unlike
    /// HTTP/1.1, the connection is kept: the next request is answered on it.
    /// </summary>
    /// <param name="mode">A whole body copied, or an upload in three pieces.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Upload)]
    public void RefusesTheContentWhenAFinalAnswerComesFirst(Mode mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(20_000);
        var data = new ConcurrentQueue<int>();
        var resets = new ConcurrentQueue<(int Stream, uint Code)>();
        int refused = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.Data)
                {
                    data.Enqueue(frame.Stream);
                }
                else if (frame.Type == H2Peer.RstStream && frame.Payload.Length == 4)
                {
                    resets.Enqueue((frame.Stream, BinaryPrimitives.ReadUInt32BigEndian(frame.Payload)));
                }
            };
            peer.Handshake();
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            Volatile.Write(ref refused, stream);
            // The answer's head, then its body 100 ms later: a turn of the client's ends with the refused stream still
            // open, and its pump finds nothing to send for it.
            peer.SendHeaders(stream, false, (":status", "417"), ("content-length", "2"));
            Pause.AtLeast(100);
            peer.SendData(stream, "no"u8, true);
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, "next"u8.ToArray());
            }
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = Post(streams, upstream, mode, body);
            call.WaitHead();
            Assert.Equal(417, call.Status);
            Assert.Equal("no", AnswerOf(call));
            if (mode == Mode.Upload)
            {
                call.WaitSent(3);
                Assert.Equal([(0, Ecanceled), (1, Ecanceled), (2, Ecanceled)], call.SentPieces);
                Assert.False(call.Continued);
            }

            StreamCall get = streams.Post(upstream, "/next", pull: true);
            get.WaitHead();
            Assert.Equal("next", AnswerOf(get));
            int stream = Volatile.Read(ref refused);
            Assert.True(SpinWait.SpinUntil(() => resets.Contains((stream, H2Peer.Cancel)), 5_000), "no RST_STREAM(CANCEL) came");
            Assert.DoesNotContain(stream, data);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// End to end against the library's own HTTP/2 server (in the clear, by prior knowledge), whose HTTP/2 side sends a
    /// 100 for a request that expects it: a whole body and an upload of unknown length, each with Expect: 100-continue,
    /// and an upload of known length without one - each answered with its body's length and digest as the server's
    /// handler read it.
    /// </summary>
    [Fact]
    public void UploadsToTheLibrarysOwnServer()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(150_000);
        using var server = new TestServer(x => x.Respond(200, $"{x.Body.Length}|{Digest(x.Body)}"));
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(server.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            string expected = $"{body.Length}|{Digest(body)}";
            StreamCall whole = Post(streams, upstream, Mode.Copied, body);
            whole.WaitHead();
            Assert.Equal(0, whole.HeadError);
            Assert.Equal(expected, AnswerOf(whole));

            StreamCall expecting = streams.PostUpload(upstream, "/up", null, expect: true);
            Assert.Equal(0, expecting.Send(body.AsSpan(0, 100_000)));
            Assert.Equal(0, expecting.Send(body.AsSpan(100_000), last: true));
            expecting.WaitHead();
            Assert.Equal(0, expecting.HeadError);
            Assert.Equal(expected, AnswerOf(expecting));
            expecting.WaitSent(3);
            Assert.Equal([(-1, 0), (0, 0), (1, 0)], expecting.SentPieces);

            StreamCall plain = streams.PostUpload(upstream, "/up", body.Length);
            Assert.Equal(0, plain.Send(body.AsSpan(0, 75_000)));
            Assert.Equal(0, plain.Send(body.AsSpan(75_000), last: true));
            plain.WaitHead();
            Assert.Equal(expected, AnswerOf(plain));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An expectation outlives another stream's response window on its connection: a GET the origin never answers
    /// fails alone at its 300 ms (-ETIMEDOUT, its stream reset with CANCEL) - the connection is not silent, a PING came
    /// after the HEADERS - while the expecting stream, whose window is 30 s, keeps its content held through that timer
    /// and sends it only after its 100.
    /// </summary>
    [Fact]
    public void KeepsAnExpectationWhileAnotherStreamTimesOut()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(10_000);
        bool quiet = false;
        var firstHead = new ManualResetEventSlim();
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
            int expecting = 0, silent = 0;
            while (silent == 0)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type != H2Peer.Headers)
                {
                    continue;
                }

                if (expecting == 0)
                {
                    expecting = frame.Stream;
                    firstHead.Set();                                // the test posts the GET only now
                }
                else
                {
                    silent = frame.Stream;
                }
            }

            // Heard after the GET's stream began - strictly later, in the client's milliseconds (a PING read within the
            // millisecond its HEADERS left is no later than its start: the connection would be judged silent) -, so its
            // window's end fails that stream alone.
            Pause.AtLeast(50);
            peer.SendFrame(H2Peer.Ping, 0, 0, "12345678"u8);
            bool noData = true;
            while (!resets.Contains((silent, H2Peer.Cancel)))
            {
                noData &= peer.NextFrame().Type != H2Peer.Data;
            }

            quiet = noData;
            peer.SendHeaders(expecting, false, (":status", "100"));
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(Digest(request.Body)));
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000, ResponseTimeoutMs = 300 });
        try
        {
            StreamCall call = Post(streams, upstream, Mode.Copied, body);
            Assert.True(firstHead.Wait(10_000, TestContext.Current.CancellationToken), "the expecting HEADERS never came");
            StreamCall silentCall = streams.Post(upstream, "/silent", pull: true);
            silentCall.WaitHead();
            Assert.Equal(-110, silentCall.HeadError);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(Digest(body), AnswerOf(call));
            Assert.True(quiet, "content came before the 100");
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Each expectation is its own: three requests hold their content on one connection, and the origin sends its 100s
    /// out of order - the second stream's, then the third's, then the first's -; after each 100 only that stream's
    /// content comes (the next whole request the origin reads is that stream's), and every answer is its own.
    /// </summary>
    [Fact]
    public void ReleasesEachExpectationByItsOwn100()
    {
        Platform.RequireLinuxX64();
        byte[][] bodies = [Pattern(3000), Pattern(4000), Pattern(5000)];
        var order = new ConcurrentQueue<int>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            var streams = new List<int>();
            while (streams.Count < 3)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Headers)
                {
                    streams.Add(frame.Stream);
                }
            }

            foreach (int stream in (int[])[streams[1], streams[2], streams[0]])
            {
                peer.SendHeaders(stream, false, (":status", "100"));
                H2Request request = peer.Next();
                Assert.Equal(stream, request.Stream);              // only the released stream's content came
                order.Enqueue(stream);
                peer.Respond(stream, 200, Encoding.Latin1.GetBytes($"{request.Pseudo(":path")} {Digest(request.Body)}"));
            }

            peer.WaitForClose();
        });
        using var engine = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall[] calls = [.. bodies.Select((b, i) => engine.PostBody(upstream, "POST", $"/{i}", b, false, Abi.RequestExpectContinue))];
            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].WaitHead();
                Assert.Equal(0, calls[i].HeadError);
                Assert.Equal($"/{i} {Digest(bodies[i])}", AnswerOf(calls[i]));
            }

            Assert.Equal(3, order.Count);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An upload whose answer streams (its head came first) and whose stream then fails - the server's
    /// RST_STREAM(INTERNAL_ERROR) - gives back the piece it held with that failure, the reset's code, and its reader hears it
    /// too. The server's stream window is 10 octets: the first piece fills it, the second (100 octets) waits whole.
    /// </summary>
    [Fact]
    public void GivesPiecesBackWhenItsStreamedAnswerFails()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 10));                                // a stream may send 10 octets until granted more
            peer.AutoGrant = false;
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            peer.SendHeaders(stream, false, (":status", "200"));    // the answer's head, before any content
            int got = 0;
            while (got < 10)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Data && frame.Stream == stream)
                {
                    got += frame.Payload.Length;
                }
            }

            Pause.AtLeast(100);                                     // the worker takes the second piece meanwhile
            peer.SendU32(H2Peer.RstStream, stream, H2Peer.InternalError);
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            call.WaitHead();
            Assert.Equal(200, call.Status);
            Assert.Equal(0, call.Send(Pattern(10)));
            Assert.Equal(0, call.Send(Pattern(100), last: true));
            call.WaitSent(2);
            Assert.Equal([(0, 0), (1, CodeError.Reset(H2Peer.InternalError))], call.SentPieces);
            Assert.Equal((0, CodeError.Reset(H2Peer.InternalError)), call.Read(64));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An upload whose streamed answer its caller gives up (httpasm_upstream_drain) while a piece is held: the stream is
    /// reset with CANCEL - HTTP/2 keeps its connection whatever one stream does -, the piece goes back -ECANCELED, and
    /// the answer's final status is 1 (given up, the connection kept). The server's stream window is 10 octets, as above.
    /// </summary>
    [Fact]
    public void GivesPiecesBackWhenItsAnswerIsDrained()
    {
        Platform.RequireLinuxX64();
        var resets = new ConcurrentQueue<uint>();
        var firstIn = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.RstStream && frame.Payload.Length == 4)
                {
                    resets.Enqueue(BinaryPrimitives.ReadUInt32BigEndian(frame.Payload));
                }
            };
            peer.Handshake((4, 10));
            peer.AutoGrant = false;
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            peer.SendHeaders(stream, false, (":status", "200"));
            int got = 0;
            while (got < 10)
            {
                H2Frame frame = peer.NextFrame();
                if (frame.Type == H2Peer.Data && frame.Stream == stream)
                {
                    got += frame.Payload.Length;
                }
            }

            firstIn.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port);
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            call.WaitHead();
            Assert.Equal(0, call.Send(Pattern(10)));
            Assert.Equal(0, call.Send(Pattern(100), last: true));
            Assert.True(firstIn.Wait(10_000, TestContext.Current.CancellationToken), "the first piece never came");
            call.WaitSent(1);
            Pause.AtLeast(100);                                     // the worker takes the second piece meanwhile
            Assert.Equal(0, call.Drain(1 << 20, 1000));
            Assert.Equal(1, call.WaitEnd());
            call.WaitSent(2);
            Assert.Equal([(0, 0), (1, Ecanceled)], call.SentPieces);
            Assert.True(SpinWait.SpinUntil(() => resets.Contains(H2Peer.Cancel), 5_000), "no RST_STREAM(CANCEL) came");
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A test's post: a whole body copied (httpasm_upstream_post through <see cref="StreamEngine.PostBody"/>), or
    /// an upload of known length in three pieces sent at once - each with HTTPASM_REQUEST_EXPECT_CONTINUE.</summary>
    /// <param name="streams">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="mode">How the content goes.</param>
    /// <param name="body">The content.</param>
    /// <returns>The call.</returns>
    private static StreamCall Post(StreamEngine streams, nint upstream, Mode mode, byte[] body)
    {
        if (mode == Mode.Copied)
        {
            return streams.PostBody(upstream, "POST", "/up", body, false, Abi.RequestExpectContinue);
        }

        StreamCall call = streams.PostUpload(upstream, "/up", body.Length, expect: true);
        int third = body.Length / 3;
        Assert.Equal(0, call.Send(body.AsSpan(0, third)));
        Assert.Equal(0, call.Send(body.AsSpan(third, third)));
        Assert.Equal(0, call.Send(body.AsSpan(2 * third), last: true));
        return call;
    }

    /// <summary>An answer's body as text, however it came: whole with its head (head()'s, or done()'s), or - a pulled
    /// answer whose body came after its head - read to its end.</summary>
    /// <param name="call">The call, its head come.</param>
    /// <returns>The body.</returns>
    private static string? AnswerOf(StreamCall call)
    {
        if (call.Stream == 0)
        {
            return call.WholeBody;
        }

        Assert.Equal(1, call.ReadToEnd(65536));
        return Encoding.ASCII.GetString(call.Body);
    }
}
