using System.Diagnostics;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// <see cref="UpstreamH3Tests"/>, content a caller sends in pieces (C4b): httpasm_upstream_post_upload over HTTP/3 - a known
/// length as one DATA frame, an unknown one as a frame a piece -, each piece back to its caller once the server acknowledged
/// it, or at once when it was small enough to copy; lengths broken, streams that end with pieces out, requests the server
/// rejects, answers that come first; and Expect: 100-continue, whole bodies and uploads. The test engine scribbles over every
/// piece the moment it comes back, so an octet QUIC read later would reach the origin wrong.
/// </summary>
public sealed unsafe partial class UpstreamH3Tests
{
    /// <summary>How a test hands its content to the library.</summary>
    public enum Content
    {
        /// <summary>httpasm_upstream_post: a whole body, copied.</summary>
        Copied,

        /// <summary>httpasm_upstream_post_borrowed: a whole body, lent.</summary>
        Lent,

        /// <summary>httpasm_upstream_post_upload of a known length, in three pieces.</summary>
        Upload,
    }

    /// <summary>The frames a request stream carried, in order: each one's type and length, a DATA frame's as its head said
    /// (its payload may not have come whole).</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The frames.</returns>
    private static List<(ulong Type, ulong Length)> Frames(H3Peer peer, ulong stream)
    {
        byte[] octets = peer.Raw(stream);
        var frames = new List<(ulong, ulong)>();
        int at = 0;
        while (at < octets.Length)
        {
            ulong type = Varint(octets, ref at), length = Varint(octets, ref at);
            frames.Add((type, length));
            at += (int)Math.Min(length, (ulong)(octets.Length - at));
        }

        return frames;
    }

    /// <summary>What the origin answers an upload with: the content's octets and digest, as text.</summary>
    /// <param name="body">The content.</param>
    /// <returns>The text.</returns>
    private static string Said(byte[] body) => $"{body.Length}|{UpstreamH2Tests.Digest(body)}";

    /// <summary>An answer's body as text, however it came: whole with its head, or read to its end.</summary>
    /// <param name="call">The call, its head come.</param>
    /// <returns>The body.</returns>
    private static string? TextOf(StreamCall call)
    {
        if (call.Stream == 0)
        {
            return call.WholeBody;
        }

        Assert.Equal(1, call.ReadToEnd(65536));
        return Encoding.ASCII.GetString(call.Body);
    }

    /// <summary>Every piece's return, in the order sent, with one status.</summary>
    /// <param name="count">The pieces.</param>
    /// <param name="status">The status.</param>
    /// <returns>The expected returns.</returns>
    private static (int, int)[] Back(int count, int status = 0) => [.. Enumerable.Range(0, count).Select(i => (i, status))];

    /// <summary>An origin that takes an upload and holds the client at its stream's window: its octets are kept and never
    /// consumed, so what lies past the window stays with the client.</summary>
    /// <param name="answer">The script.</param>
    /// <param name="window">The streams' window.</param>
    /// <param name="settings">Its SETTINGS, or null: it opens no control stream.</param>
    /// <returns>The origin.</returns>
    private static RawH3Origin Tight(Action<H3Peer, H3ScriptRequest> answer, int window, (ulong Id, ulong Value)[]? settings = null) =>
        new(answer, settings, p => p with { InitialMaxStreamDataBidiRemote = (ulong)window }, early: true) { Consumes = false };

    /// <summary>
    /// An upload's pieces arrive whole and in order, and go back in order with 0. A known length is content-length and one
    /// DATA frame, whatever its pieces; an unknown one sends no content-length and no Transfer-Encoding (RFC 9114 4.2), a DATA
    /// frame a piece. Pieces past what is copied, pieces copied, and one-octet ones.
    /// </summary>
    /// <param name="known">The length given, or unknown.</param>
    /// <param name="length">The body's octets.</param>
    /// <param name="piece">A piece's.</param>
    [Theory]
    [InlineData(true, 200_000, 70_000)]
    [InlineData(false, 200_000, 70_000)]
    [InlineData(true, 200_000, 7_000)]
    [InlineData(false, 200_000, 7_000)]
    [InlineData(true, 500, 1)]
    [InlineData(false, 500, 1)]
    [Requirement("RFC9114-4.1-11", "RFC9114-4.1-13#1", "RFC9114-4.2-3#1")]
    public void CarriesAnUploadInPieces(bool known, int length, int piece)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(length);
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))));
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", known ? length : null);
            int pieces = 0;
            for (int at = 0; at < length; at += piece, pieces++)
            {
                Assert.Equal(0, call.Send(body.AsSpan(at, Math.Min(piece, length - at)), last: at + piece >= length));
            }

            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            Assert.Equal(Said(body), TextOf(call));
            call.WaitSent(pieces);
            Assert.Equal(Back(pieces), call.SentPieces);
            H3Peer peer = origin.Peers()[0];
            H3ScriptRequest seen = peer.Requests[0];
            Assert.Equal(known ? $"{length}" : null, seen.Field("content-length"));
            Assert.Null(seen.Field("transfer-encoding"));
            (ulong, ulong)[] data = [.. Frames(peer, 0).Where(f => f.Type == H3.Data).Select(f => (f.Type, f.Length))];
            Assert.Equal(known ? [(0UL, (ulong)length)]
                : [.. Enumerable.Range(0, pieces).Select(i => (0UL, (ulong)Math.Min(piece, length - (i * piece))))], data);
        });
    }

    /// <summary>
    /// When a piece comes back. To an origin that hears nothing any more, a small piece still comes back at once - it was
    /// copied -, a large one does not: QUIC reads its caller's memory until the origin acknowledged it; and a small one after
    /// it waits behind it, for pieces come back in the order they were sent. Once the origin hears again they all come back
    /// with 0, and the body arrives as it was sent.
    /// </summary>
    [Fact]
    public void GivesASmallPieceBackAtOnceAndALargeOneOnceAcknowledged()
    {
        Platform.RequireLinuxX64();
        bool deaf = false;
        byte[] body = UpstreamH2Tests.Pattern(30_300);
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))))
        {
            Lose = (fromClient, _) => fromClient && Volatile.Read(ref deaf),
        };
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send(body.AsSpan(0, 100)));
            call.WaitSent(1);
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length > 0, "the request");
            Volatile.Write(ref deaf, true);
            Assert.Equal(0, call.Send(body.AsSpan(100, 100)));
            call.WaitSent(2);                                                       // nothing of it was acknowledged
            Assert.Equal(0, call.Send(body.AsSpan(200, 30_000)));
            Assert.Equal(0, call.Send(body.AsSpan(30_200), last: true));
            Assert.False(SpinWait.SpinUntil(() => call.SentPieces.Count > 2, 300), "a piece QUIC still reads came back");
            Volatile.Write(ref deaf, false);
            call.WaitHead();
            Assert.Equal(Said(body), TextOf(call));
            call.WaitSent(4);
            Assert.Equal(Back(4), call.SentPieces);
        }, Patient);
    }

    /// <summary>
    /// A lent piece comes back with the acknowledgment of its last octet, not before: a server whose window ends one octet short
    /// of the piece's end takes and acknowledges all the others - the piece stays out, its frame's head counted when its length
    /// is unknown - and gives the last one room later: then it is back.
    /// </summary>
    /// <param name="known">The upload's length given.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void KeepsAPieceUntilItsLastOctetIsAcknowledged(bool known)
    {
        Platform.RequireLinuxX64();
        byte[] octets = UpstreamH2Tests.Pattern(20_000);
        StreamCall Post(StreamEngine streams, nint upstream)
        {
            StreamCall call = streams.PostUpload(upstream, "/up", known ? 30_000 : null);
            Assert.Equal(0, call.Send(octets));
            return call;
        }

        int end = 0;                                                                // where the piece ends on its stream
        using (RawH3Origin wide = Tight((_, _) => { }, 1 << 20))                    // (every head as long here as below)
        {
            Against(wide, upstream =>
            {
                using var streams = new StreamEngine(1);
                Post(streams, upstream).WaitSent(1);
                end = wide.Peers()[0].Raw(0).Length;
            });
        }

        using RawH3Origin origin = Tight((_, _) => { }, end - 1);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = Post(streams, upstream);
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length == end - 1, "all but the last octet");
            Pause.AtLeast(200);                                                     // (acknowledged long since)
            Assert.Empty(call.SentPieces);
            origin.Do(peer => Assert.Equal(0, peer.Connection.Consumed(0, (ulong)end - 1)));
            call.WaitSent(1);
            Assert.Equal(Back(1), call.SentPieces);
            Assert.Equal(end, origin.Peers()[0].Raw(0).Length);
        });
    }

    /// <summary>
    /// Small pieces are copied only while the origin keeps up: with nothing of the stream acknowledged, a caller of 8,000-octet
    /// pieces has them back until about 256 KiB wait, and no further - then the pieces are lent, and the server's pace is the
    /// caller's. Every one arrives in the end, and once the server caught up a small piece is copied again: back at once,
    /// though nothing of it is acknowledged.
    /// </summary>
    [Fact]
    public void LendsSmallPiecesToAServerFarBehind()
    {
        Platform.RequireLinuxX64();
        const int piece = 8_000, count = 60;
        byte[] body = UpstreamH2Tests.Pattern((piece * count) + 100);
        bool deaf = false;
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))))
        {
            Lose = (fromClient, _) => fromClient && Volatile.Read(ref deaf),
        };
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            Headed(streams, upstream, "/warm");                                     // (connected first: no handshake is lost)
            Volatile.Write(ref deaf, true);
            StreamCall call = streams.PostUpload(upstream, "/up", body.Length);
            for (int i = 0; i < count; i++)
            {
                Assert.Equal(0, call.Send(body.AsSpan(i * piece, piece)));
            }

            Until(() => call.SentPieces.Count >= 32, "the pieces copied");
            Pause.AtLeast(200);
            Assert.InRange(call.SentPieces.Count, 32, 34);
            Volatile.Write(ref deaf, false);
            call.WaitSent(count);
            Volatile.Write(ref deaf, true);
            Assert.Equal(0, call.Send(body.AsSpan(piece * count), last: true));
            call.WaitSent(count + 1);
            Volatile.Write(ref deaf, false);
            call.WaitHead();
            Assert.Equal(Said(body), TextOf(call));
            Assert.Equal(Back(count + 1), call.SentPieces);
        }, Patient);
    }

    /// <summary>
    /// A small piece lent to a server far behind whose frame's head took the stream's last segment, its octets none: they go
    /// once an acknowledgment frees one, behind that head alone - though the server has caught up by then, and a small piece
    /// would be copied with a head of its own. 33 pieces of 8,000 octets are copied, two to a block and a block a segment; with
    /// the request's head 18 segments, so the 34th piece's head is the 19th: the case, beside its neighbours.
    /// </summary>
    /// <param name="segments">The segments a stream has.</param>
    [Theory]
    [InlineData(18)]
    [InlineData(19)]
    [InlineData(20)]
    public void FramesAPieceOnceWhenItsHeadWentAlone(uint segments)
    {
        Platform.RequireLinuxX64();
        const int piece = 8_000, count = 40;
        byte[] body = UpstreamH2Tests.Pattern(piece * count);
        bool deaf = false;
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))))
        {
            Lose = (fromClient, _) => fromClient && Volatile.Read(ref deaf),
        };
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            Headed(streams, upstream, "/warm");
            Volatile.Write(ref deaf, true);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            for (int i = 0; i < count; i++)
            {
                Assert.Equal(0, call.Send(body.AsSpan(i * piece, piece), last: i == count - 1));
            }

            Until(() => call.SentPieces.Count >= 33, "the pieces copied");
            Pause.AtLeast(100);
            Assert.Equal(33, call.SentPieces.Count);
            Volatile.Write(ref deaf, false);
            call.WaitHead();
            Assert.Equal((0, Said(body)), (call.HeadError, TextOf(call)));
            Assert.Equal(Enumerable.Repeat((0UL, (ulong)piece), count), Frames(origin.Peers()[0], 4).Skip(1));
            call.WaitSent(count);
            Assert.Equal(Back(count), call.SentPieces);
        }, Patient, configure: c => c->Segments = segments);
    }

    /// <summary>
    /// An upload out of pieces waits on its caller with no response window, as over HTTP/1.1 and HTTP/2: under a window of 300
    /// ms its next piece comes 800 ms later, and it is answered - after a piece that was copied, and after one that was lent
    /// and acknowledged. Meanwhile the connection answers another request.
    /// </summary>
    /// <param name="length">The first piece's octets.</param>
    [Theory]
    [InlineData(6)]
    [InlineData(20_000)]
    public void WaitsForAnUploadsNextPieceWithNoTimer(int length)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))));
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            byte[] body = UpstreamH2Tests.Pattern(length + 4);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send(body.AsSpan(0, length)));
            call.WaitSent(1);
            StreamCall get = streams.Post(upstream, "/meanwhile", pull: true);
            get.WaitHead();
            Assert.Equal(Said([]), TextOf(get));
            Pause.AtLeast(800);
            Assert.Equal((-1, 0), (call.Status, call.HeadError));
            Assert.Equal(0, call.Send(body.AsSpan(length), last: true));
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            Assert.Equal(Said(body), TextOf(call));
            Assert.Single(origin.Peers());
        }, o => o with { ResponseTimeoutMs = 300 });
    }

    /// <summary>
    /// An upload whose pieces were all copied waits on its caller at once, whatever of them the server acknowledged: under a
    /// window of 300 ms a server that hears nothing for 800 ms ends nothing - as over HTTP/2, whose frames say as little of
    /// their arrival - and hears the rest when it listens again.
    /// </summary>
    [Fact]
    public void WaitsWithNoTimerForACallerWhoseCopiesAreOnTheirWay()
    {
        Platform.RequireLinuxX64();
        bool deaf = false;
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))))
        {
            Lose = (fromClient, _) => fromClient && Volatile.Read(ref deaf),
        };
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            Headed(streams, upstream, "/warm");
            Volatile.Write(ref deaf, true);
            StreamCall call = streams.PostUpload(upstream, "/up", 9);
            Assert.Equal(0, call.Send("first "u8));
            call.WaitSent(1);
            Pause.AtLeast(800);
            Assert.Equal((-1, 0), (call.Status, call.HeadError));
            Volatile.Write(ref deaf, false);
            Until(() => origin.Peers()[0].Requests.Count == 1 && origin.Peers()[0].Raw(4).Length > 0, "the head sent again");
            Assert.Equal(0, call.Send("two"u8, last: true));
            call.WaitHead();
            Assert.Equal((0, Said("first two"u8.ToArray())), (call.HeadError, TextOf(call)));
        }, o => o with { ResponseTimeoutMs = 300 });
    }

    /// <summary>
    /// A server that stops an upload whose caller has no piece for it (STOP_SENDING) and never answers: the request, which had
    /// no window while it waited on its caller, waits on the server from then, and ends -ETIMEDOUT when the window passes.
    /// </summary>
    [Fact]
    public void TimesAnUploadTheServerStoppedWhileItWaitedOnItsCaller()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((_, _) => { }, early: true);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send("abc"u8));
            call.WaitSent(1);
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Requests.Count == 1, "the head");
            Pause.AtLeast(700);                                                     // (no window yet)
            Assert.Equal((-1, 0), (call.Status, call.HeadError));
            var clock = Stopwatch.StartNew();
            origin.Do(peer => peer.Connection.StopStream(0, H3Codes.NoError));
            call.WaitHead();
            Assert.Equal(Etimedout, call.HeadError);
            Assert.InRange(clock.ElapsedMilliseconds, 290, 5_000);
        }, o => o with { ResponseTimeoutMs = 300 });
    }

    /// <summary>
    /// A server that takes a request's content slowly is still there: a window's worth every 100 ms, for longer in all than the
    /// response window of 1,200 ms, whole or in pieces - each acknowledgment starts the window again, as an HTTP/2 server's
    /// WINDOW_UPDATE does, and the request is answered. (The response window is twelve steps long: with one of three, 300 ms, a machine
    /// that was busy elsewhere for 200 ms ended the request, on the lab three times.)
    /// </summary>
    /// <param name="content">How the content goes.</param>
    [Theory]
    [InlineData(Content.Copied)]
    [InlineData(Content.Lent)]
    [InlineData(Content.Upload)]
    public void KeepsWaitingForAServerThatTakesItsContentSlowly(Content content)
    {
        Platform.RequireLinuxX64();
        const int Window = 1_200;                                                   // (ms)
        byte[] body = UpstreamH2Tests.Pattern(200_000);
        using RawH3Origin origin = Tight((_, _) => { }, 12_000);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call;
            if (content == Content.Upload)
            {
                call = streams.PostUpload(upstream, "/up", body.Length);
                Assert.Equal(0, call.Send(body.AsSpan(0, 50_000)));
                Assert.Equal(0, call.Send(body.AsSpan(50_000), last: true));
            }
            else
            {
                call = streams.PostBody(upstream, "POST", "/up", body, content == Content.Lent, 0);
            }

            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length > 0, "the first octets");
            var clock = Stopwatch.StartNew();
            H3Peer peer = origin.Peers()[0];
            for (int consumed = 0; !peer.Ended(0) && clock.ElapsedMilliseconds < 20_000;)
            {
                Pause.AtLeast(100);
                int come = peer.Raw(0).Length;
                origin.Do(p => _ = p.Connection.Consumed(0, (ulong)(come - consumed)));
                consumed = come;
            }

            Assert.True(clock.ElapsedMilliseconds > Window * 5 / 4, $"the content came within {clock.ElapsedMilliseconds} ms: nothing was tried");
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(peer.Request(0).Body));
            origin.Do(p => p.Answer(0, "slow"u8.ToArray()));
            call.WaitHead();
            Assert.Equal((0, "slow"), (call.HeadError, TextOf(call)));
        }, o => o with { ResponseTimeoutMs = Window });
    }

    /// <summary>
    /// A server that stops acknowledging while pieces are lent has its response window run: the upload ends -ETIMEDOUT, its
    /// pieces with it - where one waiting for its caller's next piece alone would wait on.
    /// </summary>
    [Fact]
    public void TimesOutAnUploadTheServerStopsTaking()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin origin = Tight((_, _) => { }, 16_384);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(50_000)));            // (past the origin's window: never whole there)
            call.WaitHead();
            Assert.Equal(Etimedout, call.HeadError);
            call.WaitSent(1);
            Assert.Equal(Back(1, Etimedout), call.SentPieces);
        }, o => o with { ResponseTimeoutMs = 300 });
    }

    /// <summary>
    /// Empty pieces: one before the last comes back at once and is no frame; an empty last one is the FIN alone. An upload
    /// declared of length 0 is no DATA frame at all.
    /// </summary>
    /// <param name="emptyLast">The last piece is empty.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FramesEmptyPiecesAsTheyMean(bool emptyLast)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, request.Body));
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send("abc"u8));
            Assert.Equal(0, call.Send([]));
            Assert.Equal(0, call.Send("def"u8, last: !emptyLast));
            if (emptyLast)
            {
                Assert.Equal(0, call.Send([], last: true));
            }

            call.WaitHead();
            Assert.Equal("abcdef", TextOf(call));
            call.WaitSent(emptyLast ? 4 : 3);
            Assert.Equal(Back(emptyLast ? 4 : 3), call.SentPieces);
            Assert.Equal([(0UL, 3UL), (0UL, 3UL)], Frames(origin.Peers()[0], 0).Skip(1));

            // behind a lent piece an empty one waits its turn, and the end goes with it
            byte[] large = UpstreamH2Tests.Pattern(20_000);
            StreamCall after = streams.PostUpload(upstream, "/large", null);
            Assert.Equal(0, after.Send(large));
            Assert.Equal(0, after.Send([]));
            Assert.Equal(0, after.Send([], last: true));
            after.WaitHead();
            after.WaitSent(3);
            Assert.Equal(Back(3), after.SentPieces);
            Assert.Equal([(0UL, 20_000UL)], Frames(origin.Peers()[0], 4).Skip(1));

            StreamCall none = streams.PostUpload(upstream, "/none", 0);
            Assert.Equal(0, none.Send([], last: true));
            none.WaitHead();
            Assert.Equal("", TextOf(none));
            none.WaitSent(1);
            Assert.Equal("0", origin.Peers()[0].Requests[2].Field("content-length"));
            Assert.Single(Frames(origin.Peers()[0], 8));                            // HEADERS alone
        });
    }

    /// <summary>
    /// A known length holds: a piece past what is left of it, or a last piece short of it, fails the upload with -EMSGSIZE -
    /// each piece out back with it - and cancels its stream alone (H3_REQUEST_CANCELLED). What is left counts the pieces
    /// already back and the ones the server has not acknowledged yet.
    /// </summary>
    /// <param name="first">The octets of a piece sent before (0: none): copied, or lent and out.</param>
    /// <param name="longer">The next piece passes the length, or ends short of it.</param>
    [Theory]
    [InlineData(0, true)]
    [InlineData(0, false)]
    [InlineData(5_000, true)]
    [InlineData(5_000, false)]
    [InlineData(40_000, true)]
    [InlineData(40_000, false)]
    [Requirement("RFC9114-4.1.1-5#1", "RFC9114-4.1.1-2")]
    public void FailsAnUploadThatBreaksItsLength(int first, bool longer)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin origin = Tight((peer, request) =>
        {
            if (request.Path == "/after")
            {
                peer.Answer(request.Stream, "after"u8.ToArray());
            }
        }, 16_384);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", first + 10_000);
            if (first > 0)
            {
                Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(first)));
            }

            Assert.Equal(0, longer ? call.Send(UpstreamH2Tests.Pattern(10_001)) : call.Send(UpstreamH2Tests.Pattern(9_999), last: true));
            call.WaitHead();
            Assert.Equal(Emsgsize, call.HeadError);
            int pieces = first > 0 ? 2 : 1;
            call.WaitSent(pieces);
            Assert.Equal(first == 5_000 ? [(0, 0), (1, Emsgsize)] : Back(pieces, Emsgsize), call.SentPieces);
            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStreamReset && e.A == 0, "RESET_STREAM").B);
            Assert.Equal("after", TextOf(Headed(streams, upstream, "/after")));
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>A GET on a stream engine, its head come.</summary>
    /// <param name="streams">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>The call.</returns>
    private static StreamCall Headed(StreamEngine streams, nint upstream, string target)
    {
        StreamCall get = streams.Post(upstream, target, pull: true);
        get.WaitHead();
        Assert.Equal(0, get.HeadError);
        return get;
    }

    /// <summary>
    /// Every end of a stream with pieces out gives them back with that end's status: the caller's cancel (-ECANCELED, the
    /// stream reset), the server's reset (its code), the connection's end (the close's code). The server's STOP_SENDING ends
    /// the content alone: the pieces come back -ECANCELED, a later one too, and the answer still comes. The origin's window
    /// holds the content, so nothing of the pieces' ends is ever acknowledged.
    /// </summary>
    /// <param name="end">How the stream ends.</param>
    /// <param name="status">What the pieces come back with.</param>
    [Theory]
    [InlineData("cancel", Ecanceled)]
    [InlineData("reset", -(CodeError.StreamReset + H3Codes.InternalError))]
    [InlineData("stop", Ecanceled)]
    [InlineData("close", -(CodeError.ConnectionEnded + H3Codes.NoError))]
    [Requirement("RFC9114-4.1.1-1#1")]
    public void GivesPiecesBackWhenTheirStreamEnds(string end, int status)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin origin = Tight((_, _) => { }, 16_384);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(40_000)));
            Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(100)));
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length >= 16_384, "the window filled");
            Assert.Empty(call.SentPieces);
            switch (end)
            {
                case "cancel":
                    Assert.Equal(0, call.Cancel());
                    break;
                case "reset":
                    origin.Do(peer => peer.Connection.ResetStream(0, H3Codes.InternalError));
                    break;
                case "stop":
                    origin.Do(peer => peer.Connection.StopStream(0, H3Codes.NoError));
                    break;
                default:
                    origin.Do(peer => peer.Connection.Close(H3Codes.NoError, application: true));
                    break;
            }

            call.WaitSent(2);
            Assert.Equal(Back(2, status), call.SentPieces);
            if (end == "stop")
            {
                Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(100), last: true));
                call.WaitSent(3);
                Assert.Equal((2, Ecanceled), call.SentPieces[2]);
                origin.Do(peer => peer.Answer(0, "enough"u8.ToArray()));
                call.WaitHead();
                Assert.Equal((0, "enough"), (call.HeadError, TextOf(call)));
                return;
            }

            call.WaitHead();
            Assert.Equal(status, call.HeadError);
            if (end == "cancel")
            {
                Assert.Equal((ulong)H3Codes.RequestCancelled,
                    origin.Await(e => e.Kind == QuicApi.EventStreamReset && e.A == 0, "RESET_STREAM").B);
            }
        });
    }

    /// <summary>
    /// Both ways at once: the origin sends its head at the request's HEADERS and echoes each piece as it comes, and the caller
    /// reads each echo before it sends the next piece - small ones, then one past what is copied -, until the last ends both.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1-15#4")]
    public void StreamsItsAnswerWhileTheUploadGoes()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Write(request.Stream, peer.Head(request.Stream, (":status", "200")), fin: false),
            early: true);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/echo", null);
            call.WaitHead();
            Assert.Equal(200, call.Status);
            Assert.NotEqual(0, call.Stream);
            int echoed = 0;
            foreach (byte[] piece in (byte[][])["hello"u8.ToArray(), " world"u8.ToArray(), UpstreamH2Tests.Pattern(20_000)])
            {
                Assert.Equal(0, call.Send(piece));
                Until(() => origin.Peers()[0].Request(0).Body.Length == echoed + piece.Length, "the piece");
                origin.Do(peer => peer.Write(0, H3Peer.Data(peer.Request(0).Body[echoed..]), fin: false));
                echoed += piece.Length;
                while (call.Body.Length < echoed)
                {
                    Assert.Equal(0, call.Read(65536).Status);
                }
            }

            Assert.Equal(0, call.Send([], last: true));
            Until(() => origin.Peers()[0].Ended(0), "the end");
            origin.Do(peer => peer.Write(0, [], fin: true));
            Assert.Equal(1, call.ReadToEnd(64));
            Assert.Equal(origin.Peers()[0].Request(0).Body, call.Body);
            call.WaitSent(4);
            Assert.Equal(Back(4), call.SentPieces);
        });
    }

    /// <summary>
    /// An answer that ends while its upload still goes cuts the upload short (RFC 9114 4.1): the stream's side is reset
    /// (H3_REQUEST_CANCELLED), the pieces out come back -ECANCELED, and a later one too; the answer stands, and the connection
    /// serves the next request. The answer streams, or is whole at its head (a 413).
    /// </summary>
    /// <param name="headEnds">The answer's head ends it.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9114-4.1.1-5#1")]
    public void CutsTheUploadShortWhenItsAnswerEndsFirst(bool headEnds)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin origin = Tight((peer, request) =>
        {
            if (request.Path == "/next")
            {
                peer.Answer(request.Stream, "next"u8.ToArray());
            }
        }, 16_384);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", 130_000);
            Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(3_000)));
            Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(70_000)));
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length >= 16_384, "the window filled");
            origin.Do(peer => peer.Answer(0, headEnds ? [] : "done"u8.ToArray(), headEnds ? 413 : 200));
            call.WaitHead();
            Assert.Equal(headEnds ? 413 : 200, call.Status);
            call.WaitSent(2);
            Assert.Equal([(0, 0), (1, Ecanceled)], call.SentPieces);
            if (headEnds)
            {
                Assert.Equal((0, ""), (call.Stream, call.WholeBody));
            }
            else
            {
                Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(57_000), last: true));
                call.WaitSent(3);
                Assert.Equal((2, Ecanceled), call.SentPieces[2]);
                Assert.Equal("done", TextOf(call));
            }

            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStreamReset && e.A == 0, "RESET_STREAM").B);
            Assert.Equal("next", TextOf(Headed(streams, upstream, "/next")));
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// An answer that comes when every piece went but the server has not acknowledged them all: up to 1 MiB of them is copied
    /// and the pieces come back sent (0) - scribbled over at once -, the origin still receiving every octet; more than that
    /// is cancelled, and they come back -ECANCELED. A stream with small pieces alone keeps their copies the same way.
    /// </summary>
    /// <param name="length">The body's octets.</param>
    /// <param name="piece">A piece's.</param>
    /// <param name="kept">Whether the rest is kept for the origin.</param>
    [Theory]
    [InlineData(400_000, 100_000, true)]
    [InlineData(100_000, 5_000, true)]
    [InlineData(3_000_000, 1_000_000, false)]
    [Requirement("RFC9114-4.1-15#4")]
    public void SettlesPiecesStillOnTheirWayWhenItsAnswerEnds(int length, int piece, bool kept)
    {
        Platform.RequireLinuxX64();
        bool losing = false;
        byte[] body = UpstreamH2Tests.Pattern(length);
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/warm")
            {
                peer.Answer(request.Stream, []);
            }
        }, parameters: p => p with { InitialMaxStreamDataBidiRemote = 8 << 20, InitialMaxData = 16 << 20 }, early: true)
        {
            Lose = (fromClient, n) => fromClient && Volatile.Read(ref losing) && n % 3 == 0,
        };
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            Headed(streams, upstream, "/warm");
            Volatile.Write(ref losing, true);
            StreamCall call = streams.PostUpload(upstream, "/up", length);
            int pieces = 0;
            for (int at = 0; at < length; at += piece, pieces++)
            {
                Assert.Equal(0, call.Send(body.AsSpan(at, Math.Min(piece, length - at)), last: at + piece >= length));
            }

            streams.WaitTaken(upstream);                            // (every piece went: one still on the worker's stack when the answer ends is canceled)
            Until(() => origin.Peers()[0].Raw(4).Length > 0, "the request");
            origin.Do(peer => peer.Answer(4, "early"u8.ToArray()));
            call.WaitHead();
            Assert.Equal((0, "early"), (call.HeadError, TextOf(call)));
            call.WaitSent(pieces);
            if (kept)
            {
                Assert.Equal(Back(pieces), call.SentPieces);
                Until(() => origin.Peers()[0].Ended(4), "the whole request", 60);
                Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(origin.Peers()[0].Request(4).Body));
            }
            else
            {
                Assert.Contains(call.SentPieces, p => p.Status == Ecanceled);
                Assert.Equal((ulong)H3Codes.RequestCancelled,
                    origin.Await(e => e.Kind == QuicApi.EventStreamReset && e.A == 4, "RESET_STREAM").B);
            }

            Volatile.Write(ref losing, false);
            Headed(streams, upstream, "/warm");
            Assert.Single(origin.Peers());
        }, Patient);
    }

    /// <summary>What would close a connection while the content of its last request still goes on behind the answer.</summary>
    public enum Closes
    {
        /// <summary>Its keep-alive, far shorter than the content takes.</summary>
        Keepalive,

        /// <summary>The end of its lifetime.</summary>
        Lifetime,

        /// <summary>A request that comes behind the end of its lifetime, and goes over another one.</summary>
        LifetimeAndRequest,

        /// <summary>Its server's GOAWAY, right behind the answer.</summary>
        Goaway,
    }

    /// <summary>
    /// (M5's client, C5) A connection whose last request's content is on its way still, though the answer is there, is neither idle nor over: a client goes on sending what its server did not stop (RFC 9114 4.1), and the server gets the request whole
    /// over that one connection. It closes behind it: at once where its lifetime is over or a GOAWAY came, else when the keep-alive has run from the last acknowledgment on. The server takes 64 KiB every 100 ms here.
    /// (Until 2026-12-25 each of these closed the connection in the middle of the content.)
    /// </summary>
    /// <param name="what">What would close it.</param>
    /// <param name="content">How the content goes: whole, copied, or in pieces.</param>
    [Theory]
    [InlineData(Closes.Keepalive, Content.Copied)]
    [InlineData(Closes.Keepalive, Content.Upload)]
    [InlineData(Closes.Lifetime, Content.Upload)]
    [InlineData(Closes.LifetimeAndRequest, Content.Copied)]
    [InlineData(Closes.LifetimeAndRequest, Content.Upload)]
    [InlineData(Closes.Goaway, Content.Copied)]
    [InlineData(Closes.Goaway, Content.Upload)]
    [Requirement("RFC9114-4.1-15#4")]
    public void SendsTheRestOfAContentBehindItsAnswer(Closes what, Content content)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(400_000);
        using RawH3Origin origin = Tight((peer, request) =>
        {
            if (request.Path == "/next")
            {
                peer.Answer(request.Stream, "next"u8.ToArray());
            }
        }, 65_536, RawH3Origin.NoSettings);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call;
            if (content == Content.Upload)
            {
                call = streams.PostUpload(upstream, "/up", body.Length);
                Assert.Equal(0, call.Send(body.AsSpan(0, 150_000)));
                Assert.Equal(0, call.Send(body.AsSpan(150_000), last: true));
                streams.WaitTaken(upstream);
            }
            else
            {
                call = streams.PostBody(upstream, "POST", "/up", body, borrowed: false, 0);
            }

            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length >= 60_000, "the first window");
            origin.Do(peer =>
            {
                peer.Answer(0, "early"u8.ToArray());
                if (what == Closes.Goaway)
                {
                    peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 4), fin: false);
                }
            });
            call.WaitHead();
            Assert.Equal((0, "early"), (call.HeadError, TextOf(call)));

            var clock = Stopwatch.StartNew();
            H3Peer server = origin.Peers()[0];
            bool asked = false;
            for (int consumed = 0; !server.Ended(0) && clock.ElapsedMilliseconds < 20_000;)
            {
                Pause.AtLeast(100);
                int come = server.Raw(0).Length;
                origin.Do(peer => _ = peer.Connection.Consumed(0, (ulong)(come - consumed)));
                consumed = come;
                if (what == Closes.LifetimeAndRequest && !asked && clock.ElapsedMilliseconds > 250)
                {
                    asked = true;
                    Headed(streams, upstream, "/next");
                }
            }

            Assert.True(server.Ended(0), $"the server never had the whole request ({server.Raw(0).Length} octets of it): {origin.Describe()}");
            Assert.True(clock.ElapsedMilliseconds > 400, $"the content came within {clock.ElapsedMilliseconds} ms: nothing was tried");
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(server.Request(0).Body));
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));
            if (what == Closes.Keepalive)
            {
                Assert.InRange(server.ClosedBehind(0).TotalMilliseconds, 50, 4_000);    // (its keep-alive from the last acknowledgment on, and not UH2_LINGER_LEAST any more)
            }

            Assert.Equal(what == Closes.LifetimeAndRequest ? 2 : 1, origin.Peers().Count);
        }, o => o with
        {
            KeepaliveMs = what == Closes.Keepalive ? 200u : 30_000,
            LifetimeMs = what is Closes.Lifetime or Closes.LifetimeAndRequest ? 200u : 0,
        });
    }

    /// <summary>(M5's client, C5) A server that stops the rest of a content behind its answer (STOP_SENDING, RFC 9114 4.1) leaves the connection idle from then on: it closes with its keep-alive, and not with the window that a content which goes on has.</summary>
    [Fact]
    public void IdlesOnceItsServerStopsTheRest()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin origin = Tight((peer, request) => peer.Answer(request.Stream, "early"u8.ToArray()), 16_384);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostBody(upstream, "POST", "/up", UpstreamH2Tests.Pattern(200_000), borrowed: false, 0);
            call.WaitHead();
            Assert.Equal((0, "early"), (call.HeadError, TextOf(call)));
            Pause.AtLeast(300);                                             // (longer than the keep-alive: the content keeps the connection)
            Assert.Equal(1, (int)Native.UpstreamInUse(upstream));
            origin.Do(peer => peer.Connection.StopStream(0, H3Codes.NoError));
            var clock = Stopwatch.StartNew();
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));
            Assert.InRange(clock.ElapsedMilliseconds, 100, 3_000);
        }, o => o with { KeepaliveMs = 200 });
    }

    /// <summary>
    /// (M5's client, C5) A server that answers and does not take the rest of the content keeps no connection: it closes five seconds behind the last acknowledgment (UH2_LINGER_LEAST), however short the keep-alive is, for what was lost needs some round
    /// trips. This one takes one window more after two seconds, and then nothing.
    /// </summary>
    [Fact]
    public void LeavesAServerThatNeverTakesTheRest()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin origin = Tight((peer, request) => peer.Answer(request.Stream, "early"u8.ToArray()), 16_384);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostBody(upstream, "POST", "/up", UpstreamH2Tests.Pattern(200_000), borrowed: false, 0);
            call.WaitHead();
            Assert.Equal((0, "early"), (call.HeadError, TextOf(call)));
            Pause.AtLeast(2_000);
            H3Peer server = origin.Peers()[0];
            int come = server.Raw(0).Length;
            origin.Do(peer => _ = peer.Connection.Consumed(0, (ulong)come));
            Until(() => server.Raw(0).Length > come, "a little more of the content");
            var clock = Stopwatch.StartNew();
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));
            Assert.InRange(clock.ElapsedMilliseconds, 4_500, 9_000);
            Assert.False(server.Ended(0));
        }, o => o with { KeepaliveMs = 200 });
    }

    /// <summary>
    /// (M5's client, C5) A server that is gone is not waited for. Once its port refused two probes of QUIC's in a row - ICMP, which the kernel tells whoever is connected there - the rest of a content holds nobody: neither a client that stops,
    /// nor a connection past its keep-alive. This server answers at the request's head and hears nothing from then on, so some of the content is always on its way; then its process ends. (Until 2026-12-25 either waited five seconds, as
    /// for a server that is there and takes nothing: <see cref="LeavesAServerThatNeverTakesTheRest"/>.)
    /// </summary>
    /// <param name="stops">The client stops; else it goes on, and the connection closes by itself.</param>
    /// <param name="singly">Its kernel cuts no trains of datagrams, as on a route whose device adds no checksums: each of them leaves by a call of its own.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void LeavesAServerThatIsGone(bool stops, bool singly)
    {
        const int SolSocket = 1, SoNoCheck = 11;                                // (a socket without checksums gets EINVAL for a train)
        Platform.RequireLinuxX64();
        bool deaf = false;
        var origin = new RawH3Origin((peer, request) =>
        {
            peer.Answer(request.Stream, "early"u8.ToArray());
            Volatile.Write(ref deaf, true);
        }, early: true);
        using HeldPort nobody = origin.KeepPort();                              // (its port stays refused once it is gone: a socket of another test's would take the probes in)
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(origin.Port, o => o with { KeepaliveMs = 200 });
        try
        {
            using var streams = new StreamEngine(1);
            try
            {
                origin.Lose = (fromClient, _) => fromClient && Volatile.Read(ref deaf);
                StreamCall call = streams.PostBody(upstream, "POST", "/up", UpstreamH2Tests.Pattern(100_000), borrowed: false, 0);
                call.WaitHead();
                Assert.Equal((0, "early"), (call.HeadError, TextOf(call)));
                Assert.Equal(1, (int)Native.UpstreamInUse(upstream));
                if (singly)
                {
                    Assert.Equal(0, Native.SetSocketOption(OwnSocket.To(origin.Port, quic: true), SolSocket, SoNoCheck, 1, sizeof(int)));
                }
            }
            finally
            {
                origin.Dispose();
            }

            var clock = Stopwatch.StartNew();
            if (stops)
            {
                streams.Dispose();
            }
            else
            {
                Until(() => Native.UpstreamInUse(upstream) == 0, "the connection's end");
            }

            Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) One refusal proves nothing, behind an answer as well: a server whose port is nobody's for some milliseconds, again and again while the rest of a content comes, has all of it in the end, over the one connection. The
    /// connection's lifetime is over by then, so that nothing keeps it but the content. And a server that was gone for long enough and is heard again is waited for again: the client stops with the rest of the content on its way.
    /// </summary>
    /// <param name="gone">The second: the port is nobody's once, for several of QUIC's probes, and the connection has no lifetime.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OutlastsAPortThatIsNobodysForAMoment(bool gone)
    {
        Platform.RequireLinuxX64();
        for (int left = 30; !OutlastsAPort(gone, last: left == 1); left--)
        {
        }
    }

    /// <summary>One round of <see cref="OutlastsAPortThatIsNobodysForAMoment"/>: an upload whose server's port is away while the rest of the content comes.</summary>
    /// <param name="gone">Away once, for several probes; false: again and again, for some milliseconds.</param>
    /// <param name="last">The round has to show it. False: one in which a busy machine kept the port away for longer than the client has to outlast may be made again.</param>
    /// <returns>False: such a round. Two of QUIC's probes in a row met nobody (the library's UH3_REFUSED_FOR, 20 ms between them), and the client gave its server up, as it should.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The server never had the whole content though its port was away for a moment alone, or had it otherwise than over the one connection.</exception>
    private static bool OutlastsAPort(bool gone, bool last)
    {
        byte[] body = UpstreamH2Tests.Pattern(200_000);
        using RawH3Origin origin = Tight((_, _) => { }, 16_384);
        using var port = new VanishingPort(origin.Port);
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(port.Port, o => o with { KeepaliveMs = 30_000, LifetimeMs = gone ? 0u : 100 });
        try
        {
            using var streams = new StreamEngine(1);
            Thread? stops = null;
            StreamCall call = streams.PostBody(upstream, "POST", "/up", body, borrowed: false, 0);
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length >= 16_000, "the first window");
            origin.Do(peer => peer.Answer(0, "early"u8.ToArray()));
            call.WaitHead();
            Assert.Equal((0, "early"), (call.HeadError, TextOf(call)));
            Pause.AtLeast(150);                                             // (its lifetime is over)

            // A window more, and the client answers with a burst, which meets a port that is nobody's: every other one of the first six, or the second alone and what QUIC sends again after it.
            H3Peer server = origin.Peers()[0];
            var clock = Stopwatch.StartNew();
            for (int consumed = 0, windows = 0; !server.Ended(0) && clock.ElapsedMilliseconds < 20_000;)
            {
                int come = server.Raw(0).Length;
                if (come > consumed)
                {
                    windows++;
                    if (gone ? windows == 2 : windows is 2 or 4 or 6)
                    {
                        port.Vanish(gone ? 400 : 3);
                    }
                    else if (gone && windows == 5)
                    {
                        stops = new Thread(streams.Dispose) { IsBackground = true };
                        stops.Start();
                    }

                    origin.Do(peer => _ = peer.Connection.Consumed(0, (ulong)(come - consumed)));
                    consumed = come;
                }

                Pause.AtLeast(40);
                if (!gone && !server.Ended(0) && Native.UpstreamInUse(upstream) == 0)
                {
                    break;                                                  // (the client gave the content up: nothing else kept the connection)
                }
            }

            port.AssertNoFailure();                                         // (first: what follows is not to be had without a port)
            Assert.Equal(gone, stops is not null);
            Assert.True(stops?.Join(10_000) ?? true, "the stop never ended");
            if (!gone && !last && !server.Ended(0) && port.LongestMs >= 20)
            {
                return false;
            }

            Assert.True(server.Ended(0), $"the server never had the whole request ({server.Raw(0).Length} octets of it) though its port was away for {port.LongestMs} ms at the most: {origin.Describe()}");
            Assert.True(port.Gaps >= (gone ? 1 : 3), $"the port was nobody's {port.Gaps} times: nothing was tried");
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(server.Request(0).Body));
            Assert.Single(origin.Peers());
            origin.AssertNoFailure();
            return true;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (M5's client, C5) A socket keeps the refusal of a datagram until it is asked next, and a worker that the machine holds up asks late. So it is not the time between two refusals that tells a second probe from the rest of a burst, but
    /// when the datagram left. Here the rest of a content whose answer came early goes into the void in two bursts of one turn, between which the worker stands still for 40 ms, twice UH3_REFUSED_FOR: that turn reads the first one's refusal, by
    /// a clock that it read before it stood still, and the next turn, 40 ms later by the same clock, the second one's. Then the server's port is back, before any probe left, and the server has the whole request in the end. (Until 2026-12-27
    /// the client gave such a content up.)
    /// </summary>
    /// <remarks>
    /// Nothing here goes by the clock but those 40 ms. The worker is held in the callbacks of four requests that are cancelled, each until the next cancel is posted, so that they come in the order of a worker's turn: what its sockets have, what
    /// other threads posted to it, its timers. In the first one the server opens its window, and its port vanishes behind that datagram; the second ends that turn; the third stands between the first burst (the window is read) and the second
    /// (the pacer lets it go); the fourth, behind the reading of the second refusal, brings the port back. Where something else had woken the worker just before the first of them, they come one turn later, and the port may be back too late
    /// for a probe, which then counts, as it should: hence three rounds.
    /// </remarks>
    [Fact]
    public void TakesTheRefusalsOfOneBurstForOne()
    {
        Platform.RequireLinuxX64();
        for (int left = 3; !OutlastsALateLook(last: left == 1); left--)
        {
        }
    }

    /// <summary>
    /// (M5's client, C5) Over a network that takes its time the refusals of one burst come one by one, and the client reads the second after the first. Both are of datagrams that had left before either was read, so they say one thing. Here the
    /// client is silent - its server has what its window has room for, and acknowledged it - when the kernel tells its socket of two refusals, 30 ms apart (<see cref="OwnSocket.Refuse"/>). Then the server goes on, and has the whole request in the
    /// end. (<see cref="TakesTheRefusalsOfOneBurstForOne"/> has those that a worker reads late.)
    /// </summary>
    [Fact]
    public void TakesRefusalsThatComeOneByOneForOne()
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(60_000);
        using RawH3Origin origin = Tight((_, _) => { }, 16_384);
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(origin.Port, o => o with { KeepaliveMs = 30_000, LifetimeMs = 100 });
        try
        {
            using var engine = new H2Engine(1);
            H2Call call = engine.Send(upstream, "POST", "/up", body: body);
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length >= 16_000, "the first window");
            H3Peer server = origin.Peers()[0];
            origin.Do(peer => peer.Answer(0, "early"u8.ToArray()));
            call.Wait();
            Assert.Equal((0, "early"), (call.Error, call.BodyText));
            Pause.AtLeast(200);                                                 // (its lifetime is over: nothing but the content keeps the connection. And each side has the other's last acknowledgment)

            int socket = OwnSocket.To(origin.Port, quic: true);
            for (int i = 0; i < 2; i++)
            {
                OwnSocket.Refuse(socket);
                Pause.AtLeast(30);
            }

            var clock = Stopwatch.StartNew();
            for (int consumed = 0; !server.Ended(0) && clock.ElapsedMilliseconds < 10_000; Pause.AtLeast(2))
            {
                int come = server.Raw(0).Length;
                if (come > consumed)
                {
                    origin.Do(peer => _ = peer.Connection.Consumed(0, (ulong)(come - consumed)));
                    consumed = come;
                }
            }

            Assert.True(server.Ended(0), $"the server never had the whole request ({server.Raw(0).Length} octets of it) though it was there all the time: {origin.Describe()}");
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(server.Request(0).Body));
            Assert.Single(origin.Peers());
            origin.AssertNoFailure();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>One round of <see cref="TakesTheRefusalsOfOneBurstForOne"/>.</summary>
    /// <param name="last">The round has to show it.</param>
    /// <returns>False: the client gave the content up, and there are rounds left.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The client gave the content up in the last round, or something else failed.</exception>
    private static bool OutlastsALateLook(bool last)
    {
        const int Window = 200_000;
        byte[] body = UpstreamH2Tests.Pattern(Window + 20_000);                 // (a burst is ten datagrams: two of them end the content, and nothing but a probe would leave behind them)
        using RawH3Origin origin = Tight((_, _) => { }, Window);
        using var port = new VanishingPort(origin.Port);
        using var silent = new RawUpstream((socket, _) => RawUpstream.WaitForClose(socket));
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(port.Port, o => o with { KeepaliveMs = 30_000, LifetimeMs = 100 }), quiet = TestProxy.Upstream(silent.Port);
        ManualResetEventSlim[] held = [new(), new(), new(), new()], posted = [new(), new(), new(), new()];
        bool back = false;
        try
        {
            using var engine = new H2Engine(1);
            H2Call[] cancelled = [.. held.Select((stand, i) => engine.Send(quiet, "GET", "/silent", then: _ =>
            {
                stand.Set();                                                    // (on the worker, which stands still until this returns)
                posted[i].Wait(5_000);
                if (i == 2)
                {
                    Pause.AtLeast(40);
                }
                else if (i == 3)
                {
                    back = port.Return();
                }
            }))];
            H2Call call = engine.Send(upstream, "POST", "/up", body: body);
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length >= Window - 100, "the first window");
            H3Peer server = origin.Peers()[0];
            origin.Do(peer => peer.Answer(0, "early"u8.ToArray()));
            call.Wait();
            Assert.Equal((0, "early"), (call.Error, call.BodyText));
            Pause.AtLeast(150);                                                 // (its lifetime is over: nothing but the content keeps the connection. And the worker sleeps)

            for (int i = 0; i < 4; i++)
            {
                Assert.Equal(0, engine.Cancel(cancelled[i]));
                if (i > 0)
                {
                    posted[i - 1].Set();                                        // (the worker finds this cancel as soon as it goes on)
                }

                Assert.True(held[i].Wait(5_000), $"the worker never came to cancel {i}");
                if (i == 0)
                {
                    port.Vanish(20_000);
                    origin.Do(peer => _ = peer.Connection.Consumed(0, Window));
                    Until(() => port.Away, "the port's vanishing");
                }
            }

            posted[3].Set();
            bool whole = SpinWait.SpinUntil(() => server.Ended(0), last ? 20_000 : 3_000);      // (a client that gave up says so into the void: nobody hears it)
            port.AssertNoFailure();
            Assert.True(back, "the port did not come back");
            Assert.Equal(1, port.Gaps);
            if (!last && !whole)
            {
                return false;
            }

            Assert.True(whole, $"the server never had the whole request ({server.Raw(0).Length} octets of it) though its port was back before any probe left: {origin.Describe()}");
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(server.Request(0).Body));
            Assert.Single(origin.Peers());
            origin.AssertNoFailure();
            return true;
        }
        finally
        {
            Array.ForEach(posted, each => each.Set());                          // (a worker still in a callback goes on)
            Native.UpstreamDestroy(upstream);
            Native.UpstreamDestroy(quiet);
        }
    }

    /// <summary>
    /// A request the server says it did not process (H3_REQUEST_REJECTED, RFC 9114 4.1.1) goes again, an upload only while
    /// none of its pieces went back: then on a new stream, whole, from its first piece. The rejection stops both directions,
    /// in either order: a STOP_SENDING with that code read first gives no piece back. Once a piece went back the body cannot
    /// go again, and the upload ends -EAGAIN: (C5) its caller may send it again, and hears so, by a GOAWAY that leaves the stream out as well.
    /// </summary>
    /// <param name="stopFirst">The STOP_SENDING goes before the reset.</param>
    /// <param name="pieceBack">A small piece went first, and back.</param>
    /// <param name="leftOut">No rejection comes, but a GOAWAY from this stream on.</param>
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(false, true, true)]
    [Requirement("RFC9114-4.1.1-6#3")]
    public void SendsARejectedUploadAgainWhileNoPieceWentBack(bool stopFirst, bool pieceBack, bool leftOut)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(60_000);
        using RawH3Origin origin = Tight((_, _) => { }, 16_384, leftOut ? RawH3Origin.NoSettings : null);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", body.Length);
            int first = pieceBack ? 1_000 : 30_000;
            Assert.Equal(0, call.Send(body.AsSpan(0, first)));
            Assert.Equal(0, call.Send(body.AsSpan(first), last: true));
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Raw(0).Length >= 16_384, "the window filled");
            origin.Do(peer =>
            {
                if (leftOut)
                {
                    peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 0), fin: false);
                    return;
                }

                if (stopFirst)
                {
                    peer.Connection.StopStream(0, H3Codes.RequestRejected);
                    peer.Flush();
                }

                peer.Connection.ResetStream(0, H3Codes.RequestRejected);
                peer.Connection.StopStream(0, H3Codes.RequestRejected);
                peer.Connection.AutoConsume = true;                                 // (from here on the origin takes all that comes)
            });
            if (pieceBack)
            {
                call.WaitHead();
                Assert.Equal(Eagain, call.HeadError);
                call.WaitSent(2);
                Assert.Equal(0, call.SentPieces[0].Status);
                Assert.True(call.SentPieces[1].Status < 0);
                Assert.Empty(origin.Peers()[0].Raw(4));
                return;
            }

            Until(() => origin.Peers()[0].Ended(4), "the upload again");
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(origin.Peers()[0].Request(4).Body));
            origin.Do(peer => peer.Answer(4, "again"u8.ToArray()));
            call.WaitHead();
            Assert.Equal((0, "again"), (call.HeadError, TextOf(call)));
            call.WaitSent(2);
            Assert.Equal(Back(2), call.SentPieces);
        });
    }

    /// <summary>
    /// A client whose QUIC configuration gives a stream few segments (config.segments): what finds none free waits for an
    /// acknowledgment and goes then - a whole body behind its head, an upload's pieces one by one, copied or lent. A lent
    /// piece of an unknown length needs two, its frame's head going and its octets a turn later: framed once all the same.
    /// </summary>
    /// <param name="segments">The segments a stream has.</param>
    /// <param name="known">The upload's length given.</param>
    [Theory]
    [InlineData(1, true)]
    [InlineData(1, false)]
    [InlineData(2, true)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    public void WaitsForASegmentToSendMore(uint segments, bool known)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))));
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            byte[] body = UpstreamH2Tests.Pattern(120_000);
            StreamCall whole = streams.Post(upstream, "/whole", pull: true, body: body, lent: true);
            whole.WaitHead();
            Assert.Equal(Said(body), TextOf(whole));
            StreamCall call = streams.PostUpload(upstream, "/up", known ? body.Length : null);
            int[] sizes = [100, 30_000, 200, 30_000, 59_700];                       // (small, large, small behind a large one)
            int at = 0;
            foreach (int size in sizes)
            {
                Assert.Equal(0, call.Send(body.AsSpan(at, size), last: at + size == body.Length));
                at += size;
            }

            call.WaitHead();
            Assert.Equal((0, Said(body)), (call.HeadError, TextOf(call)));
            call.WaitSent(5);
            Assert.Equal(Back(5), call.SentPieces);
            if (!known)
            {
                Assert.Equal(sizes.Select(s => (0UL, (ulong)s)), Frames(origin.Peers()[0], 4).Skip(1));
            }
        }, configure: c => c->Segments = segments);
    }

    /// <summary>
    /// Uploads through a network that loses one datagram in seven both ways: twenty at once, of known and unknown lengths up to
    /// 150 KB, in pieces of 1 to 40,000 octets - copied and lent, in any order -, each answered with its own digest and every
    /// piece back in order.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-4#1")]
    public void CarriesUploadsThroughLoss()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes(Said(request.Body))))
        {
            Lose = OneInSeven(4),
        };
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            var random = new Random(4);
            List<(StreamCall Call, byte[] Body, int Pieces)> calls = [];
            for (int i = 0; i < 20; i++)
            {
                byte[] body = UpstreamH2Tests.Pattern(random.Next(1, 150_000));
                StreamCall call = streams.PostUpload(upstream, $"/{i}", i % 2 == 0 ? body.Length : null);
                int pieces = 0;
                for (int at = 0; at < body.Length; pieces++)
                {
                    int size = Math.Min(random.Next(3) == 0 ? random.Next(1, 40_000) : random.Next(1, 6_000), body.Length - at);
                    Assert.Equal(0, call.Send(body.AsSpan(at, size), last: at + size == body.Length));
                    at += size;
                }

                calls.Add((call, body, pieces));
            }

            foreach ((StreamCall call, byte[] body, int pieces) in calls)
            {
                Assert.True(SpinWait.SpinUntil(() => call.HeadOver, 60_000), $"no head\n{origin.Describe()}");
                Assert.True(call.HeadError == 0, $"head {call.HeadError}\n{origin.Describe()}");
                Assert.Equal(Said(body), TextOf(call));
                call.WaitSent(pieces);
                Assert.Equal(Back(pieces), call.SentPieces);
            }
        }, Patient);
    }

    /// <summary>Uploads of known and unknown lengths to the library's own HTTP/3 server, eight at once, in pieces that are
    /// copied, lent, and both.</summary>
    [Fact]
    public void UploadsToTheLibrarysOwnServer()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var server = new TestServer(H3ClientTests.Echo, workers: 2, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(server.Port);
        try
        {
            using var streams = new StreamEngine(1);
            var calls = new List<(StreamCall Call, byte[] Body, int Pieces)>();
            for (int i = 0; i < 8; i++)
            {
                byte[] body = UpstreamH2Tests.Pattern(50_000 + (i * 40_000));
                StreamCall call = streams.PostUpload(upstream, "/echo", i % 2 == 0 ? body.Length : null);
                int size = i < 4 ? 3_000 : 60_000, pieces = 0;
                for (int at = 0; at < body.Length; at += size, pieces++)
                {
                    Assert.Equal(0, call.Send(body.AsSpan(at, Math.Min(size, body.Length - at)), last: at + size >= body.Length));
                }

                calls.Add((call, body, pieces));
            }

            foreach ((StreamCall call, byte[] body, int pieces) in calls)
            {
                call.WaitHead();
                Assert.Equal((0, 200), (call.HeadError, call.Status));
                Assert.Equal(1, call.Stream == 0 ? 1 : call.ReadToEnd(100_000));
                Assert.Equal(UpstreamH2Tests.Digest(body),
                    UpstreamH2Tests.Digest(call.Stream == 0 ? Encoding.Latin1.GetBytes(call.WholeBody ?? "") : call.Body));
                call.WaitSent(pieces);
                Assert.Equal(Back(pieces), call.SentPieces);
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    // ---- Expect: 100-continue ----

    /// <summary>A request that expects 100 (Continue), posted as a test asks: an upload's three pieces at once after it.</summary>
    /// <param name="streams">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="content">How the content goes.</param>
    /// <param name="body">The content.</param>
    /// <returns>The call.</returns>
    private static StreamCall Expecting(StreamEngine streams, nint upstream, Content content, byte[] body)
    {
        if (content != Content.Upload)
        {
            return streams.PostBody(upstream, "POST", "/up", body, content == Content.Lent, Abi.RequestExpectContinue);
        }

        StreamCall call = streams.PostUpload(upstream, "/up", body.Length, expect: true);
        int third = body.Length / 3;
        Assert.Equal(0, call.Send(body.AsSpan(0, third)));
        Assert.Equal(0, call.Send(body.AsSpan(third, third)));
        Assert.Equal(0, call.Send(body.AsSpan(2 * third), last: true));
        return call;
    }

    /// <summary>
    /// Expect: 100-continue holds a request's content (RFC 9110 10.1.1): the origin has the HEADERS alone - not even the DATA
    /// frame's head - until its 100, or until the upstream's expect_timeout_ms passed, and then the content, whole. An
    /// upload's caller hears first that its body may come (on_sent without a piece), then has its pieces back in order. A
    /// 103 before the 100 changes nothing.
    /// </summary>
    /// <param name="content">How the content goes.</param>
    /// <param name="says100">The origin sends a 103, then a 100; else the window passes.</param>
    [Theory]
    [InlineData(Content.Copied, true)]
    [InlineData(Content.Lent, true)]
    [InlineData(Content.Upload, true)]
    [InlineData(Content.Copied, false)]
    [InlineData(Content.Lent, false)]
    [InlineData(Content.Upload, false)]
    [Requirement("RFC9110-10.1.1-11.2")]
    public void HoldsTheContentUntilThe100(Content content, bool says100)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(90_000);
        using var origin = new RawH3Origin((_, _) => { }, early: true);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            var clock = Stopwatch.StartNew();
            StreamCall call = Expecting(streams, upstream, content, body);
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Requests.Count == 1, "the head");
            H3Peer peer = origin.Peers()[0];
            Assert.Equal("100-continue", peer.Requests[0].Field("expect"));
            if (says100)
            {
                Pause.AtLeast(200);
                Assert.Single(Frames(peer, 0));                                     // HEADERS, nothing after
                origin.Do(p => p.Write(0, p.Head(0, (":status", "103"), ("link", "</a>")), fin: false));
                Pause.AtLeast(100);
                Assert.Single(Frames(peer, 0));
                Assert.Empty(call.SentPieces);
                origin.Do(p => p.Write(0, p.Head(0, (":status", "100")), fin: false));
            }

            Until(() => peer.Ended(0), "the content");
            if (!says100)
            {
                Assert.True(clock.ElapsedMilliseconds >= 290, $"the content went after {clock.ElapsedMilliseconds} ms");
            }

            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(peer.Request(0).Body));
            Assert.Equal([(0UL, 90_000UL)], Frames(peer, 0).Skip(1));
            origin.Do(p => p.Answer(0, "taken"u8.ToArray()));
            call.WaitHead();
            Assert.Equal((0, "taken"), (call.HeadError, TextOf(call)));
            if (content == Content.Upload)
            {
                call.WaitSent(4);
                Assert.Equal([(-1, 0), .. Back(3)], call.SentPieces);
            }
        }, o => o with { ExpectTimeoutMs = says100 ? 30_000u : 300 });
    }

    /// <summary>
    /// A final answer before the 100 refuses the content: none of it goes, an upload's pieces come back -ECANCELED, the
    /// answer is delivered - all of it at once, or its body later -, the stream's side is reset, and the connection serves
    /// the next request - where HTTP/1.1 has to close it.
    /// </summary>
    /// <param name="content">How the content goes.</param>
    /// <param name="later">The answer's body comes after its head.</param>
    [Theory]
    [InlineData(Content.Copied, false)]
    [InlineData(Content.Lent, false)]
    [InlineData(Content.Upload, false)]
    [InlineData(Content.Copied, true)]
    [InlineData(Content.Upload, true)]
    public void RefusesTheContentWhenAFinalAnswerComesFirst(Content content, bool later)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (!later || request.Path != "/up")
            {
                peer.Answer(request.Stream, "no"u8.ToArray(), request.Path == "/up" ? 417 : 200);
                return;
            }

            peer.Write(request.Stream, peer.Head(request.Stream, (":status", "417")), fin: false);
        }, early: true);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = Expecting(streams, upstream, content, UpstreamH2Tests.Pattern(90_000));
            if (later)
            {
                Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Requests.Count == 1, "the head");
                Pause.AtLeast(100);                                                 // (the 417's head is there, and nothing goes)
                origin.Do(peer => peer.Write(0, H3Peer.Data("no"u8.ToArray())));
            }

            call.WaitHead();
            Assert.Equal((0, 417, "no"), (call.HeadError, call.Status, TextOf(call)));
            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStreamReset && e.A == 0, "RESET_STREAM").B);
            Assert.Single(Frames(origin.Peers()[0], 0));
            if (content == Content.Upload)
            {
                call.WaitSent(3);
                Assert.Equal(Back(3, Ecanceled), call.SentPieces);
            }

            Assert.Equal("no", TextOf(Headed(streams, upstream, "/next")));
            Assert.Single(origin.Peers());
        }, o => o with { ExpectTimeoutMs = 30_000 });
    }
}
