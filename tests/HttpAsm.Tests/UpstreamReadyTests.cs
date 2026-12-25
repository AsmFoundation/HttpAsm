using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) Reads of a streamed answer that wait while octets come, over HTTP/2 and HTTP/3 (uh2.asm's uh2_ready): a plain read is answered as the
/// connection's turn ends, with everything the turn brought for it, where the first frame's octets alone had answered it and the rest were copied twice. An origin of the tests'
/// own sends what one turn brings: one write of several frames, or datagrams that all come while the worker is held.
/// </summary>
/// <remarks>That the worker took a read before the frames came is a second request's word: posted after the read, on the same worker, it reaches the origin after it.</remarks>
public sealed class UpstreamReadyTests
{
    /// <summary>-ECONNRESET: the stream's connection was lost.</summary>
    private const int Econnreset = -104;

    /// <summary>One HTTP/2 frame (RFC 9113 4.1).</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="payload">Its payload.</param>
    /// <returns>The frame's octets.</returns>
    private static byte[] Frame(int type, int flags, int stream, params byte[] payload)
    {
        byte[] frame = new byte[9 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame, ((uint)payload.Length << 8) | (uint)type);
        frame[4] = (byte)flags;
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(5), stream);
        payload.CopyTo(frame, 9);
        return frame;
    }

    /// <summary>One DATA frame.</summary>
    /// <param name="stream">Its stream.</param>
    /// <param name="octets">Its octets, all <paramref name="with"/>.</param>
    /// <param name="with">What fills it.</param>
    /// <param name="end">END_STREAM.</param>
    /// <returns>The frame's octets.</returns>
    private static byte[] Data(int stream, int octets, byte with = 1, bool end = false) =>
        Frame(H2Peer.Data, end ? H2Peer.EndStream : 0, stream, [.. Enumerable.Repeat(with, octets)]);

    /// <summary>
    /// One turn brings several streams' frames. Each plain read that waits is answered once, with all of its stream's, in the frames' order; one whose room is full, at once. A stream
    /// without a read holds its own, a fill read goes on waiting, and so does a plain one that got an empty DATA alone.
    /// </summary>
    [Fact]
    public void AnswersEachPlainReadWithAllTheTurnBrought()
    {
        Platform.RequireLinuxX64();
        var seen = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            var s = new Dictionary<string, int>();
            for (int i = 0; i < 6; i++)
            {
                H2Request request = peer.Next();
                s[request.Pseudo(":path")] = request.Stream;
                peer.SendHeaders(request.Stream, false, (":status", "200"));
            }

            int marker = peer.Next().Stream;                        // every read was taken
            peer.SendRaw([.. Data(s["/none"], 1_000), .. Data(s["/two"], 3_000, 1), .. Data(s["/empty"], 0), .. Data(s["/fill"], 4_000), .. Data(s["/full"], 5),
                .. Data(s["/two"], 2_000, 2), .. Data(s["/one"], 700), .. Data(s["/two"], 1_000, 3)]);
            Assert.True(seen.Wait(10_000), "the test never saw the first turn's answers");
            peer.SendRaw([.. Data(s["/empty"], 7, end: true), .. Data(s["/fill"], 46_000 - 32_768), .. Data(s["/fill"], 16_384), .. Data(s["/fill"], 16_384, end: true)]);
            peer.Respond(marker, 200, "marked"u8.ToArray());
            foreach (string path in new[] { "/none", "/two", "/one", "/full" })
            {
                peer.SendData(s[path], [], true);
            }

            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            Dictionary<string, StreamCall> calls = new[] { "/none", "/two", "/one", "/full", "/fill", "/empty" }.ToDictionary(path => path, path =>
            {
                StreamCall call = streams.Post(upstream, path, pull: true);
                call.WaitHead();
                return call;
            });
            Assert.Equal(0, calls["/two"].StartRead(100_000));
            Assert.Equal(0, calls["/one"].StartRead(100_000));
            Assert.Equal(0, calls["/full"].StartRead(5));
            Assert.Equal(0, calls["/fill"].StartRead(50_000, fill: true));
            Assert.Equal(0, calls["/empty"].StartRead(100));
            StreamCall marker = streams.PostWhole(upstream, "/marker");
            Assert.Equal((6_000, 0), calls["/two"].WaitRead());
            Assert.Equal((700, 0), calls["/one"].WaitRead());
            Assert.Equal((5, 0), calls["/full"].WaitRead());
            Assert.Equal((1_000, 0), calls["/none"].Read(5_000));
            Assert.Empty(calls["/fill"].Calls);
            Assert.Empty(calls["/empty"].Calls);
            seen.Set();
            Assert.Equal((7, 1), calls["/empty"].WaitRead());
            Assert.Equal((50_000, 1), calls["/fill"].WaitRead());
            marker.WaitHead();
            Assert.Equal("marked", marker.WholeBody);
            foreach (string path in new[] { "/none", "/two", "/one", "/full" })
            {
                Assert.Equal((0, 1), calls[path].Read(10));
                Assert.Equal(1, calls[path].WaitEnd());
            }

            Assert.Equal([.. Enumerable.Repeat((byte)1, 3_000), .. Enumerable.Repeat((byte)2, 2_000), .. Enumerable.Repeat((byte)3, 1_000)], calls["/two"].Body);
            Assert.Equal([(6_000, 0), (0, 1)], calls["/two"].Calls.Select(c => (c.Length, c.Status)));
            Assert.All(calls.Values.SelectMany(c => c.Calls), c => Assert.True(c.InReadBuffer, "an on_body call outside the read's buffer"));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A body whose last octets come in the same turn as others ends its read with all of them, in one answer.</summary>
    [Fact]
    public void EndsAPlainReadWithTheTurnsLastOctets()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"));
            int marker = peer.Next().Stream;
            peer.SendRaw([.. Data(s, 300), .. Data(s, 200, end: true)]);
            peer.Respond(marker, 200, []);
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/last", pull: true);
            call.WaitHead();
            Assert.Equal(0, call.StartRead(1_000));
            streams.PostWhole(upstream, "/marker").WaitHead();
            Assert.Equal((500, 1), call.WaitRead());
            Assert.Equal(1, call.WaitEnd());
            Assert.Single(call.Calls);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A stream that fails in the turn that brought octets for its plain read: the read is answered with them, and the next one hears the failure, as when they had come in
    /// turns of their own. A fill read, short of its room, hears the failure at once, and what it held is lost.
    /// </summary>
    /// <param name="how">"reset": the server resets the stream; "past": its last frame goes past the content-length; "closed": the server hangs up.</param>
    /// <param name="fill">A fill read.</param>
    [Theory]
    [InlineData("reset", false)]
    [InlineData("reset", true)]
    [InlineData("past", false)]
    [InlineData("past", true)]
    [InlineData("closed", false)]
    [InlineData("closed", true)]
    public void AnswersAPlainReadBeforeItsStreamsFailure(string how, bool fill)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "600"));
            int marker = peer.Next().Stream;
            peer.Respond(marker, 200, []);
            peer.Sync();                                            // (its answer out of the way: a hang-up would lose it)
            peer.SendRaw(how switch
            {
                "reset" => [.. Data(s, 400), .. Data(s, 100), .. Frame(H2Peer.RstStream, 0, s, 0, 0, 0, 2)],
                "past" => [.. Data(s, 400), .. Data(s, 100), .. Data(s, 101)],
                _ => [.. Data(s, 400), .. Data(s, 100)],
            });
            if (how != "closed")
            {
                peer.WaitForClose();
            }
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            int failure = how switch
            {
                "reset" => CodeError.Reset(H2Peer.InternalError),
                "past" => -(0x3000 + 18),                           // (HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
                _ => Econnreset,
            };
            StreamCall call = streams.Post(upstream, "/fails", pull: true);
            call.WaitHead();
            Assert.Equal(0, call.StartRead(1_000, fill));
            streams.PostWhole(upstream, "/marker").WaitHead();
            if (!fill)
            {
                Assert.Equal((500, 0), call.WaitRead());
                Assert.Equal(0, call.StartRead(1_000));
            }

            Assert.Equal((0, failure), call.WaitRead());
            Assert.Equal(failure, call.WaitEnd());
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Over HTTP/3 a turn is a batch of datagrams, each with some 1,200 octets of the body. Eight that came while the worker was held - in another answer's head() - answer the
    /// read once, with all of them.
    /// </summary>
    [Fact]
    public void AnswersAPlainReadWithABatchOfDatagrams()
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(9_000);
        var sent = new ManualResetEventSlim();
        ulong first = 0;
        using var origin = new RawH3Origin((peer, request) =>
        {
            peer.Write(request.Stream, peer.Head(request.Stream, (":status", "200")), fin: false);
            if (request.Path == "/body")
            {
                first = request.Stream;
            }
        }, settings: RawH3Origin.NoSettings);
        using var config = new H3UpstreamConfig();
        nint upstream = config.Upstream(origin.Port);
        try
        {
            using var streams = new StreamEngine(workers: 1);
            StreamCall call = streams.Post(upstream, "/body", pull: true);
            call.WaitHead();
            Assert.Equal(0, call.StartRead(100_000));
            var held = new ManualResetEventSlim();
            StreamCall holds = streams.Post(upstream, "/holds", pull: true, onStream: _ =>
            {
                held.Set();
                sent.Wait(10_000);
            });
            Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken), "the second answer's head never came");
            origin.Do(peer => peer.Write(first, H3Peer.Data(body), fin: false));
            sent.Set();
            Assert.Equal((body.Length, 0), call.WaitRead());
            Assert.Equal(body, call.Body);
            origin.Do(peer =>
            {
                peer.Write(first, [], fin: true);
                peer.Write(first + 4, [], fin: true);
            });
            Assert.Equal((0, 1), call.Read(10));
            Assert.Equal(1, holds.ReadToEnd(10));
            Assert.Equal(1, call.WaitEnd());
            origin.AssertNoFailure();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
