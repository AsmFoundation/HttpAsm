using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A request over HTTP/2 hears which error code ended it, and whose that was (httpasm.h's HTTPASM_ERROR_STREAM_RESET, _CONNECTION_ENDED and _PROTOCOL): the server's for the stream, its GOAWAY's once the
/// connection is over, or the one that the client gave a server which broke a rule. And one whose answer began never goes again, whatever the server says of it. Which rule has which code is
/// <see cref="UpstreamH2Tests"/>' to say, and HTTP/3's codes are among <see cref="UpstreamH3Tests"/>.
/// </summary>
public sealed class UpstreamErrorCodeTests
{
    /// <summary>A server's RST_STREAM is told with its code, one of RFC 9113 7's or none - past what has room as that number -, to a request whose answer comes whole and to one whose answer streams; and the connection goes on.</summary>
    [Fact]
    [Requirement("RFC9113-7-5#1")]
    public void TellsTheCodeOfAReset()
    {
        Platform.RequireLinuxX64();
        uint[] codes = [H2Peer.NoError, H2Peer.ProtocolError, H2Peer.InternalError, H2Peer.Cancel, 0xb, 0xc, 0x20, 0x7FFE, 0x7FFF, 0x8000, 0x10000, uint.MaxValue];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") is not "/ok" and var path)
                {
                    peer.SendU32(H2Peer.RstStream, request.Stream, uint.Parse(path.AsSpan(1), CultureInfo.InvariantCulture));
                }
                else
                {
                    peer.Respond(request.Stream, 200, "ok"u8.ToArray());
                }
            }
        });
        using var engine = new StreamEngine(workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            foreach (uint code in codes)
            {
                StreamCall whole = engine.PostWhole(upstream, $"/{code}"), streamed = engine.Post(upstream, $"/{code}", pull: true);
                whole.WaitHead();
                streamed.WaitHead();
                Assert.Equal((code, CodeError.Reset(code), CodeError.Reset(code)), (code, whole.HeadError, streamed.HeadError));
            }

            StreamCall next = engine.PostWhole(upstream, "/ok");
            next.WaitHead();
            Assert.Equal("ok", next.WholeBody);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that ends its connection under requests says why with a GOAWAY, and they hear that code however the end itself shows - a close, a reset -, the last one's where it sent two: a request that waits for its answer, a
    /// reader in the middle of one behind the octets that came, an upload that waits for room, its piece with it. A server that says nothing leaves -ECONNRESET, and a GOAWAY alone ends nothing.
    /// </summary>
    /// <param name="how">What the server does.</param>
    /// <param name="error">What the requests hear.</param>
    [Theory]
    [InlineData("closes", -104)]
    [InlineData("says CALM, closes", -(CodeError.ConnectionEnded + 0xb))]
    [InlineData("says CALM, resets", -(CodeError.ConnectionEnded + 0xb))]
    [InlineData("says NO_ERROR, closes", -CodeError.ConnectionEnded)]
    [InlineData("says NO_ERROR, then CALM, closes", -(CodeError.ConnectionEnded + 0xb))]
    [InlineData("says CALM, breaks a rule", -(CodeError.Protocol + 0x1))]
    public void TellsWhyTheConnectionEnded(string how, int error)
    {
        Platform.RequireLinuxX64();
        var told = new ManualResetEventSlim();
        var end = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int got = 0, streams = 0;
            while (got < 65_535 || streams < 3)
            {
                H2Frame frame = peer.NextFrame();
                got += frame.Type == H2Peer.Data ? frame.Payload.Length : 0;
                streams += frame.Type == H2Peer.Headers ? 1 : 0;
                if (frame.Type == H2Peer.Headers && peer.Path(frame.Stream) == "/read")
                {
                    peer.SendHeaders(frame.Stream, false, (":status", "200"));
                    peer.SendData(frame.Stream, "begun"u8, false);
                }
            }

            if (how.Contains("NO_ERROR", StringComparison.Ordinal))
            {
                peer.SendGoAway(int.MaxValue, H2Peer.NoError);
            }

            if (how.Contains("CALM", StringComparison.Ordinal))
            {
                peer.SendGoAway(5, 0xb);                                    // (the last stream there is: the third)
            }

            peer.Sync();                                                    // (what it said was read)
            told.Set();
            end.Wait(20_000);
            if (how.EndsWith("resets", StringComparison.Ordinal))
            {
                peer.Abort();
            }
            else if (how.EndsWith("rule", StringComparison.Ordinal))
            {
                peer.SendFrame(H2Peer.Data, 0, 0, "x"u8);
                peer.WaitForClose();
            }
            else
            {
                peer.ShutdownSend();
                peer.WaitForClose();
            }
        });
        using var engine = new StreamEngine(workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall read = engine.Post(upstream, "/read", pull: true), waits = engine.Post(upstream, "/waits", pull: true, method: "POST", body: [1, 2, 3]);
            StreamCall upload = engine.PostUpload(upstream, "/upload", 200_000);
            Assert.Equal(0, upload.Send(UpstreamH2Tests.Pattern(200_000), last: true));
            Assert.True(told.Wait(20_000, TestContext.Current.CancellationToken), "the server never came so far");
            read.WaitHead();
            Assert.Equal((5, 0), read.Read(100));
            Assert.Equal((-1, -1), (waits.Status, upload.Status));
            Assert.Empty(upload.SentPieces);
            end.Set();
            Assert.Equal((0, error), read.Read(100));
            waits.WaitHead();
            upload.WaitHead();
            upload.WaitSent(1);
            Assert.Equal((error, error, (0, error)), (waits.HeadError, upload.HeadError, upload.SentPieces[0]));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A GOAWAY's code is told of the server's end alone: a stream whose window for an answer passes on a connection that said GOAWAY before hears that it timed out.</summary>
    [Fact]
    public void KeepsAGoawaysCodeForTheEnd()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.SendGoAway(peer.Next().Stream, H2Peer.InternalError);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = UpstreamH2Tests.Upstream(origin.Port, o => o with { ResponseTimeoutMs = 300 });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/");
            call.Wait();
            Assert.Equal(-110, call.Error);                                 // -ETIMEDOUT
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that began to answer a request and then says that it did not process it - REFUSED_STREAM, a GOAWAY whose last stream comes before it - is wrong in one of the two, so the request does not go again: a second one may do a
    /// second time what the first did. It hears the code, though its answer was to come whole and nobody saw any of it yet. The next request goes as ever.
    /// </summary>
    /// <param name="how">What the server says.</param>
    /// <param name="error">What the request hears.</param>
    [Theory]
    [InlineData("refused", -(CodeError.StreamReset + 0x7))]
    [InlineData("goaway", -(CodeError.ConnectionEnded + 0xb))]
    [InlineData("goaway to HTTP/1.1", -(CodeError.ConnectionEnded + 0xd))]
    public void NeverSendsAgainWhatWasAnswered(string how, int error)
    {
        Platform.RequireLinuxX64();
        var paths = new ConcurrentQueue<string>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                paths.Enqueue(request.Pseudo(":path"));
                if (request.Pseudo(":path") != "/begun")
                {
                    peer.Respond(request.Stream, 200, "ok"u8.ToArray());
                    continue;
                }

                peer.SendHeaders(request.Stream, false, (":status", "200"), ("content-length", "10"));
                if (how == "refused")
                {
                    peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
                }
                else
                {
                    peer.SendGoAway(0, how == "goaway" ? 0xb : H2Peer.Http11Required);
                }
            }
        });
        using var engine = new H2Engine();
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            H2Call begun = engine.Send(upstream, "GET", "/begun");
            begun.Wait();
            Assert.Equal(error, begun.Error);
            H2Call next = engine.Send(upstream, "GET", "/next");
            next.Wait();
            Assert.Equal((0, "ok"), (next.Error, next.BodyText));
            Assert.Equal(["/begun", "/next"], paths);
            Assert.Equal(how == "refused" ? 1 : 2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that sends SETTINGS or PING on and on and reads none of the acknowledgments (CVE-2019-9515, CVE-2019-9512) is given up with ENHANCE_YOUR_CALM, for they would gather here without an end; the next request goes over a new
    /// connection. One that reads them may send as many as it likes.
    /// </summary>
    /// <param name="settings">It sends SETTINGS, else PING.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9113-10.5-6#1", "RFC9113-10.5-6#2")]
    public void GivesUpAServerThatReadsNoAcknowledgment(bool settings)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) =>
        {
            byte[] burst = [.. Enumerable.Repeat(settings ? H2Peer.Frame(H2Peer.Settings, 0, 0, []) : H2Peer.Frame(H2Peer.Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]), 5_000).SelectMany(frame => frame)];
            peer.Handshake();
            H2Request request = peer.Next();
            if (index == 1)
            {
                void Flood()
                {
                    while (true)
                    {
                        peer.SendRaw(burst);
                    }
                }

                Assert.ThrowsAny<SocketException>(Flood);                   // (the client closed the connection)
                return;
            }

            for (int i = 0; i < 4; i++)
            {
                peer.SendRaw(burst);
                for (int acknowledged = 0; acknowledged < 5_000; acknowledged++)
                {
                    Assert.Equal(H2Peer.Ack, peer.ExpectFrame(settings ? H2Peer.Settings : H2Peer.Ping).Flags & H2Peer.Ack);
                }
            }

            peer.Respond(request.Stream, 200, "read"u8.ToArray());
            peer.WaitForClose();
        }, receiveBuffer: 4096);
        using var engine = new H2Engine();
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            H2Call flooded = engine.Send(upstream, "GET", "/");
            flooded.Wait();
            Assert.Equal(CodeError.Broken(0xb), flooded.Error);
            H2Call next = engine.Send(upstream, "GET", "/");
            next.Wait();
            Assert.Equal((0, "read"), (next.Error, next.BodyText));
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that sent two thousand PINGs and then reset the connection, before its client read the first of them: the acknowledgments find nobody. That is the end of the connection as any other reset, and no flood.
    /// </summary>
    [Fact]
    public void HearsOfAResetBehindAThousandPings()
    {
        Platform.RequireLinuxX64();
        using var open = new ManualResetEventSlim();
        using var held = new ManualResetEventSlim();
        using var gone = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.Next();
            peer.Sync();                                                    // (the client has our SETTINGS, and nothing of it is on its way)
            open.Set();
            Assert.True(held.Wait(10_000), "the worker was never held");
            peer.SendRaw([.. Enumerable.Repeat(H2Peer.Frame(H2Peer.Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]), 2_000).SelectMany(frame => frame)]);
            peer.Abort();
            gone.Set();
        });
        using var engine = new H2Engine();
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/");
            Assert.True(open.Wait(10_000, TestContext.Current.CancellationToken), "the request never came");
            using (engine.Gather())
            {
                held.Set();
                Assert.True(gone.Wait(10_000, TestContext.Current.CancellationToken), "the server never went");
                Pause.AtLeast(20);
            }

            call.Wait();
            Assert.Contains(call.Error, new[] { -104, -32 });               // ECONNRESET, EPIPE
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that said why it goes, with a GOAWAY that its client has read, and then closed and reset while a content was still on its way to it: the next piece meets a socket that takes nothing any more (EPIPE) before the client has read the
    /// close. The request hears the server's reason, and not the socket's. (Another answer's head holds the worker meanwhile, so that the piece is what it comes to first.)
    /// </summary>
    [Fact]
    public void HearsTheReasonThoughNothingCanBeSent()
    {
        Platform.RequireLinuxX64();
        using var told = new ManualResetEventSlim();
        using var held = new ManualResetEventSlim();
        using var gone = new ManualResetEventSlim();
        using var go = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            if (index == 2)
            {
                peer.SendHeaders(stream, endStream: false, (":status", "200"));
                peer.WaitForClose();
                return;
            }

            Assert.Equal("first"u8.ToArray(), peer.ExpectFrame(H2Peer.Data).Payload);
            peer.SendGoAway(stream, 0xb);
            peer.Sync();                                                    // (the client has read it)
            told.Set();
            Assert.True(held.Wait(10_000), "the worker was never held");
            peer.ShutdownSend();                                            // (first: what a reset alone leaves to a send is ECONNRESET)
            Pause.AtLeast(20);
            peer.Abort();
            gone.Set();
        });
        using var engine = new StreamEngine(workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port), other = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall call = engine.PostUpload(upstream, "/", null);
            Assert.Equal(0, call.Send("first"u8));
            Assert.True(told.Wait(10_000, TestContext.Current.CancellationToken), "the content never came");
            engine.Post(other, "/", pull: true, onStream: _ =>
            {
                held.Set();
                go.Wait(10_000);
            });
            Assert.True(gone.Wait(10_000, TestContext.Current.CancellationToken), "the server never went");
            Pause.AtLeast(20);
            Assert.Equal(0, call.Send("more"u8));
            go.Set();
            call.WaitHead();
            Assert.Equal(CodeError.Ended(0xb), call.HeadError);
            origin.AssertNoFailures();
        }
        finally
        {
            go.Set();
            Native.UpstreamDestroy(upstream);
            Native.UpstreamDestroy(other);
        }
    }

    /// <summary>
    /// Acknowledgments that stand behind a content count from there on: a server that takes a little of the content between its PINGs, and never comes as far as the first of a thousand acknowledgments, is given up as one that reads nothing. (The
    /// client's output holds 1 MiB of the content, and the server takes 32 KiB for every hundred. It is the second thousand that is judged so: the first begins with the acknowledgment of its SETTINGS, which left long ago.)
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5-6#2")]
    public void CountsAcknowledgmentsBehindAContent()
    {
        Platform.RequireLinuxX64();
        using var shut = new ManualResetEventSlim();
        using var full = new ManualResetEventSlim();
        int rounds = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));                                // SETTINGS_INITIAL_WINDOW_SIZE
            peer.AutoGrant = false;
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65_535);
            byte[] pings = [.. Enumerable.Repeat(H2Peer.Frame(H2Peer.Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]), 100).SelectMany(frame => frame)];
            shut.Set();
            Assert.True(full.Wait(20_000), "the client's output never filled");
            try
            {
                for (; rounds < 26; rounds++)
                {
                    peer.SendRaw(pings);
                    peer.ReadAhead(32_768);
                    Pause.AtLeast(10);                                      // (the client reads them, and sends what the socket has room for)
                }
            }
            catch (Exception e) when (e is SocketException or IOException)
            {
                // (the client closed the connection: what this server waits for)
            }
        }, receiveBuffer: 65_536);
        using var engine = new StreamEngine(1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall call = engine.PostUpload(upstream, "/", length: null);
            Assert.True(SpinWait.SpinUntil(() => shut.IsSet || origin.Failed, 20_000), "the server never had the connection");
            byte[] piece = new byte[65_536];
            int pieces = 0;
            do
            {
                Assert.Equal(0, call.Send(piece));
                pieces++;
            }
            while (SpinWait.SpinUntil(() => call.SentPieces.Count >= pieces, 500));     // (a piece comes back once it lies in the output)

            full.Set();
            call.WaitHead();
            Assert.Equal(CodeError.Broken(0xb), call.HeadError);                        // ENHANCE_YOUR_CALM
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that pings all through a long upload, as gRPC's servers do to find their window, and reads what comes: its acknowledgments leave with the content, however many they are, though the content keeps the client's output from
    /// ever running empty. That is no flood. (The first count, of those written since the output was last empty, took it for one.)
    /// </summary>
    [Fact]
    public void CountsNoAcknowledgmentThatLeft()
    {
        Platform.RequireLinuxX64();
        const int Size = 64 << 20, AtOnce = 300;
        int asked = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));                                // (SETTINGS_INITIAL_WINDOW_SIZE: only the sockets hold the content back)
            peer.AutoGrant = false;
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65_535);
            byte[] pings = [.. Enumerable.Repeat(H2Peer.Frame(H2Peer.Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]), AtOnce).SelectMany(frame => frame)];
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream, came = 0, acknowledged = 0;
            for (bool ended = false; !ended;)
            {
                H2Frame frame = peer.NextFrame();
                acknowledged += frame.Type == H2Peer.Ping ? 1 : 0;
                if (frame.Type == H2Peer.Data)
                {
                    came += frame.Payload.Length;
                    ended = (frame.Flags & H2Peer.EndStream) != 0;
                }

                // The next ones as soon as these were answered, and while there is content enough for their answers to stand behind.
                if (acknowledged == asked && Size - came > 8 << 20)
                {
                    peer.SendRaw(pings);
                    asked += AtOnce;
                }
            }

            peer.Respond(stream, 200, Encoding.ASCII.GetBytes($"{came}"));
            peer.WaitForClose();
        }, receiveBuffer: 65536);
        using var engine = new H2Engine();
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/", new byte[Size], borrowed: true);
            call.Wait(60_000);
            Assert.Equal((0, $"{Size}"), (call.Error, call.BodyText));
            Assert.True(asked >= 2_100, $"only {asked} pings: nothing was tested");
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// What a server says in the place of its preface (RFC 9113 3.4) is a connection error, PROTOCOL_ERROR, which it is told. The requests hear more where it said more: a GOAWAY's code, HTTP_1_1_REQUIRED as an error of its own, for their
    /// caller to ask that way. An HTTP/1.1 server's answer to the client's preface is no frame, however it reads as one.
    /// </summary>
    /// <param name="says">What it says.</param>
    /// <param name="error">What the requests hear.</param>
    [Theory]
    [InlineData("GOAWAY 2", -(CodeError.ConnectionEnded + 0x2))]
    [InlineData("GOAWAY 0", -CodeError.ConnectionEnded)]
    [InlineData("GOAWAY 13", -UpstreamPinTests.Http11Required)]
    [InlineData("GOAWAY 2147483648", -(CodeError.ConnectionEnded + CodeError.Other))]
    [InlineData("a GOAWAY cut short", -(CodeError.Protocol + 0x1))]
    [InlineData("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", -(CodeError.Protocol + 0x1))]
    [Requirement("RFC9113-3.4-9#1")]
    public void TellsWhyAServerWantsNoConnection(string says, int error)
    {
        Platform.RequireLinuxX64();
        var told = new ConcurrentQueue<uint>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.ReadPreface();
            if (says.StartsWith("HTTP", StringComparison.Ordinal))
            {
                peer.SendRaw(Encoding.ASCII.GetBytes(says));
            }
            else if (says.StartsWith("GOAWAY", StringComparison.Ordinal))
            {
                peer.SendGoAway(0, uint.Parse(says.AsSpan(7), CultureInfo.InvariantCulture));
            }
            else
            {
                peer.SendFrame(H2Peer.GoAway, 0, 0, [0, 0, 0, 0, 0, 0, 2]);
            }

            told.Enqueue(peer.ExpectGoAway());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            H2Call[] calls;
            using (engine.Gather())
            {
                calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            }

            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal(error, call.Error);
            }

            Assert.True(SpinWait.SpinUntil(() => !told.IsEmpty, 10_000), "no GOAWAY came");     // (the origin's thread reads it in its own time)
            Assert.Equal([H2Peer.ProtocolError], told);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
