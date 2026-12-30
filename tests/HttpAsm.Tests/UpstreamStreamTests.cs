using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M5's client, phase C2 (the owner's pick of 2026-12-17, "measure both"): a posted request whose answer streams
/// (httpasm_upstream_post_streamed) - its head as soon as it is whole, then its body pushed to on_body as the worker
/// decodes it (pausing and resuming, httpasm_upstream_resume) or pulled into buffers the reader lends
/// (httpasm_upstream_read; a cleartext body of known length read from the socket straight into them), or given up
/// before its end (httpasm_upstream_drain: the rest dropped, the connection kept when that is cheap). Each answer is
/// played out by <see cref="StreamOrigin"/> piece by piece at the test's word, so a pause, a read that waits, a cut or
/// a reset lands exactly where the test means it to. Every test runs on both backends (tests/run-linux.sh).
/// Heap=checked (2026-12-19): CI runs the class again under glibc's checked allocator (tests/run-linux.sh's run_heap),
/// every free of a streamed body's record checked - CI 50395704487's coverage pass aborted once with "double free or
/// corruption (out)", no test named.
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe class UpstreamStreamTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EBUSY: a resume or read of the stream already on its way.</summary>
    private const int Ebusy = -16;

    /// <summary>-ECANCELED: a cancel's, or a stop's.</summary>
    private const int Ecanceled = -125;

    /// <summary>-ECONNRESET: the upstream cut the body short (its FIN or its reset).</summary>
    private const int Econnreset = -104;

    /// <summary>-ETIMEDOUT: no octet of the body within the response timeout while a reader waited; a drain past its
    /// window.</summary>
    private const int Etimedout = -110;

    /// <summary>-EMSGSIZE: more of the body left than a drain may drop.</summary>
    private const int Emsgsize = -90;

    /// <summary>
    /// A pushed body of known length: head() first, the stream named and no body in the response; then the body in
    /// on_body as it comes - every octet once, in order, no chunk larger than the stream's input (64 KiB), the last call
    /// status 1 and none after it - all on one worker thread, never the poster's. The connection stays alive: a second
    /// stream takes it again.
    /// </summary>
    [Fact]
    public void PushesABodyAsItComes()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(300 * 1024, 1);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(data.Length), data.AsSpan(0, 1000));
            more.Pass();
            socket.Send(data.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/a", pull: false);
            call.WaitHead();
            Assert.NotEqual(0, call.Stream);
            Assert.Equal(200, call.Status);
            Assert.True(call.HeadBodyWasNull);
            more.Open();
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(data, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.Length <= 65536, $"a chunk of {c.Length}"));
            Assert.Equal([.. Enumerable.Repeat(0, call.Calls.Count - 1), 1], call.Calls.Select(c => c.Status));
            Assert.Single(call.Threads);
            Assert.DoesNotContain(Environment.CurrentManagedThreadId, call.Threads);

            more.Open();                                                    // the second answer's rest, at once
            var again = engine.Post(up, "/b", pull: false);
            Assert.Equal(1, again.WaitEnd());
            Assert.Equal(data, again.Body);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A pushed body paused by on_body's nonzero return: nothing more is delivered while paused, however much the
    /// upstream sent meanwhile; a resume reads on and the rest comes whole. A second resume of a stream that is not
    /// paused is the caller's mistake the library tolerates: the stream reads on as before.
    /// </summary>
    [Fact]
    public void PausesAndResumesAPushedBody()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(200 * 1024, 2);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(data.Length), data.AsSpan(0, 1000));
            more.Pass();
            socket.Send(data.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: false, push: (_, index) => index == 0 ? 1 : 0);
            call.WaitCalls(1);
            more.Open();
            Pause.AtLeast(300);                                             // the rest is in the kernel by now
            Assert.Single(call.Calls);
            Assert.Equal(0, call.Resume());
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A pulled body of known length in the clear: each read gets its octets in its own buffer (on_body's octets are
    /// the buffer lent) - the first from what came with the head, the next ones straight from the socket, one that
    /// arrives before the upstream sent more waiting until it does; at most a read's room each; the last read's status
    /// is 1. Nothing is read between reads: the octets the upstream sends wait in the kernel.
    /// </summary>
    [Fact]
    public void PullsABodyIntoTheReadersBuffers()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(1024 * 1024, 3);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(data.Length), data.AsSpan(0, 1000));
            more.Pass();
            socket.Send(data.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Empty(call.Calls);                                       // nothing without a read
            Assert.Equal((1000, 0), call.Read(16384));                      // what came with the head
            Assert.Equal(0, call.StartRead(16384));                         // the socket is empty: it waits
            Pause.AtLeast(100);
            Assert.Single(call.Calls);
            more.Open();
            (int length, int status) = call.WaitRead();
            Assert.InRange(length, 1, 16384);
            while (status == 0)
            {
                (length, status) = call.Read(16384);
                Assert.InRange(length, status == 1 ? 0 : 1, 16384);
            }

            Assert.Equal(1, status);
            Assert.Equal(data, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer, "octets not in the buffer lent"));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A read lent from inside head() - on the worker, before its handling of the head returned, as a caller whose
    /// continuation runs at once lends it - is the worker's only once it takes the read's post: it is answered then, and
    /// every read after it goes through. (Found by C2's bench on 2026-12-18: the worker answered such a read before
    /// taking its post, whose later take found no buffer - a recv into NULL, -EFAULT - while the reader's next read met
    /// the post still queued, -EBUSY.)
    /// </summary>
    [Fact]
    public void TakesAReadLentFromTheHeadCallback()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(200 * 1024, 18);
        var rest = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(data.Length), data.AsSpan(0, 1000));
            rest.Pass();                                                    // (no pause: a busy worker had 4,096 octets to give after 50 ms)
            socket.Send(data.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            int lent = 1;
            var call = engine.Post(up, "/", pull: true, onStream: c => lent = c.StartRead(4096));
            (int length, int status) = call.WaitRead();
            rest.Open();
            Assert.Equal(0, lent);
            Assert.Equal((1000, 0), (length, status));
            while (status == 0)
            {
                (length, status) = call.Read(16384);
            }

            Assert.Equal(1, status);
            Assert.Equal(data, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer, "octets not in the buffer lent"));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A fill read (HTTPASM_UPSTREAM_READ_FILL) is answered only once its buffer is full: the octets that came with the
    /// head first, then the socket, read after read as the upstream sends - no answer while it is short, however long
    /// (a window kept: the read waits past the response timeout's 1.5 s) - then the next fill read takes the rest and
    /// the end (status 1) with fewer octets than its room.
    /// </summary>
    [Fact]
    public void AnswersAFillReadOnlyWhenItIsFull()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(150_000, 19);
        var first = new Gate();
        var second = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(data.Length), data.AsSpan(0, 1000));
            first.Pass();
            socket.Send(data.AsSpan(1000, 50_000));
            second.Pass();
            socket.Send(data.AsSpan(51_000));
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ResponseTimeoutMs = 1_500 });
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal(0, call.StartRead(100_000, fill: true));
            Pause.AtLeast(1_000);
            Assert.Empty(call.Calls);                                       // 1,000 of 100,000: not answered
            first.Open();
            Pause.AtLeast(1_000);
            Assert.Empty(call.Calls);                                       // 51,000: still not
            second.Open();
            Assert.Equal((100_000, 0), call.WaitRead());
            Assert.Equal((50_000, 1), call.Read(100_000, fill: true));
            Assert.Equal(data, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A fill read through chunked framing: a recv that brings only a chunk's size line decodes nothing, and the read
    /// waits on; the chunk's octets go into it; the last chunk ends it short of full with the whole body (status 1).
    /// </summary>
    [Fact]
    public void FillsAReadThroughChunkedFraming()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(10_000, 20);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send(ChunkedHead());
            Pause.AtLeast(100);
            socket.Send(Encoding.Latin1.GetBytes($"{data.Length:x}\r\n"));      // the size line alone
            Pause.AtLeast(100);
            Send(socket, data, "\r\n"u8);
            Pause.AtLeast(100);
            socket.Send("0\r\n\r\n"u8);
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((data.Length, 1), call.Read(65_536, fill: true));
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>A fill read on a body delimited by the close is ended by the upstream's FIN, short of full, with every
    /// octet (status 1).</summary>
    [Fact]
    public void EndsAFillReadAtTheClose()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(3000, 21);
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"u8);
            Pause.AtLeast(100);
            socket.Send(data);
            Pause.AtLeast(100);
            return StreamOrigin.Next.Close;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((data.Length, 1), call.Read(65_536, fill: true));
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>A fill read whose body the upstream cuts short fails with -ECONNRESET, its buffer's octets not delivered
    /// (no octets in the answer): a fill read is whole or nothing.</summary>
    [Fact]
    public void FailsAFillReadTheUpstreamCuts()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(100_000), Data(1000, 22));
            Pause.AtLeast(100);
            return StreamOrigin.Next.Close;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((0, Econnreset), call.Read(65_536, fill: true));
            Assert.Empty(call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A pulled chunked body: decoded through the input, each read answered from what it holds (a read smaller than a
    /// chunk takes part of it, the next reads the rest), the socket read again only when nothing is held; the end
    /// found while octets are still held is kept, and the last read takes those octets with status 1.
    /// </summary>
    [Fact]
    public void PullsAChunkedBodyThroughTheInput()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(5000 + 70000 + 3000, 4);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, ChunkedHead(), Chunk(data.AsSpan(0, 5000)));
            more.Pass();
            Send(socket, Chunk(data.AsSpan(5000, 70000)), Chunk(data.AsSpan(75000)), "0\r\n\r\n"u8);
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((4096, 0), call.Read(4096));
            Assert.Equal((904, 0), call.Read(4096));
            Assert.Equal(0, call.StartRead(4096));                          // nothing held: the socket, empty yet
            more.Open();
            (int length, int status) = call.WaitRead();
            while (status == 0)
            {
                Assert.InRange(length, 1, 4096);
                (length, status) = call.Read(4096);
            }

            Assert.Equal(data, call.Body);
            Assert.True(length > 0, "the end came with octets still held: the last read takes them");
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A pulled chunked body whose last chunk comes alone after every octet was read: the read waiting gets no octets
    /// and status 1 - the end itself.
    /// </summary>
    [Fact]
    public void EndsAPulledBodyWithNoOctetsLeft()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(100, 5);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, ChunkedHead(), Chunk(data));
            more.Pass();
            socket.Send("0\r\n\r\n"u8);
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((100, 0), call.Read(4096));
            Assert.Equal(0, call.StartRead(4096));
            more.Open();
            Assert.Equal((0, 1), call.WaitRead());
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A body delimited by the close, pushed and pulled: every octet arrives, and the upstream's FIN is the end
    /// (status 1); the connection is not kept.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StreamsABodyDelimitedByTheClose(bool pull)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(2000 + 100 * 1024, 6);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"u8, data.AsSpan(0, 2000));
            more.Pass();
            socket.Send(data.AsSpan(2000));
            return StreamOrigin.Next.Close;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull);
            call.WaitHead();
            more.Open();
            Assert.Equal(1, pull ? call.ReadToEnd(16384) : call.WaitEnd());
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// An answer whose whole body came with its head does not stream: head() gets it whole, the stream NULL, and
    /// on_body is never called - pushed or pulled.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DeliversAnAnswerThatCameWholeWithItsHead(bool pull)
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"u8);
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull);
            call.WaitHead();
            Assert.Equal(0, call.Stream);
            Assert.Equal(0, call.HeadError);
            Assert.Equal("hello", call.WholeBody);
            Pause.AtLeast(100);
            Assert.Empty(call.Calls);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>A head that comes in pieces waits for its end before head() is called; its end alone - no octet of the
    /// body with it - decodes nothing yet, and the body streams as it comes after.</summary>
    [Fact]
    public void WaitsForAHeadThatComesInPieces()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(70000, 7);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send("HTTP/1.1 200 OK\r\nContent-Le"u8);
            Pause.AtLeast(100);
            socket.Send(Encoding.Latin1.GetBytes($"ngth: {data.Length}\r\n\r\n"));
            Pause.AtLeast(100);
            socket.Send(data);
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: false);
            Assert.Equal(1, call.WaitEnd());
            Assert.NotEqual(0, call.Stream);
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A body the upstream cuts short - its FIN, or its reset - fails in on_body with -ECONNRESET after the octets that
    /// came: pushed, as the worker reads it; pulled, in the read waiting (its own buffer, no octets).
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    /// <param name="reset">A reset rather than a FIN.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void FailsABodyTheUpstreamCuts(bool pull, bool reset)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(1000, 8);
        var cut = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(100_000), data);
            cut.Pass();
            return reset ? StreamOrigin.Next.Reset : StreamOrigin.Next.Close;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull);
            if (pull)
            {
                call.WaitHead();
                Assert.Equal((1000, 0), call.Read(4096));
                Assert.Equal(0, call.StartRead(4096));
                cut.Open();
                Assert.Equal((0, Econnreset), call.WaitRead());
                Assert.True(call.Calls[^1].InReadBuffer);
            }
            else
            {
                call.WaitCalls(1);
                cut.Open();
                Assert.Equal(Econnreset, call.WaitEnd());
            }

            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A reset that comes while a pushed body is paused is met only when the stream reads again - after the octets the
    /// kernel holds: a body whose every octet came before the reset ends whole (status 1); one the reset cut fails with
    /// -ECONNRESET after its octets. Meanwhile nothing reaches on_body, and the worker is not kept awake by the reset
    /// (epoll's report of it is taken once, io_uring arms no poll for a paused connection).
    /// </summary>
    /// <param name="whole">Every octet sent before the reset.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MeetsAResetOnlyWhenItReadsAgain(bool whole)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(3000, 9);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(whole ? data.Length : 100_000), data.AsSpan(0, 1000));
            more.Pass();
            socket.Send(data.AsSpan(1000));
            Pause.AtLeast(100);                                             // in the client's kernel first
            return StreamOrigin.Next.Reset;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: false, push: (_, index) => index == 0 ? 1 : 0);
            call.WaitCalls(1);
            more.Open();
            Pause.AtLeast(400);                                             // sent, reset, and reported while paused
            Assert.Single(call.Calls);
            Assert.Equal(0, call.Resume());
            Assert.Equal(whole ? 1 : Econnreset, call.WaitEnd());
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A cancel (httpasm_upstream_cancel, the stream's context) ends a stream at once with -ECANCELED in on_body:
    /// pushed and paused, pulled between reads (no read waiting: octets NULL), pulled with a read waiting (its buffer,
    /// no octets). Nothing follows.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    /// <param name="waiting">(pulled) A read waits for the socket when the cancel comes.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void CancelsAStreamAtOnce(bool pull, bool waiting)
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(100_000), Data(1000, 10));
            return StreamOrigin.Next.Hold;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull, push: (_, _) => 1);
            if (pull)
            {
                call.WaitHead();
                if (waiting)
                {
                    Assert.Equal((1000, 0), call.Read(4096));
                    Assert.Equal(0, call.StartRead(4096));
                    Pause.AtLeast(100);
                }
            }
            else
            {
                call.WaitCalls(1);
            }

            int before = call.Calls.Count;
            Assert.Equal(0, call.Cancel());
            Assert.Equal(Ecanceled, call.WaitEnd());
            Assert.Equal(before + 1, call.Calls.Count);
            Assert.Equal(waiting, call.Calls[^1].InReadBuffer);
            Assert.Equal(0, call.Calls[^1].Length);
            Pause.AtLeast(100);
            Assert.Equal(before + 1, call.Calls.Count);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// While the worker is held in another stream's on_body: a second read of a stream whose read is on its way is
    /// refused (-EBUSY), and a resume of a pulled stream or a read of a pushed one too (-EINVAL). A cancel taken before
    /// that read ends the stream at once with -ECANCELED and no buffer - a read is the worker's only once it took the
    /// read's post (before then its fields are the reader's thread's); the read, taken after, finds the stream ended and
    /// only frees it - nothing more reaches on_body.
    /// </summary>
    [Fact]
    public void EndsAStreamWhoseReadIsOnItsWay()
    {
        Platform.RequireLinuxX64();
        var hold = new Gate();
        var held = new ManualResetEventSlim();
        using var origin = new StreamOrigin((socket, request) =>
        {
            Send(socket, Head(100_000), Data(1000, 11));
            return StreamOrigin.Next.Hold;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var pulled = engine.Post(up, "/pulled", pull: true);
            pulled.WaitHead();
            var pushed = engine.Post(up, "/pushed", pull: false, push: (_, _) =>
            {
                held.Set();
                hold.Pass();                                                // the worker is held here
                return 1;
            });
            Assert.True(held.Wait(20_000, TestContext.Current.CancellationToken), "the pushed stream's on_body never ran");

            Assert.Equal(Einval, pulled.Resume());
            Assert.Equal(Einval, pushed.StartRead(4096));
            Assert.Equal(0, pulled.Cancel());
            Assert.Equal(0, pulled.StartRead(4096));
            Assert.Equal(Ebusy, pulled.StartRead(4096));
            hold.Open();

            Assert.Equal(Ecanceled, pulled.WaitEnd());
            StreamCall.Delivery last = Assert.Single(pulled.Calls);
            Assert.False(last.InReadBuffer);                                // not taken: not the worker's
            Assert.Equal(0, last.Length);
            Pause.AtLeast(100);
            Assert.Single(pulled.Calls);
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
    /// The stop ends every stream still on its way when its grace is over, each with -ECANCELED and no buffer - one
    /// whose read the other's final on_body lent (on the worker, during its end: the stack still open, the read never
    /// taken) too, the read then freed with the stack's last records (post_cancel); a request posted from there lands
    /// on the stack too and is ended there (head() with -ECANCELED, no stream); one posted after that finds the stack
    /// closed and is refused, and so is an upload, which gets no handle.
    /// </summary>
    [Fact]
    public void TheStopEndsEveryStream()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(100_000), Data(1000, 12));
            return StreamOrigin.Next.Hold;
        });
        var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var first = engine.Post(up, "/1", pull: true);
            var second = engine.Post(up, "/2", pull: true);
            first.WaitHead();
            second.WaitHead();
            StreamCall? reposted = null;
            int refused = 1, refusedUpload = 1, lent = 1;
            first.OnFinal = second.OnFinal = call =>
            {
                StreamCall other = call == first ? second : first;
                if (other.Final is null)
                {
                    lent = other.StartRead(4096);                           // the other is still on its way
                }
                else
                {
                    reposted = engine.Post(up, "/late", pull: true, onCanceled: _ =>
                    {
                        refused = engine.PostOnly(up, "/later");
                        refusedUpload = engine.PostUploadRaw(engine.Server, up, "/later", 5, 0, UploadParts.All);
                    });
                }
            };

            engine.Dispose();

            Assert.Equal(Ecanceled, first.Final);
            Assert.Equal(Ecanceled, second.Final);
            Assert.Equal(0, lent);                                          // pushed onto the stack, still open
            Assert.False(Assert.Single(first.Calls).InReadBuffer);
            Assert.False(Assert.Single(second.Calls).InReadBuffer);
            Assert.NotNull(reposted);
            Assert.Equal(Ecanceled, reposted!.HeadError);
            Assert.Equal(0, reposted.Stream);
            Assert.Equal((Ecanceled, Ecanceled), (refused, refusedUpload));
            Assert.Empty(reposted.Failures);                                // (a handle left behind by the refused upload)
        }
        finally
        {
            engine.Dispose();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A pulled body times out only while a read waits: paused between reads for longer than the response timeout,
    /// nothing happens; a read that then waits on a silent upstream fails with -ETIMEDOUT in its buffer.
    /// </summary>
    [Fact]
    public void TimesOutOnlyWhileAReadWaits()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(100_000), Data(100, 13));
            return StreamOrigin.Next.Hold;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { ResponseTimeoutMs = 300 });
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((100, 0), call.Read(4096));
            Pause.AtLeast(900);                                             // three timeouts' length, between reads
            Assert.Null(call.Final);
            Assert.Equal(0, call.StartRead(4096));
            Assert.Equal((0, Etimedout), call.WaitRead());
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// The upstream's max_response bounds the answers held whole, not a streamed body: a body of each framing far past
    /// it streams whole.
    /// </summary>
    /// <param name="framing">"length", "chunked" or "close".</param>
    [Theory]
    [InlineData("length")]
    [InlineData("chunked")]
    [InlineData("close")]
    public void StreamsPastMaxResponse(string framing)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(100 * 1024, 14);
        using var origin = new StreamOrigin((socket, _) =>
        {
            switch (framing)
            {
                case "length":
                    Send(socket, Head(data.Length), data);
                    return StreamOrigin.Next.Serve;
                case "chunked":
                    Send(socket, ChunkedHead(), Chunk(data), "0\r\n\r\n"u8);
                    return StreamOrigin.Next.Serve;
                default:
                    Send(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"u8, data);
                    return StreamOrigin.Next.Close;
            }
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port, o => o with { MaxResponse = 1024 });
        try
        {
            var call = engine.Post(up, "/", pull: false);
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(data, call.Body);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A request body lent (HTTPASM_UPSTREAM_STREAM_LENT) is sent from the caller's memory and its answer streams; the
    /// stream's input, grown past 64 KiB by a whole answer before it on the same connection, is kept as it is.
    /// </summary>
    [Fact]
    public void LendsTheBodyAndKeepsALargerInput()
    {
        Platform.RequireLinuxX64();
        byte[] large = Data(200 * 1024, 15);
        byte[] data = Data(80 * 1024, 16);
        byte[] upload = GC.AllocateArray<byte>(100 * 1024, pinned: true);
        Data(upload.Length, 17).CopyTo(upload, 0);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/large")
            {
                Send(socket, Head(large.Length), large);
            }
            else
            {
                Send(socket, Head(data.Length), data.AsSpan(0, 1000));
                more.Pass();                                                // the head first: the input would take it all
                socket.Send(data.AsSpan(1000));
            }

            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var whole = engine.PostWhole(up, "/large");
            whole.WaitHead();
            Assert.Equal(large.Length, whole.WholeBody!.Length);
            var call = engine.Post(up, "/upload", pull: true, body: upload, lent: true);
            call.WaitHead();
            Assert.NotEqual(0, call.Stream);
            more.Open();
            Assert.Equal(1, call.ReadToEnd(65536));
            Assert.Equal(data, call.Body);
            Assert.Equal(upload, origin.Requests.Last().Body);
            Assert.Equal(1, origin.Connections);
            GC.KeepAlive(upload);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A drain (httpasm_upstream_drain, the owner's pick of 2026-12-18: "Drain, then reuse") gives a body up and keeps
    /// its connection: the rest of a Content-Length body - sent by the upstream only after the drain was taken, so the
    /// worker reads it for nothing - is dropped, never delivered; on_body's final call is status 1 with no octets; and
    /// the next request takes the same connection. Pulled between reads (paused: the drain reads it again), and pushed
    /// while on_body has it paused.
    /// </summary>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DrainsTheRestAndKeepsTheConnection(bool pull)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(200 * 1024, 20);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/next")
            {
                Send(socket, Head(5), "after"u8);
                return StreamOrigin.Next.Serve;
            }

            Send(socket, Head(data.Length), data.AsSpan(0, 1000));
            more.Pass();
            socket.Send(data.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull, push: (_, _) => 1);     // (pushed) paused at its first chunk
            if (pull)
            {
                call.WaitHead();
                Assert.Equal((1000, 0), call.Read(4096));
            }
            else
            {
                call.WaitCalls(1);
            }

            int before = call.Calls.Count;
            Assert.Equal(0, call.Drain(1024 * 1024, 5000));
            Pause.AtLeast(100);                                             // taken: the worker waits for the rest
            Assert.Equal(before, call.Calls.Count);
            more.Open();
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(before + 1, call.Calls.Count);
            Assert.Equal(0, call.Calls[^1].Length);
            Assert.False(call.Calls[^1].InReadBuffer);
            Assert.Equal(data.AsSpan(0, 1000).ToArray(), call.Body);        // nothing past the drain
            var next = engine.PostWhole(up, "/next");
            next.WaitHead();
            Assert.Equal("after", next.WholeBody);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            more.Open();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A chunked body's rest is not known before its end: the drain decodes it chunk by chunk and counts the body's
    /// octets against its max - framing not counted: a max of exactly the octets left drains them - to the last
    /// chunk, then keeps the connection. With every octet read and only the last chunk to come, a max of 0 keeps it
    /// too; and a rest the input already holds whole (a read took part of it) is dropped at once, the socket not read.
    /// </summary>
    /// <param name="rest">"left" (chunks sent after the drain, max exactly their octets), "none" (only the last chunk
    /// to come, max 0) or "held" (the rest and the last chunk in the input before the drain).</param>
    [Theory]
    [InlineData("left")]
    [InlineData("none")]
    [InlineData("held")]
    public void DrainsAChunkedBodyToItsEnd(string rest)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(100 * 1024, 21);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/next")
            {
                Send(socket, Head(5), "after"u8);
                return StreamOrigin.Next.Serve;
            }

            Send(socket, ChunkedHead(), Chunk(data.AsSpan(0, 1000)));
            more.Pass();
            if (rest == "left")
            {
                for (int at = 1000; at < data.Length; at += 10_000)
                {
                    socket.Send(Chunk(data.AsSpan(at, Math.Min(10_000, data.Length - at))));
                }
            }
            else if (rest == "held")
            {
                socket.Send(Chunk(data.AsSpan(1000, 30_000)));
            }

            socket.Send("0\r\n\r\n"u8);
            return StreamOrigin.Next.Serve;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((1000, 0), call.Read(4096));
            nuint max = rest == "left" ? (nuint)(data.Length - 1000) : 0;
            if (rest == "held")
            {
                more.Open();
                Pause.AtLeast(100);                                         // the rest and the end in the kernel
                Assert.Equal((100, 0), call.Read(100));                     // one recv takes them all into the input
                max = 30_000 - 100;
            }

            Assert.Equal(0, call.Drain(max, 5000));
            if (rest != "held")
            {
                more.Open();
            }

            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(0, call.Calls[^1].Length);
            var next = engine.PostWhole(up, "/next");
            next.WaitHead();
            Assert.Equal("after", next.WholeBody);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            more.Open();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// What a drain cannot keep closes - on_body's final call the reason, with no octets - and the next request takes
    /// a new connection: a Content-Length rest past max, at once (-EMSGSIZE: nothing read for nothing); a chunked
    /// body's octets past max, met on the way (-EMSGSIZE); a body the close delimits, at once (-ECANCELED: its end is
    /// the close); a drain past its window while the upstream trickles octets that would keep a response's window
    /// open (-ETIMEDOUT: the drain's window is its own); a read the worker took and had not answered, ended as a cancel
    /// ends it (-ECANCELED, in that read's buffer).
    /// </summary>
    /// <param name="what">"length", "chunked", "close", "timeout" or "read".</param>
    [Theory]
    [InlineData("length")]
    [InlineData("chunked")]
    [InlineData("close")]
    [InlineData("timeout")]
    [InlineData("read")]
    public void ClosesWhatADrainCannotKeep(string what)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(64 * 1024, 22);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/next")
            {
                Send(socket, Head(5), "after"u8);
                return StreamOrigin.Next.Serve;
            }

            switch (what)
            {
                case "chunked":
                    Send(socket, ChunkedHead(), Chunk(data.AsSpan(0, 1000)));
                    more.Pass();
                    socket.Send(Chunk(data.AsSpan(1000)));
                    return StreamOrigin.Next.Hold;
                case "close":
                    Send(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"u8, data.AsSpan(0, 1000));
                    return StreamOrigin.Next.Hold;
                case "timeout":
                    Send(socket, Head(data.Length), data.AsSpan(0, 1000));
                    more.Pass();
                    for (int at = 1000; at < 6000; at += 100)              // 100 octets every 100 ms, 5 s of them
                    {
                        socket.Send(data.AsSpan(at, 100));
                        Pause.AtLeast(100);
                    }

                    return StreamOrigin.Next.Hold;
                default:                                                    // "length" (2 MiB), "read"
                    Send(socket, Head(what == "length" ? 2 << 20 : data.Length), data.AsSpan(0, 1000));
                    return StreamOrigin.Next.Hold;
            }
        });
        using var engine = new StreamEngine(workers: 1);
        // (timeout) A response window shorter than the drain's, which the trickle would keep open forever.
        nint up = TestProxy.Upstream(origin.Port, o => what == "timeout" ? o with { ResponseTimeoutMs = 300 } : o);
        try
        {
            var call = engine.Post(up, "/", pull: true);
            call.WaitHead();
            Assert.Equal((1000, 0), call.Read(4096));
            if (what == "read")
            {
                Assert.Equal(0, call.StartRead(4096));
                Pause.AtLeast(100);                                         // taken: it waits for the socket
            }

            int before = call.Calls.Count;
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, call.Drain((nuint)(what == "chunked" ? 10 * 1024 : 1024 * 1024), what == "timeout" ? 600u : 5000u));
            more.Open();
            int expected = what switch
            {
                "length" or "chunked" => Emsgsize,
                "timeout" => Etimedout,
                _ => Ecanceled,
            };
            Assert.Equal(expected, call.WaitEnd());
            if (what == "timeout")
            {
                Assert.InRange(clock.ElapsedMilliseconds, 500, 4000);
            }

            Assert.Equal(before + 1, call.Calls.Count);                     // the end alone: (read) that read's answer
            Assert.Equal(0, call.Calls[^1].Length);
            Assert.Equal(what == "read", call.Calls[^1].InReadBuffer);
            var next = engine.PostWhole(up, "/next");
            next.WaitHead();
            Assert.Equal("after", next.WholeBody);
            Assert.Equal(2, origin.Connections);
        }
        finally
        {
            more.Open();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// While the worker is held in another stream's on_body: a drain of a stream whose read is posted and not taken
    /// yet is refused (-EBUSY); a cancel and then a drain, both taken after the hold in that order, end the stream once
    /// with the cancel's -ECANCELED - the drain, finding it ended, only frees its record: nothing more reaches on_body.
    /// </summary>
    [Fact]
    public void RefusesOrFreesADrainThatComesTooLate()
    {
        Platform.RequireLinuxX64();
        var hold = new Gate();
        var held = new ManualResetEventSlim();
        using var origin = new StreamOrigin((socket, _) =>
        {
            Send(socket, Head(100_000), Data(1000, 23));
            return StreamOrigin.Next.Hold;
        });
        using var engine = new StreamEngine(workers: 1);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            var reading = engine.Post(up, "/reading", pull: true);
            var late = engine.Post(up, "/late", pull: true);
            reading.WaitHead();
            late.WaitHead();
            var pushed = engine.Post(up, "/pushed", pull: false, push: (_, _) =>
            {
                held.Set();
                hold.Pass();                                                // the worker is held here
                return 1;
            });
            Assert.True(held.Wait(20_000, TestContext.Current.CancellationToken), "the pushed stream's on_body never ran");

            Assert.Equal(0, reading.StartRead(4096));
            Assert.Equal(Ebusy, reading.Drain(1024, 1000));
            Assert.Equal(0, late.Cancel());
            Assert.Equal(0, late.Drain(1024 * 1024, 5000));
            hold.Open();

            Assert.Equal((1000, 0), reading.WaitRead());
            Assert.Equal(Ecanceled, late.WaitEnd());
            Assert.Single(late.Calls);
            Pause.AtLeast(100);
            Assert.Single(late.Calls);
            Assert.Equal(0, reading.Cancel());
            Assert.Equal(Ecanceled, reading.WaitEnd());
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
    /// What cannot be streamed is refused at once, nothing posted, no callback: a NULL server, upstream, request, head
    /// or on_body, a flag not known, a body pointer missing for its length (-EINVAL); a server not started
    /// (-ECANCELED); a request the writer refuses (-HTTPASM_ERROR_*). A resume, read or drain with a NULL server or
    /// stream, a read with no buffer, no room or a flag not known: -EINVAL.
    /// </summary>
    [Fact]
    public void RefusesWhatCannotBeStreamed()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((_, _) => StreamOrigin.Next.Hold);
        using var engine = new StreamEngine(workers: 1);
        using var stopped = new StreamEngine(workers: 1, start: false);
        nint up = TestProxy.Upstream(origin.Port);
        try
        {
            Assert.Equal(Einval, engine.PostRaw(0, up, "/", 0, true, true));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, 0, "/", 0, true, true));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, up, null, 0, true, true));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, up, "/", 0, false, true));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, up, "/", 0, true, false));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, up, "/", 4, true, true));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, up, "/", 0, true, true, missingBody: true));
            Assert.Equal(Ecanceled, stopped.PostRaw(stopped.Server, up, "/", 0, true, true));
            Assert.True(engine.PostRaw(engine.Server, up, "/bad\r", 0, true, true) < 0);     // the writer refuses a CR

            byte one = 0;
            Assert.Equal(Einval, Native.UpstreamResume(0, 1));
            Assert.Equal(Einval, Native.UpstreamResume(engine.Server, 0));
            Assert.Equal(Einval, Native.UpstreamRead(0, 1, &one, 1, 0));
            Assert.Equal(Einval, Native.UpstreamRead(engine.Server, 0, &one, 1, 0));
            Assert.Equal(Einval, Native.UpstreamRead(engine.Server, 1, null, 1, 0));
            Assert.Equal(Einval, Native.UpstreamRead(engine.Server, 1, &one, 0, 0));
            Assert.Equal(Einval, Native.UpstreamRead(engine.Server, 1, &one, 1, 2));         // a flag not known
            Assert.Equal(Einval, Native.UpstreamDrain(0, 1, 0, 0));
            Assert.Equal(Einval, Native.UpstreamDrain(engine.Server, 0, 0, 0));
            Pause.AtLeast(100);
            Assert.Equal(0, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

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

    /// <summary>A 200's head with Transfer-Encoding: chunked.</summary>
    /// <returns>Its octets.</returns>
    private static byte[] ChunkedHead() => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"u8.ToArray();

    /// <summary>One chunk: its size line, its octets, its CRLF.</summary>
    /// <param name="octets">The chunk's octets.</param>
    /// <returns>Its framing and octets.</returns>
    private static byte[] Chunk(ReadOnlySpan<byte> octets) =>
        [.. Encoding.Latin1.GetBytes($"{octets.Length:x}\r\n"), .. octets, .. "\r\n"u8];

    /// <summary>Sends pieces as one write: they reach the client together (one segment on loopback when small).</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="first">The first piece.</param>
    /// <param name="second">The second, or empty.</param>
    /// <param name="third">The third, or empty.</param>
    /// <param name="fourth">The fourth, or empty.</param>
    private static void Send(Socket socket, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second = default,
        ReadOnlySpan<byte> third = default, ReadOnlySpan<byte> fourth = default)
    {
        byte[] all = [.. first, .. second, .. third, .. fourth];
        socket.Send(all);
    }
}

/// <summary>C2's constants (httpasm.h).</summary>
internal static class StreamAbi
{
    /// <summary>HTTPASM_UPSTREAM_STREAM_PULL: pulled reads; pushed chunks without it.</summary>
    public const uint Pull = 1;

    /// <summary>HTTPASM_UPSTREAM_STREAM_LENT: the request's body lent until the answer's head.</summary>
    public const uint Lent = 2;

    /// <summary>HTTPASM_UPSTREAM_READ_FILL: httpasm_upstream_read's flag - answered only once the buffer is full, the
    /// body ended or it failed.</summary>
    public const uint Fill = 1;
}

/// <summary>A one-way gate between the test and an origin's script: <see cref="Pass"/> waits for an
/// <see cref="Open"/> (each opening lets one pass), or 20 s - then it throws, so a failed test never strands the
/// origin's thread.</summary>
internal sealed class Gate
{
    /// <summary>The openings not passed yet.</summary>
    private readonly SemaphoreSlim openings = new(0);

    /// <summary>Lets one <see cref="Pass"/> through.</summary>
    public void Open() => openings.Release();

    /// <summary>Waits for an opening.</summary>
    /// <exception cref="TimeoutException">None came in 20 s.</exception>
    public void Pass()
    {
        if (!openings.Wait(20_000))
        {
            throw new TimeoutException("the gate never opened");
        }
    }
}

/// <summary>
/// An HTTP/1.1 origin on 127.0.0.1 whose answers a test plays out step by step: each request (head and Content-Length
/// body) is read and recorded, then the script sends what it wants when it wants - waiting on the test's
/// <see cref="Gate"/>s between pieces - and says what the connection does next. Each connection is served on a thread
/// of its own (LongRunning), so a held one never delays another.
/// </summary>
internal sealed class StreamOrigin : IDisposable
{
    /// <summary>The listener.</summary>
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);

    /// <summary>The script.</summary>
    private readonly Func<Socket, UpstreamRequest, Next> script;

    /// <summary>Set by Dispose: held connections end, the accept loop stops.</summary>
    private readonly ManualResetEventSlim stopped = new();

    /// <summary>Every accepted socket, closed by Dispose.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>Connections accepted so far.</summary>
    private int connections;

    /// <summary>Starts listening and accepting.</summary>
    /// <param name="script">Plays out each request's answer on its connection (on the connection's thread).</param>
    public StreamOrigin(Func<Socket, UpstreamRequest, Next> script)
    {
        this.script = script;
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task.Factory.StartNew(Accept, TaskCreationOptions.LongRunning);
    }

    /// <summary>What a connection does after an answer.</summary>
    internal enum Next
    {
        /// <summary>Reads the next request.</summary>
        Serve,

        /// <summary>Closes (a FIN).</summary>
        Close,

        /// <summary>Closes with a reset (SO_LINGER 0: an RST).</summary>
        Reset,

        /// <summary>Stays open, silent, until the origin is disposed.</summary>
        Hold,
    }

    /// <summary>The port it listens on.</summary>
    public int Port { get; }

    /// <summary>How many connections it accepted.</summary>
    public int Connections => Volatile.Read(ref connections);

    /// <summary>Every request read, in the order they came.</summary>
    public ConcurrentQueue<UpstreamRequest> Requests { get; } = new();

    /// <summary>(C2's uploads) Passed after each request's head and before its body is read: a test holds the body's
    /// reading - and so fills the client's socket - until it opens the gate (once for each request). Null: no wait.</summary>
    public Gate? BodyGate { get; init; }

    /// <summary>(C2's uploads) Each chunked request body's chunk sizes, in the order the bodies came.</summary>
    public ConcurrentQueue<int[]> ChunkSizes { get; } = new();

    /// <summary>Stops listening and closes every connection (held ones end now).</summary>
    public void Dispose()
    {
        stopped.Set();
        listener.Stop();
        foreach (Socket socket in sockets)
        {
            socket.Dispose();
        }
    }

    /// <summary>Accepts until disposed, serving each connection on its own thread.</summary>
    private void Accept()
    {
        while (!stopped.IsSet)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            catch (Exception e) when (e is InvalidOperationException or SocketException or ObjectDisposedException)
            {
                return;                                                     // stopped
            }

            int index = Interlocked.Increment(ref connections);
            sockets.Add(socket);
            Task.Factory.StartNew(() => Serve(socket, index), TaskCreationOptions.LongRunning);
        }
    }

    /// <summary>Serves one connection: requests in order, each played out by the script, until it ends.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="connection">Its number (1 for the first).</param>
    private void Serve(Socket socket, int connection)
    {
        socket.NoDelay = true;
        var input = new List<byte>();
        byte[] buffer = new byte[65536];
        int index = 0;
        try
        {
            while (true)
            {
                int end;
                while ((end = HeadEnd(input)) < 0)
                {
                    int n = socket.Receive(buffer);
                    if (n == 0)
                    {
                        return;
                    }

                    input.AddRange(buffer.AsSpan(0, n).ToArray());
                }

                string head = Encoding.Latin1.GetString(input.GetRange(0, end).ToArray());
                input.RemoveRange(0, end + 4);
                string[] lines = head.Split("\r\n");
                string[] start = lines[0].Split(' ');
                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string line in lines.Skip(1))
                {
                    int colon = line.IndexOf(':', StringComparison.Ordinal);
                    headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
                }

                BodyGate?.Pass();
                byte[] body;
                if (headers.TryGetValue("Transfer-Encoding", out string? coding)
                    && coding.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                {
                    // (C2's uploads) A chunked body, decoded: its chunks' sizes recorded, its trailer section read past.
                    var sizes = new List<int>();
                    if (ReadChunked(socket, input, buffer, sizes) is not { } chunked)
                    {
                        return;
                    }

                    ChunkSizes.Enqueue([.. sizes]);
                    body = chunked;
                }
                else
                {
                    int length = headers.TryGetValue("Content-Length", out string? text)
                        ? int.Parse(text, System.Globalization.CultureInfo.InvariantCulture) : 0;
                    if (!Fill(socket, input, buffer, length))
                    {
                        return;
                    }

                    body = input.GetRange(0, length).ToArray();
                    input.RemoveRange(0, length);
                }

                var request = new UpstreamRequest(connection, ++index, start[0], start[1], headers, body, head);
                Requests.Enqueue(request);
                switch (script(socket, request))
                {
                    case Next.Serve:
                        continue;
                    case Next.Reset:
                        socket.LingerState = new LingerOption(true, 0);     // the close below sends an RST
                        return;
                    case Next.Hold:
                        stopped.Wait();
                        return;
                    default:
                        return;                                             // (the finally closes it: a FIN)
                }
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or TimeoutException)
        {
            // The client closed, the test ended, or a gate never opened (the test failed): nothing more to serve.
        }
        finally
        {
            socket.Dispose();
        }
    }

    /// <summary>Receives until the input holds at least <paramref name="count"/> octets.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="input">The octets read and not consumed.</param>
    /// <param name="buffer">The receive buffer.</param>
    /// <param name="count">How many the input must hold.</param>
    /// <returns>False when the client closed first.</returns>
    internal static bool Fill(Socket socket, List<byte> input, byte[] buffer, int count)
    {
        while (input.Count < count)
        {
            int n = socket.Receive(buffer);
            if (n == 0)
            {
                return false;
            }

            input.AddRange(buffer.AsSpan(0, n).ToArray());
        }

        return true;
    }

    /// <summary>(C2's uploads) A chunked body (RFC 9112 7.1) decoded from the input and the socket: each chunk's size
    /// recorded, the last chunk's trailer section read through its empty line.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="input">The octets read and not consumed (the body's start among them).</param>
    /// <param name="buffer">The receive buffer.</param>
    /// <param name="sizes">Receives each chunk's size, in order.</param>
    /// <returns>The body, or null when the client closed first.</returns>
    internal static byte[]? ReadChunked(Socket socket, List<byte> input, byte[] buffer, List<int> sizes)
    {
        var body = new List<byte>();
        while (true)
        {
            int line;
            while ((line = LineEnd(input)) < 0)
            {
                if (!Fill(socket, input, buffer, input.Count + 1))
                {
                    return null;
                }
            }

            int size = int.Parse(Encoding.Latin1.GetString(input.GetRange(0, line).ToArray()),
                System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
            input.RemoveRange(0, line + 2);
            if (size == 0)
            {
                // The trailer section: field lines up to an empty one.
                while (true)
                {
                    while ((line = LineEnd(input)) < 0)
                    {
                        if (!Fill(socket, input, buffer, input.Count + 1))
                        {
                            return null;
                        }
                    }

                    input.RemoveRange(0, line + 2);
                    if (line == 0)
                    {
                        return [.. body];
                    }
                }
            }

            sizes.Add(size);
            if (!Fill(socket, input, buffer, size + 2))
            {
                return null;
            }

            body.AddRange(input.GetRange(0, size));
            input.RemoveRange(0, size + 2);                                 // its octets and their CRLF
        }
    }

    /// <summary>Where the input's first line ends (its CRLF), or -1.</summary>
    /// <param name="input">The octets read.</param>
    /// <returns>The index of the CR, or -1.</returns>
    private static int LineEnd(List<byte> input)
    {
        for (int i = 0; i + 1 < input.Count; i++)
        {
            if (input[i] == '\r' && input[i + 1] == '\n')
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>Where the head's blank line starts (its CRLFCRLF), or -1.</summary>
    /// <param name="input">The octets read so far.</param>
    /// <returns>The index of the CRLFCRLF, or -1.</returns>
    private static int HeadEnd(List<byte> input)
    {
        for (int i = 0; i + 3 < input.Count; i++)
        {
            if (input[i] == '\r' && input[i + 1] == '\n' && input[i + 2] == '\r' && input[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }
}

/// <summary>
/// A server that never listens whose workers carry streamed posts (httpasm_upstream_post_streamed): each post is a
/// <see cref="StreamCall"/>, its GCHandle both callbacks' context and the cancel's key.
/// </summary>
internal sealed unsafe partial class StreamEngine : IDisposable
{
    /// <summary>Every call made, released at <see cref="Dispose"/>.</summary>
    private readonly List<StreamCall> calls = [];

    /// <summary>Creates the server (HTTPASM_SERVER_NO_LISTEN, the workers given, io_uring in an io_uring run) and
    /// starts it unless told not to.</summary>
    /// <param name="workers">Worker threads.</param>
    /// <param name="start">False to leave it created, not started (a post then gets -ECANCELED).</param>
    /// <exception cref="InvalidOperationException">The server could not be created or started.</exception>
    public StreamEngine(uint workers, bool start = true)
    {
        var o = new ServerOptions { Flags = (ushort)(ServerIo.NoListen | (TestServer.UringRun ? ServerIo.AskUring : 0)), Workers = workers };
        int error = 0;
        Server = Native.ServerCreate(&o, &error);
        if (Server == 0)
        {
            throw new InvalidOperationException($"httpasm_server_create: {error}");
        }

        if (start && Native.ServerStart(Server) is var started and not 0)
        {
            Native.ServerDestroy(Server);
            throw new InvalidOperationException($"httpasm_server_start: {started}");
        }
    }

    /// <summary>The native server (0 once disposed).</summary>
    public nint Server { get; private set; }

    /// <summary>Posts a GET whose answer streams.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    /// <param name="push">(pushed) on_body's answer for each chunk, by its index: nonzero pauses (null: 0).</param>
    /// <param name="body">A body (a POST then), or null.</param>
    /// <param name="lent">Lend the body (HTTPASM_UPSTREAM_STREAM_LENT): the caller keeps it pinned until the head.</param>
    /// <param name="onCanceled">Runs on the worker when head() hears -ECANCELED (a post the worker's end ended).</param>
    /// <param name="onStream">Runs on the worker inside head() once it named a stream: a read lent there comes before
    /// the worker's handling of the head returned.</param>
    /// <param name="expect">(C2) The request expects 100 (Continue): HTTPASM_REQUEST_EXPECT_CONTINUE in its flags.</param>
    /// <param name="method">The method; null: GET without a body, POST with one.</param>
    /// <returns>The call (the engine releases it).</returns>
    /// <exception cref="InvalidOperationException">The post was refused.</exception>
    public StreamCall Post(nint upstream, string target, bool pull, Func<StreamCall, int, int>? push = null, byte[]? body = null,
        bool lent = false, Action<StreamCall>? onCanceled = null, Action<StreamCall>? onStream = null, bool expect = false,
        string? method = null)
    {
        var call = new StreamCall(this, pull) { Push = push, OnCanceled = onCanceled, OnStream = onStream };
        int result = Submit(Server, upstream, method ?? (body is null ? "GET" : "POST"), target, body, (nuint)(body?.Length ?? 0),
            (pull ? StreamAbi.Pull : 0) | (lent ? StreamAbi.Lent : 0), true, true, call,
            expect ? Abi.RequestExpectContinue : 0);
        if (result != 0)
        {
            Forget(call);
            throw new InvalidOperationException($"httpasm_upstream_post_streamed: {result}");
        }

        return call;
    }

    /// <summary>(C2's uploads) Posts an upload (httpasm_upstream_post_upload): a request whose body follows in pieces
    /// (<see cref="StreamCall.Send"/>), framed by its length or chunked.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <param name="length">The body's length, or null: chunked.</param>
    /// <param name="pull">The answer's body pulled, or pushed.</param>
    /// <param name="method">The method (POST by default).</param>
    /// <param name="expect">(C2) The request expects 100 (Continue): HTTPASM_REQUEST_EXPECT_CONTINUE in its flags.</param>
    /// <param name="requestFlags">Other HTTPASM_REQUEST_* of it (<see cref="Abi.RequestRawTarget"/>, say).</param>
    /// <returns>The call, its <see cref="StreamCall.Upload"/> the handle the sends take.</returns>
    /// <exception cref="InvalidOperationException">The post was refused.</exception>
    public StreamCall PostUpload(nint upstream, string target, long? length, bool pull = true, string method = "POST",
        bool expect = false, uint requestFlags = 0)
    {
        var call = new StreamCall(this, pull);
        nint stream = 0;
        int result = SubmitUpload(Server, upstream, method, target, length is { } l ? (nuint)l : UploadAbi.LengthUnknown,
            pull ? StreamAbi.Pull : 0, UploadParts.All, call, &stream, requestFlags | (expect ? Abi.RequestExpectContinue : 0));
        if (result != 0)
        {
            Forget(call);
            throw new InvalidOperationException($"httpasm_upstream_post_upload: {result}");
        }

        call.Upload = stream;
        return call;
    }

    /// <summary>(C2's uploads) Posts an upload with the caller's arguments, some of them NULL, for the refusals: no call
    /// is kept, and the stream's out pointer is checked NULL after a refusal.</summary>
    /// <param name="server">The server (0 for a NULL).</param>
    /// <param name="upstream">The upstream (0 for a NULL).</param>
    /// <param name="target">The target, or null for a NULL request.</param>
    /// <param name="length">The length as given.</param>
    /// <param name="flags">The flags as given.</param>
    /// <param name="parts">The callbacks and out pointer passed (the others NULL).</param>
    /// <returns>httpasm_upstream_post_upload's result.</returns>
    /// <exception cref="InvalidOperationException">A refused post left a stream behind.</exception>
    public int PostUploadRaw(nint server, nint upstream, string? target, nuint length, uint flags, UploadParts parts)
    {
        var call = new StreamCall(this, pull: true);
        nint stream = 7;                                                    // overwritten with NULL by a refusal
        int result = SubmitUpload(server, upstream, "POST", target, length, flags, parts, call,
            (parts & UploadParts.Stream) != 0 ? &stream : null);
        if (result != 0)
        {
            Forget(call);
            if ((parts & UploadParts.Stream) != 0 && stream != 0)
            {
                throw new InvalidOperationException($"a refused upload left the stream {stream}");
            }
        }

        return result;
    }

    /// <summary>Posts a streamed GET and keeps only its result: no call is made (for a post expected to be refused).</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>httpasm_upstream_post_streamed's result.</returns>
    public int PostOnly(nint upstream, string target)
    {
        var call = new StreamCall(this, pull: true);
        int result = Submit(Server, upstream, "GET", target, null, 0, StreamAbi.Pull, true, true, call);
        if (result != 0)
        {
            Forget(call);
        }

        return result;
    }

    /// <summary>Posts a GET whose answer comes whole (httpasm_upstream_post): its done() is head()'s shape, so the call
    /// records it as an answer that came whole.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>The call (dispose it).</returns>
    /// <exception cref="InvalidOperationException">The post was refused.</exception>
    public StreamCall PostWhole(nint upstream, string target)
    {
        var call = new StreamCall(this, pull: false);
        HttpRequest request = default;
        byte[] text = Encoding.Latin1.GetBytes("GET" + target + "post.test");
        fixed (byte* t = text)
        {
            request = new HttpRequest
            {
                Method = t, MethodLength = 3, Target = t + 3, TargetLength = (uint)target.Length,
                Authority = t + 3 + target.Length, AuthorityLength = 9,
            };
            int result = Native.UpstreamPost(Server, upstream, &request, null, 0, StreamCall.HeadCallback, call.Context);
            if (result != 0)
            {
                Forget(call);
                throw new InvalidOperationException($"httpasm_upstream_post: {result}");
            }
        }

        return call;
    }

    /// <summary>(C2: Expect: 100-continue) Posts a request with a body whose answer comes whole - httpasm_upstream_post
    /// (the body copied) or httpasm_upstream_post_borrowed (the body lent: a copy in native memory the call owns, freed
    /// with it, so it outlives done()) - its done() recorded as head()'s whole answer.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="body">The body.</param>
    /// <param name="borrowed">Lend the body (httpasm_upstream_post_borrowed), or have it copied.</param>
    /// <param name="requestFlags">The request's HTTPASM_REQUEST_* flags (an expectation's).</param>
    /// <returns>The call (the engine releases it).</returns>
    /// <exception cref="InvalidOperationException">The post was refused.</exception>
    public StreamCall PostBody(nint upstream, string method, string target, byte[] body, bool borrowed, uint requestFlags)
    {
        var call = new StreamCall(this, pull: false);
        byte* lent = borrowed && body.Length > 0 ? call.Own(body) : null;
        const string authority = "post.test";
        byte[] text = Encoding.Latin1.GetBytes(method + target + authority);
        fixed (byte* t = text)
        fixed (byte* b = body)
        {
            var request = new HttpRequest
            {
                Method = t, MethodLength = (uint)method.Length,
                Target = t + method.Length, TargetLength = (uint)target.Length,
                Authority = t + method.Length + target.Length, AuthorityLength = (uint)authority.Length,
                Flags = requestFlags,
            };
            int result = borrowed
                ? Native.UpstreamPostBorrowed(Server, upstream, &request, lent, (nuint)body.Length, StreamCall.HeadCallback, call.Context)
                : Native.UpstreamPost(Server, upstream, &request, b, (nuint)body.Length, StreamCall.HeadCallback, call.Context);
            if (result != 0)
            {
                Forget(call);
                throw new InvalidOperationException($"httpasm_upstream_post{(borrowed ? "_borrowed" : "")}: {result}");
            }
        }

        return call;
    }

    /// <summary>Posts with every argument the caller's (a NULL server, upstream or request; a callback left out; any
    /// flags; a body pointer missing for its length), for the refusals.</summary>
    /// <param name="server">The server (0 for a NULL).</param>
    /// <param name="upstream">The upstream (0 for a NULL).</param>
    /// <param name="target">The target, or null for a NULL request.</param>
    /// <param name="flags">The flags as given.</param>
    /// <param name="head">False to pass a NULL head.</param>
    /// <param name="onBody">False to pass a NULL on_body.</param>
    /// <param name="missingBody">True to pass a length of 10 with no body.</param>
    /// <returns>httpasm_upstream_post_streamed's result.</returns>
    public int PostRaw(nint server, nint upstream, string? target, uint flags, bool head, bool onBody, bool missingBody = false)
    {
        var call = new StreamCall(this, pull: true);
        int result = target is null
            ? Native.UpstreamPostStreamed(server, upstream, null, null, 0, flags, StreamCall.HeadCallback, StreamCall.BodyCallback, call.Context)
            : Submit(server, upstream, "GET", target, null, missingBody ? 10u : 0u, flags, head, onBody, call);
        if (result != 0)
        {
            Forget(call);
        }

        return result;
    }

    /// <summary>Stops and frees the server - streams still on their way end with -ECANCELED in on_body (after the
    /// stop's grace), every callback done when it returns - then releases every call this engine made (their handles
    /// and buffers: no callback can name them any more). Idempotent.</summary>
    public void Dispose()
    {
        if (Server != 0)
        {
            Native.ServerDestroy(Server);
            Server = 0;
        }

        lock (calls)
        {
            foreach (StreamCall call in calls)
            {
                call.Release();
            }

            calls.Clear();
        }
    }

    /// <summary>Takes a call into this engine's keeping: released at <see cref="Dispose"/>, after the server, so a
    /// stream a test leaves unfinished (a failed assertion) still finds its call when the stop ends it.</summary>
    /// <param name="call">The call.</param>
    internal void Keep(StreamCall call)
    {
        lock (calls)
        {
            calls.Add(call);
        }
    }

    /// <summary>
    /// (C5) Waits until the engine's worker - of one alone - has taken everything that was posted before: a request of its own goes behind all of it and is canceled at once, and a worker takes posts in their order, so that its end says
    /// that the others were taken. For a test whose other side speaks next: a worker that loses its CPU between two pieces of a content, as on a busy machine, would find the answer and the rest of the pieces together, and take the answer first.
    /// </summary>
    /// <param name="upstream">An upstream whose connection stands. Its origin may see the request ("/behind") begin and be reset.</param>
    public void WaitTaken(nint upstream)
    {
        StreamCall behind = Post(upstream, "/behind", pull: true);
        Assert.Equal(0, behind.Cancel());
        behind.WaitHead();
        Assert.Equal(-125, behind.HeadError);                       // (ECANCELED: nothing else ended it)
    }

    /// <summary>(C4b) Lets go of a call that is over - its final status heard, every piece of its back - before the engine
    /// does: its handle and the native memory it lent, for a test that watches the heap. Footgun: a callback still to come
    /// would find no call (<see cref="StreamCall.Orphans"/>).</summary>
    /// <param name="call">The call.</param>
    public void Retire(StreamCall call) => Forget(call);

    /// <summary>Releases a call whose post was refused at once (no callback will ever name it).</summary>
    /// <param name="call">The call.</param>
    private void Forget(StreamCall call)
    {
        lock (calls)
        {
            calls.Remove(call);
        }

        call.Release();
    }

    /// <summary>(C2's uploads) httpasm_upstream_post_upload with a request built here: the method, target, Host
    /// "post.test"; a target of null passes a NULL request.</summary>
    /// <param name="server">The server.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target, or null.</param>
    /// <param name="length">The length as given.</param>
    /// <param name="flags">The flags.</param>
    /// <param name="parts">The callbacks passed (the others NULL).</param>
    /// <param name="call">The call: its context.</param>
    /// <param name="stream">Where the upload's handle goes, or null.</param>
    /// <param name="requestFlags">(C2) The request's HTTPASM_REQUEST_* flags (an expectation's), 0 by default.</param>
    /// <returns>The post's result.</returns>
    private static int SubmitUpload(nint server, nint upstream, string method, string? target, nuint length, uint flags,
        UploadParts parts, StreamCall call, nint* stream, uint requestFlags = 0)
    {
        nint head = (parts & UploadParts.Head) != 0 ? StreamCall.HeadCallback : 0;
        nint onBody = (parts & UploadParts.OnBody) != 0 ? StreamCall.BodyCallback : 0;
        nint onSent = (parts & UploadParts.OnSent) != 0 ? StreamCall.SentCallback : 0;
        if (target is null)
        {
            return Native.UpstreamPostUpload(server, upstream, null, length, flags, head, onBody, onSent, call.Context, stream);
        }

        const string authority = "post.test";
        byte[] text = Encoding.Latin1.GetBytes(method + target + authority);
        fixed (byte* t = text)
        {
            var request = new HttpRequest
            {
                Method = t, MethodLength = (uint)method.Length,
                Target = t + method.Length, TargetLength = (uint)target.Length,
                Authority = t + method.Length + target.Length, AuthorityLength = (uint)authority.Length,
                Flags = requestFlags,
            };
            return Native.UpstreamPostUpload(server, upstream, &request, length, flags, head, onBody, onSent, call.Context, stream);
        }
    }

    /// <summary>httpasm_upstream_post_streamed with a request built here: the method, target, Host "post.test".</summary>
    /// <param name="server">The server.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="body">The body (pinned by the caller when lent), or null.</param>
    /// <param name="length">The length as given.</param>
    /// <param name="flags">The flags.</param>
    /// <param name="head">False to pass a NULL head.</param>
    /// <param name="onBody">False to pass a NULL on_body.</param>
    /// <param name="call">The call: its context.</param>
    /// <param name="requestFlags">(C2) The request's HTTPASM_REQUEST_* flags (an expectation's), 0 by default.</param>
    /// <returns>The post's result.</returns>
    private static int Submit(nint server, nint upstream, string method, string target, byte[]? body, nuint length, uint flags,
        bool head, bool onBody, StreamCall call, uint requestFlags = 0)
    {
        const string authority = "post.test";
        byte[] text = Encoding.Latin1.GetBytes(method + target + authority);
        fixed (byte* t = text)
        fixed (byte* b = body)
        {
            var request = new HttpRequest
            {
                Method = t, MethodLength = (uint)method.Length,
                Target = t + method.Length, TargetLength = (uint)target.Length,
                Authority = t + method.Length + target.Length, AuthorityLength = (uint)authority.Length,
                Flags = requestFlags,
            };
            return Native.UpstreamPostStreamed(server, upstream, &request, b, length, flags,
                head ? StreamCall.HeadCallback : 0, onBody ? StreamCall.BodyCallback : 0, call.Context);
        }
    }
}

/// <summary>
/// One streamed post as its callbacks saw it - head() (the stream, the status, a whole answer's body, the error) and
/// every on_body call (its octets, whether they were in the buffer lent, its status), with the thread each ran on - and
/// the caller's side of it: reads (each lends a buffer of native memory, freed with the call), resumes, the cancel.
/// Its engine keeps it and releases it after the server is gone. The callbacks never throw (an exception would end
/// the process from the worker): what they cannot record goes to <see cref="Failures"/>, and a callback whose call
/// is gone (its handle freed) is counted in <see cref="Orphans"/>.
/// </summary>
internal sealed unsafe partial class StreamCall
{
    /// <summary>(C5) head(), or done(), once the outcome is recorded and before a waiter wakes: PinHarness.cs has it.</summary>
    /// <param name="response">The answer, or null: a failure.</param>
    partial void Answered(ClientResponse* response);

    /// <summary>(C5) on_body, before anything is recorded: UpstreamTrailerTests.cs has it, and asks each call of every test for its trailers.</summary>
    /// <param name="status">The call's status.</param>
    partial void Told(int status);

    /// <summary>Callbacks that found no call behind their context (its handle freed): never expected.</summary>
    private static int orphans;

    /// <summary>The engine (its server: the calls' first argument).</summary>
    private readonly StreamEngine engine;

    /// <summary>The body's octets so far, in order.</summary>
    private readonly MemoryStream body = new();

    /// <summary>Every on_body call, in order.</summary>
    private readonly List<Delivery> calls = [];

    /// <summary>The threads the callbacks ran on.</summary>
    private readonly HashSet<int> threads = [];

    /// <summary>Every buffer a read lent, freed by Dispose (a read on its way may still be given one at the end).</summary>
    private readonly List<nint> buffers = [];

    /// <summary>(C2's uploads) Every piece sent, in the order sent (its native struct; its octets are in
    /// <see cref="buffers"/>), freed with the call.</summary>
    private readonly List<nint> pieces = [];

    /// <summary>(C2's uploads) Every on_sent call: the piece's index in <see cref="pieces"/> and its status.</summary>
    private readonly List<(int Piece, int Status)> sent = [];

    /// <summary>Set by head().</summary>
    private readonly ManualResetEventSlim headSeen = new();

    /// <summary>Set by the final on_body.</summary>
    private readonly ManualResetEventSlim ended = new();

    /// <summary>(C2: Expect: 100-continue) Set by on_sent's pieceless call: the body may come.</summary>
    private readonly ManualResetEventSlim continued = new();

    /// <summary>(C2: Expect: 100-continue) Managed objects the library reads while the call runs - a lent body's array -
    /// held until the call is released (after its server is gone): an array of the pinned object heap never moves, but
    /// the collector frees it once nothing references it.</summary>
    private readonly List<object> kept = [];

    /// <summary>Released by each on_body of a pulled stream (a read answered).</summary>
    private readonly SemaphoreSlim readDone = new(0);

    /// <summary>The buffer of the read on its way, or null.</summary>
    private byte* reading;

    /// <summary>This object's handle: the callbacks' context.</summary>
    private GCHandle self;

    /// <summary>Creates the call and its handle.</summary>
    /// <param name="engine">Its engine.</param>
    /// <param name="pull">Pulled reads, or pushed chunks.</param>
    public StreamCall(StreamEngine engine, bool pull)
    {
        this.engine = engine;
        Pull = pull;
        self = GCHandle.Alloc(this);
        Context = GCHandle.ToIntPtr(self);
        engine.Keep(this);
    }

    /// <summary>Callbacks so far that found no call behind their context.</summary>
    public static int Orphans => Volatile.Read(ref orphans);

    /// <summary>head()'s address, for the post.</summary>
    public static nint HeadCallback => (nint)(delegate* unmanaged[Cdecl]<nint, nint, ClientResponse*, int, void>)&OnHead;

    /// <summary>on_body's address, for the post.</summary>
    public static nint BodyCallback => (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nuint, int, int>)&OnBody;

    /// <summary>(C2's uploads) on_sent's address, for an upload's post.</summary>
    public static nint SentCallback => (nint)(delegate* unmanaged[Cdecl]<nint, UploadPiece*, int, void>)&OnSent;

    /// <summary>(C2's uploads) The upload's handle (httpasm_upstream_post_upload's *stream), or 0 for another post.</summary>
    public nint Upload { get; set; }

    /// <summary>(C2's uploads) Every on_sent call so far: the piece's index (the order sent) and its status - (C2:
    /// Expect: 100-continue) index -1 for the pieceless call that says the body may come.</summary>
    public List<(int Piece, int Status)> SentPieces
    {
        get
        {
            lock (calls)
            {
                return [.. sent];
            }
        }
    }

    /// <summary>The callbacks' context: this call's GCHandle.</summary>
    public nint Context { get; }

    /// <summary>Pulled reads, or pushed chunks.</summary>
    public bool Pull { get; }

    /// <summary>(pushed) on_body's answer for each chunk by index (null: 0).</summary>
    public Func<StreamCall, int, int>? Push { get; init; }

    /// <summary>Runs on the worker inside the final on_body, after it is recorded.</summary>
    public Action<StreamCall>? OnFinal { get; set; }

    /// <summary>Runs on the worker inside head() when it hears -ECANCELED.</summary>
    public Action<StreamCall>? OnCanceled { get; init; }

    /// <summary>Runs on the worker inside head() once it named a stream (after <see cref="Stream"/> is set).</summary>
    public Action<StreamCall>? OnStream { get; init; }

    /// <summary>The stream head() named (0: none - the answer came whole, or failed).</summary>
    public nint Stream { get; private set; }

    /// <summary>The answer's status (head()'s), or -1.</summary>
    public int Status { get; private set; } = -1;

    /// <summary>head()'s error.</summary>
    public int HeadError { get; private set; }

    /// <summary>The whole answer's body when head() got one (Latin-1), else null.</summary>
    public string? WholeBody { get; private set; }

    /// <summary>True when head() named a stream with the response's body NULL and its length 0.</summary>
    public bool HeadBodyWasNull { get; private set; }

    /// <summary>The final on_body's status, or null before it.</summary>
    public int? Final { get; private set; }

    /// <summary>(C4b) The call heard its final status: head() with an error or an answer whole, or the final on_body. Read
    /// and written under <see cref="calls"/>, which <see cref="Send"/> holds: an upload's handle is gone once the callback
    /// that ends it returned.</summary>
    private bool over;

    /// <summary>The body's octets so far.</summary>
    public byte[] Body
    {
        get
        {
            lock (calls)
            {
                return body.ToArray();
            }
        }
    }

    /// <summary>Every on_body call so far.</summary>
    public List<Delivery> Calls
    {
        get
        {
            lock (calls)
            {
                return [.. calls];
            }
        }
    }

    /// <summary>The threads the callbacks ran on.</summary>
    public int[] Threads
    {
        get
        {
            lock (calls)
            {
                return [.. threads];
            }
        }
    }

    /// <summary>What a callback could not record (asserted empty by <see cref="WaitEnd"/>).</summary>
    public ConcurrentQueue<Exception> Failures { get; } = new();

    /// <summary>Waits for head().</summary>
    public void WaitHead() => Assert.True(headSeen.Wait(20_000), "head() never came");

    /// <summary>Whether head() is over, for a test that has more to say of a call that stays out than <see cref="WaitHead"/> has. <see cref="Status"/> and <see cref="HeadError"/> do not tell it: they are written first, an answer that came whole after them.</summary>
    public bool HeadOver => headSeen.IsSet;

    /// <summary>Waits until on_body ran this many times.</summary>
    /// <param name="count">How many calls.</param>
    public void WaitCalls(int count) =>
        Assert.True(SpinWait.SpinUntil(() => Calls.Count >= count, 20_000), $"on_body ran {Calls.Count} times, {count} awaited");

    /// <summary>(C2: Expect: 100-continue) Whether on_sent's pieceless call came: the body may come.</summary>
    public bool Continued => continued.IsSet;

    /// <summary>(C2: Expect: 100-continue) Waits for on_sent's pieceless call: the server's 100 came, or the window
    /// passed.</summary>
    public void WaitContinued() => Assert.True(continued.Wait(20_000), "on_sent(NULL) never came");

    /// <summary>(C2: Expect: 100-continue) Holds an object the library reads while the call runs - a lent body's pinned
    /// array - until the call is released, so the collector cannot free it under the worker.</summary>
    /// <param name="value">The object.</param>
    public void Keep(object value)
    {
        lock (kept)
        {
            kept.Add(value);
        }
    }

    /// <summary>(C2: Expect: 100-continue) Copies octets into native memory the call owns, freed with it: a lent body
    /// that outlives done() and every attempt.</summary>
    /// <param name="octets">The octets (not empty).</param>
    /// <returns>The copy.</returns>
    public byte* Own(ReadOnlySpan<byte> octets)
    {
        var data = (byte*)NativeMemory.Alloc((nuint)octets.Length);
        octets.CopyTo(new Span<byte>(data, octets.Length));
        lock (buffers)
        {
            buffers.Add((nint)data);
        }

        return data;
    }

    /// <summary>(C2's uploads) Waits until on_sent ran this many times.</summary>
    /// <param name="count">How many pieces given back.</param>
    public void WaitSent(int count) =>
        Assert.True(SpinWait.SpinUntil(() => SentPieces.Count >= count, 20_000), $"on_sent ran {SentPieces.Count} times, {count} awaited");

    /// <summary>(C2's uploads) Lends a piece of these octets (httpasm_upstream_send): the piece and a copy of the octets
    /// in native memory, named the call's before the send (on_sent may run before it returns) and freed with the call.
    /// (C4b) Serialized with the callbacks that end the upload, as httpasm.h asks of a caller: a test whose origin may
    /// answer before the last send must hold it until then (the send would name a freed record: a double free, in one
    /// process of four).</summary>
    /// <param name="octets">The piece's octets (empty: a piece of none, its octets NULL).</param>
    /// <param name="last">The body's last piece.</param>
    /// <returns>The send's result.</returns>
    /// <exception cref="InvalidOperationException">The upload ended already: the test's own race.</exception>
    public int Send(ReadOnlySpan<byte> octets, bool last = false)
    {
        var piece = (UploadPiece*)NativeMemory.AllocZeroed((nuint)sizeof(UploadPiece));
        byte* data = null;
        if (!octets.IsEmpty)
        {
            data = (byte*)NativeMemory.Alloc((nuint)octets.Length);
            octets.CopyTo(new Span<byte>(data, octets.Length));
        }

        piece->Octets = data;
        piece->Length = (nuint)octets.Length;
        piece->Flags = last ? UploadAbi.Last : 0;
        lock (calls)
        {
            pieces.Add((nint)piece);
        }

        if (data is not null)
        {
            lock (buffers)
            {
                buffers.Add((nint)data);
            }
        }

        lock (calls)
        {
            // (The worker's callback waits here, never the other way round: a send only pushes the piece and wakes it.)
            return over
                ? throw new InvalidOperationException("the test sent a piece after its upload's final status")
                : Native.UpstreamSend(engine.Server, Upload, piece);
        }
    }

    /// <summary>Waits for the final status.</summary>
    /// <returns>The final status.</returns>
    public int WaitEnd()
    {
        Assert.True(ended.Wait(20_000), "no final status came");
        Assert.Empty(Failures);
        return Final!.Value;
    }

    /// <summary>Lends a buffer of this room (httpasm_upstream_read) without waiting. The buffer is named the read's
    /// before the call - the worker may answer it before the call returns - and the previous one named again when the
    /// call refuses (a refused read leaves the one on its way as it was).</summary>
    /// <param name="capacity">Its room.</param>
    /// <param name="fill">A fill read (<see cref="StreamAbi.Fill"/>): answered only once full, ended or failed.</param>
    /// <returns>The read's result.</returns>
    public int StartRead(int capacity, bool fill = false)
    {
        byte* buffer = (byte*)NativeMemory.Alloc((nuint)Math.Max(capacity, 1));
        lock (buffers)
        {
            buffers.Add((nint)buffer);
        }

        byte* previous = reading;
        reading = buffer;
        int result = Native.UpstreamRead(engine.Server, Stream, buffer, (nuint)capacity, fill ? StreamAbi.Fill : 0);
        if (result != 0)
        {
            reading = previous;
        }

        return result;
    }

    /// <summary>Waits for the read on its way to be answered.</summary>
    /// <returns>The octets it got and its status.</returns>
    public (int Length, int Status) WaitRead()
    {
        Assert.True(readDone.Wait(20_000), "the read was never answered");
        Delivery last = Calls[^1];
        return (last.Length, last.Status);
    }

    /// <summary>Reads once and waits for the answer.</summary>
    /// <param name="capacity">The buffer's room.</param>
    /// <param name="fill">A fill read: answered only once full, ended or failed.</param>
    /// <returns>The octets it got and its status.</returns>
    public (int Length, int Status) Read(int capacity, bool fill = false)
    {
        Assert.Equal(0, StartRead(capacity, fill));
        return WaitRead();
    }

    /// <summary>Waits for the head (the stream to read), then reads until the final status.</summary>
    /// <param name="capacity">Each buffer's room.</param>
    /// <returns>The final status.</returns>
    public int ReadToEnd(int capacity)
    {
        WaitHead();
        int status = 0;
        while (status == 0)
        {
            (_, status) = Read(capacity);
        }

        return status;
    }

    /// <summary>httpasm_upstream_resume.</summary>
    /// <returns>Its result.</returns>
    public int Resume() => Native.UpstreamResume(engine.Server, Stream);

    /// <summary>httpasm_upstream_cancel with this call's context.</summary>
    /// <returns>Its result.</returns>
    public int Cancel() => Native.UpstreamCancel(engine.Server, Context);

    /// <summary>httpasm_upstream_drain: the body given up - its rest dropped, no more than max octets within the
    /// window - and the connection kept when that is cheap.</summary>
    /// <param name="max">The most of the body's octets dropped.</param>
    /// <param name="timeoutMs">The drain's window, ms.</param>
    /// <returns>Its result.</returns>
    public int Drain(nuint max, uint timeoutMs) => Native.UpstreamDrain(engine.Server, Stream, max, timeoutMs);

    /// <summary>Frees the handle and every buffer lent: its engine's, once no callback can name it (the server gone,
    /// or the post refused).</summary>
    internal void Release()
    {
        if (self.IsAllocated)
        {
            self.Free();
        }

        lock (buffers)
        {
            foreach (nint buffer in buffers)
            {
                NativeMemory.Free((void*)buffer);
            }

            buffers.Clear();
        }

        lock (calls)
        {
            foreach (nint piece in pieces)
            {
                NativeMemory.Free((void*)piece);
            }

            pieces.Clear();
        }
    }

    /// <summary>(C2's uploads) on_sent: records which piece came back and its status, (C4b) its octets written over - (C2:
    /// Expect: 100-continue) or, with no piece, that the body may come. On the worker; never throws.</summary>
    /// <param name="context">The call's handle.</param>
    /// <param name="piece">The piece given back, or null: the body may come.</param>
    /// <param name="status">0 sent, below 0 the upload's end without it.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnSent(nint context, UploadPiece* piece, int status)
    {
        if (From(context) is not { } call)
        {
            return;
        }

        try
        {
            lock (call.calls)
            {
                call.threads.Add(Environment.CurrentManagedThreadId);
                if (piece is null)
                {
                    // (C2: Expect: 100-continue) No piece: the body may come now - recorded in order, as -1.
                    call.sent.Add((-1, status));
                    call.continued.Set();
                    return;
                }

                int index = call.pieces.IndexOf((nint)piece);
                if (index < 0)
                {
                    throw new InvalidOperationException("on_sent gave back a piece never sent");
                }

                // (C4b) The caller's again: written over at once, as its next use would - an octet of it the library reads
                // from here on (a retransmission's, a frame's not yet built) reaches the origin wrong and fails the digest.
                new Span<byte>(piece->Octets, (int)piece->Length).Fill(0xEE);
                call.sent.Add((index, status));
            }
        }
        catch (Exception e)
        {
            call.Failures.Enqueue(e);
        }
    }

    /// <summary>head(): records the stream, status, whole body or error; runs <see cref="OnCanceled"/> for a
    /// -ECANCELED. On the worker.</summary>
    /// <param name="context">The call's handle.</param>
    /// <param name="stream">The stream, or 0.</param>
    /// <param name="response">The response, or null.</param>
    /// <param name="error">0, or the failure.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnHead(nint context, nint stream, ClientResponse* response, int error)
    {
        if (From(context) is not { } call)
        {
            return;
        }

        try
        {
            lock (call.calls)
            {
                call.threads.Add(Environment.CurrentManagedThreadId);
                call.over |= stream == 0;                                   // (an error, or the answer whole: the only callback)
            }

            call.Stream = stream;
            call.HeadError = error;
            if (response is not null)
            {
                call.Status = response->Head.Status;
                call.HeadBodyWasNull = stream != 0 && response->Body is null && response->BodyLength == 0;
                if (stream == 0)
                {
                    call.WholeBody = Encoding.Latin1.GetString(response->Body, (int)response->BodyLength);
                }
            }

            call.Answered(response);
            call.OnAnswer?.Invoke(call);
            if (error == -125)
            {
                call.OnCanceled?.Invoke(call);
            }

            if (stream != 0)
            {
                call.OnStream?.Invoke(call);
            }
        }
        catch (Exception e)
        {
            call.Failures.Enqueue(e);
        }

        call.headSeen.Set();
    }

    /// <summary>on_body: records the octets and status (and whether the octets are the read's buffer); a pushed
    /// chunk's answer comes from <see cref="Push"/>; a final status runs <see cref="OnFinal"/>. On the worker.</summary>
    /// <param name="context">The call's handle.</param>
    /// <param name="octets">The octets (a pulled read's buffer), or null.</param>
    /// <param name="length">How many.</param>
    /// <param name="status">0 more, 1 the end, &lt; 0 the failure.</param>
    /// <returns>(pushed) nonzero to pause.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnBody(nint context, byte* octets, nuint length, int status)
    {
        if (From(context) is not { } call)
        {
            return 0;
        }

        int answer = 0;
        try
        {
            call.Told(status);
            int index;
            lock (call.calls)
            {
                call.threads.Add(Environment.CurrentManagedThreadId);
                call.body.Write(new ReadOnlySpan<byte>(octets, (int)length));
                call.calls.Add(new Delivery((int)length, status, octets != null && octets == call.reading));
                call.over |= status != 0;
                index = call.calls.Count - 1;
                if (status != 0)
                {
                    // With the call itself: whoever counted it (WaitCalls) sees that it was the last. (Set behind the lock until 2026-12-24: a
                    // test's thread that came between resumed a stream that was over, and waited for a call that never came.)
                    call.Final = status;
                }
            }

            if (status != 0)
            {
                call.OnFinal?.Invoke(call);
                call.ended.Set();
            }
            else if (!call.Pull && call.Push is { } push)
            {
                answer = push(call, index);
            }
        }
        catch (Exception e)
        {
            call.Failures.Enqueue(e);
        }

        if (call.Pull)
        {
            call.readDone.Release();
        }

        return answer;
    }

    /// <summary>The call behind a callback's context, or null (counted in <see cref="Orphans"/>) when its handle was
    /// freed - never thrown into the worker.</summary>
    /// <param name="context">The context.</param>
    /// <returns>The call, or null.</returns>
    private static StreamCall? From(nint context)
    {
        try
        {
            if (GCHandle.FromIntPtr(context).Target is StreamCall call)
            {
                return call;
            }
        }
        catch (InvalidOperationException)
        {
            // a freed handle
        }

        Interlocked.Increment(ref orphans);
        return null;
    }

    /// <summary>One on_body call.</summary>
    /// <param name="Length">Its octets.</param>
    /// <param name="Status">Its status.</param>
    /// <param name="InReadBuffer">True when its octets were the buffer of the read on its way.</param>
    internal sealed record Delivery(int Length, int Status, bool InReadBuffer);
}
