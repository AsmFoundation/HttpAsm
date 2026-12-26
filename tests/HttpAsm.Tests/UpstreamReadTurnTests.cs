using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5: docs/DESIGN.md, "C5, a turn for a read") What a plain read of a streamed HTTP/1.1 answer gets
/// (httpasm_upstream_read without HTTPASM_UPSTREAM_READ_FILL): all that one turn of its connection brings, however many chunks and TLS
/// records it came in, up to its room. And what came before the connection broke is not lost: the read that holds it is answered with it, and
/// whoever comes next hears of the failure. Every test runs on both backends (tests/run-linux.sh).
/// </summary>
public sealed unsafe class UpstreamReadTurnTests : IDisposable
{
    /// <summary>-ECANCELED: a cancel's.</summary>
    private const int Ecanceled = -125;

    /// <summary>-ECONNRESET: the server cut the body short (its FIN or its reset).</summary>
    private const int Econnreset = -104;

    /// <summary>-ETIMEDOUT: no octet of the body within the response timeout while a reader waited.</summary>
    private const int Etimedout = -110;

    /// <summary>The octets that the input of a streamed answer holds at the most (upstream.asm's HA_UP_STREAM_INPUT).</summary>
    private const int InputSize = 65_536;

    /// <summary>What a server shows over TLS.</summary>
    private readonly TlsTestPki pki = new();

    /// <summary>The client's TLS.</summary>
    private readonly HttpsClientConfig config = new(["http/1.1"]);

    /// <summary>Set as a test ends: its server's thread, which keeps the connection open until then, goes.</summary>
    private readonly ManualResetEventSlim over = new();

    /// <summary>Lets the server's thread go, then what TLS needed.</summary>
    public void Dispose()
    {
        over.Set();
        config.Dispose();
        pki.Dispose();
    }

    /// <summary>
    /// Twenty records lie there, and a read with room for all of them gets all of them in one answer. (Until 2026-12-26 it got one record, a thousand octets here, and the next read
    /// the next.) What comes later is the next read's.
    /// </summary>
    /// <param name="framing">How the content's end is told: "length", "chunked" or "close".</param>
    [Theory]
    [InlineData("length")]
    [InlineData("chunked")]
    [InlineData("close")]
    public void GivesAReadEveryRecordThatLiesThere(string framing)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(20_500, 1);
        using var sent = new ManualResetEventSlim();
        var rest = new Gate();
        Run(tls: true, (stream, _) =>
        {
            stream.Write(Head(framing, data.Length));
            for (int at = 0; at < 20_000; at += 1000)
            {
                stream.Write(Piece(framing, data.AsSpan(at, 1000)));
            }

            sent.Set();
            rest.Pass();
            stream.Write(Piece(framing, data.AsSpan(20_000)));
            End(framing, stream);
        }, (engine, upstream) =>
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            Assert.True(sent.Wait(20_000));
            Pause.AtLeast(50);                                              // (in the client's kernel by then)
            Assert.Equal((20_000, 0), call.Read(InputSize));
            rest.Open();
            Assert.Equal(1, call.ReadToEnd(InputSize));
            Assert.Equal(data, call.Body);
            Assert.All(call.Calls, c => Assert.True(c.InReadBuffer, "octets not in the buffer lent"));
        });
    }

    /// <summary>
    /// A content whose end lies there too is told with it, status 1, in one answer: no read comes back for the end alone. So where the connection's end is the content's, though the receive that brought the octets had emptied the socket.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    /// <param name="framing">How the content's end is told.</param>
    [Theory]
    [InlineData(false, "length")]
    [InlineData(false, "chunked")]
    [InlineData(false, "close")]
    [InlineData(true, "length")]
    [InlineData(true, "chunked")]
    [InlineData(true, "close")]
    public void TellsTheEndWithTheOctetsBeforeIt(bool tls, string framing)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(3000, 6);
        using var sent = new ManualResetEventSlim();
        var content = new Gate();
        Run(tls, (stream, socket) =>
        {
            stream.Write(Head(framing, data.Length));
            content.Pass();                                                 // (the head goes alone: a whole answer would not stream)
            stream.Write(Piece(framing, data));
            if (framing == "close" && !tls)
            {
                socket.Shutdown(SocketShutdown.Send);
            }
            else
            {
                End(framing, stream);
            }

            sent.Set();
        }, (engine, upstream) =>
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            content.Open();
            Assert.True(sent.Wait(20_000));
            Pause.AtLeast(50);
            Assert.Equal((3000, 1), call.Read(4096));
            Assert.Equal(data, call.Body);
        });
    }

    /// <summary>
    /// The socket is read many times in a turn: a long chunked answer gives its reads more than the input holds, where the socket has it - over TLS too, where a receive brings a record and a part of the next. (Until 2026-12-26
    /// each read got one input's worth at the most.) Nothing is lost or doubled at the seams.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GivesAReadMoreThanTheInputHolds(bool tls)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(8 * 1024 * 1024, 2);
        Run(tls, (stream, _) =>
        {
            var answer = new MemoryStream();
            answer.Write(Head("chunked", 0));
            for (int at = 0; at < data.Length; at += 16_384)
            {
                answer.Write(Piece("chunked", data.AsSpan(at, 16_384)));
            }

            answer.WriteTo(stream);
            End("chunked", stream);
        }, (engine, upstream) =>
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            int most = 0, status = 0;
            while (status == 0)
            {
                Pause.AtLeast(2);                                           // (the socket fills meanwhile)
                (int length, status) = call.Read(256 * 1024);
                most = Math.Max(most, length);
            }

            Assert.Equal(1, status);
            Assert.True(data.AsSpan().SequenceEqual(call.Body), "not the octets that were sent");
            // (With one receive a turn the first read would get two of them, for one had come with the head: two input's worth in the clear, and over TLS, where it is a record and a part of the next, far less than one. The
            // kernel holds seven records and more for whoever does not read.)
            Assert.True(most > (tls ? InputSize : 2 * InputSize), $"no read got more than {most} octets");
        });
    }

    /// <summary>
    /// A connection that breaks behind octets which a read has taken: the read is answered with them, and the next one with the failure - whatever the failure is, and wherever the octets were: in the input, come with the
    /// head, or in a record before the one that broke the rules. A content that ends with the connection does not end well there: its reset is no end, though a socket tells it once only.
    /// </summary>
    /// <param name="tls">Over TLS, each piece a record.</param>
    /// <param name="framing">How the content's end is told.</param>
    /// <param name="how">What breaks it: a chunk without a size ("framing"), the server's FIN ("fin"; over TLS without its close_notify) or its reset ("reset").</param>
    [Theory]
    [InlineData(true, "chunked", "framing")]
    [InlineData(true, "chunked", "fin")]
    [InlineData(true, "length", "fin")]
    [InlineData(true, "close", "fin")]
    [InlineData(false, "length", "fin")]
    [InlineData(false, "chunked", "fin")]
    [InlineData(false, "length", "reset")]
    [InlineData(false, "chunked", "reset")]
    [InlineData(false, "close", "reset")]
    public void GivesAReadWhatCameBeforeTheFailure(bool tls, string framing, string how)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(1000, 3);
        using var broken = new ManualResetEventSlim();
        Run(tls, (stream, socket) =>
        {
            Breaks(tls, framing, how, data, stream, socket);
            broken.Set();
        }, (engine, upstream) =>
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            Assert.True(broken.Wait(20_000));
            Pause.AtLeast(50);                                              // (in the client's kernel by then)
            Assert.Equal((1000, 0), call.Read(4096));
            (int length, int status) = call.Read(4096);
            Assert.Equal(0, length);
            Assert.True(how == "framing" ? status < 0 && status != Econnreset : status == Econnreset, $"{status}");
            Assert.True(call.Calls[^1].InReadBuffer);
            Assert.Equal(status, call.WaitEnd());
            Assert.Equal(data, call.Body);
        });
    }

    /// <summary>
    /// Whoever comes behind such a read hears of the failure: a fill read, which gets it in its buffer, and a drain, whose outcome it is - for there is nothing to read any more, and no other reason why the connection closes.
    /// A cancel is told as what it is.
    /// </summary>
    /// <param name="next">What comes.</param>
    /// <param name="status">What it is told.</param>
    [Theory]
    [InlineData("fill", Econnreset)]
    [InlineData("drain", Econnreset)]
    [InlineData("cancel", Ecanceled)]
    public void TellsTheFailureToWhoeverComesNext(string next, int status)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(1000, 4);
        using var broken = new ManualResetEventSlim();
        Run(tls: false, (stream, socket) =>
        {
            Breaks(tls: false, "close", "reset", data, stream, socket);
            broken.Set();
        }, (engine, upstream) =>
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            Assert.True(broken.Wait(20_000));
            Pause.AtLeast(50);
            Assert.Equal((1000, 0), call.Read(4096));
            Pause.AtLeast(50);
            Assert.Null(call.Final);                                        // (nobody asked yet)
            Assert.Equal(0, next switch { "fill" => call.StartRead(4096, fill: true), "drain" => call.Drain(1 << 20, 5_000), _ => call.Cancel() });
            Assert.Equal(status, call.WaitEnd());
            Assert.Equal(next == "fill", call.Calls[^1].InReadBuffer);
            Assert.Equal(data, call.Body);
        });
    }

    /// <summary>
    /// A server that sends without a pause keeps no read: a turn ends after so many reads of the socket, and a plain read is answered with what they brought, though it has room for much more and more is there.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnswersAReadThoughItsServerNeverPauses(bool tls)
    {
        Platform.RequireLinuxX64();
        byte[] tiny = Encoding.Latin1.GetBytes(string.Concat(Enumerable.Repeat("1\r\nx\r\n", 10_000)));
        Run(tls, (stream, _) =>
        {
            stream.Write(Head("chunked", 0));
            while (!over.IsSet)
            {
                stream.Write(tiny);                                         // (until the client is gone: the origin takes that for an end)
            }
        }, (engine, upstream) =>
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            for (int i = 0; i < 20; i++)
            {
                (int length, int status) = call.Read(32 * 1024 * 1024);
                Assert.Equal(0, status);
                Assert.InRange(length, 1, 17 * InputSize / 6);              // (16 reads of the socket, each an input's worth at the most, and one that the input held; six octets for one)
            }

            Assert.Equal(0, call.Cancel());
            Assert.Equal(Ecanceled, call.WaitEnd());
        });
    }

    /// <summary>
    /// A read waits for the response timeout from its own beginning, whichever way its octets come: none runs between reads, and none is left of what the last read waited.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    /// <param name="framing">How the content's end is told.</param>
    [Theory]
    [InlineData(false, "chunked")]
    [InlineData(false, "close")]
    [InlineData(true, "length")]
    [InlineData(true, "chunked")]
    public void TimesAReadFromItsOwnBeginning(bool tls, string framing)
    {
        Platform.RequireLinuxX64();
        Run(tls, (stream, _) =>
        {
            stream.Write([.. Head(framing, 1000), .. Piece(framing, Data(100, 5))]);
        }, (engine, upstream) =>
        {
            StreamCall call = engine.Post(upstream, "/", pull: true);
            call.WaitHead();
            Assert.Equal((100, 0), call.Read(4096));
            Pause.AtLeast(1_200);                                           // three timeouts' length, between reads
            Assert.Null(call.Final);
            var clock = Stopwatch.StartNew();
            Assert.Equal((0, Etimedout), call.Read(4096));
            Assert.InRange(clock.ElapsedMilliseconds, 350, 15_000);
        }, responseTimeoutMs: 400);
    }

    /// <summary>
    /// Writes an answer that breaks behind a thousand octets, as <see cref="GivesAReadWhatCameBeforeTheFailure"/> names its ways.
    /// </summary>
    /// <param name="tls">Over TLS: the head, the octets and what is no chunk are records of their own. In the clear the head and the octets go together.</param>
    /// <param name="framing">How the content's end is told.</param>
    /// <param name="how">What breaks it.</param>
    /// <param name="data">The octets.</param>
    /// <param name="stream">The connection's stream.</param>
    /// <param name="socket">The socket below it.</param>
    private static void Breaks(bool tls, string framing, string how, byte[] data, Stream stream, Socket socket)
    {
        if (tls)
        {
            stream.Write(Head(framing, 100_000));
            stream.Write(Piece(framing, data));
        }
        else
        {
            stream.Write([.. Head(framing, 100_000), .. Piece(framing, data)]);
        }

        switch (how)
        {
            case "framing":
                stream.Write("no size\r\n"u8);
                break;
            case "fin":
                socket.Shutdown(SocketShutdown.Send);
                break;
            default:
                Pause.AtLeast(50);                                          // (the client has the head: a reset would take it from the socket)
                socket.LingerState = new LingerOption(true, 0);
                socket.Dispose();
                break;
        }
    }

    /// <summary>A server that plays one answer, a client engine and its upstream; the test, and all of it put away.</summary>
    /// <param name="tls">Over TLS: every write of the server's is a record (16 KiB at the most).</param>
    /// <param name="play">The server's part, on its own thread, once a request's head came: the connection's stream and the socket below it. The connection stays as it is left until the test is over.</param>
    /// <param name="test">The test's part: the engine and the upstream.</param>
    /// <param name="responseTimeoutMs">The upstream's response timeout.</param>
    /// <exception cref="InvalidOperationException">The library made no upstream.</exception>
    private void Run(bool tls, Action<Stream, Socket> play, Action<StreamEngine, nint> test, uint responseTimeoutMs = 30_000)
    {
        using IDisposable origin = tls
            ? new TlsOrigin(pki.Server, c =>
            {
                if (TlsOrigin.ReadHead(c.Stream) is not null)
                {
                    play(c.Stream, c.Socket);
                    over.Wait(60_000);
                }
            }, alpn: [SslApplicationProtocol.Http11])
            : new StreamOrigin((socket, _) =>
            {
                using var stream = new NetworkStream(socket);
                try
                {
                    play(stream, socket);
                }
                catch (IOException)
                {
                    // (the client is gone, which the origin's own calls would tell as a SocketException)
                }

                return StreamOrigin.Next.Hold;
            });
        int port = origin is TlsOrigin secure ? secure.Port : ((StreamOrigin)origin).Port;
        using var engine = new StreamEngine(workers: 1);
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port), Flags = tls ? UpstreamAbi.MemberTls : 0 };
        var settings = new UpstreamOptions { Members = &member, MemberCount = 1, Tls = tls ? config.Pointer : null, ResponseTimeoutMs = responseTimeoutMs };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&settings, &error);
        if (upstream == 0)
        {
            throw new InvalidOperationException($"httpasm_upstream_create: {error}");
        }

        try
        {
            test(engine, upstream);
        }
        finally
        {
            over.Set();
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Deterministic octets, different for every seed.</summary>
    /// <param name="length">How many.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The octets.</returns>
    private static byte[] Data(int length, int seed)
    {
        byte[] data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    /// <summary>An answer's head.</summary>
    /// <param name="framing">How the content's end is told: "length", "chunked" or "close".</param>
    /// <param name="length">The content's length, for "length".</param>
    /// <returns>Its octets.</returns>
    private static byte[] Head(string framing, int length) => Encoding.Latin1.GetBytes("HTTP/1.1 200 OK\r\n" + framing switch
    {
        "length" => $"Content-Length: {length}\r\n\r\n",
        "chunked" => "Transfer-Encoding: chunked\r\n\r\n",
        _ => "\r\n",
    });

    /// <summary>A piece of an answer's content.</summary>
    /// <param name="framing">How the content's end is told.</param>
    /// <param name="octets">The piece.</param>
    /// <returns>A chunk of it, or the octets as they are.</returns>
    private static byte[] Piece(string framing, ReadOnlySpan<byte> octets) =>
        framing == "chunked" ? [.. Encoding.Latin1.GetBytes($"{octets.Length:x}\r\n"), .. octets, .. "\r\n"u8] : octets.ToArray();

    /// <summary>Ends a content well: the last chunk, or, over TLS, the word that nothing more comes.</summary>
    /// <param name="framing">How the content's end is told; "length" needs nothing.</param>
    /// <param name="stream">The connection's stream.</param>
    private static void End(string framing, Stream stream)
    {
        if (framing == "chunked")
        {
            stream.Write("0\r\n\r\n"u8);
        }
        else if (framing == "close")
        {
            ((SslStream)stream).ShutdownAsync().GetAwaiter().GetResult();   // (close_notify)
        }
    }
}
