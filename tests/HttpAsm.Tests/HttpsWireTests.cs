using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// HTTPS on the driver (M2 step 5) with the client side exact: our own TLS engine as the client
/// over a socket (<see cref="HttpsWire"/>), on both backends (tests/run-linux.sh runs the suite
/// with each). What HttpClient cannot show: close_notify before the server's FIN, whichever side
/// ends the connection; records cut into a few octets a segment, a request one octet a record,
/// and a record holding hundreds of requests; KeyUpdates both ways; 0-RTT requests flagged for
/// the handler on HTTP/1.1 and HTTP/2, and a replayed first flight that never reaches it;
/// back-pressure with a record's plaintext waiting; the alerts the driver sends and the
/// connections it closes (a corrupted record, no common protocol, a stalled handshake).
/// </summary>
public sealed class HttpsWireTests
{
    /// <summary>The protocols an HTTP/1.1 client offers.</summary>
    private static readonly string[] Http11 = ["http/1.1"];

    /// <summary>The protocols an HTTP/2 client offers.</summary>
    private static readonly string[] Http2 = ["h2"];

    /// <summary>
    /// The handler of these tests: GET answers n octets of the pattern (?n=...; 5 without),
    /// anything else its body back; every answer says whether the request's head came in 0-RTT
    /// data (X-Early: 1 or 0, HTTPASM_REQUEST_EARLY_DATA).
    /// </summary>
    /// <param name="x">The exchange.</param>
    internal static void Early(Exchange x)
    {
        string early = (x.Flags & Abi.RequestEarlyData) != 0 ? "1" : "0";
        if (x.Method == "GET")
        {
            int n = x.Target.StartsWith("/?n=", StringComparison.Ordinal) ? int.Parse(x.Target[4..], System.Globalization.CultureInfo.InvariantCulture) : 5;
            x.Respond(200, HttpsServerTests.Pattern(n), ("X-Early", early));
            return;
        }

        x.Respond(200, x.Body, ("X-Early", early));
    }

    /// <summary>A GET of n octets of the pattern, as HTTP/1.1 text.</summary>
    /// <param name="n">The octets asked for.</param>
    /// <param name="extra">More header lines (each ending in CRLF), or none.</param>
    /// <returns>The request.</returns>
    private static string Get(int n, string extra = "") => $"GET /?n={n} HTTP/1.1\r\nHost: localhost\r\n{extra}\r\n";

    /// <summary>
    /// The server sends close_notify before its FIN (RFC 9846 6.1: a closing side sends it, so the
    /// peer can tell the end from a truncation), however the connection ends: a request asking
    /// to close; an HTTP/1.0 request, which does not persist; our close_notify after a request,
    /// which the server still answers (the request came before it); our FIN without
    /// close_notify, likewise. Each time the response comes whole, then CLOSED, then the end -
    /// a FIN, never a reset - and no alert.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6.1-4", "RFC9112-9.8-10#1", "RFC9112-9.8-9")]
    public void SendsCloseNotifyBeforeItsFin()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, tls: config);
        var endings = new (string Name, string Request, Action<HttpsWire>? After)[]
        {
            ("Connection: close", Get(10, "Connection: close\r\n"), null),
            ("HTTP/1.0", "GET /?n=10 HTTP/1.0\r\nHost: localhost\r\n\r\n", null),
            ("our close_notify", Get(10), w => Assert.Equal(0, w.Close())),
            ("our FIN", Get(10), w => w.ShutdownSend()),
        };
        foreach ((string name, string request, Action<HttpsWire>? after) in endings)
        {
            using var wire = new HttpsWire(server.Port, Http11);
            Assert.True(wire.Handshake(), name);
            Assert.True(wire.Write(request) > 0, name);
            after?.Invoke(wire);
            Assert.True(wire.PumpToEnd(), $"{name}: the server did not end the connection");
            Assert.Null(wire.Alert);
            Assert.False(wire.Reset, $"{name}: a reset, not a FIN");
            Assert.True(wire.PeerClosed, $"{name}: no close_notify before the FIN");
            HttpsPlain.Response r = Assert.Single(HttpsPlain.Responses(wire.Plain));
            Assert.True(r.Status == 200 && r.Body.AsSpan().SequenceEqual(HttpsServerTests.Pattern(10)), name);
            int closed = wire.Events.FindIndex(e => e.Event.Kind == TlsEngine.EventClosed);
            int lastData = wire.Events.FindLastIndex(e => e.Event.Kind == TlsEngine.EventData);
            Assert.True(closed > lastData, $"{name}: close_notify came before the response's last record");
        }
    }

    /// <summary>
    /// The server ends the connection by itself: one that idled for too long, and one that a stop finds idle. It says so in records and in
    /// nothing else (RFC 9846 6.1), over HTTP/2 with the GOAWAY before it that says which streams it knew (RFC 9113 6.8), and a client that
    /// reads to the end meets no fault. Until 2026-12-27 HTTP/1.1's connections ended with a bare FIN, and HTTP/2's GOAWAY left in the clear, which
    /// broke the client's TLS; with it went what was left of an answer that a stop had cut (tests/native/buffers.c, its case stopped).
    /// </summary>
    /// <param name="http2">HTTP/2, else HTTP/1.1.</param>
    /// <param name="stops">The server stops; else the connection's idle timeout passes.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [Requirement("RFC9846-6.1-4", "RFC9113-6.8-5")]
    public async Task SendsCloseNotifyWhereItEndsTheConnection(bool http2, bool stops)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, idleMs: stops ? 0u : 400u, tls: config);
        using var wire = new HttpsWire(server.Port, http2 ? Http2 : Http11);
        Assert.True(wire.Handshake());
        if (http2)
        {
            // the preface, and one GET: a block of the static table's entries and :path /?n=5 (index 4's name)
            byte[] get = [0x82, 0x86, 0x41, 1, (byte)'a', 0x04, 5, .. "/?n=5"u8];
            Assert.True(wire.Write([.. "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8, .. H2Peer.Frame(4, 0, 0, []), .. H2Peer.Frame(1, 5, 1, get)]) > 0);
            Assert.True(wire.Pump(w => Frames(w).Any(f => f.Type == 0 && (f.Flags & 1) != 0)), "no answer");
        }
        else
        {
            Assert.True(wire.Write(Get(5)) > 0);
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count == 1), "no answer");
        }

        Task stop = stops ? server.StopInBackground(TestContext.Current.CancellationToken) : Task.CompletedTask;
        if (http2 && stops)
        {
            // told of the stop first (its PING behind a GOAWAY that names no stream yet), it ends once this side has confirmed that
            Assert.True(wire.Pump(w => Frames(w).Any(f => f.Type == 6 && f.Flags == 0)), "no PING");
            Assert.True(wire.Write(H2Peer.Frame(6, 1, 0, Frames(wire).Last(f => f.Type == 6 && f.Flags == 0).Payload)) > 0);
        }

        Assert.True(wire.PumpToEnd(), "the server did not end the connection");
        Assert.Null(wire.Alert);
        Assert.False(wire.Reset, "a reset, not a FIN");
        Assert.True(wire.PeerClosed, "no close_notify before the FIN");
        if (http2)
        {
            (int Type, int Flags, byte[] Payload) last = Frames(wire).Last();
            Assert.Equal(7, last.Type);
            Assert.Equal([0, 0, 0, 1, 0, 0, 0, 0], last.Payload);       // stream 1 the last one, NO_ERROR
        }

        await stop;
    }

    /// <summary>The HTTP/2 frames that a connection's plaintext holds whole, in order.</summary>
    /// <param name="wire">The connection.</param>
    /// <returns>Each one's type, flags and payload.</returns>
    private static List<(int Type, int Flags, byte[] Payload)> Frames(HttpsWire wire)
    {
        byte[] all = [.. wire.Plain];
        List<(int, int, byte[])> frames = [];
        for (int at = 0; at + 9 <= all.Length;)
        {
            int length = all[at] << 16 | all[at + 1] << 8 | all[at + 2];
            if (at + 9 + length > all.Length)
            {
                break;
            }

            frames.Add((all[at + 3], all[at + 4], all[(at + 9)..(at + 9 + length)]));
            at += 9 + length;
        }

        return frames;
    }

    /// <summary>
    /// Records arrive however TCP cuts them, and hold whatever the client put in them: the
    /// handshake in 7-octet segments a millisecond apart (the server reads every record in
    /// pieces: tlsc.tin keeps the partial one); a request sealed one octet a record; 300
    /// pipelined requests in one record arriving in 1,000-octet segments; then 1,500 in records
    /// of 16 KiB, requests straddling the records' ends - each answered, in order, on the one
    /// connection.
    /// </summary>
    [Fact]
    public void HandlesRecordsCutAnywhere()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, tls: config);
        using var wire = new HttpsWire(server.Port, Http11) { Segment = 7, SegmentPauseMs = 1 };
        Assert.True(wire.Handshake(30_000));
        wire.Segment = 0;
        wire.SegmentPauseMs = 0;
        int expected = 0;

        void Answered(int count, string what)
        {
            expected += count;
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= expected, 30_000), $"{what}: {HttpsPlain.Responses(wire.Plain).Count} of {expected}");
        }

        Assert.Equal(Get(3).Length, wire.Write(Get(3), perRecord: 1));
        Answered(1, "one octet a record");

        wire.Segment = 1000;
        wire.SegmentPauseMs = 1;
        string many = string.Concat(Enumerable.Range(0, 300).Select(i => Get(i % 50)));
        Assert.Equal(many.Length, wire.Write(many));
        Answered(300, "300 requests in one record");

        wire.Segment = 0;
        wire.SegmentPauseMs = 0;
        string more = string.Concat(Enumerable.Range(0, 1500).Select(i => Get(i % 70)));
        Assert.Equal(more.Length, wire.Write(more));
        Answered(1500, "1,500 requests across records");

        List<HttpsPlain.Response> all = HttpsPlain.Responses(wire.Plain);
        Assert.Equal(1801, all.Count);
        Assert.Equal(HttpsServerTests.Pattern(3), all[0].Body);
        for (int i = 0; i < 300; i++)
        {
            Assert.Equal(HttpsServerTests.Pattern(i % 50), all[1 + i].Body);
        }

        for (int i = 0; i < 1500; i++)
        {
            Assert.Equal(HttpsServerTests.Pattern(i % 70), all[301 + i].Body);
        }

        Assert.Null(wire.Alert);
    }

    /// <summary>
    /// KeyUpdate (RFC 9846 4.7.3) mid-connection, both kinds: after ten exchanges (the client's
    /// read sequence counts the server's records: the white-box offset checked), our KeyUpdate
    /// that does not ask the server to update keeps the server's key (the count goes on) while
    /// the server opens our records under our next key; one that asks makes the server send its
    /// own KeyUpdate before its next application data - the count starts over: the answer is
    /// the first record under the server's next key. Requests go on being answered after both.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.3-4#1")]
    public void UpdatesKeysWhenAsked()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        Assert.True(wire.Handshake());
        int expected = 0;

        void Exchange(int n)
        {
            expected++;
            Assert.True(wire.Write(Get(n)) > 0);
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= expected));
            Assert.Equal(HttpsServerTests.Pattern(n), HttpsPlain.Responses(wire.Plain)[^1].Body);
        }

        for (int i = 0; i < 10; i++)
        {
            Exchange(i);
        }

        ulong before = wire.Tls.ReadSequence;
        Assert.True(before >= 10, $"the read sequence counts the records received: {before}");
        Assert.Equal(0, wire.Tls.KeyUpdate(request: false));
        Assert.Equal(0ul, wire.Tls.WriteSequence);              // our next key, from 0
        Exchange(20);
        Assert.Equal(before + 1, wire.Tls.ReadSequence);         // the server's key unchanged

        Assert.Equal(0, wire.Tls.KeyUpdate(request: true));
        Exchange(30);
        Assert.Equal(1ul, wire.Tls.ReadSequence);                // its KeyUpdate, then the answer under its next key
        Exchange(40);
        Assert.Equal(2ul, wire.Tls.ReadSequence);
        Assert.Null(wire.Alert);
    }

    /// <summary>
    /// A KeyUpdate asking for the server's, sent with half a request (tlsfuzzer's "app data
    /// split, conversation with KeyUpdate msg", M2 step 6d): the server's KeyUpdate comes back
    /// without waiting for the rest - the client's read sequence, past 0 after an exchange,
    /// starts over before it sends another octet - and the rest then gets its answer, the first
    /// record under the server's next key. (Before the fix the server owed its KeyUpdate to its
    /// next data, which waited for the rest the client would not send: both waited.)
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.3-4#1")]
    public void AnswersAKeyUpdateRequestBeforeTheRequestIsWhole()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        Assert.True(wire.Handshake());
        Assert.True(wire.Write(Get(3)) > 0);
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1));
        Assert.True(wire.Tls.ReadSequence >= 1, $"records under the server's first key: {wire.Tls.ReadSequence}");

        string request = Get(7);
        Assert.Equal(3, wire.Write(request[..3]));                         // "GET"
        Assert.Equal(0, wire.Tls.KeyUpdate(request: true));
        wire.Flush();
        Assert.True(wire.Pump(w => w.Tls.ReadSequence == 0, 5_000), "the server's KeyUpdate did not come before the rest");
        Assert.True(wire.Write(request[3..]) > 0);
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 2));
        Assert.Equal(HttpsServerTests.Pattern(7), HttpsPlain.Responses(wire.Plain)[1].Body);
        Assert.Equal(1ul, wire.Tls.ReadSequence);                          // the answer, under the next key
        Assert.Null(wire.Alert);
    }

    /// <summary>A world of tickets on the real clock (the server's worker threads read it at once)
    /// and a configuration that takes 0-RTT under it.</summary>
    /// <param name="protocols">The protocols the server offers.</param>
    /// <returns>Both (dispose the configuration, then the world, after the server).</returns>
    internal static (TlsTickets World, HttpsConfig Config) EarlyConfig(IReadOnlyList<string> protocols)
    {
        var world = new TlsTickets();
        world.UseRealTime();
        return (world, HttpsServerTests.Config(protocols: protocols, configure: world.ServerSettings(maxEarlyData: 16_384)));
    }

    /// <summary>A first connection's session: a full handshake, then the tickets the server sent
    /// after it (saved by the client as they come).</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="world">The tickets' world (the client's clock).</param>
    /// <param name="protocols">The protocols offered.</param>
    /// <returns>The first session.</returns>
    internal static byte[] FirstSession(int port, TlsTickets world, IReadOnlyList<string> protocols)
    {
        using var first = new HttpsWire(port, protocols, world);
        Assert.True(first.Handshake());
        Assert.True(first.Pump(w => w.Tls.Sessions.Count > 0), "no ticket came after the handshake");
        return first.Tls.Sessions[0];
    }

    /// <summary>
    /// 0-RTT over HTTP/1.1 (RFC 9846 4.3.10, RFC 8470): a request sent as early data on a
    /// resumed connection is answered before the handshake ends, flagged
    /// HTTPASM_REQUEST_EARLY_DATA for the handler (X-Early: 1); the request after the handshake
    /// is not. The first flight replayed on another connection - ClientHello and early data,
    /// octet for octet - gets a handshake the replayer cannot finish and its early request
    /// never reaches the handler (the replay filter: 8.2): three requests answered in all.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8.2-3#2", "RFC9846-8-5", "RFC9113-9.2.3-5")]
    public void FlagsEarlyRequestsAndNeverServesAReplay()
    {
        Platform.RequireLinuxX64();
        (TlsTickets world, HttpsConfig config) = EarlyConfig(Http11);
        using (world)
        using (config)
        {
            int requests = 0;
            using var server = new TestServer(x =>
            {
                Interlocked.Increment(ref requests);
                Early(x);
            }, tls: config);
            byte[] session = FirstSession(server.Port, world, Http11);

            byte[] flight;
            using (var wire = new HttpsWire(server.Port, Http11, world, session, early: true))
            {
                Assert.Equal(Get(7).Length, wire.Write(Get(7)));
                flight = [.. wire.Sent];                             // ClientHello, change_cipher_spec, the early record
                Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1));
                Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, wire.ConnectedFlags);
                HttpsPlain.Response early = HttpsPlain.Responses(wire.Plain)[0];
                Assert.Equal("1", early.Field("X-Early"));
                Assert.Equal(HttpsServerTests.Pattern(7), early.Body);
                Assert.True(wire.Write(Get(8)) > 0);
                Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 2));
                Assert.Equal("0", HttpsPlain.Responses(wire.Plain)[1].Field("X-Early"));
            }

            Assert.Equal(2, Volatile.Read(ref requests));
            using (var replay = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                replay.Connect(System.Net.IPAddress.Loopback, server.Port);
                replay.Send(flight);
                // the server's answer (its ServerHello flight) proves it took the hello in
                byte[] buffer = new byte[1 << 16];
                Assert.True(replay.Poll(10_000_000, SelectMode.SelectRead), "the replay got no answer");
                Assert.True(replay.Receive(buffer) > 0);
                Thread.Sleep(300);
            }

            Assert.Equal(2, Volatile.Read(ref requests));            // the replayed request never ran
        }
    }

    /// <summary>
    /// 0-RTT over HTTP/2 (ALPN "h2" kept from the session): the preface, SETTINGS and a request's
    /// HEADERS sent as early data are taken before the handshake ends; the stream's request is
    /// flagged HTTPASM_REQUEST_EARLY_DATA (its HEADERS frame lay in the early octets), a stream
    /// opened after the handshake is not.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8-5", "RFC9113-9.2.3-5")]
    public void FlagsEarlyHttp2Streams()
    {
        Platform.RequireLinuxX64();
        (TlsTickets world, HttpsConfig config) = EarlyConfig(Http2);
        using (world)
        using (config)
        {
            using var server = new TestServer(Early, tls: config);
            byte[] session = FirstSession(server.Port, world, Http2);
            using var wire = new HttpsWire(server.Port, Http2, world, session, early: true);
            using var encoder = new HpackTable(4096);
            using var decoder = new HpackTable(4096);
            byte[] opening = HttpsPlain.Get(encoder, 1, "/?n=9");
            Assert.Equal(opening.Length, wire.Write(opening));

            static bool Ended(HttpsWire w, int stream) => HttpsPlain.Frames(w.Plain).Any(f =>
                f.Stream == stream && (f.Type == H2Connection.Data || f.Type == H2Connection.Headers) && (f.Flags & H2Connection.EndStream) != 0);

            Assert.True(wire.Pump(w => Ended(w, 1)), "stream 1 was not answered");
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, wire.ConnectedFlags);
            Assert.True(wire.Write([.. HttpsPlain.Frame9(H2Connection.Settings, H2Connection.Ack, 0, []), .. HttpsPlain.Get(encoder, 3, "/?n=4", preface: false)]) > 0);
            Assert.True(wire.Pump(w => Ended(w, 3)), "stream 3 was not answered");

            List<HttpsPlain.Frame> frames = HttpsPlain.Frames(wire.Plain);
            // decoded in order over the connection's one decoder: stream 1's block came first
            (List<HpackField> fields1, byte[] body1) = HttpsPlain.Response2(frames, decoder, 1)!.Value;
            Assert.Contains(fields1, f => f.Name == ":status" && f.Value == "200");
            Assert.Contains(fields1, f => f.Name == "x-early" && f.Value == "1");
            Assert.Equal(HttpsServerTests.Pattern(9), body1);
            using var decoder3 = new HpackTable(4096);
            List<HpackField> all = [.. frames.Where(f => f.Type == H2Connection.Headers).SelectMany(f => decoder3.Decode(f.Payload).Fields)];
            List<HttpsPlain.Frame> headers = [.. frames.Where(f => f.Type == H2Connection.Headers)];
            Assert.Equal(2, headers.Count);
            Assert.Contains(all, f => f.Name == "x-early" && f.Value == "0");
            Assert.Equal(HttpsServerTests.Pattern(4), frames.Where(f => f.Stream == 3 && f.Type == H2Connection.Data).SelectMany(f => f.Payload).ToArray());
            Assert.Null(wire.Alert);
        }
    }

    /// <summary>
    /// 0-RTT data past the input's room: 600 pipelined early GETs sealed in records of 8,300
    /// octets and sent once the ClientHello went (so the records reach an empty tlsc.tin
    /// together) - the second record's plaintext does not fit the 16 KiB input whole, so its rest
    /// waits (tlsc.pt) and comes in as the answers make room, still marked early - and an early
    /// POST of 24 KiB, whose input grows for its body: every request answered, each flagged early.
    /// </summary>
    [Fact]
    public void TakesEarlyDataPastTheInputsRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.UseRealTime();
        using HttpsConfig config = HttpsServerTests.Config(protocols: Http11, configure: world.ServerSettings(maxEarlyData: 65_536));
        using var server = new TestServer(Early, tls: config);

        byte[] session = FirstSession(server.Port, world, Http11);
        using (var wire = new HttpsWire(server.Port, Http11, world, session, early: true))
        {
            wire.Flush();                                       // the ClientHello and change_cipher_spec first
            Thread.Sleep(100);                                  // taken in before the early records come
            // the early records sealed one by one into one send (the engine's output span holds
            // about one record: written as Write writes, they would leave and arrive apart)
            byte[] gets = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 600).Select(i => Get(i % 30))));
            var records = new List<byte>();
            for (int at = 0; at < gets.Length;)
            {
                long n = wire.Tls.Send(gets.AsSpan(at, Math.Min(8_300, gets.Length - at)));
                Assert.True(n > 0, $"early data refused at {at}: {n}");
                records.AddRange(wire.Tls.TakeOutput());
                at += (int)n;
            }

            wire.SendRaw(records.ToArray());
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 600, 30_000), $"{HttpsPlain.Responses(wire.Plain).Count} of 600");
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, wire.ConnectedFlags);
            List<HttpsPlain.Response> answers = HttpsPlain.Responses(wire.Plain);
            for (int i = 0; i < 600; i++)
            {
                Assert.True(answers[i].Field("X-Early") == "1", $"request {i} not flagged early");
                Assert.Equal(HttpsServerTests.Pattern(i % 30), answers[i].Body);
            }
        }

        byte[] again = FirstSession(server.Port, world, Http11);
        using (var wire = new HttpsWire(server.Port, Http11, world, again, early: true))
        {
            byte[] body = HttpsServerTests.Pattern(24 << 10);
            byte[] request = [.. Encoding.ASCII.GetBytes($"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {body.Length}\r\n\r\n"), .. body];
            Assert.Equal(request.Length, wire.Write(request, perRecord: 10_000));
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1, 20_000));
            HttpsPlain.Response r = HttpsPlain.Responses(wire.Plain)[0];
            Assert.Equal("1", r.Field("X-Early"));
            Assert.Equal(body, r.Body);
        }
    }

    /// <summary>
    /// A request stays what it is until it is answered, whatever its client sends behind it. Here a broken record ends the connection while the program has a
    /// request of it: the client gets the alert and the end, and what it goes on sending is thrown away - nowhere near the request, which lies in the
    /// connection's input still. (Were those octets read into it, a client could put another target there behind the program's look at the first.)
    /// And the answer, which goes nowhere, gives the connection no more time than the two seconds that it lingers.
    /// </summary>
    /// <param name="ends">Whether the client ends its own direction behind those octets. Then the server closes the connection at once, there is nothing
    /// to linger for, and the request stays all the same.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9846-6.2-1")]
    public void KeepsARequestWhatItIsBehindABrokenRecord(bool ends)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var deferred = new BlockingCollection<nint>();
        using var server = new TestServer(x =>
        {
            if (x.Target.StartsWith("/now", StringComparison.Ordinal))
            {
                x.Respond(200, "now");
                return;
            }

            x.Defer();
            deferred.Add(x.Pointer);
        }, workers: 1, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        Assert.True(wire.Handshake());

        // One send, read in one turn. The first two records have 66 octets more than the input's 16 KiB, which wait outside it. The first request is
        // answered at once and makes room, the second one is deferred; then those 66 come in, and the third record is met: it does not open.
        string target = "/later/" + new string('l', 3_000);
        string requests = $"GET /now/{new string('n', 5_000)} HTTP/1.1\r\nHost: localhost\r\n\r\n"
            + $"GET {target} HTTP/1.1\r\nHost: localhost\r\nX-Own: mine\r\n\r\n"
            + "GET /never/";
        byte[] plain = Encoding.ASCII.GetBytes(requests.PadRight(16_450, 'x'));
        var records = new List<byte>();
        foreach (byte[] piece in new[] { plain[..9_000], plain[9_000..], "broken"u8.ToArray() })
        {
            Assert.Equal(piece.Length, wire.Tls.Send(piece));
            records.AddRange(wire.Tls.TakeOutput());
        }

        records[^1] ^= 1;                                       // the last one's tag
        wire.SendRaw(records.ToArray());
        Assert.True(deferred.TryTake(out nint pointer, 10_000, TestContext.Current.CancellationToken), "the second request never came");
        Assert.True(wire.PumpToEnd(), "no end behind the broken record");
        var clock = System.Diagnostics.Stopwatch.StartNew();
        Assert.True(wire.Alert is not null && wire.AlertFromPeer, "no alert");
        Assert.Equal("now", Encoding.ASCII.GetString(Assert.Single(HttpsPlain.Responses(wire.Plain)).Body));

        wire.SendRaw(Encoding.ASCII.GetBytes(new string('X', 16_000)));
        if (ends)
        {
            wire.ShutdownSend();
        }

        Pause.AtLeast(300);
        var again = new Exchange(pointer);
        Assert.True(again.Target == target, $"the target became {again.Target[..20]}...");
        Assert.Equal("mine", again.Field("X-Own"));
        Assert.Equal(0, again.Respond(200, "to nobody"));
        if (ends)
        {
            return;
        }

        while (clock.ElapsedMilliseconds < 10_000 && !wire.Reset)
        {
            Pause.AtLeast(50);
            wire.SendRaw([1]);                                   // (taken while it lingers; refused once the socket is gone)
        }

        Assert.InRange(clock.ElapsedMilliseconds, 1_800, 9_000);
    }

    /// <summary>
    /// A protocol of two octets other than "h2" (here "h3", offered by both sides) is no HTTP/2:
    /// only ALPN's "h2" leaves the connection to HTTP/2's preface, anything else is HTTP/1.1.
    /// </summary>
    [Fact]
    public void ServesHttp11UnderAnyOtherProtocol()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config(protocols: ["h3", "http/1.1"]);
        using var server = new TestServer(Early, tls: config);
        using var wire = new HttpsWire(server.Port, ["h3"]);
        Assert.True(wire.Handshake());
        Assert.Equal("h3", wire.Tls.Alpn());
        Assert.True(wire.Write(Get(6)) > 0);
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1));
        Assert.Equal(HttpsServerTests.Pattern(6), HttpsPlain.Responses(wire.Plain)[0].Body);
    }

    /// <summary>
    /// Back-pressure across the TLS layer: 200 pipelined GETs of 64 KiB answers in one go, the
    /// client reading nothing until all are sent - the server stops taking records while its
    /// output is past HA_OUTPUT_HIGH (a record's plaintext waits in tlsc.pt, the records in
    /// tlsc.tin), and every answer comes whole, in order, once the client reads.
    /// </summary>
    [Fact]
    public void KeepsBackPressureAcrossRecords()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        Assert.True(wire.Handshake());
        string requests = string.Concat(Enumerable.Range(0, 200).Select(_ => Get(65_536)));
        Assert.Equal(requests.Length, wire.Write(requests));
        Thread.Sleep(200);                                           // the server fills its output and stops
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 200, 60_000), $"{HttpsPlain.Responses(wire.Plain).Count} of 200");
        byte[] pattern = HttpsServerTests.Pattern(65_536);
        Assert.All(HttpsPlain.Responses(wire.Plain), r => Assert.True(r.Body.AsSpan().SequenceEqual(pattern)));
    }

    /// <summary>
    /// A large answer goes in whole records (M2 step 6g): the server seals its plaintext straight
    /// into its send buffer (httpasm_tls13_send_to), which grows to four records while the answer
    /// waits (tls_bulk). A 1 MiB answer comes in at most 70 records, most of them 2^14 octets of
    /// plaintext (16,406 on the wire), where the engine's output span cut every one to a few KiB
    /// before step 6g (about 390 records); its body arrives whole. The answer after it, small,
    /// is one record (the bulk buffer freed between them: the connection is back to its own).
    /// </summary>
    [Fact]
    public void SealsLargeAnswersInWholeRecords()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        Assert.True(wire.Handshake());
        int before = wire.Events.Count;
        string large = Get(1 << 20);
        Assert.Equal(large.Length, wire.Write(large));
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1, 30_000));
        var records = wire.Events.Skip(before).Where(e => e.Event.Kind == TlsEngine.EventData).Select(e => e.Answer).ToList();
        int whole = records.Count(n => n == 5 + 16384 + 1 + 16);
        Assert.True(records.Count <= 70 && whole >= 60, $"{records.Count} records, {whole} whole: {string.Join(",", records.Take(8))}");
        Assert.True(HttpsPlain.Responses(wire.Plain)[0].Body.AsSpan().SequenceEqual(HttpsServerTests.Pattern(1 << 20)), "the body");

        before = wire.Events.Count;
        string small = Get(100);
        Assert.Equal(small.Length, wire.Write(small));
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 2, 10_000));
        Assert.Single(wire.Events.Skip(before), e => e.Event.Kind == TlsEngine.EventData);
        Assert.True(HttpsPlain.Responses(wire.Plain)[1].Body.AsSpan().SequenceEqual(HttpsServerTests.Pattern(100)), "the small body");
    }

    /// <summary>
    /// Content lent to an HTTP/2 answer goes in records of whole DATA frames, heads and contents put together where the record has them (tls_fill, ha_tls_place): so whatever record the client opens, it can
    /// use all of it. A client that takes only smaller records (record_size_limit, RFC 8449) gets smaller frames, down to the 54 octets that 64 leave. The client's windows end in the middle, twice:
    /// there it asks for the server's next key as well, which comes between two records. And a key of the server's own may have sealed all that it may (AES-GCM's 2^24.5 records, RFC 9846 5.5) when the next frames are
    /// made already: they are taken back then, and sealed with the key that follows.
    /// </summary>
    /// <param name="limit">The client's record_size_limit; 0: it says none.</param>
    /// <param name="length">The content's octets.</param>
    /// <param name="left">How many records the server's key may still seal when the answer begins, but for the two that it keeps; 0: as many as anybody needs.</param>
    [Theory]
    [InlineData(0, (1 << 20) + 1, 0)]
    [InlineData(64, 90_000, 0)]
    [InlineData(1_001, 200_000, 0)]
    [InlineData(0, (1 << 20) + 1, 3)]
    [InlineData(64, 90_000, 500)]
    public unsafe void SealsWholeFramesOfLentContent(int limit, int length, int left)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config(protocols: Http2);
        using var lent = new Lent(length);
        ulong at = 0;
        using (var server = new TestServer(x =>
        {
            // The handler runs on the worker that seals its answer, before it does: nothing races these.
            ulong* sequence = (ulong*)((byte*)Native.ExchangeTls(x.Pointer) + TlsServerHarness.WriteSequenceOffset);
            *sequence = left > 0 ? (ulong)(Abi.TlsGcmRecords - 2 - left) : *sequence;
            Volatile.Write(ref at, *sequence);
            Assert.Equal(0, lent.Answer(x.Pointer));
        }, tls: config))
        using (var wire = new Model13Wire(server.Port))
        {
            wire.Model.Extra.Add((16, [0, 3, 2, .. "h2"u8]));
            if (limit > 0)
            {
                wire.Model.Extra.Add((28, TlsTestClient.U16((ushort)limit)));
            }

            wire.Send(wire.Model.Hello());
            Assert.True(wire.Take(() => wire.Model.ServerFinished), "the handshake did not end");
            wire.Send(wire.Model.Finished());
            using var encoder = new HpackTable(4096);
            wire.Send(wire.Model.SealData([.. H2Connection.Preface, .. HttpsPlain.Frame9(H2Connection.Settings, 0, 0, [])]));
            int Content() => HttpsPlain.Frames([.. wire.Model.Data.SelectMany(d => d)]).Where(f => f.Type == H2Connection.Data).Sum(f => f.Payload.Length);
            Assert.True(wire.Take(() => HttpsPlain.Frames([.. wire.Model.Data.SelectMany(d => d)]).Count(f => f.Type == H2Connection.Settings) == 2), "the server's SETTINGS and its answer to ours did not come");
            wire.Send(wire.Model.SealData(HttpsPlain.Get(encoder, 1, "/", preface: false)));
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref at) != 0, 10_000), "the handler never ran");
            wire.Model.SetReadSequence(Volatile.Read(ref at));              // (the answer's first record is the next to come)
            Assert.True(wire.Take(() => Content() == 65_535), "the first window's content did not come");
            foreach (byte[] more in (byte[][])[[0, 0, 0x10, 0], [0x40, 0, 0, 0]])   // 4,096 octets, then more than there are
            {
                int before = Content();
                wire.Send([
                    .. wire.Model.KeyUpdate(request: true),
                    .. wire.Model.SealData([.. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 0, more), .. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 1, more)])]);
                Assert.True(wire.Take(() => Content() == Math.Min(length, before + (int)BinaryPrimitives.ReadUInt32BigEndian(more))), "a window's content did not come");
            }

            Assert.Equal(left > 0 ? 3 : 2, wire.Model.KeyUpdates.Count);
            Assert.Empty(wire.Model.Alerts);
            int most = limit == 0 ? 16_384 : limit - 1;                     // (the limit counts the content's type)
            int records = lent.AssertCameInRecords(wire.Model.Data, most);
            Assert.InRange(records, length / most, (length / (most - 9)) + 4);      // (a shorter one where a window ends, and the last)
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A record that does not open comes while lent content goes over HTTP/2: the alert leaves behind what was sealed by then and nothing of the content behind that, however much is left of it and however wide the client's
    /// windows are, the connection ends, and the content is the program's again.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6.2-2#2")]
    public void SealsNoMoreOfALentContentOnceTheLayerFailed()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config(protocols: Http2);
        using var lent = new Lent(64 << 20);
        using (var server = new TestServer(x => Assert.Equal(0, lent.Answer(x.Pointer)), tls: config))
        {
            using (var wire = new Model13Wire(server.Port))
            {
                wire.Model.Extra.Add((16, [0, 3, 2, .. "h2"u8]));
                wire.Send(wire.Model.Hello());
                Assert.True(wire.Take(() => wire.Model.ServerFinished), "the handshake did not end");
                wire.Send(wire.Model.Finished());
                using var encoder = new HpackTable(4096);
                byte[] wide = [0x40, 0, 0, 0];
                wire.Send(wire.Model.SealData([
                    .. HttpsPlain.Get(encoder, 1, "/"), .. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 0, wide), .. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 1, wide)]));
                Assert.True(wire.Take(() => wire.Model.Data.Sum(d => d.Length) > 2 << 20), "the content did not begin");
                byte[] broken = wire.Model.SealData(HttpsPlain.Frame9(H2Connection.Ping, 0, 0, new byte[8]));
                broken[^1] ^= 1;
                wire.Send(broken);
                Assert.True(wire.Take(() => wire.Model.Alerts.Count > 0), "no alert came");
                Assert.Equal([((byte)2, (byte)20)], wire.Model.Alerts);     // fatal, bad_record_mac
                int came = wire.Model.Data.Sum(d => d.Length);
                Assert.False(wire.Take(() => false));                       // (to the end)
                Assert.Equal(came, wire.Model.Data.Sum(d => d.Length));
                Assert.True(came < lent.Length, "all of it came");
            }

            Assert.True(lent.IsOver(), "a content that nobody reads any more is the server's still");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// What TLS refuses ends the connection with the alert the engine chose, sent before the
    /// close, and nothing of it reaches the handler: no protocol in common over ALPN
    /// (no_application_protocol, RFC 7301 3.2); a record whose ciphertext was changed after the
    /// handshake (bad_record_mac, RFC 9846 5.2); a ClientHello cut short in its length
    /// (decode_error).
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.2-p1#2")]
    public void SendsItsAlertThenCloses()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        int requests = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref requests);
            Early(x);
        }, tls: config);

        using (var h3 = new HttpsWire(server.Port, ["h3"]))
        {
            Assert.False(h3.Handshake());
            Assert.True(h3.PumpToEnd());
            Assert.Equal(120u, h3.Alert);                            // no_application_protocol
            Assert.True(h3.AlertFromPeer);
        }

        using (var wire = new HttpsWire(server.Port, Http11))
        {
            Assert.True(wire.Handshake());
            Assert.True(wire.Tls.Send(Encoding.ASCII.GetBytes(Get(5))) > 0);
            byte[] record = wire.Tls.TakeOutput();
            record[^3] ^= 0x40;                                     // inside the tag
            wire.SendRaw(record);
            Assert.True(wire.PumpToEnd());
            Assert.Equal(20u, wire.Alert);                           // bad_record_mac
            Assert.True(wire.AlertFromPeer);
            Assert.Empty(wire.Plain);
        }

        using (var cut = new HttpsWire(server.Port, Http11))
        {
            byte[] hello = cut.Tls.TakeOutput();
            // the handshake message's length (octets 6-8) one less than its body: a ClientHello
            // whose extensions overrun it
            hello[8]--;
            cut.SendRaw(hello);
            Assert.True(cut.PumpToEnd());
            Assert.Equal(50u, cut.Alert);                            // decode_error
        }

        Assert.Equal(0, Volatile.Read(ref requests));
    }

    /// <summary>
    /// A handshake message that says it is long, on a connection that serves requests: by then the server has given the memory of
    /// the handshake back and keeps room for a KeyUpdate alone, the one message that may still come (ha_tls_settle). It is refused
    /// for what it is and not for its size, with the alert that a server with all the room would send: a NewSessionTicket, which is
    /// nothing a client says, with unexpected_message (RFC 9846 4), and a KeyUpdate of 100 octets, whose body is one, with
    /// decode_error. Nothing comes behind the alert but the end.
    /// </summary>
    /// <param name="type">The message's type.</param>
    /// <param name="alert">The alert that is due.</param>
    /// <remarks>The client is the tests' model (<see cref="TlsTestClient"/>), for our engine sends no such message. That the server
    /// gave the memory back before is not seen here: tests/native/buffers.c counts it, and the coverage gate holds this test to
    /// the branch.</remarks>
    [Theory]
    [InlineData(4, 10)]
    [InlineData(24, 50)]
    public void RefusesALongMessageBehindTheHandshake(byte type, byte alert)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, tls: config);
        using var wire = new Model13Wire(server.Port);
        wire.Send(wire.Model.Hello());
        Assert.True(wire.Take(() => wire.Model.ServerFinished), "the handshake did not end");
        wire.Send(wire.Model.Finished());
        wire.Send(wire.Model.SealData(Encoding.ASCII.GetBytes(Get(4))));
        Assert.True(wire.Take(() => wire.Responses.Count == 1), "the request was not answered");
        Assert.Equal(HttpsServerTests.Pattern(4), wire.Responses[0].Body);

        wire.Send(wire.Model.Seal(22, TlsTestClient.Message(type, new byte[100])));
        Assert.False(wire.Take(() => false), "(it reads to the end)");
        Assert.Equal([((byte)2, alert)], wire.Model.Alerts);
        Assert.Single(wire.Responses);
    }

    /// <summary>
    /// Half a message holds the handshake's memory: a client sends the first three octets of a KeyUpdate in the same segment as its
    /// Finished, and the rest only once the server's tickets came - so after the drive in which the server would have given that memory
    /// back, with what it holds of the message in it (ha_tls_settle asks for that). The rest completes the message, the request behind
    /// it is read under the next key, and so is one more after that, by when the memory is gone.
    /// </summary>
    [Fact]
    public void KeepsHalfAMessageThatComesWithTheFinished()
    {
        Platform.RequireLinuxX64();
        (TlsTickets world, HttpsConfig config) = EarlyConfig(Http11);           // (for its tickets: they say that the Finished was read)
        using (world)
        using (config)
        using (var server = new TestServer(Early, tls: config))
        using (var wire = new Model13Wire(server.Port))
        {
            wire.Send(wire.Model.Hello());
            Assert.True(wire.Take(() => wire.Model.ServerFinished), "the handshake did not end");
            byte[] finished = wire.Model.Finished();
            (byte[] first, byte[] rest) = wire.Model.KeyUpdateInTwo(false, 3);
            wire.Send([.. finished, .. first]);
            Assert.True(wire.Take(() => wire.Model.Tickets.Count > 0), "no ticket came");
            wire.Send(rest);
            for (int n = 1; n <= 2; n++)
            {
                wire.Send(wire.Model.SealData(Encoding.ASCII.GetBytes(Get(n))));
                Assert.True(wire.Take(() => wire.Responses.Count == n), $"request {n} was not answered");
                Assert.Equal(HttpsServerTests.Pattern(n), wire.Responses[n - 1].Body);
            }

            Assert.Empty(wire.Model.Alerts);
        }
    }

    /// <summary>
    /// The tests' TLS 1.3 client (<see cref="TlsTestClient"/>) over a socket: what it makes goes out as it is, record by record or
    /// several at once, and what comes is taken a whole record at a time. For what our engine as a client never sends.
    /// </summary>
    private sealed class Model13Wire : IDisposable
    {
        /// <summary>The socket, connected to 127.0.0.1.</summary>
        private readonly Socket socket;

        /// <summary>What came and is no whole record yet.</summary>
        private readonly List<byte> pending = [];

        /// <summary>Connects; nothing is said yet (<see cref="TlsTestClient.Hello"/> is the caller's to send).</summary>
        /// <param name="port">The server's port on 127.0.0.1.</param>
        /// <exception cref="SocketException">The connection was refused.</exception>
        public Model13Wire(int port)
        {
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true, ReceiveTimeout = 10_000 };
            socket.Connect(IPAddress.Loopback, port);
        }

        /// <summary>The client: it makes the records, and knows what came.</summary>
        public TlsTestClient Model { get; } = new();

        /// <summary>The HTTP/1.1 answers that came whole, in order.</summary>
        public List<HttpsPlain.Response> Responses => HttpsPlain.Responses([.. Model.Data.SelectMany(d => d)]);

        /// <summary>Sends octets as they are, in one segment while they are few.</summary>
        /// <param name="octets">The octets.</param>
        /// <exception cref="SocketException">The server closed the connection before.</exception>
        public void Send(ReadOnlySpan<byte> octets)
        {
            while (octets.Length > 0)
            {
                octets = octets[socket.Send(octets)..];
            }
        }

        /// <summary>Takes what comes until a condition holds.</summary>
        /// <param name="until">The condition, judged before each read.</param>
        /// <returns>True once it holds; false when the server's end came before.</returns>
        /// <exception cref="SocketException">Nothing came for 10 s, or a reset did.</exception>
        /// <exception cref="InvalidDataException">A record does not open or verify.</exception>
        public bool Take(Func<bool> until)
        {
            byte[] buffer = new byte[1 << 16];
            while (!until())
            {
                int n = socket.Receive(buffer);
                if (n == 0)
                {
                    return false;
                }

                pending.AddRange(buffer.AsSpan(0, n));
                while (pending.Count >= 5 && pending.Count >= 5 + (pending[3] << 8 | pending[4]))
                {
                    int length = 5 + (pending[3] << 8 | pending[4]);
                    Model.Take(pending.GetRange(0, length).ToArray());
                    pending.RemoveRange(0, length);
                }
            }

            return true;
        }

        /// <summary>Closes the socket.</summary>
        public void Dispose()
        {
            socket.Dispose();
            Model.Dispose();
        }
    }

    /// <summary>
    /// An answer that comes after the TLS layer failed is dropped, never sealed (RFC 9846 6.2: a
    /// fatal error closes the connection "without sending ... any additional data"): HTTP/2's
    /// stream 1 is deferred by its handler, then a record whose tag was changed fails the
    /// connection - bad_record_mac goes out, the server lingers - and the handler answers only
    /// after the client read that alert. The answer reaches the worker while the connection
    /// lingers (an HTTP/2 stream's answer is framed into the output then: ha_h2_completion), so
    /// tls_fill finds plaintext with the layer failed and seals none of it, and ha_tls_flush drops
    /// it (the path coverage marks in src/HttpAsm/tls.asm, once taken only when such an answer
    /// raced a failure): the alert is the last record the client reads, no HEADERS of stream 1
    /// before it, and the server ends the connection when its linger does. An answer whose content is lent goes the same way, and its
    /// content is the program's again with the connection's end.
    /// </summary>
    /// <param name="lends">Whether the answer's content is lent.</param>
    /// <remarks>HTTP/1.1 cannot show it: its connection reads nothing while an exchange is deferred
    /// (read_ready's C_DEFERRED), so the corrupted record would wait behind the answer.</remarks>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9846-6.2-2#2")]
    public void DropsAnAnswerThatComesAfterTheFailure(bool lends)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(100_000);
        DropsIt(lends ? lent : null);
        lent.AssertOver(lends ? 1 : 0);
    }

    /// <summary>The test itself (<see cref="DropsAnAnswerThatComesAfterTheFailure"/>), its server gone when it returns.</summary>
    /// <param name="lent">What the answer lends; null: a few octets, copied.</param>
    private static void DropsIt(Lent? lent)
    {
        using HttpsConfig config = HttpsServerTests.Config(protocols: Http2);
        using var deferred = new ManualResetEventSlim();
        Exchange? held = null;
        using var server = new TestServer(x =>
        {
            // the exchange kept for the answer after the failure (valid until it is answered)
            Assert.Equal(0, x.Defer());
            Volatile.Write(ref held, x);
            deferred.Set();
        }, tls: config);

        using var wire = new HttpsWire(server.Port, Http2);
        Assert.True(wire.Handshake());
        using var encoder = new HpackTable(4096);
        Assert.True(wire.Write(HttpsPlain.Get(encoder, 1, "/?n=9")) > 0);
        Assert.True(deferred.Wait(10_000, TestContext.Current.CancellationToken), "the handler never ran");

        // a record of ours with a bit of its tag changed: the server's engine fails on it
        Assert.True(wire.Tls.Send(HttpsPlain.Frame9(H2Connection.Ping, 0, 0, new byte[8])) > 0);
        byte[] record = wire.Tls.TakeOutput();
        record[^3] ^= 0x40;
        wire.SendRaw(record);
        Assert.True(wire.Pump(w => w.Alert is not null), "no alert came");
        Assert.Equal(20u, wire.Alert);                               // bad_record_mac
        Assert.True(wire.AlertFromPeer);
        long alertAt = wire.ReceivedOctets;

        // the answer, now: the connection lingers (the client keeps its end open), so the worker
        // frames it into the output, and the failed layer drops it
        Assert.Equal(0, lent?.Answer(Volatile.Read(ref held)!.Pointer) ?? Volatile.Read(ref held)!.Respond(200, "late"));
        // our end held open a while: the worker takes the answer (woken at once) well inside the
        // server's 2 s linger, before our close would end it - a close first would detach the
        // stream and drop the answer before it was framed, a path other tests take
        Thread.Sleep(300);
        Assert.True(wire.PumpToEnd(), "the server did not end its side");
        Assert.False(wire.Reset, "a reset, not a FIN");
        // not an octet after the alert (counted raw: our failed engine opens nothing more), and
        // stream 1 never answered before it
        Assert.Equal(alertAt, wire.ReceivedOctets);
        Assert.DoesNotContain(HttpsPlain.Frames(wire.Plain), f => f.Stream == 1);
    }

    /// <summary>
    /// A handshake is held to the idle timeout as a request head is (slowloris): a client that
    /// connects and says nothing, one that sends part of a record header, and one whose
    /// ClientHello is answered but who never sends its Finished are each closed within two
    /// windows of 400 ms; a client that completes its handshake in time is served.
    /// </summary>
    [Fact]
    public void ClosesStalledHandshakes()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, idleMs: 400, tls: config);
        var stalls = new (string Name, Action<HttpsWire> Act)[]
        {
            ("nothing sent", _ => { }),
            ("part of a record header", w => w.SendRaw(w.Tls.TakeOutput().AsSpan(0, 3))),
            ("no Finished", w => w.Flush()),
        };
        foreach ((string name, Action<HttpsWire> act) in stalls)
        {
            using var wire = new HttpsWire(server.Port, Http11);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            act(wire);
            Assert.True(StalledEnd(wire, 5_000), $"{name}: still open after {clock.ElapsedMilliseconds} ms");
            Assert.True(clock.ElapsedMilliseconds < 3_000, $"{name}: closed after {clock.ElapsedMilliseconds} ms");
        }

        using var served = new HttpsWire(server.Port, Http11);
        Assert.True(served.Handshake());
        Assert.True(served.Write(Get(5)) > 0);
        Assert.True(served.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1));
    }

    /// <summary>
    /// Behind a handshake a new window begins, as one does behind a request's head: a client that needed most of the first for its handshake has a whole one for what it asks next. So has one whose first request came
    /// early, in 0-RTT data, and was answered long before its Finished.
    /// </summary>
    /// <param name="early">Whether a request comes before the handshake's end.</param>
    /// <remarks>
    /// Until 2026-12-31 the next request had what the handshake left of the one window. A process of .NET's needs some 400 ms for its first handshake on a busy machine, for it compiles its TLS then: LoanTests' slow reader, whose
    /// windows are that long, was closed as idle 10 ms behind it. A machine that is late for a step here shows nothing, and it is tried again.
    /// </remarks>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BeginsAWindowBehindTheHandshake(bool early)
    {
        Platform.RequireLinuxX64();
        const int window = 1_000, step = window * 3 / 5;
        (TlsTickets world, HttpsConfig config) = EarlyConfig(Http11);
        using (world)
        using (config)
        {
            using var server = new TestServer(Early, idleMs: window, tls: config);
            for (int attempt = 1; ; attempt++)
            {
                byte[] session = FirstSession(server.Port, world, Http11);
                var clock = System.Diagnostics.Stopwatch.StartNew();
                using var wire = new HttpsWire(server.Port, Http11, world, early ? session : null, early) { AutoFlush = false };
                wire.Flush();
                int answers = early ? 1 : 0;
                if (early)
                {
                    Assert.Equal(Get(7).Length, wire.Write(Get(7)));
                }

                bool isAnswered = wire.Pump(w => w.ConnectedFlags is not null && HttpsPlain.Responses(w.Plain).Count >= answers);
                Pause.AtLeast((int)Math.Max(1, step - clock.ElapsedMilliseconds));
                long shakes = clock.ElapsedMilliseconds;
                wire.AutoFlush = true;
                wire.Flush();                                               // our Finished, held back until now
                Pause.AtLeast(step);
                _ = wire.Write(Get(8));
                long asked = clock.ElapsedMilliseconds;
                isAnswered = wire.Pump(w => HttpsPlain.Responses(w.Plain).Count > answers) && isAnswered;
                if (!isAnswered && (shakes >= window || asked - shakes >= window) && attempt < 8)
                {
                    continue;
                }

                Assert.True(isAnswered, $"the handshake ended {shakes} ms behind the connect, and the request {asked - shakes} ms later had no answer: ended {wire.Ended}, alert {wire.Alert}");
                Assert.Equal(HttpsServerTests.Pattern(8), HttpsPlain.Responses(wire.Plain)[answers].Body);
                Assert.Equal("0", HttpsPlain.Responses(wire.Plain)[answers].Field("X-Early"));
                return;
            }
        }
    }

    /// <summary>
    /// The beginning of a head that came in 0-RTT data starts no clock of its own while the handshake lasts, which has all of its time: a client that never finishes is closed when that is over, with no word of HTTP's. For one that does, the head's time
    /// begins there, and behind that comes its 408.
    /// </summary>
    /// <param name="finishes">Whether its Finished comes, behind more than a head's time.</param>
    /// <exception cref="Xunit.Sdk.XunitException">What came, or when, is not what it ought to be.</exception>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AHeadThatBeganEarlyHasItsTimeBehindTheHandshake(bool finishes)
    {
        Platform.RequireLinuxX64();
        const int shakes = 2_000, head = 500;
        (TlsTickets world, HttpsConfig config) = EarlyConfig(Http11);
        using (world)
        using (config)
        {
            using var server = new TestServer(Early, workers: 1, tls: config, edit: static (ref ServerOptions options) => options.Times =
                new() { HandshakeMs = shakes, KeepAliveMs = ServerTimes.NoLimit, HeadMs = head });
            byte[] session = FirstSession(server.Port, world, Http11);
            long began = Environment.TickCount64;
            using var wire = new HttpsWire(server.Port, Http11, world, session, early: true) { AutoFlush = false };
            wire.Flush();
            Assert.Equal(18, wire.Write("GET / HTTP/1.1\r\nHo"));
            Assert.True(wire.Pump(static w => w.ConnectedFlags is not null));
            Assert.True((wire.ConnectedFlags & TlsEngine.EventEarlyAccepted) != 0);
            if (finishes)
            {
                Pause.AtLeast((int)(began + (2 * head) - Environment.TickCount64));
                Assert.False(wire.Pump(static w => w.Ended || w.Plain.Count > 0, 1), "its head was judged in the handshake");
                wire.AutoFlush = true;
                began = Environment.TickCount64;
            }

            Assert.True(wire.Pump(static w => w.Ended, 20_000), "still open");
            long took = Environment.TickCount64 - began;
            Assert.True(took >= (finishes ? head : shakes), $"closed after {took} ms");
            Assert.Null(wire.Alert);
            Assert.Equal(finishes ? "408" : "", string.Concat(HttpsPlain.Responses(wire.Plain).Select(static answer => answer.Status.ToString(System.Globalization.CultureInfo.InvariantCulture))));
        }
    }

    /// <summary>
    /// A request that came in 0-RTT data, and was answered long before the handshake's end, changes nothing about the handshake's time: who has its answer and never finishes is closed when that is over, though a client that did finish might keep its connection for as long as it likes.
    /// </summary>
    /// <param name="over2">Whether it speaks HTTP/2.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhoHasItsAnswerEarlyOwesTheHandshakeStill(bool over2)
    {
        Platform.RequireLinuxX64();
        const int shakes = 1_500;
        string[] protocols = over2 ? Http2 : Http11;
        (TlsTickets world, HttpsConfig config) = EarlyConfig(protocols);
        using (world)
        using (config)
        {
            using var server = new TestServer(Early, workers: 1, tls: config, edit: static (ref ServerOptions options) => options.Times = new() { HandshakeMs = shakes, KeepAliveMs = ServerTimes.NoLimit });
            byte[] session = FirstSession(server.Port, world, protocols);
            long began = Environment.TickCount64;
            using var wire = new HttpsWire(server.Port, protocols, world, session, early: true) { AutoFlush = false };
            wire.Flush();
            using var encoder = new HpackTable(4096);
            byte[] asks = over2 ? HttpsPlain.Get(encoder, 1, "/?n=9") : System.Text.Encoding.ASCII.GetBytes(Get(9));
            Assert.Equal(asks.Length, wire.Write(asks));
            bool Answered(HttpsWire w) => over2
                ? HttpsPlain.Frames(w.Plain).Any(static frame => frame.Stream == 1 && frame.Type == H2Connection.Data && (frame.Flags & H2Connection.EndStream) != 0)
                : HttpsPlain.Responses(w.Plain).Count > 0;
            Assert.True(wire.Pump(w => w.ConnectedFlags is not null && Answered(w)), "no answer came");
            Assert.True((wire.ConnectedFlags & TlsEngine.EventEarlyAccepted) != 0);
            Assert.True(wire.Pump(static w => w.Ended, 20_000), "still open");
            long took = Environment.TickCount64 - began;
            Assert.True(took >= shakes, $"closed after {took} ms");
        }
    }

    /// <summary>
    /// A handshake kept busy with records that do not move it (M2 step 6d, from tlsfuzzer's
    /// change_cipher_spec scripts): after its ClientHello the client sends a change_cipher_spec
    /// record every 100 ms - each dropped, as RFC 9846 5 asks of one between the first ClientHello
    /// and the peer's Finished - and never its Finished. The server still ends it within two
    /// windows of 400 ms, as a stalled handshake: what the handshake drops does not hold the
    /// connection open (a trickle of them is slowloris by other means).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-5-3#1")]
    public void ClosesAHandshakeKeptBusyByDroppedRecords()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Early, idleMs: 400, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        wire.Flush();                                               // the ClientHello
        wire.AutoFlush = false;                                     // our Finished never goes
        byte[] ccs = [20, 3, 3, 0, 1, 1];
        bool ended = false;
        while (!ended && clock.ElapsedMilliseconds < 5_000)
        {
            ended = wire.Pump(w => w.Ended, 100);
            if (!ended)
            {
                wire.SendRaw(ccs);
            }
        }

        Assert.True(ended, $"still open after {clock.ElapsedMilliseconds} ms of change_cipher_spec records");
        Assert.True(clock.ElapsedMilliseconds < 3_000, $"closed after {clock.ElapsedMilliseconds} ms");
        Assert.Null(wire.Alert);                                    // dropped, never refused
    }

    /// <summary>Waits for the server to end a stalled connection, sending nothing more.</summary>
    /// <param name="wire">The connection.</param>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Whether it ended.</returns>
    private static bool StalledEnd(HttpsWire wire, int timeoutMs)
    {
        // nothing more goes: what the engine queues (its Finished after the server's flight)
        // stays queued, so the handshake stays stalled
        wire.AutoFlush = false;
        return wire.PumpToEnd(timeoutMs);
    }
}
