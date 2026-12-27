using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4e) HTTPASM_UPSTREAM_EARLY_DATA: requests in the early data (0-RTT) of a connection that resumes a session. The origin
/// says of each request whether it came so (HTTPASM_QUIC_EF_EARLY on its stream's octets), and what becomes of early data that it does
/// not take, answers with 425, or never hears.
/// </summary>
public sealed unsafe partial class UpstreamH3Tests
{
    /// <summary>What an origin whose tickets allow early data saw, and its configuration.</summary>
    private sealed class EarlyOrigin : IDisposable
    {
        /// <summary>The server's TLS configuration: its connections read it as they are accepted.</summary>
        private TlsServerConfig* config;

        /// <summary>Its script's answers instead of 200 and "NUMBER TARGET", or null.</summary>
        private readonly Func<H3Peer, H3ScriptRequest, bool, bool>? answers;

        /// <summary>Starts it.</summary>
        /// <param name="answers">Answers a request itself - given whether it came early - and says so, or leaves it to the origin (null:
        /// every one).</param>
        /// <param name="settings">Its SETTINGS (null: none in particular), read at each handshake's end.</param>
        /// <param name="parameters">Changes its transport parameters.</param>
        /// <param name="port">Its port (0: one the kernel chooses).</param>
        /// <param name="tls">Changes its TLS configuration - its tickets (null: as it is).</param>
        public EarlyOrigin(Func<H3Peer, H3ScriptRequest, bool, bool>? answers = null, (ulong, ulong)[]? settings = null,
            Func<QuicParams, QuicParams>? parameters = null, int port = 0, ConfigSetter? tls = null)
        {
            this.answers = answers;
            Origin = new RawH3Origin(Answer, settings ?? RawH3Origin.NoSettings, parameters, port: port, tls: c =>
            {
                tls?.Invoke(c);
                c->MaxEarlyData = uint.MaxValue;
                config = c;
            });
        }

        /// <summary>The origin.</summary>
        public RawH3Origin Origin { get; }

        /// <summary>Every request as it came: "NUMBER METHOD TARGET", and "early" before those in early data. Read it once the calls
        /// were answered.</summary>
        public List<string> Seen { get; } = [];

        /// <summary>From here on tickets are honoured, and no early data under them.</summary>
        public void RefuseEarlyData() => Origin.Do(_ => config->MaxEarlyData = 0);

        /// <summary>From here on no ticket is honoured: every handshake is a full one.</summary>
        public void RefuseTickets() => Origin.Do(_ => config->TicketKeys = null);

        /// <summary>A copy of what it saw.</summary>
        /// <returns>The requests.</returns>
        public string[] Requests()
        {
            string[] seen = [];
            Origin.Do(_ => seen = [.. Seen]);
            return seen;
        }

        /// <inheritdoc/>
        public void Dispose() => Origin.Dispose();

        /// <summary>The script.</summary>
        /// <param name="peer">The connection.</param>
        /// <param name="request">The request.</param>
        private void Answer(H3Peer peer, H3ScriptRequest request)
        {
            bool early = peer.Connection.Events.Any(e => e.Kind == QuicApi.EventStream && e.A == request.Stream && (e.Flags & QuicApi.EfEarly) != 0);
            Seen.Add($"{(early ? "early " : "")}{peer.Number} {request.Field(":method")} {request.Path}");
            if (answers?.Invoke(peer, request, early) != true && peer.Connection.State < QuicApi.StateDraining)    // (its client may be gone)
            {
                peer.Answer(request.Stream, request.Field(":method") == "HEAD" ? [] : Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}"));
            }
        }
    }

    /// <summary>The options of an upstream that sends early data.</summary>
    /// <param name="o">The options.</param>
    /// <returns>They, with the flag.</returns>
    private static UpstreamOptions Early(UpstreamOptions o) => o with { Flags = o.Flags | UpstreamAbi.EarlyData };

    /// <summary>A first connection that answered, was given its tickets, and is over: the next resumes.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    private static void First(EarlyOrigin origin, H2Engine engine, nint upstream)
    {
        Assert.Equal("1 /first", Ask(engine, upstream, "/first"));
        End(origin.Origin, 1);
    }

    /// <summary>
    /// What may be processed twice without harm goes in early data - GET, HEAD, OPTIONS and TRACE, without content -, before the server
    /// has said a word; every other request waits for the handshake. All are answered, over the one connection, whose control stream
    /// opened once, ahead of them.
    /// </summary>
    /// <param name="method">The method.</param>
    /// <param name="content">Its content's octets, or -1: none.</param>
    /// <param name="borrowed">The content is lent, not copied.</param>
    /// <param name="early">It goes early.</param>
    [Theory]
    [InlineData("GET", -1, false, true)]
    [InlineData("HEAD", -1, false, true)]
    [InlineData("OPTIONS", -1, false, true)]
    [InlineData("TRACE", -1, false, true)]
    [InlineData("POST", -1, false, false)]
    [InlineData("PUT", -1, false, false)]
    [InlineData("PATCH", -1, false, false)]
    [InlineData("DELETE", -1, false, false)]
    [InlineData("QUERY", -1, false, false)]
    [InlineData("BREW", -1, false, false)]                          // (one no list has: what it does is not known)
    [InlineData("GET", 5, false, false)]
    [InlineData("GET", 5, true, false)]
    [Requirement("RFC9001-5.6-5", "RFC9114-10.9-1", "RFC8470-4-p2#1", "RFC8470-4-p2#2")]
    public void SendsEarlyWhatMayBeProcessedTwice(string method, int content, bool borrowed, bool early)
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin();
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Asleep = true;                            // (so that the second does not come after the handshake)
            H2Call call = engine.Send(upstream, method, "/next", content < 0 ? null : new byte[content], borrowed);
            H2Call beside = engine.Send(upstream, "GET", "/beside");
            Pause.AtLeast(50);
            origin.Origin.Asleep = false;
            call.Wait();
            beside.Wait();
            Assert.Equal((0, 200, method == "HEAD" ? "" : "2 /next"), (call.Error, call.Status, call.BodyText));
            Assert.Equal((0, "2 /beside"), (beside.Error, beside.BodyText));
            Assert.Equal(["1 GET /first", "early 2 GET /beside", $"{(early ? "early " : "")}2 {method} /next"],
                origin.Requests().OrderBy(r => r[^4..] != "irst").ThenBy(r => r.EndsWith("/next", StringComparison.Ordinal)));
            Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly,
                origin.Origin.Await(e => e.Kind == QuicApi.EventConnected, "the second handshake", 2).Flags & (QuicApi.EfResumed | QuicApi.EfEarly));
            Assert.Equal(H3.Settings, Assert.Single(origin.Origin.Peers()[1].Unidirectional(H3.ControlStream))[0]);
        }, Early);
    }

    /// <summary>A GET whose content comes in pieces waits for the handshake, as one that has it at once does.</summary>
    [Fact]
    public void SendsNoUploadEarly()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin();
        Against(origin.Origin, upstream =>
        {
            using (var engine = new H2Engine())
            {
                First(origin, engine, upstream);
            }

            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", 5, pull: false, method: "GET");
            Assert.Equal(0, call.Send("piece"u8, last: true));
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            Assert.Equal(["1 GET /first", "2 GET /up"], origin.Requests());
            Assert.True(Resumed(origin.Origin, 2));
        }, Early);
    }

    /// <summary>
    /// Hands a worker several requests at once: they are sent from inside a done() of its own - a request's whose server says nothing -, so that
    /// they wait together for its turn's end, as a post of many does.
    /// </summary>
    private sealed class Batches : IDisposable
    {
        /// <summary>The silent server's port.</summary>
        private readonly UdpProbe closed = new();

        /// <summary>Its upstream's configuration.</summary>
        private readonly H3UpstreamConfig config = new();

        /// <summary>Its upstream, whose dials give up after 50 ms.</summary>
        private readonly nint silent;

        /// <summary>Makes them.</summary>
        public Batches() => silent = config.Upstream(closed.Port, o => o with { ConnectTimeoutMs = 50 });

        /// <summary>Sends them, and returns once they are posted.</summary>
        /// <param name="engine">The engine, whose one worker sends them.</param>
        /// <param name="send">Sends each of them.</param>
        public void Post(H2Engine engine, Action send) => engine.Send(silent, "GET", "/", then: _ => send()).Wait();

        /// <summary>Ends the upstream: after the engine it was used with.</summary>
        public void Dispose()
        {
            Native.UpstreamDestroy(silent);
            config.Dispose();
            closed.Dispose();
        }
    }

    /// <summary>
    /// The requests a worker is handed at once go in one flight, and that is the hello's: two datagrams, for the key share of its first group
    /// takes more than one, the requests in what the second has left.
    /// </summary>
    [Fact]
    public void SendsABatchWithTheHello()
    {
        Platform.RequireLinuxX64();
        int datagrams = 0, last = 0;
        using var origin = new EarlyOrigin((_, _, early) =>
        {
            last = early ? datagrams : last;
            return false;
        });
        origin.Origin.Lose = (fromClient, count) =>
        {
            datagrams = fromClient ? count : datagrams;
            return false;
        };
        using var batches = new Batches();
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            int before = 0;
            origin.Origin.Do(_ => before = datagrams);
            H2Call[] calls = [];
            batches.Post(engine, () => calls = [.. Enumerable.Range(0, 4).Select(i => engine.Send(upstream, "GET", $"/{i}"))]);
            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal((0, $"2 /{i}"), (calls[i].Error, calls[i].BodyText));
            }

            Assert.Equal(["1 GET /first", .. Enumerable.Range(0, 4).Select(i => $"early 2 GET /{i}")], origin.Requests());
            int came = 0;
            origin.Origin.Do(_ => came = last - before);
            Assert.Equal(2, came);
        }, Early);
    }

    /// <summary>
    /// A batch over several connections goes early on each of them, however many requests of it a connection gets: here one, and two for the
    /// connection after it on the list of those the turn's end sees to.
    /// </summary>
    [Fact]
    public void SendsABatchWithEachConnectionsHello()
    {
        Platform.RequireLinuxX64();
        using var one = new EarlyOrigin();
        using var other = new EarlyOrigin();
        using var batches = new Batches();
        Against(one.Origin, first => Against(other.Origin, second =>
        {
            using var engine = new H2Engine();
            First(one, engine, first);
            First(other, engine, second);
            H2Call[] calls = [];
            batches.Post(engine, () => calls =
                [engine.Send(first, "GET", "/one"), engine.Send(second, "GET", "/two"), engine.Send(second, "GET", "/three")]);
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal((0, 200), (call.Error, call.Status));
            }

            Assert.Equal(["1 GET /first", "early 2 GET /one"], one.Requests());
            Assert.Equal(["1 GET /first", "early 2 GET /two", "early 2 GET /three"], other.Requests());
        }, Early), Early);
    }

    /// <summary>
    /// (C5) A dial that offers a session, with requests in its early data, meets silence, and the request that began it is cancelled: it is given up five seconds later as any other (<see cref="GivesUpADialItsFirstRequestLeft"/>), and its
    /// session is forgotten, for that may be what the server is silent about. What went early beside it goes again, over a dial that offers none.
    /// </summary>
    [Fact]
    public void ForgetsTheSessionOfADialItsFirstRequestLeft()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin();
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Asleep = true;
            H2Call first = engine.Send(upstream, "GET", "/left"), second = engine.Send(upstream, "GET", "/stays");
            Pause.AtLeast(50);
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, engine.Cancel(first));
            first.Wait();
            Assert.Equal(Ecanceled, first.Error);
            Pause.AtLeast(5_500);
            Assert.Equal(-1, second.Status);
            origin.Origin.Asleep = false;                               // (it hears the two dials in one go: the one that was given up, and the next)
            second.Wait();
            Assert.Equal((0, "3 /stays"), (second.Error, second.BodyText));
            Assert.False(Resumed(origin.Origin, 3));
            Assert.InRange(clock.ElapsedMilliseconds, 5_500, 25_000);
        }, o => Early(o) with { ConnectTimeoutMs = 60_000 });
    }

    /// <summary>Without the flag, and with it on a session whose tickets allow none, nothing goes early: the connection resumes all the
    /// same.</summary>
    /// <param name="flag">HTTPASM_UPSTREAM_EARLY_DATA.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SendsNothingEarlyUnasked(bool flag)
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin();
        if (flag)
        {
            using RawH3Origin plain = Numbering();                  // (its tickets: early data 0)
            Against(plain, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("1 /", Ask(engine, upstream));
                End(plain, 1);
                Assert.Equal("2 /", Ask(engine, upstream));
                Assert.True(Resumed(plain, 2));
            }, Early);
            return;
        }

        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            Assert.Equal("2 /next", Ask(engine, upstream, "/next"));
            Assert.True(Resumed(origin.Origin, 2));
            Assert.Equal(["1 GET /first", "2 GET /next"], origin.Requests());
        });
    }

    /// <summary>
    /// A server that does not take the early data - it honours the ticket but not that, or not even the ticket - never sees it: every request
    /// goes again after the handshake, before those that waited for it, each once.
    /// </summary>
    /// <param name="ticket">The ticket is honoured.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9001-4.6.2-3", "RFC8470-4-p3")]
    public void SendsAgainWhatTheServerDoesNotTake(bool ticket)
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin();
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            if (ticket)
            {
                origin.RefuseEarlyData();
            }
            else
            {
                origin.RefuseTickets();
            }

            origin.Origin.Asleep = true;                            // (so that all of them wait for one handshake)
            H2Call post = engine.Send(upstream, "POST", "/post", "content"u8.ToArray());
            H2Call[] gets = [.. Enumerable.Range(0, 20).Select(i => engine.Send(upstream, "GET", $"/{i:00}"))];
            Pause.AtLeast(50);
            origin.Origin.Asleep = false;
            foreach (H2Call call in gets.Append(post))
            {
                call.Wait();
                Assert.Equal((0, 200), (call.Error, call.Status));
            }

            Assert.Equal(["1 GET /first", .. Enumerable.Range(0, 20).Select(i => $"2 GET /{i:00}"), "2 POST /post"], origin.Requests());
            Assert.Equal(ticket, Resumed(origin.Origin, 2));
            Assert.Equal("2 /after", Ask(engine, upstream, "/after"));
            Assert.Equal(H3.Settings, Assert.Single(origin.Origin.Peers()[1].Unidirectional(H3.ControlStream))[0]);  // (opened again: the first went early)
        }, Early);
    }

    /// <summary>
    /// The settings a session remembers are early data's alone (RFC 9114 7.2.4.2: without it "the initial value of each server setting is the
    /// default value"): a server that does not take it has a request past the limit it told last time at once, its new settings untold yet.
    /// </summary>
    /// <param name="ticket">The ticket is honoured.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9114-7.2.4.2-2")]
    public void GoesByNoOldSettingWhereEarlyDataIsNotTaken(bool ticket)
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin(settings: [(0x06, 400)]);
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Do(_ => origin.Origin.Settings = null);
            if (ticket)
            {
                origin.RefuseEarlyData();
            }
            else
            {
                origin.RefuseTickets();
            }

            H2Call small = engine.Send(upstream, "GET", "/small");
            H2Call large = engine.Send(upstream, "GET", "/large", fields: [("x-large", new string('x', 500))]);
            small.Wait();
            large.Wait();
            Assert.Equal((0, "2 /small", 0, "2 /large"), (small.Error, small.BodyText, large.Error, large.BodyText));
        }, Early);
    }

    /// <summary>
    /// "A user agent SHOULD retry automatically, but any retries MUST NOT be sent in early data": a 425 (Too Early) to an early request never reaches
    /// the caller, whose answer is the one it has after the handshake - over the same connection, whole or streamed. A server that says 425
    /// to that as well is heard, and so is one that says it to a request that did not go early.
    /// </summary>
    /// <param name="streamed">The answer is streamed.</param>
    /// <param name="always">The server answers every request so.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [Requirement("RFC8470-4-p6", "RFC8470-5.2-p2#1", "RFC8470-5.2-p2#2")]
    public void RepeatsWhatCameTooEarly(bool streamed, bool always)
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin((peer, request, early) =>
        {
            if (request.Path == "/first" || (!early && !always))
            {
                return false;
            }

            peer.Answer(request.Stream, "too early"u8.ToArray(), 425);
            return true;
        });
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            (int Error, int Status, string Body) answer;
            if (streamed)
            {
                using var streams = new StreamEngine(1);
                StreamCall call = streams.Post(upstream, "/next", pull: false);
                call.WaitHead();
                int end = call.WholeBody is null && call.HeadError == 0 ? call.WaitEnd() : 1;   // (small, it came whole with its head)
                answer = (end == 1 ? call.HeadError : end, call.Status, call.WholeBody ?? Encoding.Latin1.GetString(call.Body));
            }
            else
            {
                H2Call call = engine.Send(upstream, "GET", "/next");
                call.Wait();
                answer = (call.Error, call.Status, call.BodyText);
            }

            Assert.Equal(always ? (0, 425, "too early") : (0, 200, "2 /next"), answer);
            Assert.Equal(["1 GET /first", "early 2 GET /next", "2 GET /next"], origin.Requests());
            H2Call late = engine.Send(upstream, "GET", "/late");
            late.Wait();
            Assert.Equal(always ? 425 : 200, late.Status);
            Assert.Equal($"{(streamed ? 3 : 2)} GET /late", origin.Requests()[^1]);    // (a streamed call's engine has its own connection)
        }, Early);
    }

    /// <summary>A 425 to an early request is not read to its end, which may never come: the server hears that nobody wants it, and the
    /// request is on its way again.</summary>
    [Fact]
    public void StopsATooEarlyAnswerWhereItStands()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin((peer, request, early) =>
        {
            if (early)
            {
                peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "425")), .. H3Peer.Data("too early, and "u8.ToArray())], fin: false);
            }

            return early;
        });
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            Assert.Equal("2 /next", Ask(engine, upstream, "/next"));
            Until(() => origin.Origin.CancelCodes().Count > 0, "the early stream's end");
            Assert.All(origin.Origin.CancelCodes(), code => Assert.Equal((ulong)H3Codes.RequestCancelled, code));
        }, Early);
    }

    /// <summary>
    /// "any retries MUST NOT be sent in early data", those on another connection too: the server that said 425 goes away as well (GOAWAY), and the
    /// request waits for the next connection's handshake, though its session takes early data.
    /// </summary>
    [Fact]
    [Requirement("RFC8470-5.2-p2#2")]
    public void NeverSendsARetryEarly()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin((peer, request, early) =>
        {
            if (early)
            {
                peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, request.Stream + 4), fin: false);
                peer.Answer(request.Stream, "too early"u8.ToArray(), 425);
            }

            return early;
        });
        origin.Origin.TellsEarly = true;                            // (a control stream to say GOAWAY on, by then)
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            Assert.Equal("3 /next", Ask(engine, upstream, "/next"));
            Assert.Equal(["1 GET /first", "early 2 GET /next", "3 GET /next"], origin.Requests());
            Assert.True(Resumed(origin.Origin, 3));
        }, Early);
    }

    /// <summary>
    /// "Intermediaries MUST forward a 425 (Too Early) status code if the request that it received and forwarded contained an Early-Data header
    /// field": a request that carries it goes early as others do, and a 425 to it is its answer, for the client it came from to act on.
    /// </summary>
    [Fact]
    [Requirement("RFC8470-5.2-p3#1")]
    public void HandsOnWhatIsTooEarlyForARelayedRequest()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin((peer, request, early) =>
        {
            if (early)
            {
                peer.Answer(request.Stream, "too early"u8.ToArray(), 425);
            }

            return early;
        });
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Asleep = true;
            H2Call relayed = engine.Send(upstream, "GET", "/relayed", fields: [("x-other", "1"), ("Early-Data", "1"), ("x-more", "2")]);
            H2Call own = engine.Send(upstream, "GET", "/own", fields: [("x-other", "1"), ("x-more", "2")]);
            Pause.AtLeast(50);
            origin.Origin.Asleep = false;
            relayed.Wait();
            own.Wait();
            Assert.Equal((0, 425, "too early"), (relayed.Error, relayed.Status, relayed.BodyText));
            Assert.Equal((0, 200, "2 /own"), (own.Error, own.Status, own.BodyText));
            Assert.Equal(["1 GET /first", "early 2 GET /relayed", "early 2 GET /own", "2 GET /own"], origin.Requests());
        }, Early);
    }

    /// <summary>
    /// As many streams go early as the session remembers the server to allow, two here; the rest wait for the handshake, and are answered as
    /// those end.
    /// </summary>
    [Fact]
    public void KeepsEarlyDataWithinTheStreamsItRemembers()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin(parameters: p => p with { InitialMaxStreamsBidi = 2 });
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Asleep = true;
            H2Call[] calls = [.. Enumerable.Range(0, 5).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            Pause.AtLeast(50);
            origin.Origin.Asleep = false;
            for (int i = 0; i < 5; i++)
            {
                calls[i].Wait();
                Assert.Equal((0, $"2 /{i}"), (calls[i].Error, calls[i].BodyText));
            }

            Assert.Equal(["1 GET /first", "early 2 GET /0", "early 2 GET /1", "2 GET /2", "2 GET /3", "2 GET /4"], origin.Requests());
        }, Early);
    }

    /// <summary>
    /// The field section limit the server told last time holds in early data, and after the handshake until its SETTINGS come (RFC 9114 7.2.4.2):
    /// a request within it goes, one past it waits for them, with any that comes later. They let it go, or refuse it for good. Whether
    /// the server told the limit before it gave the session or after makes no difference.
    /// </summary>
    /// <param name="told">The limit they name.</param>
    /// <param name="waiting">The requests that wait from the start.</param>
    /// <param name="before">The limit of last time came before the session.</param>
    [Theory]
    [InlineData(4_000, 2, false)]
    [InlineData(400, 2, false)]
    [InlineData(4_000, 1, false)]
    [InlineData(4_000, 1, true)]
    [Requirement("RFC9114-7.2.4.2-6#1", "RFC9114-7.2.4.2-6#3", "RFC9114-7.2.4.2-6#4")]
    public void KeepsToTheSettingsItRemembersUntilOthersCome(int told, int waiting, bool before)
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin(settings: [(0x06, 400)]);
        origin.Origin.TellsEarly = before;
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Do(_ => origin.Origin.Settings = null);
            origin.Origin.Asleep = true;
            H2Call[] large = [.. Enumerable.Range(1, waiting).Select(i => engine.Send(upstream, "GET", $"/large/{i}", fields: [("x-large", new string('x', 500))]))];
            H2Call small = engine.Send(upstream, "GET", "/small");
            Pause.AtLeast(50);
            origin.Origin.Asleep = false;
            small.Wait();
            Assert.Equal((0, "2 /small"), (small.Error, small.BodyText));
            large = [.. large, engine.Send(upstream, "GET", $"/large/{waiting + 1}", fields: [("x-large", new string('x', 500))])];
            Pause.AtLeast(50);
            Assert.All(large, call => Assert.Equal(-1, call.Status));
            Assert.Equal(["1 GET /first", "early 2 GET /small"], origin.Requests());
            origin.Origin.Do(peer => peer.Tell([(0x06, (ulong)told)]), 2);
            for (int i = 0; i <= waiting; i++)
            {
                large[i].Wait();
                Assert.Equal(told == 400 ? (-(Rule + (int)ParseError.PeerFieldLimit), "") : (0, $"2 /large/{i + 1}"), (large[i].Error, large[i].BodyText));
            }

            Assert.Equal("2 /next", Ask(engine, upstream, "/next"));
        }, Early);
    }

    /// <summary>
    /// A request counts once among its connection's streams, whether it went early, waited for the server's settings or came later. With
    /// HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS and a server that allows eight streams - it raises that when half are left, so the seven come to
    /// their connection as one batch -, one of either kind leaves six, which six of the next seven take, and the seventh goes on another connection.
    /// </summary>
    [Fact]
    public void CountsAnEarlyOrWaitingRequestOnce()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin((_, request, _) => request.Path.StartsWith("/held", StringComparison.Ordinal), [(0x06, 400)],
            p => p with { InitialMaxStreamsBidi = 8 });
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Do(_ => origin.Origin.Settings = null);
            H2Call small = engine.Send(upstream, "GET", "/small");
            H2Call large = engine.Send(upstream, "GET", "/large", fields: [("x-large", new string('x', 500))]);
            small.Wait();
            Pause.AtLeast(50);
            Assert.Equal(-1, large.Status);
            origin.Origin.Do(peer => peer.Tell([(0x06, 4_000)]), 2);
            large.Wait();
            Assert.Equal((0, "2 /large"), (large.Error, large.BodyText));
            using (engine.Gather())
            {
                for (int i = 0; i < 7; i++)
                {
                    engine.Send(upstream, "GET", $"/held/{i}");
                }
            }

            Until(() => origin.Requests().Length == 10, "the seven held");
            Assert.Equal([2, 2, 2, 2, 2, 2, 3],
                origin.Requests()[3..].Select(r => int.Parse(r.Replace("early ", "").Split(' ')[0], CultureInfo.InvariantCulture)).Order());
        }, o => Early(o) with { Flags = o.Flags | UpstreamAbi.EarlyData | UpstreamAbi.MultipleHttp3Connections });
    }

    /// <summary>
    /// A session goes by the settings of the connection it came on (RFC 9114 7.2.4.2), whatever another has told since. The first connection
    /// is given two sessions and told 400 octets, the second, on the newer one, told 4,000 and given none: the third resumes the first's
    /// older session, so a request past 400 octets does not go early.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-7.2.4.2-6#1")]
    public void GoesByTheSettingsOfTheConnectionThatGaveIt()
    {
        Platform.RequireLinuxX64();
        using var store = new TicketStore { Naming = i => i < 2 ? [(byte)i] : null };
        using var origin = new EarlyOrigin(settings: [(0x06, 400)], tls: Storing(store, tickets: 2));
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Do(_ => origin.Origin.Settings = [(0x06, 4_000)]);
            Assert.Equal("2 /second", Ask(engine, upstream, "/second"));
            End(origin.Origin, 2);
            origin.Origin.Asleep = true;
            H2Call large = engine.Send(upstream, "GET", "/large", fields: [("x-large", new string('x', 500))]);
            H2Call small = engine.Send(upstream, "GET", "/small");
            Pause.AtLeast(50);
            origin.Origin.Asleep = false;
            large.Wait();
            small.Wait();
            Assert.Equal((0, "3 /large", 0, "3 /small"), (large.Error, large.BodyText, small.Error, small.BodyText));
            Assert.Equal([1, 0], store.Asked.Select(name => (int)name[0]));
            Assert.Equal(["1 GET /first", "early 2 GET /second", "early 3 GET /small", "3 GET /large"], origin.Requests());
        }, Early);
    }

    /// <summary>
    /// A server that took early data may not go back on the settings it went by: a lower field section limit, or none where it had told one, is a
    /// connection error of type H3_SETTINGS_ERROR (RFC 9114 7.2.4.2). The same one or a higher is none, nor is any after early data that it
    /// did not take, nor on a connection that sent none.
    /// </summary>
    /// <param name="told">What it tells the second time; 0: nothing.</param>
    /// <param name="taken">It takes the early data.</param>
    /// <param name="error">The connection ends so.</param>
    [Theory]
    [InlineData(4_000, true, false)]
    [InlineData(4_001, true, false)]
    [InlineData(3_999, true, true)]
    [InlineData(0, true, true)]
    [InlineData(3_999, false, false)]
    [InlineData(0, false, false)]
    [Requirement("RFC9114-7.2.4.2-8#4", "RFC9114-7.2.4.2-8#5")]
    public void HoldsAServerToTheSettingsItsEarlyDataWentBy(int told, bool taken, bool error)
    {
        Platform.RequireLinuxX64();
        (ulong, ulong)[] settings = [(0x06, 4_000)];
        using var origin = new EarlyOrigin((_, request, _) => request.Path == "/held", settings);
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            settings[0] = told == 0 ? (0x21UL, 0UL) : (0x06UL, (ulong)told);       // (0x21: reserved, any client passes it by)
            if (!taken)
            {
                origin.RefuseEarlyData();
            }

            H2Call held = engine.Send(upstream, "GET", "/held");
            if (error)
            {
                Assert.Equal((ulong)H3Codes.SettingsError, origin.Origin.CloseCode(2));
                held.Wait();
                Assert.Equal(CodeError.Broken(H3Codes.SettingsError), held.Error);
                return;
            }

            Assert.Equal("2 /next", Ask(engine, upstream, "/next"));
            Pause.AtLeast(50);
            Assert.Equal("2 /again", Ask(engine, upstream, "/again"));
            Assert.Equal(-1, held.Status);
        }, Early);
    }

    /// <summary>
    /// A dial that fails gives back what went in its early data: a client's fails with it, at once with the dial; a proxy's goes again, and is
    /// answered over the next connection.
    /// </summary>
    /// <param name="failFast">HTTPASM_UPSTREAM_FAIL_FAST.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GivesBackWhatAFailedDialTook(bool failFast)
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin();
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Deaf = true;
            var clock = Stopwatch.StartNew();
            H2Call get = engine.Send(upstream, "GET", "/get"), post = engine.Send(upstream, "POST", "/post", "content"u8.ToArray());
            if (failFast)
            {
                get.Wait();
                post.Wait();
                Assert.Equal((DialError.Of(-110), DialError.Of(-110)), (get.Error, post.Error));
                Assert.InRange(clock.ElapsedMilliseconds, 950, 10_000);     // (with the dial, not once its 20 s for another try are over)
                return;
            }

            Pause.AtLeast(1_300);                                   // (the dial's second is over)
            origin.Origin.Deaf = false;
            get.Wait();
            post.Wait();
            Assert.Equal((0, "2 /get", 0, "2 /post"), (get.Error, get.BodyText, post.Error, post.BodyText));
            Assert.False(Resumed(origin.Origin, 2));                // (the failed handshake took the sessions with it)
            Assert.Equal(["1 GET /first", "2 GET /get", "2 POST /post"], origin.Requests());
        }, o => Early(o) with { Flags = UpstreamAbi.EarlyData | (failFast ? UpstreamAbi.FailFast : 0), ConnectTimeoutMs = 1_000, FailDurationMs = 400, TryDurationMs = 20_000 });
    }

    /// <summary>
    /// A request's window (response_timeout_ms) begins with the connection, however it went: the handshake has its own. Here it takes longer than
    /// the window, and the early request is answered.
    /// </summary>
    [Fact]
    public void CountsAnEarlyRequestsWindowFromTheHandshakesEnd()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin((peer, request, early) =>
        {
            return request.Path == "/held";
        });
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Asleep = true;
            H2Call held = engine.Send(upstream, "GET", "/held");
            Pause.AtLeast(500);
            origin.Origin.Asleep = false;
            Assert.Equal("2 /next", Ask(engine, upstream, "/next"));
            Pause.AtLeast(100);
            Assert.Equal(-1, held.Status);
            Assert.Equal(["1 GET /first", "early 2 GET /held"], origin.Requests().Take(2));
            origin.Origin.Do(p => p.Answer(p.Requests[0].Stream, "late"u8.ToArray()), 2);
            held.Wait();
            Assert.Equal((0, "late"), (held.Error, held.BodyText));
        }, o => Early(o) with { ResponseTimeoutMs = 400, ConnectTimeoutMs = 5_000 });
    }

    /// <summary>A cancel ends an early request at once, though its connection still shakes hands; the others go on.</summary>
    [Fact]
    public void CancelsAnEarlyRequest()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin((_, request, _) => request.Path == "/cancelled");
        Against(origin.Origin, upstream =>
        {
            using var engine = new H2Engine();
            First(origin, engine, upstream);
            origin.Origin.Asleep = true;
            H2Call cancelled = engine.Send(upstream, "GET", "/cancelled"), other = engine.Send(upstream, "GET", "/other");
            Pause.AtLeast(50);
            Assert.Equal(0, engine.Cancel(cancelled));
            cancelled.Wait();
            Assert.Equal(-125, cancelled.Error);
            Assert.Equal(-1, other.Status);
            origin.Origin.Asleep = false;
            other.Wait();
            Assert.Equal((0, "2 /other"), (other.Error, other.BodyText));
            UpstreamRaceTests.Until(() => origin.Origin.CancelCodes().Count > 0, "the cancel");     // (it may come behind the other's answer)
            Assert.All(origin.Origin.CancelCodes(), code => Assert.Equal((ulong)H3Codes.RequestCancelled, code));
        }, Early);
    }

    /// <summary>
    /// The worker's end while a connection still shakes hands, its dial's window longer than the stop's grace: what went in early data ends as
    /// what waited for the handshake, -ECANCELED. That is no failure of the handshake's, so the member's other session stays, and
    /// the next worker resumes it.
    /// </summary>
    [Fact]
    public void EndsEarlyRequestsWithTheirWorker()
    {
        Platform.RequireLinuxX64();
        using var origin = new EarlyOrigin();
        Against(origin.Origin, upstream =>
        {
            H2Call[] calls;
            using (var engine = new H2Engine())
            {
                First(origin, engine, upstream);
                origin.Origin.Asleep = true;
                calls = [engine.Send(upstream, "GET", "/0"), engine.Send(upstream, "POST", "/1", "content"u8.ToArray()), engine.Send(upstream, "GET", "/2")];
                Pause.AtLeast(50);
            }

            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal(Ecanceled, call.Error);
            }

            origin.Origin.Asleep = false;
            using var next = new H2Engine();
            Assert.EndsWith(" /after", Ask(next, upstream, "/after"));
            Assert.True(Resumed(origin.Origin, origin.Origin.Peers().Count));
        }, o => Early(o) with { ConnectTimeoutMs = 60_000 });
    }

    /// <summary>
    /// A race gives back what went in QUIC's early data when TCP wins it, there and then: the handshake may go on for as long as it likes. An
    /// origin whose HTTP/3 worked, and which is silent now - it hears nothing, or is not heard, or its port refuses -, has its
    /// requests answered over TCP, whichever version that chooses. What QUIC's server did hear it may have processed - that is why only
    /// safe requests go early -, and it hears that nobody waits for the answers once it is heard again.
    /// </summary>
    /// <param name="quic">What became of the QUIC side: "deaf", "mute" or "gone".</param>
    /// <param name="protocol">What TCP's side chooses.</param>
    [Theory]
    [InlineData("deaf", "h2")]
    [InlineData("mute", "h2")]
    [InlineData("mute", "http/1.1")]
    [InlineData("gone", "h2")]
    public void GivesTcpWhatWentEarlyWhenItWins(string quic, string protocol)
    {
        Platform.RequireLinuxX64();
        int held = 1, lose = 0;
        (RawH2Origin tcp, EarlyOrigin udp) = UpstreamRaceTests.OnePort(
            () => UpstreamRaceTests.Tcp(protocol, hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port,
            port => new EarlyOrigin((_, _, early) => early, port: port));   // (it answers none of them: a stream whose answer went whole has nothing to cancel)
        using (tcp)
        using (quic == "gone" ? null : udp)
        {
            udp.Origin.Lose = (fromClient, _) => Volatile.Read(ref lose) != 0 && (quic == "deaf" || !fromClient);
            UpstreamRaceTests.Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                First(udp, engine, upstream);                       // (over HTTP/3: TCP's side is held)
                Volatile.Write(ref lose, 1);
                if (quic == "gone")
                {
                    udp.Dispose();
                }

                H2Call[] calls = [.. Enumerable.Range(0, 5).Select(i =>
                    engine.Send(upstream, i == 2 ? "POST" : "GET", $"/{i}", i == 2 ? "content"u8.ToArray() : null))];
                Pause.AtLeast(50);
                Volatile.Write(ref held, 0);                        // (TCP may win now that the last of them is on its way)
                for (int i = 0; i < 5; i++)
                {
                    calls[i].Wait();
                    Assert.Equal((0, $"{(protocol == "h2" ? "h2" : "h1")} /{i}"), (calls[i].Error, calls[i].BodyText));
                }

                if (quic == "mute")
                {
                    Assert.Equal(["1 GET /first", "early 2 GET /0", "early 2 GET /1", "early 2 GET /3", "early 2 GET /4"], udp.Requests());
                    Volatile.Write(ref lose, 0);
                    Until(() => udp.Origin.CancelCodes().Count >= 4, "the four early streams' end");
                    Assert.All(udp.Origin.CancelCodes(), code => Assert.Equal((ulong)H3Codes.RequestCancelled, code));
                }
            }, o => Early(o) with { ConnectTimeoutMs = 60_000 }, udp: udp.Origin);
        }
    }

    /// <summary>A raced dial takes its one request early, as any other does.</summary>
    [Fact]
    public void SendsARacedRequestEarly()
    {
        Platform.RequireLinuxX64();
        using var release = new ManualResetEventSlim();
        (RawH2Origin tcp, EarlyOrigin udp) = UpstreamRaceTests.OnePort(
            () => UpstreamRaceTests.Tcp("h2", hold: _ => release.Wait(5_000)), t => t.Port, port => new EarlyOrigin(port: port));
        using (tcp)
        using (udp)
        {
            UpstreamRaceTests.Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                First(udp, engine, upstream);
                Assert.Equal("2 /next", Ask(engine, upstream, "/next"));
                Assert.Equal(["1 GET /first", "early 2 GET /next"], udp.Requests());
            }, Early, udp: udp.Origin);
            release.Set();
        }
    }

    /// <summary>
    /// HTTP/3 that failed is dialled again in the background once its rest is over, with the session it left and no request to send early: the
    /// hello goes by itself, and the requests from then on are HTTP/3's.
    /// </summary>
    [Fact]
    public void ComesBackWithNothingToSendEarly()
    {
        Platform.RequireLinuxX64();
        int held = 1;
        (RawH2Origin tcp, EarlyOrigin udp) = UpstreamRaceTests.OnePort(
            () => UpstreamRaceTests.Tcp("h2", hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port,
            port => new EarlyOrigin((peer, request, _) =>
            {
                if (request.Path == "/lost")
                {
                    Volatile.Write(ref held, 0);                            // (TCP goes on from here: before, it would have the request itself where a busy machine is slow with QUIC's handshake, and nothing would be lost)
                    peer.Connection.Close(0x0102, application: true);       // (H3_INTERNAL_ERROR, nothing answered: HTTP/3 rests)
                }

                return request.Path == "/lost";
            }, port: port));
        using (tcp)
        using (udp)
        {
            UpstreamRaceTests.Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                First(udp, engine, upstream);
                H2Call lost = engine.Send(upstream, "DELETE", "/lost");     // (not early, so that the connection opens: a failed handshake leaves no session)
                lost.Wait();
                Assert.Equal((0, "h2 /lost"), (lost.Error, lost.BodyText));
                Pause.AtLeast(350);
                UpstreamRaceTests.UntilOver(engine, upstream, 30);
                Assert.Equal(QuicApi.EfResumed,
                    udp.Origin.Await(e => e.Kind == QuicApi.EventConnected, "the third handshake", 3).Flags & (QuicApi.EfResumed | QuicApi.EfEarly));
            }, o => Early(o) with { QuicRestMs = 300 }, udp: udp.Origin);
        }
    }

    /// <summary>
    /// QUIC's handshake goes on in the background when TCP won; it leads again when TCP's connection is gone, and takes the next request early,
    /// for its session's early data is as good as before.
    /// </summary>
    [Fact]
    public void TakesEarlyDataAgainWhenItLeadsAgain()
    {
        Platform.RequireLinuxX64();
        int held = 1, lose = 0;
        (RawH2Origin tcp, EarlyOrigin udp) = UpstreamRaceTests.OnePort(
            () => UpstreamRaceTests.Tcp("h2", hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000), serve: (peer, _) =>
            {
                peer.Handshake();
                if (peer.ReadRequest() is { } request)
                {
                    peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes("h2 " + request.Pseudo(":path")));
                }
            }), t => t.Port, port => new EarlyOrigin(port: port));
        using (tcp)
        using (udp)
        {
            udp.Origin.Lose = (fromClient, _) => Volatile.Read(ref lose) != 0 && !fromClient;
            UpstreamRaceTests.Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                First(udp, engine, upstream);
                Volatile.Write(ref held, 0);
                Volatile.Write(ref lose, 1);
                Assert.Equal("h2 /over", Ask(engine, upstream, "/over"));
                Pause.AtLeast(50);                                  // (TCP's connection closes behind its one answer)
                H2Call next = engine.Send(upstream, "GET", "/next");
                Until(() => udp.Requests().Contains("early 2 GET /next"), "the next request, early");
                next.Wait();
                Assert.Equal(0, next.Error);
            }, o => Early(o) with { ConnectTimeoutMs = 60_000 }, udp: udp.Origin);
        }
    }

    /// <summary>
    /// And QUIC keeps what went in its early data when it wins, though TCP had joined: every request is processed there once, the ones that
    /// waited for its handshake after those that did not.
    /// </summary>
    [Fact]
    public void KeepsWhatWentEarlyWhenQuicWins()
    {
        Platform.RequireLinuxX64();
        using var release = new ManualResetEventSlim();
        (RawH2Origin tcp, EarlyOrigin udp) = UpstreamRaceTests.OnePort(
            () => UpstreamRaceTests.Tcp("h2", hold: _ => release.Wait(5_000)), t => t.Port, port => new EarlyOrigin(port: port));
        using (tcp)
        using (udp)
        {
            UpstreamRaceTests.Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                First(udp, engine, upstream);
                int dialled = tcp.Connections;
                udp.Origin.Asleep = true;
                H2Call[] calls = [engine.Send(upstream, "GET", "/0"), engine.Send(upstream, "POST", "/1", "content"u8.ToArray()), engine.Send(upstream, "GET", "/2")];
                UpstreamRaceTests.Until(() => tcp.Connections > dialled, "TCP's side");
                H2Call later = engine.Send(upstream, "GET", "/3");
                Pause.AtLeast(50);
                udp.Origin.Asleep = false;
                foreach (H2Call call in calls.Append(later))
                {
                    call.Wait();
                    Assert.Equal((0, 200, 30), (call.Error, call.Status, call.Version));
                }

                Assert.Equal(["1 GET /first", "early 2 GET /0", "early 2 GET /2", "early 2 GET /3", "2 POST /1"], udp.Requests());
            }, o => Early(o) with { ConnectTimeoutMs = 9_000 }, udp: udp.Origin);
            release.Set();
        }
    }

    /// <summary>
    /// The library's own server, on either backend: a connection that idled away is followed by one that resumes its session, and the
    /// requests that waited for it reach the handler marked HTTPASM_REQUEST_EARLY_DATA, a POST beside them unmarked. (Posted as one batch: a
    /// handshake on this host may be done before a test's thread has posted three.)
    /// </summary>
    [Fact]
    [Requirement("RFC8470-3-p14")]
    public void ReachesTheLibrarysOwnServerEarly()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, maxEarlyData: uint.MaxValue);
        var seen = new ConcurrentDictionary<string, bool>();
        using var server = new TestServer(x =>
        {
            seen[x.Target] = (x.Flags & 0x0100) != 0;
            H3ClientTests.Echo(x);
        }, workers: 1, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(server.Port, o => Early(o) with { KeepaliveMs = 60 });
        try
        {
            using var engine = new H2Engine();
            for (int round = 0; round < 3; round++)
            {
                H2Call[] calls;
                using (engine.Gather())
                {
                    calls = [engine.Send(upstream, "GET", $"/{round}/get"), engine.Send(upstream, "POST", $"/{round}/post", "content"u8.ToArray()),
                        engine.Send(upstream, "HEAD", $"/{round}/head")];
                }

                foreach (H2Call call in calls)
                {
                    call.Wait();
                    Assert.Equal((0, 200), (call.Error, call.Status));
                }

                Pause.AtLeast(300);                                 // (idle past its keep-alive: it closed)
            }

            Assert.Equal(["/0/get no", "/0/head no", "/0/post no", "/1/get yes", "/1/head yes", "/1/post no", "/2/get yes", "/2/head yes", "/2/post no"],
                seen.OrderBy(s => s.Key, StringComparer.Ordinal).Select(s => $"{s.Key} {(s.Value ? "yes" : "no")}"));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
