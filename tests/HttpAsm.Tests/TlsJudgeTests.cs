using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A program that judges its clients' certificates itself (the server's tls_judge, httpasm_tls_answer), and what it keeps with a connection (httpasm_exchange_connection_state, connection_end): whom it is asked about and when, that nobody who was
/// refused or is not judged yet gets anything of HTTP's or a session ticket, that the worker serves the others meanwhile, and that every state comes back once, whatever became of the client.
/// </summary>
/// <remarks>Over TLS 1.2 the question comes inside the handshake, so a refused client never has a connection; over TLS 1.3 the client is done by then, and reads the alert behind its handshake.</remarks>
public sealed class TlsJudgeTests
{
    /// <summary>The versions of TLS, as httpasm_tls13_version says them.</summary>
    private const int Tls13 = 0x0304, Tls12 = 0x0303;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>TLS alerts: what a refused client may get, and what the engine says by itself.</summary>
    private const uint HandshakeFailure = 40, Revoked = 44, UnknownCa = 48, InternalError = 80, CertificateRequired = 116;

    /// <summary>The certificate that most clients show, and another one.</summary>
    private const string Good = "p384", Bad = "p521";

    /// <summary>Either version of TLS, each with HTTP/1.1 and with HTTP/2.</summary>
    public static TheoryData<int, bool> Ways => new() { { Tls13, false }, { Tls13, true }, { Tls12, false }, { Tls12, true } };

    /// <summary>
    /// The judge is asked once about a connection, on its worker, before the first of its requests is served, with the certificate that the client showed, the name that it asked for and the configuration that serves it. Over TLS 1.2 the
    /// handshake is not over then.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void IsAskedOnceBeforeAnythingIsServed(int version, bool h2)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge();
        var served = new ConcurrentQueue<(int Thread, int Asked, int Certificates)>();
        using var server = new TestServer(x =>
        {
            served.Enqueue((Environment.CurrentManagedThreadId, judge.Questions.Count, Certificates(x)));
            x.Respond(200, x.Target);
        }, workers: 1, tls: config, edit: judge.Install);
        using var client = new Visitor(server.Port, h2);
        Assert.True(client.Wire.Handshake(), $"alert {client.Wire.Alert}");
        foreach (string path in new[] { "/1", "/2", "/3" })
        {
            client.Ask(path);
            Assert.True(client.Answered());
        }

        Assert.Equal(["200 /1", "200 /2", "200 /3"], client.Answers());
        TlsJudge.Question asked = Assert.Single(judge.Questions);
        Assert.Equal((version, "localhost", config.Pointer, version == Tls12 ? 1 : 2), (asked.Version, asked.Name, asked.Config, asked.Progress));
        Assert.Equal(TlsClientTests.Credential(Good).Certificate, Assert.Single(asked.Chain));
        Assert.Equal(3, served.Count);
        Assert.All(served, s => Assert.Equal((asked.Thread, 1, 1), s));
        Assert.Empty(judge.Ended);
    }

    /// <summary>
    /// Whoever is refused gets the program's alert and nothing else, at once or later: over TLS 1.2 its handshake fails, over TLS 1.3 it reads the alert behind it, and a request that it sent meanwhile is never served. A number that is no alert
    /// refuses it all the same. What was kept with the connection comes back, and the worker serves the next client.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    /// <param name="later">Whether the answer comes from another thread.</param>
    /// <param name="said">What the program says.</param>
    /// <param name="alert">What the client gets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(Tls13, false, false, (int)UnknownCa, UnknownCa)]
    [InlineData(Tls13, true, false, 1, 1u)]
    [InlineData(Tls13, false, true, (int)Revoked, Revoked)]
    [InlineData(Tls13, true, true, 255, 255u)]
    [InlineData(Tls12, false, false, (int)Revoked, Revoked)]
    [InlineData(Tls12, true, false, 255, 255u)]
    [InlineData(Tls12, false, true, (int)UnknownCa, UnknownCa)]
    [InlineData(Tls12, true, true, 1, 1u)]
    [InlineData(Tls13, false, false, 256, InternalError)]
    [InlineData(Tls12, false, false, int.MaxValue, InternalError)]
    public async Task WhoIsRefusedGetsTheAlertAndNothingElse(int version, bool h2, bool later, int said, uint alert)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => later ? Native.TlsLater : said };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        using var client = new Visitor(server.Port, h2);
        Task<int> answer = later ? OnAThread(() => judge.Next().Answer((uint)said, state: 7)) : Task.FromResult(0);

        Assert.Equal(version == Tls13, client.Wire.Handshake());
        if (version == Tls13)
        {
            client.Ask("/never");
        }

        Assert.True(client.Wire.PumpToEnd(), "still open");
        Assert.Equal(0, await answer);
        Assert.Equal(((uint?)alert, true, false), (client.Wire.Alert, client.Wire.AlertFromPeer, client.Wire.Reset));
        Assert.Empty(client.Wire.Plain);
        Assert.Empty(served);
        client.Dispose();
        nint[] kept = later ? [7] : [];
        Assert.Equal(kept, judge.EndedStates(kept.Length));

        judge.Verdict = _ => 0;
        using var next = new Visitor(server.Port, h2);
        next.Visit("/next");
        Assert.Equal(["/next"], served);
    }

    /// <summary>
    /// Nobody is asked about a client that shows no certificate: where one is only asked for, it is served; where one has to be shown, the engine refuses it. Nor where the configuration asks nobody for one, whatever the client has.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void NobodyIsAskedAboutWhoShowsNone(int version, bool h2)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig asks = Config(version, TlsEngine.ClientAuthRequest), requires = Config(version, TlsEngine.ClientAuthRequire), asksNobody = Config(version, 0);
        using var judge = new TlsJudge { Verdict = _ => (int)UnknownCa };
        var served = new ConcurrentQueue<string>();
        using (TestServer server = Server(asks, judge, served))
        using (var client = new Visitor(server.Port, h2, credential: null))
        {
            client.Visit("/asked-for");
        }

        using (TestServer server = Server(asksNobody, judge, served))
        using (var client = new Visitor(server.Port, h2))
        {
            client.Visit("/not-asked-for");
        }

        using (TestServer server = Server(requires, judge, served))
        using (var client = new Visitor(server.Port, h2, credential: null))
        {
            Assert.Equal(version == Tls13, client.Wire.Handshake());
            Assert.True(client.Wire.PumpToEnd());
            Assert.Equal((uint?)(version == Tls13 ? CertificateRequired : HandshakeFailure), client.Wire.Alert);
        }

        Assert.Equal(["/asked-for", "/not-asked-for"], served);
        Assert.Empty(judge.Questions);
        Assert.Empty(judge.Ended);
    }

    /// <summary>
    /// While a client is judged its worker serves the others. It hears nothing itself, HTTP/2's SETTINGS neither; what it sent meanwhile is answered behind the program's word, in order.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void TheWorkerServesOthersWhileOneWaits(int version, bool h2)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequest);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        using var waiting = new Visitor(server.Port, h2);
        Assert.True(waiting.Wire.Pump(_ => !judge.Questions.IsEmpty));
        if (version == Tls13)
        {
            waiting.Ask("/a");
            waiting.Ask("/b");
        }

        Assert.False(waiting.Wire.Pump(w => w.Plain.Count > 0 || (version == Tls12 && w.ConnectedFlags is not null), 200));
        using (var other = new Visitor(server.Port, h2, credential: null))
        {
            other.Visit("/c", "/d");
        }

        Assert.Equal(["/c", "/d"], served);
        Assert.False(waiting.Wire.Pump(w => w.Plain.Count > 0 || w.Alert is not null || w.Ended, 50));

        Assert.Equal(0, judge.Next().Answer());
        if (version == Tls12)
        {
            Assert.True(waiting.Wire.Handshake());
            waiting.Ask("/a");
            waiting.Ask("/b");
        }

        Assert.True(waiting.Answered());
        Assert.Equal(["200 /a", "200 /b"], waiting.Answers());
        Assert.Equal(["/a", "/b", "/c", "/d"], served.Order());
        Assert.Single(judge.Questions);
    }

    /// <summary>
    /// The client's last flight may come in pieces, some of them while it is judged already (over TLS 1.2 the messages behind its certificate): nothing of it is lost, and nothing of it is read before the program's word.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="piece">The octets of each piece, which come a millisecond apart.</param>
    [Theory]
    [InlineData(Tls13, 7)]
    [InlineData(Tls13, 100)]
    [InlineData(Tls12, 7)]
    [InlineData(Tls12, 100)]
    public async Task WhatComesInPiecesIsReadBehindTheAnswer(int version, int piece)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        using var client = new Visitor(server.Port);
        client.Wire.Segment = piece;
        client.Wire.SegmentPauseMs = 1;
        Task<int> answer = OnAThread(() =>
        {
            TlsJudge.Question question = judge.Next();
            Thread.Sleep(50);
            return question.Answer();
        });
        client.Visit("/in-pieces");
        Assert.Equal(0, await answer);
        Assert.Equal(["/in-pieces"], served);
        Assert.Equal(TlsClientTests.Credential(Good).Certificate, Assert.Single(Assert.Single(judge.Questions).Chain));
    }

    /// <summary>A client that has said all it wants to say, and closed its side, while it is judged, gets its answer behind the program's word; then the connection ends.</summary>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhoHasClosedItsSideIsAnsweredStill(bool h2)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(Tls13, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        using var client = new Visitor(server.Port, h2);
        Assert.True(client.Wire.Handshake());
        client.Ask("/last");
        client.Wire.ShutdownSend();
        TlsJudge.Question question = judge.Next();
        Assert.False(client.Wire.Pump(w => w.Plain.Count > 0 || w.Ended, 100));

        Assert.Equal(0, question.Answer(state: 3));
        Assert.True(client.Wire.PumpToEnd());
        Assert.Equal(["200 /last"], client.Answers());
        Assert.Equal([3], judge.EndedStates(1));
    }

    /// <summary>
    /// A client may go while it is judged. Its certificate can be read until the program's word all the same, the word is taken, whichever it is, and what it gives to keep comes back at once, on the worker.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="resets">Whether the client resets its connection, or closes it.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(Tls13, false)]
    [InlineData(Tls13, true)]
    [InlineData(Tls12, false)]
    [InlineData(Tls12, true)]
    public void WhoGoesMeanwhileCostsNothing(int version, bool resets)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        const int Clients = 20;
        for (int i = 0; i < Clients; i++)
        {
            using (var client = new Visitor(server.Port))
            {
                Assert.True(client.Wire.Pump(_ => judge.Questions.Count == i + 1));
                if (resets)
                {
                    client.Wire.Abort();
                }
            }

            TlsJudge.Question question = judge.Next();
            Thread.Sleep(i % 4);                                        // (the worker has seen it go, or not yet)
            Assert.Equal(TlsClientTests.Credential(Good).Certificate, Assert.Single(question.ReadAgain()));
            Assert.Equal(0, question.Answer(i % 2 == 0 ? 0 : UnknownCa, state: 100 + i));
        }

        Assert.Equal(Enumerable.Range(100, Clients).Select(i => (nint)i), judge.EndedStates(Clients));
        Assert.All(judge.Ended, e => Assert.Equal(judge.Questions.First().Thread, e.Thread));
        judge.Verdict = _ => 0;
        using var last = new Visitor(server.Port);
        last.Visit("/still-there");
        Assert.Equal(["/still-there"], served);
    }

    /// <summary>
    /// The program's time counts against the window that a handshake has: behind it the connection closes, without a word over TLS, and the answer is taken all the same.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [InlineData(Tls13)]
    [InlineData(Tls12)]
    public void TheHandshakesWindowCountsTheWait(int version)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served, idleMs: 600);
        var clock = Stopwatch.StartNew();
        using var client = new Visitor(server.Port);
        Assert.True(client.Wire.Pump(_ => !judge.Questions.IsEmpty));
        if (version == Tls13)
        {
            client.Ask("/never");
        }

        Assert.True(client.Wire.PumpToEnd(20_000), "still open");
        Assert.True(clock.ElapsedMilliseconds >= 500, $"closed after {clock.ElapsedMilliseconds} ms");
        Assert.Equal((null, false), (client.Wire.Alert, client.Wire.PeerClosed));
        Assert.Empty(client.Wire.Plain);
        Assert.Empty(judge.Ended);
        Assert.Equal(0, judge.Next().Answer(state: 9));
        Assert.Equal([9], judge.EndedStates(1));
        Assert.Empty(served);
    }

    /// <summary>Whoever is let in has a whole window for what it says next: the program's time was not its own.</summary>
    /// <remarks>Two waits that are together longer than a window, each shorter. On a machine so busy that one of them grew past it, the attempt says nothing, and another one is made.</remarks>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [InlineData(Tls13)]
    [InlineData(Tls12)]
    public void WhoIsLetInHasAWholeWindow(int version)
    {
        Platform.RequireLinuxX64();
        const int Window = 2500, Wait = 1600;
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served, idleMs: Window);
        for (int attempt = 1; ; attempt++)
        {
            var clock = Stopwatch.StartNew();
            using var client = new Visitor(server.Port);
            Assert.True(client.Wire.Pump(_ => judge.Questions.Count == attempt));
            TlsJudge.Question question = judge.Next();
            Thread.Sleep(Wait);
            long judged = clock.ElapsedMilliseconds;
            Assert.Equal(0, question.Answer());
            clock.Restart();
            bool connected = client.Wire.Handshake();
            Thread.Sleep(Wait);
            long waited = clock.ElapsedMilliseconds;
            if (attempt < 6 && (judged > Window - 200 || waited > Window - 200))
            {
                continue;
            }

            Assert.True(connected, $"no connection: judged after {judged} ms");
            client.Ask("/in-time");
            Assert.True(client.Answered(), $"no answer: judged after {judged} ms, asked {waited} ms behind it");
            return;
        }
    }

    /// <summary>
    /// Over TLS 1.2 a client is judged before its last flight is over. Where it holds the end of that back, its ChangeCipherSpec and its Finished, it has a whole window for them behind the program's word, as for anything that it says next; and who never sends them is closed then, without a word.
    /// </summary>
    /// <param name="finishes">Whether it sends them: as long behind the program's word as the program needed for that, which is together more than a window.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WhoIsLetInHasAWholeWindowForItsFinished(bool finishes)
    {
        Platform.RequireLinuxX64();
        const int Window = 1_500, Wait = 900;
        using HttpsConfig config = Config(Tls12, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served, idleMs: Window);
        for (int attempt = 1; ; attempt++)
        {
            var clock = Stopwatch.StartNew();
            using var client = new Visitor(server.Port);
            client.Wire.Flush();
            client.Wire.AutoFlush = false;
            Assert.True(client.Wire.Pump(static wire => wire.Tls.Queued > 0), "the server's flight did not come");
            byte[] flight = client.Wire.Tls.TakeOutput();
            int held = 0;
            while (flight[held] != 20)                                      // (ChangeCipherSpec's record; each has its length behind its type and its version)
            {
                held += 5 + ((flight[held + 3] << 8) | flight[held + 4]);
            }

            client.Wire.SendRaw(flight.AsSpan(0, held));
            Assert.True(SpinWait.SpinUntil(() => judge.Questions.Count == attempt, 20_000), "nobody was judged");
            TlsJudge.Question question = judge.Next();
            Pause.AtLeast(Wait);
            long judged = clock.ElapsedMilliseconds;
            Assert.Equal(0, question.Answer());
            clock.Restart();
            client.Wire.AutoFlush = true;
            if (finishes)
            {
                Pause.AtLeast(Wait);
                client.Wire.SendRaw(flight.AsSpan(held));
                bool connected = client.Wire.Handshake();
                long waited = clock.ElapsedMilliseconds;
                if (attempt < 6 && (judged > Window - 200 || waited > Window - 200))
                {
                    continue;                                               // (this machine needed so long for one of them)
                }

                Assert.True(connected, $"no connection: judged after {judged} ms, and the Finished {waited} ms behind it");
                client.Visit("/in-time");
                return;
            }

            Assert.True(client.Wire.PumpToEnd(20_000), "still open");
            long took = clock.ElapsedMilliseconds;
            Assert.Null(client.Wire.Alert);
            Assert.True(took >= Window - 5, $"{took} ms, and it had {Window}");     // (two clocks, one of them exact to 4 ms)
            if (took <= Window + 250)
            {
                return;
            }

            Assert.True(attempt < 6, $"{took} ms at the last, and it had {Window}");
        }
    }

    /// <summary>
    /// A stop closes a client that is being judged at once, as it closes every handshake. For the program's word it waits as for a deferred exchange's answer, up to its grace of five seconds. A word that comes later is taken when the server serves
    /// again, or as it is destroyed, and what it gives to keep comes back then.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="when">When the program answers, and what becomes of the server then.</param>
    /// <returns>The test.</returns>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(Tls13, "while it stops, destroyed")]
    [InlineData(Tls12, "while it stops, started")]
    [InlineData(Tls13, "behind it, destroyed")]
    [InlineData(Tls12, "behind it, started")]
    [InlineData(Tls13, "started already")]
    public async Task AStopClosesWhoIsJudged(int version, string when)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        bool while_ = when.StartsWith("while", StringComparison.Ordinal), started = when.Contains("started", StringComparison.Ordinal);
        int destroyer;
        using (TestServer server = Server(config, judge, served))
        {
            using var client = new Visitor(server.Port);
            Assert.True(client.Wire.Pump(_ => !judge.Questions.IsEmpty));
            TlsJudge.Question question = judge.Next();
            var clock = Stopwatch.StartNew();
            Task stop = server.StopInBackground(TestContext.Current.CancellationToken);
            Assert.True(client.Wire.PumpToEnd(4000), "the client was not closed with the stop");
            Assert.Null(client.Wire.Alert);
            Assert.False(stop.IsCompleted);
            if (while_)
            {
                Assert.Equal(0, question.Answer(state: 5));
            }

            await stop;
            Assert.True(while_ ? clock.ElapsedMilliseconds < 4500 : clock.ElapsedMilliseconds >= 4500, $"the stop took {clock.ElapsedMilliseconds} ms");
            Assert.Equal(while_ ? 1 : 0, judge.Ended.Count);
            if (when.StartsWith("behind", StringComparison.Ordinal))
            {
                Assert.Equal(0, question.Answer(state: 5));
                Assert.Empty(judge.Ended);
            }

            if (started)
            {
                Assert.Equal(0, server.Start());
                if (when == "started already")
                {
                    Assert.Equal(0, question.Answer(state: 5));
                }

                Assert.Equal([5], judge.EndedStates(1));
                judge.Verdict = _ => 0;
                using var next = new Visitor(server.Port);
                next.Visit("/next");
            }

            destroyer = Environment.CurrentManagedThreadId;
        }

        (nint state, int thread) = Assert.Single(judge.Ended);
        Assert.Equal(5, state);
        // (Elsewhere it had come before the server was destroyed, as was seen above, on a worker's thread that is gone by now: .NET gives such a thread's number to another one, which may be this one's.)
        Assert.True(when != "behind it, destroyed" || thread == destroyer, "what an answer behind the stop gave to keep came back on another thread than the one that destroyed the server");
    }

    /// <summary>
    /// What the answer gives to keep is there for every request of the connection, over HTTP/2 for every stream, and stays: a request that would keep something else gets it as well. It comes back once the client is gone, once. The answer is
    /// given inside the callback here, which a program may do to say more than yes or no at once.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void EveryRequestFindsWhatTheAnswerKept(int version, bool h2)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = q => q.Answer(state: 1234) == 0 ? Native.TlsLater : (int)InternalError };
        var found = new ConcurrentQueue<(nint, nint)>();
        using var server = new TestServer(x =>
        {
            found.Enqueue((Native.ExchangeConnectionState(x.Pointer, 0), Native.ExchangeConnectionState(x.Pointer, 99)));
            x.Respond(200, x.Target);
        }, workers: 1, tls: config, edit: judge.Install);
        using (var client = new Visitor(server.Port, h2))
        {
            client.Visit("/1", "/2", "/3");
            Assert.Empty(judge.Ended);
        }

        Assert.Equal([(1234, 1234), (1234, 1234), (1234, 1234)], found);
        Assert.Equal([1234], judge.EndedStates(1));
        Assert.Single(judge.Ended);
    }

    /// <summary>A refusal may be said inside the callback as well, with something to keep: it comes back with the refused client's connection.</summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(Tls13)]
    [InlineData(Tls12)]
    public void ARefusalInsideTheCallbackGivesBackWhatItKept(int version)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = q => q.Answer(UnknownCa, state: 77) == 0 ? Native.TlsLater : 0 };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        using (var client = new Visitor(server.Port))
        {
            Assert.True(client.Wire.PumpToEnd());
            Assert.Equal((uint?)UnknownCa, client.Wire.Alert);
        }

        Assert.Equal([77], judge.EndedStates(1));
        Assert.Empty(served);
    }

    /// <summary>
    /// Without an answer that gives something, and without TLS at all, a request may keep something with its connection: the first one does, for all that come behind it.
    /// </summary>
    [Fact]
    public void ARequestMayKeepSomethingToo()
    {
        Platform.RequireLinuxX64();
        using var keeper = new TlsJudge();
        var found = new ConcurrentQueue<(nint, nint, nint)>();
        int asked = 0;
        using var server = new TestServer(x =>
        {
            nint mine = 10 * Interlocked.Increment(ref asked);
            found.Enqueue((Native.ExchangeConnectionState(x.Pointer, 0), Native.ExchangeConnectionState(x.Pointer, mine), Native.ExchangeConnectionState(x.Pointer, mine + 1)));
            x.Respond(200, x.Target);
        }, workers: 1, edit: keeper.InstallEnd);
        for (int i = 0; i < 2; i++)
        {
            using var client = new RawConnection(server.Port);
            for (int j = 0; j < 2; j++)
            {
                client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(200, client.ReadResponse().Status);
            }
        }

        Assert.Equal([(0, 10, 10), (10, 10, 10), (0, 30, 30), (30, 30, 30)], found);
        Assert.Equal([10, 30], keeper.EndedStates(2));
    }

    /// <summary>Of requests that would each keep their own at the same moment, streams of one connection on threads of their own, one wins, and all of them hear which.</summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void OfManyAtOnceOneKeepsItsOwn()
    {
        Platform.RequireLinuxX64();
        const int Streams = 8, Rounds = 40;
        using var keeper = new TlsJudge();
        var held = new BlockingCollection<Exchange>();
        using var server = new TestServer(x =>
        {
            x.Defer();
            held.Add(x);
        }, workers: 1, edit: keeper.InstallEnd);
        var winners = new List<nint>();
        for (int round = 0; round < Rounds; round++)
        {
            using var client = new H2Connection(server.Port);
            for (int i = 0; i < Streams; i++)
            {
                client.SendRequest((2 * i) + 1, path: $"/{i}");
            }

            Exchange[] exchanges = [.. Enumerable.Range(0, Streams).Select(i => held.TakeSoon($"round {round}: request {i}"))];
            using var together = new Barrier(Streams);
            nint[] got = new nint[Streams];
            Thread[] threads = [.. exchanges.Select((x, i) => new Thread(() =>
            {
                together.SignalAndWait();
                got[i] = Native.ExchangeConnectionState(x.Pointer, (1000 * (round + 1)) + i);
            }))];
            Array.ForEach(threads, t => t.Start());
            Array.ForEach(threads, t => t.Join());
            Assert.InRange(Assert.Single(got.Distinct()), 1000 * (round + 1), (1000 * (round + 1)) + Streams - 1);
            winners.Add(got[0]);
            Array.ForEach(exchanges, x => x.Respond(200, "ok"));
        }

        Assert.Equal(winners, keeper.EndedStates(Rounds));
    }

    /// <summary>A program that has no use for the connection's end need not be told of it: what it kept is its own to look after.</summary>
    [Fact]
    public void NobodyNeedHearThatAConnectionEnded()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(Tls13, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = q => q.Answer(state: 1) == 0 ? Native.TlsLater : 0 };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served, edit: (ref ServerOptions o) => o.ConnectionEnd = 0);
        for (int i = 0; i < 3; i++)
        {
            using var client = new Visitor(server.Port);
            client.Visit($"/{i}");
        }

        Assert.Equal(3, served.Count);
        Assert.Empty(judge.Ended);
    }

    /// <summary>
    /// An answer that this library cannot read is refused, and the question is open still: the client waits, and the next answer counts.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(Tls13)]
    [InlineData(Tls12)]
    public void AnAnswerThatNobodyCanReadIsNone(int version)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        using var client = new Visitor(server.Port);
        Assert.True(client.Wire.Pump(_ => !judge.Questions.IsEmpty));
        if (version == Tls13)
        {
            client.Ask("/a");
        }

        TlsJudge.Question question = judge.Next();
        Assert.Equal(Einval, question.Answer(256));
        Assert.Equal(Einval, question.Answer(uint.MaxValue));
        Assert.Equal(Einval, question.Answer(0, 4));
        Assert.Equal(Einval, question.Answer(UnknownCa, 0x8000_0000));
        Assert.False(client.Wire.Pump(w => w.Plain.Count > 0 || w.Alert is not null || w.Ended, 100));

        Assert.Equal(0, question.Answer(state: 6));
        if (version == Tls12)
        {
            Assert.True(client.Wire.Handshake());
            client.Ask("/a");
        }

        Assert.True(client.Answered());
        client.Dispose();
        Assert.Equal([6], judge.EndedStates(1));
    }

    /// <summary>
    /// With HTTPASM_TLS_FORGET a TLS 1.3 connection knows its client's certificates no more; without it, and over TLS 1.2 in any case, a request may read them.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="flags">The answer's flags.</param>
    /// <param name="certificates">How many a request finds; -1: nobody is known to have shown any.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(Tls13, 0u, 1)]
    [InlineData(Tls13, Native.TlsForget, -1)]
    [InlineData(Tls12, 0u, 1)]
    [InlineData(Tls12, Native.TlsForget, 1)]
    public void TheCertificatesMayBeForgotten(int version, uint flags, int certificates)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = q => q.Answer(flags: flags) == 0 ? Native.TlsLater : (int)InternalError };
        var found = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            found.Enqueue(Certificates(x));
            x.Respond(200, x.Target);
        }, workers: 1, tls: config, edit: judge.Install);
        using var client = new Visitor(server.Port);
        client.Visit("/1", "/2");
        Thread.Sleep(20);                                               // (it rests meanwhile: what it holds of its handshake it gives back then)
        client.Visit("/3");
        Assert.Equal([certificates, certificates, certificates], found);
    }

    /// <summary>
    /// A client that was judged gets a session ticket by the answer's HTTPASM_TLS_TICKETS alone, and behind the answer: whoever comes back with one shows no certificate, and nobody is asked. Without the flag it gets none, and is judged
    /// again the next time. One that shows no certificate gets its tickets as ever.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="how">How the program says yes.</param>
    [Theory]
    [InlineData(Tls13, "at once")]
    [InlineData(Tls13, "later")]
    [InlineData(Tls13, "later, with tickets")]
    [InlineData(Tls13, "inside, with tickets")]
    [InlineData(Tls12, "at once")]
    [InlineData(Tls12, "later")]
    [InlineData(Tls12, "later, with tickets")]
    [InlineData(Tls12, "inside, with tickets")]
    public void TicketsComeByTheAnswerAlone(int version, string how)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequest, configure: world.ServerSettings());
        bool tickets = how.EndsWith("with tickets", StringComparison.Ordinal);
        uint flags = tickets ? Native.TlsTicketsToo : 0;
        using var judge = new TlsJudge
        {
            Verdict = q => how switch
            {
                "at once" => 0,
                "inside, with tickets" => q.Answer(flags: flags) == 0 ? Native.TlsLater : (int)InternalError,
                _ => Native.TlsLater,
            },
        };
        var behind = new ConcurrentQueue<(int Resumed, string Leaf)>();
        using var server = new TestServer(x =>
        {
            behind.Enqueue(Resumed(x));
            x.Respond(200, x.Target);
        }, workers: 1, tls: config, edit: judge.Install);

        byte[]? session;
        using (var first = new Visitor(server.Port, world: world))
        {
            if (how.StartsWith("later", StringComparison.Ordinal))
            {
                Assert.True(first.Wire.Pump(_ => !judge.Questions.IsEmpty));
                Assert.False(first.Wire.Pump(w => w.Events.Any(e => e.Event.Kind == TlsEngine.EventTicket), 200));
                Assert.Equal(0, judge.Next().Answer(flags: flags));
            }

            first.Visit("/first");
            session = first.Wire.Sessions.FirstOrDefault();
            Assert.Equal((tickets, version) switch { (false, _) => 0, (true, Tls13) => 2, _ => 1 }, first.Wire.Sessions.Count);
            Assert.Equal(tickets && version == Tls13, first.Wire.Events.Any(e => e.Event.Kind == TlsEngine.EventTicket));
        }

        Assert.Equal((0, ""), Assert.Single(behind));
        if (session is not null)
        {
            // The ticket: resumed, unasked; the certificate behind it is known by its hash; and the next tickets come by themselves.
            using var second = new Visitor(server.Port, world: world, session: session);
            second.Visit("/second");
            Assert.Equal(TlsEngine.EventResumed, second.Wire.ConnectedFlags & TlsEngine.EventResumed);
            Assert.NotEmpty(second.Wire.Sessions);
            Assert.Single(judge.Questions);
            Assert.Equal((2, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(TlsClientTests.Credential(Good).Certificate))), behind.Last());
        }

        using (var none = new Visitor(server.Port, credential: null, world: world))
        {
            none.Visit("/none");
            Assert.NotEmpty(none.Wire.Sessions);
            Assert.Single(judge.Questions);
        }
    }

    /// <summary>
    /// Where the server has nobody to ask, a client that shows a certificate gets its tickets as one that shows none does, with the handshake, and goes on with them the next time: nobody's word is waited for that never comes.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="credential">The kind of the client's certificate, or null: it shows none.</param>
    [Theory]
    [InlineData(Tls13, Good)]
    [InlineData(Tls13, null)]
    [InlineData(Tls12, Good)]
    [InlineData(Tls12, null)]
    public void WithoutAJudgeTicketsComeWithTheHandshake(int version, string? credential)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequest, configure: world.ServerSettings());
        using var server = new TestServer(static x => x.Respond(200, x.Target), workers: 1, tls: config);
        byte[] session;
        using (var first = new Visitor(server.Port, credential: credential, world: world))
        {
            first.Visit("/first");
            Assert.Equal(version == Tls13 ? 2 : 1, first.Wire.Sessions.Count);
            session = first.Wire.Sessions[0];
        }

        using var second = new Visitor(server.Port, credential: credential, world: world, session: session);
        second.Visit("/second");
        Assert.Equal(TlsEngine.EventResumed, second.Wire.ConnectedFlags & TlsEngine.EventResumed);
    }

    /// <summary>
    /// A random source that fails as a judged client's tickets are made ends its connection with internal_error, for nothing may be sealed with what it gave: nobody is served, and what the program kept comes back. The next client, whose source works, is served.
    /// </summary>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    /// <param name="asks">Whether it has asked for something by then: one that waits in silence is closed as well, without a record of its own that would show the engine's failure.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void ARandomSourceThatFailsWithTheTicketsEndsTheConnection(bool h2, bool asks)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        var source = new RandomScript();
        GCHandle script = GCHandle.Alloc(source);
        try
        {
            using HttpsConfig config = Config(Tls13, TlsEngine.ClientAuthRequire, configure: world.ServerSettings() + Drawing(script));
            using var judge = new TlsJudge
            {
                Verdict = _ =>
                {
                    source.Broken = true;                               // (on the worker, whose source it is)
                    return Native.TlsLater;
                },
            };
            var served = new ConcurrentQueue<string>();
            using TestServer server = Server(config, judge, served);
            using (var client = new Visitor(server.Port, h2))
            {
                Assert.True(client.Wire.Handshake());
                if (asks)
                {
                    client.Ask("/never");
                }

                Assert.Equal(0, judge.Next().Answer(flags: Native.TlsTicketsToo, state: 9));
                Assert.True(client.Wire.PumpToEnd(), "still open");
                Assert.Equal(((uint?)InternalError, true), (client.Wire.Alert, client.Wire.AlertFromPeer));
                Assert.Empty(client.Wire.Plain);
            }

            Assert.Equal([9], judge.EndedStates(1));
            Assert.Empty(served);
            source.Broken = false;                                      // (nobody draws meanwhile)
            judge.Verdict = _ => 0;
            using var next = new Visitor(server.Port, h2);
            next.Visit("/next");
        }
        finally
        {
            script.Free();
        }
    }

    /// <summary>
    /// A client that offers no protocol speaks HTTP/1.1, and where that is not spoken its connection closes: behind the program's word, at once or later, with a close_notify and nothing before it.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="later">Whether the answer comes from another thread.</param>
    [Theory]
    [InlineData(Tls13, false)]
    [InlineData(Tls13, true)]
    [InlineData(Tls12, false)]
    [InlineData(Tls12, true)]
    public void AProtocolThatNobodySpeaksIsFoundOutBehindTheAnswer(int version, bool later)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire, protocols: ["h2"]);
        using var judge = new TlsJudge { Verdict = _ => later ? Native.TlsLater : 0 };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        using var client = new HttpsWire(server.Port, null, credential: TlsClientTests.Credential(Good));
        Assert.True(client.Pump(_ => !judge.Questions.IsEmpty));
        if (later)
        {
            Assert.False(client.Pump(w => w.Ended || w.PeerClosed, 100));
            Assert.Equal(0, judge.Next().Answer());
        }

        Assert.True(client.PumpToEnd());
        Assert.NotNull(client.ConnectedFlags);
        Assert.Equal((null, true), (client.Alert, client.PeerClosed));
        Assert.Empty(client.Plain);
        Assert.Empty(served);
    }

    /// <summary>The judge hears which configuration serves the client: the one that its name led to.</summary>
    /// <param name="version">The version of TLS.</param>
    [Theory]
    [InlineData(Tls13)]
    [InlineData(Tls12)]
    public void HearsWhichConfigurationServes(int version)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig other = Config(version, TlsEngine.ClientAuthRequest);
        using var names = new SniScript { Decide = name => (0, name == "other.example" ? other.Pointer : 0) };
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequest, configure: ByName(names));
        using var judge = new TlsJudge();
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served);
        foreach (string? name in new[] { "other.example", "this.example", null })
        {
            using var client = new Visitor(server.Port, name: name);
            client.Visit($"/{name}");
        }

        Assert.Equal([("other.example", other.Pointer), ("this.example", config.Pointer), (null, config.Pointer)], judge.Questions.Select(q => (q.Name, q.Config)));
        Assert.Equal(3, served.Count);
    }

    /// <summary>
    /// A server is not made with a judge that nobody would ask, for nobody shows a certificate without TLS. With TLS over TCP it is, and with QUIC, beside it or alone, whether or not the configurations ask for one: a name may lead to one that does.
    /// A QUIC configuration that has no TLS configuration is refused for that, judge or not.
    /// </summary>
    [Fact]
    public unsafe void CreateRefusesAJudgeThatNobodyAsks()
    {
        Platform.RequireLinuxX64();
        using var judge = new TlsJudge();
        using HttpsConfig tls = Config(Tls13, TlsEngine.ClientAuthRequire);
        Assert.Equal(Einval, Create(0, 0));
        Assert.Equal(0, Create(tls.Pointer, 0));
        foreach (uint asks in new[] { 0u, TlsEngine.ClientAuthRequest, TlsEngine.ClientAuthRequire })
        {
            using var quic = new QuicServerConfig(tlsSettings: Also(asks));
            Assert.Equal((0, 0, 0), (quic.Answer, Create(tls.Pointer, (nint)quic.Config), Create(0, (nint)quic.Config)));
            quic.Config->TlsServer = null;
            Assert.Equal((Einval, Einval), (Create(tls.Pointer, (nint)quic.Config), Create(0, (nint)quic.Config)));
        }

        int Create(nint tls, nint quic)
        {
            var options = new ServerOptions { Handler = (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&NeverCalled, Address4 = 0x0100007F, Tls = tls, Quic = quic };
            judge.Install(ref options);
            int error = 0;
            nint server = Native.ServerCreate(&options, &error);
            Native.ServerDestroy(server);
            return server == 0 ? error : 0;
        }
    }

    /// <summary>
    /// Three workers, two dozen threads of clients, either version of TLS and of HTTP, certificates that are let in and others that are not, answers at once, inside the callback and from other threads at any time: everybody gets what is right for it,
    /// and what was kept comes back once each.
    /// </summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void ManyAreJudgedAtOnce()
    {
        Platform.RequireLinuxX64();
        const int Threads = 24, Each = 12;
        using HttpsConfig old = Config(Tls12, TlsEngine.ClientAuthRequest), config = Config(Tls13, TlsEngine.ClientAuthRequest, configure: OldBy(old));
        byte[] bad = TlsClientTests.Credential(Bad).Certificate;
        _ = TlsClientTests.Credential(Good);                            // (made before the threads begin)
        long given = 0;
        var kept = new ConcurrentQueue<nint>();
        var wrong = new ConcurrentQueue<string>();
        using var judge = new TlsJudge();
        judge.Verdict = q =>
        {
            uint alert = q.Chain[0].AsSpan().SequenceEqual(bad) ? UnknownCa : 0;
            nint state = (nint)Interlocked.Increment(ref given);
            int how = Random.Shared.Next(4);
            if (how == 0)
            {
                return (int)alert;
            }

            kept.Enqueue(state);
            uint flags = (uint)Random.Shared.Next(4);
            if (how == 1)
            {
                Check(q.Answer(alert, flags, state) == 0, "an answer inside the callback was refused");
            }
            else
            {
                ThreadPool.UnsafeQueueUserWorkItem(_ =>
                {
                    Thread.Sleep(Random.Shared.Next(3));
                    Check(q.Answer(alert, flags, state) == 0, "an answer from another thread was refused");
                }, null);
            }

            return Native.TlsLater;
        };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(config, judge, served, workers: 3);
        Thread[] threads = [.. Enumerable.Range(0, Threads).Select(t => new Thread(() =>
        {
            for (int i = 0; i < Each; i++)
            {
                try
                {
                    Judged(t, i);
                }
                catch (Exception e)
                {
                    wrong.Enqueue(e.ToString());
                }
            }
        }))];
        Array.ForEach(threads, t => t.Start());
        Array.ForEach(threads, t => t.Join());

        Assert.Empty(wrong);
        const int Shown = Threads * Each / 3 * 2;                       // (one of three shows no certificate)
        Assert.Equal(Shown, judge.Questions.Count);
        Assert.Equal([Tls12, Tls13], judge.Questions.Select(q => q.Version).Distinct().Order());
        Assert.Equal(Threads * Each * 2 / 3, served.Count);             // (and one of three a bad one)
        Assert.Equal(kept.Order(), judge.EndedStates(kept.Count));

        void Check(bool holds, string what)
        {
            if (!holds)
            {
                wrong.Enqueue(what);
            }
        }

        void Judged(int thread, int i)
        {
            string path = $"/{thread}/{i}";
            string? credential = (i % 3) switch { 0 => Good, 1 => Bad, _ => null };
            using var client = new Visitor(server.Port, h2: (thread + (i / 2)) % 2 == 0, credential, name: (thread + i) % 2 == 0 ? "localhost" : "old.example");
            if (credential != Bad)
            {
                client.Visit(path);
                return;
            }

            if (client.Wire.Handshake())
            {
                client.Ask(path);
            }

            Check(client.Wire.PumpToEnd() && client.Wire.Alert == UnknownCa && client.Wire.Plain.Count == 0, $"{path}: alert {client.Wire.Alert}, {client.Wire.Plain.Count} octets");
        }
    }

    /// <summary>
    /// An answer from another thread wakes the connection's worker, which sleeps by then, for nothing else happens on it: the client is served at once, and not when the worker looks at its clock the next time, up to a second later.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="h2">Whether the client speaks HTTP/2.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task AnAnswerWakesTheWorker(int version, bool h2)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config(version, TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        using TestServer server = Server(config, judge, new());
        const int clients = 12;
        int soon = 0;
        for (int i = 0; i < clients; i++)
        {
            using var client = new Visitor(server.Port, h2);
            Task<long> answered = OnAThread(() =>
            {
                TlsJudge.Question question = judge.Next();
                Thread.Sleep(20 + (75 * i));                            // (the worker's clock has gone round some way by then, and a different one each time)
                long now = Stopwatch.GetTimestamp();
                Assert.Equal(0, question.Answer());
                return now;
            });
            client.Visit("/soon");
            soon += Stopwatch.GetElapsedTime(await answered).TotalMilliseconds < 250 ? 1 : 0;
        }

        // (Not all of them: this machine may have other things to do for a while. Left to its clock, a worker would be in time for one client of four.)
        Assert.InRange(soon, clients * 3 / 4, clients);
    }

    /// <summary>A server's TLS configuration that speaks one version. (Our client offers TLS 1.2 beside 1.3 always, so which it gets is the server's to say.)</summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="flags">Whom it asks for a certificate: HTTPASM_TLS_CLIENT_AUTH_*, or 0.</param>
    /// <param name="protocols">The protocols that it speaks; null: HTTP/2 and HTTP/1.1.</param>
    /// <param name="configure">More of it, or null.</param>
    /// <returns>The configuration.</returns>
    private static HttpsConfig Config(int version, uint flags, IReadOnlyList<string>? protocols = null, ConfigSetter? configure = null) =>
        HttpsServerTests.Config(protocols: protocols, flags: flags | (version == Tls12 ? TlsEngine.Tls12Only : TlsEngine.Tls13Only), configure: configure);

    /// <summary>A server of one configuration and one judge, whose answers are the paths that it is asked for.</summary>
    /// <param name="config">The TLS configuration.</param>
    /// <param name="judge">The judge.</param>
    /// <param name="served">Gets each path as it is served.</param>
    /// <param name="workers">How many workers.</param>
    /// <param name="idleMs">The window of a connection, and of a handshake; 0: the default.</param>
    /// <param name="edit">More to change in the options, or null.</param>
    /// <returns>The server.</returns>
    private static TestServer Server(HttpsConfig config, TlsJudge judge, ConcurrentQueue<string> served, uint workers = 1, uint idleMs = 0, TestServer.OptionsEdit? edit = null) =>
        new(x =>
        {
            served.Enqueue(x.Target);
            x.Respond(200, x.Target);
        }, workers, idleMs, tls: config, edit: (ref ServerOptions o) =>
        {
            judge.Install(ref o);
            edit?.Invoke(ref o);
        });

    /// <summary>Runs something on a thread of its own, begun at once however busy the thread pool is.</summary>
    /// <typeparam name="T">What it returns.</typeparam>
    /// <param name="run">What to run.</param>
    /// <returns>Its task.</returns>
    private static Task<T> OnAThread<T>(Func<T> run) => Task.Factory.StartNew(run, TestContext.Current.CancellationToken, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    /// <summary>How many certificates a request finds that its client showed (httpasm_tls13_peer_certificates).</summary>
    /// <param name="x">The request.</param>
    /// <returns>The count, or -1.</returns>
    private static unsafe int Certificates(Exchange x) => Native.Tls13PeerCertificates((TlsConnection*)Native.ExchangeTls(x.Pointer), null, null);

    /// <summary>What a request's session goes on from (httpasm_tls13_resumed).</summary>
    /// <param name="x">The request.</param>
    /// <returns>The library's answer, and the hash of the certificate behind the ticket in hexadecimal: empty without one.</returns>
    private static unsafe (int Answer, string Leaf) Resumed(Exchange x)
    {
        byte* leaf = stackalloc byte[32];
        int answer = Native.Tls13Resumed((TlsConnection*)Native.ExchangeTls(x.Pointer), leaf);
        return (answer, answer == 2 ? Convert.ToHexString(new ReadOnlySpan<byte>(leaf, 32)) : "");
    }

    /// <summary>A TLS configuration's setter that leads names to other configurations. (Pointers are no use to an async test or a lambda with others.)</summary>
    /// <param name="names">Who decides.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter ByName(SniScript names) => c => names.Install(c);

    /// <summary>A TLS configuration's setter that leads "old.example" to another configuration, for any number of workers at once: <see cref="SniScript"/> writes down what it is asked, and is one worker's.</summary>
    /// <param name="old">The other configuration.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter OldBy(HttpsConfig old) => c =>
    {
        c->Sni = &OldName;
        c->SniContext = (void*)old.Pointer;
    };

    /// <summary>The callback of <see cref="OldBy"/> (httpasm_tls_sni_fn).</summary>
    /// <param name="context">The other configuration.</param>
    /// <param name="name">The client's name, or null.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="config">The configuration that serves it.</param>
    /// <returns>0: whichever name it is, it is served.</returns>
    [UnmanagedCallersOnly]
    private static unsafe int OldName(void* context, byte* name, nuint length, TlsServerConfig** config)
    {
        if (new ReadOnlySpan<byte>(name, (int)length).SequenceEqual("old.example"u8))
        {
            *config = (TlsServerConfig*)context;
        }

        return 0;
    }

    /// <summary>A TLS configuration's setter that has it draw from a script. One worker's: a script writes down what it is asked.</summary>
    /// <param name="script">The <see cref="RandomScript"/>'s handle, which outlives the server.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter Drawing(GCHandle script) => c =>
    {
        c->Random = &TlsServerHarness.Draw;
        c->RandomContext = (void*)GCHandle.ToIntPtr(script);
    };

    /// <summary>A TLS configuration's setter that adds flags.</summary>
    /// <param name="flags">The flags.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter Also(uint flags) => c => c->Flags |= flags;

    /// <summary>The handler of servers that are never started.</summary>
    /// <param name="context">Nothing.</param>
    /// <param name="exchange">Never.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void NeverCalled(nint context, nint exchange)
    {
    }

    /// <summary>A client with its certificate and its protocol: what it asks for, and what it is answered.</summary>
    private sealed class Visitor : IDisposable
    {
        /// <summary>Whether it speaks HTTP/2.</summary>
        private readonly bool h2;

        /// <summary>HTTP/2's field encoder: one for the connection.</summary>
        private readonly HpackTable encoder = new(4096);

        /// <summary>The paths that it asked for.</summary>
        private readonly List<string> asked = [];

        /// <summary>Whether it is gone: what it holds is native, and freed once.</summary>
        private bool gone;

        /// <summary>Connects; its ClientHello leaves with the first <see cref="HttpsWire.Pump"/>.</summary>
        /// <param name="port">The server's port.</param>
        /// <param name="h2">Whether it speaks HTTP/2, or HTTP/1.1.</param>
        /// <param name="credential">The kind of its certificate's key, or null: it shows none.</param>
        /// <param name="world">The tickets' world, for a client that keeps sessions; or null.</param>
        /// <param name="session">A session to go on with, or null.</param>
        /// <param name="name">The name that it asks for, or null.</param>
        public Visitor(int port, bool h2 = false, string? credential = Good, TlsTickets? world = null, byte[]? session = null, string? name = "localhost")
        {
            this.h2 = h2;
            Wire = new HttpsWire(port, [h2 ? "h2" : "http/1.1"], world, session, credential: credential is null ? null : TlsClientTests.Credential(credential), serverName: name);
        }

        /// <summary>Its connection.</summary>
        public HttpsWire Wire { get; }

        /// <summary>Asks for a path, whether or not the server is ready to hear it.</summary>
        /// <param name="path">The path.</param>
        public void Ask(string path)
        {
            byte[] octets = h2
                ? HttpsPlain.Get(encoder, (2 * asked.Count) + 1, path, preface: asked.Count == 0)
                : Encoding.Latin1.GetBytes($"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            asked.Add(path);
            Assert.Equal(octets.Length, Wire.Write(octets));
        }

        /// <summary>Its handshake if there was none yet, then each path asked for by itself; every answer has to be right.</summary>
        /// <param name="paths">The paths.</param>
        public void Visit(params string[] paths)
        {
            Assert.True(Wire.ConnectedFlags is not null || Wire.Handshake(), $"alert {Wire.Alert}, {(Wire.Ended ? "ended" : "open")}");
            foreach (string path in paths)
            {
                Ask(path);
                Assert.True(Answered(), $"no answer to {path}: alert {Wire.Alert}, {(Wire.Ended ? "ended" : "open")}");
            }

            Assert.Equal(asked.Select(path => $"200 {path}"), Answers());
        }

        /// <summary>The whole answers so far, each its status and its text, in the order of their requests.</summary>
        /// <returns>The answers.</returns>
        public string[] Answers()
        {
            if (!h2)
            {
                return [.. HttpsPlain.Responses(Wire.Plain).Select(r => $"{r.Status} {Encoding.Latin1.GetString(r.Body)}")];
            }

            List<HttpsPlain.Frame> frames = HttpsPlain.Frames(Wire.Plain);
            var answers = new List<string>();
            for (int i = 0; i < asked.Count; i++)
            {
                using var decoder = new HpackTable(4096);               // (each reads the connection's blocks from the first one on)
                if (HttpsPlain.Response2(frames, decoder, (2 * i) + 1) is { } answer)
                {
                    answers.Add($"{answer.Fields.First(f => f.Name == ":status").Value} {Encoding.Latin1.GetString(answer.Body)}");
                }
            }

            return [.. answers];
        }

        /// <summary>Waits for an answer to everything that it asked.</summary>
        /// <param name="timeoutMs">The most it waits.</param>
        /// <returns>Whether they came.</returns>
        public bool Answered(int timeoutMs = 20_000) => Wire.Pump(_ => Answers().Length == asked.Count, timeoutMs);

        /// <summary>Closes its connection. Harmless a second time: a test that waits for what comes behind the close calls it early.</summary>
        public void Dispose()
        {
            if (!gone)
            {
                gone = true;
                Wire.Dispose();
                encoder.Dispose();
            }
        }
    }
}

/// <summary>
/// What a connection holds for as long as it is open, by what the program said of its client's certificate, counted at the library's own calls (<see cref="OwnHeap"/>): the whole process's, so these run beside no other test.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class TlsJudgeMemoryTests
{
    /// <summary>
    /// A TLS 1.3 connection whose client's certificates are forgotten (HTTPASM_TLS_FORGET) rests with no more than one whose client was never asked for any: the memory of its handshake goes back to the worker. One that is to tell of them still
    /// keeps all of it, some 68 KiB with the usual limits, which is what a program saves that keeps what it needs of them itself.
    /// </summary>
    /// <param name="h2">Whether the clients speak HTTP/2.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhoForgetsHoldsNoMoreThanWhoNeverAsked(bool h2)
    {
        Platform.RequireLinuxX64();
        long forgets = Held(h2, TlsEngine.ClientAuthRequire, Native.TlsForget), keeps = Held(h2, TlsEngine.ClientAuthRequire, 0), neverAsked = Held(h2, 0, 0);
        Assert.True(keeps - forgets > 15 << 10, $"a resting connection holds {forgets} octets where it forgets and {keeps} where it does not");
        Assert.InRange(forgets - neverAsked, -1_024, 1_024);         // (the workers' own lists move by some hundred octets a connection from one run to the next)
    }

    /// <summary>
    /// A client that waits to be judged holds its handshake's memory, which has its certificates, as one does that was let in and has said nothing since. The buffer that its flight came in goes back to the worker meanwhile where
    /// nothing of it is left to read: over TLS 1.3, whose handshake is over by then. Over TLS 1.2 the client waits inside its handshake, and the last messages of that, which came with its certificate, lie there for as long.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <param name="unread">The octets of the buffer that has what is not read yet.</param>
    [Theory]
    [InlineData(TlsEngine.Tls13Only, 0)]
    [InlineData(TlsEngine.Tls12Only, 20 << 10)]
    public void WhoWaitsHoldsWhatIsNotReadYet(uint version, int unread)
    {
        Platform.RequireLinuxX64();
        long waits = HeldBehindTheHandshake(version, isLetIn: false), letIn = HeldBehindTheHandshake(version, isLetIn: true);
        Assert.InRange(waits - letIn, unread - 1_024, unread + 1_024);
    }

    /// <summary>What a connection holds, on both of its ends, whose client has shown its certificate and said nothing more.</summary>
    /// <param name="version">The version of TLS, by the configuration's flag.</param>
    /// <param name="isLetIn">Whether the program lets the client in at once; else it is still thinking.</param>
    /// <returns>The octets.</returns>
    private static long HeldBehindTheHandshake(uint version, bool isLetIn)
    {
        const int connections = 40;
        using HttpsConfig config = HttpsServerTests.Config(flags: TlsEngine.ClientAuthRequire | version);
        using var judge = new TlsJudge { Verdict = _ => isLetIn ? 0 : Native.TlsLater };
        using var server = new TestServer(static x => x.Respond(200, "ok"), workers: 1, tls: config, edit: judge.Install);
        using var heap = new OwnHeap();
        long before = AtRest(heap, 300);
        var clients = new List<HttpsWire>();
        try
        {
            for (int i = 0; i < connections; i++)
            {
                var client = new HttpsWire(server.Port, ["http/1.1"], credential: TlsClientTests.Credential("p384"));
                clients.Add(client);
                // (Over TLS 1.2 a client that is not let in yet does not hear of its handshake's end.)
                Assert.True(client.Pump(w => w.ConnectedFlags is not null || judge.Questions.Count > clients.Count - 1), $"alert {client.Alert}");
            }

            Assert.True(SpinWait.SpinUntil(() => judge.Questions.Count == connections, 20_000), $"{judge.Questions.Count} were asked about");
            return (AtRest(heap, 2_000) - before) / connections;
        }
        finally
        {
            foreach (TlsJudge.Question question in isLetIn ? [] : judge.Questions.ToArray())
            {
                question.Answer();
            }

            clients.ForEach(static client => client.Dispose());
        }
    }

    /// <summary>What a resting connection holds, on both of its ends: the clients are the same each time, so that the servers alone make the difference.</summary>
    /// <param name="h2">Whether the clients speak HTTP/2.</param>
    /// <param name="asks">Whether the server asks for a certificate: HTTPASM_TLS_CLIENT_AUTH_*, or 0.</param>
    /// <param name="flags">What the program's answer says beside yes.</param>
    /// <returns>The octets.</returns>
    private static long Held(bool h2, uint asks, uint flags)
    {
        const int connections = 40;
        using HttpsConfig config = HttpsServerTests.Config(flags: asks | TlsEngine.Tls13Only);
        using var judge = new TlsJudge { Verdict = q => q.Answer(flags: flags) == 0 ? Native.TlsLater : 80 };
        using var server = new TestServer(static x => x.Respond(200, "ok"), workers: 1, tls: config, edit: judge.Install);
        using var heap = new OwnHeap();
        long before = AtRest(heap, 300);
        var clients = new List<HttpsWire>();
        try
        {
            for (int i = 0; i < connections; i++)
            {
                var client = new HttpsWire(server.Port, [h2 ? "h2" : "http/1.1"], credential: TlsClientTests.Credential("p384"));
                clients.Add(client);
                Assert.True(client.Handshake(), $"alert {client.Alert}");
                using var encoder = new HpackTable(4096);
                client.Write(h2 ? HttpsPlain.Get(encoder, 1, "/", preface: true) : "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray());
                Assert.True(client.Pump(w => w.Plain.Count > 0 && Encoding.Latin1.GetString([.. w.Plain]).EndsWith("ok", StringComparison.Ordinal)), "no answer");
            }

            Assert.Equal(asks == 0 ? 0 : connections, judge.Questions.Count);
            return (AtRest(heap, 2_000) - before) / connections;           // (a worker keeps the buffers that nobody needs for a second)
        }
        finally
        {
            clients.ForEach(static client => client.Dispose());
        }
    }

    /// <summary>What is held once nothing changes any more.</summary>
    /// <param name="heap">The count.</param>
    /// <param name="milliseconds">For how long nothing may have changed.</param>
    /// <returns>The octets.</returns>
    /// <exception cref="TimeoutException">Something went on changing for twenty seconds.</exception>
    private static long AtRest(OwnHeap heap, int milliseconds)
    {
        long last = heap.InUse;
        var clock = Stopwatch.StartNew();
        for (var still = Stopwatch.StartNew(); still.ElapsedMilliseconds < milliseconds;)
        {
            Thread.Sleep(50);
            if (heap.InUse is var now && now != last)
            {
                last = now;
                still.Restart();
            }

            if (clock.ElapsedMilliseconds > 20_000)
            {
                throw new TimeoutException("the library's memory did not come to rest");
            }
        }

        return last;
    }
}
