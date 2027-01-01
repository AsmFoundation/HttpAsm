using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A program that judges the certificates of its clients over QUIC (the server's tls_judge, httpasm_tls_answer), and what it keeps with such a connection (httpasm_exchange_connection_state, connection_end): what <see cref="TlsJudgeTests"/>
/// asks of TCP, asked of HTTP/3.
/// </summary>
/// <remarks>
/// QUIC is TLS 1.3, so the client's handshake is over as the question comes. Its connection goes on meanwhile: packets are acknowledged, HTTP/3's SETTINGS come and go, and the idle timeout is the connection's own. What waits for the program's
/// word are the requests. A refusal is the connection's end, a CONNECTION_CLOSE with CRYPTO_ERROR and the alert (RFC 9001 4.8).
/// </remarks>
public sealed class QuicJudgeTests
{
    /// <summary>TLS 1.3, as httpasm_tls13_version says it.</summary>
    private const int Tls13 = 0x0304;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>QUIC's CRYPTO_ERROR: this and an alert is the code of a connection that TLS ended.</summary>
    private const ulong CryptoError = 0x100;

    /// <summary>TLS alerts.</summary>
    private const uint Revoked = 44, UnknownCa = 48, InternalError = 80, CertificateRequired = 116, NoApplicationProtocol = 120;

    /// <summary>The certificate that most clients show, and another one.</summary>
    private const string Good = "p384", Bad = "p521";

    /// <summary>HTTPASM_REQUEST_EARLY_DATA.</summary>
    private const uint EarlyData = 0x0100;

    /// <summary>
    /// The judge is asked once about a connection, on its worker, before the first of its requests is served, with the certificate that the client showed, the name that it asked for and the configuration that serves it. The handshake is over by then.
    /// </summary>
    [Fact]
    public void IsAskedOnceBeforeAnythingIsServed()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge();
        var served = new ConcurrentQueue<(int Thread, int Asked, int Certificates)>();
        using var server = new TestServer(x =>
        {
            served.Enqueue((Environment.CurrentManagedThreadId, judge.Questions.Count, Certificates(x)));
            x.Respond(200, x.Target);
        }, workers: 1, edit: With(quic, judge));
        using var client = new Visitor(server.Port);
        client.Visit("/1", "/2", "/3");

        TlsJudge.Question asked = Assert.Single(judge.Questions);
        Assert.Equal((Tls13, "localhost", TlsOf(quic), 2), (asked.Version, asked.Name, asked.Config, asked.Progress));
        Assert.Equal(TlsClientTests.Credential(Good).Certificate, Assert.Single(asked.Chain));
        Assert.Equal(3, served.Count);
        Assert.All(served, s => Assert.Equal((asked.Thread, 1, 1), s));
        Assert.Empty(judge.Ended);
    }

    /// <summary>
    /// Whoever is refused reads the program's alert in its connection's end, at once or later, and a request that it sent meanwhile is never served nor answered. A number that is no alert refuses it all the same. What was kept with the
    /// connection comes back, and the worker serves the next client.
    /// </summary>
    /// <param name="later">Whether the answer comes from another thread.</param>
    /// <param name="said">What the program says.</param>
    /// <param name="alert">What the client gets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(false, (int)UnknownCa, UnknownCa)]
    [InlineData(false, 1, 1u)]
    [InlineData(false, 255, 255u)]
    [InlineData(false, 256, InternalError)]
    [InlineData(false, int.MaxValue, InternalError)]
    [InlineData(true, (int)Revoked, Revoked)]
    [InlineData(true, 255, 255u)]
    public async Task WhoIsRefusedGetsTheAlertAndNothingElse(bool later, int said, uint alert)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => later ? Native.TlsLater : said };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using (var client = new Visitor(server.Port))
        {
            Task<int> answer = later ? OnAThread(() => judge.Next().Answer((uint)said, state: 7)) : Task.FromResult(0);
            Assert.True(client.Wire.Connect());
            client.Ask("/never");
            Refused(client, alert);
            Assert.Equal(0, await answer);
            Assert.Equal([""], client.Answers());
            Assert.Empty(served);
        }

        nint[] kept = later ? [7] : [];
        Assert.Equal(kept, judge.EndedStates(kept.Length));

        judge.Verdict = _ => 0;
        using var next = new Visitor(server.Port);
        next.Visit("/next");
        Assert.Equal(["/next"], served);
    }

    /// <summary>
    /// The program's time for its word is a part of the handshake's (httpasm_server_times), and the client's own another: half of it here. A client that is judged for longer than the rest is closed, and none of its requests is served; but not sooner than that, however little time one has that idles, for
    /// nobody expects it to ask for anything yet. A word that comes behind that is taken, and what it gives to keep comes back.
    /// </summary>
    /// <param name="asks">Whether the client has asked for something already.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(true)]
    [InlineData(false)]
    public void TheHandshakesTimeCountsTheWait(bool asks)
    {
        Platform.RequireLinuxX64();
        const int handshake = 900;
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served, times: new() { HandshakeMs = handshake, KeepAliveMs = handshake / 9 });
        for (int attempt = 1; ; attempt++)
        {
            var clock = Stopwatch.StartNew();
            using var client = new Visitor(server.Port);
            client.Wire.Quic.Flush();
            Pause.AtLeast(handshake / 2);
            Assert.True(client.Wire.Connect());
            if (asks)
            {
                client.Ask("/never");
            }

            QuicSeen closed = client.Wire.AwaitClose(20_000);
            long took = clock.ElapsedMilliseconds + Debtor.Moment;
            Assert.True(took >= handshake, $"{took} ms, and it had {handshake}");
            Assert.Equal(((ulong)H3Codes.NoError, QuicApi.EfPeer | QuicApi.EfApplication), (closed.A, closed.Flags));
            Assert.Equal(attempt - 1, judge.Ended.Count);
            Assert.Equal(0, judge.Next().Answer(state: 9));
            Assert.Equal(Enumerable.Repeat((nint)9, attempt), judge.EndedStates(attempt));
            Assert.Empty(served);
            if (took <= handshake + 250)
            {
                return;
            }

            Assert.True(attempt < 8, $"{took} ms at the last, and it had {handshake}");
        }
    }

    /// <summary>Whoever is let in has all of an idle client's time for what it asks next: the program's time was not its own, and here it was more than that, some of it on the worker itself. Behind it the connection closes.</summary>
    [Fact]
    public void WhoIsLetInHasAWholeTime()
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 500;
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge
        {
            Verdict = static _ =>
            {
                Pause.AtLeast(300);
                return Native.TlsLater;
            },
        };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served, times: new() { HandshakeMs = 20_000, KeepAliveMs = keepAlive });
        long best = long.MaxValue;
        for (int left = 8; left > 0 && best > keepAlive + 250; left--)
        {
            using var client = new Visitor(server.Port);
            Assert.True(client.Wire.Connect());
            TlsJudge.Question question = judge.Next();
            client.Wire.Quic.Run(2 * keepAlive);
            Assert.Null(client.Wire.Closed);
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, question.Answer());
            Assert.Equal((ulong)H3Codes.NoError, client.Wire.AwaitClose(20_000).A);
            long took = clock.ElapsedMilliseconds + Debtor.Moment;
            Assert.True(took >= keepAlive, $"{took} ms, and it had {keepAlive}");
            best = Math.Min(best, took);
        }

        Assert.True(best <= keepAlive + 250, $"{best} ms at the best, and it had {keepAlive}");
    }

    /// <summary>
    /// What a client sends in one datagram with the end of its handshake, its first requests as a rule, is served behind the program's word on its certificate alone, however soon that comes: whoever is refused has none of it served,
    /// though the worker reads it in the same go.
    /// </summary>
    /// <param name="later">Whether the answer comes from another thread.</param>
    /// <param name="said">What the program says.</param>
    /// <param name="requests">How many requests come at once: one, or more than a worker takes up in one go.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(false, UnknownCa, 1)]
    [InlineData(false, UnknownCa, 100)]
    [InlineData(true, UnknownCa, 1)]
    [InlineData(true, UnknownCa, 100)]
    [InlineData(false, 0u, 100)]
    [InlineData(true, 0u, 100)]
    public void WhatComesWithTheHandshakesEndWaitsForTheWordToo(bool later, uint said, int requests)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => later ? Native.TlsLater : (int)said };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using var client = new Visitor(server.Port);
        // (Its handshake is over, and it has not said so yet: that leaves with what it asks for.)
        client.Wire.Quic.Flush();
        client.Wire.Quic.TakeUntil(() => client.Wire.Quic.Connected, 20_000, "the server's part of the handshake");
        client.Wire.OpenControl();
        string[] paths = [.. Enumerable.Range(0, requests).Select(i => $"/{i}")];
        foreach (string path in paths)
        {
            client.Ask(path);
        }

        client.Wire.Quic.Flush();
        if (later)
        {
            client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, 20_000, "the question");
            client.Wire.Quic.Run(100);
            Assert.Empty(served);
            Assert.Equal(0, judge.Next().Answer(said));
        }

        if (said == 0)
        {
            client.Answered();
            Assert.Equal(paths.Select(path => $"200 {path}"), client.Answers());
            // (What waited is served in the order in which the streams were opened; what does not wait as each is whole, and one may lie across two packets.)
            Assert.Equal(later ? paths : [.. paths.Order()], later ? served : served.Order());
            return;
        }

        Refused(client, said);
        client.Wire.Quic.Run(100);
        Assert.Empty(served);
        Assert.All(client.Answers(), Assert.Empty);
    }

    /// <summary>
    /// Nobody is asked about a client that shows no certificate: where one is only asked for, it is served; where one has to be shown, the engine refuses it. Nor where the configuration asks nobody for one, whatever the client has.
    /// </summary>
    [Fact]
    public void NobodyIsAskedAboutWhoShowsNone()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig asks = Config(TlsEngine.ClientAuthRequest), requires = Config(TlsEngine.ClientAuthRequire), asksNobody = Config(0);
        using var judge = new TlsJudge { Verdict = _ => (int)UnknownCa };
        var served = new ConcurrentQueue<string>();
        using (TestServer server = Server(asks, judge, served))
        using (var client = new Visitor(server.Port, credential: null))
        {
            client.Visit("/asked-for");
        }

        using (TestServer server = Server(asksNobody, judge, served))
        using (var client = new Visitor(server.Port))
        {
            client.Visit("/not-asked-for");
        }

        using (TestServer server = Server(requires, judge, served))
        using (var client = new Visitor(server.Port, credential: null))
        {
            Assert.True(client.Wire.Connect());
            Refused(client, CertificateRequired);
        }

        Assert.Equal(["/asked-for", "/not-asked-for"], served);
        Assert.Empty(judge.Questions);
        Assert.Empty(judge.Ended);
    }

    /// <summary>
    /// While a client is judged its worker serves the others. Its own connection is open, and has the server's SETTINGS; what it asked for meanwhile is answered behind the program's word, in order.
    /// </summary>
    [Fact]
    public void TheWorkerServesOthersWhileOneWaits()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequest);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using var waiting = new Visitor(server.Port);
        Assert.True(waiting.Wire.Connect());
        waiting.Ask("/a");
        waiting.Ask("/b");
        waiting.Wire.AwaitSettings();
        waiting.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
        using (var other = new Visitor(server.Port, credential: null))
        {
            other.Visit("/c", "/d");
        }

        waiting.Wire.Quic.Run(200);
        Assert.Equal(["", ""], waiting.Answers());
        Assert.Null(waiting.Wire.Closed);
        Assert.Equal(["/c", "/d"], served);

        Assert.Equal(0, judge.Next().Answer());
        waiting.Answered();
        Assert.Equal(["200 /a", "200 /b"], waiting.Answers());
        Assert.Equal(["/c", "/d", "/a", "/b"], served);
        Assert.Single(judge.Questions);
    }

    /// <summary>
    /// The requests that wait go to the program in the order in which the client opened their streams, whichever was whole first, each with its content and its trailers. One that is not whole yet is served when it is, and what comes behind the
    /// program's word waits for nothing.
    /// </summary>
    /// <param name="workers">How many workers.</param>
    [Theory]
    [InlineData(1u)]
    [InlineData(4u)]
    public void WhatWaitsIsServedInItsOrder(uint workers)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<(string Target, string Body, string Trailer)>();
        using var server = new TestServer(x =>
        {
            served.Enqueue((x.Target, SHA256Hex(x.Body), x.Trailers.SingleOrDefault()?.Value ?? "none"));
            x.Respond(200, x.Target);
        }, workers, edit: With(quic, judge));
        using var client = new Visitor(server.Port);
        Assert.True(client.Wire.Connect());
        byte[][] contents = [.. Enumerable.Range(0, 4).Select(i => HttpsServerTests.Pattern(3_000 * (i + 1)))];
        ulong[] streams = [.. contents.Select(_ => client.Wire.NewStream())];
        for (int i = 0; i < streams.Length; i++)
        {
            client.Wire.Write(streams[i], [.. client.Wire.Headers(streams[i], H3Client.Request("POST", $"/{i}")), .. H3Wire.Frame(H3.Data, contents[i][..1_000])]);
        }

        client.Wire.Quic.Flush();
        foreach (int i in new[] { 3, 0, 1 })                            // (2 has more to say still)
        {
            Finish(i);
            client.Wire.Quic.Flush();
        }

        client.Wire.Quic.Pump(() => new[] { 3, 0, 1 }.All(i => client.Wire.Quic.Connection.Events.Any(e => e.Kind == QuicApi.EventAcked && e.A == streams[i] && (e.Flags & QuicApi.EfFin) != 0)),
            what: "the server's acknowledgment of three requests");
        Assert.Empty(served);
        Assert.Equal(0, judge.Next().Answer());
        client.Wire.Quic.Pump(() => served.Count == 3, what: "the three requests");
        Finish(2);
        H3Answer[] answers = [.. streams.Select(s => client.Wire.Await(s))];
        ulong last = client.Wire.Send(H3Client.Request("GET", "/4"));
        Assert.Equal("/4", client.Wire.Await(last).Text);

        Assert.Equal(["/0", "/1", "/2", "/3"], answers.Select(a => a.Text));
        Assert.Equal(["/0", "/1", "/3", "/2", "/4"], served.Select(s => s.Target));
        Assert.Equal([SHA256Hex(contents[0]), SHA256Hex(contents[1]), SHA256Hex(contents[3]), SHA256Hex(contents[2]), SHA256Hex([])], served.Select(s => s.Body));
        Assert.Equal(["end 0", "end 1", "end 3", "end 2", "none"], served.Select(s => s.Trailer));

        // The rest of a request's content, with a trailer behind it.
        void Finish(int i) =>
            client.Wire.Write(streams[i], [.. H3Wire.Frame(H3.Data, contents[i][1_000..]), .. client.Wire.Headers(streams[i], [new HpackField("x-end", $"end {i}")])], fin: true);
    }

    /// <summary>
    /// A client may take back what it asked for while it waits, a request that is whole (STOP_SENDING) and one that is not (RESET_STREAM): the program never sees them, and the one between them is served.
    /// </summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void WhatTheClientTakesBackIsNeverServed()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using var client = new Visitor(server.Port);
        Assert.True(client.Wire.Connect());
        ulong whole = client.Wire.Send(H3Client.Request("GET", "/whole")), kept = client.Wire.Send(H3Client.Request("GET", "/kept")), part = client.Wire.NewStream();
        client.Wire.Write(part, client.Wire.Headers(part, H3Client.Request("POST", "/part")));
        client.Wire.Quic.Pump(() => new[] { whole, kept, part }.All(s => client.Wire.Quic.Connection.Events.Any(e => e.Kind == QuicApi.EventAcked && e.A == s)), what: "the server's acknowledgment of the requests");
        Assert.Equal(0, client.Wire.Quic.Connection.StopStream(whole, H3Codes.RequestCancelled));
        Assert.Equal(0, client.Wire.Quic.Connection.ResetStream(part, H3Codes.RequestCancelled));
        client.Wire.WriteControl(H3Wire.Frame(0x21, []));               // (a frame that means nothing, RFC 9114 7.2.8: once it is acknowledged the server has read what went with it)
        client.Wire.AwaitControlTaken();
        Assert.Empty(served);

        Assert.Equal(0, judge.Next().Answer());
        Assert.Equal("/kept", client.Wire.Await(kept).Text);
        Assert.Equal("/next", client.Wire.Exchange(H3Client.Request("GET", "/next")).Text);
        Assert.Equal(["/kept", "/next"], served);
    }

    /// <summary>
    /// A client may go while it is judged. Its certificate can be read until the program's word all the same, the word is taken, whichever it is, and what it gives to keep comes back at once, on the worker.
    /// </summary>
    /// <param name="how">How it goes: it closes its connection, or breaks HTTP/3's rules, which closes it.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData("closes")]
    [InlineData("breaks a rule")]
    public void WhoGoesMeanwhileCostsNothing(string how)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        const int Clients = 20;
        for (int i = 0; i < Clients; i++)
        {
            using (var client = new Visitor(server.Port))
            {
                Assert.True(client.Wire.Connect());
                client.Ask("/never");
                client.Wire.Quic.Pump(() => judge.Questions.Count == i + 1, what: "the question");
                if (how == "breaks a rule")
                {
                    client.Wire.WriteControl(H3Wire.Settings());        // (a second SETTINGS frame: RFC 9114 7.2.4)
                    Assert.Equal((ulong)H3Codes.FrameUnexpected, client.Wire.AwaitClose().A);
                }
            }

            TlsJudge.Question question = judge.Next();
            Thread.Sleep(i % 10 == 9 ? 300 : i % 4 * 10);               // (the worker has seen it go, or not yet; twice its connection is forgotten as well, which takes three probe timeouts)
            Assert.Equal(TlsClientTests.Credential(Good).Certificate, Assert.Single(question.ReadAgain()));
            Assert.Equal(0, question.Answer(i % 3 == 0 ? UnknownCa : 0, (uint)(i % 4), state: 100 + i));
        }

        Assert.Equal(Enumerable.Range(100, Clients).Select(i => (nint)i), judge.EndedStates(Clients));
        Assert.All(judge.Ended, e => Assert.Equal(judge.Questions.First().Thread, e.Thread));
        Assert.Empty(served);
        judge.Verdict = _ => 0;
        using var last = new Visitor(server.Port);
        last.Visit("/still-there");
        Assert.Equal(["/still-there"], served);
    }

    /// <summary>
    /// The program's time counts against the connection's idle timeout, as every silence does: a client that says nothing more is forgotten behind it, and the word that comes later is taken, and lets nobody in.
    /// </summary>
    [Fact]
    [Trait("Heap", "checked")]
    public unsafe void TheIdleTimeoutCountsTheWait()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire, configure: c => c->Params.MaxIdleTimeout = 300);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using (var client = new Visitor(server.Port))
        {
            Assert.True(client.Wire.Connect());
            client.Ask("/never");
            client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
            client.Wire.LeaveOpen = true;                               // (it goes without a word)
        }

        TlsJudge.Question question = judge.Next();
        Thread.Sleep(1_500);
        Assert.Empty(judge.Ended);
        Assert.Equal(0, question.Answer(state: 9));
        Assert.Equal([9], judge.EndedStates(1, timeoutMs: 1_000));      // (a connection that lived would keep it)
        Assert.Empty(served);
    }

    /// <summary>
    /// A stop closes a client that is being judged at once: nobody serves it yet. For the program's word it waits as for a deferred exchange's answer, up to its grace of five seconds. A word that comes later is taken when the server serves
    /// again, or as it is destroyed, and what it gives to keep comes back then.
    /// </summary>
    /// <param name="when">When the program answers, and what becomes of the server then.</param>
    /// <returns>The test.</returns>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData("while it stops, destroyed")]
    [InlineData("while it stops, started")]
    [InlineData("behind it, destroyed")]
    [InlineData("behind it, started")]
    [InlineData("started already")]
    public async Task AStopClosesWhoIsJudged(string when)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        bool while_ = when.StartsWith("while", StringComparison.Ordinal), started = when.Contains("started", StringComparison.Ordinal);
        int destroyer;
        using (TestServer server = Server(quic, judge, served))
        {
            using var client = new Visitor(server.Port);
            Assert.True(client.Wire.Connect());
            client.Ask("/never");
            client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
            TlsJudge.Question question = judge.Next();
            var clock = Stopwatch.StartNew();
            Task stop = server.StopInBackground(TestContext.Current.CancellationToken);
            QuicSeen closed = client.Wire.AwaitClose(4_000);
            Assert.Equal(((ulong)H3Codes.NoError, QuicApi.EfPeer | QuicApi.EfApplication), (closed.A, closed.Flags));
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
        // (TlsJudgeTests says why the other cases have nothing to say of the thread.)
        Assert.True(when != "behind it, destroyed" || thread == destroyer, "what an answer behind the stop gave to keep came back on another thread than the one that destroyed the server");
        Assert.DoesNotContain("/never", served);
    }

    /// <summary>
    /// What the answer gives to keep is there for every request of the connection, and stays: a request that would keep something else gets it as well. It comes back once the client is gone, once. The answer is given inside the callback here.
    /// </summary>
    [Fact]
    public void EveryRequestFindsWhatTheAnswerKept()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = q => q.Answer(state: 1234) == 0 ? Native.TlsLater : (int)InternalError };
        var found = new ConcurrentQueue<(nint, nint)>();
        using var server = new TestServer(x =>
        {
            found.Enqueue((Native.ExchangeConnectionState(x.Pointer, 0), Native.ExchangeConnectionState(x.Pointer, 99)));
            x.Respond(200, x.Target);
        }, workers: 1, edit: With(quic, judge));
        using (var client = new Visitor(server.Port))
        {
            client.Visit("/1", "/2", "/3");
            Assert.Empty(judge.Ended);
        }

        Assert.Equal([(1234, 1234), (1234, 1234), (1234, 1234)], found);
        Assert.Equal([1234], judge.EndedStates(1));
        Assert.Single(judge.Ended);
    }

    /// <summary>A refusal may be said inside the callback as well, with something to keep: it comes back with the refused client's connection.</summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void ARefusalInsideTheCallbackGivesBackWhatItKept()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = q => q.Answer(UnknownCa, state: 77) == 0 ? Native.TlsLater : 0 };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using (var client = new Visitor(server.Port))
        {
            Assert.True(client.Wire.Connect());
            client.Ask("/never");
            Refused(client, UnknownCa);
        }

        Assert.Equal([77], judge.EndedStates(1));
        Assert.Empty(served);
    }

    /// <summary>
    /// Without an answer that gives something, a request may keep something with its connection, over HTTP/3 and over hq-interop: the first one does, for all that come behind it.
    /// </summary>
    /// <param name="protocol">The protocol.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData("h3")]
    [InlineData("hq-interop")]
    public void ARequestMayKeepSomethingToo(string protocol)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: [protocol]);
        using var keeper = new TlsJudge();
        var found = new ConcurrentQueue<(nint, nint, nint)>();
        int asked = 0;
        TestServer.OptionsEdit over = quic.Options();
        using var server = new TestServer(x =>
        {
            nint mine = 10 * Interlocked.Increment(ref asked);
            found.Enqueue((Native.ExchangeConnectionState(x.Pointer, 0), Native.ExchangeConnectionState(x.Pointer, mine), Native.ExchangeConnectionState(x.Pointer, mine + 1)));
            x.Respond(200, x.Target);
        }, workers: 1, edit: (ref ServerOptions o) =>
        {
            over(ref o);
            keeper.InstallEnd(ref o);
        });
        using var world = new QuicWorld(Protocols.List(protocol));
        for (int i = 0; i < 2; i++)
        {
            if (protocol == "h3")
            {
                using var client = new Visitor(server.Port, credential: null);
                client.Visit("/1", "/2");
                continue;
            }

            using var old = new QuicUdpClient(world, server.Port);
            Assert.True(old.Connect());
            Assert.Equal("/1"u8.ToArray(), old.Get("/1").Body);
            Assert.Equal("/2"u8.ToArray(), old.Get("/2").Body);
            old.Close();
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
        using QuicServerConfig quic = Config(0);
        using var keeper = new TlsJudge();
        var held = new BlockingCollection<Exchange>();
        TestServer.OptionsEdit over = quic.Options();
        using var server = new TestServer(x =>
        {
            x.Defer();
            held.Add(x);
        }, workers: 1, edit: (ref ServerOptions o) =>
        {
            over(ref o);
            keeper.InstallEnd(ref o);
        });
        var winners = new List<nint>();
        for (int round = 0; round < Rounds; round++)
        {
            using var client = new Visitor(server.Port, credential: null);
            Assert.True(client.Wire.Connect());
            for (int i = 0; i < Streams; i++)
            {
                client.Ask($"/{i}");
            }

            client.Wire.Quic.Pump(() => held.Count == Streams, what: "the requests");
            Exchange[] exchanges = [.. Enumerable.Range(0, Streams).Select(_ => held.Take())];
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
            client.Answered();
        }

        Assert.Equal(winners, keeper.EndedStates(Rounds));
    }

    /// <summary>
    /// What is kept with a connection outlives the connection where the program has a request of its still: a thread of the program's may be reading it. It comes back behind the last answer, from the worker.
    /// </summary>
    /// <param name="protocol">The protocol.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData("h3")]
    [InlineData("hq-interop")]
    public void WhatIsKeptWaitsForTheLastAnswer(string protocol)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: [protocol]);
        using var keeper = new TlsJudge();
        var held = new BlockingCollection<Exchange>();
        TestServer.OptionsEdit over = quic.Options();
        using var server = new TestServer(x =>
        {
            Assert.Equal(3, Native.ExchangeConnectionState(x.Pointer, 3));
            x.Defer();
            held.Add(x);
        }, workers: 1, edit: (ref ServerOptions o) =>
        {
            over(ref o);
            keeper.InstallEnd(ref o);
        });
        using (var world = new QuicWorld(Protocols.List(protocol)))
        using (var client = new QuicUdpClient(world, server.Port))
        {
            Assert.True(client.Connect());
            AskTwice(client, protocol);
            client.Pump(() => held.Count == 2, what: "the requests");
            client.Close();
        }

        Exchange first = held.TakeSoon("the first request"), last = held.TakeSoon("the last");
        Thread.Sleep(300);                                              // (its connection is over by then: a closed one is forgotten in three probe timeouts)
        Assert.Empty(keeper.Ended);
        Assert.Equal((3, 3), (Native.ExchangeConnectionState(first.Pointer, 0), Native.ExchangeConnectionState(last.Pointer, 4)));
        first.Respond(200, "to nobody");
        Thread.Sleep(50);
        Assert.Empty(keeper.Ended);
        last.Respond(200, "to nobody");
        Assert.Equal([3], keeper.EndedStates(1));
    }

    /// <summary>
    /// The last answer may come when the server has stopped, and no worker is there to take it: what was kept with its connection comes back as the server is destroyed, once.
    /// </summary>
    /// <param name="protocol">The protocol.</param>
    /// <returns>The test.</returns>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData("h3")]
    [InlineData("hq-interop")]
    public async Task WhatIsKeptComesBackBehindTheWorkersEndToo(string protocol)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var quic = new QuicServerConfig(protocols: [protocol]);
        using var keeper = new TlsJudge();
        var held = new ConcurrentQueue<Exchange>();
        TestServer.OptionsEdit over = quic.Options();
        var server = new TestServer(x =>
        {
            Assert.Equal(3, Native.ExchangeConnectionState(x.Pointer, 3));
            x.Defer();
            held.Enqueue(x);
        }, workers: 1, edit: (ref ServerOptions o) =>
        {
            over(ref o);
            keeper.InstallEnd(ref o);
        });
        try
        {
            using var world = new QuicWorld(Protocols.List(protocol));
            using var client = new QuicUdpClient(world, server.Port);
            Assert.True(client.Connect());
            AskTwice(client, protocol);
            client.Pump(() => held.Count == 2, what: "the requests");
            client.Close();
            await server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.All(held, x => Assert.Equal(0, x.Respond(200, "to nobody")));
            Assert.Empty(keeper.Ended);
        }
        finally
        {
            server.Dispose();
        }

        Assert.Equal([3], keeper.EndedStates(1));
    }

    /// <summary>A program may keep something with a connection and not want to hear of its end: nobody is told then, and the server goes on.</summary>
    [Fact]
    public void WhatNobodyWantsBackIsForgotten()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(0);
        using var server = new TestServer(x => x.Respond(200, $"{Native.ExchangeConnectionState(x.Pointer, 3)}"), workers: 1, edit: quic.Options());
        for (int i = 0; i < 3; i++)
        {
            using var client = new H3Client(server.Port);
            Assert.True(client.Connect());
            Assert.Equal("3", client.Exchange(H3Client.Request("GET", "/")).Text);
        }
    }

    /// <summary>An answer that this library cannot read is refused, and the question is open still: the client waits, and the next answer counts.</summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void AnAnswerThatNobodyCanReadIsNone()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using (var client = new Visitor(server.Port))
        {
            Assert.True(client.Wire.Connect());
            client.Ask("/a");
            client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
            TlsJudge.Question question = judge.Next();
            Assert.Equal(Einval, question.Answer(256));
            Assert.Equal(Einval, question.Answer(uint.MaxValue));
            Assert.Equal(Einval, question.Answer(0, 4));
            Assert.Equal(Einval, question.Answer(UnknownCa, 0x8000_0000));
            client.Wire.Quic.Run(100);
            Assert.Equal((null, 0), (client.Wire.Closed, served.Count));

            Assert.Equal(0, question.Answer(state: 6));
            client.Answered();
        }

        Assert.Equal([6], judge.EndedStates(1));
        Assert.Equal(["/a"], served);
    }

    /// <summary>
    /// With HTTPASM_TLS_FORGET the connection knows its client's certificates no more; without it a request may read them. Said while the client's requests wait already, or before it asked for anything.
    /// </summary>
    /// <param name="flags">The answer's flags.</param>
    /// <param name="certificates">How many a request finds; -1: nobody is known to have shown any.</param>
    /// <param name="waits">Whether a request waits for the answer.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(0u, 1, false)]
    [InlineData(0u, 1, true)]
    [InlineData(Native.TlsForget, -1, false)]
    [InlineData(Native.TlsForget, -1, true)]
    public void TheCertificatesMayBeForgotten(uint flags, int certificates, bool waits)
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var found = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            found.Enqueue(Certificates(x));
            x.Respond(200, x.Target);
        }, workers: 1, edit: With(quic, judge));
        using var client = new Visitor(server.Port);
        Assert.True(client.Wire.Connect());
        if (waits)
        {
            client.Ask("/0");
        }

        client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
        Assert.Equal(0, judge.Next().Answer(flags: flags));
        client.Wire.Quic.Run(20);
        client.Visit("/1", "/2");
        Assert.Equal(Enumerable.Repeat(certificates, waits ? 3 : 2), found);
    }

    /// <summary>
    /// A client that was judged gets a session ticket by the answer's HTTPASM_TLS_TICKETS alone, and behind the answer: whoever comes back with one shows no certificate, and nobody is asked, not about what it sends before the handshake is over
    /// (0-RTT) either. Without the flag it gets none, and is judged again the next time. One that shows no certificate gets its tickets as ever.
    /// </summary>
    /// <param name="how">How the program says yes.</param>
    [Theory]
    [InlineData("at once")]
    [InlineData("later")]
    [InlineData("later, with tickets")]
    [InlineData("inside, with tickets")]
    [InlineData("inside, with tickets, forgotten")]
    public void TicketsComeByTheAnswerAlone(string how)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        world.Tickets.UseRealTime();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequest, world.Tickets.ServerSettings(0xFFFFFFFF));
        bool tickets = how.Contains("with tickets", StringComparison.Ordinal);
        uint flags = (tickets ? Native.TlsTicketsToo : 0) | (how.EndsWith("forgotten", StringComparison.Ordinal) ? Native.TlsForget : 0);
        using var judge = new TlsJudge
        {
            Verdict = q => how switch
            {
                "at once" => 0,
                _ when how.StartsWith("inside", StringComparison.Ordinal) => q.Answer(flags: flags) == 0 ? Native.TlsLater : (int)InternalError,
                _ => Native.TlsLater,
            },
        };
        var behind = new ConcurrentQueue<(string Target, bool Early, int Resumed, string Leaf)>();
        using var server = new TestServer(x =>
        {
            (int resumed, string leaf) = Resumed(x);
            behind.Enqueue((x.Target, (x.Flags & EarlyData) != 0, resumed, leaf));
            x.Respond(200, x.Target);
        }, workers: 1, edit: With(quic, judge));

        byte[]? session;
        using (var first = new Visitor(server.Port, world: world))
        {
            Assert.True(first.Wire.Connect());
            if (how.StartsWith("later", StringComparison.Ordinal))
            {
                first.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
                first.Wire.Quic.Run(200);
                Assert.Empty(first.Sessions);
                Assert.Equal(0, judge.Next().Answer(flags: flags));
            }

            first.Visit("/first");
            first.Wire.Quic.Run(100);
            Assert.Equal(tickets ? 2 : 0, first.Sessions.Count);
            session = first.Sessions.FirstOrDefault();
        }

        Assert.Equal(("/first", false, 0, ""), Assert.Single(behind));
        if (session is null)
        {
            using var again = new Visitor(server.Port, world: world);
            Assert.True(again.Wire.Connect());
            again.Wire.Quic.Pump(() => judge.Questions.Count == 2, what: "the second question");
            Assert.True(how == "at once" || judge.Next().Answer() == 0);
            again.Visit("/again");
            Assert.Equal(("/again", false, 0, ""), behind.Last());
        }
        else
        {
            // The ticket: resumed, unasked; the certificate behind it is known by its hash; and the next tickets come by themselves.
            using var second = new Visitor(server.Port, world: world, session: session, early: true);
            second.Wire.OpenControl();
            second.Ask("/early");
            second.Wire.Quic.Pump(() => second.Wire.Quic.Connected || second.Wire.Closed is not null, what: "the resumed handshake");
            Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, second.Wire.Quic.Connection.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
            second.Visit("/second");
            string leaf = Convert.ToHexString(SHA256.HashData(TlsClientTests.Credential(Good).Certificate));
            Assert.Equal([("/early", true, 2, leaf), ("/second", false, 2, leaf)], behind.Skip(1));
            second.Wire.Quic.Pump(() => second.Sessions.Count > 0, what: "the next ticket");
            Assert.Single(judge.Questions);
        }

        int asked = judge.Questions.Count;
        using var none = new Visitor(server.Port, credential: null, world: world);
        none.Visit("/none");
        none.Wire.Quic.Pump(() => none.Sessions.Count == 2, what: "the tickets of one that shows no certificate");
        Assert.Equal(asked, judge.Questions.Count);
    }

    /// <summary>Where the server has nobody to ask, a client that shows its certificate gets its tickets with the handshake's end, as every client does: what becomes of the certificate is the program's own business then.</summary>
    /// <param name="credential">The kind of its certificate's key, or null: it shows none.</param>
    [Theory]
    [InlineData(Good)]
    [InlineData(null)]
    public void WithoutAJudgeTicketsComeWithTheHandshake(string? credential)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        world.Tickets.UseRealTime();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequest, world.Tickets.ServerSettings(0xFFFFFFFF));
        var shown = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            shown.Enqueue(Certificates(x));
            x.Respond(200, x.Target);
        }, workers: 1, edit: quic.Options());
        using var client = new Visitor(server.Port, credential, world: world);
        client.Visit("/");
        client.Wire.Quic.Pump(() => client.Sessions.Count == 2, what: "the tickets");
        Assert.Equal([credential is null ? 0 : 1], shown);
    }

    /// <summary>The tickets that the program's answer allows go to the client with that answer: one that asks for nothing yet, and has nothing under way, has them all the same.</summary>
    [Fact]
    public void TicketsComeToWhoAsksForNothing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        world.Tickets.UseRealTime();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequest, world.Tickets.ServerSettings(0xFFFFFFFF));
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using var client = new Visitor(server.Port, world: world);
        Assert.True(client.Wire.Connect());
        client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
        client.Wire.Quic.Run(500);                                              // (until each side has said all that it had to, and heard that it came)
        Assert.Empty(client.Sessions);
        Assert.Equal(0, judge.Next().Answer(flags: Native.TlsTicketsToo));
        client.Wire.Quic.TakeUntil(() => client.Sessions.Count == 2, 5_000, "the tickets");
        Assert.Empty(served);
    }

    /// <summary>
    /// Servers that share ticket keys take each other's word for a client, and the two sides of one server do as well: with the ticket that its certificate got it over TCP a client is let in over QUIC, unasked, and the other way about.
    /// </summary>
    /// <remarks>(Our own client keeps the server's transport parameters behind a session of QUIC's, and offers none of those over TCP: they are cut off here, as another client's would not be there.)</remarks>
    /// <param name="quicFirst">Whether the ticket comes over QUIC.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ATicketOpensTheOtherSideToo(bool quicFirst)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        world.Tickets.UseRealTime();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire, world.Tickets.ServerSettings());
        using HttpsConfig tls = HttpsServerTests.Config(flags: TlsEngine.ClientAuthRequire | TlsEngine.Tls13Only, configure: world.Tickets.ServerSettings());
        using var judge = new TlsJudge { Verdict = q => q.Answer(flags: Native.TlsTicketsToo) == 0 ? Native.TlsLater : (int)InternalError };
        var behind = new ConcurrentQueue<int>();
        TestServer.OptionsEdit with = With(quic, judge);
        using var server = new TestServer(x =>
        {
            behind.Enqueue(Resumed(x).Answer);
            x.Respond(200, x.Target);
        }, workers: 1, tls: tls, edit: with);
        byte[] session = quicFirst ? OfTls(OverQuic(null)) : OverTcp(null);
        Assert.Single(judge.Questions);
        _ = quicFirst ? OverTcp(session) : OverQuic(session);
        Assert.Equal([0, 2], behind);
        Assert.Single(judge.Questions);

        // What TLS itself keeps of a session of QUIC's (httpasm_quic_session_save): the parameters, their length, the version and a mark follow it.
        static byte[] OfTls(byte[] session) => session[..^(10 + BinaryPrimitives.ReadUInt16BigEndian(session.AsSpan(session.Length - 10)))];

        // One request over QUIC; the client's next ticket.
        byte[] OverQuic(byte[]? with)
        {
            using var client = new Visitor(server.Port, world: world, session: with);
            client.Visit("/");
            client.Wire.Quic.Pump(() => client.Sessions.Count > 0, what: "a ticket");
            return client.Sessions[0];
        }

        // The same over TCP.
        byte[] OverTcp(byte[]? with)
        {
            using var client = new HttpsWire(server.Port, ["http/1.1"], world.Tickets, with, credential: TlsClientTests.Credential(Good));
            Assert.True(client.Handshake(), $"alert {client.Alert}");
            client.Write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray());
            Assert.True(client.Pump(w => w.Plain.Count > 0 && w.Sessions.Count > 0), "no answer, or no ticket");
            Assert.StartsWith("HTTP/1.1 200", Encoding.Latin1.GetString([.. client.Plain]), StringComparison.Ordinal);
            return client.Sessions[0];
        }
    }

    /// <summary>
    /// A random source that fails as a judged client's tickets are made ends its connection with internal_error, for nothing may be sealed with what it gave: nobody is served, and what the program kept comes back. The next client, whose source
    /// works, is served.
    /// </summary>
    /// <param name="asks">Whether it has asked for something by then.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(false)]
    [InlineData(true)]
    public void ARandomSourceThatFailsWithTheTicketsEndsTheConnection(bool asks)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        var source = new RandomScript();
        GCHandle script = GCHandle.Alloc(source);
        try
        {
            using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire, world.Tickets.ServerSettings() + Drawing(script));
            using var judge = new TlsJudge
            {
                Verdict = _ =>
                {
                    source.Broken = true;                               // (on the worker, whose source it is)
                    return Native.TlsLater;
                },
            };
            var served = new ConcurrentQueue<string>();
            using TestServer server = Server(quic, judge, served);
            using (var client = new Visitor(server.Port))
            {
                Assert.True(client.Wire.Connect());
                if (asks)
                {
                    client.Ask("/never");
                }

                client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
                Assert.Equal(0, judge.Next().Answer(flags: Native.TlsTicketsToo, state: 9));
                Refused(client, InternalError);
            }

            Assert.Equal([9], judge.EndedStates(1));
            Assert.Empty(served);
            source.Broken = false;                                      // (nobody draws meanwhile)
            judge.Verdict = _ => 0;
            using var next = new Visitor(server.Port);
            next.Visit("/next");
        }
        finally
        {
            script.Free();
        }
    }

    /// <summary>The judge hears which configuration serves the client: the one that its name led to.</summary>
    [Fact]
    public void HearsWhichConfigurationServes()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig other = Config(TlsEngine.ClientAuthRequest);
        using var names = new SniScript { Decide = name => (0, name == "other.example" ? TlsOf(other) : 0) };
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequest, ByName(names));
        using var judge = new TlsJudge();
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        foreach (string? name in new[] { "other.example", "this.example", null })
        {
            using var client = new Visitor(server.Port, name: name);
            client.Visit($"/{name}");
        }

        Assert.Equal([("other.example", TlsOf(other)), ("this.example", TlsOf(quic)), (null, TlsOf(quic))], judge.Questions.Select(q => (q.Name, q.Config)));
        Assert.Equal(3, served.Count);
    }

    /// <summary>A server with TLS over TCP and QUIC beside has one judge, who hears of both sides' clients, each with the configuration that serves it, and keeps something with each.</summary>
    [Fact]
    public void OneJudgeHearsOfBothSides()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using HttpsConfig tls = HttpsServerTests.Config(flags: TlsEngine.ClientAuthRequire);
        nint next = 0;
        using var judge = new TlsJudge { Verdict = q => q.Answer(state: ++next) == 0 ? Native.TlsLater : (int)InternalError };
        var kept = new ConcurrentQueue<(int Version, nint State)>();
        using (var server = new TestServer(x =>
        {
            kept.Enqueue((x.Version, Native.ExchangeConnectionState(x.Pointer, 0)));
            x.Respond(200, x.Target);
        }, workers: 1, tls: tls, edit: With(quic, judge)))
        {
            using (var client = new HttpsWire(server.Port, ["http/1.1"], credential: TlsClientTests.Credential(Good)))
            {
                Assert.True(client.Handshake(), $"alert {client.Alert}");
                client.Write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray());
                Assert.True(client.Pump(w => w.Plain.Count > 0), "no answer over TCP");
            }

            using (var client = new Visitor(server.Port, credential: Bad))
            {
                client.Visit("/");
            }

            Assert.Equal([1, 2], judge.EndedStates(2));
        }

        Assert.Equal([(11, 1), (30, 2)], kept);
        Assert.Equal([(tls.Pointer, Good), (TlsOf(quic), Bad)], judge.Questions.Select(q => (q.Config, q.Chain[0].AsSpan().SequenceEqual(TlsClientTests.Credential(Good).Certificate) ? Good : Bad)));
    }

    /// <summary>A client of hq-interop whose first request comes in one datagram with the end of its handshake is served behind the word that lets it in, and not at all where that refuses it.</summary>
    /// <remarks>HTTP/3 has this by a second rule too, for it begins with streams of the server's own, and a connection that closes opens none. hq-interop begins with the client's requests, and has it by the driver's word alone that the connection
    /// closes: without that the answer would go nowhere, but the program would have done what was asked.</remarks>
    /// <param name="said">What the program says at once.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(0u)]
    [InlineData(UnknownCa)]
    public void WhatHqInteropAsksWithTheHandshakesEndWaitsForTheWordToo(uint said)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(tlsSettings: Asking(TlsEngine.ClientAuthRequire));
        using var judge = new TlsJudge { Verdict = _ => (int)said };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using var world = new QuicWorld(Protocols.List(QuicServerConfig.HqInterop));
        using var client = new QuicUdpClient(world, server.Port, credential: TlsClientTests.Credential(Good));
        client.Flush();
        client.TakeUntil(() => client.Connected, 20_000, "the server's part of the handshake");
        ulong stream = client.Request("/asked");
        client.Pump(() => client.Closed is not null || client.Answered(stream), 20_000, "the answer or the close");
        Assert.Equal(said == 0 ? ["/asked"] : [], served);
        Assert.Equal(said == 0 ? null : CryptoError + said, client.Closed?.A);
    }

    /// <summary>
    /// hq-interop's requests do not wait for a word. A client of it that the program judges at once is served, or refused, and one whose word is to come later has no protocol here: its connection closes with no_application_protocol, and the word
    /// is taken all the same.
    /// </summary>
    /// <param name="how">What the program says.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData("yes")]
    [InlineData("no")]
    [InlineData("later")]
    [InlineData("inside")]
    public void HqInteropIsForWhoIsJudgedAtOnce(string how)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(tlsSettings: Asking(TlsEngine.ClientAuthRequire));
        using var judge = new TlsJudge
        {
            Verdict = q => how switch
            {
                "yes" => 0,
                "no" => (int)UnknownCa,
                "inside" => q.Answer(state: 4) == 0 ? Native.TlsLater : (int)InternalError,
                _ => Native.TlsLater,
            },
        };
        var served = new ConcurrentQueue<string>();
        using TestServer server = Server(quic, judge, served);
        using var world = new QuicWorld(Protocols.List(QuicServerConfig.HqInterop));
        using var client = new QuicUdpClient(world, server.Port, credential: TlsClientTests.Credential(Good));
        Assert.True(client.Connect());
        if (how == "yes")
        {
            Assert.Equal("/asked"u8.ToArray(), client.Get("/asked").Body);
            Assert.Equal(["/asked"], served);
            return;
        }

        client.Request("/never");
        client.Pump(() => client.Closed is not null, what: "the close");
        Assert.Equal((CryptoError + (how == "no" ? UnknownCa : NoApplicationProtocol), QuicApi.EfPeer), (client.Closed!.A, client.Closed.Flags));
        if (how == "later")
        {
            Assert.Equal(0, judge.Next().Answer(state: 4));
        }

        Assert.Equal(how == "no" ? [] : [4], judge.EndedStates(how == "no" ? 0 : 1));
        Assert.Empty(served);
    }

    /// <summary>With ring delivery the requests of a client that is judged come to the ring behind the program's word, and in their order.</summary>
    [Fact]
    public void WhatWaitsComesToTheRingBehindTheAnswer()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        using DeliveryServer server = DeliveryServer.Ringed(16, edit: With(quic, judge));
        using var client = new Visitor(server.Port);
        Assert.True(client.Wire.Connect());
        client.Ask("/a");
        client.Ask("/b");
        client.Wire.Quic.Pump(() => !judge.Questions.IsEmpty, what: "the question");
        client.Wire.Quic.Run(100);
        nint[] taken = new nint[4];
        Assert.Equal(0, server.Take(0, taken, 0));

        Assert.Equal(0, judge.Next().Answer(state: 8));
        int count = 0;
        client.Wire.Quic.Pump(() => (count += server.Take(0, taken.AsSpan(count), 0)) == 2, what: "the requests");
        foreach (nint pointer in taken[..2])
        {
            var x = new Exchange(pointer);
            Assert.Equal(8, Native.ExchangeConnectionState(pointer, 0));
            Assert.Equal(0, x.Respond(200, x.Target));
        }

        Assert.Equal(["/a", "/b"], taken[..2].Select((_, i) => i == 0 ? "/a" : "/b"));
        client.Answered();
        Assert.Equal(["200 /a", "200 /b"], client.Answers());
    }

    /// <summary>
    /// Three workers, two dozen threads of clients, certificates that are let in and others that are not, answers at once, inside the callback and from other threads at any time: everybody gets what is right for it, and what was kept comes back
    /// once each.
    /// </summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void ManyAreJudgedAtOnce()
    {
        Platform.RequireLinuxX64();
        const int Threads = 24, Each = 12;
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequest);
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
        using TestServer server = Server(quic, judge, served, workers: 3);
        Thread[] threads = [.. Enumerable.Range(0, Threads).Select(t => new Thread(() =>
        {
            for (int i = 0; i < Each; i++)
            {
                try
                {
                    Judged($"/{t}/{i}", (i % 3) switch { 0 => Good, 1 => Bad, _ => null });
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
        Assert.Equal(Threads * Each / 3 * 2, judge.Questions.Count);    // (one of three shows no certificate)
        Assert.Equal(Threads * Each * 2 / 3, served.Count);             // (and one of three a bad one)
        Assert.Equal(kept.Order(), judge.EndedStates(kept.Count));

        void Check(bool holds, string what)
        {
            if (!holds)
            {
                wrong.Enqueue(what);
            }
        }

        void Judged(string path, string? credential)
        {
            using var client = new Visitor(server.Port, credential);
            if (credential != Bad)
            {
                client.Visit(path);
                return;
            }

            Check(client.Wire.Connect(), $"{path}: no handshake");
            client.Ask(path);
            QuicSeen closed = client.Wire.AwaitClose(20_000);
            Check(closed.A == CryptoError + UnknownCa && client.Answers()[0].Length == 0, $"{path}: closed with 0x{closed.A:x}, {client.Answers()[0]}");
        }
    }

    /// <summary>
    /// An answer from another thread wakes the connection's worker, which sleeps by then: the client is served at once, and not when the worker looks at its clock the next time, up to a second later.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnAnswerWakesTheWorker()
    {
        Platform.RequireLinuxX64();
        using QuicServerConfig quic = Config(TlsEngine.ClientAuthRequire);
        using var judge = new TlsJudge { Verdict = _ => Native.TlsLater };
        using TestServer server = Server(quic, judge, new());
        const int clients = 12;
        int soon = 0;
        for (int i = 0; i < clients; i++)
        {
            using var client = new Visitor(server.Port);
            int wait = 60 + (75 * i);                                   // (behind the acknowledgments, whose timers wake the worker too; and at another point of its clock each time)
            Task<long> answered = OnAThread(() =>
            {
                TlsJudge.Question question = judge.Next();
                Thread.Sleep(wait);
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

    /// <summary>A server's QUIC configuration for HTTP/3.</summary>
    /// <param name="asks">Whom it asks for a certificate: HTTPASM_TLS_CLIENT_AUTH_*, or 0.</param>
    /// <param name="tls">More of its TLS configuration, or null.</param>
    /// <param name="configure">More of the QUIC configuration, or null.</param>
    /// <returns>The configuration.</returns>
    private static QuicServerConfig Config(uint asks, ConfigSetter? tls = null, QuicConfigSetter? configure = null) =>
        new(protocols: H3Client.Alpn, configure: configure, tlsSettings: tls + Asking(asks));

    /// <summary>A TLS configuration's setter that has it ask clients for certificates.</summary>
    /// <param name="asks">HTTPASM_TLS_CLIENT_AUTH_*, or 0.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter Asking(uint asks) => c => c->Flags |= asks;

    /// <summary>A TLS configuration's setter that leads names to other configurations.</summary>
    /// <param name="names">Who decides.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter ByName(SniScript names) => c => names.Install(c);

    /// <summary>A TLS configuration's setter that has it draw from a script. One worker's: a script writes down what it is asked.</summary>
    /// <param name="script">The <see cref="RandomScript"/>'s handle, which outlives the server.</param>
    /// <returns>The setter.</returns>
    private static unsafe ConfigSetter Drawing(GCHandle script) => c =>
    {
        c->Random = &TlsServerHarness.Draw;
        c->RandomContext = (void*)GCHandle.ToIntPtr(script);
    };

    /// <summary>The TLS configuration of a QUIC configuration, as a judge hears of it.</summary>
    /// <param name="quic">The QUIC configuration.</param>
    /// <returns>Its pointer.</returns>
    private static unsafe nint TlsOf(QuicServerConfig quic) => (nint)quic.Config->TlsServer;

    /// <summary>The options of a server with QUIC and a judge.</summary>
    /// <param name="quic">The QUIC configuration.</param>
    /// <param name="judge">The judge.</param>
    /// <returns>The edit.</returns>
    private static TestServer.OptionsEdit With(QuicServerConfig quic, TlsJudge judge)
    {
        TestServer.OptionsEdit over = quic.Options();
        return (ref ServerOptions o) =>
        {
            over(ref o);
            judge.Install(ref o);
        };
    }

    /// <summary>A server of one configuration and one judge, whose answers are the paths that it is asked for.</summary>
    /// <param name="quic">The QUIC configuration.</param>
    /// <param name="judge">The judge.</param>
    /// <param name="served">Gets each path as it is served.</param>
    /// <param name="workers">How many workers.</param>
    /// <param name="times">How long its clients are waited for (default: the library's own times).</param>
    /// <returns>The server.</returns>
    private static TestServer Server(QuicServerConfig quic, TlsJudge judge, ConcurrentQueue<string> served, uint workers = 1, ServerTimes times = default)
    {
        TestServer.OptionsEdit judged = With(quic, judge);
        return new(x =>
        {
            served.Enqueue(x.Target);
            x.Respond(200, x.Target);
        }, workers, edit: (ref ServerOptions o) =>
        {
            judged(ref o);
            o.Times = times;
        });
    }

    /// <summary>Asks for two things on a connection of either protocol.</summary>
    /// <param name="client">The client.</param>
    /// <param name="protocol">Its protocol.</param>
    private static void AskTwice(QuicUdpClient client, string protocol)
    {
        if (protocol != "h3")
        {
            client.Request("/1");
            client.Request("/2");
            return;
        }

        using var encoder = new QpackEncoder(0, 8, Abi.QpackHuffman);
        for (int i = 0; i < 2; i++)
        {
            long stream = client.Connection.OpenStream();
            Assert.Equal(0, client.Connection.Write((ulong)stream, H3Wire.Frame(H3.Headers, encoder.Encode((ulong)stream, H3Client.Request("GET", "/"))), fin: true));
        }
    }

    /// <summary>Waits until a client's connection is closed, which has to be with this alert.</summary>
    /// <param name="client">The client.</param>
    /// <param name="alert">The alert.</param>
    private static void Refused(Visitor client, uint alert)
    {
        QuicSeen closed = client.Wire.AwaitClose(20_000);
        Assert.Equal((CryptoError + alert, QuicApi.EfPeer), (closed.A, closed.Flags));      // (from the server, and QUIC's own: no application's)
    }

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

    /// <summary>A content's hash, for a queue that is compared.</summary>
    /// <param name="content">The content.</param>
    /// <returns>Its SHA-256 in hexadecimal.</returns>
    private static string SHA256Hex(byte[] content) => Convert.ToHexString(SHA256.HashData(content));

    /// <summary>A client of HTTP/3 with its certificate: what it asks for, and what it is answered.</summary>
    internal sealed class Visitor : IDisposable
    {
        /// <summary>The streams that it asked on, with the paths.</summary>
        private readonly List<(ulong Stream, string Path)> asked = [];

        /// <summary>Begins its connection; its first datagram leaves with the first pump.</summary>
        /// <param name="port">The server's port.</param>
        /// <param name="credential">The kind of its certificate's key, or null: it shows none.</param>
        /// <param name="world">The world whose tickets it keeps, or null.</param>
        /// <param name="session">A session to go on with, or null.</param>
        /// <param name="early">Whether it asks before its handshake is over.</param>
        /// <param name="name">The name that it asks for, or null.</param>
        public Visitor(int port, string? credential = Good, QuicWorld? world = null, byte[]? session = null, bool early = false, string? name = "localhost") =>
            Wire = new H3Client(port, world: world, session: session, early: early, credential: credential is null ? null : TlsClientTests.Credential(credential), serverName: name);

        /// <summary>Its connection.</summary>
        public H3Client Wire { get; }

        /// <summary>The sessions that it was given tickets for.</summary>
        public List<byte[]> Sessions => Wire.Quic.Connection.Sessions;

        /// <summary>Asks for a path, whether or not the server is ready to hear it.</summary>
        /// <param name="path">The path.</param>
        public void Ask(string path) => asked.Add((Wire.Send(H3Client.Request("GET", path)), path));

        /// <summary>Its handshake if there was none yet, then each path asked for by itself; every answer has to be right.</summary>
        /// <param name="paths">The paths.</param>
        public void Visit(params string[] paths)
        {
            if (!Wire.Quic.Connected)
            {
                Assert.True(Wire.Connect(), $"closed with 0x{Wire.Closed?.A:x}");
            }

            foreach (string path in paths)
            {
                Ask(path);
                Answered();
            }

            Assert.Equal(asked.Select(a => $"200 {a.Path}"), Answers());
        }

        /// <summary>The answers so far, each its status and its text, in the order of their requests; empty for one that has not come.</summary>
        /// <returns>The answers.</returns>
        public string[] Answers() => [.. asked.Select(a => Wire.Answered(a.Stream) ? $"{Wire.Answer(a.Stream).Code} {Wire.Answer(a.Stream).Text}" : "")];

        /// <summary>Waits for an answer to everything that it asked, or the connection's end.</summary>
        public void Answered() => Wire.Quic.Pump(() => Wire.Closed is not null || asked.All(a => Wire.Answered(a.Stream)), 20_000, "the answers");

        /// <summary>Closes its connection.</summary>
        public void Dispose() => Wire.Dispose();
    }
}

/// <summary>What a connection over QUIC holds for as long as it is open, by what the program said of its client's certificate, counted at the library's own calls (<see cref="OwnHeap"/>): the whole process's, so these run beside no other test.</summary>
[Collection(nameof(SerialCollection))]
public sealed class QuicJudgeMemoryTests
{
    /// <summary>
    /// A connection whose client's certificates are forgotten (HTTPASM_TLS_FORGET) rests with no more than one whose client was never asked for any: what its handshake had was lent, and goes back to the worker. One that is to tell of them still
    /// keeps it, some 260 KiB with the usual limits.
    /// </summary>
    /// <remarks>What earlier tests have left behind counts as well, and may go in the middle of this one: a pool's idle connection that closes after a minute, say. So it was off by 2.5 KiB a connection in one whole run of many (2027-01-01), and it is
    /// measured again then: what the library holds itself is there each time.</remarks>
    [Fact]
    public void WhoForgetsHoldsNoMoreThanWhoNeverAsked()
    {
        Platform.RequireLinuxX64();
        for (int left = 3; ; left--)
        {
            long forgets = Held(TlsEngine.ClientAuthRequire, Native.TlsForget), keeps = Held(TlsEngine.ClientAuthRequire, 0), neverAsked = Held(0, 0);
            if (left > 1 && (keeps - forgets is < 230 << 10 or > 290 << 10 || Math.Abs(forgets - neverAsked) > 1_024))
            {
                continue;
            }

            Assert.InRange(keeps - forgets, 230 << 10, 290 << 10);
            Assert.InRange(forgets - neverAsked, -1_024, 1_024);
            return;
        }
    }

    /// <summary>What a resting connection holds.</summary>
    /// <param name="asks">Whether the server asks for a certificate: HTTPASM_TLS_CLIENT_AUTH_*, or 0.</param>
    /// <param name="flags">What the program's answer says beside yes.</param>
    /// <returns>The octets.</returns>
    private static unsafe long Held(uint asks, uint flags)
    {
        const int connections = 40;
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn, tlsSettings: c => c->Flags |= asks);
        using var judge = new TlsJudge { Verdict = q => q.Answer(flags: flags) == 0 ? Native.TlsLater : 80 };
        TestServer.OptionsEdit over = quic.Options();
        using var server = new TestServer(static x => x.Respond(200, x.Target), workers: 1, edit: (ref ServerOptions o) =>
        {
            over(ref o);
            judge.Install(ref o);
        });
        using var heap = new OwnHeap();
        long before = AtRest(heap, 300);
        var clients = new List<QuicJudgeTests.Visitor>();
        try
        {
            for (int i = 0; i < connections; i++)
            {
                var client = new QuicJudgeTests.Visitor(server.Port);
                clients.Add(client);
                client.Visit("/");
                client.Wire.Quic.Run(5);                                // (what it owes the server of acknowledgments)
            }

            Assert.Equal(asks == 0 ? 0 : connections, judge.Questions.Count);
            return (AtRest(heap, 2_000) - before) / connections;        // (a worker keeps the buffers that nobody needs for a second)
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
