using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) When a request goes again of which its server said that it had not processed it (src/HttpAsm/uh2.asm, uh2_unserved) - by REFUSED_STREAM over HTTP/2, by H3_REQUEST_REJECTED over HTTP/3 -: at once behind the first such word,
/// 40 ms behind the second and 160 behind the third, or as soon as that connection takes no more. A server asked four times within a moment says the same four times. How often it is asked at all, and what the request hears in the end, are
/// <see cref="UpstreamH2Tests"/>' and <see cref="UpstreamH3Tests"/>'.
/// </summary>
/// <remarks>A busy machine makes a pause longer, and now and then a little shorter, for the worker goes by the time at which its turn began. So the middle one of five rounds is asked for how long a pause was, and the best one where only "soon" matters.</remarks>
[Trait("Heap", "checked")]                                                  // again under the checked allocator of glibc (run_heap): a request that waits lies on a list, and a cancel, a GOAWAY and the end of the worker each take it off
public sealed class UpstreamRefusalTests
{
    /// <summary>What the pauses are at the least, ms: 40 and 160, less a step of the worker's clock, which the kernel moves on every 4 ms (CLOCK_MONOTONIC_COARSE).</summary>
    private const int Second = 35, Third = 155;

    /// <summary>How often a test asks for its best round, or for the middle one.</summary>
    private const int Rounds = 5;

    /// <summary>-EAGAIN: the server never processed it. -ECANCELED: its caller, or the worker's end, gave it up.</summary>
    private const int Eagain = -11, Ecanceled = -125;

    /// <summary>What the server does with a request that came.</summary>
    internal enum Does
    {
        /// <summary>Answers it, with the connection's number and the path.</summary>
        Answers,

        /// <summary>The same a while later (<see cref="Server.LateMs"/>): until then its connection has something to do.</summary>
        AnswersLate,

        /// <summary>Says that it did not process it, of this stream alone.</summary>
        Refuses,

        /// <summary>Says nothing yet: that it did not process it comes right behind the next <see cref="RefusesAll"/> on that connection.</summary>
        Waits,

        /// <summary>Refuses it, and then whatever waits for that.</summary>
        RefusesAll,

        /// <summary>Refuses it, and says 20 ms later that it takes nothing more on this connection.</summary>
        RefusesAndLeaves,

        /// <summary>Says that it takes nothing more on this connection, this request included.</summary>
        Leaves,
    }

    /// <summary>A request as the server saw it come.</summary>
    /// <param name="Connection">The connection, from 1.</param>
    /// <param name="Path">Its path.</param>
    /// <param name="Time">How often that path had come by then, this one included.</param>
    /// <param name="At">When, ms of the server's clock.</param>
    /// <param name="Body">Its content.</param>
    internal sealed record Came(int Connection, string Path, int Time, double At, string Body);

    /// <summary>
    /// A server of either protocol that does with each request what its script says, and knows when each came. HTTP/2 in the clear, a thread for each connection; HTTP/3 over QUIC on this machine, all on one thread. So a script that takes its time holds up
    /// its connection over HTTP/2, and the whole server over HTTP/3.
    /// </summary>
    internal sealed class Server : IDisposable
    {
        /// <summary>The server's clock.</summary>
        private readonly Stopwatch clock = Stopwatch.StartNew();

        /// <summary>What came, in order, under its own lock: an HTTP/2 connection has a thread each.</summary>
        private readonly List<Came> came = [];

        /// <summary>What is done with each.</summary>
        private readonly Func<Came, Does> script;

        /// <summary>The late answers under way.</summary>
        private readonly ConcurrentQueue<Task> late = new();

        /// <summary>The origin over HTTP/2, or null.</summary>
        private readonly RawH2Origin? h2;

        /// <summary>The origin over HTTP/3 and its clients' configuration, or null.</summary>
        private readonly RawH3Origin? h3;

        /// <summary>What an upstream to it over HTTP/3 needs, or null.</summary>
        private readonly H3UpstreamConfig? quic;

        /// <summary>What an HTTP/3 connection owes, by its number: the streams that are answered late, and those that wait to be refused. The origin's thread alone.</summary>
        private readonly Dictionary<int, (List<ulong> Late, List<ulong> Waiting)> owed = [];

        /// <summary>Starts it.</summary>
        /// <param name="quic">Over HTTP/3 rather than HTTP/2.</param>
        /// <param name="script">What it does with a request. Runs on the thread of the request's connection.</param>
        internal Server(bool quic, Func<Came, Does> script)
        {
            this.script = script;
            if (quic)
            {
                this.quic = new H3UpstreamConfig();
                h3 = new RawH3Origin(Take, RawH3Origin.NoSettings);
            }
            else
            {
                h2 = new RawH2Origin(Serve);
            }
        }

        /// <summary>How much later a late answer goes, ms.</summary>
        internal int LateMs { get; init; } = 400;

        /// <summary>When each connection was told that nothing more is taken there, by its number.</summary>
        internal ConcurrentDictionary<int, double> Left { get; } = new();

        /// <summary>What the clock says, ms.</summary>
        internal double Now => clock.Elapsed.TotalMilliseconds;

        /// <summary>The requests for a path that came so far.</summary>
        /// <param name="path">The path.</param>
        /// <returns>Them, in order.</returns>
        internal Came[] Of(string path)
        {
            lock (came)
            {
                return [.. came.Where(c => c.Path == path)];
            }
        }

        /// <summary>Waits until a path came a number of times.</summary>
        /// <param name="path">The path.</param>
        /// <param name="times">How often.</param>
        /// <returns>The last of them.</returns>
        internal Came Await(string path, int times)
        {
            Assert.True(SpinWait.SpinUntil(() => Of(path).Length >= times, 20_000), $"{path} came {Of(path).Length} times, not {times}");
            return Of(path)[times - 1];
        }

        /// <summary>An upstream whose one member it is.</summary>
        /// <param name="change">Changes the options (null: as they are).</param>
        /// <returns>The upstream, the caller's to destroy.</returns>
        internal nint Upstream(Func<UpstreamOptions, UpstreamOptions>? change = null) => quic is null ? UpstreamH2Tests.Upstream(h2!.Port, change) : quic.Upstream(h3!.Port, change);

        /// <summary>Fails the test with what a thread of the server's met, if anything.</summary>
        internal void AssertNoFailures()
        {
            Task.WaitAll([.. late], TestContext.Current.CancellationToken);
            h2?.AssertNoFailures();
            h3?.AssertNoFailure();
        }

        /// <summary>Ends it, and every connection.</summary>
        public void Dispose()
        {
            h2?.Dispose();
            h3?.Dispose();
            quic?.Dispose();
        }

        /// <summary>Notes a request, and asks the script.</summary>
        /// <param name="connection">Its connection.</param>
        /// <param name="path">Its path.</param>
        /// <param name="body">Its content.</param>
        /// <returns>What to do.</returns>
        private Does Judge(int connection, string path, byte[] body)
        {
            Came now;
            lock (came)
            {
                now = new Came(connection, path, came.Count(c => c.Path == path) + 1, Now, Encoding.Latin1.GetString(body));
                came.Add(now);
            }

            return script(now);
        }

        /// <summary>Has an answer go <see cref="LateMs"/> from now, on a thread of its own.</summary>
        /// <param name="answer">Sends it.</param>
        private void Later(Action answer) => late.Enqueue(Task.Run(async () =>
        {
            await Task.Delay(LateMs);
            answer();
        }));

        /// <summary>One connection over HTTP/2, on its thread.</summary>
        /// <param name="peer">The connection.</param>
        /// <param name="number">Its number.</param>
        private void Serve(H2Peer peer, int number)
        {
            int lateOnes = 0;                                               // (the highest stream that is answered late: a GOAWAY counts it in)
            var waiting = new List<int>();
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                string path = request.Pseudo(":path")!;
                int stream = request.Stream;
                byte[] answer = Encoding.Latin1.GetBytes($"{number} {path}");
                Does does = Judge(number, path, request.Body);
                switch (does)
                {
                    case Does.Answers:
                        peer.Respond(stream, 200, answer);
                        continue;
                    case Does.AnswersLate:
                        lateOnes = stream;
                        Later(() => peer.Respond(stream, 200, answer));
                        continue;
                    case Does.Waits:
                        waiting.Add(stream);
                        continue;
                    case Does.Leaves:
                        break;
                    default:
                        foreach (int refused in does == Does.RefusesAll ? [stream, .. waiting] : new[] { stream })
                        {
                            peer.SendU32(H2Peer.RstStream, refused, H2Peer.RefusedStream);
                        }

                        if (does != Does.RefusesAndLeaves)
                        {
                            continue;
                        }

                        Pause.AtLeast(20);
                        break;
                }

                Left[number] = Now;
                peer.SendGoAway(lateOnes, H2Peer.NoError);
                peer.WaitForClose();
                return;
            }
        }

        /// <summary>One request over HTTP/3, on the origin's thread.</summary>
        /// <param name="peer">Its connection.</param>
        /// <param name="request">The request.</param>
        private void Take(H3Peer peer, H3ScriptRequest request)
        {
            int number = peer.Number;
            ulong stream = request.Stream;
            byte[] answer = Encoding.Latin1.GetBytes($"{number} {request.Path}");
            if (!owed.TryGetValue(number, out (List<ulong> Late, List<ulong> Waiting) mine))
            {
                owed.Add(number, mine = ([], []));
            }

            Does does = Judge(number, request.Path, request.Body);
            switch (does)
            {
                case Does.Answers:
                    peer.Answer(stream, answer);
                    return;
                case Does.AnswersLate:
                    mine.Late.Add(stream);
                    Later(() => h3!.Do(p => p.Answer(stream, answer), number));
                    return;
                case Does.Waits:
                    mine.Waiting.Add(stream);
                    return;
                case Does.Leaves:
                    break;
                default:
                    foreach (ulong refused in does == Does.RefusesAll ? [stream, .. mine.Waiting] : new[] { stream })
                    {
                        peer.Connection.ResetStream(refused, H3Codes.RequestRejected);
                    }

                    if (does != Does.RefusesAndLeaves)
                    {
                        return;
                    }

                    peer.Flush();
                    Pause.AtLeast(20);
                    break;
            }

            Left[number] = Now;
            peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, mine.Late.Count == 0 ? 0 : mine.Late.Max() + 4), fin: false);
        }
    }

    /// <summary>The time between each coming of a path and the next.</summary>
    /// <param name="came">The comings, in order.</param>
    /// <returns>One less than they are.</returns>
    private static double[] Between(Came[] came) => [.. came.Zip(came.Skip(1), (a, b) => b.At - a.At)];

    /// <summary>The middle one of each time over the rounds.</summary>
    /// <param name="rounds">The rounds, each with as many times.</param>
    /// <returns>As many.</returns>
    private static double[] Middle(List<double[]> rounds) => [.. Enumerable.Range(0, rounds[0].Length).Select(i => rounds.Select(r => r[i]).Order().ElementAt(rounds.Count / 2))];

    /// <summary>Times as a failure shows them.</summary>
    /// <param name="times">The times, ms.</param>
    /// <returns>The text.</returns>
    private static string Show(IEnumerable<double> times) => string.Join(", ", times.Select(t => t.ToString("F1", CultureInfo.InvariantCulture)));

    /// <summary>
    /// A server that refuses a request for good is asked four times: twice at once, then after 40 ms and after 160 more, and the request ends. Its content is whole each time. No pause is longer than that either: not the quarter of a second after which
    /// whoever waits for a connection is tried again.
    /// </summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AsksLaterEachTime(bool quic)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, _ => Does.Refuses);
        using var engine = new H2Engine();
        nint upstream = server.Upstream();
        try
        {
            double[] pauses = [];
            for (int attempt = 0; attempt < 10 && !Right(pauses); attempt++)    // (a busy machine draws out even the middle one of five rounds; a client whose pauses are others has them in every attempt)
            {
                var rounds = new List<double[]>();
                for (int round = attempt * Rounds; round < (attempt + 1) * Rounds; round++)
                {
                    H2Call call = engine.Send(upstream, "POST", $"/{round}", "content"u8.ToArray());
                    call.Wait();
                    Assert.Equal(Eagain, call.Error);
                    Came[] came = server.Of($"/{round}");
                    Assert.Equal(Enumerable.Repeat("content", 4), came.Select(c => c.Body));
                    rounds.Add(Between(came));
                }

                pauses = Middle(rounds);
            }

            Assert.True(Right(pauses), $"asked again after {Show(pauses)} ms");
            server.AssertNoFailures();

            static bool Right(double[] pauses) => pauses is [< Second, >= Second and < 3 * Second, >= Third and < 3 * Third / 2];
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server says a while after its third refusal that it takes nothing more on this connection: the request, which waits to ask it once more, goes over another at once and is answered there. It does so whether the old connection carries another
    /// request yet or closes, and with one connection allowed as with many.
    /// </summary>
    /// <param name="quic">Over HTTP/3.</param>
    /// <param name="busy">The old connection carries another request, whose answer comes long after that.</param>
    /// <param name="limited">The upstream may have one connection.</param>
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    [InlineData(false, true, true)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(true, true, true)]
    public void GoesElsewhereOnceTheServerLeaves(bool quic, bool busy, bool limited)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, came => came.Path.StartsWith("/late/", StringComparison.Ordinal) ? Does.AnswersLate : came.Time switch { < 3 => Does.Refuses, 3 => Does.RefusesAndLeaves, _ => Does.Answers });
        double best = Best(server, busy, limited);
        Assert.True(best < 100, $"it went {best:F1} ms after the server had left, at the best");     // (its pause had 139 ms to go)
    }

    /// <summary>
    /// A server whose third refusal is a GOAWAY that leaves the request out: there is nothing to wait for, and it goes over another connection at once, though the old one carries another request for a while yet.
    /// </summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PausesNotWhereTheServerLeavesItOut(bool quic)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, came => came.Path.StartsWith("/late/", StringComparison.Ordinal) ? Does.AnswersLate : came.Time switch { < 3 => Does.Refuses, 3 => Does.Leaves, _ => Does.Answers });
        double best = Best(server, busy: true, limited: false);
        Assert.True(best < 100, $"it went {best:F1} ms after the server had left, at the best");     // (its pause would be 160 ms)
    }

    /// <summary>Has a request refused three times over a connection that the server leaves then, and answered over the next one, a few rounds.</summary>
    /// <param name="server">The server, with a script that does so.</param>
    /// <param name="busy">A request for /late/ is on the connection before it, and answered in the end.</param>
    /// <param name="limited">The upstream may have one connection.</param>
    /// <returns>How long after the server had left the old connection the request came over the new one: the best round, ms.</returns>
    private static double Best(Server server, bool busy, bool limited)
    {
        using var engine = new H2Engine();
        nint upstream = server.Upstream(limited ? o => o with { MaxConnections = 1 } : null);
        try
        {
            double best = double.MaxValue;
            for (int round = 1; round <= Rounds; round++)
            {
                H2Call? late = null;
                if (busy)
                {
                    late = engine.Send(upstream, "GET", $"/late/{round}");
                    server.Await($"/late/{round}", 1);
                }

                H2Call call = engine.Send(upstream, "POST", $"/{round}", "content"u8.ToArray());
                call.Wait();
                late?.Wait();
                Came[] came = server.Of($"/{round}");
                double left = 0;
                Assert.True(came.Length >= 3 && server.Left.TryGetValue(came[2].Connection, out left), $"round {round} ended with {call.Error} \"{call.BodyText}\": it had come over connection "
                    + $"{string.Join(", ", came.Select(c => $"{c.Connection} at {c.At:F0} ms"))}, and the server had left {string.Join(", ", server.Left.OrderBy(l => l.Key).Select(l => $"{l.Key} at {l.Value:F0} ms"))}");
                int first = came[0].Connection;                             // (the round's own number, but where a busy machine had a dial given up before)
                Assert.Equal(busy ? $"{first} /late/{round}" : null, late?.BodyText);
                if (left - came[2].At >= Third || (call.Error == Eagain && came.Length == 4))
                {
                    // (a busy machine: the server left, or its client heard of that, when the pause was over already, and the fourth try was refused as well. A client that never goes elsewhere has every round
                    // end so, and no best one)
                    continue;
                }

                Assert.Equal((0, $"{first + 1} /{round}"), (call.Error, call.BodyText));
                Assert.Equal([first, first, first, first + 1], came.Select(c => c.Connection));
                best = Math.Min(best, came[3].At - left);
            }

            server.AssertNoFailures();
            return best;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A server that takes no request on any connection, and says so by GOAWAY: the request goes over the next one at once each time, for that one was never asked. Four connections, and it ends.</summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TriesFourConnectionsAtOnce(bool quic)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, _ => Does.Leaves);
        using var engine = new H2Engine();
        nint upstream = server.Upstream();
        try
        {
            double best = double.MaxValue;
            for (int round = 0; round < Rounds; round++)
            {
                H2Call call = engine.Send(upstream, "GET", $"/{round}");
                call.Wait();
                Assert.Equal(Eagain, call.Error);
                Came[] came = server.Of($"/{round}");
                Assert.Equal(Enumerable.Range((4 * round) + 1, 4), came.Select(c => c.Connection));
                best = Math.Min(best, came[3].At - came[0].At);
            }

            Assert.True(best < Third, $"three connections more took {best:F1} ms at the best");           // (the pauses would be 200)
            server.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Nor is there anything to wait for where this side retired the connection: its lifetime is over, a request that came since has another, and what the old one refuses for the third time goes over that at once. The old one carries another request yet,
    /// and the new one's lifetime is over long after that: either's end would send whoever waits.
    /// </summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PausesNotWhereItsConnectionHadItsTime(bool quic)
    {
        Platform.RequireLinuxX64();
        double refused = 0;
        using var server = new Server(quic, came =>
        {
            if (came.Path.StartsWith("/late/", StringComparison.Ordinal))
            {
                return Does.AnswersLate;
            }

            if (!came.Path.StartsWith("/kept/", StringComparison.Ordinal) || came.Time == 4)
            {
                return Does.Answers;
            }

            if (came.Time == 3)
            {
                Pause.AtLeast(450);                                         // (meanwhile its connection's lifetime ends, and the next request comes, which has a connection of its own)
                refused = came.At + 450;
            }

            return Does.Refuses;
        }) { LateMs = 900 };
        using var engine = new H2Engine();
        double best = double.MaxValue;
        for (int round = 0, judged = 0; judged < 3; round++)
        {
            Assert.True(round < 3 * Rounds, $"{judged} of {round} rounds had both requests on one connection");
            nint upstream = server.Upstream(o => o with { LifetimeMs = 400 });      // (one of its own: a connection of the last round's might have a little of its lifetime left)
            try
            {
                H2Call late = engine.Send(upstream, "GET", $"/late/{round}");
                server.Await($"/late/{round}", 1);
                H2Call kept = engine.Send(upstream, "GET", $"/kept/{round}");
                Came third = server.Await($"/kept/{round}", 3);
                Pause.AtLeast(410);
                H2Call next = engine.Send(upstream, "GET", $"/next/{round}");
                next.Wait();
                kept.Wait();
                Came fourth = server.Await($"/kept/{round}", 4);
                late.Wait();                                                // (long after that)
                Assert.Equal((0, 0, 0), (next.Error, kept.Error, late.Error));
                if (late.BodyText != $"{third.Connection} /late/{round}")
                {
                    continue;                                               // (a busy machine: the lifetime was over before the third try, which had another connection then)
                }

                Assert.NotEqual(third.Connection, fourth.Connection);
                best = Math.Min(best, fourth.At - refused);
                judged++;
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }

        Assert.True(best < 100, $"it went {best:F1} ms after the refusal at the best");                   // (its pause would be 160 ms)
        server.AssertNoFailures();
    }

    /// <summary>A request that is cancelled while it waits to ask once more ends then, with -ECANCELED, and is not sent again. The next one goes over the same connection.</summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsWhenItIsCancelledMeanwhile(bool quic)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, came => came.Path == "/next" ? Does.Answers : Does.Refuses);
        using var engine = new H2Engine();
        nint upstream = server.Upstream();
        try
        {
            bool sure = false;
            for (int round = 0; round < 60 && !sure; round++)
            {
                H2Call call = engine.Send(upstream, "GET", $"/{round}");
                double refused = server.Await($"/{round}", 3).At;
                Pause.AtLeast(20);
                Assert.Equal(0, engine.Cancel(call));
                call.Wait();
                sure = server.Now - refused < Third;                        // (else the machine was away for that long, and the round says nothing)
                if (sure)
                {
                    Assert.Equal(Ecanceled, call.Error);
                    Pause.AtLeast(200);
                    Assert.Equal(3, server.Of($"/{round}").Length);
                }
            }

            Assert.True(sure, "no cancel ended a request before its time to ask again had come");
            H2Call next = engine.Send(upstream, "GET", "/next");
            next.Wait();
            Assert.Equal((0, "1 /next"), (next.Error, next.BodyText));
            server.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>The worker stops while a request waits there to ask once more: it hears -ECANCELED then, once, and nothing of it stays.</summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsWithItsWorker(bool quic)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, _ => Does.Refuses);
        nint upstream = server.Upstream();
        try
        {
            bool sure = false;
            for (int round = 0; round < 60 && !sure; round++)
            {
                using var engine = new H2Engine();
                H2Call call = engine.Send(upstream, "GET", $"/{round}");
                double refused = server.Await($"/{round}", 3).At;
                Pause.AtLeast(20);
                Native.ServerStop(engine.Server);
                call.Wait();
                sure = server.Now - refused < Third;
                if (sure)
                {
                    Assert.Equal((Ecanceled, 3), (call.Error, server.Of($"/{round}").Length));
                }
            }

            Assert.True(sure, "no stop ended a request before its time to ask again had come");
            server.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Two requests wait in one pool, one of them for less time than the other: it goes when its own time has come, and the other waits on for its own, whichever began to wait first.
    /// </summary>
    /// <param name="quic">Over HTTP/3.</param>
    /// <param name="longFirst">The one that waits 160 ms was there before the one that waits 40; else it comes to wait right behind that one, whose word comes first. (Over HTTP/3 the two words leave together, in whichever order QUIC takes them.)</param>
    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public void KeepsEachToItsOwnTime(bool quic, bool longFirst)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, came => longFirst ? Does.Refuses : (came.Path[1], came.Time) switch { ('l', 3) => Does.Waits, ('s', 2) => Does.RefusesAll, _ => Does.Refuses });
        using var engine = new H2Engine();
        nint upstream = server.Upstream();
        try
        {
            var rounds = new List<double[]>();
            for (int round = 0; round < Rounds; round++)
            {
                H2Call one = engine.Send(upstream, "GET", $"/long/{round}");
                server.Await($"/long/{round}", 3);                          // (refused, it waits 160 ms from here on; else once the other one hears its second refusal)
                H2Call two = engine.Send(upstream, "GET", $"/short/{round}");
                one.Wait();
                two.Wait();
                Came[] first = server.Of($"/long/{round}"), second = server.Of($"/short/{round}");
                Assert.Equal((Eagain, Eagain, 4, 4), (one.Error, two.Error, first.Length, second.Length));
                rounds.Add([first[3].At - (longFirst ? first[2] : second[1]).At, second[2].At - second[1].At, second[3].At - second[2].At]);
            }

            double[] pauses = Middle(rounds);
            Assert.True(pauses is [>= Third, >= Second and < 100, >= Third], $"the first one waited {pauses[0]:F1} ms, the second {pauses[1]:F1} and then {pauses[2]:F1}");
            server.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// No pause is as long as the time that a request may look for a server at all (try_duration_ms): where one would be, the request goes at once, as if there were none. It is asked four times all the same.
    /// </summary>
    /// <param name="quic">Over HTTP/3.</param>
    /// <param name="window">try_duration_ms.</param>
    /// <param name="pauses">It is long enough for the first pause, of 40 ms.</param>
    [Theory]
    [InlineData(false, 40, false)]
    [InlineData(false, 160, true)]
    [InlineData(true, 40, false)]
    [InlineData(true, 160, true)]
    public void TakesNoPauseAsLongAsItsWindow(bool quic, int window, bool pauses)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, _ => Does.Refuses);
        using var engine = new H2Engine();
        nint upstream = server.Upstream(o => o with { TryDurationMs = (uint)window });
        try
        {
            var rounds = new List<double[]>();
            for (int round = 0; round < Rounds; round++)
            {
                H2Call call = engine.Send(upstream, "GET", $"/{round}");
                call.Wait();
                Assert.Equal(Eagain, call.Error);
                rounds.Add(Between(server.Of($"/{round}")));
                Assert.Equal(3, rounds[^1].Length);
            }

            double[] between = Middle(rounds);
            Assert.True(between[2] < Second && between[1] >= Second == pauses, $"asked again after {Show(between)} ms");
            server.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A turn that comes late takes no try from a request: its window (250 ms here) begins with its own time to ask again, not with the refusal. The worker is held in a callback from the 100th to the 300th ms behind the refusal, and the request's time is
    /// the 160th. (How long the worker sleeps then it counts from that long turn's beginning: over HTTP/2, where nothing else wakes it, the request goes at the 360th.)
    /// </summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LosesNoTryToALateTurn(bool quic)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, came => came.Time < 4 ? Does.Refuses : Does.Answers);
        using var engine = new H2Engine();
        nint upstream = server.Upstream(o => o with { TryDurationMs = 250 });
        try
        {
            bool shown = false;
            for (int round = 0; round < 60 && !shown; round++)
            {
                H2Call call = engine.Send(upstream, "GET", $"/{round}");
                double refused = server.Await($"/{round}", 3).At, begun;
                Pause.AtLeast(100);
                using (engine.Gather())
                {
                    begun = server.Now - refused;
                    Pause.AtLeast(200);
                }

                call.Wait();

                // One such round is the proof: a window that began with the refusal ends within the hold, provided that this began before the request's time. A round without a fourth try says nothing: a busy machine wakes the worker
                // so late behind the hold, where it sleeps once more, that the right window is over too.
                shown = begun < 150 && (call.Error, call.BodyText, server.Of($"/{round}").Length) == (0, $"1 /{round}", 4);
            }

            Assert.True(shown, "in none of 60 rounds did the request go for a fourth time behind the long turn");
            server.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>The worker sleeps while a request waits there for its time, and once it is over: a moment that is past and still stands in the pool would have it look at that again and again, for as long as the pool lives.</summary>
    /// <param name="quic">Over HTTP/3.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesItsWorkerAsleep(bool quic)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(quic, came => came.Path == "/first" ? Does.Answers : Does.Refuses);
        using var engine = new H2Engine();
        nint upstream = server.Upstream();
        try
        {
            int worker = 0;
            engine.Send(upstream, "GET", "/first", then: _ => worker = Native.Gettid()).Wait();
            H2Call call = engine.Send(upstream, "GET", "/");
            server.Await("/", 3);
            long before = Ticks(worker);
            Pause.AtLeast(120);
            long waiting = Ticks(worker) - before;
            call.Wait();
            before = Ticks(worker);
            Pause.AtLeast(300);
            long over = Ticks(worker) - before;
            Assert.True(waiting <= 4 && over <= 5, $"the worker took {waiting}0 of 120 ms while the request waited, and {over}0 of 300 when it was over");
            server.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A thread's CPU time so far.</summary>
    /// <param name="thread">Its kernel ID.</param>
    /// <returns>User and system time, in hundredths of a second (proc(5): utime and stime, the 12th and 13th words after the name).</returns>
    private static long Ticks(int thread)
    {
        string stat = File.ReadAllText($"/proc/self/task/{thread}/stat");
        string[] words = stat[(stat.LastIndexOf(')') + 2)..].Split(' ');
        return long.Parse(words[11], CultureInfo.InvariantCulture) + long.Parse(words[12], CultureInfo.InvariantCulture);
    }
}
