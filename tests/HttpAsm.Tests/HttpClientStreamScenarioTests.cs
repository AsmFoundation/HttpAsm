using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) <see cref="HttpClientScenarioTests"/> where requests share a connection: over HTTP/2 and HTTP/3, several at the same time, against a server that answers before a request has come whole, breaks answers off, turns
/// requests away or says nothing more, and a program that gives requests up at every point there is - while they wait for a stream, for an answer, in the middle of one -, alone or all of them in the same moment. .NET's handler runs a
/// scenario over HTTP/2, and ours has to come to the same over HTTP/2 and over HTTP/3: each request that the server looked at, what the program got of each, and how each stream ended.
/// </summary>
/// <remarks>
/// <para>
/// Everything a scenario says is said of one request at a time, for the order in which requests that go together come, are answered and end is another one in each run. So each of them has a place of its own on the server
/// (<c>/0/</c>, <c>/1/</c>, ...), where its redirects stay, its cookies belong and its credentials are asked for; the requests of a round go together, and the next round begins when they are over. What a request finds there goes by its
/// target and by how often that was asked for before.
/// </para>
/// <para>
/// .NET's own HTTP/3 is no measure here: it needs msquic, which few machines have. What a program may notice is the same over both protocols, but for the version's number, and that is what is held.
/// </para>
/// <para>
/// HTTPASM_STREAM_SCENARIOS=FROM:COUNT has the first case run these in place of its own, and the others none.
/// </para>
/// </remarks>
public sealed partial class HttpClientStreamScenarioTests : IDisposable
{
    /// <summary>Scenarios in one case of the suite, and how many of them run at the same time: most of a scenario's time is waiting.</summary>
    private const int InACase = 30, AtOnce = 8;

    /// <summary>The user every server here knows.</summary>
    private const string User = "ada", Password = "open sesame";

    /// <summary>What the server shows over HTTP/3.</summary>
    private readonly TlsTestPki pki = new();

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>What a Digest answer says: its cnonce is another one each time, and its parameters stand in an order of each handler's own.</summary>
    /// <returns>The pattern: group value.</returns>
    [GeneratedRegex(@"(?<=\n  authorization: Digest )(?<value>.*)$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex DigestValue();

    /// <summary>Frees the certificates.</summary>
    public void Dispose() => pki.Dispose();

    /// <summary>Scenarios, each on a server of its own: .NET's handler over HTTP/2, then ours over HTTP/2 and over HTTP/3.</summary>
    /// <param name="part">Which: this many times <see cref="InACase"/> and the ones behind.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public async Task OursDoesAsDotNets(int part)
    {
        Platform.RequireLinuxX64();
        (int from, int count) = (part * InACase, InACase);
        if (Environment.GetEnvironmentVariable("HTTPASM_STREAM_SCENARIOS") is { } others)
        {
            if (part > 0)
            {
                return;                                                     // (the first case runs them all)
            }

            int[] range = [.. others.Split(':').Select(n => int.Parse(n, CultureInfo.InvariantCulture))];
            (from, count) = (range[0], range[1]);
        }

        var differences = new SortedDictionary<int, string>();
        await Parallel.ForEachAsync(Enumerable.Range(from, count), new ParallelOptions { MaxDegreeOfParallelism = AtOnce, CancellationToken = Ends }, async (seed, _) =>
        {
            if (await new Scenario(seed, pki).DifferenceAsync() is { } difference)
            {
                lock (differences)
                {
                    differences.Add(seed, difference);
                }
            }
        });
        Assert.True(differences.Count == 0, $"{differences.Count} of {count} scenarios differ:\n{string.Join("\n", differences.Values)}");
    }

    /// <summary>The generator can tell a difference: a handler that is given another setting is found out by some scenario of a case.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsAHandlerThatDoesOtherwise()
    {
        Platform.RequireLinuxX64();
        (string What, Action<HttpAsm.Net.Http.HttpAsmClientOptions> Otherwise)[] others =
        [
            ("keeps no cookies", options => options.Cookies = null),
            ("follows no redirects", options => options.MaxRedirects = 0),
            ("answers no challenge", options => options.Credentials = null),
            ("undoes no coding", options => options.Decompression = DecompressionMethods.None),
        ];
        foreach ((string what, Action<HttpAsm.Net.Http.HttpAsmClientOptions> otherwise) in others)
        {
            int seed = 0;
            while (await new Scenario(seed, pki).DifferenceAsync(otherwise) is null)
            {
                Assert.True(++seed < InACase, $"a handler that {what} passes a whole case's scenarios");
            }
        }
    }

    /// <summary>How a program's request has its content.</summary>
    private enum Kind
    {
        /// <summary>It has none.</summary>
        None,

        /// <summary>A text, with its type and charset.</summary>
        Text,

        /// <summary>Octets without a type.</summary>
        Octets,

        /// <summary>A form.</summary>
        Form,

        /// <summary>A form in parts.</summary>
        Parts,

        /// <summary>A content of the program's own, which writes itself piece by piece and says how long it is.</summary>
        Pieces,

        /// <summary>One that does not say so.</summary>
        Unknown,

        /// <summary>One that fails when half of it is written.</summary>
        Failing,
    }

    /// <summary>What a program does with an answer, and with a request that it gives up.</summary>
    private enum Reading
    {
        /// <summary>It waits for all of it before it looks at anything.</summary>
        Whole,

        /// <summary>It reads the content whole, once it saw the head.</summary>
        AfterTheHead,

        /// <summary>It reads by the stream, a few octets at a time.</summary>
        ByTheStream,

        /// <summary>It looks at the head and drops the rest.</summary>
        NotAtAll,

        /// <summary>It waits for an answer that does not come, and cancels.</summary>
        GivesUpWaiting,

        /// <summary>It waits for all of an answer that stops in the middle, and cancels.</summary>
        GivesUpWhole,

        /// <summary>It reads as much as comes of an answer that stops in the middle, waits for more, and cancels that read.</summary>
        GivesUpReading,

        /// <summary>It reads as much as comes, and drops the answer.</summary>
        DropsIt,

        /// <summary>It cancels while the request waits for a stream, which another request has: the server never hears of it.</summary>
        GivesUpInTheQueue,
    }

    /// <summary>A request of the program's.</summary>
    /// <param name="Method">Its method.</param>
    /// <param name="Target">Its path and query behind its place on the server, perhaps with a fragment.</param>
    /// <param name="Content">What it carries.</param>
    /// <param name="Length">How much of that.</param>
    /// <param name="Fields">Fields of its own.</param>
    /// <param name="Reading">What becomes of its answer.</param>
    private sealed record Ask(string Method, string Target, Kind Content, int Length, (string Name, string Value)[] Fields, Reading Reading)
    {
        /// <summary>The program gives it up, where the server gives it the occasion.</summary>
        public bool GivesUp => Reading >= Reading.GivesUpWaiting;
    }

    /// <summary>Requests that go at the same time.</summary>
    /// <param name="Asks">They.</param>
    /// <param name="Gathers">The server answers none of them before all are there.</param>
    /// <param name="AtOnce">The program gives up in one moment what it gives up: once every other request is over.</param>
    /// <param name="Queues">The first has the only stream that the server allows, and the others wait for it until they are given up.</param>
    private sealed record Round(Ask[] Asks, bool Gathers, bool AtOnce, bool Queues);

    /// <summary>What server and program have to tell each other about a round while a scenario runs once.</summary>
    /// <param name="round">The round.</param>
    private sealed class Talk(Round round)
    {
        /// <summary>For each request: the server goes no further with it.</summary>
        private readonly TaskCompletionSource[] held = [.. round.Asks.Select(_ => Signal())];

        /// <summary>For each request: the program has what it needs before the server may break the answer off.</summary>
        private readonly TaskCompletionSource[] ready = [.. round.Asks.Select(_ => Signal())];

        /// <summary>Told once <see cref="left"/> is 0.</summary>
        private readonly TaskCompletionSource all = Signal();

        /// <summary>The requests that came at least once.</summary>
        private readonly HashSet<int> came = [];

        /// <summary>The requests that are neither over nor as far as they go before they are given up.</summary>
        private int left = round.Asks.Length;

        /// <summary>The requests that go together.</summary>
        public Round Round => round;

        /// <summary>A signal whose hearer runs somewhere else: whoever gives it is in the middle of the server's work.</summary>
        /// <returns>The signal.</returns>
        private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The server's word that it goes no further with a request.</summary>
        /// <param name="index">The request's.</param>
        /// <returns>The signal.</returns>
        public TaskCompletionSource Held(int index) => held[index];

        /// <summary>The program's word that an answer may break off.</summary>
        /// <param name="index">The request's.</param>
        /// <returns>The signal.</returns>
        public TaskCompletionSource Ready(int index) => ready[index];

        /// <summary>Whether a request's answer may begin: at once, or when the round's requests are all there.</summary>
        /// <param name="index">The request.</param>
        /// <returns>Whether it may.</returns>
        public bool MayBegin(int index)
        {
            lock (came)
            {
                came.Add(index);
                // (one whose content fails may never be sent)
                return !round.Gathers || came.Count + round.Asks.Where((ask, i) => ask.Content == Kind.Failing && !came.Contains(i)).Count() == round.Asks.Length;
            }
        }

        /// <summary>One request more is over, or as far as it goes before it is given up.</summary>
        public void OneLess()
        {
            if (Interlocked.Decrement(ref left) == 0)
            {
                all.SetResult();
            }
        }

        /// <summary>Every request of the round is as far.</summary>
        /// <returns>The signal's task.</returns>
        public Task AllAsync() => all.Task;
    }

    /// <summary>A scenario: all that a number says.</summary>
    private sealed class Scenario
    {
        /// <summary>How the target of a request begins, behind its place, whose content fails.</summary>
        private const string Fails = "fails-";

        /// <summary>The field by which a request says which of the rounds it belongs to, from 0. (The server may see its head when the next round goes on: one whose content fails is over for the program as soon as it does.)</summary>
        private const string RoundField = "x-round";

        /// <summary>Targets behind a request's place.</summary>
        private static readonly string[] Targets = ["", "a", "a/b", "c?x=1", "d%2Fe", "f.html"];

        /// <summary>Fields that an answer may have besides the ones that mean something here.</summary>
        private static readonly (string, string)[] Fields =
        [
            ("server", "scripted/2.0 (Linux)"), ("date", "Thu, 24 Dec 2026 10:00:00 GMT"), ("cache-control", "no-store, max-age=0"), ("cache-control", "private"), ("vary", "accept-encoding"), ("vary", "cookie"), ("etag", "\"abc\""),
            ("etag", "W/\"d\""), ("x-empty", ""), ("x-one", "1"), ("x-one", "2"), ("x-colon", "a:b:c"), ("age", "12"), ("allow", "GET, HEAD"), ("allow", "POST"), ("content-language", "en, de"), ("content-type", "text/plain; charset=utf-8"),
            ("content-type", "application/json"), ("expires", "0"), ("expires", "Thu, 24 Dec 2026 10:00:00 GMT"), ("last-modified", "Thu, 24 Dec 2026 10:00:00 GMT"), ("link", "</style.css>; rel=preload"), ("retry-after", "3"),
            ("via", "2 one"), ("content-disposition", "attachment; filename=\"a b.txt\""), ("content-location", "/else"), ("accept-ranges", "bytes"), ("strict-transport-security", "max-age=1"), ("p3p", "CP=\"x\""), ("x-long", new string('l', 5_000)),
        ];

        /// <summary>A cookie's attributes that both stores read alike; PLACE is the request's own.</summary>
        private static readonly string[] CookieAttributes =
        [
            "", "; Path=PLACE", "; Path=PLACE/a", "; path=PLACE/a/b", "; Path=PLACE; Max-Age=3600", "; Path=PLACE; Max-Age=0", "; Path=PLACE; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "; Path=PLACE; HttpOnly; SameSite=Lax",
        ];

        /// <summary>The number.</summary>
        private readonly int seed;

        /// <summary>What a server shows over HTTP/3, and who signed it.</summary>
        private readonly TlsTestPki pki;

        /// <summary>The handler's settings.</summary>
        private readonly Action<SocketsHttpHandler> settings;

        /// <summary>The settings in words.</summary>
        private readonly string said;

        /// <summary>What the server allows.</summary>
        private readonly StreamSettings server;

        /// <summary>The program's requests.</summary>
        private readonly Round[] rounds;

        /// <summary>The paths, behind a request's place, that let only the user in, each with its challenge's scheme.</summary>
        private readonly Dictionary<string, string> guarded = [];

        /// <summary>The handler sends unasked what a place took before.</summary>
        private readonly bool unasked;

        /// <summary>Makes the scenario of a number.</summary>
        /// <param name="seed">The number.</param>
        /// <param name="pki">What a server shows over HTTP/3.</param>
        public Scenario(int seed, TlsTestPki pki)
        {
            this.seed = seed;
            this.pki = pki;
            var random = new Random(seed);
            bool follows = random.Next(8) > 0, cookies = random.Next(6) > 0;
            unasked = random.Next(4) == 0;
            bool many = random.Next(6) == 0;
            int most = Pick(random, 1, 2, 5, 50), who = random.Next(4);
            string password = random.Next(5) == 0 ? "wrong" : Password;
            DecompressionMethods codings = Pick(random, DecompressionMethods.None, DecompressionMethods.GZip, DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli);
            settings = handler =>
            {
                handler.AllowAutoRedirect = follows;
                handler.MaxAutomaticRedirections = most;
                handler.UseCookies = cookies;
                handler.AutomaticDecompression = codings;
                handler.EnableMultipleHttp2Connections = many;
                handler.UseProxy = false;
                handler.PreAuthenticate = unasked;
                handler.Credentials = who switch
                {
                    0 => null,
                    1 => new NetworkCredential(User, password),
                    _ => new Everywhere(new NetworkCredential(User, password)),
                };
            };
            server = new StreamSettings
            {
                MaxStreams = Pick(random, 100, 100, 100, 1, 2, 3),
                Window = Pick(random, 65_535, 65_535, 1 << 20, 16_384, 1_000),
                GrantsLate = random.Next(3) == 0,
                Noisy = random.Next(3) == 0,
                LeavesAfter = random.Next(6) == 0 ? random.Next(1, 8) : 0,
            };
            said = $"redirects {(follows ? most : 0)}, cookies {cookies}, codings {codings}, credentials {who switch { 0 => "none", 1 => "one for all", _ => "by place" }} ({password}), unasked {unasked}, more connections {many}; {server}";

            foreach (string target in Targets)
            {
                if (random.Next(5) == 0)
                {
                    // (PreAuthenticate has Digest's sessions go on here, which .NET's knows for Basic alone)
                    guarded[PathOf(target)] = unasked ? "Basic" : Pick(random, "Basic", "Digest", "Digest SHA-256", "Digest without qop");
                }
            }

            rounds = [.. Enumerable.Range(0, random.Next(1, 4)).Select(round => MakeRound(random, unasked, mayQueue: round > 0 && server is { MaxStreams: 1, LeavesAfter: 0 } && !many))];
        }

        /// <summary>One of several.</summary>
        /// <typeparam name="T">Of what.</typeparam>
        /// <param name="random">Who chooses.</param>
        /// <param name="of">Them; one that is there twice is chosen twice as often.</param>
        /// <returns>The one.</returns>
        private static T Pick<T>(Random random, params ReadOnlySpan<T> of) => of[random.Next(of.Length)];

        /// <summary>A target's path.</summary>
        /// <param name="target">The target.</param>
        /// <returns>What is before its query.</returns>
        private static string PathOf(string target) => target.Split('?')[0];

        /// <summary>Requests that go together.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="unasked">The handler sends Basic's credentials unasked: then no Authorization of the program's own, which .NET's handler overwrites.</param>
        /// <param name="mayQueue">The server allows one stream, and the client has heard so in a round before this.</param>
        /// <returns>They.</returns>
        private Round MakeRound(Random random, bool unasked, bool mayQueue)
        {
            bool queues = mayQueue && random.Next(2) == 0;
            int count = queues ? random.Next(2, 5) : random.Next(1, 7);
            Ask[] asks = [.. Enumerable.Range(0, count).Select(i => MakeAsk(random, unasked, !queues ? null : i == 0 ? Reading.GivesUpWaiting : Reading.GivesUpInTheQueue))];
            // (where the server allows fewer streams than that, a request that is held would hold the ones back that it waits for)
            bool fits = !queues && server.MaxStreams >= count;
            return new Round(asks, Gathers: fits && random.Next(3) == 0, AtOnce: fits && random.Next(3) == 0, queues);
        }

        /// <summary>A request of the program's.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="unasked">As <see cref="MakeRound"/>'s.</param>
        /// <param name="only">What it does with its answer; null: by lot.</param>
        /// <returns>It.</returns>
        private static Ask MakeAsk(Random random, bool unasked, Reading? only)
        {
            Reading reading = only ?? Pick(random, Reading.Whole, Reading.Whole, Reading.Whole, Reading.AfterTheHead, Reading.AfterTheHead, Reading.ByTheStream, Reading.ByTheStream, Reading.NotAtAll, Reading.GivesUpWaiting,
                Reading.GivesUpWhole, Reading.GivesUpReading, Reading.DropsIt);
            bool givesUp = reading >= Reading.GivesUpWaiting;
            string method = givesUp ? Pick(random, "GET", "GET", "POST", "PUT") : Pick(random, "GET", "GET", "GET", "GET", "HEAD", "POST", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "REPORT");
            Kind content = method is "POST" or "PUT" or "PATCH"
                ? Pick(random, Kind.None, Kind.Text, Kind.Text, Kind.Octets, Kind.Form, Kind.Parts, Kind.Pieces, Kind.Pieces, Kind.Unknown, givesUp ? Kind.Unknown : Kind.Failing)
                : method is "DELETE" or "REPORT" && random.Next(3) == 0 ? Kind.Text : Kind.None;
            var fields = new List<(string, string)>();
            void Sometimes(int oneIn, string name, string value)
            {
                if (random.Next(oneIn) == 0)
                {
                    fields.Add((name, value));
                }
            }

            Sometimes(5, "X-Mine", "one");
            Sometimes(9, "X-Mine", "two, three");
            Sometimes(6, "Accept", "text/html, */*; q=0.1");
            Sometimes(6, "User-Agent", "scenario/2.0 (a test)");
            Sometimes(9, "Accept-Encoding", Pick(random, "gzip", "br, gzip;q=0.5", "identity", "*"));
            Sometimes(9, "If-None-Match", "\"abc\"");
            Sometimes(9, "X-Long", new string('m', 3_000));
            Sometimes(8, "Cookie", "mine=1");
            Sometimes(8, "Referer", "http://from.example/page");
            if (!unasked)
            {
                Sometimes(12, "Authorization", "Bearer token");
            }

            int length = Pick(random, 0, 1, 20, 300, 5_000, 70_000);
            if (content is not (Kind.None or Kind.Failing))
            {
                Sometimes(6, "Expect", "100-continue");
            }

            // (a content that fails has a target of its own: whether its request was sent before it did is each handler's affair, and must change nothing for the next one)
            string target = content == Kind.Failing ? $"{Fails}{random.Next(1_000_000)}" : Pick<string>(random, Targets) + (random.Next(8) == 0 ? "#part" : "");
            return new Ask(method, target, content, length, [.. fields], reading);
        }

        /// <summary>Runs the scenario: .NET's handler over HTTP/2, ours over both.</summary>
        /// <param name="otherwise">What only ours is told, for the test of the test; null for nothing.</param>
        /// <returns>What one of ours did otherwise than .NET's in each of three runs, beginning with the first line that says so; null: nothing.</returns>
        public async Task<string?> DifferenceAsync(Action<HttpAsm.Net.Http.HttpAsmClientOptions>? otherwise = null)
        {
            string expected = await RunAsync(SideBySideHandler.DotNet, http3: false);
            foreach (bool http3 in new[] { false, true })
            {
                string got = await RunAsync(SideBySideHandler.Workers, http3, otherwise);
                // (.NET's handler does not do the same each time either, where two things meet: it is asked twice more; ours never is, and what it does otherwise once is told)
                for (int again = 0; again < 2 && got != expected; again++)
                {
                    expected = await RunAsync(SideBySideHandler.DotNet, http3: false);
                }

                if (got != expected)
                {
                    string[] theirs = expected.Split('\n'), ours = got.Split('\n');
                    int at = theirs.Zip(ours).TakeWhile(lines => lines.First == lines.Second).Count();
                    return $"""
                        scenario {seed}, HTTP/{(http3 ? 3 : 2)}: {said}
                        guarded: {string.Join(", ", guarded.Select(g => $"{g.Key} {g.Value}"))}
                        line {at}, .NET's: {theirs.ElementAtOrDefault(at)}
                        line {at}, ours:   {ours.ElementAtOrDefault(at)}
                        --- .NET's
                        {expected}--- ours
                        {got}
                        """;
                }
            }

            return null;
        }

        /// <summary>Runs it once.</summary>
        /// <param name="which">Whose handler.</param>
        /// <param name="http3">Over HTTP/3, else HTTP/2 in the clear.</param>
        /// <param name="otherwise">What only ours is told.</param>
        /// <returns>What the server saw and the program got, as a text that says the same for the same whatever the order was, and whatever the protocol.</returns>
        /// <remarks>
        /// Two things that change nothing for a client that does as the RFCs have it are kept from .NET's handler, and what it does without them is the measure. It ends the whole connection (PROTOCOL_ERROR) at the first frame of a type that
        /// it does not know, which RFC 9113 4.1 and 5.5 have it pass over. And no request of its own is turned away (REFUSED_STREAM, a GOAWAY), for it does not always send such a one again. One with Expect: 100-continue never: the refusal ends
        /// its wait for the 100, which the program gets to see as a <see cref="TaskCanceledException"/> that nobody asked for. Any other goes four times at most, and each connection counts that turned out to allow fewer streams than it had
        /// thought before it heard (<c>Http2Connection.AddStream</c>): on a busy machine a request that was refused twice was given up for that in 32 of 900 runs of scenario 199.
        /// </remarks>
        private async Task<string> RunAsync(SideBySideHandler which, bool http3, Action<HttpAsm.Net.Http.HttpAsmClientOptions>? otherwise = null)
        {
            bool isTheMeasure = which == SideBySideHandler.DotNet;
            Talk[] talks = [.. rounds.Select(round => new Talk(round))];
            StreamPlan PlanOf(StreamRequest request)
            {
                StreamPlan plan = Plan(request, talks[RoundOf(request)]);
                return isTheMeasure ? plan with { Refusals = 0 } : plan;
            }

            var script = new StreamScript(seed, isTheMeasure ? server with { Noisy = false, LeavesAfter = 0 } : server, PlanOf, request => talks[RoundOf(request)].MayBegin(IndexOf(request)));
            using var origin = new ScriptedStreamOrigin(script, http3 ? HttpClientHttp3Tests.CredentialOf(pki) : null);
            string got, end;
            using (HttpClient client = SideBySide.Client(which, settings, otherwise, http3 ? pki.Root : null))
            {
                got = await ProgramAsync(client, new Uri(http3 ? $"https://localhost:{origin.Port}/" : $"http://127.0.0.1:{origin.Port}/"), talks);
                end = await script.SettleAsync(5_000) ? "every stream is over" : $"open: {string.Join(", ", script.Requests().Where(request => !request.IsOver).Select(request => $"{request.Target} {request.Time}"))}";
            }

            origin.AssertNoFailures();
            string saw;
            lock (script.Gate)
            {
                saw = ServerText(script.Requests());
            }

            // (as a port alone: a content may begin with {"id":338938, and a server listen on port 33893)
            string text = Regex.Replace($"THE SERVER SAW\n{saw}{end}\nTHE PROGRAM GOT\n{got}", $"(?<!\"):{origin.Port.ToString(CultureInfo.InvariantCulture)}(?![0-9])", ":PORT", RegexOptions.CultureInvariant)
                .Replace("localhost:PORT", "127.0.0.1:PORT", StringComparison.Ordinal)
                .Replace("https://127.0.0.1:PORT", "http://127.0.0.1:PORT", StringComparison.Ordinal)
                .Replace("  :scheme: https", "  :scheme: http", StringComparison.Ordinal)
                .Replace("\nHTTP/3.0 ", "\nHTTP/2.0 ", StringComparison.Ordinal);
            if (isTheMeasure)
            {
                // (Where a server breaks a stream off while the request's content is still on its way, .NET's tells it by the reset or by the end of that sending, whichever it meets first, and the second is a cancellation that nobody asked for.)
                text = text.Replace("TaskCanceledException, the program's own: False", "HttpRequestException: HttpProtocolError, for HttpProtocolException, INTERNAL_ERROR", StringComparison.Ordinal);
            }

            return DigestValue().Replace(text, m => string.Join(", ", CredentialCheck.Parameters(m.Groups["value"].Value)
                .OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => p.Key is "cnonce" or "response" ? p.Key : $"{p.Key}={p.Value}")));
        }

        /// <summary>Which of its round's requests one is that the server got.</summary>
        /// <param name="request">The request.</param>
        /// <returns>Its number, the first part of its path.</returns>
        private static int IndexOf(StreamRequest request) => int.Parse(request.Target.AsSpan(1, request.Target.IndexOf('/', 1) - 1), CultureInfo.InvariantCulture);

        /// <summary>Which round a request belongs to that the server got.</summary>
        /// <param name="request">The request.</param>
        /// <returns>The round's number, from 0.</returns>
        private static int RoundOf(StreamRequest request) => int.Parse(request.Field(RoundField)!, CultureInfo.InvariantCulture);

        /// <summary>What the server saw, request by request, by target and time.</summary>
        /// <param name="requests">The requests that it looked at.</param>
        /// <returns>The text, a line each for a request's fields, by name.</returns>
        private string ServerText(List<StreamRequest> requests)
        {
            var text = new StringBuilder();
            foreach (StreamRequest request in requests.OrderBy(r => r.Target, StringComparer.Ordinal).ThenBy(r => r.Time))
            {
                if (request.Target.Contains($"/{Fails}", StringComparison.Ordinal))
                {
                    continue;                                               // (its content failed: whether anything was sent before that is each handler's own)
                }

                Ask ask = rounds[RoundOf(request)].Asks[IndexOf(request)];
                text.Append(CultureInfo.InvariantCulture, $"{request.Method} {request.Target}, time {request.Time + 1}\n");
                // Three things are each handler's own. HTTP/2 and HTTP/3 let a client cut its Cookie field in several (RFC 9113 8.2.3). A content that does not say how long it is goes with its length from ours where all of it was there
                // before the head went, and never from .NET's. And .NET's sends Expect without a content, an empty one's or that of a request that a redirect took it from (another method, then), which RFC 9110 10.1.1 forbids; ours does not.
                string cookies = string.Join("; ", request.Fields.Where(field => field.Name == "cookie").Select(field => field.Value));
                bool IsItsOwn(HpackField field) => field.Name switch
                {
                    "cookie" => true,
                    "content-length" => ask.Content == Kind.Unknown && field.Value == ask.Length.ToString(CultureInfo.InvariantCulture),
                    "expect" => request.Method != ask.Method || ask is { Length: 0, Content: not (Kind.Form or Kind.Parts) },
                    _ => false,
                };
                foreach (HpackField field in request.Fields.Where(field => !IsItsOwn(field)).Concat(cookies.Length > 0 ? [new HpackField("cookie", cookies)] : []).OrderBy(field => field.Name, StringComparer.Ordinal))
                {
                    text.Append(CultureInfo.InvariantCulture, $"  {field.Name}: {field.Value}\n");
                }

                StreamPlan plan = request.Plan;
                text.Append(CultureInfo.InvariantCulture, $"  content: {(plan.After == int.MaxValue ? Describe([.. request.Content]) : Early(request, ask))}\n");
                if (plan.End is StreamEnd.Held or StreamEnd.Silent)
                {
                    // (.NET's handler closes a connection that said GOAWAY as soon as its last request is given up, and says nothing of that one)
                    text.Append(CultureInfo.InvariantCulture, $"  held at {plan.At}, given up: {(request.GivenUp == StreamSide.WithTheConnection ? "CANCEL" : request.GivenUp)}\n");
                }
            }

            return text.ToString();
        }

        /// <summary>What came of a content that the server did not wait for: how much is nobody's to say - the server may not read it to its end, and the client may stop sending since it has its answer -, but it is that content's beginning.</summary>
        /// <param name="request">The request.</param>
        /// <param name="ask">What the program asked for.</param>
        /// <returns>The text.</returns>
        private static string Early(StreamRequest request, Ask ask)
        {
            byte[] came = [.. request.Content];
            using HttpContent? whole = Content(ask);
            return (whole?.ReadAsByteArrayAsync(Ends).GetAwaiter().GetResult() ?? []).AsSpan().StartsWith(came) ? "answered before all of it was there" : $"answered before all of it was there, and what came is not its beginning: {Describe(came)}";
        }

        /// <summary>Octets as a text: as they are where they are few, else their number and their hash.</summary>
        /// <param name="octets">The octets.</param>
        /// <returns>The text.</returns>
        private static string Describe(byte[] octets) =>
            octets.Length <= 200 ? $"\"{Encoding.Latin1.GetString(octets)}\"" : $"{octets.Length} octets, {Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(octets))[..16]}";

        /// <summary>An exception as a text: its type and what a program may decide by - the error code of a stream that the server broke off -, and of a cancel whether it says that it was the program's own.</summary>
        /// <param name="e">The exception.</param>
        /// <param name="token">The program's token.</param>
        /// <returns>The text.</returns>
        private static string Describe(Exception e, CancellationToken token) => e switch
        {
            OperationCanceledException { InnerException: TimeoutException } => "the client waited in vain",
            OperationCanceledException canceled => $"{e.GetType().Name}, the program's own: {canceled.CancellationToken == token}",
            HttpIOException broken => $"{e.GetType().Name}: {broken.HttpRequestError}{CodeIn(e)}",
            HttpRequestException { InnerException: IOException or FormatException } => $"{SideBySide.Describe(e)}, for {e.InnerException.GetType().Name}{CodeIn(e.InnerException)}",
            _ => SideBySide.Describe(e),
        };

        /// <summary>The error code in an exception, as a text that is the same for both protocols, whose numbers are not.</summary>
        /// <param name="e">The exception.</param>
        /// <returns>The text; empty without a code.</returns>
        private static string CodeIn(Exception e) => e is HttpProtocolException { ErrorCode: var code } ? code is 0x2 or 0x102 ? ", INTERNAL_ERROR" : $", 0x{code:x}" : "";

        // ------------------------------------------------------------------------------------------------- the program

        /// <summary>The program: round after round, the requests of each at the same time.</summary>
        /// <param name="client">The client.</param>
        /// <param name="origin">The server.</param>
        /// <param name="talks">What the server says, round by round.</param>
        /// <returns>What it got, each request's in its place.</returns>
        private static async Task<string> ProgramAsync(HttpClient client, Uri origin, Talk[] talks)
        {
            var got = new StringBuilder();
            for (int number = 0; number < talks.Length; number++)
            {
                (Talk talk, int round) = (talks[number], number);
                got.Append(CultureInfo.InvariantCulture, $"---- round {round}{(talk.Round.Queues ? ", which queues" : "")}\n");
                Task<string> first = AskAsync(client, origin, talk, round, 0);
                if (talk.Round.Queues)
                {
                    await Task.WhenAny(first, talk.Held(0).Task);
                }

                Task<string>[] others = [.. Enumerable.Range(1, talk.Round.Asks.Length - 1).Select(index => AskAsync(client, origin, talk, round, index))];
                got.AppendJoin("", await Task.WhenAll([first, .. others]));
            }

            return got.ToString();
        }

        /// <summary>One request: sent, its answer read as the scenario has it, or given up.</summary>
        /// <param name="client">The client.</param>
        /// <param name="origin">The server.</param>
        /// <param name="talk">What the server says.</param>
        /// <param name="round">The round's number.</param>
        /// <param name="index">Which of the round's.</param>
        /// <returns>What the program got.</returns>
        private static async Task<string> AskAsync(HttpClient client, Uri origin, Talk talk, int round, int index)
        {
            Ask ask = talk.Round.Asks[index];
            var got = new StringBuilder();
            got.Append(CultureInfo.InvariantCulture, $"-- {index}, {ask.Method} {ask.Target}, {ask.Content} {ask.Length}, {ask.Reading}\n");
            using var giveUp = CancellationTokenSource.CreateLinkedTokenSource(Ends);
            bool counted = false;

            // Gives the request up: at once, or in the moment in which all of the round's are that are.
            async Task GiveUpAsync(Action how)
            {
                counted = true;
                talk.OneLess();
                if (talk.Round.AtOnce || (talk.Round.Queues && index == 0))
                {
                    await talk.AllAsync();
                }

                how();
            }

            try
            {
                using HttpRequestMessage request = Make(ask, origin, round, index);
                bool whole = ask.Reading is Reading.Whole or Reading.GivesUpWhole or Reading.GivesUpWaiting or Reading.GivesUpInTheQueue;
                Task<HttpResponseMessage> sending = client.SendAsync(request, whole ? HttpCompletionOption.ResponseContentRead : HttpCompletionOption.ResponseHeadersRead, giveUp.Token);
                if (ask.Reading == Reading.GivesUpInTheQueue)
                {
                    await Task.Delay(5, Ends);                              // (time enough to be sent, if anybody sent it)
                    giveUp.Cancel();
                }
                else if (ask.Reading is Reading.GivesUpWaiting or Reading.GivesUpWhole && await Task.WhenAny(sending, talk.Held(index).Task) != sending)
                {
                    await GiveUpAsync(giveUp.Cancel);
                }

                using HttpResponseMessage response = await sending;
                int held = Number(response, "x-held"), breaks = Number(response, "x-breaks");
                if (ask.Reading is Reading.GivesUpReading or Reading.DropsIt && held >= 0)
                {
                    await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
                    byte[] begun = new byte[held];
                    await stream.ReadExactlyAsync(begun, Ends);
                    got.Append(await SideBySide.DescribeAsync(response, begun)).Append("\nthen: ");
                    if (ask.Reading == Reading.DropsIt)
                    {
                        await GiveUpAsync(response.Dispose);
                        return got.Append("dropped\n").ToString();
                    }

                    Task<int> more = stream.ReadAsync(new byte[100], giveUp.Token).AsTask();
                    await GiveUpAsync(giveUp.Cancel);
                    return got.Append(CultureInfo.InvariantCulture, $"{await more} octets more\n").ToString();
                }

                byte[]? content = ask.Reading switch { Reading.ByTheStream => await ReadAsync(response, breaks, talk.Ready(index)), Reading.NotAtAll => [], _ => null };
                talk.Ready(index).TrySetResult();
                got.Append(await SideBySide.DescribeAsync(response, content)).Append('\n');
                if (ask.Reading != Reading.NotAtAll)
                {
                    got.Append(CultureInfo.InvariantCulture, $"behind it: {string.Join("; ", response.TrailingHeaders.NonValidated.Select(field => $"{field.Key}: {field.Value}"))}\n");
                }
            }
            catch (Exception e) when (e is not Xunit.Sdk.IAssertionException && !Ends.IsCancellationRequested)
            {
                got.Append(Describe(e, giveUp.Token)).Append('\n');
            }
            finally
            {
                if (!counted)
                {
                    talk.OneLess();
                }
            }

            return got.ToString();
        }

        /// <summary>A number that the server says of its answer.</summary>
        /// <param name="response">The answer.</param>
        /// <param name="name">The field's name.</param>
        /// <returns>The number, or -1: it has none.</returns>
        private static int Number(HttpResponseMessage response, string name) =>
            response.Headers.NonValidated.TryGetValues(name, out HeaderStringValues values) ? int.Parse(values.ToString(), CultureInfo.InvariantCulture) : -1;

        /// <summary>Reads an answer's content as a program does that has little room.</summary>
        /// <param name="response">The answer.</param>
        /// <param name="breaks">Where the server breaks it off, or -1: nowhere.</param>
        /// <param name="ready">What the server waits for before it does: that the program is there.</param>
        /// <returns>The content.</returns>
        private static async Task<byte[]> ReadAsync(HttpResponseMessage response, int breaks, TaskCompletionSource ready)
        {
            await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
            var all = new MemoryStream();
            byte[] room = new byte[777];
            while (true)
            {
                if (all.Length == breaks)
                {
                    ready.TrySetResult();
                }

                int read = await stream.ReadAsync(room, Ends);
                if (read == 0)
                {
                    return all.ToArray();
                }

                all.Write(room, 0, read);
            }
        }

        /// <summary>A request as the program would build it.</summary>
        /// <param name="ask">What it is to be.</param>
        /// <param name="origin">The server.</param>
        /// <param name="round">Its round.</param>
        /// <param name="index">Its place there.</param>
        /// <returns>The request, new for each run: one is sent once.</returns>
        private static HttpRequestMessage Make(Ask ask, Uri origin, int round, int index)
        {
            var request = new HttpRequestMessage(new HttpMethod(ask.Method), $"{origin}{index}/{ask.Target}")
            {
                Version = origin.Scheme == "https" ? HttpVersion.Version30 : HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = Content(ask),
            };
            foreach ((string name, string value) in ask.Fields.Append((RoundField, round.ToString(CultureInfo.InvariantCulture))))
            {
                Assert.True(request.Headers.TryAddWithoutValidation(name, value));
            }

            return request;
        }

        /// <summary>A request's content.</summary>
        /// <param name="ask">What the program asks for.</param>
        /// <returns>The content, new each time; null: it has none.</returns>
        private static HttpContent? Content(Ask ask) => ask.Content switch
        {
            Kind.None => null,
            Kind.Text => new StringContent(Letters(ask.Length), Encoding.UTF8, "text/plain"),
            Kind.Octets => new ByteArrayContent(Encoding.ASCII.GetBytes(Letters(ask.Length))),
            Kind.Form => new FormUrlEncodedContent([new("a", Letters(ask.Length)), new("b", "1 & 2")]),
            Kind.Parts => new MultipartFormDataContent("b0undary") { { new StringContent(Letters(ask.Length)), "a" }, { new ByteArrayContent([1, 2, 3]), "file", "f.bin" } },
            _ => new InPieces(Encoding.ASCII.GetBytes(Letters(ask.Length)), ask.Content),
        };

        /// <summary>A text of some length.</summary>
        /// <param name="length">The length.</param>
        /// <returns>The text.</returns>
        private static string Letters(int length) => string.Create(length, 0, static (text, _) =>
        {
            for (int i = 0; i < text.Length; i++)
            {
                text[i] = (char)('a' + (i % 26));
            }
        });

        // ------------------------------------------------------------------------------------------------- the server

        /// <summary>What the server does with a request: by its target, by how often that was asked for before, and by what the program means to do with the answer.</summary>
        /// <param name="request">The request, its head.</param>
        /// <param name="talk">What the program says.</param>
        /// <returns>The plan.</returns>
        private StreamPlan Plan(StreamRequest request, Talk talk)
        {
            int index = IndexOf(request);
            Ask ask = talk.Round.Asks[index];
            if (talk.Round.Queues)
            {
                return new StreamPlan(200) { End = StreamEnd.Silent, Told = () => talk.Held(index).TrySetResult() };
            }

            var random = new Random(Mix(request.Target, request.Time));
            StreamPlan plan = Answer(random, request, ask, index, talk);
            // An answer that does not wait for the content. (Not to a content that fails: that is for the request to tell.) What is drawn goes by what the program asked for, never by how a handler sends it: one ends an empty content with
            // its head, and another behind it.
            bool isEarly = random.Next(3) == 0 && ask.Content is not (Kind.None or Kind.Failing), stops = random.Next(2) == 0;
            int after = Pick(random, 0, 0, random.Next(ask.Length + 1));
            return plan with
            {
                Continues = request.Field("expect") is not null,
                After = isEarly ? after : int.MaxValue,
                Stops = isEarly && stops,
                // (Ours sends a request four times at most, a GOAWAY's counted. .NET's is not turned away here: RunAsync.)
                Refusals = random.Next(12) == 0 ? random.Next(1, server.LeavesAfter > 0 ? 2 : 3) : 0,
            };
        }

        /// <summary>The answer to a request: a challenge, a redirect, or what the program came for.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="request">The request.</param>
        /// <param name="ask">What the program asked for.</param>
        /// <param name="index">Its place.</param>
        /// <param name="talk">What the program says.</param>
        /// <returns>The plan, but for when it begins.</returns>
        private StreamPlan Answer(Random random, StreamRequest request, Ask ask, int index, Talk talk)
        {
            string place = $"/{index}/";
            bool asks = guarded.TryGetValue(PathOf(request.Target[place.Length..]), out string? scheme);
            if (asks && !IsLetIn(request, scheme!))
            {
                return Reply(random, request, index, 401, ("www-authenticate", Challenge(scheme!, request.Target, request.Time)));
            }

            int kind = random.Next(100);
            if (kind < 25)
            {
                return Reply(random, request, index, Pick(random, 300, 301, 302, 302, 303, 307, 308), Location(random, request, place));
            }

            // (Not where a handler learns from the answer that its credentials were taken, for the requests to come: a program that waits for all of an answer gives it up while its head may still be on its way, so whether the handler
            // had heard it by then is another thing in each run.)
            if (ask.GivesUp && !(asks && unasked && ask.Reading == Reading.GivesUpWhole))
            {
                byte[] content = CodedContent.Text(Pick(random, 1, 200, 3_000, 70_000), random.Next());
                int at = random.Next(content.Length);
                return new StreamPlan(200)
                {
                    Fields = [("x-held", at.ToString(CultureInfo.InvariantCulture)), .. random.Next(2) == 0 ? [] : new[] { ("content-length", content.Length.ToString(CultureInfo.InvariantCulture)) }],
                    Content = content,
                    At = at,
                    End = ask.Reading == Reading.GivesUpWaiting ? StreamEnd.Silent : StreamEnd.Held,
                    Told = () => talk.Held(index).TrySetResult(),
                };
            }

            int status = kind switch { < 30 => 204, < 33 => 304, < 37 => 404, < 39 => 500, < 41 => 201, < 42 => 403, _ => 200 };
            StreamPlan plan = Reply(random, request, index, status);
            if (kind < 92 || plan.Content.Length == 0)
            {
                return plan;
            }

            // Broken off. Not before the program has the head, if it asked for that first: else the request or the read tells it, as it happens. And where it drops the answer, before that.
            int breaks = random.Next(plan.Content.Length);
            return plan with
            {
                Fields = [("x-breaks", breaks.ToString(CultureInfo.InvariantCulture)), .. plan.Fields.Where(field => field.Name != "content-encoding")],
                Trailers = [],
                At = breaks,
                End = StreamEnd.Broken,
                Until = ask.Reading switch { Reading.Whole or Reading.GivesUpWhole => null, Reading.NotAtAll => new TaskCompletionSource().Task, _ => talk.Ready(index).Task },
            };
        }

        /// <summary>A number for a place and a time that is the same in every run and every process.</summary>
        /// <param name="target">The target.</param>
        /// <param name="time">How often it was asked for.</param>
        /// <returns>The number (FNV-1a's).</returns>
        private int Mix(string target, int time)
        {
            uint hash = 2166136261;
            foreach (char c in $"{seed} {time} {target}")
            {
                hash = (hash ^ c) * 16777619;
            }

            return (int)(hash & int.MaxValue);
        }

        /// <summary>A place's challenge: its nonce says for which request it was made, so that it is the same in every run.</summary>
        /// <param name="scheme">Its scheme, as <see cref="guarded"/> has it.</param>
        /// <param name="target">The request's target.</param>
        /// <param name="time">How often it was asked for.</param>
        /// <returns>The field's value.</returns>
        private string Challenge(string scheme, string target, int time) => scheme == "Basic"
            ? "Basic realm=\"scenario\""
            : $"Digest realm=\"scenario\", nonce=\"n{Mix(target, time):x}\"{(scheme == "Digest SHA-256" ? ", algorithm=SHA-256" : "")}{(scheme == "Digest without qop" ? "" : ", qop=\"auth\"")}";

        /// <summary>Whether a request may see a guarded place.</summary>
        /// <param name="request">The request.</param>
        /// <param name="scheme">The place's scheme.</param>
        /// <returns>True for one with the user's credentials, checked by the RFCs' own formulas (<see cref="CredentialCheck"/>), against a challenge that this server may have made: nonces are taken as they come.</returns>
        private static bool IsLetIn(StreamRequest request, string scheme)
        {
            if (request.Field("authorization") is not { } authorization || !authorization.StartsWith($"{scheme.Split(' ')[0]} ", StringComparison.Ordinal))
            {
                return false;
            }

            string challenge = scheme == "Basic" ? "" : $"realm=\"scenario\", nonce=\"{CredentialCheck.Parameters(authorization).GetValueOrDefault("nonce")}\"{(scheme == "Digest SHA-256" ? ", algorithm=SHA-256" : "")}"
                + (scheme == "Digest without qop" ? "" : ", qop=\"auth\"");
            return CredentialCheck.Wrong(authorization, challenge, User, Password, request.Method, request.Target, []) is null;
        }

        /// <summary>Where a redirect leads, as servers write it: to somewhere in the request's own place.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="request">The request that is redirected.</param>
        /// <param name="place">Its place.</param>
        /// <returns>The Location, or nothing: a redirect that does not say where.</returns>
        private static (string, string)[] Location(Random random, StreamRequest request, string place)
        {
            string target = place + Pick<string>(random, Targets), authority = request.Field(":authority")!;
            return random.Next(16) switch
            {
                0 => [],
                1 => [("location", "")],
                2 => [("location", "b")],
                3 => [("location", "./")],
                4 => [("location", "?x=2")],
                5 => [("location", "#other")],
                6 => [("location", $"{target}#other")],
                7 => [("location", $"//{authority}{target}")],
                8 or 9 or 10 => [("location", $"{request.Field(":scheme")}://{authority}{target}")],
                _ => [("location", target)],
            };
        }

        /// <summary>An answer: its status and what it must say, and everything else by lot - other fields, cookies, a coding, trailers, interim answers before it.</summary>
        /// <param name="random">Who chooses.</param>
        /// <param name="request">The request.</param>
        /// <param name="index">Its place.</param>
        /// <param name="status">The status.</param>
        /// <param name="must">The fields it must have.</param>
        /// <returns>It.</returns>
        private static StreamPlan Reply(Random random, StreamRequest request, int index, int status, params (string, string)[] must)
        {
            bool isHead = request.Method == "HEAD", hasContent = !isHead && status is not (204 or 304);
            var fields = new List<(string, string)>(must);
            for (int i = random.Next(5); i > 0; i--)
            {
                fields.Add(Pick<(string, string)>(random, Fields));
            }

            for (int i = random.Next(6) - 3; i > 0; i--)
            {
                fields.Add(("set-cookie", $"{Pick(random, "a", "b", "sid")}={Pick(random, "1", "2", "x%20y", "", "a.b-c_d")}{Pick<string>(random, CookieAttributes).Replace("PLACE", $"/{index}", StringComparison.Ordinal)}"));
            }

            byte[] content = hasContent ? CodedContent.Text(Pick(random, 0, 1, 15, 200, 3_000, 3_000, 70_000), random.Next()) : [];
            string coding = "";
            if (hasContent && random.Next(5) < 2)
            {
                // (Not where nothing follows - to HEAD, with a 204 or a 304 -: .NET's handler takes the field away there with nothing decoded.)
                coding = Pick(random, "gzip", "deflate", "br");
                content = CodedContent.Code(coding, content);
                fields.Add(("content-encoding", coding));
            }

            if (status != 204 && random.Next(3) > 0)
            {
                fields.Add(("content-length", (hasContent ? content.Length : random.Next(1000)).ToString(CultureInfo.InvariantCulture)));
            }

            (string, string)[] order = [.. fields];
            random.Shuffle(order);
            return new StreamPlan(status)
            {
                Fields = order,
                Content = content,
                // (Behind br and deflate .NET's handler may not get so far as to see it: HttpClientTrailerTests.ComeWithTheMessagesEndAndNotTheCodings.)
                Trailers = hasContent && random.Next(6) == 0 && coding is "" or "gzip" ? [("x-behind", "last")] : [],
                Interim = random.Next(12) switch
                {
                    0 => [(103, [("link", "</a.css>; rel=preload"), ("set-cookie", "early=1")])],
                    1 => [(100, [])],
                    2 => [(102, []), (102, [("x-interim", "2")])],
                    _ => [],
                },
            };
        }
    }

    /// <summary>Credentials for a server whose port nobody knows before it runs. A <see cref="CredentialCache"/> all the same, for by this type both handlers tell credentials that name their places, and go along with a redirect, from a
    /// password for whoever asks.</summary>
    /// <param name="credential">The user.</param>
    private sealed class Everywhere(NetworkCredential credential) : CredentialCache, ICredentials
    {
        /// <inheritdoc/>
        NetworkCredential? ICredentials.GetCredential(Uri uri, string authType) => uri.Host is "127.0.0.1" or "localhost" && authType is "Basic" or "Digest" ? credential : null;
    }

    /// <summary>A content of the program's own, which writes itself in some pieces and lets other work go on between them.</summary>
    /// <param name="octets">The octets.</param>
    /// <param name="kind"><see cref="Kind.Pieces"/>, <see cref="Kind.Unknown"/> or <see cref="Kind.Failing"/>.</param>
    private sealed class InPieces(byte[] octets, Kind kind) : HttpContent
    {
        /// <inheritdoc/>
        /// <exception cref="IOException">It is one that fails, of an even length.</exception>
        /// <exception cref="FormatException">It is one that fails, of an odd length.</exception>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            for (int at = 0; at < octets.Length; at += 1 + (octets.Length / 7))
            {
                if (kind == Kind.Failing && at >= octets.Length / 2)
                {
                    break;
                }

                await stream.WriteAsync(octets.AsMemory(at, Math.Min(1 + (octets.Length / 7), octets.Length - at)), Ends);
                await Task.Yield();
            }

            if (kind == Kind.Failing)
            {
                throw octets.Length % 2 == 0 ? new IOException("The content's own.") : new FormatException("The content's own.");
            }
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = octets.Length;
            return kind != Kind.Unknown;
        }
    }
}
