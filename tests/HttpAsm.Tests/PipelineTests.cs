using System.Collections.Concurrent;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Pipelined HTTP/1.1 requests under ring delivery (httpasm.h: <c>ring_slots</c>). Those that RFC 9112 9.3.2 lets a server work
/// on side by side reach the program together, any other alone, and the answers leave in the requests' order, whatever order
/// the program gives them in (driver.inc's <c>struc ahead</c>, connection.asm's <c>ha_ahead_answered</c>). What must come out of
/// the ring for what a client sent is said by a model of the rule (<see cref="Groups"/>), written from the RFC and not from the assembly.
/// </summary>
/// <remarks>
/// A test sends its requests in one send of less than the 16 KiB that a connection reads at first. Over loopback that is one
/// segment, read in one turn of the worker, which publishes the turn's requests with one store: so a take returns all
/// that were handed over together, and their number is exact.
/// </remarks>
public sealed class PipelineTests
{
    /// <summary>So many requests of one connection are with the program at once, at the most (driver.inc: <c>HA_AHEAD_MAX</c>).</summary>
    private const int Together = 32;

    /// <summary>-ECANCELED: httpasm_ring_take on a stopped server's empty ring.</summary>
    private const int Ecanceled = -125;

    /// <summary>The octets that one send may have, to be read in one turn (this class's remarks).</summary>
    private const int OneRead = 15_000;

    /// <summary>One request as a client sends it, with what the rule asks about it.</summary>
    /// <param name="Method">The method.</param>
    /// <param name="Target">The target, in origin form.</param>
    /// <param name="Fields">Its field lines beside Host, each ending in CRLF.</param>
    /// <param name="Framing">The field line that announces a content, or none.</param>
    /// <param name="Content">The content as it is sent, chunked framing included.</param>
    /// <param name="Decoded">The content as the program must see it.</param>
    /// <param name="Minor">The x of HTTP/1.x.</param>
    /// <param name="Persists">Whether the connection goes on behind its answer.</param>
    private sealed record Asked(string Method, string Target, string Fields = "", string Framing = "", string Content = "", string Decoded = "",
        int Minor = 1, bool Persists = true)
    {
        /// <summary>The request's octets, each a char.</summary>
        public string Octets => $"{Method} {Target} HTTP/1.{Minor}\r\nHost: t\r\n{Fields}{Framing}\r\n{Content}";

        /// <summary>Whether the method is safe (RFC 9110 9.2.1): the four that the registry says are.</summary>
        public bool Safe => Method is "GET" or "HEAD" or "OPTIONS" or "TRACE";
    }

    /// <summary>
    /// What the program must be handed over together for a client's requests, in order: a request with a safe method on a connection
    /// that goes on behind it takes along those that follow it, as long as each is that as well and has no content; any other is alone. Behind a
    /// request that ends the connection nothing comes any more.
    /// </summary>
    /// <param name="asked">The requests in the order the client sent them.</param>
    /// <returns>The groups in order.</returns>
    private static List<List<Asked>> Groups(IReadOnlyList<Asked> asked)
    {
        var groups = new List<List<Asked>>();
        for (int i = 0; i < asked.Count;)
        {
            List<Asked> group = [asked[i++]];
            while (group[0].Safe && group[0].Persists && group.Count < Together && i < asked.Count
                && asked[i].Safe && asked[i].Persists && asked[i].Framing.Length == 0)
            {
                group.Add(asked[i++]);
            }

            groups.Add(group);
            if (!group[0].Persists)
            {
                break;
            }
        }

        return groups;
    }

    /// <summary>A request drawn at random: mostly those that may go together, and every kind that may not.</summary>
    /// <param name="random">The source.</param>
    /// <param name="index">Its number on its connection, which its target and a field of its own say.</param>
    /// <returns>The request.</returns>
    private static Asked Draw(Random random, int index)
    {
        string target = $"/{index}/{new string('t', random.Next(40))}";
        string fields = $"X-Own: {index}\r\n"
            + string.Concat(Enumerable.Range(0, random.Next(6)).Select(i => $"X-{i}: {new string((char)('a' + i), random.Next(30))}\r\n"));
        return random.Next(24) switch
        {
            < 12 => new Asked("GET", target, fields),
            < 14 => new Asked("HEAD", target, fields),
            14 => new Asked("OPTIONS", target, fields),
            15 => new Asked("TRACE", target, fields),
            16 => new Asked("GET", target, fields + "Connection: keep-alive\r\n", Minor: 0),
            17 => new Asked("POST", target, fields, "Content-Length: 5\r\n", "hello", "hello"),
            18 => new Asked("PUT", target, fields, "Transfer-Encoding: chunked\r\n", "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", "abcde"),
            19 => new Asked("DELETE", target, fields),
            20 => new Asked("GET", target, fields, "Content-Length: 3\r\n", "get", "get"),
            21 => new Asked("GET", target, fields, "Content-Length: 0\r\n"),
            22 => new Asked("REPORT", target, fields),              // a method that the library has no number for
            _ => new Asked("HEAD", target, fields, "Content-Length: 4\r\n", "head", "head"),
        };
    }

    /// <summary>A plain GET, as octets.</summary>
    /// <param name="target">The target.</param>
    /// <returns>The request.</returns>
    private static string Get(string target) => new Asked("GET", target).Octets;

    /// <summary>
    /// Takes what was handed over together from worker 0's ring, and holds it against what the client sent: these requests and no other, each with
    /// its own method, target, version, fields and content, deferred already, and nothing behind them.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="group">What must come.</param>
    /// <param name="what">Names the case in a failure.</param>
    /// <returns>The exchanges in the requests' order.</returns>
    private static unsafe Exchange[] Take(DeliveryServer server, IReadOnlyList<Asked> group, string what)
    {
        nint[] taken = new nint[2 * Together];
        int n = server.Take(0, taken, 10_000);
        Assert.True(n == group.Count, $"{what}: {n} requests handed over, not {group.Count}: {string.Join(", ", group.Select(a => a.Method + " " + a.Target))}");
        var exchanges = new Exchange[n];
        for (int i = 0; i < n; i++)
        {
            var x = new Exchange(taken[i]);
            Asked asked = group[i];
            string seen = string.Concat(x.Fields.Select(f => $"{f.Name}: {f.Value}\r\n"));
            Assert.True(x.Method == asked.Method && x.Target == asked.Target && x.Version == 10 + asked.Minor, $"{what}: {i}: {x.Method} {x.Target} {x.Version}");
            Assert.True(seen == "Host: t\r\n" + asked.Fields + asked.Framing, $"{what}: {i}: {seen}");
            Assert.True(Encoding.Latin1.GetString(x.Body) == asked.Decoded && x.Trailers.Count == 0, $"{what}: {i}: its content");
            nuint length;
            Assert.True(Native.ExchangeBody(taken[i], &length) != null, $"{what}: {i}: a content is a valid pointer, an empty one too");
            Assert.Equal(-22, x.Defer());                            // deferred by the worker already
            exchanges[i] = x;
        }

        Assert.Equal(0, server.Take(0, taken, 0));
        return exchanges;
    }

    /// <summary>Answers an exchange with a text and its target in a field, by which the client knows whose answer it reads.</summary>
    /// <param name="x">The exchange.</param>
    /// <param name="text">The text.</param>
    private static void Answer(Exchange x, string text) => Assert.Equal(0, x.Respond(200, text, ("X-Target", x.Target)));

    /// <summary>Reads the next answer, which must be this request's.</summary>
    /// <param name="c">The client.</param>
    /// <param name="asked">The request.</param>
    /// <param name="text">The text it was answered with.</param>
    /// <param name="what">Names the case in a failure.</param>
    private static void Read(RawConnection c, Asked asked, string text, string what)
    {
        bool head = asked.Method == "HEAD";
        RawResponse response = c.ReadResponse(head);
        Assert.True(response.Status == 200 && response.Field("X-Target") == asked.Target,
            $"{what}: {asked.Method} {asked.Target} got the answer to {response.Field("X-Target")} ({response.Status})");
        Assert.True(response.Text == (head ? "" : text) && response.Field("Content-Length") == $"{text.Length}", $"{what}: {asked.Target}: another text");
    }

    /// <summary>
    /// Whatever a client pipelines, the program gets together what may run side by side and nothing else, and the client gets each request's own answer in the
    /// requests' order: 300 conversations of 1 to 60 requests of every kind, each group answered in an order of its own, by one thread or by several. Until
    /// the last answer to a group is given, nothing behind it is handed over.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3.2-1#2", "RFC9112-9.3.2-1#3")]
    [Trait("Heap", "checked")]
    public void HandsOverTogetherWhatMayRunSideBySide()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(64);
        var random = new Random(20261228);
        for (int round = 0; round < 300; round++)
        {
            var asked = new List<Asked>();
            int most = random.Next(1, 61), octets = 0;
            while (asked.Count < most)
            {
                Asked next = Draw(random, asked.Count);
                octets += next.Octets.Length;
                if (octets > OneRead)
                {
                    break;
                }

                asked.Add(next);
            }

            if (random.Next(4) == 0)
            {
                // One that ends the connection, somewhere: HTTP/1.1's word for it, or HTTP/1.0's silence.
                int at = random.Next(asked.Count);
                asked[at] = random.Next(2) == 0
                    ? asked[at] with { Fields = asked[at].Fields + "Connection: close\r\n", Persists = false, Minor = 1 }
                    : new Asked("GET", $"/{at}/old", Minor: 0, Persists: false);
            }

            using var c = new RawConnection(server.Port);
            c.Send(string.Concat(asked.Select(a => a.Octets)));
            foreach (List<Asked> group in Groups(asked))
            {
                string what = $"round {round}, from {group[0].Target}";
                Exchange[] exchanges = Take(server, group, what);
                string[] texts = [.. group.Select(a => new string((char)('A' + random.Next(26)), random.Next(40) == 0 ? 200_000 : random.Next(2_000)))];
                int[] order = [.. Enumerable.Range(0, group.Count)];
                random.Shuffle(order);
                int held = order[^1];
                if (random.Next(2) == 0)
                {
                    Parallel.ForEach(order[..^1], i => Answer(exchanges[i], texts[i]));
                }
                else
                {
                    foreach (int i in order[..^1])
                    {
                        Answer(exchanges[i], texts[i]);
                    }
                }

                if (random.Next(10) == 0)
                {
                    // One is missing: what stands before it may have gone, but nothing new comes.
                    Pause.AtLeast(10);
                    Assert.Equal(0, server.Take(0, new nint[1], 0));
                    for (int i = 0; i < held; i++)
                    {
                        Read(c, group[i], texts[i], what);
                    }

                    Assert.True(c.QuietFor(1), $"{what}: an answer before the one to {group[held].Target}");
                    Answer(exchanges[held], texts[held]);
                }
                else
                {
                    Answer(exchanges[held], texts[held]);
                    held = 0;
                }

                for (int i = held; i < group.Count; i++)
                {
                    Read(c, group[i], texts[i], what);
                }

                if (!group[0].Persists)
                {
                    Assert.True(c.ServerClosed(), $"{what}: the connection stayed open");
                }
            }
        }
    }

    /// <summary>
    /// A request of which a part came goes on when the rest is there, wherever it was cut, and those before it do not wait for it: two whole
    /// ones and a part of a third are sent, the two handed over, and the rest comes behind their answers, or while the program still has them -
    /// then it stays in the socket, for the requests lie in the memory that it would be read into.
    /// </summary>
    /// <param name="meanwhile">Whether the rest comes while the program still has the two.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WaitsForTheRestOfARequest(bool meanwhile)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        Asked[] two = [new("GET", "/1"), new("GET", "/2")];
        var third = new Asked("GET", "/third", "X-Own: 3\r\n");
        for (int cut = 1; cut < third.Octets.Length; cut++)
        {
            string what = $"cut behind octet {cut}";
            using var c = new RawConnection(server.Port);
            c.Send(two[0].Octets + two[1].Octets + third.Octets[..cut]);
            Exchange[] taken = Take(server, two, what);
            if (meanwhile)
            {
                c.Send(third.Octets[cut..]);
                Pause.AtLeast(2);
                Assert.Equal(0, server.Take(0, new nint[1], 0));
                Assert.Equal(("/1", "/2"), (new Exchange(taken[0].Pointer).Target, new Exchange(taken[1].Pointer).Target));
            }

            Answer(taken[1], "two");
            Answer(taken[0], "one");
            Read(c, two[0], "one", what);
            Read(c, two[1], "two", what);
            if (!meanwhile)
            {
                c.Send(third.Octets[cut..]);
            }

            Answer(Take(server, [third], what)[0], "three");
            Read(c, third, "three", what);
        }
    }

    /// <summary>
    /// A request that is refused is refused in its turn: the ones before it are with the program, and the client hears nothing of the
    /// refusal before their answers. Behind it the connection ends, and what stands behind it is never handed over.
    /// </summary>
    /// <param name="broken">The request that is refused.</param>
    /// <param name="status">With what.</param>
    [Theory]
    [InlineData("GET /3 HTTP/1.1\r\nHost: t\r\nno colon\r\n\r\n", 400)]
    [InlineData("GET /3 HTTP/1.1\r\n\r\n", 400)]
    [InlineData("GET /3 HTTP/2.5\r\nHost: t\r\n\r\n", 505)]
    [Requirement("RFC9112-9.3.2-1#3")]
    public void RefusesABrokenRequestInItsTurn(string broken, int status)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using var c = new RawConnection(server.Port);
        Asked[] two = [new("GET", "/1"), new("GET", "/2")];
        c.Send(two[0].Octets + two[1].Octets + broken + Get("/4"));
        Exchange[] taken = Take(server, two, "two before it");
        Answer(taken[1], "two");
        Assert.True(c.QuietFor(50), "something came before the first answer was given");
        Answer(taken[0], "one");
        Read(c, two[0], "one", "the first");
        Read(c, two[1], "two", "the second");
        Assert.Equal(status, c.ReadResponse().Status);
        Assert.True(c.ServerClosed(), "the connection stayed open");
        Assert.Equal(0, server.Take(0, new nint[1], 50));
    }

    /// <summary>
    /// A client that is gone takes its requests along: their answers, early or in their turn, say 0 and go nowhere, and the worker serves others as
    /// before. (Their memory is given back too: this runs once more under glibc's checked allocator, with every block followed.)
    /// </summary>
    /// <param name="reset">Whether it left with a reset, else by closing: then the server learns it from what it sends.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Trait("Heap", "checked")]
    public void ForgetsTheRequestsOfAClientThatLeft(bool reset)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(64);
        var random = new Random(8);
        for (int round = 0; round < 50; round++)
        {
            Asked[] eight = [.. Enumerable.Range(0, 8).Select(i => new Asked("GET", $"/{i}"))];
            var c = new RawConnection(server.Port);
            c.Send(string.Concat(eight.Select(a => a.Octets)));
            Exchange[] taken = Take(server, eight, $"round {round}");
            int[] order = [.. Enumerable.Range(0, 8)];
            random.Shuffle(order);
            int before = random.Next(8);
            foreach (int i in order[..before])
            {
                Answer(taken[i], "to one that is there");
            }

            if (reset)
            {
                c.Abort();
            }
            else
            {
                c.Dispose();
            }

            if (random.Next(2) == 0)
            {
                Pause.AtLeast(3);                                    // the worker hears of it before the others, or after
            }

            foreach (int i in order[before..])
            {
                Answer(taken[i], "to nobody");
            }
        }

        using var next = new RawConnection(server.Port);
        var one = new Asked("GET", "/next");
        next.Send(one.Octets);
        Answer(Take(server, [one], "the next client")[0], "served");
        Read(next, one, "served", "the next client");
    }

    /// <summary>
    /// A stop waits for the answers to all that was handed over together, and the client gets every one before the end; what a client sent behind them
    /// is served too, for the connection is not between requests.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AStopWaitsForEveryAnswer()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(64);
        using var c = new RawConnection(server.Port);
        Asked[] five = [.. Enumerable.Range(0, 5).Select(i => new Asked("GET", $"/{i}"))];
        var post = new Asked("POST", "/last", "", "Content-Length: 2\r\n", "ok", "ok");
        c.Send(string.Concat(five.Select(a => a.Octets)) + post.Octets);
        Exchange[] taken = Take(server, five, "five");
        Task stop = server.StopInBackground(TestContext.Current.CancellationToken);
        Pause.AtLeast(100);
        for (int i = 4; i >= 0; i--)
        {
            Answer(taken[i], $"answer {i}");
        }

        for (int i = 0; i < 5; i++)
        {
            Read(c, five[i], $"answer {i}", "during the stop");
        }

        Answer(Take(server, [post], "behind them")[0], "stopped");
        Read(c, post, "stopped", "behind them");
        Assert.True(c.ServerClosed(), "the connection outlived the stop");
        await stop;
        Assert.Equal(Ecanceled, server.Take(0, new nint[1], 0));
    }

    /// <summary>
    /// Answers wait for one that the program does not give before the stop's grace ends: the client is let go of, the answer that comes behind the stop is
    /// taken as any, and all of it is freed with the server (which tests/run-linux.sh's checked allocator would tell).
    /// </summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void KeepsWhatWaitedUntilTheLastAnswer()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using var c = new RawConnection(server.Port);
        Asked[] three = [new("GET", "/0"), new("GET", "/1"), new("GET", "/2")];
        c.Send(string.Concat(three.Select(a => a.Octets)));
        Exchange[] taken = Take(server, three, "three");
        Answer(taken[2], "two");
        Answer(taken[1], "one");
        server.Stop();                                               // HA_STOP_GRACE_MS: 5 seconds
        Assert.True(c.ServerClosed(), "the connection outlived the stop");
        Assert.Equal("/0", new Exchange(taken[0].Pointer).Target);
        Answer(taken[0], "nobody's");
    }

    /// <summary>
    /// A ring without room for all of them takes the first ones and the rest is refused, each in its turn: the refusals are there at once, behind answers
    /// that the program has yet to give.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3.2-1#3")]
    [Trait("Heap", "checked")]
    public void RefusesInTheirTurnWhatTheRingHasNoRoomFor()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16, refusalStatus: 429, retryAfter: 7);
        using var c = new RawConnection(server.Port);
        Asked[] twenty = [.. Enumerable.Range(0, 20).Select(i => new Asked("GET", $"/{i}"))];
        c.Send(string.Concat(twenty.Select(a => a.Octets)));
        Exchange[] taken = Take(server, twenty[..16], "sixteen");
        Assert.True(c.QuietFor(50), "a refusal overtook an answer");
        for (int i = 15; i >= 0; i--)
        {
            Answer(taken[i], $"answer {i}");
        }

        for (int i = 0; i < 16; i++)
        {
            Read(c, twenty[i], $"answer {i}", "of the sixteen");
        }

        for (int i = 16; i < 20; i++)
        {
            RawResponse refused = c.ReadResponse();
            Assert.Equal((429, "7"), (refused.Status, refused.Field("Retry-After")));
        }

        c.Send(twenty[0].Octets);                                    // and the connection goes on
        Answer(Take(server, twenty[..1], "behind them")[0], "again");
        Read(c, twenty[0], "again", "behind them");
    }

    /// <summary>
    /// Requests with many fields: what goes along with a request shares the records' room of one buffer (20 KiB), so as many go as fit, and the next ones
    /// come when these are answered. Five of 100 fields take most of it; the number of fields of the one behind them moves the room's end from past the
    /// next request's records through them to before its first. Nobody loses a field.
    /// </summary>
    [Fact]
    public void HandsOverAsManyAsTheirFieldsLeaveRoomFor()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(64);
        nint[] room = new nint[64];
        int parted = 0;
        static Asked Many(int index, int fields) =>
            new("GET", $"/{index}", string.Concat(Enumerable.Range(1, fields - 1).Select(i => $"F{i}: {index + i}\r\n")));

        for (int last = 1; last <= 100; last++)
        {
            Asked[] asked = [.. Enumerable.Range(0, 6).Select(i => Many(i, 100)), Many(6, last), Many(7, 3), Many(8, 1), Many(9, 100)];
            using var c = new RawConnection(server.Port);
            c.Send(string.Concat(asked.Select(a => a.Octets)));
            int first = 0;
            while (first < asked.Length)
            {
                // (a take of its own, not Take's: how many fit is the layout's to say, not this test's)
                int n = server.Take(0, room, 10_000);
                Assert.True(n > 0, $"{last} fields: nothing came behind request {first - 1}");
                parted += first > 0 ? 1 : 0;
                for (int i = n - 1; i >= 0; i--)
                {
                    var x = new Exchange(room[i]);
                    Asked one = asked[first + i];
                    Assert.True(x.Target == one.Target && string.Concat(x.Fields.Select(f => $"{f.Name}: {f.Value}\r\n")) == "Host: t\r\n" + one.Fields,
                        $"{last} fields: request {first + i}: {x.Target}, {x.Fields.Count} fields");
                    Answer(x, one.Target);
                }

                for (int i = 0; i < n; i++)
                {
                    Read(c, asked[first + i], asked[first + i].Target, $"{last} fields");
                }

                first += n;
            }
        }

        Assert.True(parted >= 100, $"{parted} of 100 needed a second buffer");
    }

    /// <summary>
    /// A server's own limits hold for each request of a pipeline as for one alone: a target too long for it, more fields than it allows and a head too
    /// large are refused in their turn, whatever stood before them.
    /// </summary>
    /// <param name="maxHead">max_head (0: the default).</param>
    /// <param name="maxTarget">max_target.</param>
    /// <param name="maxFields">max_fields.</param>
    /// <param name="maxLine">max_line.</param>
    /// <param name="maxSection">max_section.</param>
    /// <param name="status">The refusal.</param>
    [Theory]
    [InlineData(300u, 0u, 0u, 0u, 0u, 431)]
    [InlineData(0u, 100u, 0u, 0u, 0u, 414)]
    [InlineData(0u, 0u, 5u, 0u, 0u, 431)]
    [InlineData(0u, 0u, 0u, 106u, 0u, 414)]
    [InlineData(0u, 0u, 0u, 0u, 33u, 431)]
    public void HoldsTheServersLimitsForEachRequest(uint maxHead, uint maxTarget, uint maxFields, uint maxLine, uint maxSection, int status)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16,
            edit: (ref ServerOptions o) => o.Limits = new H1Limits { MaxHead = maxHead, MaxTarget = maxTarget, MaxFields = maxFields, MaxLine = maxLine, MaxSection = maxSection });
        using var c = new RawConnection(server.Port);
        var allowed = new Asked("GET", "/" + new string('a', 90), "A: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n");
        var over = new Asked("GET", "/" + new string('a', 200), "A: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\nE: 5\r\nF: " + new string('f', 100) + "\r\n");
        c.Send(allowed.Octets + allowed.Octets + over.Octets);
        Exchange[] taken = Take(server, [allowed, allowed], "the two that it allows");
        Answer(taken[1], "two");
        Answer(taken[0], "one");
        Read(c, allowed, "one", "the first");
        Read(c, allowed, "two", "the second");
        Assert.Equal(status, c.ReadResponse().Status);
    }

    /// <summary>
    /// Over HTTPS the same: 1 to 40 requests in one record are handed over by 32, answered backwards and read in order.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3.2-1#3")]
    public void HandsThemOverTogetherOverHttps()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = DeliveryServer.Ringed(64, edit: (ref ServerOptions o) => o.Tls = config.Pointer);
        for (int count = 1; count <= 40; count++)
        {
            Asked[] asked = [.. Enumerable.Range(0, count).Select(i => new Asked("GET", $"/{i}"))];
            using var wire = new HttpsWire(server.Port, ["http/1.1"]);
            Assert.True(wire.Handshake(), $"{count}: the handshake");
            Assert.True(wire.Write(string.Concat(asked.Select(a => a.Octets))) > 0);
            foreach (List<Asked> group in Groups(asked))
            {
                Exchange[] taken = Take(server, group, $"{count} requests");
                for (int i = taken.Length - 1; i >= 0; i--)
                {
                    Answer(taken[i], "answer to " + group[i].Target);
                }
            }

            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count == count), $"{HttpsPlain.Responses(wire.Plain).Count} answers of {count}");
            Assert.Equal(asked.Select(a => "answer to " + a.Target), HttpsPlain.Responses(wire.Plain).Select(r => Encoding.UTF8.GetString(r.Body)));
        }
    }

    /// <summary>
    /// Which requests came in 0-RTT data is each request's own matter (RFC 8470: those may be a replay): three in early data and two behind the
    /// handshake, all there at once, are handed over together, the first three flagged and the last two not.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8-5")]
    public void FlagsTheEarlyOnesOfAPipelineAlone()
    {
        Platform.RequireLinuxX64();
        string[] protocols = ["http/1.1"];
        (TlsTickets world, HttpsConfig config) = HttpsWireTests.EarlyConfig(protocols);
        using (world)
        using (config)
        {
            using var server = DeliveryServer.Ringed(16, edit: (ref ServerOptions o) => o.Tls = config.Pointer);
            byte[] session = HttpsWireTests.FirstSession(server.Port, world, protocols);
            using var wire = new HttpsWire(server.Port, protocols, world, session, early: true) { AutoFlush = false };
            wire.Flush();                                            // the ClientHello alone
            Asked[] five = [.. Enumerable.Range(0, 5).Select(i => new Asked("GET", $"/{i}"))];

            // What follows is held back and leaves in one send: the early records, our Finished, and the records behind it.
            var held = new List<byte>();
            Assert.True(wire.Tls.Send(Encoding.Latin1.GetBytes(string.Concat(five[..3].Select(a => a.Octets)))) > 0);
            held.AddRange(wire.Tls.TakeOutput());
            Assert.True(wire.Handshake(), "the server's flight did not come");
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, wire.ConnectedFlags);
            held.AddRange(wire.Tls.TakeOutput());
            Assert.True(wire.Tls.Send(Encoding.Latin1.GetBytes(string.Concat(five[3..].Select(a => a.Octets)))) > 0);
            held.AddRange(wire.Tls.TakeOutput());
            wire.SendRaw(held.ToArray());

            Exchange[] taken = Take(server, five, "five");
            Assert.Equal("11100", string.Concat(taken.Select(x => (x.Flags & Abi.RequestEarlyData) != 0 ? '1' : '0')));
            for (int i = 4; i >= 0; i--)
            {
                Answer(taken[i], $"answer {i}");
            }

            wire.AutoFlush = true;
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count == 5), "the answers");
            Assert.Equal(five.Select((_, i) => $"answer {i}"), HttpsPlain.Responses(wire.Plain).Select(r => Encoding.UTF8.GetString(r.Body)));
        }
    }

    /// <summary>
    /// Many clients at once, whose pipelines arrive in pieces of any size, on two workers, and four threads that answer in an order nobody planned: each client
    /// reads its own answers in its own order, on connection after connection.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3.2-1#3")]
    public void KeepsEveryClientsOrder()
    {
        Platform.RequireLinuxX64();
        const int Clients = 8, Rounds = 40;
        using var server = DeliveryServer.Ringed(1024, workers: 2);
        using var given = new BlockingCollection<nint>();
        var faults = new ConcurrentQueue<string>();
        Thread[] takers = [server.StartTaker(x => given.Add(x.Pointer)), server.StartTaker(x => given.Add(x.Pointer), worker: 1)];
        Thread[] answerers = [.. Enumerable.Range(0, 4).Select(seed => new Thread(() =>
        {
            var random = new Random(7919 * (seed + 1));
            var held = new List<nint>();
            while (!given.IsCompleted)
            {
                // Up to ten are gathered while more come, and answered in an order of their own.
                if (given.TryTake(out nint one, 1))
                {
                    held.Add(one);
                    if (held.Count < random.Next(1, 11))
                    {
                        continue;
                    }
                }

                random.Shuffle(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(held));
                foreach (nint pointer in held)
                {
                    var x = new Exchange(pointer);
                    if (x.Respond(200, Text(x.Target), ("X-Target", x.Target)) != 0)
                    {
                        faults.Enqueue($"{x.Target} was not answered");
                    }
                }

                held.Clear();
            }
        }) { IsBackground = true, Name = "answerer" })];
        Thread[] clients = [.. Enumerable.Range(0, Clients).Select(client => new Thread(() =>
        {
            try
            {
                var random = new Random(104_729 * (client + 1));
                RawConnection? c = null;
                for (int round = 0; round < Rounds; round++)
                {
                    c ??= new RawConnection(server.Port, timeoutMs: 60_000);
                    Asked[] asked = [.. Enumerable.Range(0, random.Next(1, 101)).Select(i => Draw(random, i))];
                    asked = [.. asked.Select(a => a with { Target = $"/{client}/{round}{a.Target}" })];
                    bool closes = random.Next(5) == 0;
                    if (closes)
                    {
                        asked[^1] = new Asked("GET", $"/{client}/{round}/end", "Connection: close\r\n", Persists: false);
                    }

                    string octets = string.Concat(asked.Select(a => a.Octets));
                    int pieces = random.Next(1, 6);
                    for (int i = 0, from = 0; i < pieces; i++)
                    {
                        int to = i == pieces - 1 ? octets.Length : random.Next(from, octets.Length + 1);
                        c.Send(octets[from..to]);
                        from = to;
                    }

                    foreach (Asked one in asked)
                    {
                        Read(c, one, Text(one.Target), $"client {client}, round {round}");
                    }

                    if (closes)
                    {
                        Assert.True(c.ServerClosed(), $"client {client}, round {round}: no end");
                        c.Dispose();
                        c = null;
                    }
                }

                c?.Dispose();
            }
            catch (Exception e)
            {
                faults.Enqueue($"client {client}: {e.Message}");
            }
        }) { IsBackground = true, Name = "client" })];
        foreach (Thread thread in answerers.Concat(clients))
        {
            thread.Start();
        }

        foreach (Thread thread in clients)
        {
            Assert.True(thread.Join(TimeSpan.FromMinutes(3)), "a client never got its answers");
        }

        server.Stop();
        foreach (Thread thread in takers)
        {
            Assert.True(thread.Join(TimeSpan.FromSeconds(10)), "a taker never heard the stop");
        }

        given.CompleteAdding();
        foreach (Thread thread in answerers)
        {
            Assert.True(thread.Join(TimeSpan.FromSeconds(10)), "an answerer did not end");
        }

        Assert.Empty(faults);
    }

    /// <summary>The text that a target is answered with in <see cref="KeepsEveryClientsOrder"/>: what the client may compute by itself, of 0 to 1,499 chars.</summary>
    /// <param name="target">The target.</param>
    /// <returns>The text.</returns>
    private static string Text(string target)
    {
        int sum = target.Sum(c => c * 31);
        return new string((char)('a' + sum % 26), sum % 1_500);
    }
}
