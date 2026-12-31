using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Answers that come from another thread are written into memory that their exchange has for them already (driver.inc's <c>exchange.room</c>): what the
/// request's records leave of their area over HTTP/1.1, a share of the buffer for each of several pipelined requests, what the stream and its request's head leave of
/// their block over HTTP/2, a larger one once an answer has needed it; and into a block of the allocator's where they do not fit. Which of them it was may
/// make no difference to anybody: the client gets the answer whole, the requests that lie beside the room stay as they came, and nothing is
/// freed that was not allocated, whoever is gone by then.
/// </summary>
/// <remarks>
/// Every test has ring delivery, so that this thread answers what a worker read. Where a room ends is the layout's to say: the tests give answers of
/// every length around it instead of naming it. Those with the trait <c>Heap</c> run again under glibc's checked allocator (tests/run-linux.sh, run_heap).
/// </remarks>
public sealed class AnswerRoomTests
{
    /// <summary>One connection over either version, as these tests need it: GETs go out by number, and each one's answer is read by it.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="http2">HTTP/2 (else HTTP/1.1).</param>
    private sealed class Client(int port, bool http2) : IDisposable
    {
        /// <summary>The connection over HTTP/1.1, or null.</summary>
        private readonly RawConnection? one = http2 ? null : new RawConnection(port, timeoutMs: 30_000);

        /// <summary>The connection over HTTP/2, or null.</summary>
        private readonly H2Connection? two = http2 ? new H2Connection(port) : null;

        /// <summary>
        /// Sends requests in one piece, so that the server reads them in one turn and hands them over together: GETs for <c>/first</c> and the numbers behind it.
        /// </summary>
        /// <param name="first">The first one's number; each number is used once on a connection, in rising order.</param>
        /// <param name="requests">Each request's fields beside those that it must have.</param>
        public void SendAll(int first, params (string Name, string Value)[][] requests)
        {
            one?.Send(string.Concat(requests.Select((fields, i) =>
                $"GET /{first + i} HTTP/1.1\r\nHost: t\r\n{string.Concat(fields.Select(f => $"{f.Name}: {f.Value}\r\n"))}\r\n")));
            two?.SendFrames([.. requests.Select((fields, i) => (H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream,
                1 + 2 * (first + i), two.RequestBlock("GET", $"/{first + i}", fields)))]);
        }

        /// <summary>Sends one request.</summary>
        /// <param name="number">Its number.</param>
        /// <param name="fields">Its fields beside those that it must have.</param>
        public void Send(int number, params (string Name, string Value)[] fields) => SendAll(number, fields);

        /// <summary>Reads the answer to a request.</summary>
        /// <param name="number">The request's number (over HTTP/1.1 it must be the next one).</param>
        /// <returns>The status, the value of the field x-number, or null, and the content.</returns>
        /// <exception cref="IOException">The connection ended, or the stream was reset, before the answer had come.</exception>
        public (int Status, string? Number, byte[] Body) Read(int number)
        {
            if (one is not null)
            {
                RawResponse response = one.ReadResponse();
                return (response.Status, response.Field("x-number"), response.Body);
            }

            H2Response answer = two!.ReadResponse(1 + 2 * number);
            if (answer.Body.Length > 0)
            {
                two.SendU32(H2Connection.WindowUpdate, 0, (uint)answer.Body.Length);     // or the connection's window, 64 KiB, ends with the hundredth answer
            }

            return (answer.Status, ValueOf(answer, "x-number"), answer.Body);
        }

        /// <summary>Resets one HTTP/2 stream with CANCEL; over HTTP/1.1, which has nothing of the kind, does nothing.</summary>
        /// <param name="number">The request's number.</param>
        public void Reset(int number) => two?.SendU32(H2Connection.RstStream, 1 + 2 * number, H2Connection.Cancel);

        /// <summary>Ends the connection with a reset: the server learns of it at once.</summary>
        public void Abort()
        {
            one?.Abort();
            two?.Abort();
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            one?.Dispose();
            two?.Dispose();
        }
    }

    /// <summary>The value of an HTTP/2 answer's first field with a name.</summary>
    /// <param name="answer">The answer.</param>
    /// <param name="name">The name, in lower case as HTTP/2 sends it.</param>
    /// <returns>The value, or null.</returns>
    private static string? ValueOf(H2Response answer, string name) => answer.Fields.FirstOrDefault(f => f.Name == name)?.Value;

    /// <summary>A content of this length that differs from every other length's nearly everywhere, so that a piece of another answer shows.</summary>
    /// <param name="length">The length.</param>
    /// <param name="salt">Tells contents of one length apart.</param>
    /// <returns>The octets.</returns>
    private static byte[] Content(int length, int salt = 0)
    {
        byte[] content = new byte[length];
        for (int i = 0; i < length; i++)
        {
            content[i] = (byte)(i * 31 + length * 7 + salt * 13 + (i >> 8));
        }

        return content;
    }

    /// <summary>Holds an answer against what was given: its status, its number and every octet.</summary>
    /// <param name="c">The client, which reads it.</param>
    /// <param name="number">The request's number.</param>
    /// <param name="content">The content that was given.</param>
    /// <param name="what">Names the case in a failure.</param>
    private static void Check(Client c, int number, byte[] content, string what)
    {
        (int status, string? got, byte[] body) = c.Read(number);
        Assert.True(status == 200 && got == $"{number}" && body.AsSpan().SequenceEqual(content),
            $"{what}: the answer to {number}: {status}, {got}, {body.Length} octets for {content.Length}, the first other one at {body.AsSpan().CommonPrefixLength(content)}");
    }

    /// <summary>Takes so many exchanges from worker 0, however many come at a time.</summary>
    /// <param name="server">The server.</param>
    /// <param name="count">How many.</param>
    /// <returns>Their pointers, in the order they came.</returns>
    private static nint[] TakeAll(DeliveryServer server, int count)
    {
        nint[] taken = new nint[count];
        for (int had = 0; had < count;)
        {
            int n = server.Take(0, taken.AsSpan(had), 10_000);
            Assert.True(n > 0, $"{had} of {count} requests came, then {n}");
            had += n;
        }

        return taken;
    }

    /// <summary>
    /// An answer of every length from nothing to well past the largest room arrives whole, over one connection: with a request of one field, whose room is the
    /// largest, with one of 100, whose room is the smallest that a server's defaults leave over HTTP/1.1, and over HTTP/2 with heads that take most of their
    /// stream's block, or are too large for it. There the first answer that has no room lets the next streams have a larger block, so the lengths go past the end of that one's too.
    /// </summary>
    /// <param name="http2">The version.</param>
    /// <param name="fields">The request's fields beside its first ones.</param>
    /// <param name="most">The longest content.</param>
    [Theory]
    [InlineData(false, 0, 4_300)]
    [InlineData(false, 99, 1_200)]
    [InlineData(true, 0, 4_700)]
    [InlineData(true, 35, 3_700)]
    [InlineData(true, 60, 2_900)]
    public void SendsAnAnswerOfEveryLength(bool http2, int fields, int most)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using var c = new Client(server.Port, http2);
        (string, string)[] extra = [.. Enumerable.Range(0, fields).Select(i => ($"f{i}", $"{i}"))];
        for (int length = 0; length <= most; length++)
        {
            c.Send(length, extra);
            var x = new Exchange(TakeAll(server, 1)[0]);
            Assert.Equal($"/{length}", x.Target);
            Assert.Equal(0, x.Respond(200, Content(length), ("x-number", $"{length}")));
            Check(c, length, Content(length), $"{fields} fields");
        }
    }

    /// <summary>
    /// The head may be what does not fit: answers without a content whose one field has every length around the rooms' ends, and answers of 1 to 61 fields.
    /// </summary>
    /// <param name="http2">The version.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SendsAHeadOfEveryLength(bool http2)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using var c = new Client(server.Port, http2);
        int number = 0;
        for (int length = 0; length <= 4_300; length += http2 && length > 1_800 ? 97 : 1, number++)
        {
            c.Send(number);
            string value = new((char)('a' + length % 26), length);
            Assert.Equal(0, new Exchange(TakeAll(server, 1)[0]).Respond(200, "", ("x-number", value)));
            (int status, string? got, byte[] body) = c.Read(number);
            Assert.True(status == 200 && got == value && body.Length == 0, $"a value of {length} octets: {status}, {got?.Length}");
        }

        for (int count = 0; count <= 60; count++, number++)
        {
            c.Send(number);
            (string, string)[] fields = [.. Enumerable.Range(0, count).Select(i => ($"x-{i}", new string('v', i))), ("x-number", $"{number}")];
            Assert.Equal(0, new Exchange(TakeAll(server, 1)[0]).Respond(200, Content(20, count), fields));
            Check(c, number, Content(20, count), $"{count + 1} fields");
        }
    }

    /// <summary>
    /// A request may fill its records' area to the end: on a server that allows 200 fields, requests of 180 to 200 leave no room for an answer, or one of a few
    /// octets, and are answered all the same; so are those whose trailer section takes of what is left. What lies behind that area is the connection's input: the
    /// request that came behind each of them, one that waits for its answer, stays as it came.
    /// </summary>
    [Fact]
    public void AnswersARequestThatLeavesNoRoom()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16, edit: (ref ServerOptions o) => o.Limits = new H1Limits { MaxFields = 200 });
        using var c = new RawConnection(server.Port);
        for (int fields = 180; fields <= 200; fields++)
        {
            string head = "Host: t\r\n" + string.Concat(Enumerable.Range(1, fields - 1).Select(i => $"f{i}: {i}\r\n"));
            foreach (int length in new[] { 0, 1, 20, 100, 700, 9_000 })
            {
                c.Send($"GET /{fields} HTTP/1.1\r\n{head}\r\nPOST /behind/{length} HTTP/1.1\r\nHost: t\r\nX-Own: mine\r\nContent-Length: 2\r\n\r\nok");
                var x = new Exchange(TakeAll(server, 1)[0]);
                Assert.Equal((fields, $"f{fields - 1}", $"{fields - 1}"), (x.Fields.Count, x.Fields[^1].Name, x.Fields[^1].Value));
                Assert.Equal(0, x.Respond(200, Content(length)));
                Assert.Equal(Content(length), c.ReadResponse().Body);
                var behind = new Exchange(TakeAll(server, 1)[0]);
                Assert.Equal(($"/behind/{length}", "mine", "ok"), (behind.Target, behind.Field("X-Own"), Encoding.Latin1.GetString(behind.Body)));
                Assert.Equal(0, behind.Respond(200, "behind"));
                Assert.Equal("behind", c.ReadResponse().Text);
            }

            // With a content, whose framing is a field more, and as many trailer fields as there is a record left for (nine at the most).
            int trailers = Math.Min(9, 199 - fields);
            if (trailers >= 0)
            {
                c.Send($"POST /{fields} HTTP/1.1\r\n{head}Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n"
                    + string.Concat(Enumerable.Range(0, trailers).Select(i => $"t{i}: {i}\r\n")) + "\r\n");
                var x = new Exchange(TakeAll(server, 1)[0]);
                Assert.Equal(("ok", fields + 1, trailers), (Encoding.Latin1.GetString(x.Body), x.Fields.Count, x.Trailers.Count));
                Assert.Equal(0, x.Respond(200, Content(300)));
                Assert.Equal(Content(300), c.ReadResponse().Body);
            }
        }
    }

    /// <summary>
    /// An answer may be made of its own request, whose octets, records and trailers lie beside the room that it is written into: an echo hands the library the
    /// request's own records where they lie, those of its head or those of its trailers by turns, and its content's own pointer, and the client gets back what it sent.
    /// (And under the checked allocator nothing is left of an HTTP/2 request that had a content, or trailers, beside its stream's block.)
    /// </summary>
    /// <param name="http2">The version.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Trait("Heap", "checked")]
    public unsafe void EchoesARequestFromItsOwnMemory(bool http2)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using RawConnection? one = http2 ? null : new RawConnection(server.Port);
        using H2Connection? two = http2 ? new H2Connection(server.Port) : null;
        for (int count = 0; count <= 60; count++)
        {
            (string Name, string Value)[] fields = [.. Enumerable.Range(0, count).Select(i => ($"x-{i}", new string((char)('a' + i % 26), i % 40)))];
            (string Name, string Value)[] trailers = [.. Enumerable.Range(0, count % 7).Select(i => ($"t-{i}", new string((char)('A' + i), 3 * i)))];
            byte[] content = Content(count % 5 == 0 ? 0 : count * 11, 3);        // (none at all, with trailers behind it, is a case of its own)
            int stream = 1 + 2 * count;
            if (one is not null)
            {
                string Lines((string Name, string Value)[] all) => string.Concat(all.Select(f => $"{f.Name}: {f.Value}\r\n"));
                one.Send($"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n{Lines(fields)}\r\n"
                    + (content.Length > 0 ? $"{content.Length:x}\r\n{Encoding.Latin1.GetString(content)}\r\n" : "") + $"0\r\n{Lines(trailers)}\r\n");
            }
            else
            {
                two!.SendFrame(H2Connection.Headers, H2Connection.EndHeaders, stream, two.RequestBlock("POST", "/", fields));
                two.SendFrame(H2Connection.Data, trailers.Length == 0 ? H2Connection.EndStream : 0, stream, content);
                if (trailers.Length > 0)
                {
                    two.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream, two.Block(trailers));
                }
            }

            nint x = TakeAll(server, 1)[0];
            HttpRequest* request = Native.ExchangeRequest(x);
            nuint length;
            byte* body = Native.ExchangeBody(x, &length);
            uint trailing;
            HttpField* tail = Native.ExchangeTrailers(x, &trailing);
            Assert.Equal(((nuint)content.Length, (uint)trailers.Length), (length, trailing));
            int own = (int)request->FieldCount - count;                      // Host and Transfer-Encoding, which no echo may have, came first
            bool ofHead = count % 2 == 0;
            Assert.Equal(0, Native.ExchangeRespond(x, 200, ofHead ? request->Fields + own : tail, ofHead ? (uint)count : trailing, body, length));

            Func<string, string?> valueOf;
            byte[] came;
            if (one is not null)
            {
                RawResponse answer = one.ReadResponse();
                (valueOf, came) = (answer.Field, answer.Body);
            }
            else
            {
                H2Response answer = two!.ReadResponse(stream);
                (valueOf, came) = (name => ValueOf(answer, name), answer.Body);
            }

            Assert.Equal(content, came);
            Assert.All(ofHead ? fields : trailers, f => Assert.Equal(f.Value, valueOf(f.Name)));
        }
    }

    /// <summary>
    /// The requests that are still with the program stay as they came while the ones beside them are answered: of up to 32 requests that were handed over together,
    /// answered in any order with contents of any length up to 1,500 octets, each one that is held reads the same behind every answer.
    /// </summary>
    /// <param name="http2">The version: streams, or pipelined requests.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesTheOtherRequestsAsTheyCame(bool http2)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(64);
        var random = new Random(31);
        for (int round = 0; round < 96; round++)
        {
            using var c = new Client(server.Port, http2);
            int count = 1 + round % 32;
            (string, string)[][] fields = [.. Enumerable.Range(0, count).Select(_ =>
                Enumerable.Range(0, random.Next(8)).Select(f => ($"x-{f}", new string((char)('a' + random.Next(26)), random.Next(30)))).ToArray())];
            c.SendAll(0, fields);
            var waiting = new List<nint>(TakeAll(server, count));
            int[] lengths = [.. Enumerable.Range(0, count).Select(_ => random.Next(1_500))];
            while (waiting.Count > 0)
            {
                int which = random.Next(waiting.Count);
                var x = new Exchange(waiting[which]);
                waiting.RemoveAt(which);
                int number = int.Parse(x.Target.AsSpan(1), CultureInfo.InvariantCulture);
                Assert.Equal(0, x.Respond(200, Content(lengths[number], number), ("x-number", $"{number}")));
                foreach (nint held in waiting)
                {
                    var other = new Exchange(held);
                    int its = int.Parse(other.Target.AsSpan(1), CultureInfo.InvariantCulture);
                    Assert.Equal(fields[its], other.Fields.Where(f => f.Name.StartsWith("x-", StringComparison.Ordinal)).Select(f => (f.Name, f.Value)));
                }
            }

            for (int i = 0; i < count; i++)
            {
                Check(c, i, Content(lengths[i], i), $"round {round}, of {count}");
            }
        }
    }

    /// <summary>
    /// An answer that is refused for a field nobody may send leaves the exchange as it was, wherever it was being written: it is answered again, and the
    /// client gets that answer alone.
    /// </summary>
    /// <param name="http2">The version.</param>
    /// <param name="length">The content's length: with a room, or without.</param>
    [Theory]
    [InlineData(false, 100)]
    [InlineData(false, 20_000)]
    [InlineData(true, 100)]
    [InlineData(true, 20_000)]
    [Trait("Heap", "checked")]
    public void AnswersAgainWhatWasRefused(bool http2, int length)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using var c = new Client(server.Port, http2);
        for (int number = 0; number < 20; number++)
        {
            c.Send(number);
            var x = new Exchange(TakeAll(server, 1)[0]);
            Assert.True(x.Respond(200, Content(length), ("x-number", "a\nb")) < 0);
            Assert.True(x.Respond(200, Content(length), ("x number", "a")) < 0);
            Assert.True(x.Respond(99, Content(length)) < 0);
            Assert.Equal(0, x.Respond(200, Content(length, number), ("x-number", $"{number}")));
            Check(c, number, Content(length, number), "the one that was not refused");
        }
    }

    /// <summary>
    /// Answers that nobody waits for any more go nowhere, wherever they were written, and nothing is freed twice: clients that reset a stream or leave altogether
    /// while the program has their requests, some answered before that and some behind it. The next client is served as ever.
    /// </summary>
    /// <param name="http2">The version.</param>
    /// <param name="length">The contents' length: with a room, or without.</param>
    [Theory]
    [InlineData(false, 100)]
    [InlineData(false, 20_000)]
    [InlineData(true, 100)]
    [InlineData(true, 20_000)]
    [Trait("Heap", "checked")]
    public void ForgetsWhatNobodyWaitsFor(bool http2, int length)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(64);
        var random = new Random(17);
        for (int round = 0; round < 60; round++)
        {
            using var c = new Client(server.Port, http2);
            c.SendAll(0, [], [], [], [], [], []);
            nint[] taken = TakeAll(server, 6);
            random.Shuffle(taken);
            int before = random.Next(7);
            foreach (nint x in taken[..before])
            {
                Assert.Equal(0, new Exchange(x).Respond(200, Content(length)));
            }

            if (random.Next(2) == 0)
            {
                c.Reset(random.Next(6));
                Pause.AtLeast(1);
            }

            if (random.Next(4) != 0)
            {
                c.Abort();
            }

            if (random.Next(2) == 0)
            {
                Pause.AtLeast(3);                                            // the worker hears of it before the answers, or behind them
            }

            foreach (nint x in taken[before..])
            {
                Assert.Equal(0, new Exchange(x).Respond(200, Content(length)));
            }
        }

        using var next = new Client(server.Port, http2);
        next.Send(0);
        Assert.Equal(0, new Exchange(TakeAll(server, 1)[0]).Respond(200, Content(length), ("x-number", "0")));
        Check(next, 0, Content(length), "the next client");
    }

    /// <summary>
    /// Answers that come once the server has stopped wait in a queue that no worker looks at, and go with the server: small ones, which lie in their request's
    /// memory, and large ones, over both versions, several to a connection. (The stop lets go of the clients after its five seconds of grace.)
    /// </summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void FreesTheAnswersThatCameBehindTheStop()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(64);
        Client[] clients = [.. Enumerable.Range(0, 8).Select(i => new Client(server.Port, http2: i % 2 == 1))];
        var taken = new List<nint>();
        foreach (Client c in clients)
        {
            c.SendAll(0, [], [], []);
            taken.AddRange(TakeAll(server, 3));
        }

        server.Stop();
        for (int i = 0; i < taken.Count; i++)
        {
            Assert.Equal(0, new Exchange(taken[i]).Respond(200, Content(i % 4 == 3 ? 20_000 : 50 * (i % 5))));
        }

        foreach (Client c in clients)
        {
            c.Dispose();
        }
    }
}
