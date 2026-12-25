using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The fields behind an answer's body reach the program in <see cref="HttpResponseMessage.TrailingHeaders"/>, over HTTP/1.1, HTTP/2 and HTTP/3 and with either engine: the same ones as with .NET's handler, which runs beside
/// ours, however the program reads and however the answer came. (Over the library alone: <see cref="UpstreamTrailerTests"/>; a program that lives by them: <see cref="HttpClientGrpcTests"/>.)
/// </summary>
/// <remarks>
/// .NET's handler speaks HTTP/3 only where it finds libmsquic. Elsewhere ours is held over HTTP/3 to what .NET's gave the program over HTTP/2: the two versions have the same rules for these fields, in .NET's handler too, which a machine with
/// libmsquic proves (tests/interop/run.sh runs this class there).
/// </remarks>
[Collection(nameof(OneWorkerCollection))]          // (the handler's upstreams for streams are ONE_WORKER ones by default)
public sealed class HttpClientTrailerTests
{
    /// <summary>Every way a program comes to the end of an answer's content.</summary>
    private enum Reading
    {
        /// <summary>SendAsync reads it whole, the usual way.</summary>
        Buffered,

        /// <summary>Send, which holds the thread. .NET's handler has it for HTTP/1.1 alone.</summary>
        BufferedByTheThread,

        /// <summary>The content as a text, once the head is there.</summary>
        Text,

        /// <summary>The content's stream, 777 octets at a time: our handler reads ahead.</summary>
        Stream,

        /// <summary>The content's stream, 300,000 octets at a time: more than our handler reads ahead, so the octets come straight into the program's own room.</summary>
        LargeReads,

        /// <summary>A large read first, then small ones, so that both ways meet in one answer.</summary>
        MixedReads,

        /// <summary>The content's stream, read by the thread, 777 octets at a time.</summary>
        StreamByTheThread,

        /// <summary>The content's stream, read by the thread, 300,000 octets at a time.</summary>
        LargeReadsByTheThread,

        /// <summary>CopyToAsync into memory: our handler waits for the end of it.</summary>
        Copy,

        /// <summary>CopyToAsync into a stream of the program's own: our handler hands on what comes.</summary>
        CopyToItsOwn,

        /// <summary>A few octets by the stream, the rest by its CopyToAsync.</summary>
        CopyOfTheRest,

        /// <summary>CopyTo, which holds the thread.</summary>
        CopyByTheThread,
    }

    /// <summary>A stream of a program's own: a target that a handler cannot know.</summary>
    private sealed class ItsOwn : MemoryStream;

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>What says that HTTP/1.1's next message, or this one, is another than its head told. Over HTTP/2 and HTTP/3 no message may have them, trailers neither (RFC 9113 8.2.2, RFC 9114 4.2).</summary>
    private static readonly string[] s_ofTheConnection = ["Connection", "Keep-Alive", "Proxy-Connection", "TE", "Transfer-Encoding", "Upgrade"];

    /// <summary>
    /// Every field's name that .NET's handler has a rule for, as its own list has them - so that a name which the next .NET adds is in here by itself -, each with a value that says which it is.
    /// </summary>
    /// <returns>Names and values.</returns>
    private static (string Name, string Value)[] Known()
    {
        FieldInfo[] fields = [.. typeof(HttpClient).Assembly.GetType("System.Net.Http.Headers.KnownHeaders", throwOnError: true)!
            .GetFields(BindingFlags.Public | BindingFlags.Static).Where(field => field.FieldType.Name == "KnownHeader")];
        string[] names = [.. fields.Select(field => (string)field.FieldType.GetProperty("Name")!.GetValue(field.GetValue(null))!).Where(name => name[0] != ':')];
        Assert.True(names.Length > 80 && names.Contains("ETag") && names.Contains("Content-Length"), $"{names.Length} names: {string.Join(", ", names)}");
        return [.. names.Select((name, i) => (name, $"\"v{i}\""))];
    }

    /// <summary>What a test sends behind an answer: every name that .NET knows, and what else a value or a name can be.</summary>
    /// <param name="version">The answer's version: over HTTP/2 and HTTP/3 names are written small, and those of a connection stay out.</param>
    /// <returns>The fields, values one character an octet.</returns>
    private static (string Name, string Value)[] Fields(int version)
    {
        (string Name, string Value)[] fields =
        [
            .. Known(),
            ("grpc-status", "13"), ("grpc-message", "a%20b"),
            ("X-Several", "1"), ("X-Other", "between"), ("X-Several", "2"), ("x-several", "1"),
            // (a name of .NET's list in other letters is that name)
            ("wArNiNg", "\"late\""),
            ("X-Empty", ""), ("X-Latin", "\u00e9t\u00e9"), ("X-Utf8", Octets("\u00e9t\u00e9")), ("X-List", "a, b;c=\"d, e\""),
            // (one field is read as UTF-8 where it is that; .NET takes it over HTTP/2 and HTTP/3 alone)
            ("Location", Octets("/caf\u00e9")), ("Location", "/caf\u00e9"),
            ("ETag", "W/\"later\""), ("Content-MD5", "Q2hlY2sgSW50ZWdyaXR5IQ=="), ("last-MODIFIED", "Thu, 24 Dec 2026 08:49:37 GMT"),
        ];
        return version == 11 ? fields : [.. fields.Where(field => !s_ofTheConnection.Contains(field.Name, StringComparer.OrdinalIgnoreCase)).Select(field => (field.Name.ToLowerInvariant(), field.Value))];
    }

    /// <summary>A text's UTF-8, one character an octet.</summary>
    /// <param name="text">The text.</param>
    /// <returns>Its octets.</returns>
    private static string Octets(string text) => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(text));

    /// <summary>What a program sees behind an answer: every field as it came, in the order the message has them, and then as .NET reads them.</summary>
    /// <param name="response">The answer.</param>
    /// <returns>The text.</returns>
    private static string Behind(HttpResponseMessage response) =>
        $"{string.Join("\n", response.TrailingHeaders.NonValidated.Select(field => $"{field.Key}: {string.Join(" | ", field.Value)}"))}\n--\n" +
        $"{string.Join("\n", response.TrailingHeaders.Select(field => $"{field.Key}: {string.Join(" | ", field.Value)}"))}\n--\n{response.TrailingHeaders.ETag}, {response.TrailingHeaders.Date}";

    /// <summary>Sends one GET and reads its answer in one way.</summary>
    /// <param name="client">The client.</param>
    /// <param name="address">The address.</param>
    /// <param name="version">The version, exactly.</param>
    /// <param name="reading">The way.</param>
    /// <param name="open">Lets the origin go on behind the answer's head.</param>
    /// <param name="whole">The handler tells of an answer once it has all of it, whatever the program asked for: ours over the blocking client.</param>
    /// <returns>The content, the names of the fields ahead of it, and what came behind it.</returns>
    private static async Task<string> ReadAsync(HttpClient client, Uri address, Version version, Reading reading, Action open, bool whole = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, address) { Version = version, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        bool buffered = reading is Reading.Buffered or Reading.BufferedByTheThread;
        if (buffered || whole)
        {
            // Nobody has the head before the end here: the origin goes on by itself, a moment later.
            _ = Task.Delay(10, Ends).ContinueWith(_ => open(), Ends, TaskContinuationOptions.None, TaskScheduler.Default);
        }

        using HttpResponseMessage response = reading == Reading.BufferedByTheThread
            ? client.Send(request, Ends)
            : await client.SendAsync(request, buffered ? HttpCompletionOption.ResponseContentRead : HttpCompletionOption.ResponseHeadersRead, Ends);
        if (!buffered && !whole)
        {
            open();
        }

        // (asked for once: the typed half of it reads the values, and .NET writes back what it read, Content-Location's quotes as %22)
        string? behind = null;
        var all = new MemoryStream();
        byte[] room = new byte[300_000];
        int read;
        switch (reading)
        {
            case Reading.Buffered or Reading.BufferedByTheThread:
                behind = Behind(response);                                  // (before the content is asked for: it was read already)
                all.Write(await response.Content.ReadAsByteArrayAsync(Ends));
                break;
            case Reading.Text:
                all.Write(Encoding.Latin1.GetBytes(await response.Content.ReadAsStringAsync(Ends)));
                break;
            case Reading.Stream or Reading.LargeReads or Reading.MixedReads:
            {
                await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
                int size = reading == Reading.Stream ? 777 : room.Length;
                while ((read = await stream.ReadAsync(room.AsMemory(0, size), Ends)) > 0)
                {
                    all.Write(room, 0, read);
                    size = reading == Reading.LargeReads ? room.Length : 777;
                }

                break;
            }

            case Reading.StreamByTheThread or Reading.LargeReadsByTheThread:
            {
                using Stream stream = response.Content.ReadAsStream(Ends);
                while ((read = stream.Read(room, 0, reading == Reading.StreamByTheThread ? 777 : room.Length)) > 0)
                {
                    all.Write(room, 0, read);
                }

                break;
            }

            case Reading.Copy:
                await response.Content.CopyToAsync(all, Ends);
                break;
            case Reading.CopyToItsOwn:
                all = new ItsOwn();
                await response.Content.CopyToAsync(all, Ends);
                break;
            case Reading.CopyOfTheRest:
            {
                await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
                read = await stream.ReadAsync(room.AsMemory(0, 3), Ends);
                all.Write(room, 0, read);
                await stream.CopyToAsync(all, Ends);
                break;
            }

            default:
                response.Content.CopyTo(all, null, Ends);
                break;
        }

        // (the head's names too: nothing that came behind may have gone in there)
        return $"{all.Length} octets, {Convert.ToHexString(SHA256.HashData(all.ToArray()))}\nahead of it: "
            + $"{string.Join(", ", response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated).Select(field => field.Key))}\nbehind it:\n{behind ?? Behind(response)}";
    }

    /// <summary>An origin whose answers a test reads with one handler after the other.</summary>
    /// <param name="version">The version.</param>
    /// <param name="script">Writes an answer.</param>
    /// <param name="run">The test, for one handler: whose it is, the client, the origin's address.</param>
    /// <returns>When every handler is through.</returns>
    private static async Task ForEachAsync(int version, Action<TrailerWire> script, Func<SideBySideHandler, HttpClient, Uri, Task> run)
    {
        Platform.RequireLinuxX64();
        using TlsTestPki? pki = version == 30 ? new TlsTestPki() : null;
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            if ((which == SideBySideHandler.Blocking && version != 11) || (which == SideBySideHandler.DotNet && version == 30 && !HasQuic))
            {
                continue;                                                   // (the blocking client speaks HTTP/1.1 alone)
            }

            using var origin = new TrailerOrigin(version, script, pki is null ? null : HttpClientHttp3Tests.CredentialOf(pki));
            using HttpClient client = SideBySide.Client(which, settings => settings.AutomaticDecompression = DecompressionMethods.All, root: pki?.Root);
            // (the origin is at 127.0.0.1 alone: .NET's QUIC would try ::1 for the name; ours wants the certificate's name)
            await run(which, client, new Uri(version != 30 ? $"http://127.0.0.1:{origin.Port}/" : which == SideBySideHandler.DotNet ? $"https://127.0.0.1:{origin.Port}/" : $"https://localhost:{origin.Port}/"));
            origin.AssertNoFailure();
        }
    }

    /// <summary>.NET's handler speaks HTTP/3 here.</summary>
    private static bool HasQuic => OperatingSystem.IsLinux() && QuicConnection.IsSupported;

    /// <summary>
    /// Every name that .NET's handler has a rule for, and what else a name or a value can be, behind an answer that came whole and behind one that came in pieces, plain and coded, short and long, read in every way there is: the program is given
    /// what .NET's handler gives it, in the same order - over HTTP/1.1 not those fields that say how a message is framed, routed, kept or authenticated, over the other two all of them.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="pieces">The head comes first, the rest once the program has that; else all at once.</param>
    /// <param name="coded">The content is coded with gzip, and decoded.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11, false, false)]
    [InlineData(11, false, true)]
    [InlineData(11, true, false)]
    [InlineData(11, true, true)]
    [InlineData(20, false, false)]
    [InlineData(20, true, false)]
    [InlineData(20, true, true)]
    [InlineData(30, false, false)]
    [InlineData(30, true, false)]
    [InlineData(30, true, true)]
    [Requirement("RFC9110-6.5.1-3", "RFC9110-6.5.2-3")]
    public async Task AreWhatDotNetsHandlerTells(int version, bool pieces, bool coded)
    {
        (string, string)[] fields = Fields(version);
        var asked = new Gate();
        void Answer(TrailerWire wire)
        {
            byte[] content = CodedContent.Text(int.Parse(wire.Target[1..], CultureInfo.InvariantCulture));
            content = coded ? CodedContent.Code("gzip", content) : content;
            byte[] head = wire.Head(coded ? [("content-encoding", "gzip")] : []);
            // (10,000 octets a piece: HTTP/2's frames are 16,384 octets at most, and .NET's window for a stream is 65,535 at first)
            byte[] framed = [.. content.Chunk(10_000).SelectMany(piece => wire.Content(piece))];
            if (pieces)
            {
                wire.Send(head);
                asked.Pass();
                wire.End(framed, fields);
            }
            else
            {
                wire.End([.. head, .. framed], fields);
            }
        }

        // Every length, read in every way, one after the other over one connection.
        async Task<List<string>> ReadAllAsync(SideBySideHandler which, int over, HttpClient client, Uri origin)
        {
            var told = new List<string>();
            foreach (int length in new[] { 0, 10, 50_000 })
            {
                foreach (Reading reading in Enum.GetValues<Reading>())
                {
                    if (reading == Reading.BufferedByTheThread && over != 11)
                    {
                        continue;                                           // (.NET's handler refuses it there)
                    }

                    told.Add($"{length} octets, {reading}: {await ReadAsync(client, new Uri(origin, $"/{length}"), new Version(over / 10, over % 10), reading, pieces ? asked.Open : () => { }, whole: which == SideBySideHandler.Blocking)}");
                }
            }

            return told;
        }

        List<string>? expected = null;
        if (version == 30 && !HasQuic)
        {
            // .NET's handler over HTTP/2: another framing of the same fields (see the class's remarks).
            await ForEachAsync(20, Answer, async (which, client, origin) => expected ??= which == SideBySideHandler.DotNet ? await ReadAllAsync(which, 20, client, origin) : null);
        }

        int held = 0;
        await ForEachAsync(version, Answer, async (which, client, origin) =>
        {
            List<string> told = await ReadAllAsync(which, version, client, origin);
            if (expected is null)
            {
                Assert.Equal(SideBySideHandler.DotNet, which);
                expected = told;
                return;
            }

            held++;
            Assert.All(expected.Zip(told), both => Assert.True(both.First == both.Second, $"{which} did not do as .NET's handler.\n--- .NET's\n{both.First}\n--- {which}\n{both.Second}"));
        });

        // What the case is there for, so that the handlers cannot agree on nothing.
        Assert.Equal(version == 11 ? 2 : 1, held);
        Assert.All(expected!, told =>
        {
            Assert.Contains("\ngrpc-status: ", told, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(" | 13\n", told, StringComparison.Ordinal);
            Assert.Contains("\nX-Several: 1 | 2 | 1\n", told, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(version != 11, told.Contains("\nLocation: ", StringComparison.Ordinal));
            Assert.Contains(version == 11 ? "\nahead of it: Transfer-Encoding\n" : "\nahead of it: \n", told, StringComparison.Ordinal);
        });
    }

    /// <summary>
    /// They are there with the end of the content and not before: a program that has every octet of an answer whose end has not come sees none, and the read that says the end brings them, a second later or a day. (Not over the blocking client,
    /// whose answers come whole.)
    /// </summary>
    /// <param name="version">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11)]
    [InlineData(20)]
    [InlineData(30)]
    public async Task ComeWithTheEnd(int version)
    {
        var end = new Gate();
        await ForEachAsync(version, wire =>
        {
            wire.Send(wire.Head());
            wire.Send(wire.Content("0123456789"u8));
            end.Pass();
            wire.End([], [("grpc-status", "0")]);
        }, async (which, client, origin) =>
        {
            if (which == SideBySideHandler.Blocking)
            {
                return;
            }

            foreach (int room in new[] { 777, 300_000 })
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, origin) { Version = new Version(version / 10, version % 10), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
                using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ends);
                await using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
                byte[] octets = new byte[room];
                await stream.ReadExactlyAsync(octets.AsMemory(0, 9), Ends);
                Assert.Equal(1, await stream.ReadAsync(octets, Ends));
                Task<int> last = stream.ReadAsync(octets, Ends).AsTask();
                await Task.Delay(50, Ends);
                Assert.False(last.IsCompleted, $"{which}: a read ended before the body did");
                Assert.Empty(response.TrailingHeaders);
                end.Open();
                Assert.Equal(0, await last);
                Assert.Equal("0", Assert.Single(response.TrailingHeaders.GetValues("grpc-status")));
            }
        });
    }

    /// <summary>
    /// A coded content's trailers come with the end of the message, not with the coding's own. A departure from .NET's handler, which reads a content in br no further than to that end, and one in deflate no further where the program reads its
    /// stream: over HTTP/2 the trailers behind it never reach the program there, and over HTTP/1.1 only where they had come by then.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="coding">The coding.</param>
    /// <param name="byTheStream">The program reads the content's stream; else SendAsync reads the content whole.</param>
    /// <param name="dotnet">.NET's handler reads on to the message's end as well.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11, "gzip", true, true)]
    [InlineData(11, "deflate", true, false)]
    [InlineData(11, "deflate", false, true)]
    [InlineData(11, "br", true, false)]
    [InlineData(11, "br", false, false)]
    [InlineData(20, "gzip", true, true)]
    [InlineData(20, "deflate", true, false)]
    [InlineData(20, "deflate", false, true)]
    [InlineData(20, "br", true, false)]
    [InlineData(20, "br", false, false)]
    [InlineData(30, "gzip", true, true)]
    [InlineData(30, "br", true, false)]
    public async Task ComeWithTheMessagesEndAndNotTheCodings(int version, string coding, bool byTheStream, bool dotnet)
    {
        byte[] coded = CodedContent.Code(coding, CodedContent.Text(1000));
        // (Each handler's turn has a gate of its own. .NET's handler may have the whole content, and the turn be over, before the server's thread has come to the gate: with one for all of them the next turn walked through what was
        // opened for that thread, and its content ended at once. CI, 2026-12-25.)
        var end = new Gate();
        await ForEachAsync(version, wire =>
        {
            Gate mine = Volatile.Read(ref end);
            wire.Send([.. wire.Head([("content-encoding", coding)]), .. wire.Content(coded)]);
            mine.Pass();
            wire.End([], [("x-sound", "1")]);
        }, async (which, client, origin) =>
        {
            Volatile.Write(ref end, new Gate());
            Task<string> reading = ReadAsync(client, origin, new Version(version / 10, version % 10), byTheStream ? Reading.Stream : Reading.Buffered, () => { });
            bool waits = which != SideBySideHandler.DotNet || dotnet;
            if (waits)
            {
                await Task.Delay(50, Ends);
                Assert.False(reading.IsCompleted, $"{which}: the content ended before its message did");
                end.Open();
            }

            string told = await reading;
            if (!waits)
            {
                end.Open();
            }

            Assert.StartsWith("1000 octets", told, StringComparison.Ordinal);
            Assert.True(told.Contains("\nx-sound: 1\n", StringComparison.Ordinal) == waits, $"{which} told {told}");
        });
    }

    /// <summary>
    /// An answer that the program gave up half read has none, though its end had come with the octets the program took: neither before it was disposed nor after. (Not over the blocking client, whose answers come whole.)
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="byTheThread">The thread reads it, and waits for what it reads.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11, false)]
    [InlineData(11, true)]
    [InlineData(20, false)]
    [InlineData(20, true)]
    [InlineData(30, false)]
    [InlineData(30, true)]
    public async Task AreNoneOfAnAnswerGivenUp(int version, bool byTheThread)
    {
        var asked = new Gate();
        await ForEachAsync(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("0123456789"u8), [("grpc-status", "0")]);
        }, async (which, client, origin) =>
        {
            if (which == SideBySideHandler.Blocking)
            {
                return;
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, origin) { Version = new Version(version / 10, version % 10), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ends);
            Stream stream = await response.Content.ReadAsStreamAsync(Ends);
            asked.Open();
            byte[] octets = new byte[3];
            if (byTheThread)
            {
                stream.ReadExactly(octets);
            }
            else
            {
                await stream.ReadExactlyAsync(octets, Ends);
            }

            await Task.Delay(50, Ends);                                     // (whatever else came has come by then)
            Assert.True(!response.TrailingHeaders.NonValidated.Any(), $"{which}: an answer read by three octets of ten told {Behind(response)}");
            response.Dispose();
            await Task.Delay(50, Ends);                                     // (and a drain is through)
            Assert.False(response.TrailingHeaders.NonValidated.Any(), $"{which}: an answer given up told {Behind(response)}");
        });
    }

    /// <summary>
    /// "TE: trailers" says that trailer fields are welcome, and gRPC sends it with every call: a server sees it over every version, as from .NET's handler. Two departures from that one, each a sender's duty. Over HTTP/1.1 the field comes with its
    /// connection option (RFC 9110 10.1.4), which .NET's leaves to the program. And a transfer coding that a program names stays here over HTTP/1.1 too, for neither handler undoes one (<see cref="AreAllThatATransferMayBeAskedFor"/>).
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="value">What the program puts into the field.</param>
    /// <param name="dotnet">What the server reads from .NET's handler; null: no such field.</param>
    /// <param name="ours">What it reads from ours; null: no such field.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11, "trailers", "trailers", "trailers")]
    [InlineData(11, "deflate;q=0.5, Trailers", "deflate;q=0.5, Trailers", "trailers")]
    [InlineData(11, "gzip, trailers;q=1", "gzip, trailers;q=1", null)]
    [InlineData(20, "trailers", "trailers", "trailers")]
    [InlineData(20, "deflate;q=0.5, Trailers", null, "trailers")]
    [InlineData(20, "gzip", null, null)]
    [InlineData(30, "trailers", "trailers", "trailers")]
    [InlineData(30, "gzip", null, null)]
    [Requirement("RFC9110-10.1.4-6", "RFC9113-8.2.2-2#2", "RFC9114-4.2-4#2")]
    public async Task AreWelcomeWhereAProgramSaysSo(int version, string value, string? dotnet, string? ours)
    {
        var asked = new ConcurrentQueue<(string? Te, string? Connection)>();
        await ForEachAsync(version, wire =>
        {
            asked.Enqueue((wire.Asked("te"), wire.Asked("connection")));
            wire.End([.. wire.Head(), .. wire.Content("body"u8)], [("x-sound", "1")]);
        }, async (which, client, origin) =>
        {
            foreach (bool last in version == 11 ? new[] { false, true } : [false])
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, origin) { Version = new Version(version / 10, version % 10), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
                Assert.True(request.Headers.TryAddWithoutValidation("TE", value));
                request.Headers.ConnectionClose = last ? true : null;
                using HttpResponseMessage response = await client.SendAsync(request, Ends);
                Assert.Equal("body", await response.Content.ReadAsStringAsync(Ends));
                Assert.True(asked.TryDequeue(out var seen), $"{which}: no request came");
                string? option = which != SideBySideHandler.DotNet && version == 11 && ours is not null ? "TE" : null;
                string? connection = last && option is not null ? $"close, {option}" : last ? "close" : option;
                Assert.True(seen == (which == SideBySideHandler.DotNet ? dotnet : ours, connection), $"{which}, last {last}: the server read {seen}");
            }
        });
        Assert.Empty(asked);
    }

    /// <summary>An answer in a transfer coding besides chunked is handed over as it was coded, by .NET's handler and by ours, and nothing but its Transfer-Encoding says so: why ours asks for none.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AreAllThatATransferMayBeAskedFor()
    {
        byte[] coded = CodedContent.Code("gzip", CodedContent.Text(1000));
        await ForEachAsync(11, wire => wire.Send([.. "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"u8, .. wire.Content(coded), .. "0\r\n\r\n"u8]), async (which, client, origin) =>
        {
            using HttpResponseMessage response = await client.GetAsync(origin, Ends);
            Assert.True((await response.Content.ReadAsByteArrayAsync(Ends)).AsSpan().SequenceEqual(coded), $"{which}: the content is another");
            Assert.Equal(["gzip", "chunked"], response.Headers.TransferEncoding.Select(coding => coding.Value));
        });
    }

    /// <summary>
    /// A departure from .NET's handler: a field that speaks of the connection, behind an answer over HTTP/2 or HTTP/3, breaks it, as the versions' own rule has it (RFC 9113 8.2.2, RFC 9114 4.2: such a message is malformed). .NET's puts it into the
    /// collection. "te: trailers" breaks nothing.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="name">The field.</param>
    /// <param name="value">Its value.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(20, "connection", "close")]
    [InlineData(20, "keep-alive", "timeout=5")]
    [InlineData(20, "proxy-connection", "close")]
    [InlineData(20, "transfer-encoding", "chunked")]
    [InlineData(20, "upgrade", "h2c")]
    [InlineData(20, "te", "gzip")]
    [InlineData(20, "te", "trailers")]
    [InlineData(30, "connection", "close")]
    [InlineData(30, "te", "trailers")]
    public async Task BreakAnAnswerWhereTheySpeakOfTheConnection(int version, string name, string value)
    {
        var asked = new Gate();
        await ForEachAsync(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("body"u8), [("x-sound", "1"), (name, value)]);
        }, async (which, client, origin) =>
        {
            Task<string> read = ReadAsync(client, origin, new Version(version / 10, 0), Reading.Stream, asked.Open);
            if (which == SideBySideHandler.DotNet || value == "trailers")
            {
                Assert.Contains($"\n{name}: {value}\n", await read, StringComparison.OrdinalIgnoreCase);
                return;
            }

            var broken = await Assert.ThrowsAsync<HttpIOException>(() => read);
            Assert.True(broken.HttpRequestError == HttpRequestError.InvalidResponse, broken.ToString());

            // (and where HttpClient reads: its own exception, with the same kind)
            var buffered = await Assert.ThrowsAsync<HttpRequestException>(() => ReadAsync(client, origin, new Version(version / 10, 0), Reading.Buffered, asked.Open));
            Assert.True(buffered.HttpRequestError == HttpRequestError.InvalidResponse, buffered.ToString());
        });
    }
}
