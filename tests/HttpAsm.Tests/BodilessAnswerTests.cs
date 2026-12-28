using System.Collections.Concurrent;

namespace HttpAsm.Tests;

/// <summary>
/// Answers that send no content though they are given a length: a HEAD's, which says how long GET's would be, or that nobody knows (HTTPASM_LENGTH_UNKNOWN), a 204 and a 304.
/// Their body is never read, so a program may give NULL for it (httpasm.h). Over every version, inside the handler and from another thread, as a ring's program answers.
/// </summary>
/// <remarks>Until 2026-12-28 HTTP/3 copied such a body all the same when another thread gave the answer, so a HEAD with GET's length and NULL ended the process; and a HEAD
/// whose GET nobody knew the length of had to claim one.</remarks>
public sealed unsafe class BodilessAnswerTests
{
    /// <summary>HTTPASM_LENGTH_UNKNOWN.</summary>
    private static readonly nuint s_unknown = nuint.MaxValue;

    /// <summary>The versions, and whether another thread answers.</summary>
    public static TheoryData<string, bool> Ways => new() { { "1.1", false }, { "1.1", true }, { "2", false }, { "2", true }, { "3", false }, { "3", true } };

    /// <summary>What a client got.</summary>
    /// <param name="Status">The status.</param>
    /// <param name="Length">Content-Length, or null.</param>
    /// <param name="Octets">How many octets of content came.</param>
    private readonly record struct Got(int Status, string? Length, int Octets);

    /// <summary>
    /// The length is GET's, and nothing is read for it: NULL has none of the 12,345 octets that it announces. The next answer on the connection is whole, so nothing of
    /// a content was sent either.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="later">Whether another thread answers.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    [Requirement("RFC9110-9.3.2-1", "RFC9110-8.6-6#1", "RFC9110-8.6-6#2")]
    public void AnnouncesWhatGetWouldSendWithoutIt(string version, bool later)
    {
        Got[] got = Asked(version, later, "HEAD", x => Native.ExchangeRespond(x, 200, null, 0, null, 12345), out int[] said);
        Assert.Equal([0], said);
        Assert.Equal([new Got(200, "12345", 0), new Got(200, "4", 4)], got);
    }

    /// <summary>A length that nobody knows is not said: neither a Content-Length, which would have to be GET's, nor chunks. But a 205's is known: it has no content.</summary>
    /// <param name="version">The version.</param>
    /// <param name="later">Whether another thread answers.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    [Requirement("RFC9110-8.6-6#2")]
    public void SaysNothingOfALengthThatNobodyKnows(string version, bool later)
    {
        Got[] got = Asked(version, later, "HEAD", x => Native.ExchangeRespond(x, 200, null, 0, null, s_unknown), out int[] said);
        Assert.Equal([0], said);
        Assert.Equal([new Got(200, null, 0), new Got(200, "4", 4)], got);

        got = Asked(version, later, "HEAD", x => Native.ExchangeRespond(x, 205, null, 0, null, s_unknown), out said);
        Assert.Equal([0], said);
        Assert.Equal([new Got(205, "0", 0), new Got(200, "4", 4)], got);
    }

    /// <summary>
    /// An answer to anything but HEAD needs its length: without one it is refused, nothing is sent, and the exchange can still be answered. HTTP/1.1 would have to send
    /// chunks or close, which this call does not do.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="later">Whether another thread answers.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void RefusesAnUnknownLengthForAnythingButHead(string version, bool later)
    {
        Got[] got = Asked(version, later, "GET", x =>
        {
            int refused = Native.ExchangeRespond(x, 200, null, 0, null, s_unknown);
            byte body = (byte)'x';
            return Native.ExchangeRespond(x, 200, null, 0, &body, 1) == 0 ? refused : -1;
        }, out int[] said);
        Assert.Equal([ErrorRule.Of(ParseError.ContentLength)], said);
        Assert.Equal([new Got(200, "1", 1), new Got(200, "4", 4)], got);
    }

    /// <summary>A 204 and a 304 send no content and no length, whatever they are given: nothing of it is read.</summary>
    /// <param name="version">The version.</param>
    /// <param name="later">Whether another thread answers.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    [Requirement("RFC9110-8.6-8#1")]
    public void ReadsNothingForStatusesWithoutContent(string version, bool later)
    {
        foreach (ushort status in new ushort[] { 204, 304 })
        {
            Got[] got = Asked(version, later, "GET", x => Native.ExchangeRespond(x, status, null, 0, null, 12345), out int[] said);
            Assert.Equal([0], said);
            Assert.Equal([new Got(status, null, 0), new Got(200, "4", 4)], got);
        }
    }

    /// <summary>Two requests on one connection: the first answered by the test, the second with four octets.</summary>
    /// <param name="version">"1.1", "2" or "3".</param>
    /// <param name="later">Whether the answer comes from another thread, behind a deferral, or from the handler itself.</param>
    /// <param name="method">The first one's method; the second one is a GET.</param>
    /// <param name="answer">Answers the first and says what the library said.</param>
    /// <param name="said">What it said.</param>
    /// <returns>What the client got for each.</returns>
    private static Got[] Asked(string version, bool later, string method, Func<nint, int> answer, out int[] said)
    {
        Platform.RequireLinuxX64();
        var results = new ConcurrentQueue<int>();
        using var owed = new BlockingCollection<nint>();
        using var quic = new QuicServerConfig(protocols: ["h3"]);
        using var server = new TestServer(x =>
        {
            if (x.Target != "/first")
                x.Respond(200, "next");
            else if (later && x.Defer() == 0)
                owed.Add(x.Pointer);
            else
                results.Enqueue(answer(x.Pointer));
        }, workers: 1, edit: quic.Options());
        Task answering = OwnThread.Run(() =>
        {
            foreach (nint x in owed.GetConsumingEnumerable())
                results.Enqueue(answer(x));
        });
        try
        {
            return version switch
            {
                "1.1" => Over1(server.Port, method),
                "2" => Over2(server.Port, method),
                _ => Over3(server.Port, method),
            };
        }
        finally
        {
            owed.CompleteAdding();
            answering.GetAwaiter().GetResult();
            said = [.. results];
        }
    }

    /// <summary>The two requests over HTTP/1.1.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="method">The first one's method.</param>
    /// <returns>What came.</returns>
    private static Got[] Over1(int port, string method)
    {
        using var c = new RawConnection(port);
        c.Send($"{method} /first HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse first = c.ReadResponse(head: method == "HEAD");
        Assert.Null(first.Field("Transfer-Encoding"));
        c.Send("GET /second HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse second = c.ReadResponse();
        return [new(first.Status, first.Field("Content-Length"), first.Body.Length), new(second.Status, second.Field("Content-Length"), second.Body.Length)];
    }

    /// <summary>The two requests over HTTP/2.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="method">The first one's method.</param>
    /// <returns>What came.</returns>
    private static Got[] Over2(int port, string method)
    {
        using var c = new H2Connection(port);
        var got = new Got[2];
        for (int i = 0; i < 2; i++)
        {
            c.SendRequest(1 + 2 * i, true, i == 0 ? method : "GET", i == 0 ? "/first" : "/second");
            H2Response response = c.ReadResponse(1 + 2 * i);
            got[i] = new(response.Status, response.Fields.SingleOrDefault(f => f.Name == "content-length")?.Value, response.Body.Length);
        }
        return got;
    }

    /// <summary>The two requests over HTTP/3.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="method">The first one's method.</param>
    /// <returns>What came.</returns>
    private static Got[] Over3(int port, string method)
    {
        using var c = new H3Client(port);
        Assert.True(c.Connect());
        var got = new Got[2];
        for (int i = 0; i < 2; i++)
        {
            H3Answer answer = c.Exchange(H3Client.Request(i == 0 ? method : "GET", i == 0 ? "/first" : "/second"));
            Assert.True(answer.Fin);
            got[i] = new(answer.Code, answer.Field("content-length"), answer.Body.Length);
        }
        return got;
    }
}
