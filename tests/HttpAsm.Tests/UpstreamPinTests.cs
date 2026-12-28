using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Mode = HttpAsm.Tests.UpstreamExpectTests.Mode;
using Next = HttpAsm.Tests.StreamOrigin.Next;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Pinned connections (httpasm.h): the connection over which a challenge of NTLM's or Negotiate's came waits for the one request that
/// names it, and one over which the server's last word came until its caller has judged that. What pins and what does not; that nobody else's request
/// ever goes there; every way the wait can end, seen by the worker or found when the request comes, or by the caller, who gives the connection back or
/// closes it; what a request hears that names a connection which is gone, busy or another upstream's; content held for the server's word, which such
/// a challenge releases. <see cref="UpstreamPinPathTests"/> has the ways a connection can lead: TLS, HTTP/2, HTTP/3, a proxy.
/// </summary>
public sealed unsafe class UpstreamPinTests
{
    /// <summary>HTTPASM_ERROR_HTTP11_REQUIRED.</summary>
    internal const int Http11Required = 0x20000;

    /// <summary>Linux's errno's, as the library gives them.</summary>
    private const int Einval = -22, Ebusy = -16, Enotconn = -107, Ecanceled = -125, Econnreset = -104, Epipe = -32, Etimedout = -110;

    /// <summary>A challenge that pins, whole: its body has two octets.</summary>
    private const string Challenge = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 2\r\n\r\nno";

    /// <summary>The same challenge's head, and its body for later.</summary>
    private const string ChallengeHead = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 6\r\n\r\nbe", ChallengeRest = "gone";

    /// <summary>What becomes of the connection an answer came over (public: a theory's parameter).</summary>
    public enum After
    {
        /// <summary>It waits for the request that names it.</summary>
        Pinned,

        /// <summary>It is anybody's again.</summary>
        Idle,

        /// <summary>It closes.</summary>
        Closed,
    }

    /// <summary>Runs a test against an upstream of one member on 127.0.0.1, in the clear, and releases it.</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="test">The test's code.</param>
    /// <param name="change">Changes the options, or null.</param>
    internal static void Against(int port, Action<nint> test, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        nint upstream = TestProxy.Upstream(port, change);
        try
        {
            test(upstream);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A body whose octets differ from their neighbors, so that one out of place shows.</summary>
    /// <param name="count">Its octets.</param>
    /// <returns>It.</returns>
    internal static byte[] Pattern(int count) => [.. Enumerable.Range(0, count).Select(i => (byte)((i * 31) ^ (i >> 8)))];

    /// <summary>Waits for something that another thread brings about.</summary>
    /// <param name="condition">It.</param>
    /// <param name="what">What did not happen, for the message.</param>
    internal static void Until(Func<bool> condition, string what) => Assert.True(SpinWait.SpinUntil(condition, 20_000), what);

    /// <summary>
    /// Waits for a test's own threads, two minutes for each, and fails once one takes longer - but never before the last of them has ended. The upstream and the
    /// server they post to go with the test, and a thread that posts to them afterwards takes the whole process along: a whole run ended in a segmentation fault
    /// that way, on a machine whose processors others had (2026-12-25).
    /// </summary>
    /// <param name="threads">The threads, started. Each looks at <paramref name="over"/> between two of its steps, and no step waits without an end.</param>
    /// <param name="over">Set when nobody waits for them in time any more.</param>
    /// <param name="what">What took too long, for the message.</param>
    /// <exception cref="Xunit.Sdk.XunitException">A thread took longer than its two minutes.</exception>
    internal static void AwaitAll(Thread[] threads, ref bool over, string what)
    {
        bool inTime = threads.All(thread => thread.Join(120_000));
        Volatile.Write(ref over, true);
        Array.ForEach(threads, thread => thread.Join());
        Assert.True(inTime, what);
    }

    // ---- the exchange -----------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// The exchange as NTLM has it: a request is refused, the first message goes over the connection of that refusal, the second over the connection of
    /// the challenge - each named by the answer before it, under a number of its own -, and the connection is authenticated, and anybody's, afterwards.
    /// In whichever way the request is posted; its content goes whole with every message. Other requests come and go meanwhile, from every worker,
    /// and none of them ever goes there.
    /// </summary>
    /// <param name="mode">How the request is posted.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Borrowed)]
    [InlineData(Mode.Streamed)]
    [InlineData(Mode.Lent)]
    [InlineData(Mode.Upload)]
    [InlineData(Mode.Chunked)]
    public void CarriesAnExchangeOverOneConnection(Mode mode)
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(workers: 3);
        Against(origin.Port, up =>
        {
            byte[] body = Pattern(100_000);
            StreamCall Send(string? authorization, ulong connection) =>
                engine.Message(up, new PinMessage(authorization, connection, mode) { Body = body, Target = "/private" }).Finish();
            string[] Others() => [.. Enumerable.Range(0, 6).Select(_ => engine.Message(up, new PinMessage { Flags = 0, Target = "/open" })).ToArray()
                .Select(call => call.Finish().Text)];

            StreamCall refused = Send(null, 0);
            Assert.Equal((0, 401), refused.Outcome);
            Assert.All(Others(), text => Assert.Equal("open", text));
            StreamCall challenged = Send("NTLM one-alice", refused.Connection);
            Assert.Equal((0, 401), challenged.Outcome);
            Assert.Contains("WWW-Authenticate: NTLM challenge-alice", challenged.Lines);
            Assert.All(Others(), text => Assert.Equal("open", text));
            StreamCall entered = Send("NTLM two-alice", challenged.Connection);
            Assert.Equal((0, 200), entered.Outcome);
            Assert.Equal("in alice", entered.Text);

            Assert.All([refused.Connection, challenged.Connection], n => Assert.True(n >> 63 == 1 && (n & 0xFFFFFF) < 3, $"the number {n:x}"));
            Assert.NotEqual(refused.Connection, challenged.Connection);
            Assert.Equal(0ul, entered.Connection);
            UpstreamRequest[] mine = [.. origin.Requests.Where(r => r.Target == "/private")];
            Assert.Single(mine.Select(r => r.Connection).Distinct());
            Assert.Equal([1, 2, 3], mine.Select(r => r.Index));
            Assert.All(mine, r => Assert.Equal(body, r.Body));
            Assert.Empty(session.Violations);
            Assert.Contains("in alice", Others());                                  // it was used last on its worker, so it is taken first there
        });
    }

    /// <summary>
    /// What pins is a challenge that a message can follow: a 401's WWW-Authenticate, or a 407's Proxy-Authenticate, that offers one of the
    /// two schemes - among others, in any field line, in any case - and an answer that leaves its connection open. Under any other status, or in the other
    /// field, the name of a scheme is no challenge.
    /// </summary>
    /// <param name="answer">The answer, a CRLF written as |.</param>
    /// <param name="after">What becomes of its connection.</param>
    [Theory]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Negotiate|Content-Length: 0||", After.Pinned)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Basic realm=\"x\", nTLM|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Digest realm=\"x\", nonce=\"y\"|WWW-Authenticate: Negotiate|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Transfer-Encoding: chunked||2;x|no|0|T: x||", After.Pinned)]
    [InlineData("HTTP/1.1 407 P|Proxy-Authenticate: Negotiate|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.0 401 U|WWW-Authenticate: NTLM|Connection: keep-alive|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 102 P||HTTP/1.1 401 U|WWW-Authenticate: NTLM|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 403 F|WWW-Authenticate: NTLM|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 403 F|Proxy-Authenticate: NTLM|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 401 U|Proxy-Authenticate: NTLM|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 407 P|WWW-Authenticate: NTLM|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Basic realm=\"NTLM\"|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Digest realm=\"x\", nonce=\"y\", qop=\"auth\"|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLMv2|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 401 U|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Connection: close|Content-Length: 2||no", After.Closed)]
    [InlineData("HTTP/1.0 401 U|WWW-Authenticate: NTLM|Content-Length: 2||no", After.Closed)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Content-Length: 2||no and more", After.Closed)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM||no", After.Closed)]
    public void PinsAChallengeThatAMessageCanFollow(string answer, After after) => Becomes(answer, after);

    /// <summary>
    /// The server's last word pins too, for its caller to judge before anybody else's request goes over the connection: a token of one of the two schemes in either
    /// field, whatever the status, a challenge of another scheme's beside it or a body that never comes. An offer without a token, or one with parameters, says nothing
    /// to judge; a token of another scheme's, or in another field, is not theirs.
    /// </summary>
    /// <param name="answer">The answer, a CRLF written as |.</param>
    /// <param name="after">What becomes of its connection.</param>
    [Theory]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: negotiate   oRQwEqADCgEB==|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Basic realm=\"x\", Negotiate oRQwEqADCgEB|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 403 F|WWW-Authenticate: NTLM TlRMTVNTUAAC|Transfer-Encoding: chunked||2|no|0||", After.Pinned)]
    [InlineData("HTTP/1.1 304 N|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||", After.Pinned)]
    [InlineData("HTTP/1.1 200 K|Proxy-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate|Proxy-Authenticate: NTLM TlRMTVNTUAAC|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Basic realm=\"x\"|Proxy-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 407 P|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", After.Pinned)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate a=\"b\"|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Bearer oRQwEqADCgEB|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 200 K|Authentication-Info: Negotiate oRQwEqADCgEB|Content-Length: 2||no", After.Idle)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate oRQwEqADCgEB|Connection: close|Content-Length: 2||no", After.Closed)]
    public void PinsTheServersLastWord(string answer, After after) => Becomes(answer, after);

    /// <summary>What becomes of the connection an answer came over. A request that comes afterwards and names nothing says it: it goes there, or it does not.</summary>
    /// <param name="answer">The answer, a CRLF written as |; its body is "no", or none.</param>
    /// <param name="after">What it has to be.</param>
    private static void Becomes(string answer, After after)
    {
        Platform.RequireLinuxX64();
        bool untilClose = !answer.Contains("Content-Length", StringComparison.Ordinal) && !answer.Contains("chunked", StringComparison.Ordinal);
        using var origin = new ScriptedUpstream(r => r.Target == "/next" ? UpstreamReply.Ok("next")
            : UpstreamReply.Raw(answer.Replace("|", "\r\n", StringComparison.Ordinal), untilClose));
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall first = engine.Message(up, new PinMessage()).Finish();
            Assert.Equal(0, first.HeadError);
            Assert.Equal(answer.EndsWith("||", StringComparison.Ordinal) && !answer.Contains("chunked", StringComparison.Ordinal) ? "" : "no", first.Text);
            Assert.Equal(after == After.Pinned, first.Connection != 0);
            Assert.Equal((0, 200), engine.Message(up, new PinMessage { Target = "/next" }).Finish().Outcome);
            Assert.Equal(after == After.Idle ? 1 : 2, origin.Requests.Last().Connection);
            if (after == After.Pinned)
            {
                Assert.Equal((0, 200), engine.Message(up, new PinMessage(Connection: first.Connection) { Target = "/next" }).Finish().Outcome);
                Assert.Equal((1, 2), (origin.Requests.Last().Connection, origin.Requests.Last().Index));
            }
        });
    }

    /// <summary>
    /// A streamed answer's head says it before the body came: a number where the connection will wait, and 0 where it is certain already that it will not -
    /// the answer closes it, or its end is the connection's, or the request asked for that. What the head cannot know yet, octets behind the body, the
    /// request that names the number hears.
    /// </summary>
    /// <param name="head">The answer's head, a CRLF written as |.</param>
    /// <param name="rest">What comes once the head was heard, or "": the server closes.</param>
    /// <param name="flags">The request's flags beside the pin.</param>
    /// <param name="after">What becomes of the connection.</param>
    /// <param name="named">Whether the head names it.</param>
    [Theory]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Content-Length: 6||be", "gone", 0u, After.Pinned, true)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Negotiate|Transfer-Encoding: chunked||2|be|", "4|gone|0||", 0u, After.Pinned, true)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Content-Length: 6||be", "gone and more", 0u, After.Closed, true)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Connection: close|Content-Length: 6||be", "gone", 0u, After.Closed, false)]
    [InlineData("HTTP/1.0 401 U|WWW-Authenticate: NTLM|Content-Length: 6||be", "gone", 0u, After.Closed, false)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM||begone", "", 0u, After.Closed, false)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: NTLM|Content-Length: 6||be", "gone", Abi.RequestClose, After.Closed, false)]
    [InlineData("HTTP/1.1 401 U|WWW-Authenticate: Digest realm=\"NTLM\"|Content-Length: 6||be", "gone", 0u, After.Idle, false)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 6||be", "gone", 0u, After.Pinned, true)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 6||be", "gone", Abi.RequestClose, After.Closed, false)]
    [InlineData("HTTP/1.1 200 K|WWW-Authenticate: Negotiate|Content-Length: 6||be", "gone", 0u, After.Idle, false)]
    public void SaysInTheHeadWhetherItWaits(string head, string rest, uint flags, After after, bool named)
    {
        Platform.RequireLinuxX64();
        var heard = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/next")
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext"u8);
                return Next.Serve;
            }

            socket.Send(Encoding.ASCII.GetBytes(head.Replace("|", "\r\n", StringComparison.Ordinal)));
            heard.Pass();
            socket.Send(Encoding.ASCII.GetBytes(rest.Replace("|", "\r\n", StringComparison.Ordinal)));
            return rest.Length == 0 ? Next.Close : Next.Serve;
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall call = engine.Message(up, new PinMessage(Mode: Mode.Streamed) { Flags = Abi.RequestPin | flags });
            call.WaitHead();
            Assert.Equal((0, head.StartsWith("HTTP/1.1 200", StringComparison.Ordinal) ? 200 : 401), call.Outcome);
            Assert.NotEqual(0, call.Stream);
            Assert.Equal(named, call.Connection != 0);
            heard.Open();
            Assert.Equal("begone", call.Finish().Text);
            Assert.Equal("next", engine.Message(up, new PinMessage { Target = "/next" }).Finish().Text);
            Assert.Equal(after == After.Idle ? 1 : 2, origin.Requests.Last().Connection);
            if (named)
            {
                Assert.Equal(after == After.Pinned ? (0, 200) : (Enotconn, -1),
                    engine.Message(up, new PinMessage(Connection: call.Connection) { Target = "/next" }).Finish().Outcome);
            }
        });
    }

    /// <summary>
    /// It is the request that asks: without HTTPASM_REQUEST_PIN nothing is pinned, nor where it asked for its connection's end; and a HEAD, whose 401 has
    /// a length and no body, pins as a GET does.
    /// </summary>
    [Fact]
    public void PinsOnlyWhereTheRequestAsked()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(r => UpstreamReply.Raw(r.Method == "HEAD" ? Challenge[..^2] : Challenge));
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            Assert.Equal(0ul, engine.Message(up, new PinMessage { Flags = 0 }).Finish().Connection);
            Assert.Equal(0ul, engine.Message(up, new PinMessage { Flags = Abi.RequestPin | Abi.RequestClose }).Finish().Connection);
            Until(() => origin.PeerCloses == 1, "the connection whose request asked for its end stayed open");
            Assert.Equal([(1, 1), (1, 2)], origin.Requests.Select(r => (r.Connection, r.Index)));
            StreamCall head = engine.Message(up, new PinMessage { Method = "HEAD" }).Finish();
            Assert.NotEqual(0ul, head.Connection);
            Assert.Equal((0, 401), engine.Message(up, new PinMessage(Connection: head.Connection) { Method = "HEAD" }).Finish().Outcome);
            Assert.Equal((2, 2), (origin.Requests.Last().Connection, origin.Requests.Last().Index));
        });
    }

    /// <summary>
    /// The whole exchange from inside the callbacks, each message posted by the done() of the answer before it: the connection is not yet anybody's then,
    /// and the post is taken only once it waits. A streamed answer whose body is still to come is another matter: the message posted from its head() is
    /// too early.
    /// </summary>
    [Fact]
    public void TakesTheNextMessageFromInsideDone()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            using var ended = new ManualResetEventSlim();
            StreamCall? last = null;
            string?[] messages = [null, "NTLM one-alice", "NTLM two-alice", null];
            void Post(int index, ulong connection) => engine.Message(up, new PinMessage(messages[index], connection)
            {
                OnAnswer = call =>
                {
                    if (index == messages.Length - 1)
                    {
                        last = call;
                        ended.Set();
                    }
                    else
                    {
                        Post(index + 1, call.Connection);
                    }
                },
            });
            Post(0, 0);
            Assert.True(ended.Wait(20_000, TestContext.Current.CancellationToken), "the chain never ended");
            Assert.Equal((0, 200), last!.Outcome);
            Assert.Equal([(1, 1), (1, 2), (1, 3), (1, 4)], origin.Requests.Select(r => (r.Connection, r.Index)));
            Assert.Empty(session.Violations);
        });
    }

    /// <summary>
    /// A pool of one connection: whoever waits for room waits while it is pinned, and gets it when the exchange ends, or when it is given back. The
    /// message itself needs no room: it goes at once.
    /// </summary>
    /// <param name="givenBack">It is given back, or the message comes.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HoldsItsPlaceAgainstThoseThatWaitForRoom(bool givenBack)
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage(givenBack ? null : "NTLM one-alice")).Finish();
            StreamCall[] waiting = [.. Enumerable.Range(0, 3).Select(_ => engine.Message(up, new PinMessage { Flags = 0, Target = "/open" }))];
            Pause.AtLeast(150);
            Assert.Single(origin.Requests);
            if (givenBack)
            {
                Assert.Equal(0, engine.Unpin(refused.Connection));
            }
            else
            {
                Assert.Equal((0, 200), engine.Message(up, new PinMessage("NTLM two-alice", refused.Connection)).Finish().Outcome);
            }

            Assert.All(waiting, call => Assert.Equal((0, 200), call.Finish().Outcome));
            Assert.Equal(1, origin.Connections);
            Assert.Empty(session.Violations);
        }, o => o with { MaxConnections = 1 });
    }

    /// <summary>
    /// Several connections wait at once, on one worker and one upstream, and each request gets the one that it names, in whatever order they come: the
    /// first, the last, one in the middle; and when one of them is gone, or given back, the others are where they were.
    /// </summary>
    [Fact]
    public void KeepsManyApart()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(r => r.Target == "/ends" ? UpstreamReply.Raw(Challenge, close: true) with { CloseAfterMs = 1 } : session.Answer(r));
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            int[][] orders = [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0], [2, 0, 4, 1, 3], [3, 1, 4, 0, 2]];
            foreach (int[] order in orders)
            {
                StreamCall[] challenged = [.. order.Select(i => engine.Message(up, new PinMessage($"NTLM one-{i}")).Finish())];
                int[] connections = [.. origin.Requests.TakeLast(5).Select(r => r.Connection)];
                Assert.Equal(5, connections.Distinct().Count());
                foreach (int i in order.Order())
                {
                    int place = Array.IndexOf(order, i);
                    StreamCall entered = engine.Message(up, new PinMessage($"NTLM two-{i}", challenged[place].Connection)).Finish();
                    Assert.Equal((0, 200, $"in {i}"), (entered.HeadError, entered.Status, entered.Text));
                    Assert.Equal(connections[place], origin.Requests.Last().Connection);
                }
            }

            // One in the middle ends by itself, and one is given back.
            StreamCall first = engine.Message(up, new PinMessage("NTLM one-a")).Finish();
            StreamCall gone = engine.Message(up, new PinMessage { Target = "/ends" }).Finish();
            StreamCall last = engine.Message(up, new PinMessage("NTLM one-b")).Finish();
            StreamCall back = engine.Message(up, new PinMessage("NTLM one-c")).Finish();
            Assert.All([first, gone, last, back], c => Assert.NotEqual(0ul, c.Connection));
            Pause.AtLeast(100);
            Assert.Equal((Enotconn, -1), engine.Message(up, new PinMessage(Connection: gone.Connection)).Finish().Outcome);
            Assert.Equal(0, engine.Unpin(back.Connection));                                 // (nobody comes after it: its half exchange harms none)
            Assert.Equal("in a", engine.Message(up, new PinMessage("NTLM two-a", first.Connection)).Finish().Text);
            Assert.Equal("in b", engine.Message(up, new PinMessage("NTLM two-b", last.Connection)).Finish().Text);
            Assert.Empty(session.Violations);
        });
    }

    /// <summary>
    /// The connection of one member of two: the request that names it goes there, whichever member's turn it is, and though another request in between took
    /// that turn.
    /// </summary>
    [Fact]
    public void GoesToTheMemberThatAnswered()
    {
        Platform.RequireLinuxX64();
        SessionOrigin[] sessions = [new SessionOrigin(), new SessionOrigin()];
        using var one = new ScriptedUpstream(sessions[0].Answer);
        using var two = new ScriptedUpstream(sessions[1].Answer);
        using var engine = new StreamEngine(1);
        UpstreamMember[] members = [new UpstreamMember { Address = HttpAsmAddress.Loopback(one.Port) }, new UpstreamMember { Address = HttpAsmAddress.Loopback(two.Port) }];
        fixed (UpstreamMember* m = members)
        {
            nint at = (nint)m;
            Against(one.Port, up =>
            {
                for (int i = 0; i < 4; i++)
                {
                    StreamCall challenged = engine.Message(up, new PinMessage($"NTLM one-{i}")).Finish();
                    if (i % 2 == 1)
                    {
                        engine.Message(up, new PinMessage { Flags = 0, Target = "/open" }).Finish();
                    }

                    Assert.Equal($"in {i}", engine.Message(up, new PinMessage($"NTLM two-{i}", challenged.Connection)).Finish().Text);
                }

                Assert.All([one, two], o => Assert.Contains(o.Requests, r => r.Header("Authorization")?.StartsWith("NTLM two", StringComparison.Ordinal) == true));
                Assert.All(sessions, s => Assert.Empty(s.Violations));
            }, o => o with { Members = (UpstreamMember*)at, MemberCount = 2, Policy = UpstreamAbi.RoundRobin });
        }
    }

    /// <summary>
    /// A pinned connection that goes leaves its place to whoever waits for room, at once and before whoever comes later: when it is given back, when its caller
    /// closes it, when it is found closed by the request that names it, and when the worker sees it close.
    /// </summary>
    /// <param name="how">How it goes.</param>
    [Theory]
    [InlineData("given back")]
    [InlineData("closed by its caller")]
    [InlineData("found closed")]
    [InlineData("seen to close")]
    public void LeavesItsPlaceToWhoeverWaited(string how)
    {
        Platform.RequireLinuxX64();
        bool callers = how is "given back" or "closed by its caller";
        using var answered = new ManualResetEventSlim();
        using var acted = new ManualResetEventSlim();
        using var origin = new StreamOrigin((socket, request) =>
        {
            socket.Send(Encoding.ASCII.GetBytes(request.Target == "/" ? Challenge : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
            if (request.Target != "/" || callers)
            {
                return Next.Serve;
            }

            answered.Wait(20_000);
            socket.Shutdown(SocketShutdown.Send);
            acted.Set();
            return Next.Hold;
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall? waited = null, named = null, later = null;
            void Rest(ulong connection)
            {
                if (callers)
                {
                    Assert.Equal(0, how == "given back" ? engine.Unpin(connection) : engine.UnpinClose(connection));
                }
                else if (how == "found closed")
                {
                    named = engine.Message(up, new PinMessage(Connection: connection));
                }

                later = engine.Message(up, new PinMessage { Flags = 0, Target = "/later" });
            }

            StreamCall refused = engine.Message(up, new PinMessage
            {
                OnAnswer = call =>
                {
                    // On the worker, which takes what is posted here in this order, once the connection waits.
                    waited = engine.Message(up, new PinMessage { Flags = 0, Target = "/waited" });
                    answered.Set();
                    if (!callers)
                    {
                        acted.Wait(20_000);
                    }

                    if (how != "seen to close")
                    {
                        Rest(call.Connection);
                    }
                },
            }).Finish();
            if (how == "seen to close")
            {
                waited!.Finish();
                Rest(refused.Connection);
            }

            Assert.Equal("ok", waited!.Finish().Text);
            Assert.Equal("ok", later!.Finish().Text);
            Assert.True(named is null || named.Finish().HeadError == Enotconn);
            Assert.Equal(["/", "/waited", "/later"], origin.Requests.Select(r => r.Target));
            Assert.Equal(how == "given back" ? 1 : 2, origin.Connections);
        }, o => o with { MaxConnections = 1 });
    }

    // ---- how the wait ends ------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// A server that closes the connection while it waits, resets it, or speaks out of turn ends the wait: the request that names it hears -ENOTCONN, was
    /// never sent, and never goes elsewhere. Whether the worker saw it before the request came, or finds it when it looks at the connection it is to take.
    /// </summary>
    /// <param name="how">What the server does.</param>
    /// <param name="unseen">The worker is held in the callback until the server has done it, and the request is posted there.</param>
    [Theory]
    [InlineData("closes", false)]
    [InlineData("closes", true)]
    [InlineData("resets", false)]
    [InlineData("resets", true)]
    [InlineData("speaks", false)]
    [InlineData("speaks", true)]
    public void EndsWhenTheServerEndsTheConnection(string how, bool unseen)
    {
        Platform.RequireLinuxX64();
        using var answered = new ManualResetEventSlim();
        using var acted = new ManualResetEventSlim();
        int client = -1;                                                            // the library's end of the connection that the server ends
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/after")
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nafter"u8);
                return Next.Serve;
            }

            socket.Send(Encoding.ASCII.GetBytes(Challenge));
            answered.Wait(20_000);
            client = OwnSocket.To(((System.Net.IPEndPoint)socket.LocalEndPoint!).Port, ((System.Net.IPEndPoint)socket.RemoteEndPoint!).Port);
            switch (how)
            {
                case "closes":
                    socket.Shutdown(SocketShutdown.Send);
                    break;
                case "resets":
                    socket.LingerState = new LingerOption(true, 0);
                    socket.Close();
                    break;
                default:
                    socket.Send("HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n"u8);
                    break;
            }

            acted.Set();
            return Next.Hold;
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall? named = null;
            StreamCall refused = engine.Message(up, new PinMessage
            {
                OnAnswer = call =>
                {
                    answered.Set();
                    if (unseen)
                    {
                        acted.Wait(20_000);
                        OwnSocket.AwaitNews(client);                                // (else the look at the connection may come before the server's word has)
                        named = engine.Message(up, new PinMessage(Connection: call.Connection));
                    }
                },
            }).Finish();
            Assert.NotEqual(0ul, refused.Connection);
            Assert.True(acted.Wait(20_000, TestContext.Current.CancellationToken), "the server never acted");
            if (!unseen)
            {
                Pause.AtLeast(100);
                named = engine.Message(up, new PinMessage(Connection: refused.Connection));
            }

            Assert.Equal((Enotconn, -1), named!.Finish().Outcome);
            Assert.Equal((0, 200), engine.Message(up, new PinMessage { Target = "/after" }).Finish().Outcome);
            Assert.Equal(["/", "/after"], origin.Requests.Select(r => r.Target));
        });
    }

    /// <summary>
    /// A connection that waits goes as soon as its server ends it, though nobody names it: its place is somebody's who waits for one. After a whole answer, and
    /// after one whose reader came later than its last octets, so that nothing was listened for on the connection when the answer ended.
    /// </summary>
    /// <param name="mode">How the message is posted.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Streamed)]
    public void GoesWithItsServer(Mode mode)
    {
        Platform.RequireLinuxX64();
        Gate heard = new(), sent = new(), over = new();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/waits")
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nafter"u8);
                return Next.Serve;
            }

            socket.Send(Encoding.ASCII.GetBytes(ChallengeHead));
            heard.Pass();
            socket.Send(Encoding.ASCII.GetBytes(ChallengeRest));
            sent.Open();
            over.Pass();
            socket.Shutdown(SocketShutdown.Send);
            return Next.Hold;
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage(Mode: mode));
            if (mode == Mode.Streamed)
            {
                refused.WaitHead();
            }

            heard.Open();
            sent.Pass();
            Pause.AtLeast(50);                                                      // (the octets are in the client's socket before anybody asks for them)
            Assert.Equal((0, 401), refused.Finish().Outcome);
            Assert.NotEqual(0ul, refused.Connection);
            StreamCall waits = engine.Message(up, new PinMessage { Flags = 0, Target = "/waits" });
            var clock = Stopwatch.StartNew();
            over.Open();
            Assert.Equal((0, 200), waits.Finish().Outcome);
            Assert.InRange(clock.ElapsedMilliseconds, 0, 9_000);                    // (the wait's own end is response_timeout_ms away)
            Assert.Equal(2, origin.Requests.Last().Connection);
        }, o => o with { MaxConnections = 1, ResponseTimeoutMs = 15_000 });
    }

    /// <summary>
    /// Nobody comes: the wait lasts as long as an answer may take, response_timeout_ms, and then the connection closes. Not keepalive_ms, which is shorter
    /// here and closes an idle connection long before. (Where there is no response window, two minutes: HA_UP_PINNED_MS.)
    /// </summary>
    [Fact]
    public void WaitsAsLongAsAnAnswerMayTake()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall challenged = engine.Message(up, new PinMessage("NTLM one-alice")).Finish();
            Pause.AtLeast(400);
            Assert.Equal(0, origin.PeerCloses);
            Assert.Equal((0, 200), engine.Message(up, new PinMessage("NTLM two-alice", challenged.Connection)).Finish().Outcome);
            Until(() => origin.PeerCloses == 1, "an idle connection stayed open past keepalive_ms");

            var clock = Stopwatch.StartNew();
            StreamCall forgotten = engine.Message(up, new PinMessage("NTLM one-alice")).Finish();
            Until(() => origin.PeerCloses == 2, "a pinned connection stayed open for good");
            Assert.InRange(clock.ElapsedMilliseconds, 900, 10_000);
            Assert.Equal((Enotconn, -1), engine.Message(up, new PinMessage("NTLM two-alice", forgotten.Connection)).Finish().Outcome);
            Assert.Equal(0, engine.Unpin(forgotten.Connection));                            // (gone: nothing happens)
            Assert.Equal(2, origin.Connections);
            Assert.Empty(session.Violations);
        }, o => o with { ResponseTimeoutMs = 1000, KeepaliveMs = 50 });
    }

    /// <summary>
    /// A stop closes the connections that wait, at once and not after its grace, on every worker; a request that names one, and an unpin, hear that the
    /// server is not running. After another start the number names nothing, and no new one is like it.
    /// </summary>
    [Fact]
    public void EndsWhenTheServerStops()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(2);
        Against(origin.Port, up =>
        {
            StreamCall[] refused = [.. Enumerable.Range(0, 6).Select(_ => engine.Message(up, new PinMessage()).Finish())];
            Assert.Equal([0ul, 0ul, 0ul, 1ul, 1ul, 1ul], refused.Select(c => c.Connection & 0xFFFFFF).Order());
            var clock = Stopwatch.StartNew();
            Native.ServerStop(engine.Server);
            Assert.InRange(clock.ElapsedMilliseconds, 0, 5_000);
            Until(() => origin.PeerCloses == 6, "a pinned connection outlived its server's stop");
            Assert.Equal(Ecanceled, engine.Unpin(refused[0].Connection));
            Assert.Equal(Ecanceled, engine.TryMessage(engine.Server, up, new PinMessage(Connection: refused[0].Connection), out _));

            Assert.Equal(0, Native.ServerStart(engine.Server));
            StreamCall again = engine.Message(up, new PinMessage()).Finish();
            Assert.DoesNotContain(again.Connection, refused.Select(c => c.Connection));
            Assert.Equal(0, engine.Unpin(refused[0].Connection));
            Assert.Equal((Enotconn, -1), engine.Message(up, new PinMessage(Connection: refused[0].Connection)).Finish().Outcome);
            Assert.Equal((0, 401), engine.Message(up, new PinMessage(Connection: again.Connection)).Finish().Outcome);
        });
    }

    /// <summary>An answer that comes while the server stops pins nothing, whole or streamed: nobody could post the request that names it.</summary>
    /// <param name="mode">How the request is posted.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Streamed)]
    public void PinsNothingWhileTheServerStops(Mode mode)
    {
        Platform.RequireLinuxX64();
        var gate = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/")
            {
                gate.Pass();
            }

            socket.Send(Encoding.ASCII.GetBytes(ChallengeHead));
            if (request.Target == "/")
            {
                gate.Pass();
            }

            socket.Send(Encoding.ASCII.GetBytes(ChallengeRest));
            return Next.Serve;
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall call = engine.Message(up, new PinMessage(Mode: mode));
            Until(() => origin.Requests.Count == 1, "the request never came");
            var stop = new Thread(() => Native.ServerStop(engine.Server)) { IsBackground = true };
            stop.Start();
            Until(() => engine.TryMessage(engine.Server, up, new PinMessage { Flags = 0, Target = "/probe" }, out StreamCall probe) == Ecanceled
                || probe.Finish().HeadError == Ecanceled, "the server never began to stop");
            gate.Open();
            if (mode == Mode.Streamed)
            {
                call.WaitHead();
                Assert.NotEqual(0, call.Stream);
                Assert.Equal(0ul, call.Connection);
            }

            gate.Open();
            Assert.Equal((0, 401), call.Finish().Outcome);
            Assert.Equal(0ul, call.Connection);
            Assert.True(stop.Join(20_000), "the stop never ended");
        });
    }

    /// <summary>
    /// An unpin at the worker's very end: one that comes while its posts' stack is still open is taken, and there is nothing left to do for it; one that comes
    /// after is refused. Neither is waited for, and neither is lost: its record is freed.
    /// </summary>
    [Fact]
    public void TakesAnUnpinAtTheWorkersEnd()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Quiet);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            var unpins = new ConcurrentQueue<int>();
            StreamCall? last = null;
            StreamCall quiet = engine.Message(up, new PinMessage
            {
                OnAnswer = _ =>
                {
                    // Inside the worker's end, which gives this request -ECANCELED: the stack takes both, and closes; then the second's done() runs.
                    unpins.Enqueue(engine.Unpin(1ul << 63));
                    last = engine.Message(up, new PinMessage { OnAnswer = _ => unpins.Enqueue(engine.Unpin(1ul << 63)) });
                },
            });
            Until(() => origin.Requests.Count == 1, "the request never came");
            Native.ServerStop(engine.Server);
            Assert.Equal((Ecanceled, -1), quiet.Finish().Outcome);
            Assert.Equal((Ecanceled, -1), last!.Finish().Outcome);
            Assert.Equal([0, Ecanceled], unpins);
        });
    }

    /// <summary>
    /// The upstream's last owner lets go while a connection waits: nobody can name it any more, and it closes at its worker's next turn, as an idle one
    /// does, long before its wait's end.
    /// </summary>
    [Fact]
    public void EndsWhenTheUpstreamsLastOwnerLetsGo()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        nint upstream = TestProxy.Upstream(origin.Port);
        StreamCall refused = engine.Message(upstream, new PinMessage()).Finish();
        Assert.NotEqual(0ul, refused.Connection);
        Native.UpstreamDestroy(upstream);
        Assert.Equal(0, engine.Unpin(1ul << 63));                               // (a turn of that worker's; the number is nobody's)
        Until(() => origin.PeerCloses == 1, "a pinned connection outlived its upstream");
        Assert.Equal(0, engine.Unpin(refused.Connection));
    }

    /// <summary>
    /// Given back while it waits, a connection is anybody's again and its number names nothing; given back twice, nothing happens. A connection past
    /// lifetime_ms closes instead: only its exchange kept it.
    /// </summary>
    /// <param name="past">It is past its lifetime.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GoesBackToItsPoolWhenItIsGivenBack(bool past)
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage()).Finish();
            Pause.AtLeast(past ? 400 : 1);
            Assert.Equal(0, engine.Unpin(refused.Connection));
            if (past)
            {
                Until(() => origin.PeerCloses == 1, "a connection past its lifetime went back to its pool");
            }

            Assert.Equal(0, engine.Unpin(refused.Connection));
            Assert.Equal((0, 200), engine.Message(up, new PinMessage { Target = "/open" }).Finish().Outcome);
            Assert.Equal(past ? (2, 1) : (1, 2), (origin.Requests.Last().Connection, origin.Requests.Last().Index));
            Assert.Equal((Enotconn, -1), engine.Message(up, new PinMessage(Connection: refused.Connection)).Finish().Outcome);
        }, o => o with { LifetimeMs = past ? 300u : 60_000u, KeepaliveMs = 60_000 });         // (nothing but its lifetime can close it in the wait)
    }

    /// <summary>
    /// Given back while its answer is still on its way, a connection is anybody's once that answer is whole. Until then its number is over already, and
    /// so is its exchange. One that its caller closes meanwhile closes then, and the answer comes whole all the same.
    /// </summary>
    /// <param name="closed">Its caller closes it.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GoesBackAtItsAnswersEndWhenItIsGivenBackBefore(bool closed)
    {
        Platform.RequireLinuxX64();
        var gate = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/after")
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nafter"u8);
                return Next.Serve;
            }

            socket.Send(Encoding.ASCII.GetBytes(ChallengeHead));
            gate.Pass();
            socket.Send(Encoding.ASCII.GetBytes(ChallengeRest));
            return Next.Serve;
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage(Mode: Mode.Streamed));
            refused.WaitHead();
            Assert.NotEqual(0ul, refused.Connection);
            Assert.Equal(0, closed ? engine.UnpinClose(refused.Connection) : engine.Unpin(refused.Connection));
            // (The unpin went first onto the worker's stack: this one's answer says that it was taken.)
            Assert.Equal((Enotconn, -1), engine.Message(up, new PinMessage(Connection: refused.Connection)).Finish().Outcome);
            gate.Open();
            Assert.Equal("begone", refused.Finish().Text);
            Assert.Equal((0, 200), engine.Message(up, new PinMessage { Target = "/after" }).Finish().Outcome);
            Assert.Equal(closed ? 2 : 1, origin.Connections);
        }, o => o with { MaxConnections = 1 });                                     // (so one that did not close would leave no room for "/after")
    }

    /// <summary>
    /// Where the server proves itself with its last word, that answer's connection waits for its caller's judgment: others' requests that come meanwhile, one of them
    /// while the answer is still on its way to the caller, go elsewhere. Believed, it is anybody's; not believed, it closes and nothing ever goes over it again. In
    /// whichever way the message is posted.
    /// </summary>
    /// <param name="mode">How the messages are posted.</param>
    /// <param name="believed">The caller believes the proof.</param>
    [Theory]
    [InlineData(Mode.Copied, true)]
    [InlineData(Mode.Copied, false)]
    [InlineData(Mode.Borrowed, false)]
    [InlineData(Mode.Streamed, true)]
    [InlineData(Mode.Streamed, false)]
    [InlineData(Mode.Upload, true)]
    [InlineData(Mode.Upload, false)]
    public void WaitsForAProofToBeJudged(Mode mode, bool believed)
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin { Proves = true };
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall Send(string? authorization, ulong connection, Action<StreamCall>? then = null) =>
                engine.Message(up, new PinMessage(authorization, connection, mode) { Body = Pattern(3000), Target = "/private", OnAnswer = then });
            StreamCall Other() => engine.Message(up, new PinMessage { Flags = 0, Target = "/open" });

            StreamCall refused = Send(null, 0).Finish();
            StreamCall challenged = Send("NTLM one-alice", refused.Connection).Finish();
            StreamCall? inside = null;
            StreamCall entered = Send("NTLM two-alice", challenged.Connection, _ => inside = Other()).Finish();
            Assert.Equal((0, 200, "in alice"), (entered.HeadError, entered.Status, entered.Text));
            Assert.Contains("WWW-Authenticate: NTLM proof-alice", entered.Lines);
            Assert.NotEqual(0ul, entered.Connection);
            Assert.All([inside!, Other(), Other()], other => Assert.Equal("open", other.Finish().Text));

            session.Judge("alice", believed);
            Assert.Equal(0, believed ? engine.Unpin(entered.Connection) : engine.UnpinClose(entered.Connection));
            if (!believed)
            {
                Until(() => origin.PeerCloses == 1, "a connection whose server did not prove itself lived on");
            }

            string[] others = [.. Enumerable.Range(0, 6).Select(_ => Other()).ToArray().Select(other => other.Finish().Text)];
            Assert.Equal(believed, others.Contains("in alice"));
            Assert.Equal((Enotconn, -1), Send(null, entered.Connection).Finish().Outcome);
            Assert.Empty(session.Violations);
        });
    }

    /// <summary>
    /// A connection's lifetime ends it between two exchanges, not inside one: the messages go over it, each answer may pin it again, and it closes after
    /// the answer that pins nothing.
    /// </summary>
    [Fact]
    public void OutlivesItsLifetimeForItsExchange()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage()).Finish();
            Pause.AtLeast(300);
            StreamCall challenged = engine.Message(up, new PinMessage("NTLM one-alice", refused.Connection)).Finish();
            Assert.Equal((0, 401), challenged.Outcome);
            Assert.NotEqual(0ul, challenged.Connection);
            Pause.AtLeast(300);
            Assert.Equal(0, origin.PeerCloses);
            StreamCall entered = engine.Message(up, new PinMessage("NTLM two-alice", challenged.Connection)).Finish();
            Assert.Equal((0, 200), entered.Outcome);
            Assert.Equal(1, origin.Connections);
            Until(() => origin.PeerCloses == 1, "it stayed open past its lifetime after its exchange");
            Assert.Empty(session.Violations);
        }, o => o with { LifetimeMs = 200 });
    }

    // ---- the request that names it ----------------------------------------------------------------------------------------------------

    /// <summary>
    /// A request over a connection that it named fails with it, and is never sent again: not where the server closes without an answer - a GET over a kept
    /// connection goes elsewhere then, which its twin that named nothing shows -, not at the response window's end, not canceled. The number was over when it
    /// was taken.
    /// </summary>
    /// <param name="how">How it ends.</param>
    /// <param name="error">What the request hears.</param>
    [Theory]
    [InlineData("closes", Econnreset)]
    [InlineData("silent", Etimedout)]
    [InlineData("canceled", Ecanceled)]
    public void FailsWithItsConnectionAndGoesNowhereElse(string how, int error)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(r => r.Target switch
        {
            "/named" => how == "closes" ? UpstreamReply.Hangup : UpstreamReply.Quiet,
            "/twin" => r.Index > 1 ? UpstreamReply.Hangup : UpstreamReply.Ok("elsewhere"),
            _ => UpstreamReply.Raw(Challenge),
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage()).Finish();
            StreamCall named = engine.Message(up, new PinMessage(Connection: refused.Connection) { Target = "/named" });
            Until(() => origin.Requests.Count == 2, "the message never came");
            if (how == "canceled")
            {
                Assert.Equal(0, named.Cancel());
            }

            Assert.Equal((error, -1), named.Finish().Outcome);
            Assert.Equal((Enotconn, -1), engine.Message(up, new PinMessage(Connection: refused.Connection)).Finish().Outcome);
            Assert.Equal([(1, "/"), (1, "/named")], origin.Requests.Select(r => (r.Connection, r.Target)));

            Assert.Equal((0, 401), engine.Message(up, new PinMessage { Flags = 0 }).Finish().Outcome);          // (a kept connection for the twin)
            Assert.Equal((0, 200), engine.Message(up, new PinMessage { Flags = 0, Target = "/twin" }).Finish().Outcome);
            Assert.Equal([2, 2, 3], origin.Requests.Skip(2).Select(r => r.Connection));
        }, o => o with { ResponseTimeoutMs = 500 });
    }

    /// <summary>
    /// A connection that looks open and takes no octet: the request that named it hears -ENOTCONN, as for one that is gone, for nothing of it was sent; and
    /// it goes nowhere else, which its twin that named nothing does.
    /// </summary>
    /// <param name="mode">How the request is posted.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Streamed)]
    [InlineData(Mode.Upload)]
    public void IsGoneWhenNothingCanBeWritten(Mode mode)
    {
        Platform.RequireLinuxX64();
        var ports = new ConcurrentDictionary<int, int>();
        using var origin = new RawUpstream((socket, number) =>
        {
            ports[number] = ((System.Net.IPEndPoint)socket.RemoteEndPoint!).Port;
            var reader = new RequestReader(socket);
            while (reader.ReadHead())
            {
                reader.ReadBody();
                socket.Send(Encoding.ASCII.GetBytes(reader.Head.StartsWith("GET /twin", StringComparison.Ordinal)
                    ? $"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{number}" : Challenge));
            }

            Pause.AtLeast(2000);                                                    // (the client's side ended, and this one stays open)
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage()).Finish();
            OwnSocket.EndWriting(ports[1], origin.Port);
            Assert.Equal((Enotconn, -1), engine.Message(up, new PinMessage(Connection: refused.Connection, Mode: mode) { Body = Pattern(3000) }).Finish().Outcome);
            Assert.Equal(1, origin.Connections);

            Assert.Equal((0, 401), engine.Message(up, new PinMessage { Flags = 0 }).Finish().Outcome);      // (a kept connection for the twin)
            OwnSocket.EndWriting(ports[2], origin.Port);
            Assert.Equal("3", engine.Message(up, new PinMessage { Flags = 0, Target = "/twin" }).Finish().Text);
        });
    }

    /// <summary>
    /// A request that names a connection whose answer is not whole yet comes too early: -EBUSY, nothing sent, and the number holds: once the caller has
    /// read that answer to its end, or has given up the rest of it, the same request goes.
    /// </summary>
    /// <param name="drained">The rest is given up (httpasm_upstream_drain), or read.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IsBusyUntilTheAnswerThatNamedItIsWhole(bool drained)
    {
        Platform.RequireLinuxX64();
        var gate = new Gate();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Index > 1)
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nin"u8);
                return Next.Serve;
            }

            socket.Send(Encoding.ASCII.GetBytes(ChallengeHead));
            gate.Pass();
            socket.Send(Encoding.ASCII.GetBytes(ChallengeRest));
            return Next.Serve;
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage(Mode: Mode.Streamed));
            refused.WaitHead();
            var next = new PinMessage(Connection: refused.Connection);
            Assert.Equal((Ebusy, -1), engine.Message(up, next).Finish().Outcome);
            Assert.Equal((Ebusy, -1), engine.Message(up, next with { Mode = Mode.Streamed }).Finish().Outcome);
            if (drained)
            {
                Assert.Equal(0, refused.Drain(1 << 20, 10_000));
                Assert.Equal((Ebusy, -1), engine.Message(up, next).Finish().Outcome);
            }

            gate.Open();
            if (drained)
            {
                Assert.Equal(1, refused.WaitEnd());
            }
            else
            {
                Assert.Equal("begone", refused.Finish().Text);
            }

            Assert.Equal((0, 200), engine.Message(up, next).Finish().Outcome);
            Assert.Equal(1, origin.Connections);
            Assert.Equal(2, origin.Requests.Count);
        });
    }

    /// <summary>
    /// A number that is over, that no answer ever had, or that is another upstream's names nothing there: -ENOTCONN, in whichever way the request is posted,
    /// an upload's pieces given back unsent. The other upstream's connection waits on, for its own.
    /// </summary>
    /// <param name="mode">How the request is posted.</param>
    [Theory]
    [InlineData(Mode.Copied)]
    [InlineData(Mode.Borrowed)]
    [InlineData(Mode.Streamed)]
    [InlineData(Mode.Lent)]
    [InlineData(Mode.Upload)]
    [InlineData(Mode.Chunked)]
    public void FindsNoConnectionByANumberThatIsOver(Mode mode)
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        Against(origin.Port, up => Against(origin.Port, other =>
        {
            StreamCall used = engine.Message(up, new PinMessage()).Finish();
            StreamCall challenged = engine.Message(up, new PinMessage("NTLM one-alice", used.Connection)).Finish();
            StreamCall others = engine.Message(other, new PinMessage("NTLM one-bob")).Finish();
            foreach (ulong number in new[] { used.Connection, others.Connection, others.Connection + (1ul << 24), (1ul << 63) | (1ul << 62), 1ul << 63 })
            {
                StreamCall named = engine.Message(up, new PinMessage("NTLM two-alice", number, mode) { Body = Pattern(3000) }).Finish();
                Assert.Equal((Enotconn, -1), named.Outcome);
                Assert.All(named.SentPieces, p => Assert.InRange(p.Status, Ecanceled, Enotconn));    // (-ECANCELED: taken after the end)
            }

            Assert.Equal((0, 200), engine.Message(up, new PinMessage("NTLM two-alice", challenged.Connection, mode) { Body = Pattern(3000) }).Finish().Outcome);
            Assert.Equal((0, 200), engine.Message(other, new PinMessage("NTLM two-bob", others.Connection, mode) { Body = Pattern(3000) }).Finish().Outcome);
            Assert.Equal(5, origin.Requests.Count);
            Assert.Empty(session.Violations);
        }));
    }

    /// <summary>
    /// What cannot be a number of this server's is the caller's mistake, said at once by every post and by the unpin: one without its top bit (a tunnel's
    /// question, a count), or of a worker the server has not. Nothing is posted.
    /// </summary>
    [Fact]
    public void RefusesWhatCannotBeANumber()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("never"));
        using var engine = new StreamEngine(2);
        using var asleep = new StreamEngine(1, start: false);
        Against(origin.Port, up =>
        {
            foreach (ulong number in new[] { 1ul, (1ul << 24) | 1, ulong.MaxValue >> 1, (1ul << 63) | 2, (1ul << 63) | 0x100, (1ul << 63) | 0x10000, ulong.MaxValue })
            {
                foreach (Mode mode in Enum.GetValues<Mode>())
                {
                    Assert.Equal(Einval, engine.TryMessage(engine.Server, up, new PinMessage(Connection: number, Mode: mode) { Body = [1, 2, 3] }, out _));
                }

                Assert.Equal((Einval, Einval), (engine.Unpin(number), engine.UnpinClose(number)));
            }

            Assert.Equal((0, 0), (engine.Unpin((1ul << 63) | 1), engine.UnpinClose((1ul << 63) | 1)));      // (a worker there is: nothing found)
            Assert.Equal((Einval, Einval), (engine.Unpin(0), engine.UnpinClose(0)));
            Assert.Equal((Einval, Einval), (Native.UpstreamUnpin(0, 1ul << 63), Native.UpstreamUnpinClose(0, 1ul << 63)));
            Assert.Equal((Ecanceled, Ecanceled), (asleep.Unpin(1ul << 63), asleep.UnpinClose(1ul << 63)));
            Assert.Equal((Einval, Einval), (asleep.Unpin(1), asleep.UnpinClose(1)));
            Assert.Equal(0, Native.UpstreamEndPoint(null, null));
            Pause.AtLeast(50);
            Assert.Empty(origin.Requests);
        });
    }

    /// <summary>
    /// Two requests that name one connection, taken in one turn of the worker: the first has it, the second hears that it is gone. Neither waits for the
    /// other.
    /// </summary>
    [Fact]
    public void GoesToTheFirstOfTwo()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(r => r.Index == 1 ? UpstreamReply.Raw(Challenge) : UpstreamReply.Ok(r.Target));
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall[] both = [];
            StreamCall refused = engine.Message(up, new PinMessage
            {
                OnAnswer = call => both =
                [
                    engine.Message(up, new PinMessage(Connection: call.Connection) { Target = "/first" }),
                    engine.Message(up, new PinMessage(Connection: call.Connection) { Target = "/second" }),
                ],
            }).Finish();
            Assert.Equal([(0, 200), (Enotconn, -1)], both.Select(c => c.Finish().Outcome));
            Assert.Equal("/first", both[0].Text);
            Assert.Equal(2, origin.Requests.Count);
            Assert.NotEqual(0ul, refused.Connection);
        });
    }

    // ---- content held for the server's word -------------------------------------------------------------------------------------------

    /// <summary>
    /// A request that expects 100 (Continue) and hears a session challenge instead sends its content all the same, for only so does the connection live on:
    /// every message of the exchange, the content whole each time, whichever way it is handed over, the challenge whole in one read or cut in its head and
    /// in its body. The window is 30 s: nothing but the challenge can have released the content.
    /// </summary>
    /// <param name="mode">How the content is handed over.</param>
    /// <param name="cut">The challenge comes in three reads.</param>
    [Theory]
    [InlineData(Mode.Copied, false)]
    [InlineData(Mode.Copied, true)]
    [InlineData(Mode.Borrowed, false)]
    [InlineData(Mode.Streamed, false)]
    [InlineData(Mode.Streamed, true)]
    [InlineData(Mode.Lent, false)]
    [InlineData(Mode.Upload, false)]
    [InlineData(Mode.Upload, true)]
    [InlineData(Mode.Chunked, false)]
    public void SendsHeldContentForAChallengeThatPins(Mode mode, bool cut)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(3 << 20);
        var session = new SessionOrigin();
        var seen = new ConcurrentQueue<(int Connection, string? Expect, int Early, bool Whole)>();
        using var origin = new RawUpstream((socket, number) =>
        {
            var reader = new RequestReader(socket);
            while (reader.ReadHead())
            {
                int early = reader.Ahead;
                string? authorization = reader.Field("Authorization");
                if (authorization == "NTLM two-alice")
                {
                    socket.Send("HTTP/1.1 100 Continue\r\n\r\n"u8);
                }
                else
                {
                    byte[] answer = Encoding.ASCII.GetBytes(session.Text(number, authorization, "/"));
                    int[] ends = cut ? [30, answer.Length - 1, answer.Length] : [answer.Length];
                    int at = 0;
                    foreach (int end in ends)
                    {
                        socket.Send(answer.AsSpan(at, end - at));
                        at = end;
                        Pause.AtLeast(cut ? 60 : 0);
                    }
                }

                byte[]? content = reader.ReadBody();
                seen.Enqueue((number, reader.Field("Expect"), early, content?.SequenceEqual(body) == true));
                if (authorization == "NTLM two-alice")
                {
                    socket.Send(Encoding.ASCII.GetBytes(session.Text(number, authorization, "/")));
                }
            }
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall Send(string? authorization, ulong connection) => engine.Message(up, new PinMessage(authorization, connection, mode)
            {
                Body = body, Flags = Abi.RequestPin | Abi.RequestExpectContinue,
            }).Finish();
            StreamCall refused = Send(null, 0);
            Assert.Equal((0, 401, "no"), (refused.HeadError, refused.Status, refused.Text));
            StreamCall challenged = Send("NTLM one-alice", refused.Connection);
            Assert.Equal((0, 401, "no"), (challenged.HeadError, challenged.Status, challenged.Text));
            StreamCall entered = Send("NTLM two-alice", challenged.Connection);
            Assert.Equal((0, 200, "in alice"), (entered.HeadError, entered.Status, entered.Text));
            Assert.Equal([(1, "100-continue", 0, true), (1, "100-continue", 0, true), (1, "100-continue", 0, true)], seen);
            if (mode is Mode.Upload or Mode.Chunked)
            {
                Assert.All([refused, challenged, entered], c => Assert.Equal([(-1, 0), (0, 0), (1, 0), (2, 0)], c.SentPieces));
            }
        }, o => o with { ExpectTimeoutMs = 30_000 });
    }

    /// <summary>
    /// Content stays held where nobody can answer the refusal on that connection: any other final answer, a server's last word among them, a session challenge that
    /// closes its connection, one to a request that did not ask for the pin. It is not sent, and the connection closes, as ever; the answer names none.
    /// (A streamed head goes to its caller before its body came: a number that is over by the answer's end would show in it alone.)
    /// </summary>
    /// <param name="mode">How the content is handed over.</param>
    /// <param name="answer">The answer, a CRLF written as |.</param>
    /// <param name="flags">The request's flags beside the expectation.</param>
    [Theory]
    [InlineData(Mode.Copied, "HTTP/1.1 401 U|WWW-Authenticate: Basic realm=\"x\"|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Copied, "HTTP/1.1 413 L|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Copied, "HTTP/1.1 200 K|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Streamed, "HTTP/1.1 200 K|WWW-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Copied, "HTTP/1.1 401 U|Proxy-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Streamed, "HTTP/1.1 401 U|Proxy-Authenticate: Negotiate oRQwEqADCgEB|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Copied, "HTTP/1.1 401 U|WWW-Authenticate: NTLM|Connection: close|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Streamed, "HTTP/1.1 401 U|WWW-Authenticate: NTLM|Connection: close|Content-Length: 2||no", Abi.RequestPin)]
    [InlineData(Mode.Copied, "HTTP/1.1 401 U|WWW-Authenticate: NTLM|Content-Length: 2||no", 0u)]
    public void KeepsHeldContentWhereNoMessageFollows(Mode mode, string answer, uint flags)
    {
        Platform.RequireLinuxX64();
        int came = -1;
        var gate = new Gate();
        using var origin = new RawUpstream((socket, _) =>
        {
            var reader = new RequestReader(socket);
            Assert.True(reader.ReadHead());
            byte[] octets = Encoding.ASCII.GetBytes(answer.Replace("|", "\r\n", StringComparison.Ordinal));
            int first = mode == Mode.Streamed ? octets.Length - 2 : octets.Length;      // (its head by itself: only so is it told before its end)
            socket.Send(octets.AsSpan(0, first));
            if (first < octets.Length)
            {
                gate.Pass();
                socket.Send(octets.AsSpan(first));
            }

            int count = reader.Ahead;
            byte[] buffer = new byte[4096];
            for (int n; (n = socket.Receive(buffer)) > 0;)
            {
                count += n;
            }

            Volatile.Write(ref came, count);
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            StreamCall call = engine.Message(up, new PinMessage(Mode: mode) { Body = Pattern(50_000), Flags = flags | Abi.RequestExpectContinue });
            call.WaitHead();
            Assert.Equal((0, 0ul), (call.HeadError, call.Connection));
            gate.Open();
            Assert.Equal("no", call.Finish().Text);
            Until(() => Volatile.Read(ref came) >= 0, "the connection stayed open behind content that was never sent");
            Assert.Equal(0, Volatile.Read(ref came));
        }, o => o with { ExpectTimeoutMs = 30_000 });
    }

    /// <summary>
    /// The challenge behind a 100 (Continue) in the same read: without the pin that is a final answer first, and the content stays
    /// (UpstreamExpectTests); a session challenge releases it here too. And once the window has released the content, a challenge is any answer's like.
    /// </summary>
    /// <param name="window">The window releases it (the server says nothing until the content came), or the server's two answers in one.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SendsHeldContentBesideTheServersOwnWord(bool window)
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(200_000);
        using var origin = new RawUpstream((socket, _) =>
        {
            var reader = new RequestReader(socket);
            while (reader.ReadHead())
            {
                if (!window)
                {
                    socket.Send(Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n" + Challenge));
                }

                Assert.Equal(body, reader.ReadBody());
                if (window)
                {
                    socket.Send(Encoding.ASCII.GetBytes(Challenge));
                }
            }
        });
        using var engine = new StreamEngine(1);
        Against(origin.Port, up =>
        {
            ulong connection = 0;
            for (int i = 0; i < 3; i++)
            {
                StreamCall call = engine.Message(up, new PinMessage(Connection: connection)
                {
                    Body = body, Flags = Abi.RequestPin | Abi.RequestExpectContinue,
                }).Finish();
                Assert.Equal((0, 401), call.Outcome);
                Assert.NotEqual(0ul, call.Connection);
                connection = call.Connection;
            }

            Assert.Equal(1, origin.Connections);
        }, o => o with { ExpectTimeoutMs = window ? 50u : 30_000u });
    }

    // ---- somebody else, at any moment -------------------------------------------------------------------------------------------------

    /// <summary>A moment of an exchange, in their order, at which somebody else's request is posted (public: a theory's parameter).</summary>
    public enum Moment
    {
        /// <summary>Right behind the first message: one turn of the worker takes both.</summary>
        Behind,

        /// <summary>The origin has read the first message and says nothing yet.</summary>
        Read,

        /// <summary>Half of the challenge's head came: nothing says yet that this is one.</summary>
        HalfAHead,

        /// <summary>The head came and half of the body: a streamed answer's caller knows the number, and the connection does not wait yet.</summary>
        HalfABody,

        /// <summary>Inside the callback that brings the challenge: done(), whose connection goes to its wait behind it, or head().</summary>
        Inside,

        /// <summary>The connection waits.</summary>
        Waits,

        /// <summary>Right before the second message: one turn of the worker takes both.</summary>
        BeforeTheSecond,

        /// <summary>Right behind the second message.</summary>
        BehindTheSecond,

        /// <summary>The origin has read the second message.</summary>
        ReadTheSecond,

        /// <summary>Half of the last answer came.</summary>
        HalfTheLast,

        /// <summary>Inside the callback that brings the last answer, which pins nothing.</summary>
        InsideTheLast,
    }

    /// <summary>Every moment, for a request answered whole and for one whose answer is streamed, in a pool with room and in a pool of one connection.</summary>
    /// <returns>The theory's rows.</returns>
    public static TheoryData<Moment, Mode, uint> Moments()
    {
        var rows = new TheoryData<Moment, Mode, uint>();
        foreach (Moment moment in Enum.GetValues<Moment>())
        {
            foreach (Mode mode in new[] { Mode.Copied, Mode.Streamed })
            {
                rows.Add(moment, mode, 8);
                rows.Add(moment, mode, 1);
            }
        }

        return rows;
    }

    /// <summary>
    /// Somebody else's request, posted at one moment of an exchange after the other, never comes between its two messages. Where there is room it goes over a
    /// connection of its own, and has its answer while the exchange stands still at that moment. In a pool of one connection it waits until the exchange is
    /// over, and is the third on that connection.
    /// </summary>
    /// <param name="moment">When it is posted.</param>
    /// <param name="mode">How the exchange's messages are posted.</param>
    /// <param name="room">max_connections.</param>
    [Theory]
    [MemberData(nameof(Moments))]
    public void LetsNobodyInAtAnyMoment(Moment moment, Mode mode, uint room)
    {
        Platform.RequireLinuxX64();
        Gate reached = new(), release = new();
        void At(Moment here)
        {
            if (here == moment)
            {
                reached.Open();
                release.Pass();
            }
        }

        using var origin = new StreamOrigin((socket, request) =>
        {
            void Say(string text, Moment inTheHead, Moment inTheBody)
            {
                int head = text.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4;
                byte[] octets = Encoding.ASCII.GetBytes(text);
                socket.Send(octets.AsSpan(0, head / 2));
                At(inTheHead);
                socket.Send(octets.AsSpan(head / 2, head + 1 - (head / 2)));
                At(inTheBody);
                socket.Send(octets.AsSpan(head + 1));
            }

            switch (request.Header("Authorization"))
            {
                case "NTLM one-alice":
                    At(Moment.Read);
                    Say("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM challenge-alice\r\nContent-Length: 2\r\n\r\nno", Moment.HalfAHead, Moment.HalfABody);
                    break;
                case "NTLM two-alice":
                    At(Moment.ReadTheSecond);
                    Say("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nin", Moment.HalfTheLast, Moment.HalfTheLast);
                    break;
                default:
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nopen"u8);
                    break;
            }

            return Next.Serve;
        });
        using var engine = new StreamEngine(1);
        nint nowhere = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { Flags = UpstreamAbi.FailFast });
        Against(origin.Port, up =>
        {
            StreamCall? stranger = null;
            void Come() => stranger = engine.Message(up, new PinMessage { Flags = 0, Target = "/open" });

            // It has its answer while nothing else moves - or, with no room, is not even at the origin after a while.
            void Settle()
            {
                if (room > 1)
                {
                    Assert.Equal("open", stranger!.Finish().Text);
                    return;
                }

                Pause.AtLeast(60);
                Assert.DoesNotContain(origin.Requests, r => r.Target == "/open");
            }

            // Posts what one turn of the worker takes together: it stands inside a callback meanwhile.
            void Together(Action post)
            {
                Gate held = new(), go = new();
                StreamCall holds = engine.OnWorker(nowhere, () =>
                {
                    held.Open();
                    go.Pass();
                });
                held.Pass();
                post();
                go.Open();
                holds.WaitHead();
            }

            StreamCall Exchange(string authorization, ulong connection, Moment inside, params ReadOnlySpan<Moment> standing)
            {
                bool stands = standing.Contains(moment);
                StreamCall call = engine.Message(up, new PinMessage(authorization, connection, mode) { OnAnswer = moment == inside ? _ => Come() : null });
                if (stands)
                {
                    reached.Pass();
                    Come();
                    Settle();
                    release.Open();
                    if (moment == Moment.HalfTheLast)
                    {
                        reached.Pass();                                             // (it stands there twice: in the head, and behind it)
                        release.Open();
                    }
                }

                return call;
            }

            StreamCall? one = null, two = null;
            void One() => one = Exchange("NTLM one-alice", 0, Moment.Inside, Moment.Read, Moment.HalfAHead, Moment.HalfABody);
            void Two() => two = Exchange("NTLM two-alice", one!.Connection, Moment.InsideTheLast, Moment.ReadTheSecond, Moment.HalfTheLast);
            if (moment == Moment.Behind)
            {
                Together(() =>
                {
                    One();
                    Come();
                });
            }
            else
            {
                One();
            }

            Assert.Equal((0, 401), one!.Finish().Outcome);
            Assert.NotEqual(0ul, one.Connection);
            if (moment == Moment.Waits)
            {
                Come();
                Settle();
            }

            if (moment is Moment.BeforeTheSecond or Moment.BehindTheSecond)
            {
                Together(() =>
                {
                    if (moment == Moment.BeforeTheSecond)
                    {
                        Come();
                        Two();
                    }
                    else
                    {
                        Two();
                        Come();
                    }
                });
            }
            else
            {
                Two();
            }

            Assert.Equal((0, 200), two!.Finish().Outcome);
            Assert.Equal("in", two.Text);
            Assert.Equal("open", stranger!.Finish().Text);

            UpstreamRequest[] mine = [.. origin.Requests.Where(r => r.Header("Authorization") is not null)];
            Assert.Single(mine.Select(r => r.Connection).Distinct());
            Assert.Equal([1, 2], mine.Select(r => r.Index));
            UpstreamRequest other = Assert.Single(origin.Requests, r => r.Target == "/open");
            if (room == 1)
            {
                Assert.Equal((mine[0].Connection, 3), (other.Connection, other.Index));
            }
            else if (moment != Moment.InsideTheLast)
            {
                Assert.NotEqual(mine[0].Connection, other.Connection);
            }
        }, o => o with { MaxConnections = room });
        Native.UpstreamDestroy(nowhere);
    }

    // ---- everything at once -----------------------------------------------------------------------------------------------------------

    /// <summary>
    /// Many exchanges at once, from many threads, over one upstream on three workers, with everything that can go wrong drawn at random: a refusal given
    /// back, closed or forgotten, a message canceled, a proof that is not believed or that nobody judges, a server that closes after an answer or instead of one,
    /// strangers' requests between all of it. Whatever comes, no message is ever on a connection that did not see the one before, no stranger ever in between or
    /// behind a proof that was not judged, no exchange that ran through is anybody else's, and each request hears one of the endings the header names.
    /// </summary>
    /// <remarks>
    /// None of them is a timeout: this server always answers, or closes. Its answers have twenty seconds, though they take a moment. With 400 ms, as it was until 2026-12-27, a machine that was busy elsewhere had every request give up and dial
    /// again, and the server, which makes a thread for each connection, never caught up with them: a thousand stood in its queue, and no exchange ran through any more.
    /// </remarks>
    [Fact]
    public void NeverMixesTwoExchanges()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin { Proves = true };
        int asked = 0;
        using var origin = new ScriptedUpstream(r =>
        {
            int turn = Interlocked.Increment(ref asked);
            UpstreamReply reply = session.Answer(r);
            return turn % 23 == 0 ? UpstreamReply.Hangup : turn % 31 == 0 ? reply with { Close = true } : reply;
        });
        using var engine = new StreamEngine(3);
        var failures = new ConcurrentQueue<Exception>();
        var endings = new ConcurrentDictionary<int, int>();
        int entered = 0;
        bool over = false;
        Against(origin.Port, up =>
        {
            Thread[] threads = [.. Enumerable.Range(0, 12).Select(t => new Thread(() =>
            {
                var random = new Random(t);
                try
                {
                    for (int i = 0; i < 60 && !Volatile.Read(ref over); i++)
                    {
                        Exchange(up, $"{t}.{i}", random);
                    }
                }
                catch (Exception e)
                {
                    failures.Enqueue(e);
                }
            }) { IsBackground = true })];
            foreach (Thread thread in threads)
            {
                thread.Start();
            }

            AwaitAll(threads, ref over, "the exchanges took too long");
            Assert.Empty(failures);
            Assert.Empty(session.Violations);
            Assert.All(endings.Keys, e => Assert.Contains(e, new[] { 0, Enotconn, Econnreset, Epipe, Ecanceled }));
            Assert.True(entered > 300, $"{entered} exchanges ran through: {string.Join(", ", endings.OrderBy(p => p.Key))}");
        }, o => o with { ResponseTimeoutMs = 20_000, KeepaliveMs = 200, TryDurationMs = 20_000 });

        void Exchange(nint up, string name, Random random)
        {
            Mode Way() => random.Next(4) switch { 0 => Mode.Copied, 1 => Mode.Borrowed, 2 => Mode.Streamed, _ => Mode.Upload };
            StreamCall Send(string? authorization, ulong connection)
            {
                StreamCall call = engine.Message(up, new PinMessage(authorization, connection, Way()) { Body = Pattern(random.Next(3, 9000)), Target = "/private" });
                if (random.Next(20) == 0)
                {
                    call.Cancel();
                }

                call.WaitHead();
                if (call.Stream != 0)
                {
                    int end = call.ReadToEnd(4096);
                    endings.AddOrUpdate(end == 1 ? 0 : end, 1, (_, n) => n + 1);
                }

                endings.AddOrUpdate(call.HeadError, 1, (_, n) => n + 1);
                return call;
            }

            for (int attempt = 0; attempt < 6; attempt++)
            {
                StreamCall stranger = engine.Message(up, new PinMessage { Flags = 0, Target = "/open" });
                StreamCall refused = Send(null, 0);
                if (refused.Connection != 0 && random.Next(8) == 0)
                {
                    Assert.Equal(0, random.Next(2) == 0 ? engine.Unpin(refused.Connection) : engine.UnpinClose(refused.Connection));
                    continue;
                }

                if (random.Next(12) == 0)
                {
                    continue;                                                       // forgotten: its wait ends it
                }

                StreamCall challenged = Send($"NTLM one-{name}", refused.Connection);
                if (challenged.Status != 401 || challenged.Connection == 0 || random.Next(12) == 0)
                {
                    continue;
                }

                StreamCall last = Send($"NTLM two-{name}", challenged.Connection);
                stranger.WaitHead();
                if (last.Status == 200)
                {
                    Assert.Equal($"in {name}", last.Text);
                    Interlocked.Increment(ref entered);
                    if (last.Connection != 0 && random.Next(12) != 0)               // (else nobody judges it: its wait ends it)
                    {
                        bool believed = random.Next(3) != 0;
                        session.Judge(name, believed);
                        Assert.Equal(0, believed ? engine.Unpin(last.Connection) : engine.UnpinClose(last.Connection));
                    }

                    return;
                }
            }
        }
    }
}
