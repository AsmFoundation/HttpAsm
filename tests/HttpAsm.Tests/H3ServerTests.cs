using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 7c) The server's HTTP/3 engine (src/HttpAsm/h3.asm) end to end: a server whose QUIC configuration offers
/// "h3", and clients of the library's own QUIC connection speaking HTTP/3 over real UDP sockets (<see cref="H3Client"/>):
/// requests reach the handler as version 30 through HTTP/2's request rules, answers come back as HEADERS and DATA with
/// the FIN, and every connection and stream rule of RFC 9114 and RFC 9204 the engine keeps - its SETTINGS and streams,
/// the order of frames, the peer's critical streams, its refusals and resets - is held to its section. Every test runs
/// on both backends (tests/run-linux.sh: epoll, then io_uring).
/// </summary>
public sealed partial class H3ServerTests
{
    /// <summary>A server configuration offering "h3" (and hq-interop after it).</summary>
    /// <param name="configure">Changes the server's QUIC configuration before its init (null: none) - its segments,
    /// its transport parameters.</param>
    /// <returns>The configuration.</returns>
    private static QuicServerConfig H3Config(QuicConfigSetter? configure = null) => new(protocols: ["h3", "hq-interop"], configure: configure);

    /// <summary>A GET is answered: the handler sees HTTP/3's request (version 30, the method, :path as the target,
    /// :authority, :scheme, the regular fields; no body or trailers), and the client a HEADERS frame - :status, date,
    /// content-length, the handler's fields lower-cased - then the body in one DATA frame, and the FIN.</summary>
    [Fact]
    [Requirement("RFC9114-4.1-13#3")]
    [Requirement("RFC9114-4.2-2#1")]
    public void AnswersAGetWithItsHeadAndBody()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        Exchange? seen = null;
        using var server = new TestServer(x =>
        {
            seen = x;
            x.Respond(200, "hello " + x.Target, ("X-Answer", "yes"));
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        H3Answer answer = client.Exchange(H3Client.Request("GET", "/x?y=1", ("accept", "*/*")));
        Assert.Null(answer.Reset);
        Assert.True(answer.Fin);
        Assert.Equal(0, answer.ReaderError);
        Assert.Equal(200, answer.Code);
        Assert.Equal("hello /x?y=1", answer.Text);
        Assert.Equal("yes", answer.Field("x-answer"));
        Assert.Equal("12", answer.Field("content-length"));
        Assert.Equal(29, answer.Field("date")!.Length);
        Assert.Equal([H3.Headers, H3.Data], answer.Frames);
        Assert.NotNull(seen);
        Assert.Equal(30, seen!.Version);
        Assert.Equal("GET", seen.Method);
        Assert.Equal("/x?y=1", seen.Target);
        Assert.Equal("localhost", seen.Authority);
        Assert.Equal("https", seen.Scheme);
        Assert.Equal("*/*", seen.Field("accept"));
        Assert.Empty(seen.Body);
        Assert.Empty(seen.Trailers);
    }

    /// <summary>The server's control stream opens first with SETTINGS (RFC 9114 6.2.1): its QPACK table of 4,096 octets
    /// and no blocked stream (RFC 9204 5), the field section's limit (the server's max_head) and one reserved setting
    /// (0x1f * N + 0x21) the reader skips; its QPACK decoder stream opens too (type 0x03), and no encoder stream (the
    /// static table alone): one decoder stream at most, no encoder stream (RFC9204-4.2-3#1). The server sends them
    /// before any request comes (RFC9114-7.2.4.2-3#1).</summary>
    [Fact]
    [Requirement("RFC9114-3.2-4")]
    [Requirement("RFC9114-6.2.1-2#1")]
    [Requirement("RFC9114-7.2.4.1-3#1")]
    [Requirement("RFC9114-7.2.4.2-3#1")]
    [Requirement("RFC9114-6.2-6")]
    [Requirement("RFC9204-4.2-5")]
    [Requirement("RFC9204-4.2-3#1")]
    public void SendsItsSettingsAndDecoderStreamAtOnce()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        client.AwaitSettings();
        Dictionary<ulong, ulong> settings = client.ServerSettings();
        Assert.Equal(4096UL, settings[H3.QpackMaxTableCapacity]);
        Assert.Equal(0UL, settings[H3.QpackBlockedStreams]);
        Assert.Equal(65536UL, settings[H3.MaxFieldSectionSize]);
        Dictionary<ulong, byte[]> streams = client.ServerStreams();
        Assert.Equal(2, streams.Count);                                // control and decoder: no encoder stream
        byte[] control = streams.Values.Single(o => o[0] == H3.ControlStream);
        Assert.Equal(new byte[] { (byte)H3.DecoderStream }, streams.Values.Single(o => o[0] != H3.ControlStream));
        // The SETTINGS frame read by hand: four settings, the last a reserved one.
        List<(ulong Id, ulong Value)> pairs = ReadSettings(control);
        Assert.Equal(4, pairs.Count);
        Assert.Equal(0UL, (pairs[3].Id - 0x21) % 0x1f);
    }

    /// <summary>A POST's body in several DATA frames and its trailers reach the handler whole (content-length kept); a
    /// HEAD's answer keeps content-length and carries no DATA; 204 carries neither.</summary>
    [Fact]
    [Requirement("RFC9114-4.1-14#1")]
    public void TakesABodyAndTrailersAndAnswersHeadAndNoContent()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        Exchange? seen = null;
        using var server = new TestServer(x =>
        {
            seen = x;
            x.Respond(x.Target == "/none" ? 204 : 200, "answer body");
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong stream = client.NewStream();
        byte[] octets = H3Wire.Join(
            client.Headers(stream, H3Client.Request("POST", "/up", ("content-length", "11"))),
            H3Wire.Frame(H3.Data, "hello "u8),
            H3Wire.Frame(H3.Data, "world"u8),
            client.Headers(stream, [new("x-sum", "42")]));
        client.Write(stream, octets, fin: true);
        H3Answer posted = client.Await(stream);
        Assert.Equal(200, posted.Code);
        Assert.Equal("hello world", Encoding.ASCII.GetString(seen!.Body));
        Assert.Equal("42", seen.Trailers.Single(t => t.Name == "x-sum").Value);
        H3Answer head = client.Exchange(H3Client.Request("HEAD", "/"));
        Assert.Equal(200, head.Code);
        Assert.Equal("11", head.Field("content-length"));
        Assert.Equal([H3.Headers], head.Frames);
        Assert.True(head.Fin);
        H3Answer none = client.Exchange(H3Client.Request("GET", "/none"));
        Assert.Equal(204, none.Code);
        Assert.Null(none.Field("content-length"));
        Assert.Equal([H3.Headers], none.Frames);
    }

    /// <summary>An answer from another thread (after the handler deferred) is written by the worker; a refusal resets
    /// the server's side with H3_REQUEST_REJECTED (RFC9114-4.1.1-3), inside the handler and after a deferral alike.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-4.1.1-3")]
    public async Task AnswersFromAnotherThreadAndRefusesWithRequestRejected()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var later = new System.Collections.Concurrent.BlockingCollection<Exchange>();
        using var server = new TestServer(x =>
        {
            switch (x.Target)
            {
                case "/refuse":
                    Assert.Equal(0, x.Refuse(503));
                    break;
                default:
                    Assert.Equal(0, x.Defer());
                    later.Add(x);
                    break;
            }
        }, workers: 1, edit: quic.Options());
        Task answering = Task.Run(() =>
        {
            foreach (Exchange x in later.GetConsumingEnumerable())
            {
                if (x.Target == "/refuse-later")
                {
                    Assert.Equal(0, x.Refuse(503));
                }
                else
                {
                    Assert.Equal(0, x.Respond(201, "later", ("x-thread", "other")));
                }
            }
        }, TestContext.Current.CancellationToken);
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect());
            H3Answer deferred = client.Exchange(H3Client.Request("GET", "/later"));
            Assert.Equal(201, deferred.Code);
            Assert.Equal("later", deferred.Text);
            Assert.Equal("other", deferred.Field("x-thread"));
            H3Answer refused = client.Exchange(H3Client.Request("GET", "/refuse"));
            Assert.Equal((ulong)H3Codes.RequestRejected, refused.Reset);
            H3Answer refusedLater = client.Exchange(H3Client.Request("GET", "/refuse-later"));
            Assert.Equal((ulong)H3Codes.RequestRejected, refusedLater.Reset);
        }

        later.CompleteAdding();
        await answering;
    }

    /// <summary>Reads a control stream's SETTINGS frame by hand: the stream's type, the frame's head, then each
    /// identifier and value (RFC 9114 7.2.4) - the reserved ones the library's reader skips included.</summary>
    /// <param name="control">The control stream's octets.</param>
    /// <returns>The settings, in order.</returns>
    private static List<(ulong Id, ulong Value)> ReadSettings(byte[] control)
    {
        int at = 0;
        Assert.Equal(H3.ControlStream, Varint(control, ref at));
        Assert.Equal(H3.Settings, Varint(control, ref at));
        ulong length = Varint(control, ref at);
        int end = at + (int)length;
        List<(ulong, ulong)> pairs = [];
        while (at < end)
        {
            pairs.Add((Varint(control, ref at), Varint(control, ref at)));
        }

        Assert.Equal(end, at);
        return pairs;
    }

    /// <summary>One variable-length integer (RFC 9000 16).</summary>
    /// <param name="octets">The octets.</param>
    /// <param name="at">Where it starts; moved past it.</param>
    /// <returns>Its value.</returns>
    private static ulong Varint(byte[] octets, ref int at)
    {
        int length = 1 << (octets[at] >> 6);
        ulong value = (ulong)(octets[at] & 0x3f);
        for (int i = 1; i < length; i++)
        {
            value = (value << 8) | octets[at + i];
        }

        at += length;
        return value;
    }
}

/// <summary>(M4 step 7c) HTTP/3's and QPACK's error codes (RFC 9114 8.1, RFC 9204 6) as the server's tests read them off
/// a CONNECTION_CLOSE, a RESET_STREAM or a STOP_SENDING.</summary>
internal static class H3Codes
{
    /// <summary>The codes.</summary>
    public const int NoError = 0x100, GeneralProtocolError = 0x101, InternalError = 0x102, StreamCreationError = 0x103,
        ClosedCriticalStream = 0x104, FrameUnexpected = 0x105, FrameError = 0x106, ExcessiveLoad = 0x107, IdError = 0x108,
        SettingsError = 0x109, MissingSettings = 0x10a, RequestRejected = 0x10b, RequestCancelled = 0x10c,
        RequestIncomplete = 0x10d, MessageError = 0x10e, QpackDecompressionFailed = 0x200, QpackEncoderStreamError = 0x201,
        QpackDecoderStreamError = 0x202;
}
