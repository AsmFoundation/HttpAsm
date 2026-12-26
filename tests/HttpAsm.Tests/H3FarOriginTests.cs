namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) The library's two HTTP/3 clients against an origin that is far: every datagram of it comes tens of milliseconds late. Their windows
/// follow their readers there (<see cref="QuicWindowTests"/> has the rule): each client is configured to let a stream's grow, and says so by the credit it gives,
/// which the origin's own connection knows.
/// </summary>
public sealed unsafe class H3FarOriginTests
{
    /// <summary>An answer that takes several of a stream's first windows, over a path of 200 ms - half a window then comes in less than two round trips from a slow origin too -: at
    /// its end the origin may send further than any window that stays as it began could have let it, the whole answer and that window at most.</summary>
    /// <remarks>A window grows by that rule alone, and 2 MiB in 400 ms are too much for a machine that is old or busy (four processors of the lab's Xeon E5-2690 v2, 2026-12-26). The origin is farther away then, 400 ms and at last 800: more time for the
    /// same octets. A client that lets no window grow fails at every distance.</remarks>
    /// <param name="blocking">The blocking client, whose streams begin with 4 MiB, else the upstream client, with 1 MiB.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LetsAFarOriginSendAhead(bool blocking)
    {
        Platform.RequireLinuxX64();
        uint first = blocking ? 4u << 20 : 1u << 20;
        byte[] body = HttpsServerTests.Pattern((int)(3 * first));
        string heard = "";
        foreach (int delay in (int[])[200, 400, 800])
        {
            ulong limit = LimitBehind(blocking, body, delay);
            if (limit > (ulong)body.Length + first)
            {
                return;
            }

            heard += $", up to {limit} from {delay} ms away";
        }

        Assert.Fail($"the origin may send no further than the {body.Length} octets of the answer and a window of {first} let it{heard}");
    }

    /// <summary>One such answer.</summary>
    /// <param name="blocking">The blocking client, else the upstream client.</param>
    /// <param name="body">What the origin answers.</param>
    /// <param name="delay">How late each datagram of the origin's comes, in ms.</param>
    /// <returns>Up to where the origin may send on the answer's stream, once the client has it all.</returns>
    private static ulong LimitBehind(bool blocking, byte[] body, int delay)
    {
        ulong stream = 0, limit = 0;
        using var origin = new RawH3Origin((peer, request) =>
        {
            stream = request.Stream;
            peer.Answer(request.Stream, body);
        }, settings: RawH3Origin.NoSettings, flight: 8192) { DelayMs = delay };
        if (blocking)
        {
            using HttpsClientConfig config = H3ClientTests.ClientConfig();
            (AsmClient? client, int error) = AsmClient.ConnectQuic(origin.Port, config, timeoutMs: 30_000);
            Assert.True(client is not null, $"httpasm_client_connect_quic: {error}");
            using (client)
            {
                ClientResult answer = client.Send("GET", "/far");
                Assert.True(answer.Result == 0, $"{answer.Result}: {origin.Describe()}");
                Assert.True(body.AsSpan().SequenceEqual(answer.Body), "the body came differently");
                Look();
            }
        }
        else
        {
            using var config = new H3UpstreamConfig();
            nint upstream = config.Upstream(origin.Port, o => o with { ResponseTimeoutMs = 30_000 });
            try
            {
                using var streams = new StreamEngine(workers: 1);
                StreamCall call = streams.Post(upstream, "/far", pull: false);
                Assert.True(call.WaitEnd() == 1, origin.Describe());
                Assert.True(body.AsSpan().SequenceEqual(call.Body), "the body came differently");
                Look();
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }

        origin.AssertNoFailure();
        return limit;

        void Look() => origin.Do(peer => limit = QuicLoss.SendLimit(peer.Connection.Connection, stream));      // (while the connection is there)
    }
}
