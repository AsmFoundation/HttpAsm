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
    /// <param name="blocking">The blocking client, whose streams begin with 4 MiB, else the upstream client, with 1 MiB.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LetsAFarOriginSendAhead(bool blocking)
    {
        Platform.RequireLinuxX64();
        uint first = blocking ? 4u << 20 : 1u << 20;
        byte[] body = HttpsServerTests.Pattern((int)(3 * first));
        ulong stream = 0;
        using var origin = new RawH3Origin((peer, request) =>
        {
            stream = request.Stream;
            peer.Answer(request.Stream, body);
        }, settings: RawH3Origin.NoSettings, flight: 8192) { DelayMs = 200 };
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
                Judge();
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
                Judge();
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }

        origin.AssertNoFailure();

        void Judge()
        {
            ulong limit = 0;
            origin.Do(peer => limit = QuicLoss.SendLimit(peer.Connection.Connection, stream));
            Assert.True(limit > (ulong)body.Length + first, $"the origin may send up to {limit}: the {body.Length} octets of the answer and a window of {first} at most");
        }
    }
}
