using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4b) What the upstream client over HTTP/3 gives back, measured as the C library's heap in use (glibc's
/// mallinfo2: <see cref="Native.HeapInUse"/>). In the serial collection, as that measure is the whole process's: beside
/// the parallel tests, whose frees offset what a round of requests kept, the test passed over a client that kept every
/// request's block (mutation testing's A2).
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class UpstreamH3MemoryTests
{
    /// <summary>The answer's body as text, however it came: whole with its head, or read to its end.</summary>
    /// <param name="call">The call.</param>
    /// <returns>The body.</returns>
    private static string? Answer(StreamCall call)
    {
        call.WaitHead();
        Assert.Equal(0, call.HeadError);
        if (call.Stream == 0)
        {
            return call.WholeBody;
        }

        Assert.Equal(1, call.ReadToEnd(65_536));
        return Encoding.ASCII.GetString(call.Body);
    }

    /// <summary>
    /// Requests that are done keep nothing: rounds of 100 GETs, 100 uploads - of small pieces enough for three blocks of
    /// copies, and a lent one - and 100 bodies the server refuses to read (413 and a STOP_SENDING) on one connection to the
    /// library's own server leave the heap as it was. A block a request leaves behind is a hundred of them in every round, so
    /// the smallest growth of five rounds is judged: the runtime's own allocations come in some of them. Every stream's block
    /// goes back to the connection's pool with its request's last acknowledgment, every block of copies and every kept rest is
    /// freed.
    /// </summary>
    [Fact]
    public void KeepsNothingOfRequestsDone()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 1,
            edit: (ref ServerOptions o) =>
            {
                quic.Options()(ref o);
                o.MaxBody = 60_000;
            });
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(server.Port);
        try
        {
            using var streams = new StreamEngine(1);
            byte[] body = UpstreamH2Tests.Pattern(45_000), refused = UpstreamH2Tests.Pattern(200_000);
            void Round(int count)
            {
                for (int i = 0; i < count; i++)
                {
                    StreamCall get = streams.Post(upstream, "/get", pull: true);
                    Assert.Equal(("ok", 200), (Answer(get), get.Status));
                    streams.Retire(get);                                            // (the test's own native memory of it)
                    StreamCall call = streams.PostUpload(upstream, "/up", null);
                    for (int k = 0; k < 5; k++)
                    {
                        Assert.Equal(0, call.Send(body.AsSpan(k * 7_000, 7_000)));
                    }

                    Assert.Equal(0, call.Send(body.AsSpan(35_000), last: true));
                    Assert.Equal("ok", Answer(call));
                    call.WaitSent(6);
                    streams.Retire(call);
                    StreamCall large = streams.Post(upstream, "/large", pull: true, body: refused, lent: true);
                    _ = Answer(large);
                    Assert.Equal(413, large.Status);
                    streams.Retire(large);
                }
            }

            Round(100);
            long smallest = long.MaxValue;
            for (int i = 0; i < 5; i++)
            {
                ulong before = Native.HeapInUse();
                Round(100);
                smallest = Math.Min(smallest, (long)Native.HeapInUse() - (long)before);
            }

            Assert.True(smallest < 32_768, $"the heap grew by {smallest} octets at least in each round of 300 requests");
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
