using System.Net;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) What <see cref="HttpAsmHandler"/> gives back, measured as the C library's heap in use (glibc's mallinfo2: <see cref="Native.HeapInUse"/>). In the
/// serial collection, for that measure is the whole process's (<see cref="UpstreamH3MemoryTests"/> says what became of a test beside others).
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientMemoryTests
{
    /// <summary>
    /// Answers whose body nobody read leave nothing behind, though all of it had come: their streams wait in the library for a reader, on no connection, until the response's
    /// disposal gives them up - drained, or with <see cref="HttpAsmClientOptions.MaxResponseDrainSize"/> 0 cancelled. That cancel had found nothing to end, and kept 60,000 octets
    /// of every such answer for good, and the request's own objects with them.
    /// </summary>
    /// <param name="drain">The handler's MaxResponseDrainSize.</param>
    /// <param name="version">The requests' version, exactly: over HTTP/1.1 the connection is closed instead.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0, "2.0")]
    [InlineData(1 << 20, "2.0")]
    [InlineData(0, "1.1")]
    public async Task KeepsNothingOfBodiesGivenUp(int drain, string version)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] body = UpstreamH2Tests.Pattern(60_000);
        using var server = new TestServer(x => x.Respond(200, x.Target == "/body" ? body : "ok"u8.ToArray()), workers: 1);
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, MaxResponseDrainSize = drain }))
        {
            BaseAddress = new Uri($"http://127.0.0.1:{server.Port}"),
            DefaultRequestVersion = Version.Parse(version),
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        async Task Round(int count)
        {
            for (int i = 0; i < count; i++)
            {
                using (HttpResponseMessage given = await client.GetAsync("/body", HttpCompletionOption.ResponseHeadersRead, ct))
                {
                    Assert.Equal(HttpStatusCode.OK, given.StatusCode);
                    Assert.Equal("ok", await client.GetStringAsync("/after", ct));          // (over HTTP/2 the body's end came before this answer, on the same connection)
                }

                Assert.Equal("ok", await client.GetStringAsync("/after", ct));              // (posted after the disposal's cancel or drain, taken after it)
            }
        }

        await Round(50);
        long smallest = long.MaxValue;
        for (int i = 0; i < 5; i++)
        {
            ulong before = Native.HeapInUse();
            await Round(50);
            smallest = Math.Min(smallest, (long)Native.HeapInUse() - (long)before);
        }

        Assert.True(smallest < 100_000, $"the heap grew by {smallest} octets at least in each round of 50 bodies given up");
    }
}
