using System.Net;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) How many connections a program's requests take over HTTP/1.1, the same for .NET's handler and for both engines of ours: one after the other, a redirect's hops among them,
/// they keep to one, however many workers the engine has; and as many at once as there are idle connections open none. <see cref="UpstreamIdleTests"/> has the rule under it.
/// </summary>
public sealed class HttpClientConnectionsTests
{
    /// <summary>Who sends the requests (public: a theory's parameter).</summary>
    public enum Sender
    {
        /// <summary>.NET's own handler.</summary>
        DotNet,

        /// <summary>The blocking engine.</summary>
        Blocking,

        /// <summary>The workers engine, with one worker.</summary>
        OneWorker,

        /// <summary>... with four.</summary>
        FourWorkers,

        /// <summary>... with twenty: more than the counts one look takes in.</summary>
        TwentyWorkers,

        /// <summary>... as many as a program gets that says nothing of it.</summary>
        Workers,
    }

    /// <summary>A client on a handler with a program's defaults.</summary>
    /// <param name="sender">Which.</param>
    /// <returns>It.</returns>
    private static HttpClient Client(Sender sender) => new(sender switch
    {
        Sender.DotNet => new SocketsHttpHandler { UseProxy = false },
        Sender.Blocking => new HttpAsmHandler(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Blocking }),
        _ => new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = sender switch { Sender.OneWorker => 1, Sender.FourWorkers => 4, Sender.TwentyWorkers => 20, _ => 0 },
        }),
    });

    /// <summary>
    /// One request after the other, as programs ask: answers read whole and as a stream, contents with a length and without one, seven hops of a redirect. Each of them goes over the
    /// first one's connection.
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(Sender.DotNet)]
    [InlineData(Sender.Blocking)]
    [InlineData(Sender.OneWorker)]
    [InlineData(Sender.FourWorkers)]
    [InlineData(Sender.TwentyWorkers)]
    [InlineData(Sender.Workers)]
    public async Task KeepsToOneForOneAtATime(Sender sender)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        byte[] large = UpstreamPinTests.Pattern(300_000);
        using var origin = new ScriptedUpstream(r => r.Target switch
        {
            "/large" => new UpstreamReply([.. "HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n"u8, .. large]),
            "/content" => UpstreamReply.Ok($"{r.Body.Length}"),
            "/hop/0" => UpstreamReply.Ok("there"),
            _ when r.Target.StartsWith("/hop/", StringComparison.Ordinal) =>
                UpstreamReply.Raw($"HTTP/1.1 302 Found\r\nLocation: /hop/{int.Parse(r.Target[5..], System.Globalization.CultureInfo.InvariantCulture) - 1}\r\nContent-Length: 4\r\n\r\nthis"),
            _ => UpstreamReply.Ok("ok"),
        });
        using HttpClient client = Client(sender);
        client.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}");
        for (int i = 0; i < 6; i++)
        {
            Assert.Equal("ok", await client.GetStringAsync("/", token));
            Assert.Equal("there", await client.GetStringAsync("/hop/7", token));
            using (HttpResponseMessage response = await client.GetAsync("/large", HttpCompletionOption.ResponseHeadersRead, token))
            {
                await using Stream body = await response.Content.ReadAsStreamAsync(token);
                using var read = new MemoryStream();
                await body.CopyToAsync(read, token);
                Assert.Equal(large, read.ToArray());
            }

            using (HttpResponseMessage response = await client.PostAsync("/content", new ByteArrayContent(large, 0, 20_000), token))
            {
                Assert.Equal("20000", await response.Content.ReadAsStringAsync(token));
            }

            using var chunked = new HttpRequestMessage(HttpMethod.Put, "/content") { Content = new StreamContent(new MemoryStream(large, 0, 100_000)) };
            chunked.Headers.TransferEncodingChunked = true;
            using (HttpResponseMessage response = await client.SendAsync(chunked, token))
            {
                Assert.Equal("100000", await response.Content.ReadAsStringAsync(token));
            }

            Assert.True(origin.Connections == 1, $"{origin.Connections} connections after {origin.Requests.Count} requests");
        }
    }

    /// <summary>
    /// Bursts, each request on its way until its whole burst came: as many connections as the largest had requests, and not one more for a later burst, or for what comes one after
    /// the other between them.
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(Sender.DotNet)]
    [InlineData(Sender.OneWorker)]
    [InlineData(Sender.FourWorkers)]
    [InlineData(Sender.TwentyWorkers)]
    [InlineData(Sender.Workers)]
    public async Task KeepsAsManyAsItsLargestBurst(Sender sender)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        CountdownEvent there = new(1);
        using var origin = new ScriptedUpstream(r =>
        {
            if (r.Target == "/burst")
            {
                CountdownEvent all = Volatile.Read(ref there);
                all.Signal();
                all.Wait(20_000);
            }

            return UpstreamReply.Ok("ok");
        });
        using HttpClient client = Client(sender);
        client.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}");
        int most = 0;
        foreach (int count in new[] { 5, 30, 30, 7, 30 })
        {
            Volatile.Write(ref there, new CountdownEvent(count));
            string[] answers = await Task.WhenAll(Enumerable.Range(0, count).Select(_ => client.GetStringAsync("/burst", token)));
            Assert.All(answers, answer => Assert.Equal("ok", answer));
            for (int i = 0; i < 5; i++)
            {
                Assert.Equal("ok", await client.GetStringAsync("/", token));
            }

            most = Math.Max(most, count);
            Assert.True(origin.Connections == most, $"{origin.Connections} connections, and no more than {most} requests at once");
        }
    }
}
