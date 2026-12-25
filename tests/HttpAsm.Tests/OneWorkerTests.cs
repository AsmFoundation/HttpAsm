using System.Net;
using HttpAsm.Net.Http;
using static HttpAsm.Tests.UpstreamH2Tests;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3c step 3: C3's plan, "the two connection models behind an internal switch for the measurement") An
/// upstream made with HTTPASM_UPSTREAM_ONE_WORKER sends every post to one worker of the posting server - a turn it takes
/// at its creation from a process-wide counter, modulo the server's worker count -, so an HTTP/2 member sees one
/// connection where, without the flag, each worker that posts keeps its own; HttpAsmHandler sets it on the upstreams
/// that may speak HTTP/2 - by default since C3e's measurement, its public Http2ConnectionPerWorker (the owner's pick of
/// 2026-12-19) the other model. Proven on
/// servers of four workers against a raw HTTP/2 origin that counts its connections, for each kind of post (whole,
/// streamed, upload) and for the handler beside SocketsHttpHandler; the worker that ran each done() read by its
/// managed thread.
/// </summary>
/// <remarks>Every test that makes a ONE_WORKER upstream is in this class's collection (<see cref="OneWorkerCollection"/>),
/// so none runs beside another (xUnit runs a collection's tests in turn): the turns the spread test reads are
/// consecutive, the counter being the process's. (C3e) HttpAsmHandler sets the flag on every HTTP/2 upstream by
/// default since C3e's measurement, so HttpClientHttp2Tests - the one other class whose handler speaks HTTP/2 - is in
/// the collection too.</remarks>
[Trait("Heap", "checked")]
[Collection(nameof(OneWorkerCollection))]
public sealed class OneWorkerTests
{
    /// <summary>A raw HTTP/2 origin that answers every request "ok" on each connection until the client closes it.</summary>
    /// <returns>The origin (dispose it).</returns>
    private static RawH2Origin AnsweringOrigin() =>
        new((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, "ok"u8.ToArray());
            }
        });

    /// <summary>Create takes HTTPASM_UPSTREAM_ONE_WORKER alone and beside the other flags (its refusal of an unknown
    /// flag is UpstreamTests', where no create succeeds with this one).</summary>
    [Fact]
    public void CreateTakesTheFlag()
    {
        Platform.RequireLinuxX64();
        foreach (uint flags in new[] { UpstreamAbi.OneWorker, UpstreamAbi.FailFast | UpstreamAbi.MultipleHttp2Connections | UpstreamAbi.PingAlways | UpstreamAbi.OneWorker })
        {
            nint upstream = Upstream(9, o => o with { Flags = flags });
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Forty whole posts at once to a server of four workers: under ONE_WORKER the origin sees one connection and every
    /// done() runs on one thread - every post on the upstream's worker -; without it, four connections and four
    /// threads, the posts taken by the workers in turn.
    /// </summary>
    /// <param name="oneWorker">HTTPASM_UPSTREAM_ONE_WORKER set.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PostsEveryRequestOfTheUpstreamToOneWorker(bool oneWorker)
    {
        Platform.RequireLinuxX64();
        using var origin = AnsweringOrigin();
        using var engine = new H2Engine(workers: 4);
        nint upstream = Upstream(origin.Port, o => o with { Flags = UpstreamAbi.FailFast | (oneWorker ? UpstreamAbi.OneWorker : 0) });
        try
        {
            H2Call[] calls = [.. Enumerable.Range(0, 40).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal((0, 200, "ok"), (call.Error, call.Status, call.BodyText));
            }

            int expected = oneWorker ? 1 : 4;
            Assert.Equal(expected, origin.Connections);
            Assert.Equal(expected, calls.Select(c => c.Thread).Distinct().Count());
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The other two posts keep the upstream's worker too: eight streamed posts (httpasm_upstream_post_streamed, pulled)
    /// and eight uploads (httpasm_upstream_post_upload) posted at once to a server of four workers, all answered, reach
    /// the origin over one connection.
    /// </summary>
    [Fact]
    public void SendsStreamedPostsAndUploadsToTheUpstreamsWorker()
    {
        Platform.RequireLinuxX64();
        using var origin = AnsweringOrigin();
        using var streams = new StreamEngine(workers: 4);
        nint upstream = Upstream(origin.Port, o => o with { Flags = UpstreamAbi.FailFast | UpstreamAbi.OneWorker });
        try
        {
            StreamCall[] pulled = [.. Enumerable.Range(0, 8).Select(i => streams.Post(upstream, $"/streamed/{i}", pull: true))];
            StreamCall[] uploads = [.. Enumerable.Range(0, 8).Select(i => streams.PostUpload(upstream, $"/upload/{i}", 3))];
            foreach (StreamCall upload in uploads)
            {
                Assert.Equal(0, upload.Send("abc"u8, last: true));
            }

            foreach (StreamCall call in pulled.Concat(uploads))
            {
                // (C3e) An answer whose body came in the read that brought its head goes to head() whole
                // (uh2_whole_ahead) - as an HTTP/1.1 one does -, else it streams: either way "ok", on the one worker.
                call.WaitHead();
                if (call.Stream == 0)
                {
                    Assert.Equal("ok", call.WholeBody);
                }
                else
                {
                    Assert.Equal(1, call.ReadToEnd(1024));
                    Assert.Equal("ok"u8.ToArray(), call.Body);
                }
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Upstreams made one after another take consecutive turns, so four ONE_WORKER upstreams on a server of four workers
    /// land on four workers: each upstream's three posts run on one thread, the four upstreams on four threads, and the
    /// origin sees one connection per upstream.
    /// </summary>
    [Fact]
    public void SpreadsUpstreamsMadeInTurnOverTheWorkers()
    {
        Platform.RequireLinuxX64();
        using var origin = AnsweringOrigin();
        using var engine = new H2Engine(workers: 4);
        nint[] upstreams = [.. Enumerable.Range(0, 4).Select(_ => Upstream(origin.Port, o => o with { Flags = UpstreamAbi.FailFast | UpstreamAbi.OneWorker }))];
        try
        {
            H2Call[][] calls = [.. upstreams.Select(u => Enumerable.Range(0, 3).Select(i => engine.Send(u, "GET", $"/{i}")).ToArray())];
            foreach (H2Call call in calls.SelectMany(c => c))
            {
                call.Wait();
                Assert.Equal((0, 200), (call.Error, call.Status));
            }

            int[] threads = [.. calls.Select(c => Assert.Single(c.Select(x => x.Thread).Distinct()))];
            Assert.Equal(4, threads.Distinct().Count());
            Assert.Equal(4, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            foreach (nint upstream in upstreams)
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }

    /// <summary>
    /// (C3e) HttpAsmHandler's default: thirty-two HTTP/2 requests at once through a handler of four workers reach the
    /// origin over one connection - as SocketsHttpHandler sends them, and as RFC 9113 9.1 asks of a client (one connection
    /// to a host and port; for one configuration, no more) -, where the option Http2ConnectionPerWorker spreads them
    /// over the workers, a connection each.
    /// </summary>
    /// <param name="oneWorker">One connection per origin, the default (else Http2ConnectionPerWorker's model).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9113-9.1-2")]
    [Requirement("RFC9113-9.1-4#2")]
    public async Task KeepsOneConnectionPerOriginByDefault(bool oneWorker)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var ours = AnsweringOrigin();
        using var theirs = AnsweringOrigin();
        using var client = new HttpClient(new HttpAsmHandler(oneWorker
            ? new HttpAsmClientOptions { Workers = 4 }
            : new HttpAsmClientOptions { Workers = 4, Http2ConnectionPerWorker = true }))
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        using var dotnet = new HttpClient(new SocketsHttpHandler()) { Timeout = TimeSpan.FromSeconds(30) };
        foreach ((HttpClient c, int port) in new[] { (client, ours.Port), (dotnet, theirs.Port) })
        {
            string[] answers = await Task.WhenAll(Enumerable.Range(0, 32).Select(async i =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{port}/{i}")
                {
                    Version = HttpVersion.Version20,
                    VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                };
                using HttpResponseMessage response = await c.SendAsync(request, ct);
                return await response.Content.ReadAsStringAsync(ct);
            }));
            Assert.All(answers, a => Assert.Equal("ok", a));
        }

        Assert.Equal(oneWorker ? 1 : 4, ours.Connections);
        Assert.Equal(1, theirs.Connections);
        ours.AssertNoFailures();
        theirs.AssertNoFailures();
    }
}

/// <summary>
/// (C3e) The test classes that make HTTPASM_UPSTREAM_ONE_WORKER upstreams - OneWorkerTests, HttpClientHttp2Tests, whose
/// handler sets the flag on every HTTP/2 upstream by default, (C5) HttpClientConnectionsTests, whose low limits set it, and (C4d) UpstreamRaceWorkersTests and HttpClientHttp3Tests: run in turn, never beside
/// each other, so the turns OneWorkerTests' spread test reads are its own (the counter is the process's).
/// </summary>
[CollectionDefinition(nameof(OneWorkerCollection))]
public sealed class OneWorkerCollection;
