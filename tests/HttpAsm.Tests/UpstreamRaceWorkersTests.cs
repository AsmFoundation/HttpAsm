using System.Diagnostics;
using System.Net.Security;
using System.Runtime.InteropServices;
using static HttpAsm.Tests.UpstreamRaceTests;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4d) Which of a server's workers carry a raced member's requests. An upstream kept on one worker
/// (HTTPASM_UPSTREAM_ONE_WORKER) is so for streams, one connection for all of them; where the member's server speaks HTTP/1.1, a
/// connection a request, every worker takes its part, until streams are spoken again. And what one worker finds out of HTTP/3 whose
/// rest is over, the others wait for. (A class of its own beside <see cref="UpstreamRaceTests"/>, whose pieces it uses.)
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe class UpstreamRaceWorkersTests
{
    /// <summary>The threads some requests were answered on: one a worker.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="version">The version every answer must have come over.</param>
    /// <param name="released">What the origin's answers to /held wait for: the requests are then on their way at once, as they have to be over HTTP/1.1 to go to several
    /// workers - one alone goes where a connection idles (C5). Null: forty, one after the other.</param>
    /// <returns>How many.</returns>
    private static int Workers(H2Engine engine, nint upstream, int version, ManualResetEventSlim? released = null)
    {
        released?.Reset();
        H2Call[] calls = released is null
            ? [.. Enumerable.Range(0, 40).Select(i => Get(engine, upstream, $"/{i}"))]
            : [.. Enumerable.Range(0, 8).Select(_ => engine.Send(upstream, "GET", "/held"))];
        released?.Set();
        Assert.All(calls, c =>
        {
            c.Wait();
            Assert.Equal((0, version), (c.Error, c.Version));
        });
        return calls.Select(c => c.Thread).Distinct().Count();
    }

    /// <summary>The least max_connections by which four workers share an upstream's requests: 64 for each (race.asm, HA_SPREAD_LEAST).</summary>
    private const uint ForAll = 4 * 64;

    /// <summary>
    /// An upstream kept on one worker: TCP's server speaks HTTP/2, and that worker carries every request; it speaks HTTP/1.1, and all
    /// four do from its first answer on. Without the flag they do in any case.
    /// </summary>
    /// <param name="protocol">What TCP speaks.</param>
    /// <param name="version">Its version.</param>
    /// <param name="one">HTTPASM_UPSTREAM_ONE_WORKER.</param>
    /// <param name="workers">The workers that carry requests.</param>
    [Theory]
    [InlineData("h2", 20, true, 1)]
    [InlineData("h2", 20, false, 4)]
    [InlineData("http/1.1", 11, true, 4)]
    [InlineData("http/1.1", 11, false, 4)]
    public void GoesToEveryWorkerWhereTcpSpeaksHttp11(string protocol, int version, bool one, int workers)
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using RawH2Origin tcp = Numbered(_ => protocol, released);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine(workers: 4);
            Assert.Equal(version, Get(engine, upstream).Version);
            Assert.Equal(workers, Workers(engine, upstream, version, version == 11 ? released : null));
        }, o => one ? o with { Flags = o.Flags | UpstreamAbi.OneWorker, MaxConnections = ForAll } : o);
    }

    /// <summary>
    /// (C5) ... but one request after the other keeps to the connection that the race left: the worker that has it told of it, though the posts that look for
    /// it went to that worker alone when it was dialled.
    /// </summary>
    /// <param name="one">HTTPASM_UPSTREAM_ONE_WORKER.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void KeepsToTheRacesConnectionForOneAtATime(bool one)
    {
        Platform.RequireLinuxX64();
        using RawH2Origin tcp = Tcp("http/1.1");
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine(workers: 4);
            H2Call[] calls = [.. Enumerable.Range(0, 10).Select(i => Get(engine, upstream, $"/{i}"))];
            Assert.All(calls, c => Assert.Equal((0, 11), (c.Error, c.Version)));
            Assert.Equal(1, tcp.Connections);
            Assert.Single(calls.Select(c => c.Thread).Distinct());
        }, o => one ? o with { Flags = o.Flags | UpstreamAbi.OneWorker, MaxConnections = ForAll } : o);
    }

    /// <summary>
    /// max_connections counts on the one worker, whole, while it carries everything, and it goes on doing so where a share of it would be below 64 connections for each of the four: 24 requests at once have the 8 or the 2 connections that were allowed, (C5) and not one a worker
    /// where there are fewer. From 64 each on all four carry them, each within its share. An upstream that was never kept on
    /// one worker allows each of them the whole: 24 connections, of the 32 its four workers may have.
    /// </summary>
    /// <param name="most">max_connections.</param>
    /// <param name="one">HTTPASM_UPSTREAM_ONE_WORKER.</param>
    /// <param name="open">The connections open at once.</param>
    /// <param name="workers">The workers that have them.</param>
    [Theory]
    [InlineData(1u, true, 1, 1)]
    [InlineData(2u, true, 2, 1)]
    [InlineData(8u, true, 8, 1)]
    [InlineData(ForAll - 1, true, 24, 1)]
    [InlineData(ForAll, true, 24, 4)]
    [InlineData(8u, false, 24, 4)]
    public void SharesTheLimitWhenItSpreads(uint most, bool one, int open, int workers)
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using RawH2Origin tcp = Numbered(_ => "http/1.1", released);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine(workers: 4);
            Assert.Equal(11, Get(engine, upstream).Version);
            H2Call[] calls = [.. Enumerable.Range(0, 24).Select(_ => engine.Send(upstream, "GET", "/held"))];
            Until(() => tcp.Connections >= open, "every connection it may have");
            Pause.AtLeast(150);
            Assert.Equal(open, tcp.Connections);
            released.Set();
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal((0, 11), (call.Error, call.Version));
            }

            Assert.Equal(workers, calls.Select(call => call.Thread).Distinct().Count());
        }, o => o with { Flags = o.Flags | (one ? UpstreamAbi.OneWorker : 0), MaxConnections = most });
    }

    /// <summary>(C5) A share is a share: spread over two workers, 2 * 65 connections allowed are 65 for each, and 160 requests at once have 130. (A dial has a minute here: one that is given up within its handshake is made anew, and the
    /// origin counts both. A busy machine does not end so many handshakes in the three seconds a dial has by itself.)</summary>
    [Fact]
    public void GivesEachWorkerItsShareAndNoMore()
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using var pki = new TlsTestPki();
        // (.NET's TLS, a thread for each connection that waits: the scripted origins' own looks for work every millisecond)
        using var tcp = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                if (head.StartsWith("GET /held ", StringComparison.Ordinal))
                {
                    released.Wait(90_000);
                }

                connection.Stream.Write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
            }
        }, alpn: [SslApplicationProtocol.Http11]);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine(workers: 2);
            Assert.Equal(11, Get(engine, upstream).Version);
            H2Call[] calls = [.. Enumerable.Range(0, 160).Select(_ => engine.Send(upstream, "GET", "/held"))];
            Assert.True(SpinWait.SpinUntil(() => tcp.Protocols.Count >= 130, 60_000), $"{tcp.Protocols.Count} connections after a minute, and not every one it may have");
            Pause.AtLeast(150);
            Assert.True(tcp.Connections == 130, $"{tcp.Connections} connections, {tcp.HandshakeFailures.Count} of them given up within the handshake");
            released.Set();
            Assert.All(calls, call =>
            {
                call.Wait();
                Assert.Equal((0, 11), (call.Error, call.Version));
            });
        }, o => o with { Flags = o.Flags | UpstreamAbi.OneWorker, MaxConnections = 2 * 65, ConnectTimeoutMs = 60_000, ResponseTimeoutMs = 120_000 });
    }

    /// <summary>
    /// What a member that is not raced speaks moves nothing: the caller chose it for one protocol, and the workers with it. Here such a
    /// member takes over from a raced one that is gone - on the one worker, though it speaks HTTP/1.1; on all four, which that one's
    /// HTTP/1.1 had spread the requests over, though it speaks HTTP/2.
    /// </summary>
    /// <param name="raced">What the raced member's TCP speaks.</param>
    /// <param name="other">What the other's TLS chooses.</param>
    /// <param name="version">Its version.</param>
    /// <param name="workers">The workers that carry requests, before and after.</param>
    [Theory]
    [InlineData("h2", "http/1.1", 11, 1)]
    [InlineData("http/1.1", "h2", 20, 4)]
    public void LeavesItsWorkersToRacedMembers(string raced, string other, int version, int workers)
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using RawH2Origin second = Numbered(_ => other, released);
        RawH2Origin? first = Numbered(_ => raced, released);
        var members = (UpstreamMember*)NativeMemory.AllocZeroed(2, (nuint)sizeof(UpstreamMember));
        try
        {
            members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(first.Port), Flags = UpstreamAbi.MemberRaced };
            members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(second.Port), Flags = UpstreamAbi.MemberTls };
            Race(second.Port, upstream =>
            {
                using var engine = new H2Engine(workers: 4);
                int before = raced == "h2" ? 20 : 11;
                Assert.Equal(before, Get(engine, upstream).Version);
                Assert.Equal(workers, Workers(engine, upstream, before, before == 11 ? released : null));
                first.Dispose();
                first = null;
                Assert.Equal(version, Get(engine, upstream).Version);       // refused: the first member rests
                Assert.Equal(workers, Workers(engine, upstream, version, version == 11 ? released : null));
            }, o => o with { Members = members, MemberCount = 2, Flags = UpstreamAbi.OneWorker, FailDurationMs = 60_000, MaxConnections = ForAll });
        }
        finally
        {
            first?.Dispose();
            NativeMemory.Free(members);
        }
    }

    /// <summary>
    /// Streams spoken again gather the requests on the one worker: HTTP/3 opened behind TCP's HTTP/1.1, or TLS chose h2 where it had chosen
    /// http/1.1 - for a request of its own, the member marked so.
    /// </summary>
    /// <param name="version">What it speaks then: 30 or 20.</param>
    [Theory]
    [InlineData(30)]
    [InlineData(20)]
    public void ComesBackToOneWorkerWithStreams(int version)
    {
        Platform.RequireLinuxX64();
        int streams = 0;
        using var released = new ManualResetEventSlim();
        (RawH2Origin tcp, IDisposable udp) = OnePort<RawH2Origin, IDisposable>(
            () => Numbered(_ => Volatile.Read(ref streams) == 1 && version == 20 ? "h2" : "http/1.1", released), t => t.Port,
            port => version == 30 ? Udp(port) : new MemoryStream());
        using (tcp)
        using (udp)
        {
            if (udp is RawH3Origin sleeps)
            {
                sleeps.Asleep = true;
            }

            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine(workers: 4);
                Assert.Equal(11, Get(engine, upstream).Version);
                Assert.Equal(4, Workers(engine, upstream, 11, released));
                Volatile.Write(ref streams, 1);
                if (udp is RawH3Origin wakes)
                {
                    wakes.Asleep = false;
                }

                // (a connection older than its lifetime is not used again: TCP dials anew)
                var clock = Stopwatch.StartNew();
                while (Get(engine, upstream).Version != version)
                {
                    Assert.True(clock.ElapsedMilliseconds < 10_000, $"no answer over version {version}");
                    Pause.AtLeast(10);
                }

                // Over TLS an HTTP/1.1 connection dialled just before the change is used until its lifetime is over, by the worker that has it: the count waits for the last one's end.
                Pause.AtLeast(version == 20 ? 350 : 50);
                Assert.Equal(1, Workers(engine, upstream, version));
            }, o => o with { Flags = o.Flags | UpstreamAbi.OneWorker, ConnectTimeoutMs = 9_000, LifetimeMs = version == 20 ? 300u : 0u, MaxConnections = ForAll }, udp: udp as RawH3Origin);
        }
    }

    /// <summary>... and that worker holds the whole of max_connections again, not the share it had while they were spread, 64 of 256: seventy requests at
    /// once over seventy connections of one stream each.</summary>
    [Fact]
    public void HoldsTheWholeLimitOnceItCameBack()
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        int streams = 0, held = 0;
        var spoken = new System.Collections.Concurrent.ConcurrentDictionary<int, bool>();
        using var tcp = new RawH2Origin((peer, index) =>
        {
            if (!spoken[index])
            {
                string target = peer.ReadHttp11Head().Split(' ', 3)[1];         // one request a connection
                peer.SendRaw(System.Text.Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {target.Length}\r\n\r\n{target}"));
                return;
            }

            peer.Handshake((3, 1));                                             // SETTINGS_MAX_CONCURRENT_STREAMS 1 ...
            peer.Sync();                                                        // ... which the client knows from here on
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/held")
                {
                    Interlocked.Increment(ref held);
                    released.Wait(60_000);                                      // (longer than the test waits for the next)
                }

                peer.Respond(request.Stream, 200, "h2"u8.ToArray());
            }
        }, tls: index => UpstreamH2TlsTests.Engine((spoken[index] = Volatile.Read(ref streams) == 1) ? "h2" : "http/1.1"));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine(workers: 4);
            Assert.Equal(11, Get(engine, upstream).Version);
            Assert.Equal(4, Workers(engine, upstream, 11));
            Volatile.Write(ref streams, 1);
            Until(() => Get(engine, upstream).Version == 20, "HTTP/2");
            var calls = new List<H2Call>();
            for (int i = 1; i <= 70; i++)
            {
                calls.Add(engine.Send(upstream, "GET", "/held"));
                Until(() => Volatile.Read(ref held) == i, $"{i} requests held at once");
            }

            released.Set();
            Assert.All(calls, call =>
            {
                call.Wait();
                Assert.Equal((0, 20), (call.Error, call.Version));
            });
            Assert.Single(calls.Select(call => call.Thread).Distinct());
        }, o => o with { Flags = o.Flags | UpstreamAbi.OneWorker | UpstreamAbi.MultipleHttp2Connections, MaxConnections = ForAll, ResponseTimeoutMs = 120_000 });     // (else the first of the seventy ends where they take half a minute, and the next one goes to its connection, whose server reads no more)
    }

    /// <summary>
    /// HTTP/3's rest over, one dial finds out for all the workers whether it is back: 32 requests over four of them start one, where each
    /// dialled for itself at first, knowing nothing. (In one of five tries at least: they have to come within that dial's time.)
    /// </summary>
    [Fact]
    public void TriesHttp3AgainByOneDial()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2"), t => t.Port, port => new UdpProbe(port));
            using (tcp)
            using (udp)
            {
                int first = 0, second = 0;
                Race(tcp.Port, upstream =>
                {
                    using var engine = new H2Engine(workers: 4);
                    Assert.Equal(4, Workers(engine, upstream, 20));
                    Pause.AtLeast(1_900);                                           // every dial given up
                    first = udp.Clients;
                    Pause.AtLeast(1_000);                                           // and the rest over
                    Assert.Equal(4, Workers(engine, upstream, 20));
                    second = udp.Clients;
                }, o => o with { ConnectTimeoutMs = 1_500, QuicRestMs = 1_000 });    // (TCP's handshakes have to be done within the first, on a busy machine too)
                if (second == first + 1)
                {
                    return;
                }

                Assert.True(attempt < 5, $"{first} dials, then {second - first} more");
            }
        }
    }
}
