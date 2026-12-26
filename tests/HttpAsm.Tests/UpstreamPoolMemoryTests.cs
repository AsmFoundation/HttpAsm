using System.Globalization;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What a worker's pools (src/HttpAsm/pools.asm) leave in the C library's heap while their servers go on: nothing. What a server leaves behind at its own end - a table that it once needed, a pool, an upstream - the leak
/// tracker says of <see cref="UpstreamPoolTests"/> (Heap=checked), which has everything else about them. This is in the serial collection, for the heap is the whole process's.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed unsafe class UpstreamPoolMemoryTests
{
    /// <summary>
    /// Two servers share an upstream, and a request of the one goes for a connection that the other told of, and that closes before the request comes to its worker. What the two said stays right together, so the other's worker keeps saying it, and its
    /// pool with it, though no connection is left there. Behind the upstream's last owner nobody can post any more, and that pool goes like every other.
    /// </summary>
    [Fact]
    public void LeavesNothingOfUpstreamsThatTwoServersShared()
    {
        Platform.RequireLinuxX64();
        const int Many = 40, Members = 64;
        using var origin = new UpstreamPoolTests.ManyConnections();
        using var one = new StreamEngine(2);
        using var other = new StreamEngine(2);
        nint last = UpstreamPoolTests.Upstream(origin.Port), nowhere = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { Flags = UpstreamAbi.FailFast });
        // (Every member is the one origin, and all requests go to the first. They are here for their number: with as many as there may be, an upstream and a pool of it take thousands of octets, which nothing that .NET's runtime does meanwhile hides or looks like. With one
        // they took six hundred, and once what the runtime took from round to round was as much. A round that leaves the pools behind grows by 149,000 octets, one that leaves the upstreams by 157,000; the runtime was seen to take up to 32,000 of a round's.)
        UpstreamMember* members = stackalloc UpstreamMember[Members];
        new Span<UpstreamMember>(members, Members).Fill(new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port) });
        try
        {
            HeapRounds.AssertNoGrowth(70_000, () =>
            {
                for (int i = 0; i < Many; i++)
                {
                    nint upstream = TestProxy.Upstream(origin.Port, o => o with { KeepaliveMs = 600_000, Flags = UpstreamAbi.FailFast, Members = members, MemberCount = Members });
                    int told = UpstreamPoolTests.Ask(other, upstream), held = 0;
                    using var goOn = new ManualResetEventSlim();
                    StreamCall[] holds = [.. Enumerable.Range(0, 2).Select(_ => one.OnWorker(nowhere, () =>
                    {
                        Interlocked.Increment(ref held);
                        goOn.Wait(TestContext.Current.CancellationToken);
                    }))];
                    UpstreamPinTests.Until(() => Volatile.Read(ref held) == 2, "the one server's workers are not held");
                    StreamCall goes = one.Message(upstream, new PinMessage { Flags = 0 });
                    origin.Close(told);
                    UpstreamPinTests.Until(() => !origin.IsOpen(told), "the other server keeps a connection that its origin closed");
                    goOn.Set();
                    Assert.All(holds, hold => Assert.NotEqual(0, hold.Finish().HeadError));
                    Assert.Equal((0, 200), goes.Finish().Outcome);
                    int came = int.Parse(goes.Text, CultureInfo.InvariantCulture);
                    origin.Close(came);
                    UpstreamPinTests.Until(() => !origin.IsOpen(came), "the one server keeps a connection that its origin closed");
                    Assert.Equal(1, Native.UpstreamInUse(upstream));                // (the pool that stays for what was said)
                    Native.UpstreamDestroy(upstream);
                }

                // (a turn for each of the four workers: with nothing that idles, the requests take them one after the other)
                foreach (StreamEngine engine in new[] { one, one, other, other })
                {
                    UpstreamPoolTests.Ask(engine, last, "/close");
                    UpstreamPinTests.Until(() => Native.UpstreamInUse(last) == 0, "the last connection stays");
                }

                UpstreamPinTests.Until(() => origin.Open == 0, "a connection of nobody's is open");
                GC.Collect();
                GC.WaitForPendingFinalizers();
            });
        }
        finally
        {
            Native.UpstreamDestroy(last);
            Native.UpstreamDestroy(nowhere);
        }
    }
}
