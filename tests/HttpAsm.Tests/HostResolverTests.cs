using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1) HttpAsmHandler's host names, resolved once a minute rather than for every request (the per-request
/// lookup cost the workers engine 83 us a request on worker1, 3.4 times SocketsHttpHandler's whole request): an answer
/// kept for <see cref="HostResolver.Lifetime"/>, looked up again after it and after a failure, and the lookup's failures
/// named. The lookup and the clock are the test's own.
/// </summary>
public sealed class HostResolverTests
{
    /// <summary>When a question that should have its answer by now has failed: these tests ask name servers that say nothing.</summary>
    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(20);

    /// <summary>A lookup that answers each name with the addresses given and counts its calls.</summary>
    private sealed class Lookup(params IPAddress[] answer)
    {
        /// <summary>How many lookups ran.</summary>
        public int Calls;

        /// <summary>What the next lookup answers.</summary>
        public IPAddress[] Answer { get; set; } = answer;

        /// <summary>What happens between the question and the answer; null: nothing.</summary>
        public Action? Meanwhile { get; set; }

        /// <summary>The lookup.</summary>
        /// <param name="name">The name (ignored).</param>
        /// <param name="token">Ignored.</param>
        /// <returns>The answer.</returns>
        public Task<IPAddress[]> Resolve(string name, CancellationToken token)
        {
            Interlocked.Increment(ref Calls);
            Meanwhile?.Invoke();
            return Task.FromResult(Answer);
        }
    }

    /// <summary>The first lookup's answer serves every request of the next minute; past it, the name is looked up
    /// again and the new answer served. (C5) The minute begins with the question: an answer that took its time is as old as that.</summary>
    [Fact]
    public async Task KeepsAnAnswerForAMinute()
    {
        long now = 1_000;
        var lookup = new Lookup(IPAddress.Parse("10.0.0.1"));
        var names = new HostResolver(lookup.Resolve, () => now) { Patience = Timeout.InfiniteTimeSpan };
        var token = TestContext.Current.CancellationToken;

        Assert.Equal(IPAddress.Parse("10.0.0.1"), await names.ResolveAsync("example.test", token));
        now += 59_999;
        lookup.Answer = [IPAddress.Parse("10.0.0.2")];
        Assert.Equal(IPAddress.Parse("10.0.0.1"), await names.ResolveAsync("example.test", token));
        Assert.Equal(1, lookup.Calls);

        now += 1;                                                           // the minute has passed
        Assert.Equal(IPAddress.Parse("10.0.0.2"), await names.ResolveAsync("example.test", token));
        Assert.Equal(2, lookup.Calls);

        now += 60_000;
        lookup.Meanwhile = () => now += 20_000;
        await names.ResolveAsync("example.test", token);
        now += 39_999;
        await names.ResolveAsync("example.test", token);
        Assert.Equal(3, lookup.Calls);
        now += 1;
        await names.ResolveAsync("example.test", token);
        Assert.Equal(4, lookup.Calls);
    }

    /// <summary>A forgotten name (a request to it failed) is looked up again at once; other names keep theirs.</summary>
    [Fact]
    public async Task LooksANameUpAgainOnceForgotten()
    {
        var lookup = new Lookup(IPAddress.Parse("10.0.0.1"));
        var names = new HostResolver(lookup.Resolve, () => 0) { Patience = Timeout.InfiniteTimeSpan };
        var token = TestContext.Current.CancellationToken;
        await names.ResolveAsync("a.test", token);
        await names.ResolveAsync("b.test", token);

        names.Forget("a.test");
        lookup.Answer = [IPAddress.Parse("10.0.0.9")];

        Assert.Equal(IPAddress.Parse("10.0.0.9"), await names.ResolveAsync("a.test", token));
        Assert.Equal(IPAddress.Parse("10.0.0.1"), await names.ResolveAsync("b.test", token));
        Assert.Equal(3, lookup.Calls);
    }

    /// <summary>
    /// (C5) A crowd that asks for one name at once - the first requests of a program, or those that come as its minute ends - waits for one lookup, and all of it gets the same answer. Whoever gives up ends its own waiting alone. (Until 2026-12-25
    /// each of them began a lookup of its own; .NET's Dns runs those of one name one after another, and the last of the crowd waited for all.)
    /// </summary>
    [Fact]
    public async Task LooksANameUpOnceForACrowd()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        long now = 0;
        int calls = 0;
        TaskCompletionSource<IPAddress[]> answer = new();
        var names = new HostResolver((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Volatile.Read(ref answer).Task;
        }, () => Volatile.Read(ref now)) { Patience = Timeout.InfiniteTimeSpan };

        for (int round = 1; round <= 2; round++)                            // (the second one has an address already, whose minute is over)
        {
            using var impatient = CancellationTokenSource.CreateLinkedTokenSource(token);
            Task<KeptAddress> givenUp = names.KeptAsync("a.test", impatient.Token).AsTask();
            Task<KeptAddress>[] crowd = [.. Enumerable.Range(0, 100).Select(_ => names.KeptAsync("a.test", token).AsTask())];
            await impatient.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => givenUp.WaitAsync(Soon, token));
            Assert.DoesNotContain(crowd, asked => asked.IsCompleted);

            var address = new IPAddress([10, 0, 0, (byte)round]);
            answer.SetResult([address]);
            KeptAddress[] found = await Task.WhenAll(crowd).WaitAsync(Soon, token);
            Assert.All(found, kept => Assert.Same(found[0], kept));
            Assert.Equal((address, round), (found[0].Address, Volatile.Read(ref calls)));

            Volatile.Write(ref answer, new TaskCompletionSource<IPAddress[]>());
            Interlocked.Add(ref now, 60_000);
        }
    }

    /// <summary>
    /// (C5) A name server that is out takes no address away that requests go by. Whether it fails or says nothing at all, the address of before goes on past its minute, for another one each time: the name is asked for no oftener than that, and nobody waits in
    /// between. So does an address that was forgotten: it may be the server that failed, and not its address. (Until 2026-12-25 the requests failed as their minute ended, though their connections stood: <see cref="HttpClientPlacesTests.GoesOnWhileItsNameServerIsOut"/>.)
    /// </summary>
    /// <param name="silent">Whether it says nothing, rather than that it cannot say.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KeepsAnAddressWhileTheNameServerIsOut(bool silent)
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        IPAddress before = IPAddress.Parse("10.0.0.1"), after = IPAddress.Parse("10.0.0.2");
        long now = 0;
        int calls = 0;
        var silence = new TaskCompletionSource<IPAddress[]>();
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([before]);
        var names = new HostResolver((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Volatile.Read(ref says);
        }, () => Volatile.Read(ref now)) { Patience = silent ? TimeSpan.FromMilliseconds(1) : Timeout.InfiniteTimeSpan };
        KeptAddress kept = await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token);

        Volatile.Write(ref says, silent ? silence.Task : Task.FromException<IPAddress[]>(new SocketException((int)SocketError.TryAgain)));
        for (int minute = 1; minute <= 3; minute++)
        {
            // (a whole one, whoever gave it: with less, everybody would come to wait again, and again)
            Interlocked.Add(ref now, 59_999);
            Assert.True(names.Holds(kept));
            Interlocked.Increment(ref now);
            Assert.False(names.Holds(kept));
            kept = await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token);
            Assert.Equal((before, true), (kept.Address, names.Holds(kept)));
            Assert.Same(kept, await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token));
            while (Volatile.Read(ref calls) == 1)
            {
                await Task.Delay(1, token);                                 // (the lookup runs on the pool, and a millisecond's patience may be over before it began)
            }

            Assert.Equal(silent ? 2 : 1 + minute, Volatile.Read(ref calls)); // (no second lookup beside one that still waits for its answer)
        }

        names.Forget("a.test");
        Assert.False(names.Holds(kept));
        kept = await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token);
        Assert.Equal((before, true), (kept.Address, names.Holds(kept)));

        // It is back, and says another address: that counts from the next lookup on, and a silence that ends with it ends the address of before at once.
        if (silent)
        {
            silence.SetResult([after]);
        }
        else
        {
            Volatile.Write(ref says, Task.FromResult<IPAddress[]>([after]));
            Interlocked.Add(ref now, 60_000);
        }

        HttpClientDisposeTests.Until(() => !names.Holds(kept), "the address of before holds behind an answer that has another one");
        Assert.Equal(after, await names.ResolveAsync("a.test", token).AsTask().WaitAsync(Soon, token));
    }

    /// <summary>(C5) A name server that says that there is no such name, or no address for it, is believed, whenever it says so: the address of before is gone, and no silence brings it back.</summary>
    /// <param name="late">Whether it says so only when the request that asked has gone on with the address of before.</param>
    /// <param name="word">What it says.</param>
    [Theory]
    [InlineData(false, SocketError.HostNotFound)]
    [InlineData(true, SocketError.HostNotFound)]
    [InlineData(false, SocketError.NoData)]
    [InlineData(true, SocketError.NoData)]
    public async Task DropsAnAddressWhoseNameIsGone(bool late, SocketError word)
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        long now = 0;
        var gone = new TaskCompletionSource<IPAddress[]>();
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([IPAddress.Parse("10.0.0.1")]);
        var names = new HostResolver((_, _) => Volatile.Read(ref says), () => Volatile.Read(ref now)) { Patience = late ? TimeSpan.FromMilliseconds(1) : Timeout.InfiniteTimeSpan };
        KeptAddress kept = await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token);

        Volatile.Write(ref says, gone.Task);
        Interlocked.Add(ref now, 60_000);
        if (late)
        {
            kept = await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token);
            Assert.True(names.Holds(kept));
        }

        gone.SetException(new SocketException((int)word));
        HttpClientDisposeTests.Until(() => !names.Holds(kept), "the address holds, though the name server knows none for the name");
        HttpRequestException none = await Assert.ThrowsAsync<HttpRequestException>(() => names.ResolveAsync("a.test", token).AsTask().WaitAsync(Soon, token));
        Assert.Equal(HttpRequestError.NameResolutionError, none.HttpRequestError);
        Volatile.Write(ref says, Task.FromException<IPAddress[]>(new SocketException((int)SocketError.TryAgain)));
        await Assert.ThrowsAsync<HttpRequestException>(() => names.ResolveAsync("a.test", token).AsTask().WaitAsync(Soon, token));
    }

    /// <summary>
    /// (C5) A name that is taken away while connections are open at its address: the address stays known for the requests that go over those, who ask for the name once a second, and whoever has to connect is told that there is no such name. Once no connection is open, or
    /// none may live any longer, nobody knows it any more; nor where a request to it failed.
    /// </summary>
    /// <param name="ends">What ends it: "closed", "lifetime" or "failure".</param>
    [Theory]
    [InlineData("closed")]
    [InlineData("lifetime")]
    [InlineData("failure")]
    public async Task KnowsAnAddressWhoseNameIsGoneWhileConnectionsAreOpen(string ends)
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        long now = 0;
        int calls = 0;
        bool open = true;
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([IPAddress.Parse("10.0.0.1")]);
        var names = new HostResolver((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Volatile.Read(ref says);
        }, () => Volatile.Read(ref now), connections: TimeSpan.FromSeconds(ends == "lifetime" ? 90 : 9_000)) { IsOpenAt = _ => Volatile.Read(ref open) };
        KeptAddress kept = await names.KeptAsync("a.test", token);
        Volatile.Write(ref says, Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound)));
        Interlocked.Add(ref now, 60_000);
        for (int second = 0; second < 5; second++)
        {
            Assert.False(names.Holds(kept));
            for (int i = 0; i < 100; i++)
            {
                Assert.Same(kept, names.Known("a.test"));
                names.GoOn("a.test", kept);
                await AskedAsync(2 + second);
            }

            Interlocked.Add(ref now, 1_000);
        }

        async Task RefusedAsync()
        {
            HttpRequestException none = await Assert.ThrowsAsync<HttpRequestException>(() => names.ResolveAsync("a.test", token).AsTask().WaitAsync(Soon, token));
            Assert.Equal(HttpRequestError.NameResolutionError, none.HttpRequestError);
        }

        await RefusedAsync();
        Assert.Same(kept, names.Known("a.test"));                           // (somebody had to connect, and those who need not go on)
        Interlocked.Add(ref now, 1_000);
        switch (ends)
        {
            case "closed":
                Volatile.Write(ref open, false);
                break;
            case "lifetime":
                Interlocked.Add(ref now, 30_000);
                break;
            default:
                names.Forget("a.test");
                break;
        }

        await RefusedAsync();
        Assert.Null(names.Known("a.test"));
        Assert.True(kept.IsForgotten);
        Assert.False(names.Sweep(() => new HashSet<IPAddress>()));          // (nothing is left of it)

        // The lookup that was begun has ended when what was asked for before it is what stands: one runs at a time.
        async Task AskedAsync(int expected)
        {
            while (Volatile.Read(ref calls) < expected || names.IsLookingUp("a.test"))
            {
                await Task.Delay(1, token);
            }

            Assert.Equal(expected, Volatile.Read(ref calls));
        }
    }

    /// <summary>
    /// (C5) Whoever has connections open at a name's address goes on with it when its minute is over, and waits for nobody: one lookup runs beside, for all who come, however long it takes. What it brings counts from then on; and what a request found dead is gone on with by nobody.
    /// </summary>
    [Fact]
    public async Task GoesOnWhileANameIsLookedUpBeside()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        IPAddress before = IPAddress.Parse("10.0.0.1"), after = IPAddress.Parse("10.0.0.2");
        long now = 0;
        int calls = 0;
        var answer = new TaskCompletionSource<IPAddress[]>();
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([before]);
        var names = new HostResolver((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Volatile.Read(ref says);
        }, () => Volatile.Read(ref now));
        Assert.Null(names.Known("a.test"));
        KeptAddress kept = await names.KeptAsync("a.test", token);
        Assert.Same(kept, names.Known("a.test"));
        names.GoOn("a.test", kept);                                         // (its minute is not over: nothing happens)

        Volatile.Write(ref says, answer.Task);
        Interlocked.Add(ref now, 60_000);
        for (int second = 1; second <= 3; second++)
        {
            Assert.False(names.Holds(kept));
            Parallel.For(0, 100, _ =>
            {
                Assert.Same(kept, names.Known("a.test"));
                names.GoOn("a.test", kept);
                Assert.True(names.Holds(kept));
            });
            Interlocked.Add(ref now, 1_000);
        }

        while (Volatile.Read(ref calls) < 2)
        {
            await Task.Delay(1, token);
        }

        answer.SetResult([after]);
        while (names.Known("a.test") == kept)
        {
            await Task.Delay(1, token);
        }

        KeptAddress next = names.Known("a.test")!;
        Assert.Equal((after, true, 2), (next.Address, kept.IsForgotten, Volatile.Read(ref calls)));
        names.GoOn("a.test", kept);
        names.Forget("a.test");
        Assert.Null(names.Known("a.test"));
        names.GoOn("a.test", next);
        await Task.Delay(20, token);
        Assert.Equal((false, 2), (names.Holds(next), Volatile.Read(ref calls)));
    }

    /// <summary>(C5) A name server that is out is asked once a minute by those who go on without it, and not at every second that they give the address: what it could not say stands for a minute, as where somebody waited for it.</summary>
    [Fact]
    public async Task AsksANameServerThatIsOutOnceAMinute()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        long now = 0;
        int calls = 0;
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([IPAddress.Parse("10.0.0.1")]);
        var names = new HostResolver((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Volatile.Read(ref says);
        }, () => Volatile.Read(ref now));
        KeptAddress kept = await names.KeptAsync("a.test", token);
        Volatile.Write(ref says, Task.FromException<IPAddress[]>(new SocketException((int)SocketError.TryAgain)));
        for (int minute = 1; minute <= 3; minute++)
        {
            Interlocked.Add(ref now, 60_000);
            names.GoOn("a.test", kept);
            Interlocked.Add(ref now, 2_000);                                // (behind the second that it was given for the lookup)
            while (!names.Holds(kept) || names.IsLookingUp("a.test"))       // (it holds a moment before the lookup is over, and who asks in that moment is given that one)
            {
                await Task.Delay(1, token);
            }

            for (int second = 3; second < 60; second++)
            {
                Interlocked.Add(ref now, 1_000);
                Assert.Same(kept, names.Known("a.test"));
                names.GoOn("a.test", kept);
            }

            Assert.Equal(1 + minute, Volatile.Read(ref calls));
            Interlocked.Add(ref now, 5_000);
        }
    }

    /// <summary>
    /// (C5) A name of three servers whose answer has another one first each minute. As long as connections are open at the address in use, it stays, for the answer still has it: turning opens no connections, as with .NET's handler, which asks where it connects. Where none is open the first one
    /// counts, and so it does once a connection may not live any longer: whoever sets that comes to every server. An address that the answer has no more is left at once.
    /// </summary>
    /// <param name="open">Whether connections are open.</param>
    /// <param name="lifetime">How long a connection may live, in seconds; 0: for good.</param>
    /// <param name="named">How many of the three the answer has.</param>
    /// <param name="expected">Which server the name leads to, minute by minute.</param>
    [Theory]
    [InlineData(true, 0, 3, "1 1 1 1 1 1 1")]
    [InlineData(false, 0, 3, "1 2 3 1 2 3 1")]
    [InlineData(true, 0, 1, "1 2 3 1 2 3 1")]
    [InlineData(true, 0, 2, "1 1 3 3 2 2 1")]
    [InlineData(true, 120, 3, "1 1 3 3 2 2 1")]
    [InlineData(true, 30, 3, "1 2 3 1 2 3 1")]
    [InlineData(null, 0, 3, "1 2 3 1 2 3 1")]
    public async Task StaysWhereANameStillLeads(bool? open, int lifetime, int named, string expected)
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        long now = 0;
        int minute = 0;
        // (the first one of each minute, and behind it those that were first before)
        var names = new HostResolver((_, _) => Task.FromResult<IPAddress[]>([.. Enumerable.Range(0, named).Select(ago => new IPAddress([10, 0, 0, (byte)(1 + (minute + 3 - ago) % 3)]))]), () => now,
            connections: lifetime == 0 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(lifetime)) { Patience = Timeout.InfiniteTimeSpan, IsOpenAt = open is { } is_ ? _ => is_ : null };
        var led = new List<byte>();
        KeptAddress? last = null;
        for (; minute < 7; minute++)
        {
            KeptAddress kept = await names.KeptAsync("a.test", token);
            Assert.True(names.Holds(kept));
            Assert.Equal(last?.Address.Equals(kept.Address) == true, ReferenceEquals(last, kept));      // (what was made of an address that stays is found by it still)
            last = kept;
            led.Add(kept.Address.GetAddressBytes()[3]);
            now += 60_000;
        }

        Assert.Equal(expected, string.Join(' ', led));
    }

    /// <summary>
    /// (C5) An address is as new as the last answer that had it first: until then whoever had to connect was led there, so the youngest connection may be as young as that, and the time that one may live is counted from it. Two minutes here, of which the first is over when the name turns.
    /// </summary>
    [Fact]
    public async Task IsAsNewAsTheLastAnswerThatHasItFirst()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        IPAddress one = IPAddress.Parse("10.0.0.1"), other = IPAddress.Parse("10.0.0.2");
        long now = 0;
        bool turned = false;
        var names = new HostResolver((_, _) => Task.FromResult<IPAddress[]>(turned ? [other, one] : [one, other]), () => now, connections: TimeSpan.FromMinutes(2)) { Patience = Timeout.InfiniteTimeSpan, IsOpenAt = _ => true };
        var led = new List<IPAddress>();
        for (int minute = 0; minute < 5; minute++)
        {
            turned = minute >= 2;
            led.Add(await names.ResolveAsync("a.test", token));
            now += 60_000;
        }

        Assert.Equal([one, one, one, other, other], led);
    }

    /// <summary>(C5) An address that was forgotten is over for everybody who has it (<see cref="HostResolver.Holds"/>), and one that was looked up since is not: whoever made something of the first asks again.</summary>
    [Fact]
    public async Task EndsAForgottenAddressForEverybody()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var lookup = new Lookup(IPAddress.Parse("10.0.0.1"));
        var names = new HostResolver(lookup.Resolve, () => 0) { Patience = Timeout.InfiniteTimeSpan };
        KeptAddress first = await names.KeptAsync("a.test", token);
        names.Forget("b.test");
        Assert.True(names.Holds(first));
        names.Forget("a.test");
        Assert.False(names.Holds(first));

        KeptAddress second = await names.KeptAsync("a.test", token);
        Assert.NotSame(first, second);
        Assert.Equal((false, true), (names.Holds(first), names.Holds(second)));
        Assert.Same(second, await names.KeptAsync("a.test", token));
    }

    /// <summary>
    /// (C5) A request that reached a server and failed ends the minute of its name's address, and nothing else: whoever finds connections open there goes on with it, one lookup beside, and who has to connect waits for what that brings - the same address, which is the same object for another minute, or
    /// another one. No other name's is touched, and an address that nobody could connect to is not brought back.
    /// </summary>
    [Fact]
    public async Task EndsTheMinuteOfAnAddressWhereARequestFailed()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        IPAddress before = IPAddress.Parse("10.0.0.1"), after = IPAddress.Parse("10.0.0.2");
        long now = 0;
        int calls = 0;
        TaskCompletionSource<IPAddress[]> answer = new();
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([before]);
        var names = new HostResolver((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Volatile.Read(ref says);
        }, () => Volatile.Read(ref now)) { Patience = Timeout.InfiniteTimeSpan };
        KeptAddress kept = await names.KeptAsync("a.test", token);
        names.Doubt("c.test");                                              // (which nobody asked for)

        foreach (IPAddress next in (IPAddress[])[before, after])
        {
            KeptAddress other = await names.KeptAsync($"{next}.test", token);
            Volatile.Write(ref says, answer.Task);
            int asked = Volatile.Read(ref calls);
            Interlocked.Add(ref now, 10_000);
            names.Doubt("a.test");
            Assert.Equal((false, true), (names.Holds(kept), names.Holds(other)));
            Assert.Same(kept, names.Known("a.test"));
            Task<KeptAddress> connects = names.KeptAsync("a.test", token).AsTask();
            names.GoOn("a.test", kept);
            Assert.True(names.Holds(kept));                                 // (for those who go on, until the lookup is over)
            await Task.Delay(20, token);
            Assert.False(connects.IsCompleted);

            answer.SetResult([next]);
            KeptAddress found = await connects.WaitAsync(Soon, token);
            Assert.Equal((next, next.Equals(before), asked + 1), (found.Address, ReferenceEquals(kept, found), Volatile.Read(ref calls)));
            Interlocked.Add(ref now, 49_999);
            Assert.True(names.Holds(found));                                // (its minute began with the lookup)
            answer = new TaskCompletionSource<IPAddress[]>();
            if (next.Equals(after))
            {
                kept = found;
            }
        }

        // Once its minute is over a doubt takes nothing and gives nothing; and what was forgotten stays so.
        Interlocked.Add(ref now, 10_001);
        names.Doubt("a.test");
        Assert.False(names.Holds(kept));
        Assert.Same(kept, names.Known("a.test"));
        names.Forget("a.test");
        names.Doubt("a.test");
        Assert.Null(names.Known("a.test"));
        Assert.Equal((false, true), (names.Holds(kept), kept.IsForgotten));
    }

    /// <summary>The first IPv4 address is taken (an IPv6 one before it skipped); (2026-12-18, one address type
    /// everywhere: refused before, naming IPv4) a name with IPv6 addresses only takes its first one, kept as any; an
    /// answer with neither family, and a lookup that fails, are HttpRequestExceptions naming the name - and nothing is
    /// kept for either.</summary>
    [Fact]
    public async Task NamesWhatTheLookupCouldNotGive()
    {
        var token = TestContext.Current.CancellationToken;
        var lookup = new Lookup(IPAddress.IPv6Loopback, IPAddress.Parse("10.0.0.3"));
        var names = new HostResolver(lookup.Resolve, () => 0);
        Assert.Equal(IPAddress.Parse("10.0.0.3"), await names.ResolveAsync("mixed.test", token));

        var v6only = new Lookup(IPAddress.Parse("2001:db8::7"), IPAddress.IPv6Loopback);
        var six = new HostResolver(v6only.Resolve, () => 0);
        Assert.Equal(IPAddress.Parse("2001:db8::7"), await six.ResolveAsync("v6.test", token));
        Assert.Equal(IPAddress.Parse("2001:db8::7"), await six.ResolveAsync("v6.test", token));
        Assert.Equal(1, v6only.Calls);                                     // kept, as an IPv4 answer is

        var empty = new Lookup();
        var none = new HostResolver(empty.Resolve, () => 0);
        var e = await Assert.ThrowsAsync<HttpRequestException>(() => none.ResolveAsync("empty.test", token).AsTask());
        Assert.Contains("empty.test", e.Message);
        await Assert.ThrowsAsync<HttpRequestException>(() => none.ResolveAsync("empty.test", token).AsTask());
        Assert.Equal(2, empty.Calls);                                      // nothing was kept

        var failing = new HostResolver(HostNotFound, () => 0);
        var f = await Assert.ThrowsAsync<HttpRequestException>(() => failing.ResolveAsync("nowhere.test", token).AsTask());
        Assert.Contains("nowhere.test", f.Message);
    }

    /// <summary>A lookup that finds no name: what Dns.GetHostAddressesAsync throws for one the resolver does not know.</summary>
    /// <param name="name">The name (ignored).</param>
    /// <param name="token">Ignored.</param>
    /// <returns>Never.</returns>
    /// <exception cref="SocketException">Always: HostNotFound.</exception>
    private static Task<IPAddress[]> HostNotFound(string name, CancellationToken token) =>
        throw new SocketException((int)SocketError.HostNotFound);

    /// <summary>Through the handler: requests by name are answered (the name resolved once, the address kept).</summary>
    [Fact]
    public async Task AnswersRequestsByName()
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out var head, out List<byte> _rest))
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
        });
        using var client = new HttpClient(new HttpAsm.Net.Http.HttpAsmHandler(new HttpAsm.Net.Http.HttpAsmClientOptions { Workers = 1 }));

        for (var i = 0; i < 3; i++)
            Assert.Equal("ok", await client.GetStringAsync($"http://localhost:{upstream.Port}/{i}", TestContext.Current.CancellationToken));
        Assert.Equal(1, upstream.Connections);
    }
}
