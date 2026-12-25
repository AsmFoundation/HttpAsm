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

        /// <summary>The lookup.</summary>
        /// <param name="name">The name (ignored).</param>
        /// <param name="token">Ignored.</param>
        /// <returns>The answer.</returns>
        public Task<IPAddress[]> Resolve(string name, CancellationToken token)
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(Answer);
        }
    }

    /// <summary>The first lookup's answer serves every request of the next minute; past it, the name is looked up
    /// again and the new answer served.</summary>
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
            Interlocked.Add(ref now, 60_000);
            Assert.False(names.Holds(kept));
            kept = await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token);
            Assert.Equal((before, true), (kept.Address, names.Holds(kept)));
            Assert.Same(kept, await names.KeptAsync("a.test", token).AsTask().WaitAsync(Soon, token));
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

        while (names.Holds(kept))
        {
            await Task.Delay(1, token);
        }

        Assert.Equal(after, await names.ResolveAsync("a.test", token).AsTask().WaitAsync(Soon, token));
    }

    /// <summary>(C5) A name server that says that there is no such name is believed, whenever it says so: the address of before is gone, and no silence brings it back.</summary>
    /// <param name="late">Whether it says so only when the request that asked has gone on with the address of before.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DropsAnAddressWhoseNameIsGone(bool late)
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

        gone.SetException(new SocketException((int)SocketError.HostNotFound));
        while (names.Holds(kept))
        {
            await Task.Delay(1, token);
        }

        HttpRequestException none = await Assert.ThrowsAsync<HttpRequestException>(() => names.ResolveAsync("a.test", token).AsTask().WaitAsync(Soon, token));
        Assert.Equal(HttpRequestError.NameResolutionError, none.HttpRequestError);
        Volatile.Write(ref says, Task.FromException<IPAddress[]>(new SocketException((int)SocketError.TryAgain)));
        await Assert.ThrowsAsync<HttpRequestException>(() => names.ResolveAsync("a.test", token).AsTask().WaitAsync(Soon, token));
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
