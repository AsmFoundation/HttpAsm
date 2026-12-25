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
        var names = new HostResolver(lookup.Resolve, () => now);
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
        var names = new HostResolver(lookup.Resolve, () => 0);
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
    /// (C5) Of two lookups of a name at once the later answer is kept, and what was made of the other one's is over with it: whoever kept that asks again (<see cref="HostResolver.Holds"/>), so that no two addresses of one name are in use for the
    /// rest of a minute. An address that was forgotten is over for everybody who has it, and one that was looked up since is not.
    /// </summary>
    [Fact]
    public async Task KeepsTheLaterOfTwoLookupsAlone()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var answers = new Queue<TaskCompletionSource<IPAddress[]>>([new(), new()]);
        TaskCompletionSource<IPAddress[]>[] both = [.. answers];
        var names = new HostResolver((_, _) => answers.Dequeue().Task, () => 0);
        ValueTask<KeptAddress> one = names.KeptAsync("a.test", token), two = names.KeptAsync("a.test", token);

        both[0].SetResult([IPAddress.Parse("10.0.0.1")]);
        KeptAddress first = await one;
        Assert.True(names.Holds(first));
        both[1].SetResult([IPAddress.Parse("10.0.0.2")]);
        KeptAddress second = await two;
        Assert.Equal((IPAddress.Parse("10.0.0.1"), IPAddress.Parse("10.0.0.2")), (first.Address, second.Address));
        Assert.Equal((false, true), (names.Holds(first), names.Holds(second)));
        Assert.Same(second, await names.KeptAsync("a.test", token));

        names.Forget("b.test");
        Assert.True(names.Holds(second));
        names.Forget("a.test");
        Assert.False(names.Holds(second));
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
