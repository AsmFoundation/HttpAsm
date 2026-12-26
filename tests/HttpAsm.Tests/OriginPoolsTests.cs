using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What an engine keeps for its origins, and how long (<see cref="OriginPools"/>), with pools that only note what becomes of them: one for each origin, however many requests come at once; ended once, and never under anybody who
/// holds it; forgotten where nobody asks for it and nothing is open; and the engine's end behind the last of them, where its handler was disposed. The engines' own pools are held to the same by <see cref="HttpClientForgettingTests"/> and
/// <see cref="HttpClientDisposeTests"/>.
/// </summary>
public sealed class OriginPoolsTests
{
    /// <summary>A pool that notes what is done with it.</summary>
    /// <param name="origin">Its origin.</param>
    /// <param name="pools">The engine's.</param>
    private sealed class Noted(Origin origin, OriginPools pools) : OriginPool(origin, pools)
    {
        /// <summary>How many of the test's requests are in it, by the test's own count.</summary>
        internal int Inside;

        /// <summary>How often it was closed.</summary>
        internal int Closed;

        /// <summary>How often it was closed with a request inside.</summary>
        internal int ClosedUnder;

        /// <summary>How often it was closed once the engine had ended, whose server and TLS it is made of.</summary>
        internal int ClosedLate;

        /// <summary>Whether the engine has ended.</summary>
        internal Func<bool>? IsOver { get; init; }

        /// <summary>What happens while it is looked after; null: nothing.</summary>
        internal Action? Looking { get; set; }

        /// <summary>A connection of it is open.</summary>
        internal bool Open { get; set; }

        /// <summary>A request has one for itself.</summary>
        internal bool IsTaken { get; set; }

        /// <summary>How often it was looked after.</summary>
        internal int Looks { get; private set; }

        /// <summary>What it was told of the handler's disposal; null: nothing yet.</summary>
        internal bool? Last { get; private set; }

        /// <inheritdoc/>
        protected override bool IsUnused => !Open;

        /// <inheritdoc/>
        protected override bool IsEmpty => !Open && !IsTaken;

        /// <inheritdoc/>
        internal override void LookAfter()
        {
            Looks++;
            Looking?.Invoke();
        }

        /// <inheritdoc/>
        internal override void Retire(bool last)
        {
            Assert.Null(Last);
            Last = last;
        }

        /// <inheritdoc/>
        protected override void Close()
        {
            Interlocked.Increment(ref Closed);
            if (Volatile.Read(ref Inside) != 0)
            {
                Interlocked.Increment(ref ClosedUnder);
            }

            if (IsOver?.Invoke() == true)
            {
                Interlocked.Increment(ref ClosedLate);
            }
        }
    }

    /// <summary>An engine of noted pools.</summary>
    private sealed class Engine
    {
        /// <summary>An engine without any.</summary>
        /// <param name="names">Its handler's kept addresses; null: none.</param>
        internal Engine(HostResolver? names = null) => Pools = new OriginPools((origin, _) =>
        {
            Making?.Invoke();
            var pool = new Noted(origin, Pools!) { IsOver = () => Volatile.Read(ref Overs) != 0 };
            Made.Enqueue(pool);
            return pool;
        }, () => Interlocked.Increment(ref Overs), 600_000, names);

        /// <summary>Its pools.</summary>
        internal OriginPools Pools { get; }

        /// <summary>Every pool that was made, in order.</summary>
        internal ConcurrentQueue<Noted> Made { get; } = new();

        /// <summary>What happens while one is made; null: nothing.</summary>
        internal Action? Making { get; set; }

        /// <summary>How often the engine ended.</summary>
        internal int Overs;

        /// <summary>Holds an origin's pool as a request does.</summary>
        /// <param name="number">The origin's number.</param>
        /// <returns>The pool.</returns>
        internal Noted Hold(int number) => Hold(At(number));

        /// <summary>Holds an origin's pool as a request does.</summary>
        /// <param name="origin">The origin.</param>
        /// <returns>The pool.</returns>
        internal Noted Hold(Origin origin) => (Noted)Pools.Hold(origin, new HttpRequestMessage());
    }

    /// <summary>An origin, another object each time.</summary>
    /// <param name="number">Its number.</param>
    /// <returns>It.</returns>
    private static Origin At(int number) => new(IPAddress.Loopback, (ushort)(1_000 + number), "a.example");

    /// <summary>
    /// The addresses that the pools stand at, for the kept names: what each one dials, a proxy's where one is before the server, and the server's as well where the proxy was told it - SOCKS 4 knows no names, so it was looked up here. A name that a proxy looks up is no address, and what was
    /// forgotten leaves none.
    /// </summary>
    [Fact]
    public void SaysWhichAddressesItStandsAt()
    {
        IPAddress server = IPAddress.Parse("10.0.0.1"), proxy = IPAddress.Parse("10.0.0.2"), told = IPAddress.Parse("10.0.0.3");
        var engine = new Engine();
        Assert.Empty(engine.Pools.Addresses());
        var through = new ProxyServer(new Uri("socks4://proxy.example"), credentials: null);
        Noted[] held =
        [
            engine.Hold(new Origin(server, 80, "a.example")), engine.Hold(new Origin(server, 81, "a.example:81")),
            engine.Hold(new Origin(proxy, 1080, "b.example", Way: new ProxyWay(through, "10.0.0.3", 80))), engine.Hold(new Origin(proxy, 1080, "c.example", Way: new ProxyWay(through, "c.example", 80))),
        ];
        Assert.True(engine.Pools.Addresses().SetEquals([server, proxy, told]));

        // A connection that a request has for itself is one, though another request finds none by it.
        Assert.DoesNotContain(new[] { server, proxy, told }, engine.Pools.IsOpenAt);
        Array.ForEach(held, pool => pool.IsTaken = true);
        Assert.All(new[] { server, proxy, told }, address => Assert.True(engine.Pools.IsOpenAt(address)));
        Assert.All(held, pool => Assert.False(engine.Pools.IsOpen(pool.Origin)));

        // Behind them, which has a connection open the pool says; and for an origin, its own alone.
        Array.ForEach(held, pool =>
        {
            pool.IsTaken = false;
            pool.LetGo();
        });
        Assert.DoesNotContain(new[] { server, proxy, told }, engine.Pools.IsOpenAt);
        held[1].Open = true;
        Assert.Equal((true, false, false), (engine.Pools.IsOpenAt(server), engine.Pools.IsOpenAt(proxy), engine.Pools.IsOpenAt(told)));
        Assert.Equal((false, true), (engine.Pools.IsOpen(new Origin(server, 80, "a.example")), engine.Pools.IsOpen(new Origin(server, 81, "a.example:81"))));
        held[1].Open = false;
        held[2].Open = true;
        Assert.Equal((false, true, true), (engine.Pools.IsOpenAt(server), engine.Pools.IsOpenAt(proxy), engine.Pools.IsOpenAt(told)));
        Assert.False(engine.Pools.IsOpen(new Origin(server, 82, "a.example:82")));
        held[2].Open = false;

        engine.Pools.Look();
        engine.Pools.Look();
        Assert.Empty(engine.Pools.Addresses());
        engine.Pools.Dispose();
    }

    /// <summary>One origin has one pool, whoever asks for it and however often, and another one its own.</summary>
    [Fact]
    public void FindsAPoolAgain()
    {
        var engine = new Engine();
        Noted first = engine.Hold(1), again = engine.Hold(1), other = engine.Hold(2);
        Assert.Same(first, again);
        Assert.NotSame(first, other);
        Assert.Equal((2, 2, 0), (engine.Pools.Count, engine.Made.Count, engine.Overs));
        Assert.True(engine.Pools.Has(At(1)));
        Assert.False(engine.Pools.Has(At(3)));
        first.LetGo();
        again.LetGo();
        Assert.Same(first, engine.Hold(1));
        Assert.Equal(0, first.Closed);
    }

    /// <summary>The first requests to an origin come at once, and each makes a pool: one of them is everybody's, and the others are closed.</summary>
    [Fact]
    public void KeepsOneOfThoseThatWereMadeAtOnce()
    {
        const int many = 8;
        for (int round = 0; round < 50; round++)
        {
            var engine = new Engine();
            using var barrier = new Barrier(many);
            engine.Making = () => barrier.SignalAndWait(20_000);
            var pools = new Noted[many];
            Thread[] threads = [.. Enumerable.Range(0, many).Select(i => new Thread(() => pools[i] = engine.Hold(1)))];
            Array.ForEach(threads, thread => thread.Start());
            Array.ForEach(threads, thread => thread.Join());
            Noted kept = pools[0];
            Assert.All(pools, pool => Assert.Same(kept, pool));
            Assert.Equal(many, engine.Made.Count);
            Assert.All(engine.Made, pool => Assert.Equal(ReferenceEquals(pool, kept) ? 0 : 1, pool.Closed));
            engine.Pools.Dispose();
            Assert.Equal((0, 0), (kept.Closed, engine.Overs));
            Array.ForEach(pools, pool => pool.LetGo());
            Assert.Equal((1, 1), (kept.Closed, engine.Overs));
        }
    }

    /// <summary>
    /// A look forgets a pool that no request came for since the look before, that none holds, and that has no connection open: the first look behind a request never does. What a look is for besides is done for each pool, every time. And the engine looks by itself as long as
    /// something is left, and no longer.
    /// </summary>
    [Fact]
    public void ForgetsWhatNobodyAsksFor()
    {
        var engine = new Engine();
        Assert.False(engine.Pools.IsTimed);
        Noted held = engine.Hold(1), open = engine.Hold(2), asked = engine.Hold(3), unused = engine.Hold(4);
        Assert.True(engine.Pools.IsTimed);
        open.Open = true;
        open.LetGo();
        asked.LetGo();
        unused.LetGo();
        Assert.Equal(0, engine.Pools.Look());                               // (each was asked for since it was made)
        Assert.Same(asked, engine.Hold(3));
        asked.LetGo();
        Assert.Equal(1, engine.Pools.Look());
        Assert.Equal([0, 0, 0, 1], engine.Made.Select(pool => pool.Closed));
        Assert.False(engine.Pools.Has(At(4)));
        Assert.Equal(1, engine.Pools.Look());
        Assert.Equal([0, 0, 1, 1], engine.Made.Select(pool => pool.Closed));
        Assert.True(engine.Pools.IsTimed);
        held.LetGo();
        open.Open = false;
        Assert.Equal(2, engine.Pools.Look());
        Assert.Equal([1, 1, 1, 1], engine.Made.Select(pool => pool.Closed));
        Assert.Equal([4, 4, 3, 2], engine.Made.Select(pool => pool.Looks));
        Assert.False(engine.Pools.IsTimed);
        Assert.Equal((0, 0, 0), (engine.Pools.Count, engine.Pools.Look(), engine.Overs));
        Assert.False(engine.Pools.IsTimed);

        // The next request there begins anew.
        Assert.NotSame(held, engine.Hold(1));
        Assert.Equal(5, engine.Made.Count);
        Assert.True(engine.Pools.IsTimed);
    }

    /// <summary>
    /// A name's address that is kept has the engine look on, though no pool is left: nobody else would take it away. It rests with the last of them.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LooksOnForTheSakeOfAName()
    {
        long now = 0;
        var names = new HostResolver((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Loopback]), () => now);
        await names.ResolveAsync("a.example", TestContext.Current.CancellationToken);
        var engine = new Engine(names);
        engine.Hold(1).LetGo();
        Assert.Equal((0, 1), (engine.Pools.Look(), engine.Pools.Look()));
        Assert.Equal((0, true), (engine.Pools.Count, engine.Pools.IsTimed));
        now += 60_000;
        Assert.Equal((0, true), (engine.Pools.Look(), engine.Pools.IsTimed));      // (its minute is over; it stays for another one)
        now += 60_000;
        Assert.Equal((0, false), (engine.Pools.Look(), engine.Pools.IsTimed));
        Assert.Null(names.Known("a.example"));
    }

    /// <summary>
    /// One look at a time, however long that takes: whoever comes while another one looks goes away again at once. What that one has taken out of a pool to look at - the blocking engine's idle connections -, a second one would miss there, and take the pool for one without any.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LooksOnceAtATime()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var engine = new Engine();
        Noted pool = engine.Hold(1);
        using var goes = new ManualResetEventSlim();
        pool.Looking = () =>
        {
            pool.Looking = null;
            goes.Wait(20_000, token);
        };
        Task<int> first = Task.Run(engine.Pools.Look, token);
        HttpClientDisposeTests.Until(() => pool.Looking is null, "nobody looks");
        Assert.Equal((0, 1), (engine.Pools.Look(), pool.Looks));
        goes.Set();
        Assert.Equal(0, await first);
        Assert.Equal((0, 2), (engine.Pools.Look(), pool.Looks));
    }

    /// <summary>
    /// The handler is disposed: each pool is told, one of them that it is the last; those that nobody holds are closed there and then, each other one when its last request lets go; and the engine ends behind the last of all, once. What is made meanwhile,
    /// for a redirect's next hop, goes with its request.
    /// </summary>
    [Fact]
    public void EndsBehindTheLastRequest()
    {
        var engine = new Engine();
        Noted busy = engine.Hold(1), twice = engine.Hold(2), idle = engine.Hold(3);
        Assert.Same(twice, engine.Hold(2));
        idle.LetGo();
        engine.Pools.Dispose();
        Assert.Equal(["False", "False", "True"], engine.Made.Select(pool => pool.Last.ToString()).Order());
        Assert.Equal([0, 0, 1], engine.Made.Select(pool => pool.Closed));

        // Requests under way still find what they hold, and what they lead to.
        Assert.Same(busy, engine.Hold(1));
        busy.LetGo();
        Noted next = engine.Hold(4);
        Assert.Same(next, engine.Hold(4));
        next.LetGo();
        Assert.Equal((0, 0, null), (next.Closed, engine.Pools.Look(), next.Last));
        next.LetGo();
        Assert.Equal((1, false), (next.Closed, engine.Pools.Has(At(4))));
        Assert.NotSame(next, engine.Hold(4));
        engine.Made.Last().LetGo();
        twice.LetGo();
        busy.LetGo();
        Assert.Equal((1, 0, 0), (busy.Closed, twice.Closed, engine.Overs));
        engine.Pools.Dispose();                                             // (a second one does nothing)
        twice.LetGo();
        Assert.Equal((1, 1, 0), (twice.Closed, engine.Overs, engine.Pools.Count));
        Assert.Throws<ObjectDisposedException>(() => engine.Hold(1));
        Assert.Throws<ObjectDisposedException>(engine.Pools.Enter);
        Assert.Equal(5, engine.Made.Count);
        Assert.Equal(1, engine.Overs);
        Assert.All(engine.Made, pool => Assert.Equal(0, pool.ClosedLate));
    }

    /// <summary>Whoever may send more often than once holds the engine without a pool, and finds one behind the disposal.</summary>
    [Fact]
    public void WaitsForWhoeverMaySendAgain()
    {
        var engine = new Engine();
        engine.Pools.Enter();
        engine.Pools.Dispose();
        Assert.Equal(0, engine.Overs);
        engine.Hold(1).LetGo();
        Assert.Equal((1, 0), (engine.Made.Single().Closed, engine.Overs));
        engine.Pools.LetGo();
        Assert.Equal(1, engine.Overs);

        // With nothing under way the disposal is the end.
        engine = new Engine();
        engine.Pools.Dispose();
        Assert.Equal(1, engine.Overs);
    }

    /// <summary>A pool that could not be made is none: the request hears why, the next one tries again, and the engine holds nothing for it.</summary>
    /// <exception cref="HttpRequestException">Thrown by the maker of the pool, for the test to catch.</exception>
    [Fact]
    public void TellsWhyThereIsNoPool()
    {
        var engine = new Engine { Making = () => throw new HttpRequestException("no memory") };
        Assert.Equal("no memory", Assert.Throws<HttpRequestException>(() => engine.Hold(1)).Message);
        Assert.Equal(0, engine.Pools.Count);
        engine.Making = null;
        engine.Hold(1).LetGo();
        engine.Pools.Dispose();
        Assert.Equal(1, engine.Overs);
    }

    /// <summary>Each pool that there is, held meanwhile; one that has ended is passed over.</summary>
    [Fact]
    public void GoesThroughEachPool()
    {
        var engine = new Engine();
        Noted one = engine.Hold(1), other = engine.Hold(2);
        engine.Pools.Dispose();
        var seen = new List<OriginPool>();
        engine.Pools.ForEach(pool =>
        {
            seen.Add(pool);
            if (ReferenceEquals(pool, one))
            {
                one.LetGo();
                Assert.Equal(0, one.Closed);                                // (held for as long as this lasts)
            }
        });
        Assert.Equal(1, one.Closed);
        Assert.Equal([one, other], seen.OrderBy(pool => pool.Origin.Port));
        other.LetGo();
        Assert.Equal((1, 1), (other.Closed, engine.Overs));
    }

    /// <summary>
    /// Everything at once, for a while and on every core: requests that come and go, some of them holding a pool twice, looks that forget, and at the end a disposal in the middle of it. No pool is closed under a request, each is closed once, a request is
    /// refused only behind the disposal, and the engine ends once, behind everybody.
    /// </summary>
    /// <param name="seed">What each thread's choices are drawn from.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void HoldsWhateverComes(int seed)
    {
        for (int round = 0; round < 10; round++)
        {
            var engine = new Engine();
            bool disposed = false;
            int tooSoon = 0, requests = 0, forgotten = 0;
            Thread[] programs = [.. Enumerable.Range(0, 4).Select(program => new Thread(() =>
            {
                var random = new Random(seed * 1_000 + round * 10 + program);
                while (true)
                {
                    bool before = Volatile.Read(ref disposed);
                    Noted pool;
                    try
                    {
                        pool = engine.Hold(random.Next(40));                // (so many that a look finds one that nobody asked for since the last)
                    }
                    catch (ObjectDisposedException)
                    {
                        if (!before && !Volatile.Read(ref disposed))
                        {
                            Interlocked.Increment(ref tooSoon);
                        }

                        return;
                    }

                    Interlocked.Increment(ref pool.Inside);
                    Interlocked.Increment(ref requests);
                    if (random.Next(4) == 0)
                    {
                        Assert.True(pool.TryHold());
                        Thread.SpinWait(random.Next(50));
                        pool.LetGo();
                    }

                    Thread.SpinWait(random.Next(100));
                    Interlocked.Decrement(ref pool.Inside);
                    pool.LetGo();
                }
            }))];
            var looks = new Thread(() =>
            {
                while (!Volatile.Read(ref disposed))
                {
                    Interlocked.Add(ref forgotten, engine.Pools.Look());
                }
            });
            Array.ForEach(programs, thread => thread.Start());
            looks.Start();
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref requests) > 5_000 && Volatile.Read(ref forgotten) > 0, 20_000), $"{requests} requests, and {forgotten} pools forgotten meanwhile");
            Volatile.Write(ref disposed, true);
            engine.Pools.Dispose();
            Array.ForEach(programs, thread => thread.Join());
            looks.Join();
            Assert.Equal((0, 1, 0), (tooSoon, engine.Overs, engine.Pools.Count));
            Assert.All(engine.Made, pool => Assert.Equal((1, 0, 0), (pool.Closed, pool.ClosedUnder, pool.ClosedLate)));
        }
    }

    /// <summary>
    /// An engine that the garbage collector found gives no hold any more, whatever somebody still held when he went without a word, and its finder closes the pools that are left. (The engines' own finalizers bring that about:
    /// <see cref="HttpClientForgottenTests"/>.)
    /// </summary>
    [Fact]
    public void IsClosedWhenItIsForsaken()
    {
        var engine = new Engine();
        engine.Hold(1);
        engine.Hold(2).LetGo();
        engine.Pools.Forsake();
        Assert.False(engine.Pools.TryHold());
        Assert.Throws<ObjectDisposedException>(() => engine.Hold(3));
        Assert.All(engine.Made, pool => Assert.Equal(0, pool.Closed));
        engine.Pools.CloseAll();
        Assert.All(engine.Made, pool => Assert.Equal(1, pool.Closed));
        Assert.Equal((2, 0, 0), (engine.Made.Count, engine.Pools.Count, engine.Overs));
    }
}
