using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) What an engine keeps for one origin: the connections there, and what they were made with. Every request on its way there holds it, from before it is sent until its answer's body ended, and the engine does as long as the handler
/// may send it more. So it is freed when nobody uses it any more and nobody will.
/// </summary>
/// <param name="origin">The origin. http origins behind one proxy that reads the requests have one pool (<see cref="Internal.Origin.Pool"/>).</param>
/// <param name="pools">The engine's pools, one of which this one becomes. Whoever makes it holds those for it.</param>
internal abstract class OriginPool(Origin origin, OriginPools pools) : Shared
{
    /// <summary>Whether a request came since the engine looked last. A new one was asked for: a request made it.</summary>
    private bool _asked = true;

    /// <summary>The origin that it is found by.</summary>
    internal Origin Origin { get; } = origin.Pool;

    /// <summary>A request takes hold of it, and marks it as asked for.</summary>
    /// <returns>False: it has ended, and the request finds another one.</returns>
    internal bool TryEnter()
    {
        if (!TryHold())
            return false;
        // (written where that changes something, once between two looks: the requests of every thread read this line)
        if (!Volatile.Read(ref _asked))
            Volatile.Write(ref _asked, true);
        return true;
    }

    /// <summary>The engine's own look at it, every few seconds: where no request came since the last one, none is on its way, and no connection is open, the engine lets go of it, and that is its end.</summary>
    /// <returns>True: it is gone.</returns>
    internal bool Forget()
    {
        if (Volatile.Read(ref _asked))
        {
            Volatile.Write(ref _asked, false);
            return false;
        }
        return IsUnused && TryEnd();
    }

    /// <summary>Whether no connection of it is open that another request could go over, a moment ago at least: a request may come between this look and its answer. One that a request has for itself may be none; that request holds the pool.</summary>
    protected abstract bool IsUnused { get; }

    /// <summary>Whether it has no connection at all, those that requests have for themselves among them. Where they are apart (the blocking engine) it is one count that says so: a look for idle ones and a look for requests, one after the other, would
    /// both miss a connection that a request gives back between them.</summary>
    protected virtual bool IsEmpty => IsUnused;

    /// <summary>Whether a request that comes now finds a connection open, or on its way: for whoever does not hold it. False also where it has ended.</summary>
    internal bool IsOpen => Has(all: false);

    /// <summary>Whether anybody is connected there at all: for whoever does not hold it. False also where it has ended.</summary>
    internal bool IsInUse => Has(all: true);

    /// <summary>What there was in it a moment ago.</summary>
    /// <param name="all">Whether a request's own connection counts too, which no other can have.</param>
    /// <returns>True when there was something.</returns>
    private bool Has(bool all)
    {
        if (!TryHold())
            return false;
        try
        {
            return !(all ? IsEmpty : IsUnused);
        }
        finally
        {
            LetGo();
        }
    }

    /// <summary>What has to be done for it from time to time: idle connections whose time is over closed, where the library does not do that by itself. The one who calls holds it.</summary>
    internal virtual void LookAfter()
    {
    }

    /// <summary>The handler is disposed: idle connections close now, and each other one once its request is over. The requests under way go on, and so does whatever one of them still leads to.</summary>
    /// <param name="last">It is the last one of those that are told now, so whoever has to be woken for all of them is woken for this one. The caller holds it.</param>
    internal abstract void Retire(bool last);

    /// <summary>Frees it. Nobody holds it and nobody will; a connection that is open all the same - its request ended a moment ago - closes.</summary>
    protected abstract void Close();

    /// <summary>Frees it for an engine that the garbage collector found (<see cref="OriginPools.CloseAll"/>). Footgun: whatever has a finalizer of its own may have been through that already.</summary>
    internal virtual void CloseForsaken() => Close();

    /// <inheritdoc/>
    protected sealed override void End()
    {
        pools.Remove(this);
        try
        {
            Close();
        }
        finally
        {
            pools.LetGo();
        }
    }
}

/// <summary>
/// (C5) An engine's pools, and with them the engine's life. A pool is made by the first request to its origin and forgotten once nobody asks for that any more, as .NET's handler forgets its own (HttpConnectionPoolManager.RemoveStalePools): a program
/// that reaches many servers in its life - a crawler, a gateway, a client whose server's name has another address every minute - carries those along that it still asks for, and no others. And the engine ends when its handler was disposed and nothing
/// is under way any more: each pool holds it, and so does whoever may still send (<see cref="Enter"/>).
/// </summary>
/// <remarks>Until 2026-12-25 a place that was reached once stayed until the handler's end, and a handler's end was the end of every request.</remarks>
internal sealed class OriginPools : Shared
{
    /// <summary>The pools, by <see cref="Origin.Pool"/>.</summary>
    private readonly ConcurrentDictionary<Origin, OriginPool> _pools = new();

    /// <summary>Makes a pool for the request that is the first to its origin.</summary>
    private readonly Func<Origin, HttpRequestMessage, OriginPool> _make;

    /// <summary>The engine's end: called once, on the thread of whoever let go last.</summary>
    private readonly Action _over;

    /// <summary>The time from one look at all pools to the next, ms.</summary>
    private readonly int _period;

    /// <summary>The handler's kept host addresses, looked through with the pools: those that nobody needs any more have nobody else who would take them away (<see cref="HostResolver.Sweep"/>). Null: there are none.</summary>
    private readonly HostResolver? _names;

    /// <summary>Held by whoever puts a pool in, forgets one, or ends the engine. A request to an origin that has a pool takes no lock.</summary>
    private readonly Lock _gate = new();

    /// <summary>What makes the engine look; made with the first pool, and set only while there is something to look at.</summary>
    private Timer? _timer;

    /// <summary>Whether <see cref="_timer"/> is set. Under <see cref="_gate"/>.</summary>
    private bool _timed;

    /// <summary>The handler is disposed: nothing that is made from now on outlasts the request it is made for. Under <see cref="_gate"/>.</summary>
    private bool _closed;

    /// <summary>1 while somebody looks.</summary>
    private int _looks;

    /// <summary>An engine's pools, none yet. The engine holds them, until it is disposed (<see cref="Dispose"/>).</summary>
    /// <param name="make">Makes a pool. It may take its time, and may throw: the request that wanted it hears that.</param>
    /// <param name="over">The engine's end. It must not throw: whoever lets go last knows nothing of it.</param>
    /// <param name="period">The time between two looks, ms (<see cref="Period"/>).</param>
    /// <param name="names">The handler's kept host addresses, or null.</param>
    internal OriginPools(Func<Origin, HttpRequestMessage, OriginPool> make, Action over, int period, HostResolver? names)
    {
        (_make, _over, _period, _names) = (make, over, period, names);
        if (names is not null)
            names.IsOpenAt = IsOpenAt;
    }

    /// <summary>How many there are. For the tests: it stops every request for as long as it counts.</summary>
    internal int Count => _pools.Count;

    /// <summary>How many there are as well, for a debugger: it asks while every other thread of the process stands still, one that holds a lock of the table among them, and <see cref="Count"/> waits for all of these locks.</summary>
    /// <remarks>It goes through the table, which takes no lock, and as long as there are places. Pools that come and go meanwhile may be in it or not.</remarks>
    internal int CountForADebugger
    {
        get
        {
            int count = 0;
            foreach (var _ in _pools)
                count++;
            return count;
        }
    }

    /// <summary>Whether it is going to look by itself. For the tests: a timer that never rests shows in nothing else but what it costs.</summary>
    internal bool IsTimed
    {
        get
        {
            lock (_gate)
                return _timed;
        }
    }

    /// <summary>Whether an origin has a pool just now.</summary>
    /// <param name="origin">The origin, as its pool is found by it (<see cref="Origin.Pool"/>).</param>
    /// <returns>True when it has.</returns>
    internal bool Has(Origin origin) => _pools.ContainsKey(origin);

    /// <summary>The time between two looks where a connection may idle for a while: a quarter of that, a second at least; and half a minute where it may idle for good. .NET's handler looks as often.</summary>
    /// <param name="idleMs">How long a connection may idle, ms; <see cref="uint.MaxValue"/> for ever.</param>
    /// <returns>The time, ms.</returns>
    internal static int Period(uint idleMs) => idleMs == uint.MaxValue ? 30_000 : (int)Math.Max(1000, idleMs / 4);

    /// <summary>Holds the engine itself, for a request that has no pool yet, or that may be sent more often than once: a redirect or a challenge may come after the handler was disposed, and the next sending finds an engine all the same. Let go of it by
    /// <see cref="Shared.LetGo"/>, whatever became of the request.</summary>
    /// <exception cref="ObjectDisposedException">The engine has ended: the handler was disposed, and nothing was under way.</exception>
    internal void Enter()
    {
        if (!TryHold())
            throw new ObjectDisposedException(nameof(HttpAsmHandler));
    }

    /// <summary>The pool of an origin, made where there is none, and held for a request, which lets go of it (<see cref="Shared.LetGo"/>) once it needs nothing more of it.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="request">The request, for the pool that it may be the first in.</param>
    /// <returns>The pool.</returns>
    /// <exception cref="ObjectDisposedException">As <see cref="Enter"/>.</exception>
    /// <exception cref="HttpRequestException">The pool could not be made.</exception>
    /// <exception cref="InvalidOperationException">(https) A trusted root is no anchor the library can use.</exception>
    internal OriginPool Hold(Origin origin, HttpRequestMessage request)
    {
        var key = origin.Pool;
        while (true)
        {
            if (!_pools.TryGetValue(key, out var pool))
            {
                if (Make(origin, request) is { } made)
                    return made;
            }
            else if (pool.TryEnter())
                return pool;
            else
                Remove(pool);                               // (it ends just now: whoever comes first takes it out)
        }
    }

    /// <summary>Makes an origin's pool, and holds it for the request.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="request">The request.</param>
    /// <returns>The pool; null where another thread's request was faster, and made it.</returns>
    /// <exception cref="ObjectDisposedException">As <see cref="Hold"/>.</exception>
    /// <exception cref="HttpRequestException">As <see cref="Hold"/>.</exception>
    /// <exception cref="InvalidOperationException">As <see cref="Hold"/>.</exception>
    private OriginPool? Make(Origin origin, HttpRequestMessage request)
    {
        // The hold that the pool has on the engine from its first moment on: what it is made of - the server, TLS's set-up - is the engine's.
        Enter();
        OriginPool made;
        try
        {
            made = _make(origin, request);
        }
        catch
        {
            LetGo();
            throw;
        }
        lock (_gate)
        {
            if (_pools.TryAdd(made.Origin, made))
            {
                // The engine holds it beside the request, until it forgets it or is disposed. (Made after that, for a redirect's next hop, say, a pool ends with its request.)
                if (!_closed)
                {
                    made.TryHold();
                    SetTimer();
                }
                return made;
            }
        }
        made.LetGo();
        return null;
    }

    /// <summary>Takes a pool out that has ended.</summary>
    /// <param name="pool">It; another one that has its place by now stays.</param>
    internal void Remove(OriginPool pool) => _pools.TryRemove(new KeyValuePair<Origin, OriginPool>(pool.Origin, pool));

    /// <summary>Does something with each pool that there is, holding it meanwhile.</summary>
    /// <param name="what">What.</param>
    internal void ForEach(Action<OriginPool> what)
    {
        foreach (var (_, pool) in _pools)
        {
            if (!pool.TryHold())
                continue;
            try
            {
                what(pool);
            }
            finally
            {
                pool.LetGo();
            }
        }
    }

    /// <summary>Sets the timer where it is not. Under <see cref="_gate"/>.</summary>
    private void SetTimer()
    {
        if (_timed)
            return;
        _timer ??= WeakTimer.Create(this, static pools => pools.Look());
        _timed = _timer.Change(_period, Timeout.Infinite);
    }

    /// <summary>Whether an origin's connections are open: a pool that is there but has none says no.</summary>
    /// <param name="origin">The origin, as <see cref="Hold"/> takes it.</param>
    /// <returns>True when one was, a moment ago.</returns>
    internal bool IsOpen(Origin origin) => _pools.TryGetValue(origin.Pool, out var pool) && pool.IsOpen;

    /// <summary>Whether connections are open at an address, to any origin: for the names that lead there (<see cref="HostResolver.IsOpenAt"/>). It goes through all pools.</summary>
    /// <param name="address">The address.</param>
    /// <returns>True when one was, a moment ago. (Those that requests have for themselves count: the lookup that asks this was begun by one.)</returns>
    internal bool IsOpenAt(IPAddress address)
    {
        foreach (var (origin, pool) in _pools)
        {
            if ((origin.Address.Equals(address) || address.Equals(ToldOf(origin))) && pool.IsInUse)
                return true;
        }
        return false;
    }

    /// <summary>The addresses at which there is something: what is dialled for each pool, its server or the proxy before it, and what a proxy was told (<see cref="ToldOf"/>).</summary>
    /// <returns>They, a moment ago.</returns>
    internal HashSet<IPAddress> Addresses()
    {
        var addresses = new HashSet<IPAddress>();
        foreach (var (origin, _) in _pools)
        {
            addresses.Add(origin.Address);
            if (ToldOf(origin) is { } told)
                addresses.Add(told);
        }
        return addresses;
    }

    /// <summary>The server's address as the proxy before it was told it: one of SOCKS 4 knows no names, so the server's was looked up here.</summary>
    /// <param name="origin">The origin.</param>
    /// <returns>The address; null without a proxy, and where the proxy was told a name.</returns>
    private static IPAddress? ToldOf(Origin origin) => origin.Way is { Host: { } told } && IPAddress.TryParse(told, out var server) ? server : null;

    /// <summary>
    /// Looks after all pools, and forgets those that nobody asked for since the last look and that have no connection open. So a place stays for two looks at most once its connections closed, and those close when they idled long enough; the next
    /// request there begins anew, as the first one did. The addresses that nobody needs any more go as well, and the timer rests when nothing is left.
    /// </summary>
    /// <returns>How many it forgot.</returns>
    internal int Look()
    {
        // One at a time, however long that takes: what one has taken out of a pool to look at, another would miss there.
        if (Interlocked.Exchange(ref _looks, 1) != 0)
            return 0;
        var forgotten = 0;
        try
        {
            ForEach(static pool => pool.LookAfter());
            foreach (var (_, pool) in _pools)
            {
                lock (_gate)
                {
                    // (of a disposed engine's pools nobody but their requests holds any)
                    if (!_closed && pool.Forget())
                        forgotten++;
                }
            }
            var names = _names?.Sweep(Addresses) ?? false;                  // (behind the pools, whose addresses it asks for)
            lock (_gate)
            {
                _timed = false;
                if (!_closed && (names || !_pools.IsEmpty))
                    SetTimer();
            }
        }
        finally
        {
            Volatile.Write(ref _looks, 0);
        }
        return forgotten;
    }

    /// <summary>
    /// The handler is disposed: the engine lets go of every pool and of itself, and what is under way goes on for as long as it takes. With nothing under way this is the engine's end, here and now. It waits for no request, and may be called
    /// from inside one.
    /// </summary>
    /// <remarks>A second call does nothing, nor does one from another thread at the same time.</remarks>
    internal void Dispose()
    {
        OriginPool[] kept;
        lock (_gate)
        {
            if (_closed)
                return;
            _closed = true;
            _timer?.Dispose();
            kept = [.. _pools.Values];                      // (each of them the engine's still: it forgets none from here on, and those that come now are their requests' alone)
        }
        for (var i = 0; i < kept.Length; i++)
            kept[i].Retire(last: i == kept.Length - 1);
        foreach (var pool in kept)
            pool.LetGo();
        LetGo();
    }

    /// <summary>The garbage collector found the engine, so nobody can reach it, and whoever holds it still went without a word: no hold is given any more. Its end is its finder's to bring about, with <see cref="CloseAll"/> in it.</summary>
    internal void Forsake()
    {
        Forsaken();
        _timer?.Dispose();
    }

    /// <summary>Frees the pools that are left. An engine that ended because everybody let go of it has none: this is for one that was forsaken, once nothing of it runs any more.</summary>
    internal void CloseAll()
    {
        foreach (var pool in _pools.Values)
            pool.CloseForsaken();
        _pools.Clear();
    }

    /// <inheritdoc/>
    protected override void End() => _over();
}
