using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C1) A handler's host names resolved to an address - the first IPv4 one, or (2026-12-18, the owner's "one address
/// type everywhere") the first IPv6 one of a name that has no IPv4 address - each kept <see cref="Lifetime"/> (a
/// minute, libcurl's DNS cache default) so requests do not resolve their host one by one: the engines pool connections
/// per address, and .NET's own handler resolves only when it opens a connection. A name whose request failed is
/// forgotten (<see cref="Forget"/>), or its minute ends there (<see cref="Doubt"/>), so a server that moved is looked up again at the next request rather than a minute
/// later.
/// </summary>
/// <remarks>
/// <para>
/// Measured before it (2026-12-16, a Xeon E5-2690 v2, small's load of 32 requests in flight): the workers engine resolving
/// <c>localhost</c> for every request cost 110 us a request against 27 us for <c>127.0.0.1</c> - the lookup alone 83 us,
/// 3.4 times SocketsHttpHandler's whole request (32 us, by name or by address). IPv4 is kept first
/// for a name that has both, as before IPv6 was served (no Happy Eyeballs: one address a name, each family's connections
/// pooled apart); IPv6 serves IPv6 literals and the names that have nothing else.
/// </para>
/// <para>
/// (C5) Thread-safe, and one lookup of a name at a time: whoever needs its answer meanwhile waits for that one. Until 2026-12-25 each request that came as a minute ended began a lookup of its own, and .NET's Dns runs those of one name one after another,
/// so the last of a crowd waited for all of them.
/// </para>
/// <para>
/// (C5) What happens once an address's minute is over, held to what .NET's handler does, which asks for a name where it connects, and at no other time:
/// </para>
/// <list type="bullet">
/// <item><description>A request that finds connections open at the address goes over them and waits for nothing (<see cref="Known"/>, <see cref="GoOn"/>); one lookup runs beside it. So the first request behind the minute still goes to the address of before, and the next one to
/// where the name leads now. A name server that is slow, or out, is not noticed, nor one that has no such name any more: a server whose name is taken away goes on answering who is connected to it, and nobody new comes.</description></item>
/// <item><description>A request that has to open one waits for the lookup (<see cref="KeptAsync"/>), as its first one did: a server may have moved since. A name server that says nothing is waited for no longer than <see cref="Patience"/>, and then the address of before is tried.</description></item>
/// <item><description>A name whose answer turns - its servers share their load by that - costs no connections: an address that the answer still names stays the name's, whatever stands before it, for as long as connections are open there, and no longer than a connection may live
/// (<see cref="HttpAsmClientOptions.ConnectionLifetime"/>). So a program that ends its connections from time to time, to come to servers that are new, does come to them.</description></item>
/// <item><description>A request that fails ends the minute early (<see cref="Doubt"/>), and the first two hold from there on: an answer that breaks a rule, or a connection that ends, is no reason for everybody else to wait for a name server. Where nobody could connect, everybody does
/// (<see cref="Forget"/>): the next one that has to would go where this one failed.</description></item>
/// </list>
/// </remarks>
/// <param name="resolve">The lookup (name, token) to the name's addresses: Dns.GetHostAddressesAsync for both families by
/// default; a test's own otherwise. (C5) Its token is never cancelled: a lookup is for whoever asks for the name, not for the request alone that began it.</param>
/// <param name="clock">Milliseconds of a monotonic clock: Environment.TickCount64 by default; a test's own otherwise.</param>
/// <param name="limit">(C5) See <see cref="Limit"/>; null: none.</param>
/// <param name="connections">(C5) How long a connection may live (<see cref="HttpAsmClientOptions.ConnectionLifetime"/>); null: for good.</param>
internal sealed class HostResolver(Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null, Func<long>? clock = null, TimeSpan? limit = null, TimeSpan? connections = null)
{
    /// <summary>(C5) How long a request waits for the lookup of a name that has no address yet: the handler's <see cref="HttpAsmClientOptions.ConnectTimeout"/>, for the lookup is where the way to a server begins, and .NET's handler counts it in. (Until 2026-12-25 nothing
    /// bounded it but the system's resolver, which gives a name server that says nothing ten seconds and more.)</summary>
    internal TimeSpan Limit { get; } = limit ?? Timeout.InfiniteTimeSpan;

    /// <summary>How long a resolution is kept: a minute, as libcurl's DNS cache keeps one (CURLOPT_DNS_CACHE_TIMEOUT's
    /// default; Java keeps 30 s). A name's change of address reaches new requests within it - (C5) the second one behind it, where connections are open at the address of before -, or at once after a
    /// failure (<see cref="Forget"/>, <see cref="Doubt"/>).</summary>
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(1);

    /// <summary>(C5) How long a request waits for the lookup of a name that has an address already, where no connection is open there or the last one that was tried failed: 1.8 seconds, as RFC 8767 5 has a resolver wait before it answers with what it knew. A name server
    /// that answers takes less; one that is out says nothing for many seconds, and the address of before may do. A test sets its own.</summary>
    internal TimeSpan Patience { get; init; } = TimeSpan.FromSeconds(1.8);

    /// <summary>(C5) How long everybody goes on with an address whose time is over before one of them asks for the lookup again (<see cref="GoOn"/>), ms: requests come by the thousand, and one lookup runs for all.</summary>
    private const long Beside = 1000;

    /// <summary>(C5) Whether connections are open at an address, whatever for: <see cref="OriginPools"/> says it for its engine. Null: nobody knows, and an answer's first address counts.</summary>
    /// <remarks>Asked where an answer speaks against the address in use: it names another one before it, once a minute for a name at the most, or it says that there is no such name, once a second.</remarks>
    internal Func<IPAddress, bool>? IsOpenAt { get; set; }

    /// <summary>The lookup.</summary>
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve =
        resolve ?? (static (name, token) => Dns.GetHostAddressesAsync(name, AddressFamily.Unspecified, token));

    /// <summary>The clock.</summary>
    private readonly Func<long> _clock = clock ?? (static () => Environment.TickCount64);

    /// <summary>(C5) How long an address stays a name's though its answer has another one first, ms: as long as a connection may live.</summary>
    internal long ConnectionsMs { get; } = connections is { } time && !HttpAsmClientOptions.IsEndless(time) ? (long)time.TotalMilliseconds : long.MaxValue;

    /// <summary>Each name's address and when it stops being used. (C5) One whose time is over stays, for as long as nobody knows a newer one, until nobody needs it any more (<see cref="Sweep"/>).</summary>
    private readonly ConcurrentDictionary<string, KeptAddress> _names = new(StringComparer.Ordinal);

    /// <summary>(C5) The lookups under way, one a name at the most; the lock for them too, which nobody holds across a lookup.</summary>
    private readonly Dictionary<string, Task<KeptAddress>> _lookups = new(StringComparer.Ordinal);

    /// <summary>A name's first IPv4 address, or its first IPv6 one when it has no IPv4 address: the kept one while it
    /// lasts, else a new lookup's (then kept).</summary>
    /// <param name="name">The host name (a URI's IdnHost: A-labels).</param>
    /// <param name="cancellationToken">Ends this caller's waiting.</param>
    /// <returns>The address.</returns>
    /// <exception cref="HttpRequestException">The name did not resolve, or resolved to no IPv4 or IPv6 address, or is longer than any name is.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled; or, a <see cref="TaskCanceledException"/> with a <see cref="TimeoutException"/> inside, the lookup took longer than <see cref="Limit"/>.</exception>
    internal async ValueTask<IPAddress> ResolveAsync(string name, CancellationToken cancellationToken) =>
        (await KeptAsync(name, cancellationToken).ConfigureAwait(false)).Address;

    /// <summary>(C5) What is known of a name without asking: its address, whether its time is over or not. For a caller that can see whether connections are open there: then it goes on with that (<see cref="GoOn"/>), else it asks (<see cref="KeptAsync"/>).</summary>
    /// <param name="name">The host name (a URI's IdnHost: A-labels).</param>
    /// <returns>The address; null where there is none, or nobody could connect to it (<see cref="Forget"/>).</returns>
    internal KeptAddress? Known(string name) => _names.TryGetValue(name, out var kept) && !kept.IsForgotten ? kept : null;

    /// <summary>(C5) A request goes to an address that it knew (<see cref="Known"/>), for connections are open there. Where its time is over, the name is looked up beside: by one request of all that come meanwhile, and nobody waits for it.</summary>
    /// <param name="name">The name.</param>
    /// <param name="kept">Its address.</param>
    internal void GoOn(string name, KeptAddress kept)
    {
        var now = _clock();
        if (kept.TryRenew(now, now + Beside))
            _ = LookUp(name, beside: true);
    }

    /// <summary>(C5) A name's address for a caller that makes something of it and keeps that: as long as <see cref="Holds"/> says so of what this returns, a lookup would bring the same.</summary>
    /// <param name="name">The host name (a URI's IdnHost: A-labels).</param>
    /// <param name="cancellationToken">Ends this caller's waiting. The lookup goes on, for others may wait for it, and the next request will.</param>
    /// <returns>The address, with the time it is kept for.</returns>
    /// <exception cref="HttpRequestException">As <see cref="ResolveAsync"/>.</exception>
    /// <exception cref="OperationCanceledException">As <see cref="ResolveAsync"/>.</exception>
    /// <remarks>
    /// (C5) Where an address was there before, a name server that has nothing to say of it - it cannot be reached, it fails, it takes longer than <see cref="Patience"/> - leaves it as it was, for another <see cref="Lifetime"/> (RFC 8767's reason to serve stale data).
    /// What the name server does say is taken as soon as it comes, late as well: another address, or that there is no such name.
    /// </remarks>
    internal async ValueTask<KeptAddress> KeptAsync(string name, CancellationToken cancellationToken)
    {
        while (true)
        {
            if (_names.TryGetValue(name, out var kept) && kept.Holds(_clock()))
                return kept;
            var lookup = LookUp(name, beside: false);
            if (kept is null)
            {
                try
                {
                    return await lookup.WaitAsync(Limit, cancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException e)
                {
                    // (the shape of every connect whose time passed: Errors.Failure)
                    throw new TaskCanceledException($"HttpAsm's client engine could not look the name '{name}' up: timed out.", new TimeoutException("No connection was made within the handler's ConnectTimeout.", e));
                }
            }
            try
            {
                return await lookup.WaitAsync(Patience, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is TimeoutException || SaysNothing(e))
            {
                // For everybody, so that nobody else waits in the next minute. (One that was forgotten is over for whoever has it: another object takes its place, which one of those who waited puts there.)
                var now = _clock();
                if (kept.TryRenew(now, now + (long)Lifetime.TotalMilliseconds))
                    return kept;
                if (kept.IsForgotten && _names.TryUpdate(name, new KeptAddress(kept.Address, now, now + (long)Lifetime.TotalMilliseconds), kept))
                    continue;
            }
        }
    }

    /// <summary>(C5) Whether a lookup failed without a word on the name, rather than with the word that there is none.</summary>
    /// <param name="failure">What the lookup threw.</param>
    /// <returns>True where the name server was out, or this machine's way to it.</returns>
    private static bool SaysNothing(Exception failure) =>
        failure is HttpRequestException { InnerException: SocketException { SocketErrorCode: not (SocketError.HostNotFound or SocketError.NoData) } };

    /// <summary>(C5) Whether a name is being looked up. For the tests, which wait for one that nobody waits for.</summary>
    /// <param name="name">The name.</param>
    /// <returns>True from the request on that asked until what the lookup brought is kept.</returns>
    internal bool IsLookingUp(string name)
    {
        lock (_lookups)
            return _lookups.ContainsKey(name);
    }

    /// <summary>(C5) The lookup of a name: the one under way, or a new one.</summary>
    /// <param name="name">The name.</param>
    /// <param name="beside">For nobody who waits (<see cref="GoOn"/>): the name's address holds meanwhile.</param>
    /// <returns>It, begun; what it brings is kept already when it ends.</returns>
    private Task<KeptAddress> LookUp(string name, bool beside)
    {
        lock (_lookups)
        {
            if (_lookups.TryGetValue(name, out var begun))
                return begun;
            // One may have ended between the caller's look and this one: what it brought is there.
            if (!beside && _names.TryGetValue(name, out var kept) && kept.Holds(_clock()))
                return Task.FromResult(kept);
            var lookup = LookUpAsync(name);
            _lookups.Add(name, lookup);
            // (looked at here, for everybody who waited may have given up before it fails)
            _ = lookup.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            return lookup;
        }
    }

    /// <summary>(C5) Looks a name up and keeps what comes.</summary>
    /// <param name="name">The name.</param>
    /// <returns>Its address.</returns>
    /// <exception cref="HttpRequestException">As <see cref="ResolveAsync"/>.</exception>
    private async Task<KeptAddress> LookUpAsync(string name)
    {
        // From the pool on: whoever begins it holds the lock, and the lookup may do much before it first waits.
        await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
        try
        {
            var now = _clock();
            IPAddress[] addresses;
            try
            {
                addresses = await _resolve(name, CancellationToken.None).ConfigureAwait(false);
            }
            catch (SocketException e)
            {
                throw new HttpRequestException(HttpRequestError.NameResolutionError, $"The name '{name}' did not resolve: {e.Message}", e);
            }
            catch (ArgumentException e)
            {
                // (C5) A name that no resolver takes, longer than 255 characters: a URI may hold it, so it is the request that fails, not a call of the program's. The kind is .NET's, whose connect fails with it.
                throw new HttpRequestException(HttpRequestError.ConnectionError, $"The name '{name}' cannot be looked up: {e.Message}", e);
            }
            // IPv4 first when the name has it (as before IPv6 was served); else IPv6 (2026-12-18). An answer with neither -
            // a resolver's empty list - names no server.
            var address = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                          ?? addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6)
                          ?? throw new HttpRequestException(HttpRequestError.NameResolutionError, $"The name '{name}' resolved to no IPv4 or IPv6 address.");
            return Keep(name, address, addresses, now);
        }
        catch (Exception e) when (SaysNothing(e))
        {
            // It is asked again in a minute, and not by the next request, for as long as somebody goes on with what was known.
            var now = _clock();
            if (_names.TryGetValue(name, out var known))
                known.TryRenew(now, now + (long)Lifetime.TotalMilliseconds, evenBefore: true);
            throw;
        }
        catch
        {
            // There is no such name any more, or no address of it that anybody could go to: what was known before is wrong now, for whoever has to connect.
            // Where connections are open it stays known, or the next request would fail beside them. It holds for a second more, no longer: behind that, who has to connect asks, and fails by the name server's word.
            var now = _clock();
            if (_names.TryGetValue(name, out var gone) && !(IsStoodOn(gone, now) && gone.TryRenew(now, now + Beside, evenBefore: true)))
            {
                _names.TryRemove(KeyValuePair.Create(name, gone));
                gone.End();
            }
            throw;
        }
        finally
        {
            lock (_lookups)
                _lookups.Remove(name);
        }
    }

    /// <summary>(C5) Keeps what a lookup brought: the address of before for another minute, where it is still one of the name's and nothing speaks for the first one, or a new one.</summary>
    /// <param name="name">The name.</param>
    /// <param name="first">The address that the answer has first.</param>
    /// <param name="answer">All of it.</param>
    /// <param name="began">When the lookup began: a minute is counted from there.</param>
    /// <returns>The address that requests go to from now on.</returns>
    private KeptAddress Keep(string name, IPAddress first, IPAddress[] answer, long began)
    {
        var until = began + (long)Lifetime.TotalMilliseconds;
        if (_names.TryGetValue(name, out var known))
        {
            var isFirst = known.Address.Equals(first);
            // (whoever has it finds its connections by it, so nothing is made anew)
            if ((isFirst || (answer.Contains(known.Address) && IsStoodOn(known, began))) && known.TryRenew(began, until, evenBefore: true, asFirst: isFirst))
                return known;
        }
        var found = new KeptAddress(first, began, until);
        _names.AddOrUpdate(name, found, (_, before) =>
        {
            before.End();                                                   // (it may hold for a while still, for those who went on with it)
            return found;
        });
        return found;
    }

    /// <summary>(C5) Whether a name server's word against an address is not for those who go there already: connections are open at it, and they may live on.</summary>
    /// <param name="known">The address.</param>
    /// <param name="now">The time.</param>
    /// <returns>False also where nobody knows of connections (<see cref="IsOpenAt"/>).</returns>
    private bool IsStoodOn(KeptAddress known, long now) => now - known.Since < ConnectionsMs && IsOpenAt?.Invoke(known.Address) == true;

    /// <summary>(C5) Whether an address is still the one that requests go to: its minute is not over, and nobody forgot it.</summary>
    /// <param name="kept">What <see cref="KeptAsync"/> or <see cref="Known"/> returned.</param>
    /// <returns>False: ask again.</returns>
    internal bool Holds(KeptAddress kept) => kept.Holds(_clock());

    /// <summary>
    /// (C5) Lets go of the addresses that nobody needs any more, which nobody else would take away: those whose time has been over, or that were forgotten, for another <see cref="Lifetime"/>, and at which the engine has nothing. Where it has something, requests go on over that, and the
    /// address stays known for them, however long the name server is out. A name whose address went is asked for as at the first time.
    /// </summary>
    /// <param name="used">The addresses at which the engine has something; asked for only where there is an address to judge by them, and once.</param>
    /// <returns>Whether any is kept still: for the engine, which calls this as often as it looks after its pools (<see cref="OriginPools.Look"/>), one call at a time, and stops when nothing is left.</returns>
    internal bool Sweep(Func<IReadOnlySet<IPAddress>> used)
    {
        var now = _clock();
        IReadOnlySet<IPAddress>? inUse = null;
        foreach (var name in _names)
        {
            if (name.Value.IsLeft(now, (long)Lifetime.TotalMilliseconds) && !(inUse ??= used()).Contains(name.Value.Address))
                _names.TryRemove(name);                                     // (this address alone, not one that a lookup put there meanwhile)
        }
        return !_names.IsEmpty;
    }

    /// <summary>Forgets a name's address after nobody could connect to it: the next request looks it up again (a server
    /// that moved, a name whose address changed) instead of failing for the rest of the minute. (C5) Where the name server says nothing then, that request tries it all the same.</summary>
    /// <param name="name">The host name.</param>
    internal void Forget(string name)
    {
        if (_names.TryGetValue(name, out var kept))
            kept.End();
    }

    /// <summary>(C5) Ends the minute of a name's address after a request failed that had reached it. The server may be going, so who has to connect asks where it is now; and it may have failed that request alone, so who finds a connection open goes on
    /// over it, with the lookup beside. .NET's handler, which asks where it connects, does either without being told.</summary>
    /// <param name="name">The host name.</param>
    /// <remarks>Until 2026-12-25 every failure forgot the address: one answer that broke a rule had all requests to that name wait for the name server, 1.8 seconds where that was out, though their connections were open.</remarks>
    internal void Doubt(string name)
    {
        if (_names.TryGetValue(name, out var kept))
            kept.Doubt(_clock());
    }
}

/// <summary>(C5) An address that a name resolved to, and until when it is used.</summary>
/// <param name="address">It.</param>
/// <param name="since">When it became the name's, by the clock of its <see cref="HostResolver"/>, in milliseconds.</param>
/// <param name="until">When it stops being used, by the same clock.</param>
/// <remarks>Whoever made something of it - an origin, and so the pool that is found by that - asks this object whether it still counts. So an address that a lookup found again stays the same object, and one that nobody could connect to is over for everybody at once.</remarks>
internal sealed class KeptAddress(IPAddress address, long since, long until)
{
    /// <summary>What <see cref="_until"/> says of an address that is over for good.</summary>
    private const long Forgotten = long.MinValue;

    /// <summary>What <see cref="_over"/> says of an address that was used since anybody looked.</summary>
    private const long Used = long.MaxValue;

    /// <summary>When it stops being used; <see cref="Forgotten"/> once it was.</summary>
    private long _until = until;

    /// <summary><see cref="Since"/>.</summary>
    private long _since = since;

    /// <summary>When <see cref="IsLeft"/> found it over, and nobody gave it time since; else <see cref="Used"/>.</summary>
    private long _over = Used;

    /// <summary>The address.</summary>
    internal IPAddress Address { get; } = address;

    /// <summary>When an answer last had it in the first place.</summary>
    internal long Since => Volatile.Read(ref _since);

    /// <summary>Nobody could connect to it, or another lookup brought another one: it is not used any more, whatever comes.</summary>
    internal bool IsForgotten => Volatile.Read(ref _until) == Forgotten;

    /// <summary>Whether it is used still.</summary>
    /// <param name="now">The time, by the same clock.</param>
    /// <returns>False once its time is over, or once it was forgotten (<see cref="End"/>).</returns>
    internal bool Holds(long now) => now < Volatile.Read(ref _until);

    /// <summary>Gives it more time, unless it was forgotten: of several who come at once, one does.</summary>
    /// <param name="now">The time, by the same clock.</param>
    /// <param name="until">Until when it is used.</param>
    /// <param name="evenBefore">Also where its time is not over yet; else that is somebody else's doing, and enough.</param>
    /// <param name="asFirst">An answer had it in the first place just now.</param>
    /// <returns>True: it is used until then, by this call.</returns>
    internal bool TryRenew(long now, long until, bool evenBefore = false, bool asFirst = false)
    {
        while (true)
        {
            var before = Volatile.Read(ref _until);
            if (before == Forgotten || (now < before && !evenBefore))
                return false;
            if (Interlocked.CompareExchange(ref _until, until, before) != before)
                continue;
            Volatile.Write(ref _over, Used);                                // (somebody came for it, however long it was over)
            if (asFirst)
                Volatile.Write(ref _since, now);
            return true;
        }
    }

    /// <summary>Whether its time was over already when this was asked a while ago, and nobody gave it more since: whoever asks for its name has not come for as long. Footgun: for the one who sweeps, one call at a time.</summary>
    /// <param name="now">The time, by the same clock.</param>
    /// <param name="ago">How long ago, ms.</param>
    /// <returns>True when nobody will miss it who asks as often as that.</returns>
    internal bool IsLeft(long now, long ago)
    {
        if (Holds(now))
            return false;
        var over = Volatile.Read(ref _over);
        if (over != Used)
            return now - over >= ago;
        // From here on, for one that was forgotten does not say when. (Who gives it time just now may find this written behind that: then it goes a little early the next time, and its name is asked for as at the first.)
        Volatile.Write(ref _over, now);
        return false;
    }

    /// <summary>Ends its time now, for everybody who has it: nobody could connect to it, or another lookup brought another one.</summary>
    internal void End() => Volatile.Write(ref _until, Forgotten);

    /// <summary>Its time is over from now on, as if its minute had passed: it can be given more (<see cref="TryRenew"/>), by whoever goes on with it or by the next lookup. One whose time was over before stays as it is, and so does one that was forgotten.</summary>
    /// <param name="now">The time, by the same clock.</param>
    internal void Doubt(long now)
    {
        for (var before = Volatile.Read(ref _until); now < before; before = Volatile.Read(ref _until))
        {
            // (somebody gave it time just now, or ended it: then that is what is judged. Mutation testing: no test meets the nanoseconds in which that can happen.)
            if (Interlocked.CompareExchange(ref _until, now, before) == before)
                return;
        }
    }
}
