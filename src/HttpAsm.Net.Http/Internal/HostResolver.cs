using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C1) A handler's host names resolved to an address - the first IPv4 one, or (2026-12-18, the owner's "one address
/// type everywhere") the first IPv6 one of a name that has no IPv4 address - each kept <see cref="Lifetime"/> (a
/// minute, libcurl's DNS cache default) so requests do not resolve their host one by one: the engines pool connections
/// per address, and .NET's own handler resolves only when it opens a connection. A name whose request failed is
/// forgotten (<see cref="Forget"/>), so a server that moved is looked up again at the next request rather than a minute
/// later.
/// </summary>
/// <remarks>
/// <para>
/// Measured before it (2026-12-16, worker1, small's load of 32 requests in flight): the workers engine resolving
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
/// (C5) A name server that is out takes nothing away from a program whose connections stand, as with .NET's handler, which would not even ask it: the address of before goes on being used, by the rules of <see cref="KeptAsync"/>.
/// </para>
/// </remarks>
/// <param name="resolve">The lookup (name, token) to the name's addresses: Dns.GetHostAddressesAsync for both families by
/// default; a test's own otherwise. (C5) Its token is never cancelled: a lookup is for whoever asks for the name, not for the request alone that began it.</param>
/// <param name="clock">Milliseconds of a monotonic clock: Environment.TickCount64 by default; a test's own otherwise.</param>
/// <param name="limit">(C5) See <see cref="Limit"/>; null: none.</param>
internal sealed class HostResolver(Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null, Func<long>? clock = null, TimeSpan? limit = null)
{
    /// <summary>(C5) How long a request waits for the lookup of a name that has no address yet: the handler's <see cref="HttpAsmClientOptions.ConnectTimeout"/>, for the lookup is where the way to a server begins, and .NET's handler counts it in. (Until 2026-12-25 nothing
    /// bounded it but the system's resolver, which gives a name server that says nothing ten seconds and more.)</summary>
    internal TimeSpan Limit { get; } = limit ?? Timeout.InfiniteTimeSpan;

    /// <summary>How long a resolution is kept: a minute, as libcurl's DNS cache keeps one (CURLOPT_DNS_CACHE_TIMEOUT's
    /// default; Java keeps 30 s). A name's change of address reaches new requests within it, or at once after a
    /// failure (<see cref="Forget"/>).</summary>
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(1);

    /// <summary>(C5) How long a request waits for the lookup of a name that has an address already, whose time is over: 250 ms, what a client gives one address before it tries the next (RFC 8305 8). A name server that answers takes less; one that is out says nothing for many
    /// seconds, and meanwhile the address of before does. A test sets its own.</summary>
    internal TimeSpan Patience { get; init; } = TimeSpan.FromMilliseconds(250);

    /// <summary>The lookup.</summary>
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve =
        resolve ?? (static (name, token) => Dns.GetHostAddressesAsync(name, AddressFamily.Unspecified, token));

    /// <summary>The clock.</summary>
    private readonly Func<long> _clock = clock ?? (static () => Environment.TickCount64);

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

    /// <summary>(C5) The same for a caller that makes something of the address and keeps that: as long as <see cref="Holds"/> says so of what this returns, a lookup would bring the same.</summary>
    /// <param name="name">The host name (a URI's IdnHost: A-labels).</param>
    /// <param name="cancellationToken">Ends this caller's waiting. The lookup goes on, for others may wait for it, and the next request will.</param>
    /// <returns>The address, with the time it is kept for.</returns>
    /// <exception cref="HttpRequestException">As <see cref="ResolveAsync"/>.</exception>
    /// <exception cref="OperationCanceledException">As <see cref="ResolveAsync"/>.</exception>
    /// <remarks>
    /// (C5) Where an address was there before, a name server that has nothing to say of it - it cannot be reached, it fails, it takes longer than <see cref="Patience"/> - leaves it as it was, for another <see cref="Lifetime"/>: requests go on over the connections that
    /// they have (RFC 8767's reason to serve stale data; .NET's handler asks for a name where it connects, and at no other time). What the name server does say is taken as soon as it comes, late as well: another address, or that there is no such name.
    /// </remarks>
    internal async ValueTask<KeptAddress> KeptAsync(string name, CancellationToken cancellationToken)
    {
        while (true)
        {
            if (_names.TryGetValue(name, out var kept) && kept.Holds(_clock()))
                return kept;
            var lookup = LookUp(name);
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
                // For everybody, so that nobody else waits in the next minute; one of those who waited does it.
                var on = new KeptAddress(kept.Address, _clock() + (long)Lifetime.TotalMilliseconds);
                if (_names.TryUpdate(name, on, kept))
                    return on;
            }
        }
    }

    /// <summary>(C5) Whether a lookup failed without a word on the name, rather than with the word that there is none.</summary>
    /// <param name="failure">What the lookup threw.</param>
    /// <returns>True where the name server was out, or this machine's way to it.</returns>
    private static bool SaysNothing(Exception failure) =>
        failure is HttpRequestException { InnerException: SocketException { SocketErrorCode: not (SocketError.HostNotFound or SocketError.NoData) } };

    /// <summary>(C5) The lookup of a name: the one under way, or a new one.</summary>
    /// <param name="name">The name.</param>
    /// <returns>It, begun; what it brings is kept already when it ends.</returns>
    private Task<KeptAddress> LookUp(string name)
    {
        lock (_lookups)
        {
            if (_lookups.TryGetValue(name, out var begun))
                return begun;
            // One may have ended between the caller's look and this one: what it brought is there.
            if (_names.TryGetValue(name, out var kept) && kept.Holds(_clock()))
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
            var found = new KeptAddress(address, now + (long)Lifetime.TotalMilliseconds);
            // (What was there may have been given another minute meanwhile, while this lookup took its time: that is over now.)
            _names.AddOrUpdate(name, found, (_, before) =>
            {
                before.End();
                return found;
            });
            return found;
        }
        catch (Exception e) when (!SaysNothing(e))
        {
            // There is no such name any more, or no address of it that anybody could go to: what was known before is wrong now.
            if (_names.TryRemove(name, out var gone))
                gone.End();
            throw;
        }
        finally
        {
            lock (_lookups)
                _lookups.Remove(name);
        }
    }

    /// <summary>(C5) Whether an address is still the one that requests go to: its minute is not over, and nobody forgot it.</summary>
    /// <param name="kept">What <see cref="KeptAsync"/> returned.</param>
    /// <returns>False: look the name up again.</returns>
    internal bool Holds(KeptAddress kept) => kept.Holds(_clock());

    /// <summary>
    /// (C5) Lets go of the addresses that nobody needs any more, which nobody else would take away: those whose time has been over, or that were forgotten, for another <see cref="Lifetime"/>, and at which the engine has nothing. Where it has something, requests go on over that, and the
    /// address stays known for them, however long the name server is out (<see cref="KeptAsync"/>). A name whose address went is asked for as at the first time.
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

    /// <summary>Forgets a name's address after a request to it failed: the next request looks it up again (a server
    /// that moved, a name whose address changed) instead of failing for the rest of the minute. (C5) Where the name server says nothing then, that request tries it all the same.</summary>
    /// <param name="name">The host name.</param>
    internal void Forget(string name)
    {
        if (_names.TryGetValue(name, out var kept))
            kept.End();
    }
}

/// <summary>(C5) An address that a name resolved to, and until when it is used.</summary>
/// <param name="address">It.</param>
/// <param name="until">When it stops being used, by the clock of its <see cref="HostResolver"/>, in milliseconds.</param>
internal sealed class KeptAddress(IPAddress address, long until)
{
    /// <summary>When it stops being used; the beginning of time once it was forgotten.</summary>
    private long _until = until;

    /// <summary>(C5) When <see cref="IsLeft"/> found it over for the first time; null while it is used.</summary>
    private long? _over;

    /// <summary>The address.</summary>
    internal IPAddress Address { get; } = address;

    /// <summary>Whether it is used still.</summary>
    /// <param name="now">The time, by the same clock.</param>
    /// <returns>False once its time is over, or once it was forgotten (<see cref="End"/>).</returns>
    internal bool Holds(long now) => now < Volatile.Read(ref _until);

    /// <summary>(C5) Whether its time was over already when this was asked a while ago, and is still: whoever asks for its name then has not come for as long. Footgun: for the one who sweeps, one call at a time.</summary>
    /// <param name="now">The time, by the same clock.</param>
    /// <param name="ago">How long ago, ms.</param>
    /// <returns>True when nobody will miss it who asks as often as that.</returns>
    internal bool IsLeft(long now, long ago)
    {
        if (Holds(now))
            _over = null;
        else
            _over ??= now;                                                  // (from here on, for one that was forgotten does not say when)
        return now - _over >= ago;
    }

    /// <summary>Ends its time now, for everybody who has it: a request to it failed, or another lookup brought another one.</summary>
    internal void End() => Volatile.Write(ref _until, long.MinValue);
}
