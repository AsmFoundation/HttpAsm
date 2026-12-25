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
/// Measured before it (2026-12-16, worker1, small's load of 32 requests in flight): the workers engine resolving
/// <c>localhost</c> for every request cost 110 us a request against 27 us for <c>127.0.0.1</c> - the lookup alone 83 us,
/// 3.4 times SocketsHttpHandler's whole request (32 us, by name or by address). Thread-safe: concurrent first requests
/// for one name may each resolve it once (the last answer is kept); no lock is held across a lookup. IPv4 is kept first
/// for a name that has both, as before IPv6 was served (no Happy Eyeballs: one address a name, each family's connections
/// pooled apart); IPv6 serves IPv6 literals and the names that have nothing else.
/// </remarks>
/// <param name="resolve">The lookup (name, token) to the name's addresses: Dns.GetHostAddressesAsync for both families by
/// default; a test's own otherwise.</param>
/// <param name="clock">Milliseconds of a monotonic clock: Environment.TickCount64 by default; a test's own otherwise.</param>
internal sealed class HostResolver(Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null, Func<long>? clock = null)
{
    /// <summary>How long a resolution is kept: a minute, as libcurl's DNS cache keeps one (CURLOPT_DNS_CACHE_TIMEOUT's
    /// default; Java keeps 30 s). A name's change of address reaches new requests within it, or at once after a
    /// failure (<see cref="Forget"/>).</summary>
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(1);

    /// <summary>The lookup.</summary>
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve =
        resolve ?? (static (name, token) => Dns.GetHostAddressesAsync(name, AddressFamily.Unspecified, token));

    /// <summary>The clock.</summary>
    private readonly Func<long> _clock = clock ?? (static () => Environment.TickCount64);

    /// <summary>Each name's address and when it stops being used (the clock's milliseconds).</summary>
    private readonly ConcurrentDictionary<string, (IPAddress Address, long Until)> _names = new(StringComparer.Ordinal);

    /// <summary>A name's first IPv4 address, or its first IPv6 one when it has no IPv4 address: the kept one while it
    /// lasts, else a new lookup's (then kept).</summary>
    /// <param name="name">The host name (a URI's IdnHost: A-labels).</param>
    /// <param name="cancellationToken">Cancels a lookup.</param>
    /// <returns>The address.</returns>
    /// <exception cref="HttpRequestException">The name did not resolve, or resolved to no IPv4 or IPv6 address, or is longer than any name is.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    internal async ValueTask<IPAddress> ResolveAsync(string name, CancellationToken cancellationToken)
    {
        var now = _clock();
        if (_names.TryGetValue(name, out var kept) && now < kept.Until)
            return kept.Address;
        IPAddress[] addresses;
        try
        {
            addresses = await _resolve(name, cancellationToken).ConfigureAwait(false);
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
        _names[name] = (address, now + (long)Lifetime.TotalMilliseconds);
        return address;
    }

    /// <summary>Forgets a name's address after a request to it failed: the next request looks it up again (a server
    /// that moved, a name whose address changed) instead of failing for the rest of the minute.</summary>
    /// <param name="name">The host name.</param>
    internal void Forget(string name) => _names.TryRemove(name, out _);
}
