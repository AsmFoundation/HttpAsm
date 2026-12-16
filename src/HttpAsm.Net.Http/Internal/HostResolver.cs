using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C1) A handler's host names resolved to IPv4 addresses, each kept <see cref="Lifetime"/> (a minute, libcurl's DNS
/// cache default) so requests do not resolve their host one by one: the engines pool connections per address, and
/// .NET's own handler resolves only when it opens a connection. A name whose request failed is forgotten
/// (<see cref="Forget"/>), so a server that moved is looked up again at the next request rather than a minute later.
/// </summary>
/// <remarks>
/// Measured before it (2026-12-16, worker1, small's load of 32 requests in flight): the workers engine resolving
/// <c>localhost</c> for every request cost 110 us a request against 27 us for <c>127.0.0.1</c> - the lookup alone 83 us,
/// 3.4 times SocketsHttpHandler's whole request (32 us, by name or by address). Thread-safe: concurrent first requests
/// for one name may each resolve it once (the last answer is kept); no lock is held across a lookup.
/// </remarks>
/// <param name="resolve">The lookup (name, token) to the name's addresses: Dns.GetHostAddressesAsync for IPv4 by default;
/// a test's own otherwise.</param>
/// <param name="clock">Milliseconds of a monotonic clock: Environment.TickCount64 by default; a test's own otherwise.</param>
internal sealed class HostResolver(Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null, Func<long>? clock = null)
{
    /// <summary>How long a resolution is kept: a minute, as libcurl's DNS cache keeps one (CURLOPT_DNS_CACHE_TIMEOUT's
    /// default; Java keeps 30 s). A name's change of address reaches new requests within it, or at once after a
    /// failure (<see cref="Forget"/>).</summary>
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(1);

    /// <summary>The lookup.</summary>
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _resolve =
        resolve ?? (static (name, token) => Dns.GetHostAddressesAsync(name, AddressFamily.InterNetwork, token));

    /// <summary>The clock.</summary>
    private readonly Func<long> _clock = clock ?? (static () => Environment.TickCount64);

    /// <summary>Each name's address and when it stops being used (the clock's milliseconds).</summary>
    private readonly ConcurrentDictionary<string, (IPAddress Address, long Until)> _names = new(StringComparer.Ordinal);

    /// <summary>A name's first IPv4 address: the kept one while it lasts, else a new lookup's (then kept).</summary>
    /// <param name="name">The host name (a URI's IdnHost: A-labels).</param>
    /// <param name="cancellationToken">Cancels a lookup.</param>
    /// <returns>The address.</returns>
    /// <exception cref="HttpRequestException">The name did not resolve.</exception>
    /// <exception cref="NotSupportedException">The name has no IPv4 address (IPv6 is not served yet).</exception>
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
            throw new HttpRequestException($"The name '{name}' did not resolve: {e.Message}", e);
        }
        var address = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                      ?? throw new NotSupportedException($"'{name}' has no IPv4 address; HttpAsmHandler connects over IPv4 for now.");
        _names[name] = (address, now + (long)Lifetime.TotalMilliseconds);
        return address;
    }

    /// <summary>Forgets a name's address after a request to it failed: the next request looks it up again (a server
    /// that moved, a name whose address changed) instead of failing for the rest of the minute.</summary>
    /// <param name="name">The host name.</param>
    internal void Forget(string name) => _names.TryRemove(name, out _);
}
