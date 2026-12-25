// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Collections.Concurrent;
using System.Net;
using System.Text;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Stages;

/// <summary>(C5) What a place took once, and gets again without asking for it: Basic's credentials, or a Digest session.</summary>
internal sealed class PreAuthCredential
{
    /// <summary>Basic's credentials.</summary>
    /// <param name="basic">What the request that was let in carried.</param>
    /// <param name="authenticated">Its path and query: the space around it is what they are for.</param>
    internal PreAuthCredential(BasicValue basic, byte[] authenticated)
    {
        (Credential, Basic, Place) = (basic.Credential, basic, authenticated);
        var query = authenticated.AsSpan().IndexOf((byte)'?');
        Depth = authenticated.AsSpan(0, query < 0 ? authenticated.Length : query).LastIndexOf((byte)'/') + 1;
    }

    /// <summary>A Digest session.</summary>
    /// <param name="credential">The program's object it was made of.</param>
    /// <param name="session">It, held for this object from now on.</param>
    /// <param name="origin">The origin that gave the challenge ("https://www.example.org").</param>
    internal PreAuthCredential(NetworkCredential credential, DigestSession session, byte[] origin) => (Credential, Session, Place, Depth) = (credential, session, origin, session.Depth);

    /// <summary>The program's object: what is kept is over once the program has another one for this place.</summary>
    internal NetworkCredential Credential { get; }

    /// <summary>Basic's value, for any number of requests, many at once too: it is written anew into each. Null for Digest.</summary>
    internal BasicValue? Basic { get; }

    /// <summary>The Digest session; null for Basic. Footgun: hold it (<see cref="DigestSession.TryHold"/>) before it is used: another request may
    /// be putting a newer one in its place.</summary>
    internal DigestSession? Session { get; }

    /// <summary>What <see cref="Covers"/> compares by: Basic's path and query, Digest's origin.</summary>
    internal byte[] Place { get; }

    /// <summary>How deep the space lies that these are for, by which the closer of two is told that both cover a request: the octets of its path, 0 for a whole origin of which no path was named.</summary>
    internal int Depth { get; }

    /// <summary>The scheme's name, by which the program's credentials are looked up.</summary>
    internal string Scheme => Session is null ? "Basic" : "Digest";

    /// <summary>Whether a request at the same origin lies in the space these are for: below the last "/" of the path that was let in (Basic, RFC
    /// 7617 2.2), or in the challenge's domain (Digest, RFC 7616 3.3).</summary>
    /// <param name="target">The request's path and query.</param>
    /// <returns>True when it does. False too for a session that was dropped this moment.</returns>
    internal unsafe bool Covers(ReadOnlySpan<byte> target)
    {
        if (Session is null)
        {
            fixed (byte* authenticated = Place)
            fixed (byte* t = target)
                return Native.BasicCovers(authenticated, (nuint)Place.Length, t, (nuint)target.Length) == 1;
        }
        if (!Session.TryHold())
            return false;
        var covers = Session.Covers(Place, target);
        Session.Release();
        return covers;
    }
}

/// <summary>
/// (C5) What servers took before, by the place that took it: with <see cref="HttpAsmClientOptions.PreAuthenticate"/> for the origins, and always for a
/// proxy (<see cref="ProxyAuthentication"/>). A request to such a place carries it at once, instead of being refused first.
/// </summary>
/// <param name="credentials">The program's credentials.</param>
/// <param name="proxy">The proxy's URI, for a proxy's: all that goes through it is one place, and the request's own URI says nothing of it. Null for the origins'.</param>
/// <remarks>
/// <para>
/// .NET's keeps Basic alone, in each pool of connections; ours Digest too, for a server's nonce does for many requests, where .NET's handler has each of
/// them refused first. A refused one stays, as there, until another is taken in its place: the credentials may be right for the rest of the space.
/// </para>
/// <para>
/// Where the program's credentials are a <see cref="CredentialCache"/>, it is asked at each request whether it still has that object for that place: a
/// program that takes its credentials out - its user logs out - expects them to be sent no more. An <see cref="ICredentials"/> of the program's own is not
/// asked, for its answer may cost something, a question to a person say: it is asked at a challenge alone, as by .NET's handler.
/// </para>
/// <para>
/// Read without a lock: each place has an array that is never changed, only replaced, what was let in last in front. Of several that cover a request those
/// of the closest space go with it, as with .NET's handler: a site whose one folder has users of its own refuses nothing then, in whatever order it is read.
/// </para>
/// </remarks>
internal sealed class PreAuthCredentialCache(ICredentials credentials, Uri? proxy) : IDisposable
{
    /// <summary>The most that one place keeps: past it, what was let in longest ago goes. Only an origin whose every directory has credentials of its
    /// own reaches it.</summary>
    private const int Most = 64;

    /// <summary>The most places that anything is kept of: at the next one all of them are forgotten, and each is asked for its credentials once more. A program reaches it that goes from server to server with one password, and its handler lives as long as it does.
    /// (.NET's keeps them with an origin's connections, and forgets them when those have been idle for a while.)</summary>
    private const int MostPlaces = 1000;

    /// <summary>What tells places apart: the origin as the URI has it, and the Host field by which a request may name another server at the same
    /// address, whose passwords are none of this one's.</summary>
    /// <param name="Scheme">http or https.</param>
    /// <param name="Host">The URI's host.</param>
    /// <param name="Port">Its port.</param>
    /// <param name="Named">The request's own Host field, or null.</param>
    private readonly record struct Origin(string Scheme, string Host, int Port, string? Named);

    /// <summary>What is kept.</summary>
    private readonly ConcurrentDictionary<Origin, PreAuthCredential[]> _cache = new();

    /// <summary>How many places have something: what every request looks at first, for most handlers' servers never took anything, and what <see cref="MostPlaces"/> bounds. (The dictionary's own count takes all of its locks.) Written under the lock.</summary>
    private volatile int _places;

    /// <summary>Held by whoever replaces an array.</summary>
    private readonly Lock _gate = new();

    /// <summary>Its handler was disposed: nothing is kept any more. Under the lock.</summary>
    private bool _over;

    /// <summary>
    /// Its handler is disposed: every Digest session goes now, wiped, for each is as good as the password, and the garbage collector would find it at its own time only. A request on its way holds its own until it is answered, and what it
    /// would keep then goes at once.
    /// </summary>
    public void Dispose()
    {
        lock (_gate)
        {
            _over = true;
            Forget();
        }
    }

    /// <summary>Drops all that is kept, each session wiped once the last request in it has its answer. Under the lock.</summary>
    private void Forget()
    {
        foreach (var place in _cache.Values)
        {
            foreach (var credential in place)
                credential.Session?.Release();
        }
        _cache.Clear();
        _places = 0;
    }

    /// <summary>The place a request goes to.</summary>
    /// <param name="request">The request; may be null for a proxy's, for a CONNECT belongs to none.</param>
    /// <returns>Its origin; the same one for everything that goes through a proxy.</returns>
    private Origin OriginOf(HttpRequestMessage? request) =>
        proxy is not null ? default : new Origin(request!.RequestUri!.Scheme, request.RequestUri.IdnHost, request.RequestUri.Port, request.Headers.Host);

    /// <summary>What may go with a request unasked: what its place took last.</summary>
    /// <param name="request">The request; null for a CONNECT.</param>
    /// <returns>It; null for none - and for a request that has the field already: what a program writes itself is not replaced before the server
    /// refused it. (.NET's handler writes over it.)</returns>
    internal PreAuthCredential? GetCredential(HttpRequestMessage? request)
    {
        if (_places == 0 || !_cache.TryGetValue(OriginOf(request), out var kept)
            || (request is not null && request.Headers.NonValidated.Contains(proxy is not null ? "Proxy-Authorization" : "Authorization")))
            return null;
        if (proxy is not null)
            return kept.Length > 0 && IsStill(kept[0], proxy) ? kept[0] : null;
        var path = request!.RequestUri!.PathAndQuery;
        Span<byte> target = path.Length <= 512 ? stackalloc byte[path.Length] : new byte[path.Length];
        Encoding.ASCII.GetBytes(path, target);
        PreAuthCredential? closest = null;
        foreach (var credential in kept)
        {
            if ((closest is null || credential.Depth > closest.Depth) && credential.Covers(target) && IsStill(credential, request.RequestUri))
                closest = credential;
        }
        return closest;
    }

    /// <summary>Whether the program still has these credentials for a place, where it can be asked without a cost.</summary>
    /// <param name="credential">What was kept.</param>
    /// <param name="place">What they are looked up by: the request's URI, or the proxy's.</param>
    /// <returns>False where its <see cref="CredentialCache"/> has none there any more, or others.</returns>
    private bool IsStill(PreAuthCredential credential, Uri place)
    {
        if (credentials is not CredentialCache cache)
            return true;
        try
        {
            // (By the interface, by which a challenge asks: a class of the program's own that derives from CredentialCache may answer there and nowhere else.)
            return ReferenceEquals(((ICredentials)cache).GetCredential(place, credential.Scheme), credential.Credential);
        }
        catch (InvalidOperationException)
        {
            // Another thread of the program changes the cache this moment, which does not expect that: the request goes without, and a
            // challenge asks again.
            return false;
        }
    }

    /// <summary>Keeps Basic's credentials that let a request in.</summary>
    /// <param name="request">The request; null for a CONNECT.</param>
    /// <param name="basic">What it carried.</param>
    /// <param name="instead">What had gone with the request unasked and was refused, or null: it goes.</param>
    internal void Add(HttpRequestMessage? request, BasicValue basic, PreAuthCredential? instead) =>
        Add(OriginOf(request), new PreAuthCredential(basic, proxy is not null ? [] : Encoding.ASCII.GetBytes(request!.RequestUri!.PathAndQuery)), instead);

    /// <summary>Keeps a Digest session that let a request in.</summary>
    /// <param name="request">The request; null for a CONNECT.</param>
    /// <param name="credential">The credentials it was made of.</param>
    /// <param name="session">It, held for this call; null: the server's proof was wrong, and nothing is kept.</param>
    /// <param name="instead">What had gone with the request unasked and was refused, or null: it goes.</param>
    internal void Add(HttpRequestMessage? request, NetworkCredential credential, DigestSession? session, PreAuthCredential? instead)
    {
        if (session is not null)
            Add(OriginOf(request), new PreAuthCredential(credential, session, proxy is not null ? [] : Encoding.ASCII.GetBytes(TextOf(request!.RequestUri!))), instead);
        else if (instead is not null)
            Replace(OriginOf(request), instead, null);
    }

    /// <summary>An origin as RFC 6454 6.2 writes it, which is how the library compares it with a challenge's domain.</summary>
    /// <param name="uri">A URI of it.</param>
    /// <returns>"https://www.example.org", with the port where it is not the scheme's own.</returns>
    private static string TextOf(Uri uri)
    {
        var host = uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;
        return uri.IsDefaultPort ? $"{uri.Scheme}://{host}" : $"{uri.Scheme}://{host}:{uri.Port}";
    }

    /// <summary>What the answer to a request says of the session that went with it unasked: it stays as it is, or goes on with the server's next
    /// nonce, or is dropped for a proof that is wrong.</summary>
    /// <param name="request">The request; null for a CONNECT.</param>
    /// <param name="kept">What went with it.</param>
    /// <param name="after">The session for the requests to come, held for this call; null: none.</param>
    internal void Learn(HttpRequestMessage? request, PreAuthCredential kept, DigestSession? after)
    {
        if (after is not null && ReferenceEquals(after, kept.Session))
            after.Release();                                                // (nothing new, as from most servers: the cache holds it already)
        else
            Replace(OriginOf(request), kept, after is null ? null : new PreAuthCredential(kept.Credential, after, kept.Place));
    }

    /// <summary>Puts new credentials in front of a place's others, and drops those they are better than: the refused ones, and what is for the same
    /// space.</summary>
    /// <param name="origin">The place.</param>
    /// <param name="credential">The new ones.</param>
    /// <param name="instead">The refused ones, or null.</param>
    private void Add(Origin origin, PreAuthCredential credential, PreAuthCredential? instead)
    {
        lock (_gate)
        {
            if (_over)
            {
                credential.Session?.Release();
                return;
            }
            if (!_cache.TryGetValue(origin, out var before))
            {
                // All at once rather than the oldest alone: that needs no order kept for a bound that hardly any program meets, and costs a place no more than one refusal in a thousand new servers.
                if (_places == MostPlaces)
                    Forget();
                _places++;
                before = [];
            }
            var after = new List<PreAuthCredential>(before.Length + 1) { credential };
            foreach (var other in before)
            {
                if (ReferenceEquals(other, instead) || proxy is not null || after.Count == Most || IsBetter(credential, other))
                    other.Session?.Release();
                else
                    after.Add(other);
            }
            _cache[origin] = [.. after];
        }
    }

    /// <summary>Whether new credentials do for all that older ones do for: the program's same object, for the same space or a wider one.</summary>
    /// <param name="newer">The new ones.</param>
    /// <param name="older">The older ones.</param>
    /// <returns>True when nobody needs the older ones any more.</returns>
    private static bool IsBetter(PreAuthCredential newer, PreAuthCredential older) =>
        ReferenceEquals(newer.Credential, older.Credential)
        && (newer.Session is null
            ? older.Session is null && newer.Covers(older.Place)
            : older.Session is not null && newer.Session.Space == older.Session.Space);

    /// <summary>Replaces what is kept where it stands, or takes it out.</summary>
    /// <param name="origin">The place.</param>
    /// <param name="kept">What is there; another request may have replaced it already, and then that one's word stands.</param>
    /// <param name="with">What takes its place, or null.</param>
    private void Replace(Origin origin, PreAuthCredential kept, PreAuthCredential? with)
    {
        lock (_gate)
        {
            var before = _cache.TryGetValue(origin, out var found) ? found : [];
            var at = Array.IndexOf(before, kept);
            if (at < 0)
            {
                with?.Session?.Release();
                return;
            }
            kept.Session?.Release();
            _cache[origin] = with is null
                ? [.. before[..at], .. before[(at + 1)..]]
                : [.. before[..at], with, .. before[(at + 1)..]];
        }
    }
}
