// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Buffers;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Unicode;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) The stage that goes where a 3xx answer leads: while the answer names another place, the request is changed as .NET's handler changes it and
/// sent there, as often as <see cref="HttpAsmClientOptions.MaxRedirects"/> allows; the first answer that is no such one is the caller's. It is in
/// the chain only where redirects are followed.
/// </summary>
/// <remarks>
/// <para>
/// Where a Location leads and what the next request is, the library decides (httpasm_redirect_next, httpasm_redirect_keeps: RFC 9110 15.4). A redirect it does
/// not follow is not an error: the 3xx is handed back as it came, its Location the caller's to read, as .NET's handler hands back the ones it does not follow.
/// </para>
/// <para>
/// It departs from .NET's in what it does not follow or send, each for the caller's safety: a Location with a user before its host, or with another scheme than http and
/// https, is handed back, where .NET's handler goes there; and the program's own Host, Cookie, Referer and Origin fields stay behind at another origin, where .NET's
/// sends them along. And in the small print of addresses: a letter in Latin-1, a percent-encoded host, the zone of a link-local address. HttpClientRedirectTests holds both handlers to each.
/// </para>
/// </remarks>
internal sealed class RedirectHandler : HttpMessageHandlerStage
{
    /// <summary>The stage that sends each hop: the credentials', or the connection's.</summary>
    private readonly HttpMessageHandlerStage _innerHandler;

    /// <summary>As many are followed for one request, 1 or more.</summary>
    private readonly int _maxAutomaticRedirections;

    /// <summary>Whether the handler's credentials stop at the first redirect (<see cref="RequestMarks.CredentialsWithheld"/>).</summary>
    private readonly bool _disableAuthOnRedirect;

    /// <summary>The engine's pools, held for all the hops of a request; null where somebody around this stage does.</summary>
    private readonly OriginPools? _pools;

    /// <summary>The texts and the room of one redirect are on the stack up to this many octets: enough for a request's URI and a Location of some 500 octets together.</summary>
    private const int OnStack = 2048;

    /// <summary>A stage around another one.</summary>
    /// <param name="maxAutomaticRedirections">As many are followed for one request; 1 or more. (For the library 0 means 50, so a handler that follows none has no such stage.)</param>
    /// <param name="innerHandler">Sends each hop.</param>
    /// <param name="disableAuthOnRedirect">Whether the handler's credentials are for the first hop alone: so where they name no place, being no
    /// <see cref="CredentialCache"/>, and would answer whatever server a redirect leads to.</param>
    /// <param name="pools">The engine's pools, which <see cref="SendAsync"/> holds from the first hop to the last: a handler that is disposed between two of them still has an engine for the next one. Null where whoever sends holds them by himself,
    /// as the connection's stage does that has an <see cref="AnswerStage"/> above it.</param>
    public RedirectHandler(int maxAutomaticRedirections, HttpMessageHandlerStage innerHandler, bool disableAuthOnRedirect, OriginPools? pools = null)
    {
        Debug.Assert(innerHandler != null);
        Debug.Assert(maxAutomaticRedirections > 0);

        _maxAutomaticRedirections = maxAutomaticRedirections;
        _innerHandler = innerHandler;
        _disableAuthOnRedirect = disableAuthOnRedirect;
        _pools = pools;
    }

    /// <inheritdoc/>
    /// <remarks>
    /// <para>
    /// The caller's own message is changed, as .NET's handler changes it: afterwards <see cref="HttpRequestMessage.RequestUri"/> is the last place asked, a POST that became a GET says so and
    /// has no content any more, and the fields that did not go along are gone from its headers.
    /// </para>
    /// <para>
    /// Content that goes again (307, 308) is written by the same <see cref="HttpContent"/> a second time. Footgun, .NET's own: one that can be read only once - a <see cref="StreamContent"/> over
    /// a stream without seeking - fails there, with the redirect's answer already gone.
    /// </para>
    /// </remarks>
    internal override async ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
    {
        _pools?.Enter();
        try
        {
            HttpResponseMessage response = await _innerHandler.SendAsync(request, async, cancellationToken).ConfigureAwait(false);
            return MayLeadOn(response.StatusCode) ? await FollowAsync(request, response, async, cancellationToken).ConfigureAwait(false) : response;
        }
        finally
        {
            _pools?.LetGo();
        }
    }

    /// <summary>Goes where an answer leads, and on from there: the stage's work, begun with an answer that somebody else waited for (<see cref="AnswerStage"/>).</summary>
    /// <param name="request">The request that was answered; changed as <see cref="SendAsync"/> says.</param>
    /// <param name="response">Its answer; disposed once another one takes its place.</param>
    /// <param name="async">As <see cref="SendAsync"/> takes it.</param>
    /// <param name="cancellationToken">Cancels a later hop.</param>
    /// <returns>The first answer that leads nowhere, or that is not followed.</returns>
    /// <exception cref="HttpRequestException">A later hop failed; the answer that led there is gone.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    internal async ValueTask<HttpResponseMessage> FollowAsync(HttpRequestMessage request, HttpResponseMessage response, bool async, CancellationToken cancellationToken)
    {
        uint redirectCount = 0;
        Uri? redirectUri;
        while ((redirectUri = GetUriForRedirect(request, response, redirectCount, out RedirectNextFlags next)) != null)
        {
            redirectCount++;

            // Before the next hop, for that may need the connection: what is left of this answer's content is read and dropped, within the handler's limits.
            response.Dispose();

            // Set up for the redirect
            ClearHeaders(request.Headers, next);
            request.RequestUri = redirectUri;
            if ((next & RedirectNextFlags.Bare) != 0)
            {
                request.Method = HttpMethod.Get;
                request.Content = null;
            }

            if (_disableAuthOnRedirect)
            {
                request.Options.Set(RequestMarks.CredentialsWithheld, true);
            }

            // Issue the redirected request. (Not where nobody waits for it any more: HttpConnectionHandler asks the token before every sending.)
            response = await _innerHandler.SendAsync(request, async, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    /// <summary>Whether answers of a status may lead on: the six of RFC 9110 15.4 that .NET's handler follows. What becomes of one is <see cref="GetUriForRedirect"/>'s to say.</summary>
    /// <param name="status">The status.</param>
    /// <returns>True for 300, 301, 302, 303, 307 and 308.</returns>
    internal static bool MayLeadOn(HttpStatusCode status) => status is HttpStatusCode.MultipleChoices or HttpStatusCode.Moved or HttpStatusCode.Found or HttpStatusCode.SeeOther
        or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    /// <summary>Where an answer sends its request next. Most answers cost it one look at their status.</summary>
    /// <param name="request">The request that was answered, as it was sent.</param>
    /// <param name="response">Its answer.</param>
    /// <param name="redirectCount">The redirects followed for this request before this one.</param>
    /// <param name="next">What the next request is; 0 where there is none.</param>
    /// <returns>The next URI, with the request's fragment where the Location has none; null: the answer is the caller's.</returns>
    private unsafe Uri? GetUriForRedirect(HttpRequestMessage request, HttpResponseMessage response, uint redirectCount, out RedirectNextFlags next)
    {
        next = 0;
        if (!MayLeadOn(response.StatusCode))
        {
            return null;
        }

        if (!response.Headers.NonValidated.TryGetValues("Location", out HeaderStringValues locations))
        {
            return null;
        }

        string first = "";
        foreach (string value in locations)
        {
            first = value;
            break;                                                  // (a second one says nothing: RFC 9110 5.3 lets a server send one)
        }

        // The octets as the server sent them, never through Uri: its Latin-1 letter goes back to it as one octet, as browsers send it.
        byte[] location = ResponseBuilder.LocationOctets(response, first);
        Uri requestUri = request.RequestUri!;
        string host = HttpConnectionHandler.HostOf(requestUri);
        int most = requestUri.Scheme.Length + "://".Length + host.Length + ":65535".Length + requestUri.PathAndQuery.Length + requestUri.Fragment.Length;
        int size = most + Native.UriRoom(most, location.Length);
        byte[]? rented = null;
        Span<byte> buffer = size <= OnStack ? stackalloc byte[OnStack] : (rented = ArrayPool<byte>.Shared.Rent(size));
        try
        {
            int length = WriteText(requestUri, host, buffer);
            fixed (byte* text = buffer)
            fixed (byte* from = location)
            {
                var redirect = new HttpAsmRedirect
                {
                    Uri = text,
                    UriLength = (uint)length,
                    Location = from,
                    LocationLength = (uint)location.Length,
                    Next = text + length,
                    NextCapacity = (uint)(size - length),
                    Status = (ushort)response.StatusCode,
                    Method = RequestScratch.MethodIdOf(request.Method),
                    Followed = redirectCount,
                    Most = (uint)_maxAutomaticRedirections,
                };
                if (Native.RedirectNext(&redirect) != RedirectAnswer.Follow)
                {
                    return null;
                }

                next = redirect.NextFlags;
                Uri? nextUri = UriOf(buffer.Slice(length, (int)redirect.NextLength), redirect, requestUri);
                // The library compares hosts by their octets, and knows neither IDNA nor an address's other forms: a server that writes its own name "bücher.example", where the request said "xn--bcher-kva.example", sends
                // nobody away, and the fields that are its origin's go along.
                if ((next & RedirectNextFlags.Crosses) != 0 && nextUri is not null
                    && nextUri.Scheme == requestUri.Scheme && nextUri.Port == requestUri.Port && HttpConnectionHandler.HostOf(nextUri) == host)
                {
                    next &= ~RedirectNextFlags.Crosses;
                }

                return nextUri;
            }
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    /// <summary>Writes a request's URI as the library takes it: every octet one that a URI may hold, its host as it is sent. (<see cref="Uri.AbsoluteUri"/> keeps an IDN's own letters.)</summary>
    /// <param name="uri">The URI; http or https. A user in it is left out: no redirect takes one along.</param>
    /// <param name="host">Its host (<see cref="HttpConnectionHandler.HostOf"/>).</param>
    /// <param name="to">Receives the text, with the fragment; as long as its parts, with 6 octets for a port.</param>
    /// <returns>The octets written.</returns>
    /// <remarks>Its parts one by one: the exchange has asked the URI for each of them already, and a string of them all would be made for this alone.</remarks>
    private static int WriteText(Uri uri, string host, Span<byte> to)
    {
        int length = Encoding.Latin1.GetBytes(uri.Scheme, to);
        "://"u8.CopyTo(to[length..]);
        length += "://"u8.Length;
        length += Encoding.Latin1.GetBytes(host, to[length..]);
        if (!uri.IsDefaultPort)
        {
            to[length++] = (byte)':';
            uri.Port.TryFormat(to[length..], out int digits, default, CultureInfo.InvariantCulture);
            length += digits;
        }

        length += Encoding.Latin1.GetBytes(uri.PathAndQuery, to[length..]);
        return length + Encoding.Latin1.GetBytes(uri.Fragment, to[length..]);
    }

    /// <summary>The next URI as .NET holds one.</summary>
    /// <param name="next">Its octets, as the library wrote them.</param>
    /// <param name="redirect">Where its host is among them.</param>
    /// <param name="requestUri">The answered request's URI.</param>
    /// <returns>The URI; null for one whose host <see cref="Uri"/> does not take ("a!b"), or has no name for (<see cref="HttpConnectionHandler.HostOrNull"/>), which no name lookup could find: the answer is the caller's then.</returns>
    private static Uri? UriOf(ReadOnlySpan<byte> next, in HttpAsmRedirect redirect, Uri requestUri)
    {
        ReadOnlySpan<byte> host = next.Slice((int)redirect.Authority, (int)redirect.HostLength);
        string? named = null;
        if ((redirect.NextFlags & RedirectNextFlags.EncodedHost) != 0)
        {
            named = Decoded(host);
        }
        else if ((redirect.NextFlags & RedirectNextFlags.Crosses) == 0 && requestUri.HostNameType == UriHostNameType.IPv6)
        {
            // The same place again: a link-local address keeps the zone of the program's own URI, which no request says (HostOf) and without which there is no way there.
            named = $"[{requestUri.DnsSafeHost}]";
        }

        string text = named is null
            ? Encoding.ASCII.GetString(next)
            : $"{Encoding.ASCII.GetString(next[..(int)redirect.Authority])}{named}{Encoding.ASCII.GetString(next[(int)(redirect.Authority + redirect.HostLength)..])}";
        // (The name is asked for here, where the answer is still there to be handed back: the next hop would find out with it gone. It costs nothing, for the URI keeps it.)
        return Uri.TryCreate(text, UriKind.Absolute, out Uri? uri) && HttpConnectionHandler.HostOrNull(uri) is not null ? uri : null;
    }

    /// <summary>A host without its percent-encodings, for <see cref="Uri"/> to make A-labels of: servers write "http://bücher.example/" into a Location, and the library, which knows
    /// no IDNA, encodes what no URI may hold.</summary>
    /// <param name="host">The host's octets, each "%" of them before two hexadecimal digits.</param>
    /// <returns>The host; its octets read as UTF-8, or where they are none as Latin-1, as .NET's handler reads a Location.</returns>
    private static string Decoded(ReadOnlySpan<byte> host)
    {
        byte[] octets = new byte[host.Length];
        int length = 0;
        for (int i = 0; i < host.Length; i++)
        {
            byte octet = host[i];
            if (octet == '%')
            {
                octet = byte.Parse(host.Slice(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                i += 2;
            }

            octets[length++] = octet;
        }

        ReadOnlySpan<byte> decoded = octets.AsSpan(0, length);
        return (Utf8.IsValid(decoded) ? Encoding.UTF8 : Encoding.Latin1).GetString(decoded);
    }

    /// <summary>Takes the fields that do not go with the next request out of the message: credentials always (whoever holds them adds them again where they are due), what belongs to an origin at another
    /// one, what describes content from a request that became a GET.</summary>
    /// <param name="headers">The message's headers. Its content's own go or stay with the content.</param>
    /// <param name="next">What the next request is.</param>
    private static unsafe void ClearHeaders(HttpRequestHeaders headers, RedirectNextFlags next)
    {
        var redirect = new HttpAsmRedirect { NextFlags = next };
        List<string>? left = null;
        Span<byte> room = stackalloc byte[64];                              // (a longer name than any known one)
        foreach (KeyValuePair<string, HeaderStringValues> header in headers.NonValidated)
        {
            Span<byte> octets = header.Key.Length <= room.Length ? room : new byte[header.Key.Length];
            Encoding.ASCII.GetBytes(header.Key, octets);                    // (HttpHeaders takes no name that is not a token)
            fixed (byte* name = octets)
            {
                if (Native.RedirectKeeps(&redirect, name, (nuint)header.Key.Length) == 0)
                {
                    (left ??= []).Add(header.Key);                          // (removed below: a collection that is walked does not change)
                }
            }
        }

        if (left is not null)
        {
            foreach (string name in left)
            {
                headers.Remove(name);
            }
        }
    }
}
