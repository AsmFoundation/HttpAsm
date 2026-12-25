using System.Globalization;
using System.Text;
using System.Text.Json.Serialization;

namespace HttpAsm.Net.Http;

/// <summary>
/// (M5's client, C5) One cookie as <see cref="HttpAsmCookies"/> tells it and takes it: all that a store knows of one, so that what was saved and loaded again behaves as
/// it did. A copy: changing one (<c>cookie with { Value = "..." }</c>) changes nothing in a store until it is added there.
/// </summary>
/// <param name="Name">Its name: with <paramref name="Domain"/> and <see cref="Path"/> what a store knows it by. "a" and "A" are two cookies.</param>
/// <param name="Value">Its value as it goes out, quotes included where a server wrote some. A character is an octet, as in every header field .NET reads: a value that came in UTF-8
/// reads as its octets do in Latin-1.</param>
/// <param name="Domain">The host it is for: a name, an IP address (IPv6 with or without its brackets); no scheme, no port - cookies see neither -, and no "." before it.</param>
/// <remarks>
/// It is no <see cref="System.Net.Cookie"/>, for that type cannot say whether a cookie is its host's alone: whoever saves and loads a session with it sends the session to every host below that
/// one from then on. And a program that deletes a cookie by its <c>Expired = true</c> would compile against copies, and delete nothing.
/// </remarks>
public sealed record HttpAsmCookie(string Name, string Value, string Domain)
{
    /// <summary>Requests to this path and those below it carry the cookie; "/", the default, is every one. Octet for octet: "/a" is not "/A".</summary>
    public string Path { get; init; } = "/";

    /// <summary>Whether it is for <see cref="Domain"/> alone, the default, as a cookie that a server sets without a Domain. False: for the hosts below it too.</summary>
    /// <remarks>A Domain of one label ("localhost") has nobody below it that it could speak for: a store holds such a cookie for its host alone, whatever this says.</remarks>
    public bool HostOnly { get; init; } = true;

    /// <summary>Whether it goes over https alone. False by default, as for a server: set it for anything that must not be read on the way.</summary>
    public bool Secure { get; init; }

    /// <summary>What a server said for browsers: not for a page's scripts. A handler has none, so it changes nothing here, and is kept for whoever has some.</summary>
    public bool HttpOnly { get; init; }

    /// <summary>What a server said for browsers of requests that another site's page makes. Told, never judged: only who has a page open knows whose request it is.</summary>
    public HttpAsmSameSite SameSite { get; init; }

    /// <summary>When it is over; null, the default: with its session, whenever the program says that this ends (<see cref="HttpAsmCookies.ClearSession"/>).</summary>
    public DateTimeOffset? Expires { get; init; }

    /// <summary>When it was made; null for one that a program makes: when it is added. Of two cookies for one path the older goes out first, so a saved cookie
    /// brings this along.</summary>
    public DateTimeOffset? Created { get; init; }

    /// <summary>When a request last carried it, or it came, to the second; null for one that a program makes: when it is added. The one that was not used for longest goes first when a
    /// store is full.</summary>
    public DateTimeOffset? LastUsed { get; init; }

    /// <summary>All of it but the value, whose length alone is told: a cookie in a log is a session in a log.</summary>
    /// <returns>"sid=(32 characters); Domain=shop.example; Path=/; Secure; HttpOnly", without a Domain's reach where it is the host's alone: "HostOnly" says so.</returns>
    public override string ToString()
    {
        StringBuilder text = new StringBuilder().Append(CultureInfo.InvariantCulture, $"{Name}=({Value?.Length ?? 0} characters); Domain={Domain}; Path={Path}");
        if (HostOnly)
        {
            text.Append("; HostOnly");
        }

        if (Secure)
        {
            text.Append("; Secure");
        }

        if (HttpOnly)
        {
            text.Append("; HttpOnly");
        }

        if (SameSite != HttpAsmSameSite.Unspecified)
        {
            text.Append(CultureInfo.InvariantCulture, $"; SameSite={SameSite}");
        }

        if (Expires is { } expires)
        {
            text.Append(CultureInfo.InvariantCulture, $"; Expires={expires.UtcDateTime:R}");
        }

        return text.ToString();
    }
}

/// <summary>
/// (M5's client, C5) A cookie's SameSite attribute (<see cref="HttpAsmCookie.SameSite"/>). In JSON it has these names, so that a saved cookie reads as a server
/// wrote it.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<HttpAsmSameSite>))]
public enum HttpAsmSameSite
{
    /// <summary>The server said nothing, or a word that is none of the three.</summary>
    Unspecified,

    /// <summary>With another site's links, not with its forms or pictures: what browsers take for a cookie without the attribute.</summary>
    Lax,

    /// <summary>With requests of the cookie's own site alone.</summary>
    Strict,

    /// <summary>With any site's requests.</summary>
    None,
}
