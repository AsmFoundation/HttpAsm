using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A server's judgement of credentials, for the handler's tests: Basic's decoded, Digest's computed again by the RFC's formulas (<see cref="DigestModel"/>) from what the server knows - the password and its own
/// challenge -, so that a request is let in only where a server written from the RFCs would let it in.
/// </summary>
internal static partial class CredentialCheck
{
    /// <summary>A parameter of a challenge or of credentials: a name, and a quoted value or a bare one.</summary>
    /// <returns>The pattern: groups name, quoted and bare.</returns>
    [GeneratedRegex("""(?<name>[A-Za-z0-9*_-]+)\s*=\s*(?:"(?<quoted>(?:[^"\\]|\\.)*)"|(?<bare>[^,\s"]*))""", RegexOptions.CultureInvariant)]
    private static partial Regex Parameter();

    /// <summary>The parameters of a field's value behind its scheme's name, the last of a name winning.</summary>
    /// <param name="value">The value, "Digest realm=..." or its part behind the scheme.</param>
    /// <returns>Them, a quoted value without its quotes and quoting slashes, by names without case.</returns>
    public static Dictionary<string, string> Parameters(string value)
    {
        var all = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in Parameter().Matches(value))
        {
            all[m.Groups["name"].Value] = m.Groups["quoted"].Success ? Regex.Replace(m.Groups["quoted"].Value, @"\\(.)", "$1", RegexOptions.Singleline) : m.Groups["bare"].Value;
        }

        return all;
    }

    /// <summary>What is wrong with the credentials of a request.</summary>
    /// <param name="authorization">The field's value.</param>
    /// <param name="challenge">The Digest challenge it answers, behind the scheme's name; not looked at for Basic.</param>
    /// <param name="user">The user name the server knows: for Basic with its domain ("domain\user").</param>
    /// <param name="password">The password.</param>
    /// <param name="method">The request's method.</param>
    /// <param name="target">The target that Digest must name as its uri.</param>
    /// <param name="content">The request's content.</param>
    /// <param name="firstNonce">Digest's -sess: the nonce the session began with, where the challenge's is a later one.</param>
    /// <returns>Null: nothing, let the request in; else a sentence.</returns>
    public static string? Wrong(string authorization, string challenge, string user, string password, string method, string target, byte[] content, string? firstNonce = null)
    {
        string[] parts = authorization.Split(' ', 2);
        if (parts[0] == "Basic")
        {
            string said = Encoding.UTF8.GetString(Convert.FromBase64String(parts[1]));
            return said == $"{user}:{password}" ? null : "Basic with another name or password";
        }

        if (parts[0] != "Digest")
        {
            return $"the scheme {parts[0]}";
        }

        Dictionary<string, string> asked = Parameters(challenge), told = Parameters(parts[1]);
        // (a challenge without a realm is answered with an empty one: the RFC knows neither, and no server can hash anything else)
        if (told.GetValueOrDefault("realm") != (asked.GetValueOrDefault("realm") ?? ""))
        {
            return $"realm is {told.GetValueOrDefault("realm") ?? "missing"}";
        }

        foreach (string same in (string[])["nonce", "opaque", "algorithm"])
        {
            if (told.GetValueOrDefault(same) != asked.GetValueOrDefault(same))
            {
                return $"{same} is {told.GetValueOrDefault(same) ?? "missing"}";
            }
        }

        if (told.GetValueOrDefault("uri") != target)
        {
            return $"uri is {told.GetValueOrDefault("uri") ?? "missing"}, the request's is {target}";
        }

        string? qop = told.GetValueOrDefault("qop");
        if (asked.TryGetValue("qop", out string? offered) ? qop is null || !offered.Split(',', StringSplitOptions.TrimEntries).Contains(qop) : qop is not null)
        {
            return $"qop is {qop ?? "missing"}";
        }

        var model = new DigestModel(asked.GetValueOrDefault("algorithm"), Encoding.UTF8.GetBytes(user), Encoding.Latin1.GetBytes(asked.GetValueOrDefault("realm") ?? ""), Encoding.UTF8.GetBytes(password),
            Encoding.Latin1.GetBytes(asked["nonce"]), told.GetValueOrDefault("cnonce") ?? "", firstNonce is null ? null : Encoding.Latin1.GetBytes(firstNonce));
        string name = told.TryGetValue("username*", out string? extended) ? Uri.UnescapeDataString(extended[(extended.LastIndexOf('\'') + 1)..]) : told.GetValueOrDefault("username") ?? "";
        bool hashed = string.Equals(told.GetValueOrDefault("userhash"), "true", StringComparison.OrdinalIgnoreCase);
        if (name != (hashed ? model.UserHash() : user))
        {
            return $"the user name is {name}";
        }

        uint count = qop is null ? 0 : uint.Parse(told["nc"], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        return told.GetValueOrDefault("response") == model.Response(method, target, qop, count, content) ? null : "the response is wrong";
    }
}

/// <summary>
/// (M5's client, C5) An origin that keeps to Digest's rules more strictly than most do: it makes its own nonces and takes each count of one once alone, tells an old nonce from an unknown one, and can give the next nonce and the proof that it knows the
/// password (RFC 7616 3.3, 3.5). Everything a client may not do is written down (<see cref="Violations"/>).
/// </summary>
internal sealed class DigestGuard
{
    /// <summary>Serializes the connections: they come on threads of their own.</summary>
    private readonly Lock gate = new();

    /// <summary>The nonces that are good, with how many requests each let in.</summary>
    private readonly Dictionary<string, int> nonces = [];

    /// <summary>The nonces that were good, and are answered with stale=true.</summary>
    private readonly HashSet<string> old = [];

    /// <summary>What was counted: a nonce and one of its counts.</summary>
    private readonly HashSet<(string Nonce, string Count)> counted = [];

    /// <summary>The first nonce of each session, by its cnonce: -sess hashes it for as long as the session lasts.</summary>
    private readonly Dictionary<string, string> first = [];

    /// <summary>Nonces made so far.</summary>
    private int made;

    /// <summary>The user name it knows.</summary>
    public string User { get; init; } = "testusername";

    /// <summary>The password it knows; a test may change it.</summary>
    public string Password { get; set; } = "testpassword";

    /// <summary>The challenge's algorithm; null: none is named, MD5.</summary>
    public string? Algorithm { get; init; }

    /// <summary>The challenge's qop; null: none, RFC 2069's form.</summary>
    public string? Qop { get; init; } = "auth";

    /// <summary>More of the challenge, ", " in front ("\, domain=...").</summary>
    public string More { get; init; } = "";

    /// <summary>How many requests one nonce lets in before it is old.</summary>
    public int Uses { get; init; } = int.MaxValue;

    /// <summary>Every request that is let in is told the next nonce, which it must use from then on: the one before is old at once.</summary>
    public bool NextNonce { get; init; }

    /// <summary>What it proves with: null: nothing; true: that it knows the password; false: something wrong.</summary>
    public bool? Proof { get; set; }

    /// <summary>What else is in an answer that lets a request in, a line each, "\r\n" behind each.</summary>
    public string Fields { get; init; } = "";

    /// <summary>It is a proxy.</summary>
    public bool IsProxy { get; init; }

    /// <summary>What a client did that it may not do, a sentence each.</summary>
    public ConcurrentQueue<string> Violations { get; } = new();

    /// <summary>The refusals so far, requests without credentials among them.</summary>
    public int Refusals { get; private set; }

    /// <summary>The requests let in so far.</summary>
    public int Admitted { get; private set; }

    /// <summary>Forgets every nonce, as a server that begins anew: it cannot tell its own ones any more, and says so of none.</summary>
    public void Forget()
    {
        lock (gate)
        {
            nonces.Clear();
            old.Clear();
        }
    }

    /// <summary>The challenge with a nonce, behind the scheme's name.</summary>
    /// <param name="nonce">The nonce.</param>
    /// <returns>It.</returns>
    private string Challenge(string nonce) =>
        $"realm=\"guarded\", nonce=\"{nonce}\"{(Algorithm is null ? "" : $", algorithm={Algorithm}")}{(Qop is null ? "" : $", qop=\"{Qop}\"")}{More}";

    /// <summary>A new nonce, good from now on.</summary>
    /// <returns>It.</returns>
    private string Make()
    {
        string nonce = $"nonce-{++made}";
        nonces[nonce] = 0;
        return nonce;
    }

    /// <summary>The answer to a request.</summary>
    /// <param name="r">The request.</param>
    /// <returns>200 and "in", or 401 (a proxy's 407) and "no".</returns>
    public UpstreamReply Answer(UpstreamRequest r)
    {
        lock (gate)
        {
            string? authorization = r.Header(IsProxy ? "Proxy-Authorization" : "Authorization");
            if (authorization is null || !authorization.StartsWith("Digest ", StringComparison.Ordinal))
            {
                return Refuse(stale: false);
            }

            Dictionary<string, string> told = CredentialCheck.Parameters(authorization["Digest ".Length..]);
            string nonce = told.GetValueOrDefault("nonce") ?? "", cnonce = told.GetValueOrDefault("cnonce") ?? "";
            if (!nonces.TryGetValue(nonce, out int uses))
            {
                return Refuse(stale: old.Contains(nonce));
            }

            first.TryAdd(cnonce, nonce);
            if (CredentialCheck.Wrong(authorization, Challenge(nonce), User, Password, r.Method, r.Target, r.Body, first[cnonce]) is not null)
            {
                return Refuse(stale: false);
            }

            if (Qop is not null && !counted.Add((nonce, told["nc"])))
            {
                Violations.Enqueue($"{r.Method} {r.Target} came with the count {told["nc"]} of {nonce}, which another request had");
                return Refuse(stale: false);
            }

            nonces[nonce] = ++uses;
            string information = "";
            if (Proof is { } right)
            {
                var model = new DigestModel(Algorithm, Encoding.UTF8.GetBytes(User), Encoding.ASCII.GetBytes("guarded"), Encoding.UTF8.GetBytes(right ? Password : "something else"), Encoding.ASCII.GetBytes(nonce), cnonce,
                    Encoding.ASCII.GetBytes(first[cnonce]));
                information = $"rspauth=\"{model.Response("", r.Target, "auth", uint.Parse(told["nc"], NumberStyles.HexNumber, CultureInfo.InvariantCulture))}\", cnonce=\"{cnonce}\", nc={told["nc"]}, qop=auth";
            }

            if (NextNonce || uses >= Uses)
            {
                nonces.Remove(nonce);
                old.Add(nonce);
            }

            if (NextNonce)
            {
                information += $"{(information.Length > 0 ? ", " : "")}nextnonce=\"{Make()}\"";
            }

            Admitted++;
            return UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n{(information.Length > 0 ? $"{(IsProxy ? "Proxy-" : "")}Authentication-Info: {information}\r\n" : "")}{Fields}\r\nin");
        }
    }

    /// <summary>A refusal with a new nonce.</summary>
    /// <param name="stale">Whether the credentials had an old nonce, and nothing else was wrong that the server knows of.</param>
    /// <returns>It.</returns>
    private UpstreamReply Refuse(bool stale)
    {
        Refusals++;
        return UpstreamReply.Raw($"HTTP/1.1 {(IsProxy ? "407 Proxy Authentication Required\r\nProxy" : "401 Unauthorized\r\nWWW")}-Authenticate: Digest {Challenge(Make())}{(stale ? ", stale=true" : "")}\r\nContent-Length: 2\r\n\r\nno");
    }
}
