using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// HTTP Digest (RFC 7616 3.4) as its formulas say it, over .NET's MD5 and SHA-256 and Sha2Model's SHA-512/256 (which .NET does not
/// offer): what DigestAuthTests holds semantics/digest.asm to. It shares nothing with the assembly, and is written to be read
/// beside the RFC, not to be fast.
/// </summary>
/// <param name="Algorithm">The algorithm's name in the server's spelling ("SHA-256-sess"); null where the challenge names none (MD5).</param>
/// <param name="User">The user name's octets.</param>
/// <param name="Realm">The realm's octets, its quoting undone.</param>
/// <param name="Password">The password's octets.</param>
/// <param name="Nonce">The nonce's octets, its quoting undone.</param>
/// <param name="Cnonce">The client's nonce.</param>
/// <param name="FirstNonce">-sess: the nonce of the challenge the session began with (3.4.2's nonce-prime), where
/// <paramref name="Nonce"/> is a later one; null otherwise.</param>
internal sealed record DigestModel(string? Algorithm, byte[] User, byte[] Realm, byte[] Password, byte[] Nonce, string Cnonce, byte[]? FirstNonce = null)
{
    /// <summary>Whether the algorithm is a session variant.</summary>
    private bool Session => Algorithm?.EndsWith("-sess", StringComparison.OrdinalIgnoreCase) ?? false;

    /// <summary>H(data), in hexadecimal digits: the algorithm's digest (3.3).</summary>
    /// <param name="data">The octets.</param>
    /// <returns>32 digits, or 64.</returns>
    /// <exception cref="ArgumentException">An algorithm no RFC defines.</exception>
    public string Hash(byte[] data) => Convert.ToHexStringLower((Algorithm ?? "MD5").ToUpperInvariant().Replace("-SESS", "", StringComparison.Ordinal) switch
    {
        "MD5" => MD5.HashData(data),
        "SHA-256" => SHA256.HashData(data),
        "SHA-512-256" => Sha2Model.Sha512T(256, data),
        _ => throw new ArgumentException("an unknown algorithm: " + Algorithm),
    });

    /// <summary>Octets joined by colons, as every formula of the RFC joins its parts.</summary>
    /// <param name="parts">The parts: a string's in US-ASCII.</param>
    /// <returns>The octets.</returns>
    private static byte[] Join(params object[] parts)
    {
        var all = new List<byte>();
        for (int i = 0; i < parts.Length; i++)
        {
            if (i > 0)
            {
                all.Add((byte)':');
            }

            all.AddRange(parts[i] as byte[] ?? Encoding.ASCII.GetBytes((string)parts[i]));
        }

        return [.. all];
    }

    /// <summary>H(A1) (3.4.2): of the user, the realm and the password; for -sess of that digest, the first nonce and the cnonce.</summary>
    /// <returns>Its digits.</returns>
    private string A1()
    {
        string a1 = Hash(Join(User, Realm, Password));
        return Session ? Hash(Join(a1, FirstNonce ?? Nonce, Cnonce)) : a1;
    }

    /// <summary>The response (3.4.1), or with no method the server's rspauth (3.5: "A2 = ":" request-uri").</summary>
    /// <param name="method">The method; "" for rspauth.</param>
    /// <param name="target">The request-target.</param>
    /// <param name="qop">"auth", "auth-int", or null for RFC 2069's form.</param>
    /// <param name="count">The nonce count.</param>
    /// <param name="content">The content's octets, for auth-int.</param>
    /// <returns>Its digits.</returns>
    public string Response(string method, string target, string? qop, uint count, byte[]? content = null)
    {
        string a2 = Hash(qop == "auth-int" ? Join(method, target, Hash(content!)) : Join(method, target));
        return Hash(qop is null ? Join(A1(), Nonce, a2) : Join(A1(), Nonce, count.ToString("x8", CultureInfo.InvariantCulture), Cnonce, qop, a2));
    }

    /// <summary>The user name's hash (3.4.4).</summary>
    /// <returns>Its digits.</returns>
    public string UserHash() => Hash(Join(User, Realm));
}
