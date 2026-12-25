using System.Net;
using System.Text;
using HttpAsm.Net.Http.Stages;
using Session = HttpAsm.Net.Http.Stages.DigestSession;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What an Authorization field says, written into the room that a request's head has left (<see cref="AuthorizationValue"/>): whole or not at all, however much room there is, so that no part of a password is ever left in a buffer that turned out too small.
/// </summary>
public sealed class HttpClientAuthorizationValueTests
{
    /// <summary>What a room is filled with before: whatever still has it was not written.</summary>
    private const byte Untouched = 0xA5;

    /// <summary>A Digest session of a made-up challenge.</summary>
    /// <param name="user">The user name.</param>
    /// <returns>It, held by the caller.</returns>
    /// <exception cref="InvalidOperationException">The user name is one that Digest cannot carry.</exception>
    private static Session Digest(string user) => Session.Create(new AuthenticationHelper.AuthenticationChallenge(AuthenticationHelper.AuthenticationType.Digest, new NetworkCredential(user, "password"),
        Encoding.ASCII.GetBytes("realm=\"r\", nonce=\"n\", qop=\"auth\""), 0), composed: false) ?? throw new InvalidOperationException("no session");

    /// <summary>A value of some length.</summary>
    /// <param name="scheme">Whose.</param>
    /// <param name="length">The characters of its name and password, of its target, or the octets of its token.</param>
    /// <returns>It; Digest's is disposable.</returns>
    private static AuthorizationValue Make(string scheme, int length)
    {
        if (scheme == "Basic")
        {
            return BasicValue.For(new NetworkCredential(new string('u', length), new string('p', length)), composed: false)!;
        }

        if (scheme == "NTLM")
        {
            return new TokenValue(scheme, [.. Enumerable.Range(0, length).Select(i => (byte)i)]);
        }

        Session session = Digest("u");
        DigestValue value = DigestValue.For(session, "GET", "/" + new string('t', length), null)!;
        session.Release();
        return value;
    }

    /// <summary>Every room up to a value's own length: nothing is written into one that is too small, and it says how much will do; one that is large enough gets the value and not an octet more.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="length">How long the value is, as <see cref="Make"/> has it.</param>
    [Theory]
    [InlineData("Basic", 0)]
    [InlineData("Basic", 1)]
    [InlineData("Basic", 100)]
    [InlineData("Basic", 255)]
    [InlineData("Basic", 256)]
    [InlineData("Basic", 257)]
    [InlineData("Basic", 900)]
    [InlineData("NTLM", 1)]
    [InlineData("NTLM", 40)]
    [InlineData("NTLM", 2000)]
    [InlineData("Digest", 0)]
    [InlineData("Digest", 300)]
    [InlineData("Digest", 1500)]
    public void WritesAllOrNothing(string scheme, int length)
    {
        Platform.RequireLinuxX64();
        AuthorizationValue value = Make(scheme, length);
        int whole = value.ToArray()!.Length;
        byte[] room = new byte[whole + 200];
        bool fitted = false;
        for (int size = 0; size <= room.Length; size++)
        {
            Array.Fill(room, Untouched);
            int written = value.Write(room.AsSpan(0, size), out int most);
            if (written == 0)
            {
                Assert.False(fitted, $"{size} octets are too few, and fewer were enough");
                Assert.True(most > size && most <= room.Length, $"{most} octets will do, says the value, and {size} did not");
                Assert.True(room.All(b => b == Untouched), $"part of the value in a room of {size} octets");
                continue;
            }

            fitted = true;
            Assert.Equal((size, whole), (size, written));
            Assert.StartsWith(scheme + " ", Encoding.ASCII.GetString(room, 0, written), StringComparison.Ordinal);
            Assert.True(room.Skip(size).All(b => b == Untouched), $"past the end of a room of {size} octets");
        }

        Assert.True(fitted);
        (value as IDisposable)?.Dispose();
    }

    /// <summary>A Digest value whose request is over says nothing any more, and nor does one whose session was dropped before: a head may still be written then, by a content whose request was given up.</summary>
    [Fact]
    public void SaysNothingOnceItsSessionIsGone()
    {
        Platform.RequireLinuxX64();
        Session session = Digest("u");
        DigestValue value = DigestValue.For(session, "GET", "/", null)!;
        session.Release();
        Assert.NotNull(value.ToArray());
        value.Dispose();
        Assert.Null(value.ToArray());
        Assert.True(value.Write(new byte[1000], out _) < 0);
        Assert.Null(DigestValue.For(session, "GET", "/", null));
    }

    /// <summary>What Basic cannot carry is no value at all: a colon in the name, a control character in either.</summary>
    /// <param name="user">The name.</param>
    /// <param name="password">The password.</param>
    /// <param name="carries">Whether it can.</param>
    [Theory]
    [InlineData("user", "pass:word", true)]
    [InlineData("us:er", "password", false)]
    [InlineData("us\ter", "password", false)]
    [InlineData("user", "pass\0word", false)]
    [InlineData("user", "pass\u007Fword", false)]
    public void CarriesNoColonInAName(string user, string password, bool carries)
    {
        Platform.RequireLinuxX64();
        Assert.Equal(carries, BasicValue.For(new NetworkCredential(user, password), composed: false) is not null);
        // (and so for one longer than the stack's room)
        Assert.Equal(carries, BasicValue.For(new NetworkCredential(user, password + new string('p', 5000)), composed: false) is not null);
    }
}
