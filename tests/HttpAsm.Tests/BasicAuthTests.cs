using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) HTTP's Basic authentication (semantics/basic.asm: httpasm_basic_write, _text_length, _covers), held to RFC 7617's
/// own examples and to .NET's Base64 at every pair of lengths around the encoder's groups; and the two things it refuses where other
/// clients send them, a colon in a user name and a control character in either. Every input, and the room for the text, ends at an
/// inaccessible page.
/// </summary>
public sealed unsafe class BasicAuthTests
{
    /// <summary>RFC 9110 11.4's credentials with a token68: what every text must be.</summary>
    private static readonly Regex Credentials = new(@"\ABasic [-._~+/0-9A-Za-z]+=*\z", RegexOptions.CultureInvariant);

    /// <summary>The credentials of a user name and a password, each at a page's end, written into a room of exactly their length and into
    /// one an octet smaller, which must say so and stay as it was.</summary>
    /// <param name="user">The user name's octets.</param>
    /// <param name="password">The password's.</param>
    /// <returns>The text; or the error's number where one was refused.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The lengths or the room are not kept to.</exception>
    private static string Write(byte[] user, byte[] password)
    {
        using GuardedBuffer u = new(), p = new(), room = new();
        nuint length = Native.BasicTextLength((nuint)user.Length, (nuint)password.Length);
        Assert.Equal((nuint)(6 + (4 * ((user.Length + 1 + password.Length + 2) / 3))), length);
        byte* userAt = u.AtPageEnd(user), passwordAt = p.AtPageEnd(password);
        byte[] painted = new byte[(int)length];
        painted.AsSpan().Fill(0xA5);
        byte* output = room.AtPageEnd(painted);
        long written = Native.BasicWrite(output, length, userAt, (nuint)user.Length, passwordAt, (nuint)password.Length);
        if (written < 0)
        {
            Assert.True(new ReadOnlySpan<byte>(output, painted.Length).SequenceEqual(painted), "refused, and written all the same");
            return written.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        Assert.Equal((long)length, written);
        string text = Encoding.Latin1.GetString(output, (int)length);
        output = room.AtPageEnd(painted);
        Assert.Equal(0, Native.BasicWrite(output, length - 1, userAt, (nuint)user.Length, passwordAt, (nuint)password.Length));
        Assert.Equal(0, Native.BasicWrite(output, 0, userAt, (nuint)user.Length, passwordAt, (nuint)password.Length));
        Assert.True(new ReadOnlySpan<byte>(output, painted.Length).SequenceEqual(painted), "too small, and written all the same");
        return text;
    }

    /// <summary>RFC 7617's examples: 2's "Aladdin", 2.1's "test" whose password ends with U+00A3 in UTF-8; the empty names a user
    /// may have; and a password's colons, which are its right.</summary>
    /// <param name="user">The user name.</param>
    /// <param name="password">The password.</param>
    /// <param name="expected">The field's value.</param>
    [Theory]
    [InlineData("Aladdin", "open sesame", "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")]
    [InlineData("test", "123\u00a3", "Basic dGVzdDoxMjPCow==")]
    [InlineData("", "", "Basic Og==")]
    [InlineData("a", "", "Basic YTo=")]
    [InlineData("", "b", "Basic OmI=")]
    [InlineData("user", "a:b:", "Basic dXNlcjphOmI6")]
    [Requirement("RFC9110-11.4-2", "RFC9110-11.6.2-2", "RFC9110-11.7.2-2")]
    public void WritesTheRfcsExamples(string user, string password, string expected)
    {
        Platform.RequireLinuxX64();
        string text = Write(Encoding.UTF8.GetBytes(user), Encoding.UTF8.GetBytes(password));
        Assert.Equal(expected, text);
        Assert.Matches(Credentials, text);
    }

    /// <summary>
    /// A Basic challenge is answered whatever else it says: a charset is optional (2), parameters that no revision of the document defines
    /// "MUST be ignored by recipients" (2), and one without the realm it owes is Basic's all the same.
    /// </summary>
    /// <param name="value">The WWW-Authenticate value.</param>
    [Theory]
    [InlineData("Basic realm=\"a\"")]
    [InlineData("Basic realm=\"a\", charset=\"UTF-8\"")]
    [InlineData("basic charset=utf-8, realm=\"a\"")]
    [InlineData("Basic realm=\"a\", accept-charset=\"UTF-8\", foo=bar, realm2=\"b\"")]
    [InlineData("Basic")]
    [InlineData("Basic foo=\"realm=\\\"x\\\"\"")]
    [Requirement("RFC7617-2-p6", "RFC7617-2-p7")]
    public void AnswersWhateverElseAChallengeSays(string value)
    {
        Platform.RequireLinuxX64();
        using var text = new GuardedBuffer();
        HttpField field = new() { Id = 52, Value = text.AtPageEnd(Encoding.ASCII.GetBytes(value)), ValueLength = (uint)value.Length };
        Challenge c;
        Assert.Equal(1u, Native.AuthChoose(&field, 1, 52, 15, &c));
        Assert.Equal((1u, 0u), (c.Id, c.Flags));
    }

    /// <summary>
    /// Every user name of 0 to 40 octets with every password of 0 to 40, their octets all those a name and a password may hold - the
    /// whole of UsernameCasePreserved's and OpaqueString's characters in UTF-8 are among them (RFC 7617 2.1) -, is what .NET's
    /// Base64 makes of the two; and some long ones.
    /// </summary>
    [Fact]
    [Requirement("RFC7617-2.1-p3", "RFC7617-2.1-p4")]
    public void MatchesDotNetAtEveryLength()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7617);
        byte[] Octets(int length, bool name)
        {
            byte[] octets = new byte[length];
            for (int i = 0; i < length; i++)
            {
                do
                {
                    octets[i] = (byte)random.Next(0x20, 0x100);
                }
                while (octets[i] == 0x7F || (name && octets[i] == ':'));
            }

            return octets;
        }

        IEnumerable<(int, int)> lengths = Enumerable.Range(0, 41).SelectMany(u => Enumerable.Range(0, 41).Select(p => (u, p)))
            .Concat([(3, 1000), (1000, 3), (64, 2048), (1, 3000), (2, 3000), (3, 2990)]);
        foreach ((int userLength, int passwordLength) in lengths)
        {
            byte[] user = Octets(userLength, true), password = Octets(passwordLength, false);
            Assert.Equal("Basic " + Convert.ToBase64String([.. user, (byte)':', .. password]), Write(user, password));
        }
    }

    /// <summary>
    /// Every octet at the first, a middle and the last place of a user name and of a password: a control character (RFC 5234's CTL)
    /// is refused in either, a colon in the user name, and nothing else (RFC 7617 2: "The user-id and password MUST NOT contain any
    /// control characters", "a user-id containing a colon character is invalid"). What a user name holds is judged first.
    /// </summary>
    [Fact]
    [Requirement("RFC7617-2-p22")]
    public void RefusesControlCharactersAndAColonInTheName()
    {
        Platform.RequireLinuxX64();
        for (int c = 0; c < 256; c++)
        {
            foreach (int at in new[] { 0, 7, 18 })
            {
                byte[] odd = "nineteen octets lng"u8.ToArray(), fine = "fine"u8.ToArray();
                odd[at] = (byte)c;
                bool control = c < 0x20 || c == 0x7F;
                string inName = Write(odd, fine), inPassword = Write(fine, odd);
                Assert.Equal(control || c == ':', inName == "-61");
                Assert.Equal(control, inPassword == "-62");
                Assert.True(inName == "-61" || inName == "Basic " + Convert.ToBase64String([.. odd, (byte)':', .. fine]));
                Assert.True(inPassword == "-62" || inPassword == "Basic " + Convert.ToBase64String([.. fine, (byte)':', .. odd]));
            }
        }

        Assert.Equal("-61", Write("a:b"u8.ToArray(), "\u0001"u8.ToArray()));
    }

    /// <summary>
    /// The refused octets at every place of a name and of a password of 1 to 50 octets, and their neighbours that are not: the octets are
    /// looked at sixteen, eight, four or one at a time by how many there are, and no place of any length may be passed over.
    /// </summary>
    [Fact]
    [Requirement("RFC7617-2-p22")]
    public void RefusesThemAtEveryPlaceOfEveryLength()
    {
        Platform.RequireLinuxX64();
        for (int length = 1; length <= 50; length++)
        {
            for (int at = 0; at < length; at++)
            {
                foreach (byte c in "\0\u001F\u007F: ~9;"u8)
                {
                    byte[] odd = new byte[length];
                    odd.AsSpan().Fill(0x80);
                    odd[at] = c;
                    bool control = c is < 0x20 or 0x7F;
                    Assert.True((control || c == ':') == (Write(odd, []) == "-61"), $"{c:x2} at {at} of a name of {length}");
                    Assert.True(control == (Write([], odd) == "-62"), $"{c:x2} at {at} of a password of {length}");
                }
            }
        }
    }

    /// <summary>Lengths past what any field holds: SIZE_MAX, whichever of the two is as long, and nothing written into a room said to be
    /// as large (no address of these is mapped).</summary>
    [Fact]
    public void HasNoTextForAGigabyte()
    {
        Platform.RequireLinuxX64();
        nuint giga = (nuint)1 << 30;
        Assert.Equal(nuint.MaxValue, Native.BasicTextLength(giga, 0));
        Assert.Equal(nuint.MaxValue, Native.BasicTextLength(0, giga));
        Assert.Equal(nuint.MaxValue, Native.BasicTextLength(nuint.MaxValue, 5));
        Assert.Equal((nuint)(6 + (4 * (((2 * (ulong)(giga - 1)) + 1 + 2) / 3))), Native.BasicTextLength(giga - 1, giga - 1));
        Assert.Equal(0, Native.BasicWrite((byte*)8, nuint.MaxValue, (byte*)8, giga, (byte*)8, 0));
        Assert.Equal(0, Native.BasicWrite((byte*)8, nuint.MaxValue, (byte*)8, 0, (byte*)8, nuint.MaxValue));
    }

    /// <summary>
    /// RFC 7617 2.2's authentication scope: "obtained by removing all characters after the last slash ("/") character of the path
    /// component", its own examples first. A query's slashes are none of the path's; what is no path covers nothing.
    /// </summary>
    /// <param name="authenticated">The target let in.</param>
    /// <param name="target">The one asked about.</param>
    /// <param name="covered">Whether it lies in the first one's scope.</param>
    [Theory]
    [InlineData("/docs/index.html", "/docs/", true)]
    [InlineData("/docs/index.html", "/docs/test.doc", true)]
    [InlineData("/docs/index.html", "/docs/?page=1", true)]
    [InlineData("/docs/index.html", "/other/", false)]
    [InlineData("/docs/index.html", "/docs", false)]
    [InlineData("/docs/index.html", "/docs?x=/docs/", false)]
    [InlineData("/docs/index.html", "/Docs/", false)]
    [InlineData("/docs/index.html", "/docs/a/b/c", true)]
    [InlineData("/docs/a/", "/docs/a/", true)]
    [InlineData("/docs/a/", "/docs/b", false)]
    [InlineData("/", "/", true)]
    [InlineData("/", "/x/y?z", true)]
    [InlineData("/x", "/", true)]
    [InlineData("/x?a/b/c", "/y", true)]
    [InlineData("/x/y?a/b/c", "/x/", true)]
    [InlineData("/x/y?a/b/c", "/y", false)]
    [InlineData("/?/", "/y", true)]
    [InlineData("/docs/index.html", "", false)]
    [InlineData("", "/", false)]
    [InlineData("*", "*", false)]
    [InlineData("/x", "*", false)]
    [InlineData("/a/b", "xa/c", false)]
    [InlineData("http://example.com/docs/", "http://example.com/docs/", false)]
    [Requirement("RFC7617-2.2-p1")]
    public void KnowsTheAuthenticationScope(string authenticated, string target, bool covered)
    {
        Platform.RequireLinuxX64();
        using GuardedBuffer a = new(), t = new();
        byte* first = a.AtPageEnd(Encoding.ASCII.GetBytes(authenticated)), second = t.AtPageEnd(Encoding.ASCII.GetBytes(target));
        Assert.Equal(covered ? 1 : 0, Native.BasicCovers(first, (nuint)authenticated.Length, second, (nuint)target.Length));
    }
}
