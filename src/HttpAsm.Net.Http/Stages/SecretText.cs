using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) A user name or a password as UTF-8, for the length of a call: in memory that is wiped at its end, and that the garbage collector does not move meanwhile, for that would leave a copy behind. The string it is made
/// of is the program's (<see cref="System.Net.NetworkCredential.Password"/>), and nothing here can wipe that one.
/// </summary>
/// <remarks>UTF-8 whether or not the server asks for it: the one charset the RFCs define, and what .NET's handler sends.</remarks>
internal readonly ref struct SecretText
{
    /// <summary>The octets of its stack that a caller lends (stackalloc): enough for nearly every name and password. A longer one gets an array of its own.</summary>
    internal const int OnStack = 256;

    /// <summary>The text, in the caller's room or in an array.</summary>
    private readonly Span<byte> _octets;

    /// <summary>The text's octets.</summary>
    internal ReadOnlySpan<byte> Octets => _octets;

    /// <summary>Copies a text.</summary>
    /// <param name="text">It. Half of a surrogate pair becomes U+FFFD, as .NET's handler sends it.</param>
    /// <param name="composed">Whether it is brought into Unicode's form C first: an "e" and an accent after it are one character then, as other keyboards type it.</param>
    /// <param name="room">Room on the caller's stack, <see cref="OnStack"/> octets, for this text alone: <see cref="Dispose"/> wipes it.</param>
    internal SecretText(string text, bool composed, Span<byte> room)
    {
        // Text in US-ASCII is in form C already.
        if (composed && !Ascii.IsValid(text) && TryCompose(text, room, out _octets))
            return;
        _octets = Encode(text, room);
    }

    /// <summary>A text in Unicode's form C, by way of characters that are wiped as the octets are: <see cref="string.Normalize()"/> would leave
    /// one more password behind as a string.</summary>
    /// <param name="text">It.</param>
    /// <param name="room">The caller's room.</param>
    /// <param name="octets">Receives the octets.</param>
    /// <returns>False for a text that has no form of Unicode's, half of a surrogate pair in it: it goes as it is then.</returns>
    /// <remarks>
    /// Footgun: never ask <see cref="StringNormalizationExtensions.GetNormalizedLength"/> how long it will be. ICU, which does the work, then composes the text into memory of its own to count it, and frees that as it is; it does so too where the room it gets
    /// is shorter than the text, or than what the text decomposes to on the way. (Until 2026-12-25 the length was asked for: HttpClientCredentialsMemoryTests found the copy.)
    /// </remarks>
    private static bool TryCompose(ReadOnlySpan<char> text, Span<byte> room, out Span<byte> octets)
    {
        octets = default;
        scoped Span<char> characters = default;
        try
        {
            // A character's form C is three times as long at the most, its form D, by way of which ICU comes there, four times (Unicode's FAQ on normalization).
            var most = checked(4 * text.Length);
            characters = most <= OnStack ? stackalloc char[OnStack] : GC.AllocateUninitializedArray<char>(most, pinned: true);
            if (!text.TryNormalize(characters, out var written, NormalizationForm.FormC))
                return false;
            octets = Encode(characters[..written], room);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(characters));
        }
    }

    /// <summary>Characters as UTF-8.</summary>
    /// <param name="text">The characters.</param>
    /// <param name="room">Where to, if they fit.</param>
    /// <returns>The octets: in the room, or in an array that is never moved.</returns>
    private static Span<byte> Encode(scoped ReadOnlySpan<char> text, Span<byte> room)
    {
        var length = Encoding.UTF8.GetByteCount(text);
        if (length > room.Length)
            room = GC.AllocateUninitializedArray<byte>(length, pinned: true);
        return room[..Encoding.UTF8.GetBytes(text, room)];
    }

    /// <summary>Wipes the text.</summary>
    public void Dispose() => CryptographicOperations.ZeroMemory(_octets);
}
