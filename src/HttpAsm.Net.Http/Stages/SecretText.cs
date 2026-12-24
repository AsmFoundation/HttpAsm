using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) A user name or a password as UTF-8, for the length of a call: in memory that is wiped before anybody else gets it. The string it is made
/// of is the program's (<see cref="System.Net.NetworkCredential.Password"/>), and nothing here can wipe that one.
/// </summary>
/// <remarks>UTF-8 whether or not the server asks for it: the one charset the RFCs define, and what .NET's handler sends.</remarks>
internal readonly ref struct SecretText
{
    /// <summary>The rented array; its first octets are the text.</summary>
    private readonly byte[] _array;

    /// <summary>How many of them.</summary>
    private readonly int _length;

    /// <summary>The text's octets.</summary>
    internal ReadOnlySpan<byte> Octets => _array.AsSpan(0, _length);

    /// <summary>Copies a text.</summary>
    /// <param name="text">It. Half of a surrogate pair becomes U+FFFD, as .NET's handler sends it.</param>
    /// <param name="composed">Whether it is brought into Unicode's form C first: an "e" and an accent after it are one character then, as other keyboards type it.</param>
    internal SecretText(string text, bool composed)
    {
        // Text in US-ASCII is in form C already.
        if (composed && !Ascii.IsValid(text) && TryCompose(text, out _array!, out _length))
            return;
        (_array, _length) = Encode(text);
    }

    /// <summary>A text in Unicode's form C, by way of characters that are wiped as the octets are: <see cref="string.Normalize()"/> would leave
    /// one more password behind as a string.</summary>
    /// <param name="text">It.</param>
    /// <param name="array">Receives the octets, in a rented array.</param>
    /// <param name="length">Receives how many.</param>
    /// <returns>False for a text that has no form of Unicode's, half of a surrogate pair in it: it goes as it is then.</returns>
    private static bool TryCompose(ReadOnlySpan<char> text, out byte[]? array, out int length)
    {
        (array, length) = (null, 0);
        char[]? characters = null;
        try
        {
            characters = ArrayPool<char>.Shared.Rent(text.GetNormalizedLength(NormalizationForm.FormC));
            if (!text.TryNormalize(characters, out var written, NormalizationForm.FormC))
                return false;
            (array, length) = Encode(characters.AsSpan(0, written));
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
        finally
        {
            if (characters is not null)
                ArrayPool<char>.Shared.Return(characters, clearArray: true);
        }
    }

    /// <summary>Characters as UTF-8, in a rented array.</summary>
    /// <param name="text">The characters.</param>
    /// <returns>The array, and how much of it is used.</returns>
    private static (byte[] Array, int Length) Encode(ReadOnlySpan<char> text)
    {
        var array = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetByteCount(text));
        return (array, Encoding.UTF8.GetBytes(text, array));
    }

    /// <summary>Wipes the text and gives its memory back. Footgun: once alone, as every struct that gives something back.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_array.AsSpan(0, _length));
        ArrayPool<byte>.Shared.Return(_array);
    }
}
