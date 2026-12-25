using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// CRC-32 as gzip checks a member's content with it (RFC 1952 8; M5's client, C5: compress/crc32.asm), against the RFC's own
/// definition written out bit by bit (<see cref="Reference"/>). The CPU tiers run this class each (tests/run-linux.sh): v1 has
/// the tables, v2 and up the carry-less multiplication.
/// </summary>
public sealed unsafe class Crc32Tests
{
    /// <summary>The CRC-32 by its definition (ISO 3309 as RFC 1952 8 has it): the polynomial 0xEDB88320, the lowest bit first, the
    /// checksum complemented before and after.</summary>
    /// <param name="crc">The checksum so far, 0 for a new one.</param>
    /// <param name="data">The octets.</param>
    /// <returns>The checksum after them.</returns>
    internal static uint Reference(uint crc, ReadOnlySpan<byte> data)
    {
        crc = ~crc;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
            }
        }

        return ~crc;
    }

    /// <summary>The CRC-32 of two pieces joined, out of each one's own: the first one's times x^(8n), n the second's length, modulo the
    /// polynomial. So it is known of a content that would take minutes to sum by its definition.</summary>
    /// <param name="first">The first piece's checksum.</param>
    /// <param name="second">The second's.</param>
    /// <param name="length">The second's octets.</param>
    /// <returns>The checksum of both.</returns>
    internal static uint Joined(uint first, uint second, long length)
    {
        // a product modulo the polynomial, x^0 the highest bit of each factor
        static uint Times(uint a, uint b)
        {
            uint product = 0;
            for (int bit = 31; bit >= 0; bit--)
            {
                product ^= ((a >> bit) & 1) != 0 ? b : 0;
                b = (b & 1) != 0 ? (b >> 1) ^ 0xEDB88320 : b >> 1;
            }

            return product;
        }

        for (uint power = 1u << (31 - 8); length != 0; length >>= 1, power = Times(power, power))
        {
            first = (length & 1) != 0 ? Times(first, power) : first;
        }

        return first ^ second;
    }

    /// <summary>The CRC-32 of a piece that comes many times, one behind the other.</summary>
    /// <param name="piece">The piece.</param>
    /// <param name="times">How many times.</param>
    /// <returns>The checksum of all.</returns>
    internal static uint Repeated(ReadOnlySpan<byte> piece, long times)
    {
        (uint all, uint some, long length) = (0, Reference(0, piece), piece.Length);
        for (; times != 0; times >>= 1, some = Joined(some, some, length), length *= 2)
        {
            all = (times & 1) != 0 ? Joined(all, some, length) : all;
        }

        return all;
    }

    /// <summary>The library's.</summary>
    /// <param name="crc">The checksum so far.</param>
    /// <param name="data">The octets, a page at the most: they end at an inaccessible one.</param>
    /// <returns>The checksum after them.</returns>
    private static uint Library(uint crc, ReadOnlySpan<byte> data)
    {
        using var buffer = new GuardedBuffer();
        return Native.Crc32(crc, data.Length == 0 ? null : buffer.AtPageEnd(data), (nuint)data.Length);
    }

    /// <summary>The check value every description of this CRC gives, and nothing for nothing.</summary>
    [Fact]
    public void GivesTheCheckValue()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(0xCBF43926u, Library(0, "123456789"u8));
        Assert.Equal(0u, Library(0, []));
        Assert.Equal(0x12345678u, Library(0x12345678, []));
    }

    /// <summary>Every length from 0 to 700 octets - all that the folding by 64 and by 16 octets, the tables' steps of 8 and the last
    /// octets can leave to each other -, each at another alignment, from any checksum before it.</summary>
    [Fact]
    public void SumsEveryLength()
    {
        Platform.RequireLinuxX64();
        byte[] data = RandomNumberGenerator.GetBytes(700);
        uint before = 0;
        for (int length = 0; length <= data.Length; length++)
        {
            uint expected = Reference(before, data.AsSpan(0, length));
            Assert.Equal(expected, Library(before, data.AsSpan(0, length)));
            before = expected;
        }
    }

    /// <summary>A checksum continued over two pieces is that of the whole, wherever it is cut, and over 200,000 octets at once it
    /// is what the definition gives.</summary>
    [Fact]
    public void GoesOnOverPieces()
    {
        Platform.RequireLinuxX64();
        byte[] data = RandomNumberGenerator.GetBytes(300);
        uint whole = Reference(0, data);
        for (int cut = 0; cut <= data.Length; cut++)
        {
            Assert.Equal(whole, Library(Library(0, data.AsSpan(0, cut)), data.AsSpan(cut)));
        }

        Assert.Equal(Reference(0, [.. data, .. data, .. data, .. data, .. data]), Repeated(data, 5));
        byte[] large = RandomNumberGenerator.GetBytes(200_000);
        fixed (byte* p = large)
        {
            Assert.Equal(Reference(0, large), Native.Crc32(0, p, (nuint)large.Length));
            Assert.Equal(Reference(0, large.AsSpan(3)), Native.Crc32(0, p + 3, (nuint)large.Length - 3));
        }
    }
}
