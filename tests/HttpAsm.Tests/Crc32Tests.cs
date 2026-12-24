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

        byte[] large = RandomNumberGenerator.GetBytes(200_000);
        fixed (byte* p = large)
        {
            Assert.Equal(Reference(0, large), Native.Crc32(0, p, (nuint)large.Length));
            Assert.Equal(Reference(0, large.AsSpan(3)), Native.Crc32(0, p + 3, (nuint)large.Length - 3));
        }
    }
}
