using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_md5_*: MD5 (RFC 1321) through the C ABI (M5's client, C5: HTTP Digest's oldest algorithm, and nothing else's), held to
/// the RFC's own test suite (Appendix A.5) and to .NET's MD5 - OpenSSL's, on Linux - on random messages of every length around the
/// blocks, fed whole and in pieces. Each message ends at an inaccessible page, so a read past it ends the run.
/// </summary>
public sealed unsafe class Md5Tests
{
    /// <summary>The .NET copy of httpasm_md5_ctx has the library's size: 112 octets, SHA-256's layout, struct id 114.</summary>
    [Fact]
    public void StructureMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(112, Unsafe.SizeOf<Md5Context>());
        Assert.Equal((uint)Unsafe.SizeOf<Md5Context>(), Native.StructSize(114));
    }

    /// <summary>RFC 1321 A.5's test suite, "(driver option "-x")", its seven messages: each whole, and an octet at a time.</summary>
    /// <param name="message">The message, US-ASCII.</param>
    /// <param name="digest">Its digest in hexadecimal digits.</param>
    [Theory]
    [InlineData("", "d41d8cd98f00b204e9800998ecf8427e")]
    [InlineData("a", "0cc175b9c0f1b6a831c399e269772661")]
    [InlineData("abc", "900150983cd24fb0d6963f7d28e17f72")]
    [InlineData("message digest", "f96b697d7cb7938d525a2f31aaf161d0")]
    [InlineData("abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f")]
    [InlineData("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a")]
    public void PassesTheRfcsTestSuite(string message, string digest)
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        byte[] octets = Encoding.ASCII.GetBytes(message);
        Assert.Equal(digest, Convert.ToHexStringLower(OneShot(guard, octets)));
        Assert.Equal(digest, Convert.ToHexStringLower(InPieces(guard, octets, _ => 1)));
    }

    /// <summary>
    /// Random messages of every length to 1,000 octets, where the padding takes one block or two and pieces end on either side of
    /// each, and some long ones: whole and in random pieces, empty ones included, equal to .NET's MD5 of the same octets.
    /// </summary>
    [Fact]
    public void MatchesDotNetOnRandomMessages()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        var random = new Random(1321);
        for (int length = 0; length <= 1000; length++)
        {
            byte[] message = new byte[length];
            random.NextBytes(message);
            byte[] expected = MD5.HashData(message);
            Assert.Equal(expected, OneShot(guard, message));
            Assert.Equal(expected, InPieces(guard, message, left => random.Next(4) == 0 ? random.Next(0, 300) : random.Next(0, 70)));
        }

        foreach (int length in new[] { 4096, 65_536, 1 << 20, (1 << 20) + 55 })
        {
            byte[] message = new byte[length], digest = new byte[16];
            random.NextBytes(message);
            fixed (byte* m = message, d = digest)
            {
                Native.Md5(m, (nuint)length, d);
            }

            Assert.Equal(MD5.HashData(message), digest);
        }
    }

    /// <summary>Every message of up to 130 octets cut in two at every place: the partial block before the cut, filled or not by
    /// what follows it, gives the whole's digest.</summary>
    [Fact]
    public void TakesAMessageCutAnywhere()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        byte[] all = new byte[130];
        new Random(2).NextBytes(all);
        for (int length = 0; length <= all.Length; length++)
        {
            byte[] message = all[..length], expected = MD5.HashData(message);
            for (int cut = 0; cut <= length; cut++)
            {
                int first = cut;
                Assert.Equal(expected, InPieces(guard, message, left => left == length && first > 0 ? first : left));
            }
        }
    }

    /// <summary>
    /// A context that is started holds what the header says and nothing of what was there: the initial state (RFC 1321 3.3), four zeros
    /// where SHA-256's state goes on, no octet fed and none waiting.
    /// </summary>
    [Fact]
    public void StartsOverWhateverWasThere()
    {
        Platform.RequireLinuxX64();
        Md5Context h;
        new Span<byte>(&h, sizeof(Md5Context)).Fill(0xA5);
        Native.Md5Init(&h);
        Assert.Equal([0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0, 0, 0, 0], new ReadOnlySpan<uint>(h.State, 8).ToArray());
        Assert.Equal((0ul, 0u, 0u), (h.Length, h.Buffered, h.Reserved));
    }

    /// <summary>
    /// A running hash's octets are its whole state: a copy taken halfway goes on as a hash of its own (Digest's sessions keep one
    /// so, behind H(A1) and the nonce). And final wipes the context to zeros: it held the message's last octets, a password's.
    /// </summary>
    [Fact]
    public void ForksByCopyAndWipesOnFinal()
    {
        Platform.RequireLinuxX64();
        byte[] start = "Mufasa:http-auth@example.org:"u8.ToArray(), first = "Circle of Life"u8.ToArray(),
            second = "or another, longer than a block: .................................................."u8.ToArray();
        Md5Context running;
        byte[] digest = new byte[16], forked = new byte[16];
        fixed (byte* s = start, f = first, t = second, d = digest, k = forked)
        {
            Native.Md5Init(&running);
            Native.Md5Update(&running, s, (nuint)start.Length);
            Md5Context copy = running;
            Native.Md5Update(&running, f, (nuint)first.Length);
            Native.Md5Update(&copy, t, (nuint)second.Length);
            Native.Md5Final(&running, d);
            Native.Md5Final(&copy, k);
            Assert.True(IsZero(&running) && IsZero(&copy), "final left octets of the hash in its context");
        }

        Assert.Equal(MD5.HashData([.. start, .. first]), digest);
        Assert.Equal(MD5.HashData([.. start, .. second]), forked);
    }

    /// <summary>A length counted past 2^61 octets goes on modulo 2^64 bits (RFC 1321 3.2: "only the low-order 64 bits"): the count put
    /// into the context by hand, as no message is so long, and the padding's eight octets computed here.</summary>
    [Fact]
    public void CountsBitsModulo2To64()
    {
        Platform.RequireLinuxX64();
        foreach (ulong before in new[] { 0UL, 64UL, 1UL << 61, (1UL << 61) - 64, ulong.MaxValue - 63 })
        {
            Md5Context h;
            byte[] digest = new byte[16], direct = new byte[16];
            Native.Md5Init(&h);
            h.Length = before;                              // so many octets, whole blocks, already in the state
            byte[] tail = "the last octets"u8.ToArray(), padded = new byte[64];
            tail.CopyTo(padded, 0);
            padded[tail.Length] = 0x80;
            BitConverter.TryWriteBytes(padded.AsSpan(56), unchecked((before + (ulong)tail.Length) * 8));
            fixed (byte* t = tail, p = padded, d = digest, e = direct)
            {
                Native.Md5Update(&h, t, (nuint)tail.Length);
                Native.Md5Final(&h, d);
                Md5Context bare;                            // the padded block itself fed to a new hash: its state is the digest
                Native.Md5Init(&bare);
                Native.Md5Update(&bare, p, 64);
                new ReadOnlySpan<byte>(&bare, 16).CopyTo(direct);
            }

            Assert.Equal(direct, digest);
        }
    }

    /// <summary>The one-shot digest of a message that ends at an inaccessible page.</summary>
    /// <param name="guard">The guard pages.</param>
    /// <param name="message">The octets, a page at most.</param>
    /// <returns>Their digest.</returns>
    private static byte[] OneShot(GuardedBuffer guard, byte[] message)
    {
        byte[] digest = new byte[16];
        fixed (byte* d = digest)
        {
            Native.Md5(guard.AtPageEnd(message), (nuint)message.Length, d);
        }

        return digest;
    }

    /// <summary>The digest through init, updates and final, each piece at the inaccessible page's edge in turn.</summary>
    /// <param name="guard">The guard pages.</param>
    /// <param name="message">The octets.</param>
    /// <param name="next">The next piece's octets, given how many are left (more are cut to that).</param>
    /// <returns>Their digest.</returns>
    private static byte[] InPieces(GuardedBuffer guard, byte[] message, Func<int, int> next)
    {
        byte[] digest = new byte[16];
        Md5Context h;
        Native.Md5Init(&h);
        for (int at = 0; at < message.Length;)
        {
            int piece = Math.Min(message.Length - at, next(message.Length - at));
            Native.Md5Update(&h, guard.AtPageEnd(message.AsSpan(at, piece)), (nuint)piece);
            at += piece;
        }

        fixed (byte* d = digest)
        {
            Native.Md5Final(&h, d);
        }

        return digest;
    }

    /// <summary>Whether every octet of a context is zero.</summary>
    /// <param name="h">The context.</param>
    /// <returns>True when all 112 are.</returns>
    private static bool IsZero(Md5Context* h) => new ReadOnlySpan<byte>(h, sizeof(Md5Context)).IndexOfAnyExcept((byte)0) < 0;
}
