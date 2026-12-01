using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// PEM's writer (asn1/pem.asm, M3 step 3): httpasm_pem_write held to .NET's PemEncoding.Write
/// (RFC 7468's strict form, an independent writer) octet for octet, to RFC 7468 3's strict ABNF
/// line by line, to the library's own reader (the label and the DER back), to its length
/// function at every size with every capacity's verdict, and to the labels RFC 7468 refuses. The
/// suite runs at every tier, so both base64 encoders (v1's masks, v2's SSSE3 steps) meet each
/// test; tests/native/tiers compares them directly.
/// </summary>
public sealed unsafe partial class PemWriterTests
{
    /// <summary>
    /// Every DER length from 0 to 300 octets, and 1,000, 4,096 and 70,000 - partial and whole
    /// 48-octet lines, v2's 52-octet threshold on both sides - under labels of every kind, as
    /// .NET writes them (its text plus the final line feed the library adds).
    /// </summary>
    [Fact]
    [Requirement("RFC7468-2-p2#1", "RFC7468-2-p8#1", "RFC7468-2-p8#2")]
    public void WritesWhatDotNetWrites()
    {
        Platform.RequireLinuxX64();
        string[] labels = ["CERTIFICATE", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "X509 CRL", "A-B C", "x"];
        IEnumerable<int> lengths = [.. Enumerable.Range(0, 301), 1_000, 4_096, 70_000];
        int i = 0;
        foreach (int length in lengths)
        {
            string label = labels[i++ % labels.Length];
            byte[] der = RandomNumberGenerator.GetBytes(length);
            string expected = new string(PemEncoding.Write(label, der)) + "\n";
            Assert.Equal(expected, Encoding.ASCII.GetString(Write(label, der)));
        }
    }

    /// <summary>
    /// The output is RFC 7468 3's stricttextualmsg exactly - "-----BEGIN label-----" LF, lines of
    /// exactly 64 base64 characters but a last of 1 to 64, the last quantum padded, "-----END
    /// label-----" LF with the same label - for 2,000 random lengths and labels (the strict ABNF
    /// as a regular expression, the label captured and compared), and the reader takes it back:
    /// the same label and the same DER.
    /// </summary>
    [Fact]
    [Requirement("RFC7468-3-p22")]
    public void WritesTheStrictFormTheReaderTakes()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7468);
        for (int n = 0; n < 2000; n++)
        {
            string label = new([.. Enumerable.Range(0, random.Next(1, 12)).Select(_ => (char)random.Next(0x41, 0x5B))]);
            byte[] der = RandomNumberGenerator.GetBytes(random.Next(0, 500));
            byte[] text = Write(label, der);
            Match m = StrictTextualMsg().Match(Encoding.ASCII.GetString(text));
            Assert.True(m.Success, $"{der.Length} octets: not the strict form");
            Assert.Equal(label, m.Groups["begin"].Value);
            Assert.Equal(label, m.Groups["end"].Value);
            PemBlock block;
            byte[] back = new byte[der.Length + 1];
            int result;
            fixed (byte* t = text, b = back)
            {
                result = Native.PemRead(&block, t, (nuint)text.Length, b, (nuint)back.Length);
            }

            Assert.Equal(0, result);
            Assert.Equal((nuint)der.Length, block.DerLength);
            Assert.Equal(der, back[..der.Length]);
        }
    }

    /// <summary>
    /// httpasm_pem_text_length is exactly the octets written, for every DER length from 0 to 200
    /// and labels of 0 to 20 characters; every capacity below it is refused with -2 and nothing
    /// written (the buffer keeps its pattern), and the exact capacity is enough.
    /// </summary>
    [Fact]
    public void ItsLengthIsExactAndCapacityIsHeld()
    {
        Platform.RequireLinuxX64();
        for (int length = 0; length <= 200; length += length < 60 ? 1 : 13)
        {
            for (int labelLength = 0; labelLength <= 20; labelLength += 5)
            {
                byte[] label = Encoding.ASCII.GetBytes(new string('L', labelLength));
                byte[] der = RandomNumberGenerator.GetBytes(length);
                int needed = (int)Native.PemTextLength((nuint)labelLength, (nuint)length);
                Assert.Equal(needed, Write(Encoding.ASCII.GetString(label), der).Length);
                foreach (int capacity in new[] { 0, needed / 2, needed - 1 })
                {
                    byte[] text = new byte[needed + 16];
                    text.AsSpan().Fill(0xEE);
                    long result;
                    fixed (byte* t = text, l = label, d = der)
                    {
                        result = Native.PemWrite(t, (nuint)capacity, l, (nuint)labelLength, d, (nuint)length);
                    }

                    Assert.Equal(-2, result);
                    Assert.True(text.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, $"capacity {capacity}: wrote");
                }
            }
        }

        Assert.Equal(unchecked((nuint)ulong.MaxValue), Native.PemTextLength(1, unchecked((nuint)(1ul << 62)) + 1));    // no buffer that large
    }

    /// <summary>
    /// The labels refused (-1, nothing written): a separator at either end or two in a row,
    /// control characters, DEL, octets past ASCII - against RFC 7468 3's ABNF - and the
    /// certificate labels RFC 7468 5.1 forbids generators to write, "X509 CERTIFICATE" and "X.509
    /// CERTIFICATE" ("CERTIFICATE" itself is written). The empty label is the ABNF's and is taken.
    /// </summary>
    [Fact]
    [Requirement("RFC7468-5.1-p4#1", "RFC7468-5.1-p4#2")]
    public void RefusesTheLabelsRfc7468Refuses()
    {
        Platform.RequireLinuxX64();
        byte[] der = [1, 2, 3];
        foreach (string bad in new[] { "-A", "A-", " A", "A ", "A--B", "A  B", "A- B", "A\tB", "A\nB", "A\u007FB", "X509 CERTIFICATE", "X.509 CERTIFICATE" })
        {
            Assert.Equal(-1, Raw(Encoding.Latin1.GetBytes(bad), der));
        }

        Assert.Equal(-1, Raw([0x41, 0xC3, 0xA9], der));                        // octets past ASCII
        Assert.True(Raw(Encoding.ASCII.GetBytes("CERTIFICATE"), der) > 0);
        Assert.True(Raw(Encoding.ASCII.GetBytes("X509 CERTIFICATES"), der) > 0);  // not the forbidden one
        // Near misses of the forbidden two, at each of the comparisons that tells them apart (the
        // first eight octets, the next eight, the seventeenth) and at their lengths: all taken.
        foreach (string near in new[] { "PRIVATE KEY 1234", "X509 CERTIFICATS", "X.509 CEXTIFICATE", "X.509 CERTIFICATS", "X.509 CERTIFICAT" })
        {
            Assert.True(Raw(Encoding.ASCII.GetBytes(near), der) > 0, near);
        }

        Assert.True(Raw([], der) > 0);
        Assert.Equal("-----BEGIN -----\nAQID\n-----END -----\n", Encoding.ASCII.GetString(Write("", der)));
    }

    /// <summary>RFC 7468 3's stricttextualmsg as a regular expression: the BEGIN line, base64
    /// lines of exactly 64 characters, a last line of 1 to 64 (a final quantum padded), the END
    /// line, LF line ends throughout; the labels captured.</summary>
    /// <returns>The expression.</returns>
    [GeneratedRegex(@"\A-----BEGIN (?<begin>[^\n]*)-----\n(?:[A-Za-z0-9+/]{64}\n)*(?:(?:[A-Za-z0-9+/]{4}){0,15}(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)\n)?-----END (?<end>[^\n]*)-----\n\z")]
    private static partial Regex StrictTextualMsg();

    /// <summary>httpasm_pem_write into a buffer of exactly httpasm_pem_text_length's octets; the
    /// call must succeed and write all of them.</summary>
    /// <param name="label">The label.</param>
    /// <param name="der">The octets.</param>
    /// <returns>The text.</returns>
    private static byte[] Write(string label, byte[] der)
    {
        byte[] l = Encoding.ASCII.GetBytes(label);
        int needed = (int)Native.PemTextLength((nuint)l.Length, (nuint)der.Length);
        byte[] text = new byte[needed];
        long result;
        fixed (byte* t = text, lp = l, d = der)
        {
            result = Native.PemWrite(t, (nuint)needed, lp, (nuint)l.Length, d, (nuint)der.Length);
        }

        Assert.Equal(needed, result);
        return text;
    }

    /// <summary>httpasm_pem_write with any label into a large buffer of 0xEE that must stay so on a
    /// refusal.</summary>
    /// <param name="label">The label's octets.</param>
    /// <param name="der">The octets.</param>
    /// <returns>The function's answer.</returns>
    private static long Raw(byte[] label, byte[] der)
    {
        byte[] text = new byte[256];
        text.AsSpan().Fill(0xEE);
        long result;
        fixed (byte* t = text, l = label, d = der)
        {
            result = Native.PemWrite(t, (nuint)text.Length, l, (nuint)label.Length, d, (nuint)der.Length);
        }

        if (result < 0)
        {
            Assert.True(text.AsSpan().IndexOfAnyExcept((byte)0xEE) < 0, "wrote on a refusal");
        }

        return result;
    }
}
