// What the certificate-compression tests (M2 step 4g, RFC 8879) share: an independent reference
// for the three algorithms (.NET's ZLibStream and Brotli, the system's libzstd), the
// CompressedCertificate message built and read apart from the engine, the room an init's buffer
// needs, and chains that compress well or not at all.

using System.Buffers;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// RFC 8879 written apart from the engine, for its tests: each algorithm by a reference library -
/// zlib (1) by .NET's ZLibStream (RFC 1950), brotli (2) by .NET's BrotliEncoder and BrotliDecoder
/// (the Brotli project's code), zstd (3) by the system's libzstd (<see cref="SystemZstd"/>) - so a
/// CompressedCertificate the engine sends is proven readable by another implementation, and one a
/// test sends was not made by the engine. Nothing here is fast or general: one message at a time.
/// </summary>
internal static class CertificateCompression
{
    /// <summary>The algorithms' code points, our offer's order (zstd, brotli, zlib).</summary>
    internal static readonly ushort[] Algorithms = [3, 2, 1];

    /// <summary>The configuration bit of an algorithm (1 &lt;&lt; its code point).</summary>
    /// <param name="algorithm">1 zlib, 2 brotli, 3 zstd.</param>
    /// <returns>Its HTTPASM_TLS_COMPRESS_* bit.</returns>
    internal static uint Bit(int algorithm) => 1u << algorithm;

    /// <summary>
    /// Compresses with the reference library of an algorithm, at its strongest setting: zlib at
    /// SmallestSize, Brotli at quality 11 with a 22-bit window, zstd at level 19 with its content
    /// size (what a peer precompressing its chain would send).
    /// </summary>
    /// <param name="algorithm">1 zlib, 2 brotli, 3 zstd.</param>
    /// <param name="data">The octets (a Certificate message's body).</param>
    /// <returns>The compressed stream.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Another algorithm.</exception>
    /// <exception cref="InvalidOperationException">Brotli's encoder refused (never, with its bound's room).</exception>
    internal static byte[] Compress(int algorithm, byte[] data)
    {
        switch (algorithm)
        {
            case 1:
                {
                    using var output = new MemoryStream();
                    using (var zlib = new ZLibStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
                    {
                        zlib.Write(data);
                    }

                    return output.ToArray();
                }

            case 2:
                {
                    byte[] output = new byte[BrotliEncoder.GetMaxCompressedLength(data.Length)];
                    return BrotliEncoder.TryCompress(data, output, out int written, 11, 22)
                        ? output[..written]
                        : throw new InvalidOperationException("Brotli's encoder refused");
                }

            case 3:
                return SystemZstd.Compress(data, 19, 0, checksum: false, contentSize: true, longDistance: false);
            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "not one of RFC 8879's");
        }
    }

    /// <summary>
    /// Decompresses with the reference library, holding the output to exactly the length the
    /// message announced (RFC 8879 4's check): a stream that does not decode, decodes to another
    /// length, or has octets after its end is refused.
    /// </summary>
    /// <param name="algorithm">1 zlib, 2 brotli, 3 zstd.</param>
    /// <param name="data">The compressed stream.</param>
    /// <param name="length">The uncompressed_length announced.</param>
    /// <returns>The octets, or null when the reference refuses them or their length differs.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Another algorithm.</exception>
    internal static byte[]? Decompress(int algorithm, byte[] data, int length)
    {
        byte[]? decoded;
        switch (algorithm)
        {
            case 1:
                try
                {
                    // ZLibStream reads the stream to its Adler-32; the octets after it are what
                    // the source has left (refused here, as RFC 1950 frames one stream)
                    using var source = new MemoryStream(data);
                    using var zlib = new ZLibStream(source, CompressionMode.Decompress);
                    using var output = new MemoryStream();
                    zlib.CopyTo(output);
                    decoded = source.Position == source.Length ? output.ToArray() : null;
                }
                catch (InvalidDataException)
                {
                    decoded = null;
                }

                break;
            case 2:
                {
                    // one octet of room past the length: a stream that would write more is caught
                    byte[] output = new byte[length + 1];
                    using var decoder = new BrotliDecoder();
                    OperationStatus status = decoder.Decompress(data, output, out int consumed, out int written);
                    decoded = status == OperationStatus.Done && consumed == data.Length ? output[..written] : null;
                    break;
                }

            case 3:
                decoded = SystemZstd.Decompress(data);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "not one of RFC 8879's");
        }

        return decoded is not null && decoded.Length == length ? decoded : null;
    }

    /// <summary>
    /// A CompressedCertificate message (RFC 8879 4) standing for a Certificate message: type 25,
    /// its uint24 length, the algorithm, uncompressed_length (the Certificate's body), and
    /// compressed_certificate_message - the body compressed by the reference, or the test's data
    /// and length in their place (a broken message).
    /// </summary>
    /// <param name="algorithm">The algorithm field (any value).</param>
    /// <param name="certificate">The Certificate message, its 4-octet header included.</param>
    /// <param name="uncompressedLength">The uncompressed_length field instead of the body's.</param>
    /// <param name="data">The compressed data instead of the reference's.</param>
    /// <returns>The message.</returns>
    internal static byte[] Message(int algorithm, byte[] certificate, int? uncompressedLength = null, byte[]? data = null)
    {
        byte[] body = certificate[4..];
        byte[] compressed = data ?? Compress(algorithm, body);
        return TlsTestClient.Message(TlsEngine.CompressedCertificate, [.. TlsTestClient.U16((ushort)algorithm),
            .. TlsTestClient.U24(uncompressedLength ?? body.Length), .. TlsTestClient.U24(compressed.Length), .. compressed]);
    }

    /// <summary>
    /// Reads a CompressedCertificate apart from the engine: its fields whole (the data's length the
    /// rest of the body, exactly), its data decoded by the reference to uncompressed_length.
    /// </summary>
    /// <param name="message">The message, its header included.</param>
    /// <returns>The algorithm and the Certificate message it stands for (type 11, the decoded body).</returns>
    /// <exception cref="InvalidDataException">The message does not read, or its data does not decode
    /// to the length it announces.</exception>
    internal static (int Algorithm, byte[] Certificate) Read(byte[] message)
    {
        if (message.Length < 4 + 2 + 3 + 3 + 1 || message[0] != TlsEngine.CompressedCertificate)
        {
            throw new InvalidDataException("not a CompressedCertificate");
        }

        int algorithm = (message[4] << 8) | message[5];
        int length = (message[6] << 16) | (message[7] << 8) | message[8];
        int n = (message[9] << 16) | (message[10] << 8) | message[11];
        if (n == 0 || 12 + n != message.Length)
        {
            throw new InvalidDataException("compressed_certificate_message does not fill the message");
        }

        byte[] body = Decompress(algorithm, message[12..], length)
            ?? throw new InvalidDataException($"algorithm {algorithm}: the data does not decode to {length} octets");
        return (algorithm, TlsTestClient.Message(11, body));
    }

    /// <summary>
    /// The octets an init's buffer needs past the Certificate message(s) for the compressed ones:
    /// for each enabled algorithm and each message, the head and the encoder's bound over the
    /// message's body (the library's own bound functions: what init reserves).
    /// </summary>
    /// <param name="chain">The chain (DER certificates, the leaf first).</param>
    /// <param name="algorithms">HTTPASM_TLS_COMPRESS_* bits.</param>
    /// <param name="dc">A delegated credential's octets (4f3: its message's room too), or null.</param>
    /// <returns>The octets.</returns>
    internal static int Room(IReadOnlyList<byte[]> chain, uint algorithms, byte[]? dc = null)
    {
        int plain = 8 + chain.Sum(c => c.Length + 5);                  // header, context, list, entries
        var bodies = new List<int> { plain - 4 };
        if (dc is not null)
        {
            bodies.Add(plain + 4 + dc.Length - 4);
        }

        long room = 0;
        foreach (int body in bodies)
        {
            if ((algorithms & TlsEngine.CompressZlib) != 0)
            {
                room += TlsEngine.CompressedHead + (long)Native.ZlibCompressBound((nuint)body);
            }

            if ((algorithms & TlsEngine.CompressBrotli) != 0)
            {
                room += TlsEngine.CompressedHead + (long)Native.BrotliCompressBound((nuint)body);
            }

            if ((algorithms & TlsEngine.CompressZstd) != 0)
            {
                room += TlsEngine.CompressedHead + (long)Native.ZstdCompressBound((nuint)body);
            }
        }

        return (int)room;
    }

    /// <summary>compress_certificate's extension data (RFC 8879 3): the algorithms, a uint8 length
    /// then each as a uint16, in the order given.</summary>
    /// <param name="algorithms">The code points (any values: a test's broken lists too).</param>
    /// <returns>The data.</returns>
    internal static byte[] Offer(params ushort[] algorithms) => TlsTestClient.V8([.. algorithms.SelectMany(TlsTestClient.U16)]);

    /// <summary>The chains made once (their keys are generated: slow), by kind.</summary>
    private static readonly Dictionary<string, (byte[] Key, List<byte[]> Chain)> Chains = [];

    /// <summary>
    /// A chain as a server sends one: a P-256 leaf for localhost with its subjectAltName, signed by
    /// an intermediate, signed by a root - three certificates sharing names and OIDs, which is what
    /// certificate compression gains on. "random" instead: a self-signed P-256 leaf named "CN=x"
    /// and nothing else but a private extension of 32 KiB of random octets, which zlib and
    /// Brotli never make smaller (their stored and uncompressed forms cost more than the head
    /// saves; the signature algorithm's OID, at both ends, lies past their windows) and zstd only
    /// sometimes, by a few octets (its Huffman literals' small gain on a sample of random octets
    /// against its raw blocks' headers: TlsCompressionTests judges it by its own output).
    /// </summary>
    /// <param name="kind">"chain" or "random".</param>
    /// <returns>The leaf's PKCS#8 key and the chain, the leaf first.</returns>
    /// <exception cref="ArgumentException">Another kind.</exception>
    internal static (byte[] Key, List<byte[]> Chain) Chain(string kind = "chain")
    {
        lock (Chains)
        {
            if (Chains.TryGetValue(kind, out (byte[], List<byte[]>) made))
            {
                return made;
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafRequest = new CertificateRequest("CN=localhost, O=HttpAsm Tests, C=US", leafKey, HashAlgorithmName.SHA256);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            names.AddDnsName("www.localhost");
            leafRequest.CertificateExtensions.Add(names.Build());
            leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
            switch (kind)
            {
                case "chain":
                    {
                        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                        var rootRequest = new CertificateRequest("CN=HttpAsm Test Root, O=HttpAsm Tests, C=US", rootKey, HashAlgorithmName.SHA384);
                        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-2), now.AddDays(30));
                        using ECDsa intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                        var intermediateRequest = new CertificateRequest("CN=HttpAsm Test Intermediate, O=HttpAsm Tests, C=US", intermediateKey, HashAlgorithmName.SHA384);
                        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
                        using X509Certificate2 intermediate = intermediateRequest.Create(root, now.AddDays(-1), now.AddDays(20), [1, 2]);
                        using X509Certificate2 intermediateWithKey = intermediate.CopyWithPrivateKey(intermediateKey);
                        using X509Certificate2 leaf = leafRequest.Create(intermediateWithKey, now.AddDays(-1), now.AddDays(10), [3, 4]);
                        made = (leafKey.ExportPkcs8PrivateKey(), [leaf.RawData, intermediate.RawData, root.RawData]);
                        break;
                    }

                case "random":
                    {
                        var bare = new CertificateRequest("CN=x", leafKey, HashAlgorithmName.SHA256);
                        bare.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.55555.1", RandomNumberGenerator.GetBytes(32768), critical: false));
                        using X509Certificate2 leaf = bare.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
                        made = (leafKey.ExportPkcs8PrivateKey(), [leaf.RawData]);
                        break;
                    }

                default:
                    throw new ArgumentException($"unknown chain {kind}", nameof(kind));
            }

            Chains[kind] = made;
            return made;
        }
    }

    /// <summary>A server configuration's compression and the room its init needs, for a harness's
    /// configure and certificateExtra.</summary>
    /// <param name="algorithms">HTTPASM_TLS_COMPRESS_* bits.</param>
    /// <returns>The setter.</returns>
    internal static unsafe ConfigSetter Server(uint algorithms) => c => c->Compression = algorithms;

    /// <summary>A client configuration's compression.</summary>
    /// <param name="algorithms">HTTPASM_TLS_COMPRESS_* bits.</param>
    /// <returns>The setter.</returns>
    internal static unsafe ClientConfigSetter Client(uint algorithms) => c => c->Compression = algorithms;
}
