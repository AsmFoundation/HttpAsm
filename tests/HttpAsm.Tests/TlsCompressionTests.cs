using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// TLS certificate compression (M2 step 4g, RFC 8879; tls/compression.asm): the encoders' bounds,
/// what a configuration's init precompresses (read back by reference libraries), what each role
/// sends - the smallest message in an algorithm the peer listed, or the Certificate as it is - and
/// takes, against the tests' own client and server (whose CompressedCertificates the reference
/// libraries make and read, apart from the engine) and engine against engine, every refusal by
/// its alert.
/// </summary>
public sealed unsafe class TlsCompressionTests
{
    /// <summary>x25519 alone: one share, no retry.</summary>
    private static readonly ushort[] X25519 = [TlsEngine.X25519];

    /// <summary>The algorithm sets a configuration may enable: each alone, a pair, all three.</summary>
    /// <returns>The sets.</returns>
    public static TheoryData<uint> AlgorithmSets() =>
    [
        TlsEngine.CompressZlib, TlsEngine.CompressBrotli, TlsEngine.CompressZstd,
        TlsEngine.CompressZlib | TlsEngine.CompressZstd, TlsEngine.CompressAll,
    ];

    /// <summary>The three algorithms by code point.</summary>
    /// <returns>1, 2, 3.</returns>
    public static TheoryData<int> EachAlgorithm() => [1, 2, 3];

    // ---- the encoders' bounds ----------------------------------------------------------------

    /// <summary>
    /// Each encoder's bound is its formula - zlib's length + 6 + 5 per block of 65,535 (one at
    /// least), Brotli's length + 1 + 4 per meta-block of 2^24 (one at least), zstd's length + 14 + 3
    /// per 6,144 octets (one at least: a block of 2,048 sequences covers that much) - and
    /// saturates at SIZE_MAX where the sum would pass it.
    /// </summary>
    [Fact]
    public void BoundsAreTheirFormulas()
    {
        Platform.RequireLinuxX64();
        static ulong Blocks(ulong n, ulong size) => Math.Max(1, (n + size - 1) / size);
        foreach (ulong n in new ulong[] { 0, 1, 2, 100, 6143, 6144, 6145, 16384, 65534, 65535, 65536, 131070, 131071, (1 << 24) - 1, 1 << 24, (1 << 24) + 1, 1UL << 40 })
        {
            Assert.Equal(n + 6 + (5 * Blocks(n, 65535)), (ulong)Native.ZlibCompressBound((nuint)n));
            Assert.Equal(n + 1 + (4 * Blocks(n, 1 << 24)), (ulong)Native.BrotliCompressBound((nuint)n));
            Assert.Equal(n + 14 + (3 * Blocks(n, 6144)), (ulong)Native.ZstdCompressBound((nuint)n));
        }

        foreach (nuint huge in new[] { nuint.MaxValue, nuint.MaxValue - 5 })
        {
            Assert.Equal(nuint.MaxValue, Native.ZlibCompressBound(huge));
            Assert.Equal(nuint.MaxValue, Native.BrotliCompressBound(huge));
            Assert.Equal(nuint.MaxValue, Native.ZstdCompressBound(huge));
        }
    }

    /// <summary>
    /// A capacity of the bound never answers -2, whatever the input: random octets (each encoder's
    /// stored, uncompressed or raw form - zlib and Brotli then fill their bounds exactly at 64 KiB),
    /// a run of one octet, text, and for zstd the input its bound is shaped by - short matches
    /// close by among random octets, which end blocks at 2,048 sequences - at lengths across the
    /// blocks' edges.
    /// </summary>
    [Fact]
    public void BoundsHoldForEveryInput()
    {
        Platform.RequireLinuxX64();
        var random = new Random(4087);
        int[] lengths = [0, 1, 2, 3, 15, 16, 100, 1000, 6143, 6144, 6145, 12289, 16383, 16384, 16385, 40000, 65535, 65536, 65537, 140000];
        foreach (int n in lengths)
        {
            byte[] noise = new byte[n];
            random.NextBytes(noise);
            byte[] run = new byte[n];
            Array.Fill(run, (byte)'a');
            byte[] text = [.. Enumerable.Range(0, n).Select(i => (byte)"the certificate compression test text "[i % 38])];
            // short matches: 3-octet tokens from a set of 64, repeated within 1 KiB, between random
            // literals
            byte[] tokens = new byte[64 * 3];
            random.NextBytes(tokens);
            byte[] shortMatches = new byte[n];
            for (int i = 0; i < n; i += 4)
            {
                int t = random.Next(64);
                for (int k = 0; k < 3 && i + k < n; k++)
                {
                    shortMatches[i + k] = tokens[(t * 3) + k];
                }

                if (i + 3 < n)
                {
                    shortMatches[i + 3] = (byte)random.Next(256);
                }
            }

            foreach ((string what, byte[] input) in new[] { ("noise", noise), ("a run", run), ("text", text), ("short matches", shortMatches) })
            {
                foreach ((string codec, nuint bound, Func<byte[], int, long> compress) in Encoders(n))
                {
                    long answer = compress(input, (int)bound);
                    Assert.True(answer > 0 && (ulong)answer <= bound, $"{codec}, {what}, {n} octets: {answer} against {bound}");
                }
            }

            if (n == 65536)
            {
                // the stored and uncompressed forms fill their bounds: the bounds are tight
                Assert.Equal((long)Native.ZlibCompressBound((nuint)n), Compress(&Native.ZlibCompress, noise, (int)Native.ZlibCompressBound((nuint)n)));
                Assert.Equal((long)Native.BrotliCompressBound((nuint)n), Compress(&Native.BrotliCompress, noise, (int)Native.BrotliCompressBound((nuint)n)));
            }
        }
    }

    /// <summary>The three encoders with their bounds for one length.</summary>
    /// <param name="n">The input's length.</param>
    /// <returns>Each encoder's name, bound and call.</returns>
    private static (string Codec, nuint Bound, Func<byte[], int, long> Compress)[] Encoders(int n) =>
    [
        ("zlib", Native.ZlibCompressBound((nuint)n), (input, capacity) => Compress(&Native.ZlibCompress, input, capacity)),
        ("brotli", Native.BrotliCompressBound((nuint)n), (input, capacity) => Compress(&Native.BrotliCompress, input, capacity)),
        ("zstd", Native.ZstdCompressBound((nuint)n), (input, capacity) => Compress(&Native.ZstdCompress, input, capacity)),
    ];

    /// <summary>Whether two chains hold the same certificates in the same order.</summary>
    /// <param name="expected">The chain sent.</param>
    /// <param name="actual">The chain reported.</param>
    private static void SameChain(IReadOnlyList<byte[]> expected, IReadOnlyList<byte[]> actual)
    {
        Assert.Equal(expected.Count, actual.Count);
        for (int i = 0; i < expected.Count; i++)
        {
            Assert.Equal(expected[i], actual[i]);
        }
    }

    /// <summary>A stream cut short by 8 octets: every decoder refuses a stream that ends early,
    /// whatever octets it held (a flipped octet could still decode, to other octets of the same
    /// length, in a format without a checksum).</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>It, without its last 8 octets.</returns>
    private static byte[] Cut(byte[] stream) => stream[..^8];

    /// <summary>One encoder over pinned arrays.</summary>
    /// <param name="encoder">The library's encoder.</param>
    /// <param name="input">The octets.</param>
    /// <param name="capacity">The output's room.</param>
    /// <returns>The encoder's answer.</returns>
    private static long Compress(delegate*<byte*, nuint, byte*, nuint, long> encoder, byte[] input, int capacity)
    {
        byte[] output = new byte[capacity];
        fixed (byte* o = output, i = input)
        {
            return encoder(capacity == 0 ? null : o, (nuint)capacity, input.Length == 0 ? null : i, (nuint)input.Length);
        }
    }

    // ---- init ------------------------------------------------------------------------------

    /// <summary>
    /// A server configuration's init precompresses its Certificate message in each enabled
    /// algorithm (RFC 8879 4, 4-5's formats): each CompressedCertificate right after the message
    /// and after each other in slot order, its header the message's (type 25, its body's
    /// length), its algorithm, uncompressed_length the Certificate's body's, its data what the
    /// reference library decodes back to that body exactly, and smaller than the message; the
    /// slots of algorithms not enabled, and the credential's variant without a credential, 0.
    /// A client configuration with a key does the same; one without a key makes none.
    /// </summary>
    /// <param name="algorithms">The enabled set.</param>
    [Theory]
    [MemberData(nameof(AlgorithmSets))]
    [Requirement("RFC8879-4-5#1", "RFC8879-4-5#2", "RFC8879-4-5#3", "RFC8879-5-2")]
    public void PrecompressesItsCertificateMessage(uint algorithms)
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        int room = CertificateCompression.Room(chain, algorithms);
        using (var server = new TlsServerHarness(key, chain, groups: X25519, configure: CertificateCompression.Server(algorithms), certificateExtra: room))
        {
            Assert.Equal(0, server.ConfigAnswer);
            TlsServerConfig c = server.Config;
            Check(c.Certificate, c.CertificateLength, c.Compressed, c.CompressedLengths, algorithms, null);
        }

        using (var client = new TlsClientHarness(key, chain, groups: X25519, configure: CertificateCompression.Client(algorithms), certificateExtra: room))
        {
            Assert.Equal(0, client.ConfigAnswer);
            TlsClientConfig c = client.Config;
            Check(c.Certificate, c.CertificateLength, c.Compressed, c.CompressedLengths, algorithms, null);
        }

        // no key, no chain: nothing to compress (the algorithms are still offered)
        using (var anonymous = new TlsClientHarness(groups: X25519, configure: CertificateCompression.Client(algorithms)))
        {
            Assert.Equal(0, anonymous.ConfigAnswer);
            TlsClientConfig c = anonymous.Config;
            Assert.True(c.Compressed == null);
            for (int i = 0; i < 6; i++)
            {
                Assert.Equal(0u, c.CompressedLengths[i]);
            }
        }
    }

    /// <summary>Checks a configuration's precompressed messages (see
    /// <see cref="PrecompressesItsCertificateMessage"/>): each enabled one kept exactly when the
    /// library's own encoder makes it smaller than the message it stands for (its head,
    /// HTTPASM_TLS_COMPRESSED_HEAD, and the encoded body under the plain message's octets), and
    /// then of exactly that size, decoding to the message; dropped (its slot 0) otherwise. The
    /// rule is ha_tls_compress_chain's: a message of random octets - a fresh delegated
    /// credential's key and signature - may not shrink, Brotli's framing and all (CI run
    /// 46584612769 met one: this check had asked every slot to be made).</summary>
    /// <param name="certificate">The Certificate message.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="compressed">The first compressed message.</param>
    /// <param name="lengths">Their octets by slot.</param>
    /// <param name="algorithms">The enabled set.</param>
    /// <param name="dcLength">The credential's octets (its message's variant), or null for none.</param>
    private static void Check(byte* certificate, nuint length, byte* compressed, uint* lengths, uint algorithms, int? dcLength)
    {
        Assert.True(compressed == certificate + length + (dcLength is { } d ? length + 4 + (nuint)d : 0), "right after the Certificate message(s)");
        byte* at = compressed;
        for (int slot = 0; slot < 6; slot++)
        {
            int algorithm = (slot % 3) + 1;
            bool variant = slot >= 3;
            if ((algorithms & CertificateCompression.Bit(algorithm)) == 0 || (variant && dcLength is null))
            {
                Assert.True(lengths[slot] == 0, $"slot {slot}: not made");
                continue;
            }

            byte[] plain = variant
                ? new ReadOnlySpan<byte>(certificate + length, (int)length + 4 + dcLength!.Value).ToArray()
                : new ReadOnlySpan<byte>(certificate, (int)length).ToArray();
            long encoded = Encoded(algorithm, plain.AsSpan(4));
            if (TlsEngine.CompressedHead + encoded >= plain.Length)
            {
                Assert.True(lengths[slot] == 0, $"slot {slot}: {TlsEngine.CompressedHead + encoded} octets would not be smaller than {plain.Length}, yet made");
                continue;
            }

            Assert.True(lengths[slot] == TlsEngine.CompressedHead + encoded, $"slot {slot}: {lengths[slot]}, the encoder's {TlsEngine.CompressedHead + encoded}");
            byte[] message = new ReadOnlySpan<byte>(at, (int)lengths[slot]).ToArray();
            Assert.Equal(TlsEngine.CompressedCertificate, message[0]);
            Assert.Equal(message.Length - 4, (message[1] << 16) | (message[2] << 8) | message[3]);
            (int read, byte[] decoded) = CertificateCompression.Read(message);
            Assert.Equal(algorithm, read);
            Assert.Equal(plain, decoded);
            at += lengths[slot];
        }
    }

    /// <summary>The octets the library's own encoder makes of a body (what config init runs for
    /// a slot), with room to spare.</summary>
    /// <param name="algorithm">1 zlib, 2 Brotli, 3 Zstandard (RFC 8879's code points).</param>
    /// <param name="body">The Certificate message's body.</param>
    /// <returns>The encoded octets' count.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The encoder refused the body.</exception>
    private static long Encoded(int algorithm, ReadOnlySpan<byte> body)
    {
        byte[] output = new byte[body.Length * 2 + 1024];
        long n;
        fixed (byte* o = output)
        fixed (byte* i = body)
        {
            n = algorithm switch
            {
                1 => Native.ZlibCompress(o, (nuint)output.Length, i, (nuint)body.Length),
                2 => Native.BrotliCompress(o, (nuint)output.Length, i, (nuint)body.Length),
                _ => Native.ZstdCompress(o, (nuint)output.Length, i, (nuint)body.Length),
            };
        }

        Assert.True(n > 0, $"algorithm {algorithm}: the encoder answered {n}");
        return n;
    }

    /// <summary>
    /// The buffer init needs with compression is the messages' octets and, for each enabled
    /// algorithm and each message, the head and the encoder's bound over its body - what -3 then
    /// reports in certificate_length, whatever capacity came (none, the Certificate message's
    /// alone, one octet short), and what is enough exactly; with a delegated credential (4f3) both
    /// messages' room. Without compression the Certificate message alone is enough.
    /// </summary>
    [Fact]
    public void MeasuresItsBufferByTheEncodersBounds()
    {
        Platform.RequireLinuxX64();
        (byte[] keyFile, List<byte[]> chain) = CertificateCompression.Chain();
        using var key = new TlsConfigTests.LoadedKey(keyFile);
        int plain = 8 + chain.Sum(c => c.Length + 5);
        foreach (uint algorithms in new[] { TlsEngine.CompressZlib, TlsEngine.CompressBrotli, TlsEngine.CompressZstd, TlsEngine.CompressAll })
        {
            int needed = plain + CertificateCompression.Room(chain, algorithms);
            foreach (int capacity in new[] { 0, plain, needed - 1 })
            {
                Assert.Equal(-3, TlsConfigTests.Init(key.Key, chain, c => c->Compression = algorithms, capacity, out TlsServerConfig refused, out _));
                Assert.Equal((nuint)needed, refused.CertificateLength);
            }

            Assert.Equal(0, TlsConfigTests.Init(key.Key, chain, c => c->Compression = algorithms, needed, out TlsServerConfig config, out _));
            Assert.Equal((nuint)plain, config.CertificateLength);
        }

        Assert.Equal(0, TlsConfigTests.Init(key.Key, chain, null, plain, out _, out _));

        // a credential's second message: its room counted too
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p256");
        (long made, byte[] dc) = Delegation.Make(leaf, spki, 0x0403, 0x0403, 86400);
        Assert.True(made > 0);
        using var native = new NativeOctets(dc);
        using var credentialKey = new NativeKey(dcKey);
        using var leafKey = new TlsConfigTests.LoadedKey(leaf.Key);
        int both = Delegation.Extra([leaf.Certificate], dc) + 8 + leaf.Certificate.Length + 5;
        int withDc = both + CertificateCompression.Room([leaf.Certificate], TlsEngine.CompressAll, dc);
        void SetDc(TlsServerConfig* c)
        {
            c->Dc = native.Pointer;
            c->DcLength = (nuint)dc.Length;
            c->DcKey = credentialKey.Pointer;
            c->Compression = TlsEngine.CompressAll;
        }

        Assert.Equal(-3, TlsConfigTests.Init(leafKey.Key, [leaf.Certificate], SetDc, withDc - 1, out TlsServerConfig shortDc, out _));
        Assert.Equal((nuint)withDc, shortDc.CertificateLength);
        Assert.Equal(0, TlsConfigTests.Init(leafKey.Key, [leaf.Certificate], SetDc, withDc, out _, out _));
    }

    /// <summary>
    /// A compression bit RFC 8879 does not define (bit 0, bit 4 and up) is refused by both inits
    /// (-1): an algorithm the library would offer and could not decode.
    /// </summary>
    [Fact]
    public void RefusesAlgorithmsItDoesNotKnow()
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        int room = CertificateCompression.Room(chain, TlsEngine.CompressAll) + 4096;
        foreach (uint bits in new[] { 1u, 1u << 4, 1u << 31, TlsEngine.CompressAll | 1 })
        {
            using var server = new TlsServerHarness(key, chain, groups: X25519, configure: CertificateCompression.Server(bits), certificateExtra: room);
            Assert.True(server.ConfigAnswer == -1, $"server, {bits:x}: {server.ConfigAnswer}");
            using var client = new TlsClientHarness(groups: X25519, configure: CertificateCompression.Client(bits));
            Assert.True(client.ConfigAnswer == -1, $"client, {bits:x}: {client.ConfigAnswer}");
        }
    }

    /// <summary>
    /// A chain compression cannot shrink (a leaf carrying 32 KiB of random octets): init gives
    /// back a message that is not smaller than the Certificate (its slot 0, its octets reused).
    /// zlib's stored form and Brotli's uncompressed one cost 11 and 5 octets past the body, and
    /// the head 8 more than a Certificate's header: on random octets they never win, so their
    /// slots are 0 every time. zstd's raw blocks cost about as much as its Huffman literals save
    /// on 32 KiB of random octets (measured: within 6 octets either way, run to run), so its slot
    /// is held to its own encoder's output: kept exactly when 12 + that output is smaller. A
    /// client listing every algorithm then gets zstd's message when kept, else the Certificate
    /// as it is (RFC 8879 4's MAY: compression is the sender's choice).
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-1")]
    public void KeepsTheMessageWhenCompressionGainsNothing()
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain("random");
        using var server = new TlsServerHarness(key, chain, groups: X25519, configure: CertificateCompression.Server(TlsEngine.CompressAll),
            certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
        Assert.Equal(0, server.ConfigAnswer);
        TlsServerConfig c = server.Config;
        Assert.Equal(0u, c.CompressedLengths[0]);
        Assert.Equal(0u, c.CompressedLengths[1]);
        byte[] plain = new ReadOnlySpan<byte>(c.Certificate, (int)c.CertificateLength).ToArray();
        byte[] body = plain[4..];
        long zstd = Compress(&Native.ZstdCompress, body, (int)Native.ZstdCompressBound((nuint)body.Length));
        Assert.True(zstd > 0);
        bool kept = TlsEngine.CompressedHead + zstd < plain.Length;
        Assert.Equal(kept ? (uint)(TlsEngine.CompressedHead + zstd) : 0u, c.CompressedLengths[2]);
        for (int i = 3; i < 6; i++)
        {
            Assert.Equal(0u, c.CompressedLengths[i]);
        }

        using var client = new TlsTestClient { Suites = [0x1301], SignatureAlgorithms = [0x0403] };
        client.Extra.Add((27, CertificateCompression.Offer(3, 2, 1)));
        TlsServerRulesTests.Complete(server, client);
        Assert.Equal(kept ? 3 : 0, client.CertificateAlgorithm);
        Assert.Equal(chain[0], client.Certificate);
        Assert.Equal((TlsEngine.CompressAll, kept ? 3u : 0u, 0u), server.Compression());
    }

    // ---- the server sending ----------------------------------------------------------------------

    /// <summary>The offers a client's compress_certificate may make, by name: its list, and the
    /// algorithm bits it means to the server.</summary>
    /// <returns>Each offer.</returns>
    public static TheoryData<string> Offers() => ["zlib", "brotli", "zstd", "zstd brotli zlib", "zlib zstd", "grease brotli", "unknown only", "none"];

    /// <summary>An offer's list and bits.</summary>
    /// <param name="name">Its name (see <see cref="Offers"/>).</param>
    /// <returns>The code points sent (null: no extension) and the bits we know among them.</returns>
    private static (ushort[]? List, uint Bits) Offer(string name) => name switch
    {
        "zlib" => ([1], TlsEngine.CompressZlib),
        "brotli" => ([2], TlsEngine.CompressBrotli),
        "zstd" => ([3], TlsEngine.CompressZstd),
        "zstd brotli zlib" => ([3, 2, 1], TlsEngine.CompressAll),
        "zlib zstd" => ([1, 3], TlsEngine.CompressZlib | TlsEngine.CompressZstd),
        "grease brotli" => ([0x0A0A, 2, 0x0100], TlsEngine.CompressBrotli),
        "unknown only" => ([0, 4, 0xFFFF], 0),
        _ => (null, 0),
    };

    /// <summary>
    /// The server sends, in its Certificate's place, the smallest message init made in an
    /// algorithm the client's compress_certificate lists (RFC 8879 4-4.2's MUST: one the peer
    /// listed; ties go to zstd, then brotli), and the Certificate as it is when the list holds
    /// none we made (unknown and GREASE code points passed over) or there is no list. The
    /// scripted client decodes it with the reference library, takes the leaf from it, and
    /// verifies the CertificateVerify and Finished over the transcript holding the
    /// CompressedCertificate as sent; httpasm_tls13_compression reports the client's offer and
    /// the algorithm sent.
    /// </summary>
    /// <param name="name">The client's offer.</param>
    [Theory]
    [MemberData(nameof(Offers))]
    [Requirement("RFC8879-3-3", "RFC8879-4-1", "RFC8879-4-4.2")]
    public void SendsTheSmallestMessageTheClientTakes(string name)
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        (ushort[]? list, uint bits) = Offer(name);
        using var server = new TlsServerHarness(key, chain, groups: X25519, configure: CertificateCompression.Server(TlsEngine.CompressAll),
            certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
        Assert.Equal(0, server.ConfigAnswer);
        TlsServerConfig c = server.Config;
        int expected = Smallest(c.CompressedLengths, 0, bits);
        using var client = new TlsTestClient { Suites = [0x1301], SignatureAlgorithms = [0x0403] };
        if (list is not null)
        {
            client.Extra.Add((27, CertificateCompression.Offer(list)));
        }

        TlsServerRulesTests.Complete(server, client);
        Assert.Equal(expected, client.CertificateAlgorithm);
        Assert.Equal(chain[0], client.Certificate);
        Assert.Equal(new ReadOnlySpan<byte>(c.Certificate, (int)c.CertificateLength).ToArray(), client.CertificateMessage);
        Assert.Equal((bits, (uint)expected, 0u), server.Compression());
    }

    /// <summary>The algorithm whose message is smallest among the bits' (ties to zstd, then brotli:
    /// the engine's order), or 0 when none was made.</summary>
    /// <param name="lengths">The configuration's compressed_lengths.</param>
    /// <param name="variant">0 the Certificate message's, 1 the credential's.</param>
    /// <param name="bits">The algorithms the peer listed.</param>
    /// <returns>The code point, or 0.</returns>
    private static int Smallest(uint* lengths, int variant, uint bits)
    {
        int best = 0;
        uint size = uint.MaxValue;
        for (int algorithm = 3; algorithm >= 1; algorithm--)
        {
            uint n = lengths[(variant * 3) + algorithm - 1];
            if ((bits & CertificateCompression.Bit(algorithm)) != 0 && n != 0 && n < size)
            {
                best = algorithm;
                size = n;
            }
        }

        return best;
    }

    /// <summary>
    /// The list the server answers is the hello's its flight answers: after a HelloRetryRequest
    /// the second hello's (here zlib's in place of the first's zstd) - and a server enabling only
    /// brotli sends nothing compressed to a client listing zlib and zstd.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-4.2")]
    public void AnswersTheSecondHellosList()
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        using (var server = new TlsServerHarness(key, chain, groups: [TlsEngine.Secp256r1], configure: CertificateCompression.Server(TlsEngine.CompressAll),
            certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll)))
        using (var client = new TlsTestClient { Suites = [0x1301], SignatureAlgorithms = [0x0403], Groups = [TlsEngine.X25519, TlsEngine.Secp256r1], ShareGroups = [TlsEngine.X25519] })
        {
            client.Extra.Add((27, CertificateCompression.Offer(3)));
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer > 0);
            client.Take(server.TakeOutput());
            Assert.True(client.Retried);
            client.Extra.Clear();
            client.Extra.Add((27, CertificateCompression.Offer(1)));
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(1, client.CertificateAlgorithm);
            Assert.Equal(TlsEngine.CompressZlib, server.Compression().Offered);
        }

        using (var server = new TlsServerHarness(key, chain, groups: X25519, configure: CertificateCompression.Server(TlsEngine.CompressBrotli),
            certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressBrotli)))
        using (var client = new TlsTestClient { Suites = [0x1301], SignatureAlgorithms = [0x0403] })
        {
            client.Extra.Add((27, CertificateCompression.Offer(1, 3)));
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(0, client.CertificateAlgorithm);
        }
    }

    /// <summary>
    /// The extension's syntax is held as every extension's is (RFC 8879 3: algorithms<2..2^8-2>):
    /// an empty list, an odd length, a length past the data, octets after the list - each
    /// decode_error at the hello, before anything is chosen.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-3-3")]
    public void RefusesAListThatDoesNotRead()
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        foreach ((string what, byte[] data) in new (string, byte[])[]
        {
            ("an empty list", [0]),
            ("an odd length", [3, 0, 1, 0]),
            ("a length past the data", [4, 0, 1]),
            ("octets after the list", [2, 0, 1, 9]),
            ("no length at all", []),
        })
        {
            using var server = new TlsServerHarness(key, chain, groups: X25519, configure: CertificateCompression.Server(TlsEngine.CompressAll),
                certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
            using var client = new TlsTestClient { Suites = [0x1301], SignatureAlgorithms = [0x0403] };
            client.Extra.Add((27, data));
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer == -1 && r.Event.Alert == 50, $"{what}: {r.Answer}/{r.Event.Alert}");
        }
    }

    /// <summary>
    /// RFC 8879 3-1: with TLS 1.2 negotiated the extension is ignored - a TLS 1.2 hello (M3 step 9:
    /// tls/server12.asm) offering compress_certificate, to a server that compresses in every
    /// algorithm, gets its Certificate as it is (TLS 1.2's message, type 11; no
    /// CompressedCertificate), the handshake completing, and httpasm_tls13_compression reporting
    /// nothing sent or received compressed.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-3-1")]
    public void IgnoresTheExtensionOutsideTls13()
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        using var server = new TlsServerHarness(key, chain, groups: X25519, configure: CertificateCompression.Server(TlsEngine.CompressAll),
            certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
        using var client = new Tls12TestClient();
        client.Extra.Add((27, CertificateCompression.Offer(3, 2, 1)));
        Tls12ServerTests.Complete(server, client);
        Assert.Equal(0x0303, server.Version());
        Assert.Equal(chain, client.ServerChain);
        Assert.DoesNotContain(client.ServerMessages, m => m[0] == 25);
        (_, uint sent, uint received) = server.Compression();
        Assert.Equal((0u, 0u), (sent, received));
    }

    // ---- the client receiving ------------------------------------------------------------------

    /// <summary>
    /// Our client offers the configuration's algorithms in its hello (compress_certificate: zstd,
    /// brotli, zlib, of those enabled), none without them, and takes a server's Certificate that
    /// the reference library compressed in each algorithm: connected, the chain reported as sent,
    /// httpasm_tls13_compression's received the algorithm (RFC 8879 5-1: processed as if it came
    /// as it is).
    /// </summary>
    /// <param name="algorithm">The server's algorithm.</param>
    [Theory]
    [MemberData(nameof(EachAlgorithm))]
    [Requirement("RFC8879-3-3", "RFC8879-5-1", "RFC8879-5-2")]
    public void TakesAServersCompressedCertificate(int algorithm)
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        (_, Func<byte[], byte[]> sign) = TlsTestClient.ClientSigner("p256", key);
        using var server = new TlsTestServer { Chain = chain, VerifyScheme = 0x0403, Signer = sign };
        server.Edits[11] = m => CertificateCompression.Message(algorithm, m);
        using var client = new TlsClientHarness(groups: X25519, shareCount: 1, suites: [0x1301], configure: CertificateCompression.Client(TlsEngine.CompressAll));
        Assert.Equal(CertificateCompression.Offer(3, 2, 1), TlsClientTests.Extensions(client.Peek()[5..]).Single(e => e.Type == 27).Data);
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
        Assert.True(answers.Any(a => a.Event.Kind == TlsEngine.EventConnected), string.Join(',', answers.Select(a => a.Event.Alert)));
        SameChain(chain, client.PeerChain());
        Assert.Equal((0u, 0u, (uint)algorithm), client.Compression());
        server.Take(client.TakeOutput());
        Assert.True(server.ClientFinished, "our Finished over the CompressedCertificate as it came");

        // the offer: the enabled ones in our order; none without
        using var one = new TlsClientHarness(groups: X25519, configure: CertificateCompression.Client(TlsEngine.CompressZlib | TlsEngine.CompressZstd));
        Assert.Equal(CertificateCompression.Offer(3, 1), TlsClientTests.Extensions(one.Peek()[5..]).Single(e => e.Type == 27).Data);
        using var none = new TlsClientHarness(groups: X25519);
        Assert.DoesNotContain(TlsClientTests.Extensions(none.Peek()[5..]), e => e.Type == 27);
    }

    /// <summary>A scripted server's flight whose Certificate the test replaces, against our client
    /// (x25519, AES-128-GCM).</summary>
    /// <param name="edit">The Certificate message in, what goes in its place out.</param>
    /// <param name="algorithms">Our client's compression.</param>
    /// <param name="maxMessage">Our client's max_message (0: the default).</param>
    /// <returns>Our client's answers to the flight.</returns>
    private static List<TlsServerHarness.Received> AgainstScripted(Func<byte[], byte[]> edit, uint algorithms = TlsEngine.CompressAll, uint maxMessage = 0)
    {
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        (_, Func<byte[], byte[]> sign) = TlsTestClient.ClientSigner("p256", key);
        using var server = new TlsTestServer { Chain = chain, VerifyScheme = 0x0403, Signer = sign };
        server.Edits[11] = edit;
        using var client = new TlsClientHarness(groups: X25519, shareCount: 1, suites: [0x1301], maxMessage: maxMessage,
            configure: CertificateCompression.Client(algorithms));
        return client.ReceiveAll(server.Answer(client.TakeOutput()));
    }

    /// <summary>
    /// What our client refuses of a server's CompressedCertificate, each by its alert (the control,
    /// a right message, connects): one in reply to no offer (unexpected_message); an algorithm we
    /// did not list, none we know, or one past 255 (illegal_parameter: 4-4.2); a body cut short, no
    /// data, a data length past the message or short of it (decode_error); an uncompressed_length
    /// past what a Certificate message may be here - max_message less its header - while its data
    /// is the right stream (bad_certificate: 5-5's same limit, checked before decoding - a message
    /// that cannot be decompressed within it, 4-7's alert, as OpenSSL 3.5 answers tlsfuzzer's "max
    /// uncompressed_size"), and one at that limit with data that does not decode (bad_certificate:
    /// the limit passed, the decoder refusing); a stream
    /// that does not decode, one decoding past the length announced or short of it, one with
    /// octets after its end, and a Brotli stream whose codes pass the decoder's working memory
    /// (bad_certificate: 4-4.4, 4-7, 5-4, 5-5); a stream that decodes to a body no Certificate
    /// reads (decode_error), to a Certificate with a context (illegal_parameter) or no entry
    /// (decode_error) - each as the Certificate itself would be refused (5-1).
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-4.2", "RFC8879-4-4.4", "RFC8879-4-7", "RFC8879-5-1", "RFC8879-5-4", "RFC8879-5-5#1", "RFC8879-5-5#2",
        "RFC8879-5-5#3", "RFC8879-5-5#4")]
    public void RefusesCompressedCertificatesItMustNot()
    {
        Platform.RequireLinuxX64();
        Assert.Contains(AgainstScripted(m => CertificateCompression.Message(3, m)), a => a.Event.Kind == TlsEngine.EventConnected);

        static byte[] Head(int algorithm, int uncompressed, int dataLength, byte[] data) =>
            TlsTestClient.Message(TlsEngine.CompressedCertificate, [.. TlsTestClient.U16((ushort)algorithm), .. TlsTestClient.U24(uncompressed),
                .. TlsTestClient.U24(dataLength), .. data]);
        static byte[] Body(byte[] m) => m[4..];
        byte[] garbage = RandomNumberGenerator.GetBytes(300);
        byte[] noCertificate = [0, 0, 0, 9, 0, 0, 3, 1, 2];               // a list of 9 octets holding 5
        foreach ((string what, Func<byte[], byte[]> edit, uint algorithms, uint alert) in new (string, Func<byte[], byte[]>, uint, uint)[]
        {
            ("no offer", m => CertificateCompression.Message(3, m), 0, 10),
            ("an algorithm not listed", m => CertificateCompression.Message(2, m), TlsEngine.CompressZlib | TlsEngine.CompressZstd, 47),
            ("algorithm 0", m => CertificateCompression.Message(0, m, data: CertificateCompression.Compress(3, Body(m))), TlsEngine.CompressAll, 47),
            ("algorithm 4", m => CertificateCompression.Message(4, m, data: CertificateCompression.Compress(3, Body(m))), TlsEngine.CompressAll, 47),
            ("algorithm 0x0103", m => CertificateCompression.Message(0x0103, m, data: CertificateCompression.Compress(3, Body(m))), TlsEngine.CompressAll, 47),
            ("a body cut short", _ => TlsTestClient.Message(TlsEngine.CompressedCertificate, [0, 3, 0, 1, 0, 0, 0]), TlsEngine.CompressAll, 50),
            ("no data", m => Head(3, Body(m).Length, 0, []), TlsEngine.CompressAll, 50),
            ("a data length past the message", m => { byte[] d = CertificateCompression.Compress(3, Body(m)); return Head(3, Body(m).Length, d.Length + 1, d); }, TlsEngine.CompressAll, 50),
            ("octets after the data", m => { byte[] d = CertificateCompression.Compress(3, Body(m)); return Head(3, Body(m).Length, d.Length - 1, d); }, TlsEngine.CompressAll, 50),
            ("past max_message, a right stream", m => CertificateCompression.Message(3, m, uncompressedLength: 16384 - 4 + 1), TlsEngine.CompressAll, 42),
            ("at max_message, data that does not decode", m => CertificateCompression.Message(3, m, uncompressedLength: 16384 - 4, data: garbage), TlsEngine.CompressAll, 42),
            ("zstd not decoding", m => CertificateCompression.Message(3, m, data: Cut(CertificateCompression.Compress(3, Body(m)))), TlsEngine.CompressAll, 42),
            ("brotli not decoding", m => CertificateCompression.Message(2, m, data: Cut(CertificateCompression.Compress(2, Body(m)))), TlsEngine.CompressAll, 42),
            ("zlib not decoding", m => CertificateCompression.Message(1, m, data: Cut(CertificateCompression.Compress(1, Body(m)))), TlsEngine.CompressAll, 42),
            ("zstd one octet past the length", m => CertificateCompression.Message(3, m, uncompressedLength: Body(m).Length - 1), TlsEngine.CompressAll, 42),
            ("brotli one octet past the length", m => CertificateCompression.Message(2, m, uncompressedLength: Body(m).Length - 1), TlsEngine.CompressAll, 42),
            ("zlib one octet past the length", m => CertificateCompression.Message(1, m, uncompressedLength: Body(m).Length - 1), TlsEngine.CompressAll, 42),
            ("zstd one octet short", m => CertificateCompression.Message(3, m, uncompressedLength: Body(m).Length + 1), TlsEngine.CompressAll, 42),
            ("brotli one octet short", m => CertificateCompression.Message(2, m, uncompressedLength: Body(m).Length + 1), TlsEngine.CompressAll, 42),
            ("zlib one octet short", m => CertificateCompression.Message(1, m, uncompressedLength: Body(m).Length + 1), TlsEngine.CompressAll, 42),
            ("zstd with octets after its end", m => CertificateCompression.Message(3, m, data: [.. CertificateCompression.Compress(3, Body(m)), 0]), TlsEngine.CompressAll, 42),
            ("brotli with octets after its end", m => CertificateCompression.Message(2, m, data: [.. CertificateCompression.Compress(2, Body(m)), 0]), TlsEngine.CompressAll, 42),
            ("zlib with octets after its end", m => CertificateCompression.Message(1, m, data: [.. CertificateCompression.Compress(1, Body(m)), 0]), TlsEngine.CompressAll, 42),
            ("brotli codes past the working memory", m => CertificateCompression.Message(2, m, data: BrotliTests.ArenaBuster()), TlsEngine.CompressAll, 42),
            ("no Certificate inside", _ => CertificateCompression.Message(3, TlsTestClient.Message(11, noCertificate)), TlsEngine.CompressAll, 50),
            ("a context inside", m => CertificateCompression.Message(3, TlsTestClient.Message(11, [2, 7, 7, .. Body(m)[1..]])), TlsEngine.CompressAll, 47),
            ("no entry inside", _ => CertificateCompression.Message(3, TlsTestClient.Message(11, [0, 0, 0, 0])), TlsEngine.CompressAll, 50),
        })
        {
            List<TlsServerHarness.Received> answers = AgainstScripted(edit, algorithms);
            Assert.True(answers.Any(a => a.Answer == -1 && a.Event.Alert == alert), $"{what}: {string.Join(',', answers.Select(a => $"{a.Answer}/{a.Event.Alert}"))}");
        }
    }

    // ---- client authentication -------------------------------------------------------------

    /// <summary>
    /// Engine against engine, both compressing: the server's Certificate goes in its smallest
    /// algorithm and its request offers ours; our client answers with its own smallest
    /// CompressedCertificate (the request's context empty) and the server takes it; a
    /// post-handshake request (its context random) is answered with the Certificate as it is -
    /// the messages init made carry the empty context. With delegated credentials on both sides
    /// (4f3) each sends its credential's message, compressed.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-1", "RFC8879-4-4.2", "RFC8879-5-1")]
    public void AuthenticatesClientsWithCompressedCertificates()
    {
        Platform.RequireLinuxX64();
        (byte[] serverKey, List<byte[]> serverChain) = CertificateCompression.Chain();
        TlsInteropTests.Credential clientLeaf = TlsClientTests.Credential("p384");
        List<byte[]> clientChain = [clientLeaf.Certificate, .. serverChain[1..]];
        using (var server = new TlsServerHarness(serverKey, serverChain, groups: X25519, flags: TlsEngine.ClientAuthRequire,
            configure: CertificateCompression.Server(TlsEngine.CompressAll), certificateExtra: CertificateCompression.Room(serverChain, TlsEngine.CompressAll)))
        using (var client = new TlsClientHarness(clientLeaf.Key, clientChain, groups: X25519, flags: TlsEngine.ClientPostAuth,
            configure: CertificateCompression.Client(TlsEngine.CompressAll), certificateExtra: CertificateCompression.Room(clientChain, TlsEngine.CompressAll)))
        {
            Assert.Equal(0, server.ConfigAnswer);
            Assert.Equal(0, client.ConfigAnswer);
            TlsServerConfig sc = server.Config;
            TlsClientConfig cc = client.Config;
            int serverSends = Smallest(sc.CompressedLengths, 0, TlsEngine.CompressAll);
            int clientSends = Smallest(cc.CompressedLengths, 0, TlsEngine.CompressAll);
            Assert.True(serverSends != 0 && clientSends != 0);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal((TlsEngine.CompressAll, (uint)clientSends, (uint)serverSends), client.Compression());
            Assert.Equal((TlsEngine.CompressAll, (uint)serverSends, (uint)clientSends), server.Compression());
            SameChain(clientChain, server.PeerChain());
            SameChain(serverChain, client.PeerChain());

            // after the handshake: the request carries a context of its own, answered as it is
            Assert.Equal(0, server.RequestCertificate());
            TlsPump.Seen after = TlsPump.Run(client, server);
            Assert.True(after.ServerSaw(TlsEngine.EventAuthenticated), $"alerts {after.ClientAlert}/{after.ServerAlert}");
            Assert.Equal((TlsEngine.CompressAll, 0u, (uint)serverSends), client.Compression());
            Assert.Equal(0u, server.Compression().Received);
            SameChain(clientChain, server.PeerChain());
        }

        // delegated credentials both ways (4f3): the credentials' messages, compressed
        TlsInteropTests.Credential serverDelegator = Delegation.Leaf("p256");
        TlsInteropTests.Credential clientDelegator = Delegation.Leaf("ed25519");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p384");
        (long notBefore, _) = Delegation.Validity(serverDelegator.Certificate);
        (long made, byte[] serverDc) = Delegation.Make(serverDelegator, spki, 0x0403, 0x0503, 86400);
        Assert.True(made > 0);
        (long clientNotBefore, _) = Delegation.Validity(clientDelegator.Certificate);
        (made, byte[] clientDc) = Delegation.Make(clientDelegator, spki, 0x0807, 0x0503, 86400, TlsEngine.DelegationClient);
        Assert.True(made > 0);
        using var serverNative = new NativeOctets(serverDc);
        using var clientNative = new NativeOctets(clientDc);
        using var key = new NativeKey(dcKey);
        using var clock = new TlsClock((ulong)(Math.Max(notBefore, clientNotBefore) + 3600) * 1000);
        ConfigSetter serverSet = c =>
        {
            Delegation.Server(serverNative, key, clock, TlsEngine.DelegatedCredentials)(c);
            c->Compression = TlsEngine.CompressAll;
        };
        ClientConfigSetter clientSet = c =>
        {
            Delegation.Client(clientNative, key, clock, TlsEngine.ClientDelegatedCredentials)(c);
            c->Compression = TlsEngine.CompressAll;
        };
        using (var server = new TlsServerHarness(serverDelegator.Key, [serverDelegator.Certificate], groups: X25519, flags: TlsEngine.ClientAuthRequire,
            configure: serverSet, certificateExtra: Delegation.Extra([serverDelegator.Certificate], serverDc)
                + CertificateCompression.Room([serverDelegator.Certificate], TlsEngine.CompressAll, serverDc)))
        using (var client = new TlsClientHarness(clientDelegator.Key, [clientDelegator.Certificate], groups: X25519, configure: clientSet,
            certificateExtra: Delegation.Extra([clientDelegator.Certificate], clientDc)
                + CertificateCompression.Room([clientDelegator.Certificate], TlsEngine.CompressAll, clientDc)))
        {
            Assert.Equal(0, server.ConfigAnswer);
            Assert.Equal(0, client.ConfigAnswer);
            TlsServerConfig sc = server.Config;
            TlsClientConfig cc = client.Config;
            Check(sc.Certificate, sc.CertificateLength, sc.Compressed, sc.CompressedLengths, TlsEngine.CompressAll, serverDc.Length);
            Check(cc.Certificate, cc.CertificateLength, cc.Compressed, cc.CompressedLengths, TlsEngine.CompressAll, clientDc.Length);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(serverDc, client.PeerDelegated());
            Assert.Equal(clientDc, server.PeerDelegated());
            Assert.Equal((uint)Smallest(sc.CompressedLengths, 1, TlsEngine.CompressAll), server.Compression().Sent);
            Assert.Equal((uint)Smallest(cc.CompressedLengths, 1, TlsEngine.CompressAll), client.Compression().Sent);
        }
    }

    /// <summary>
    /// Our client answers a request with an empty context compressed, a post-handshake one too
    /// (a server may make one: the messages init made fit it), in the request's algorithm; a
    /// request with a context of its own, or without compress_certificate, as it is. The scripted
    /// server decodes the answer with the reference library and verifies the CertificateVerify and
    /// Finished over it as sent; httpasm_tls13_compression reports each request's offer.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-3-3", "RFC8879-4-1", "RFC8879-4-4.2")]
    public void AnswersRequestsCompressedWhereTheyAllow()
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        using var server = new TlsTestServer
        {
            Request = true,
            RequestExtensions = [(13, TlsTestClient.V16([.. new ushort[] { 0x0403, 0x0503, 0x0807 }.SelectMany(TlsTestClient.U16)])), (27, CertificateCompression.Offer(2))],
        };
        using var client = new TlsClientHarness(key, chain, groups: X25519, shareCount: 1, suites: [0x1301], flags: TlsEngine.ClientPostAuth,
            configure: CertificateCompression.Client(TlsEngine.CompressAll), certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
        Assert.Equal(0, client.ConfigAnswer);
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
        Assert.True(answers.Any(a => a.Event.Kind == TlsEngine.EventConnected), string.Join(',', answers.Select(a => a.Event.Alert)));
        server.Take(client.TakeOutput());
        Assert.True(server.ClientFinished);
        Assert.Equal(2, server.ClientCompression);
        Assert.Equal(TlsEngine.CompressBrotli, client.CompressionOffered());

        // post-handshake: an empty context (compressed, zstd asked for), a context of its own (as
        // it is), and no compress_certificate (as it is)
        foreach ((string what, byte[] context, ushort[]? offer, int expected) in new (string, byte[], ushort[]?, int)[]
        {
            ("an empty context", [], [3], 3),
            ("a context of its own", [1, 2, 3, 4], [3, 2, 1], 0),
            ("no compress_certificate", [], null, 0),
        })
        {
            List<(ushort Type, byte[] Data)>? extensions = offer is null ? null : [(27, CertificateCompression.Offer(offer))];
            List<TlsServerHarness.Received> post = client.ReceiveAll(server.PostRequest(context, extensions));
            Assert.True(post.All(a => a.Answer > 0), $"{what}: {string.Join(',', post.Select(a => a.Event.Alert))}");
            server.Take(client.TakeOutput());
            Assert.True(server.ClientFinished, $"{what}: our Finished");
            Assert.True(server.ClientCompression == expected, $"{what}: {server.ClientCompression}");
            Assert.Equal((uint)expected, client.Compression().Sent);
        }
    }

    /// <summary>
    /// Our client's compressed answer meets a full output as its plain one does
    /// (TlsClientEdgeTests.AnswersRequestsOnlyWithinTheOutputLeft): application data left queued
    /// so that the CompressedCertificate (the answer's first message: zstd, the one algorithm the
    /// request lists) finds one octet less than it wants - its octets, the record's 22 and the
    /// reserve's 64 - fails the connection with internal_error under our application key, read
    /// by the server; nothing of the answer goes.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-1")]
    public void AnswersCompressedOnlyWithinTheOutputLeft()
    {
        Platform.RequireLinuxX64();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        using var server = new TlsTestServer();
        using var client = new TlsClientHarness(key, chain, groups: X25519, shareCount: 1, suites: [0x1301], flags: TlsEngine.ClientPostAuth,
            configure: CertificateCompression.Client(TlsEngine.CompressAll), certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
        Assert.Equal(0, client.ConfigAnswer);
        TlsClientConfig config = client.Config;
        int message = (int)config.CompressedLengths[2];                 // zstd's, of the plain variant
        Assert.True(message > 0);
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
        Assert.Contains(answers, r => r.Event.Kind == TlsEngine.EventConnected);
        server.Take(client.TakeOutput());
        Assert.True(server.ClientFinished);
        int span = (int)client.Config.OutputMin;
        int free = message + 22 + 64 - 1;                               // what the answer finds, one short
        int data = span - free - 22;                                    // our record's content that leaves it so
        Assert.Equal(data, client.Send(new byte[data]));
        TlsServerHarness.Received r = client.Receive(server.PostRequest([], [(27, CertificateCompression.Offer(3))]));
        Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"answer {r.Answer}, alert {r.Event.Alert}");
        server.Take(client.TakeOutput());
        Assert.Equal([(byte)80], server.Alerts);
    }

    /// <summary>
    /// A client's CompressedCertificate out of its turn after the handshake is unexpected_message,
    /// as a Certificate there is: the post-handshake answer's Certificate taken (the request's
    /// CertificateVerify due next), then a CompressedCertificate in its place.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-4.2")]
    public void RefusesACompressedCertificateOutOfItsTurn()
    {
        Platform.RequireLinuxX64();
        (byte[] serverKey, List<byte[]> chain) = CertificateCompression.Chain();
        TlsInteropTests.Credential clientLeaf = TlsClientTests.Credential("p256");
        using var server = new TlsServerHarness(serverKey, chain, groups: X25519, flags: TlsEngine.ClientAuthRequest,
            configure: CertificateCompression.Server(TlsEngine.CompressAll), certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
        using var client = new TlsTestClient
        {
            Suites = [0x1301],
            SignatureAlgorithms = [0x0403],
            ClientChain = [clientLeaf.Certificate],
            ClientKey = TlsTestClient.ClientSigner("p256", clientLeaf.Key),
        };
        client.Extra.Add((49, []));                                     // post_handshake_auth
        TlsServerRulesTests.Complete(server, client);
        client.Take(server.TakeOutput());                               // (its tickets)
        Assert.Equal(0, server.RequestCertificate());
        client.Take(server.TakeOutput());
        client.OmitCertificateVerify = true;                            // the Certificate alone
        client.OmitFinished = true;
        byte[] certificate = client.PostAnswer();
        byte[] compressed = client.Seal(22, CertificateCompression.Message(3, TlsTestClient.Message(11, [0, 0, 0, 0])));
        List<TlsServerHarness.Received> answers = server.ReceiveAll([.. certificate, .. compressed]);
        Assert.True(answers.Any(a => a.Answer == -1 && a.Event.Alert == 10), string.Join(',', answers.Select(a => $"{a.Answer}/{a.Event.Alert}")));
    }

    /// <summary>
    /// Our server takes a client's Certificate the reference library compressed, in each
    /// algorithm, in the handshake and after it (its request's context inside the decoded body);
    /// its requests carry compress_certificate with its algorithms in our order, both of them.
    /// </summary>
    /// <param name="algorithm">The client's algorithm.</param>
    [Theory]
    [MemberData(nameof(EachAlgorithm))]
    [Requirement("RFC8879-3-3", "RFC8879-5-1", "RFC8879-5-2")]
    public void TakesAClientsCompressedCertificate(int algorithm)
    {
        Platform.RequireLinuxX64();
        (byte[] serverKey, List<byte[]> chain) = CertificateCompression.Chain();
        TlsInteropTests.Credential clientLeaf = TlsClientTests.Credential("p256");
        using var server = new TlsServerHarness(serverKey, chain, groups: X25519, flags: TlsEngine.ClientAuthRequire,
            configure: CertificateCompression.Server(TlsEngine.CompressAll), certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
        using var client = new TlsTestClient
        {
            Suites = [0x1301],
            SignatureAlgorithms = [0x0403],
            ClientChain = [clientLeaf.Certificate],
            ClientKey = TlsTestClient.ClientSigner("p256", clientLeaf.Key),
            CompressAnswer = m => CertificateCompression.Message(algorithm, m),
        };
        client.Extra.Add((49, []));                                     // post_handshake_auth
        TlsServerRulesTests.Complete(server, client);
        Assert.Equal(CertificateCompression.Offer(3, 2, 1), client.RequestExtensions.Single(e => e.Type == 27).Data);
        Assert.Equal((0u, 0u, (uint)algorithm), server.Compression());   // (the client offered none)
        Assert.Equal(clientLeaf.Certificate, server.PeerChain()[0]);

        client.Take(server.TakeOutput());                               // (its tickets)
        Assert.Equal(0, server.RequestCertificate());
        client.Take(server.TakeOutput());
        Assert.Equal(CertificateCompression.Offer(3, 2, 1), client.PostRequestExtensions.Single(e => e.Type == 27).Data);
        List<TlsServerHarness.Received> answers = server.ReceiveAll(client.PostAnswer());
        Assert.True(answers.Any(a => a.Event.Kind == TlsEngine.EventAuthenticated), string.Join(',', answers.Select(a => a.Event.Alert)));
        Assert.Equal((uint)algorithm, server.Compression().Received);
        Assert.Equal(clientLeaf.Certificate, server.PeerChain()[0]);
    }

    /// <summary>
    /// What our server refuses of a client's CompressedCertificate, in the handshake and after
    /// it, each by its alert: one answering requests that never offered compression (a server
    /// without it: unexpected_message), an algorithm its requests did not list
    /// (illegal_parameter), a stream that does not decode (bad_certificate), one whose decoded
    /// Certificate carries another context than the request's (illegal_parameter: as the
    /// Certificate itself). After the handshake, a refusal before decoding keeps the
    /// handshake's chain in httpasm_tls13_peer_certificates; one once decoding began has given
    /// it up (its span then held the stream's octets, not that chain).
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-4.2", "RFC8879-4-7", "RFC8879-5-1")]
    public void RefusesClientsCompressedCertificatesItMustNot()
    {
        Platform.RequireLinuxX64();
        (byte[] serverKey, List<byte[]> chain) = CertificateCompression.Chain();
        TlsInteropTests.Credential clientLeaf = TlsClientTests.Credential("p256");
        static byte[] Corrupt(byte[] m) => CertificateCompression.Message(3, m, data: Cut(CertificateCompression.Compress(3, m[4..])));
        foreach ((string what, uint algorithms, Func<byte[], byte[]> answer, bool post, uint alert, int chainAfter) in new (string, uint, Func<byte[], byte[]>, bool, uint, int)[]
        {
            ("no offer", 0, m => CertificateCompression.Message(3, m), false, 10, -1),
            ("no offer, after the handshake", 0, m => CertificateCompression.Message(3, m), true, 10, 1),
            ("an algorithm not listed", TlsEngine.CompressZstd, m => CertificateCompression.Message(1, m), false, 47, -1),
            ("an algorithm not listed, after the handshake", TlsEngine.CompressZstd, m => CertificateCompression.Message(2, m), true, 47, 1),
            ("a stream that does not decode", TlsEngine.CompressAll, Corrupt, false, 42, -1),
            ("a stream that does not decode, after the handshake", TlsEngine.CompressAll, Corrupt, true, 42, -1),
            ("another context inside, after the handshake", TlsEngine.CompressAll, m => CertificateCompression.Message(3, TlsTestClient.Message(11, [1, 9, .. m[(5 + m[4])..]])), true, 47, -1),
        })
        {
            using var server = new TlsServerHarness(serverKey, chain, groups: X25519, flags: TlsEngine.ClientAuthRequest,
                configure: CertificateCompression.Server(algorithms), certificateExtra: CertificateCompression.Room(chain, algorithms));
            using var client = new TlsTestClient
            {
                Suites = [0x1301],
                SignatureAlgorithms = [0x0403],
                ClientChain = [clientLeaf.Certificate],
                ClientKey = TlsTestClient.ClientSigner("p256", clientLeaf.Key),
            };
            client.Extra.Add((49, []));
            List<TlsServerHarness.Received> answers;
            if (!post)
            {
                client.CompressAnswer = answer;
                Assert.True(server.Receive(client.Hello()).Answer > 0);
                client.Take(server.TakeOutput());
                answers = server.ReceiveAll(client.Finished());
            }
            else
            {
                TlsServerRulesTests.Complete(server, client);
                client.Take(server.TakeOutput());
                Assert.Equal(0, server.RequestCertificate());
                client.Take(server.TakeOutput());
                client.CompressAnswer = answer;
                answers = server.ReceiveAll(client.PostAnswer());
            }

            Assert.True(answers.Any(a => a.Answer == -1 && a.Event.Alert == alert), $"{what}: {string.Join(',', answers.Select(a => $"{a.Answer}/{a.Event.Alert}"))}");
            Assert.True(server.PeerCount() == chainAfter, $"{what}: the chain after it, {server.PeerCount()}");
        }
    }
}
