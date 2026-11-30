using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The pieces of M2 step 4e that stand outside a handshake, through the C ABI: the ticket keys a
/// server rotates (httpasm_tls13_ticket_keys_add: current, previous, dropped, the sequence lock's
/// count), the 0-RTT replay filter (httpasm_tls13_replay_init and _check: its sizing and refusals,
/// freshness both ways at the tolerance's edge, the first generation, a clock behind its start,
/// expiry two generations on, a full line, fingerprint collisions, the generation tags' wrap, a
/// clock a generation ahead on another thread, and threads racing one key), the PSK binder
/// (RFC 8448 section 4's, and a model's over both hashes and both labels), and the wall clock.
/// </summary>
public sealed unsafe class TlsTicketTests
{
    /// <summary>
    /// A replay filter in native memory the test owns: the header and its slots in one block, the
    /// octets past what init used filled with a pattern so a test sees init touched nothing beyond
    /// its rounded slots.
    /// </summary>
    private sealed class Filter : IDisposable
    {
        /// <summary>The pattern the memory starts filled with.</summary>
        public const byte Pattern = 0xA5;

        /// <summary>The block: the header, then the slots.</summary>
        public Replay* Header { get; }

        /// <summary>The block's octets.</summary>
        public int Size { get; }

        /// <summary>httpasm_tls13_replay_init's answer.</summary>
        public int InitAnswer { get; }

        /// <summary>Allocates the block, fills it with <see cref="Pattern"/> and inits a filter.</summary>
        /// <param name="size">The block's octets (what init is given).</param>
        /// <param name="tolerance">The freshness bound (ms).</param>
        /// <param name="now">init's clock.</param>
        public Filter(int size, ulong tolerance, ulong now)
        {
            Size = size;
            Header = (Replay*)NativeMemory.Alloc((nuint)Math.Max(size, 1));
            Octets.Fill(Pattern);
            InitAnswer = Native.Tls13ReplayInit(Header, (nuint)size, tolerance, now);
        }

        /// <summary>The whole block, header and slots.</summary>
        public Span<byte> Octets => new(Header, Size);

        /// <summary>A slot's value.</summary>
        /// <param name="index">Its index.</param>
        /// <returns>Its 64 bits: 0 free, else a tag over a fingerprint.</returns>
        public ulong Slot(int index) => ((ulong*)((byte*)Header + 64))[index];

        /// <summary>httpasm_tls13_replay_check.</summary>
        /// <param name="key">The key.</param>
        /// <param name="expected">The hello's expected arrival (ms).</param>
        /// <param name="now">The clock (ms).</param>
        /// <returns>0 (may: recorded) or 1 (may not).</returns>
        public int Check(ReadOnlySpan<byte> key, ulong expected, ulong now)
        {
            fixed (byte* k = key)
            {
                return Native.Tls13ReplayCheck(Header, k, (nuint)key.Length, expected, now);
            }
        }

        /// <summary>Frees the block.</summary>
        public void Dispose() => NativeMemory.Free(Header);
    }

    /// <summary>A key whose line (octets 6..13) and fingerprint (octets 0..5) a test picks; the
    /// rest random, 32 octets as a SHA-256 binder is.</summary>
    /// <param name="fingerprint">The first six octets' value (little-endian).</param>
    /// <param name="line">Octets 6..13's value (little-endian): with the mask, the line.</param>
    /// <returns>The key.</returns>
    private static byte[] Key(ulong fingerprint, ulong line)
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        BinaryPrimitives.WriteUInt64LittleEndian(key, fingerprint);    // octets 6..7 rewritten below
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(6), line);
        return key;
    }

    /// <summary>
    /// init's refusals write nothing: a block of 127 octets (or only the header: 64), a tolerance
    /// of 0 or over a day; a day itself is taken. A block's slots are rounded down to a power of two
    /// (15 slots' room makes 8: the octets past them untouched), the header holds init's clock,
    /// the tolerance, a generation of twice it and the slots' mask, its reserved words zero, and
    /// every slot free.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8.2-6")]
    public void InitsAFilterOrRefusesWithNothingWritten()
    {
        Platform.RequireLinuxX64();
        // a header alone, on the stack: refused, and every field left as it was
        Replay only = default;
        Assert.Equal(-1, Native.Tls13ReplayInit(&only, 64, 10_000, 5));
        Assert.True(new ReadOnlySpan<byte>(&only, sizeof(Replay)).IndexOfAnyExcept((byte)0) < 0);
        foreach ((int size, ulong tolerance) in new[] { (127, 10_000ul), (128, 0ul), (128, TlsEngine.ReplayToleranceMax + 1) })
        {
            using var refused = new Filter(size, tolerance, 1000);
            Assert.Equal(-1, refused.InitAnswer);
            Assert.True(refused.Octets.IndexOfAnyExcept(Filter.Pattern) < 0, $"size {size}, tolerance {tolerance}: written");
        }

        using (var day = new Filter(TlsEngine.ReplayMin, TlsEngine.ReplayToleranceMax, 7))
        {
            Assert.Equal(0, day.InitAnswer);
            Assert.Equal(2 * TlsEngine.ReplayToleranceMax, day.Header->Generation);
        }

        foreach ((int slots, ulong mask) in new[] { (8, 7ul), (15, 7ul), (16, 15ul), (1000, 511ul) })
        {
            using var filter = new Filter(64 + (8 * slots) + 7, 10_000, 123_456_789);
            Assert.Equal(0, filter.InitAnswer);
            Replay header = *filter.Header;
            Assert.Equal(123_456_789ul, header.Start);
            Assert.Equal(10_000ul, header.Tolerance);
            Assert.Equal(20_000ul, header.Generation);
            Assert.Equal(mask, header.Mask);
            Assert.True(new ReadOnlySpan<byte>(header.Reserved, 32).IndexOfAnyExcept((byte)0) < 0);
            int used = 64 + (8 * (int)(mask + 1));
            Assert.True(filter.Octets[64..used].IndexOfAnyExcept((byte)0) < 0, $"{slots} slots: a slot not free");
            Assert.True(filter.Octets[used..].IndexOfAnyExcept(Filter.Pattern) < 0, $"{slots} slots: written past the rounded slots");
        }
    }

    /// <summary>
    /// A fresh hello's key passes once and is recorded; the same key again is a replay (refused,
    /// and nothing else: 8.2's "reject 0-RTT, never abort" is the engine's, tested with it), at
    /// once or later in the generation; another key passes. The slot holds the key's first six
    /// octets under the generation's tag.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8-4#1", "RFC9846-8-3#1")]
    public void AcceptsAFreshHelloOnceAndRefusesItsReplays()
    {
        Platform.RequireLinuxX64();
        const ulong start = 1_000_000_000;
        using var filter = new Filter(64 + (8 * 64), 10_000, start);
        ulong now = start + 20_000;
        byte[] one = Key(0x0000_1122_3344_5566, 0);
        Assert.Equal(0, filter.Check(one, now, now));
        Assert.Equal(1, filter.Check(one, now, now));
        Assert.Equal(1, filter.Check(one, now + 5, now + 5));
        Assert.Equal(0, filter.Check(Key(0x0000_6655_4433_2211, 0), now, now));
        ulong tag = ((now / 20_000) % 65535) + 1;
        Assert.Equal((tag << 48) | 0x1122_3344_5566ul, filter.Slot(0));
    }

    /// <summary>
    /// Freshness (8.3): a hello whose expected arrival is within the tolerance of now, either side,
    /// passes, at the bound included; one a millisecond further either way is refused, before it
    /// is recorded (the same key then passes when fresh).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-6#1", "RFC9846-4.3.10-6#2")]
    public void JudgesFreshnessByTheTolerance()
    {
        Platform.RequireLinuxX64();
        const ulong start = 50_000_000;
        using var filter = new Filter(64 + (8 * 64), 10_000, start);
        ulong now = start + 100_000;
        byte[] late = Key(1, 0), early = Key(2, 8), atLate = Key(3, 16), atEarly = Key(4, 24);
        Assert.Equal(1, filter.Check(late, now - 10_001, now));
        Assert.Equal(1, filter.Check(early, now + 10_001, now));
        Assert.Equal(0, filter.Check(atLate, now - 10_000, now));
        Assert.Equal(0, filter.Check(atEarly, now + 10_000, now));
        Assert.Equal(0, filter.Check(late, now, now));                // not recorded when refused
        Assert.Equal(0, filter.Check(early, now, now));
    }

    /// <summary>
    /// 8.2-6: a filter refuses every hello through its first generation (two tolerances: a replay
    /// of a hello accepted just before it started stays fresh that long), passes from the
    /// generation's end on; a clock behind its start (set back) is refused; a key under 14
    /// octets (no line and fingerprint of its own) is refused, 14 octets pass.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8.2-6")]
    public void RefusesItsFirstGenerationAClockBehindItAndAShortKey()
    {
        Platform.RequireLinuxX64();
        const ulong start = 7_000_000;
        using var filter = new Filter(64 + (8 * 64), 10_000, start);
        Assert.Equal(1, filter.Check(Key(1, 0), start, start));
        Assert.Equal(1, filter.Check(Key(2, 0), start + 19_999, start + 19_999));
        Assert.Equal(0, filter.Check(Key(3, 0), start + 20_000, start + 20_000));
        Assert.Equal(1, filter.Check(Key(4, 0), start - 1, start - 1));
        ulong now = start + 40_000;
        Assert.Equal(1, filter.Check(Key(5, 8)[..13], now, now));
        Assert.Equal(0, filter.Check(Key(6, 8)[..14], now, now));
    }

    /// <summary>
    /// A recorded hello stays live through its generation and the next (a replay in the next
    /// generation is refused as seen), and its slot is free two generations on: a true replay by
    /// then is stale (refused by freshness, the hello's own expected arrival kept), while a fresh
    /// hello of the same key passes.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8-4#1")]
    public void KeepsAHelloLiveForAGenerationAndForgetsItTwoOn()
    {
        Platform.RequireLinuxX64();
        using var filter = new Filter(64 + (8 * 64), 10_000, 0);
        ulong g = 20_000;
        ulong t = (10 * g) + g - 1;                                  // the last moment of generation 10
        byte[] key = Key(0xABCDEF, 0);
        Assert.Equal(0, filter.Check(key, t, t));
        Assert.Equal(1, filter.Check(key, t + 2, t + 2));            // generation 11: still live
        Assert.Equal(1, filter.Check(key, t + g, t + g));            // generation 11's end
        ulong later = (12 * g) + 1;                                  // generation 12: the slot free
        Assert.Equal(1, filter.Check(key, t, later));                // a replay of the hello: stale
        Assert.Equal(0, filter.Check(key, later, later));
    }

    /// <summary>
    /// A finding of the review before these tests: two threads whose clocks straddle a
    /// generation's boundary check one hello, the later clock first. The earlier thread's tags
    /// (its generation and the one before) did not include the later one's, so it took that slot
    /// for free and overwrote it, and both accepted the same 0-RTT. The filter now counts the next
    /// generation's tag as live too: the second check is refused - here, and across the tags'
    /// wrap (65,535 to 1 for the next tag; 1's previous is 65,535), with a tolerance of 1 ms so
    /// the wrap's generations are reachable.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8-4#1")]
    public void RefusesAHelloAClockAGenerationAheadRecorded()
    {
        Platform.RequireLinuxX64();
        using (var filter = new Filter(64 + (8 * 64), 10_000, 0))
        {
            ulong boundary = 1000 * 20_000ul;
            byte[] key = Key(0x77, 0);
            Assert.Equal(0, filter.Check(key, boundary, boundary + 1));     // generation 1000
            Assert.Equal(1, filter.Check(key, boundary, boundary - 1));     // generation 999, after
        }

        // the next tag's wrap: generation 65,534's tag is 65,535, generation 65,535's is 1
        using (var filter = new Filter(64 + (8 * 64), 1, 0))
        {
            byte[] key = Key(0x78, 0);
            Assert.Equal(0, filter.Check(key, 131_070, 131_070));          // generation 65,535: tag 1
            Assert.Equal(1, filter.Check(key, 131_070, 131_069));          // generation 65,534: tag 65,535
        }

        // the previous tag's wrap: generation 65,535's previous is 65,534's tag, 65,535
        using (var filter = new Filter(64 + (8 * 64), 1, 0))
        {
            byte[] key = Key(0x79, 0);
            Assert.Equal(0, filter.Check(key, 131_069, 131_069));
            Assert.Equal(1, filter.Check(key, 131_070, 131_070));
        }
    }

    /// <summary>
    /// A line is eight slots: eight keys of one line and distinct fingerprints pass, a ninth is
    /// refused (the filter too small for its rate: 0-RTT refused, never accepted unseen), the
    /// eight stay refused as replays; two generations on the line's slots are free again. Keys of
    /// another line are not affected. Two keys of one line and one fingerprint are one key to the
    /// filter (the 2^-48 collision, forced): the second refused.
    /// </summary>
    [Fact]
    public void RefusesWhenALineIsFullAndOnAFingerprintCollision()
    {
        Platform.RequireLinuxX64();
        using var filter = new Filter(64 + (8 * 64), 10_000, 0);
        ulong now = 100_000;
        byte[][] keys = [.. Enumerable.Range(1, 9).Select(i => Key((ulong)i, 3))];   // line 0 (3 & 7 & -8 = 0)
        for (int i = 0; i < 8; i++)
        {
            Assert.Equal(0, filter.Check(keys[i], now, now));
        }

        Assert.Equal(1, filter.Check(keys[8], now, now));
        Assert.All(keys[..8], k => Assert.Equal(1, filter.Check(k, now, now)));
        Assert.Equal(0, filter.Check(Key(1, 8), now, now));                         // line 1: its own
        ulong later = now + (2 * 20_000) + 20_000;
        Assert.Equal(0, filter.Check(keys[8], later, later));
        Assert.Equal(0, filter.Check(keys[0], later, later));
        byte[] twin = (byte[])keys[0].Clone();
        twin[20] ^= 0xFF;                                                            // past the 14 octets read
        Assert.Equal(1, filter.Check(twin, later, later));
    }

    /// <summary>
    /// Threads racing: eight threads check the same 4,096 keys, half of them with a clock a
    /// moment before a generation's boundary and half a moment after (the straddle above), each
    /// key's checks at once on every thread. No key is ever accepted twice (8-4#1: at most once
    /// per server instance), and a key two threads insert at the same moment may be refused by
    /// both (allowed: a false positive); most keys are accepted once.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-8-4#1", "RFC9846-8.2-3#1")]
    public void NeverAcceptsAKeyTwiceUnderThreads()
    {
        Platform.RequireLinuxX64();
        const int keys = 4096, threads = 8;
        using var filter = new Filter(64 + (8 * 65536), 10_000, 0);
        ulong boundary = 500 * 20_000ul;
        byte[][] all = [.. Enumerable.Range(0, keys).Select(_ => RandomNumberGenerator.GetBytes(32))];
        int[] accepted = new int[keys];
        using var barrier = new Barrier(threads);
        // threads of their own, not the pool's: the barrier needs all eight running at once
        Thread[] workers = [.. Enumerable.Range(0, threads).Select(t => new Thread(() =>
        {
            ulong now = t % 2 == 0 ? boundary - 1 : boundary + 1;
            for (int i = 0; i < keys; i++)
            {
                if (i % 256 == 0)
                {
                    barrier.SignalAndWait();     // the threads kept together, so keys race
                }

                if (filter.Check(all[i], boundary, now) == 0)
                {
                    Interlocked.Increment(ref accepted[i]);
                }
            }
        }))];
        foreach (Thread w in workers)
        {
            w.Start();
        }

        foreach (Thread w in workers)
        {
            w.Join();
        }

        Assert.All(accepted, a => Assert.InRange(a, 0, 1));
        Assert.True(accepted.Sum() > keys * 9 / 10, $"only {accepted.Sum()} of {keys} accepted");
    }

    /// <summary>
    /// The ticket keys: the first key added is current (count 1, the sequence advanced by two:
    /// odd during the write, even after); the next makes it previous (count 2); a third drops the
    /// oldest; the current key's name again is refused with nothing changed (its tickets would fail
    /// their tags), while the previous key's name is taken (it becomes current; no name is held
    /// twice).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-9.8.1")]
    public void AddsRotatesAndDropsTicketKeys()
    {
        Platform.RequireLinuxX64();
        TicketKeys keys = default;                  // zeroed: no key (the C header's start)
        byte[][] names = [.. Enumerable.Range(0, 3).Select(_ => RandomNumberGenerator.GetBytes(16))];
        byte[][] secrets = [.. Enumerable.Range(0, 3).Select(_ => RandomNumberGenerator.GetBytes(32))];
        Assert.Equal(0, AddKey(&keys, names[0], secrets[0]));
        HoldsKeys(&keys, names, secrets, 0, null, 2);
        Assert.Equal(0, AddKey(&keys, names[1], secrets[1]));
        HoldsKeys(&keys, names, secrets, 1, 0, 4);
        Assert.Equal(0, AddKey(&keys, names[2], secrets[2]));
        HoldsKeys(&keys, names, secrets, 2, 1, 6);
        Assert.Equal(-1, AddKey(&keys, names[2], secrets[0]));
        HoldsKeys(&keys, names, secrets, 2, 1, 6);
        Assert.Equal(0, AddKey(&keys, names[1], secrets[1]));
        HoldsKeys(&keys, names, secrets, 1, 2, 8);
        Assert.Equal(0u, keys.Reserved);
    }

    /// <summary>httpasm_tls13_ticket_keys_add over managed octets.</summary>
    /// <param name="keys">The keys.</param>
    /// <param name="name">The new key's name (16).</param>
    /// <param name="secret">Its secret (32).</param>
    /// <returns>The library's answer.</returns>
    internal static int AddKey(TicketKeys* keys, byte[] name, byte[] secret)
    {
        fixed (byte* n = name)
        fixed (byte* s = secret)
        {
            return Native.Tls13TicketKeysAdd(keys, n, s);
        }
    }

    /// <summary>Asserts what the keys hold: the sequence, the count, the current key and the
    /// previous one.</summary>
    /// <param name="keys">The keys.</param>
    /// <param name="names">The names the test added, by index.</param>
    /// <param name="secrets">Their secrets.</param>
    /// <param name="current">The current key's index.</param>
    /// <param name="previous">The previous key's, or null for a count of 1.</param>
    /// <param name="sequence">The sequence expected.</param>
    private static void HoldsKeys(TicketKeys* keys, byte[][] names, byte[][] secrets, int current, int? previous, ulong sequence)
    {
        Assert.Equal(sequence, keys->Sequence);
        Assert.Equal(previous is null ? 1u : 2u, keys->Count);
        byte* n = keys->Names;
        byte* s = keys->Secrets;
        Assert.Equal(names[current], new ReadOnlySpan<byte>(n, 16).ToArray());
        Assert.Equal(secrets[current], new ReadOnlySpan<byte>(s, 32).ToArray());
        if (previous is { } p)
        {
            Assert.Equal(names[p], new ReadOnlySpan<byte>(n + 16, 16).ToArray());
            Assert.Equal(secrets[p], new ReadOnlySpan<byte>(s + 32, 32).ToArray());
        }
    }

    /// <summary>
    /// RFC 8448 section 4's binder: the client's PSK (the trace's "early" extract's IKM, the PSK
    /// section 3's ticket made) over the trace's binder hash (Truncate(ClientHello)) is the
    /// trace's finished value, the binder its ClientHello carries.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.11-8#1")]
    public void MakesRfc8448sBinder()
    {
        Platform.RequireLinuxX64();
        Rfc8448.Step early = Rfc8448.Steps.First(s => s.Section == 4 && s.Who == "client" && s.Action == "extract secret \"early\"");
        Rfc8448.Step binder = Rfc8448.Steps.First(s => s.Section == 4 && s.Who == "client" && s.Action == "calculate PSK binder");
        Assert.Equal(binder.Fields["finished"], Binder(Abi.HashSha256, early.Fields["IKM"], false, binder.Fields["binder hash"]));
        // the hello as sent (the trace's constructed one is Truncate(ClientHello), its prefix):
        // the binder its last octets, the prefix's hash the binder hash
        byte[] hello = Rfc8448.Steps.First(s => s.Section == 4 && s.Who == "client" && s.Action == "send handshake record").Fields["payload"];
        Assert.Equal(binder.Fields["finished"], hello[^32..]);
        Assert.Equal(binder.Fields["binder hash"], SHA256.HashData(hello[..^35]));
    }

    /// <summary>The library's binder.</summary>
    /// <param name="hash">The hash id.</param>
    /// <param name="psk">The PSK.</param>
    /// <param name="external">"ext binder" (true) or "res binder".</param>
    /// <param name="transcript">The transcript hash.</param>
    /// <returns>The binder.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The library refused.</exception>
    private static byte[] Binder(int hash, byte[] psk, bool external, byte[] transcript)
    {
        byte[] binder = new byte[hash == Abi.HashSha384 ? 48 : 32];
        fixed (byte* p = psk)
        fixed (byte* t = transcript)
        fixed (byte* b = binder)
        {
            Assert.Equal(0, Native.Tls13Binder(hash, p, (nuint)psk.Length, external ? 1 : 0, t, b));
        }

        return binder;
    }

    /// <summary>
    /// Binders against this test's model of 4.3.11.2 (HKDF over .NET): the early secret
    /// Extract(0, PSK), the binder key Derive-Secret(early, "res binder" or "ext binder", ""), its
    /// finished key, HMAC over the transcript hash; both hashes, both labels, PSKs of 1 to 100
    /// octets, random transcripts.
    /// </summary>
    [Fact]
    public void MakesBindersAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        foreach (int hash in new[] { Abi.HashSha256, Abi.HashSha384 })
        {
            HashAlgorithmName name = hash == Abi.HashSha384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
            int length = hash == Abi.HashSha384 ? 48 : 32;
            foreach (bool external in new[] { false, true })
            {
                foreach (int pskLength in new[] { 1, 32, 48, 100 })
                {
                    byte[] psk = RandomNumberGenerator.GetBytes(pskLength);
                    byte[] transcript = RandomNumberGenerator.GetBytes(length);
                    byte[] early = HKDF.Extract(name, psk, new byte[length]);
                    byte[] empty = hash == Abi.HashSha384 ? SHA384.HashData([]) : SHA256.HashData([]);
                    byte[] binderKey = HKDF.Expand(name, early, length, Label(length, external ? "ext binder" : "res binder", empty));
                    byte[] finishedKey = HKDF.Expand(name, binderKey, length, Label(length, "finished", []));
                    byte[] expected = hash == Abi.HashSha384 ? HMACSHA384.HashData(finishedKey, transcript) : HMACSHA256.HashData(finishedKey, transcript);
                    Assert.Equal(expected, Binder(hash, psk, external, transcript));
                }
            }
        }
    }

    /// <summary>HkdfLabel (RFC 9846 7.1).</summary>
    /// <param name="length">The output's octets.</param>
    /// <param name="label">The label without "tls13 ".</param>
    /// <param name="context">The context.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Label(int length, string label, byte[] context)
    {
        byte[] full = Encoding.ASCII.GetBytes("tls13 " + label);
        return [(byte)(length >> 8), (byte)length, (byte)full.Length, .. full, (byte)context.Length, .. context];
    }

    /// <summary>The binder's refusals, nothing written: a hash the key schedule lacks (SHA-512,
    /// SHA-1, 0) and a PSK of no octets (its "0" would pose as no PSK at all).</summary>
    [Fact]
    public void RefusesAnUnknownHashOrAnEmptyPsk()
    {
        Platform.RequireLinuxX64();
        byte[] psk = RandomNumberGenerator.GetBytes(32), transcript = new byte[48], binder = new byte[48];
        fixed (byte* p = psk)
        fixed (byte* t = transcript)
        fixed (byte* b = binder)
        {
            foreach (int hash in new[] { 0, 1, 5, 99 })
            {
                Assert.Equal(-1, Native.Tls13Binder(hash, p, 32, 0, t, b));
            }

            Assert.Equal(-1, Native.Tls13Binder(Abi.HashSha256, p, 0, 0, t, b));
        }

        Assert.True(binder.AsSpan().IndexOfAnyExcept((byte)0) < 0);
    }

    /// <summary>httpasm_tls_time reads the wall clock in milliseconds since the Unix epoch: within
    /// a few seconds of .NET's, and never backwards across two reads.</summary>
    [Fact]
    public void ReadsTheWallClock()
    {
        Platform.RequireLinuxX64();
        ulong first = Native.TlsTime(null);
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        Assert.InRange((long)first, now - 5000, now + 5000);
        Assert.True(Native.TlsTime(null) >= first);
    }
}
