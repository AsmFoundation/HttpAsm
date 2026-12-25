using System.Globalization;
using System.IO.Compression;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Drawn bodies (<see cref="DrawnBodies"/>) through the decoders in every way that httpasm.h allows a caller: pieces of input and rooms for output of any size, other ones at each call; blocks of any size to begin in; the decoder
/// carried into another block at any time. Each body is held to another decoder first (libzstd, the RFC's own for br, .NET's for gzip and deflate), so a body that is drawn wrong is nobody's fault here but this test's. And each is broken a few
/// times: it has to end in every way as it ends in one piece.
/// </summary>
/// <remarks>
/// <para>What is drawn depends on the seed alone. HTTPASM_DRAWN=FROM:COUNT draws others, for as long as somebody wants to look: "HTTPASM_DRAWN=2000:5000".</para>
/// <para>
/// It was a fresh reader's way in (2026-12-25): in five of 8,675 runs over drawn zstd bodies the decoder gave out wrong octets, without a word, where every encoder's output and the fuzzer had shown nothing. A small block did not fit into the
/// window's room, was begun again, and began with other offsets. Those five are among the seeds here.
/// </para>
/// </remarks>
public sealed unsafe class ContentCodingDrawnTests
{
    /// <summary>The bodies of each coding that every run draws.</summary>
    private const int Bodies = 40;

    /// <summary>The seeds of zstd bodies that found the fault of 2026-12-25.</summary>
    private static readonly int[] Found = [294, 366, 406, 484, 616];

    /// <summary>zstd: frames of any window and size, their blocks of every kind.</summary>
    [Fact]
    public void DecodesDrawnFrames() =>
        Run([.. Enumerable.Range(0, Bodies), .. Found], static (random, seed) => DrawnBodies.Frames(random, large: seed % 10 == 0), static body => SystemZstd.Decompress(body.Octets), 9_067_200, larger: false);

    /// <summary>br: streams of any window, their meta-blocks of every kind.</summary>
    [Fact]
    public void DecodesDrawnStreams() =>
        Run([.. Enumerable.Range(0, Bodies)], static (random, _) => DrawnBodies.Streams(random), static body => BrotliTests.Reference(body.Octets, body.Content.Length + 1), 23_081_792, larger: true);

    /// <summary>gzip and deflate: members back to back, and streams in the ZLIB format or raw, their blocks of every kind.</summary>
    [Fact]
    public void DecodesDrawnMembers() =>
        Run([.. Enumerable.Range(0, Bodies)], static (random, _) => DrawnBodies.Members(random), DotNets, 78_912, larger: true);

    /// <summary>What .NET's decoder makes of a body of gzip or deflate.</summary>
    /// <param name="body">The body.</param>
    /// <returns>Its content; null: it refuses it.</returns>
    private static byte[]? DotNets(DrawnBody body)
    {
        using var input = new MemoryStream(body.Octets);
        using Stream decoder = body.Coding == Coding.Gzip ? new GZipStream(input, CompressionMode.Decompress)
            : (body.Octets[0] & 15) == 8 ? new ZLibStream(input, CompressionMode.Decompress) : new DeflateStream(input, CompressionMode.Decompress);
        using var content = new MemoryStream();
        try
        {
            decoder.CopyTo(content);
            return content.ToArray();
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    /// <summary>Draws bodies, holds each to its reference, and drives it in every way, whole and broken.</summary>
    /// <param name="seeds">The seeds, where nobody asked for others.</param>
    /// <param name="draw">Draws a body, by a seed's draw and the seed.</param>
    /// <param name="reference">What another decoder makes of it.</param>
    /// <param name="most">httpasm.h's figure of the most memory that the coding ever asks for.</param>
    /// <param name="larger">Whether blocks much larger than the first one are begun in as well.</param>
    private static void Run(int[] seeds, Func<Random, int, DrawnBody> draw, Func<DrawnBody, byte[]?> reference, long most, bool larger)
    {
        Platform.RequireLinuxX64();
        if (Environment.GetEnvironmentVariable("HTTPASM_DRAWN") is { Length: > 0 } others)
        {
            int[] range = [.. others.Split(':').Select(n => int.Parse(n, CultureInfo.InvariantCulture))];
            seeds = [.. Enumerable.Range(range[0], range[1])];
        }

        foreach (int seed in seeds)
        {
            var random = new Random(seed);
            DrawnBody body = draw(random, seed);
            string name = $"seed {seed}, {body.Octets.Length} octets of {body.What}";
            Assert.True(reference(body) is { } theirs && body.Content.AsSpan().SequenceEqual(theirs), $"{name}: another decoder finds something else in it, so it is drawn wrong");
            long least = (long)Native.DecoderRoom(body.Coding);
            long grown = Drive("as it comes", least, 0);
            Drive("carried", least, 3);
            Drive("in the block it grew", grown, 0);
            Drive("in that block, carried", grown, 5);
            Drive("in any block", least + random.Next(640_000), 7);
            if (larger)
            {
                Drive("in a larger block", least + random.Next(6_400_000), 20);
            }

            for (int i = 0; i < 3 && body.Octets.Length > 0; i++)
            {
                (byte[] broken, string how) = Break(random, body.Octets);
                CodingEnd whole = CodingDecoder.Decode(body.Coding, broken, null, 1 << 20);
                foreach ((long first, int moves) in new[] { (least, 0), (least + random.Next(640_000), 6) })
                {
                    if (new Driver(random, body.Coding, broken, whole.Content, whole.Answer, whole.Used, moves, most).Run(first, out _) is { } fault)
                    {
                        Assert.Fail($"{name}, {how}, begun in {first}: {fault}");
                    }
                }
            }

            // One way of driving it: what is wrong fails the test, by the seed and the way; else the largest block it wanted.
            long Drive(string way, long first, int moves)
            {
                string? fault = new Driver(random, body.Coding, body.Octets, body.Content, Coding.Done, body.Octets.Length, moves, most).Run(first, out long wanted);
                Assert.True(fault is null, $"{name}, {way}, begun in {first}: {fault}");
                return wanted;
            }
        }
    }

    /// <summary>Breaks a body: cut short, something behind it, something left out, or a bit or two changed.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="body">The body, not empty.</param>
    /// <returns>The broken one, and what was done to it.</returns>
    private static (byte[] Broken, string How) Break(Random random, byte[] body)
    {
        switch (random.Next(5))
        {
            case 0:
                int cut = random.Next(body.Length);
                return (body[..cut], $"cut at {cut}");
            case 1:
                byte[] behind = new byte[random.Next(1, 40)];
                random.NextBytes(behind);
                return ([.. body, .. behind], $"{Convert.ToHexString(behind)} behind it");
            case 2:
                int from = random.Next(body.Length);
                int length = random.Next(1, Math.Min(body.Length - from, 5_000) + 1);
                return ([.. body.AsSpan(0, from), .. body.AsSpan(from + length)], $"{length} octets left out at {from}");
            default:
                byte[] other = [.. body];
                string how = "bits changed:";
                for (int i = random.Next(1, 3); i > 0; i--)
                {
                    int bit = (random.Next(random.Next(2) == 0 ? Math.Min(body.Length, 300) : body.Length) * 8) + random.Next(8);
                    other[bit / 8] ^= (byte)(1 << (bit % 8));
                    how += $" {bit / 8}.{bit % 8}";
                }

                return (other, how);
        }
    }

    /// <summary>
    /// One body through one decoder. Every block, piece and room ends at a page that may not be touched, a block that its decoder left is filled with rubbish, and every answer is checked for being true. (<see cref="CodingDecoder"/> gives rooms of one size
    /// and carries a decoder before every call or never: here all of that is drawn.)
    /// </summary>
    /// <param name="random">The draw.</param>
    /// <param name="coding">The coding.</param>
    /// <param name="body">The body.</param>
    /// <param name="content">What has to come out.</param>
    /// <param name="answer">The answer it has to end with.</param>
    /// <param name="end">With <see cref="Coding.Done"/>: how many of the body's octets it has to use.</param>
    /// <param name="moves">The decoder is carried to another block once in so many calls; 0: only where it asks.</param>
    /// <param name="most">The most memory that the coding ever asks for.</param>
    private sealed class Driver(Random random, uint coding, byte[] body, byte[] content, int answer, int end, int moves, long most)
    {
        /// <summary>The most octets that one call has room for.</summary>
        private const int Rooms = 1 << 18;

        /// <summary>What stands between a block of an odd size and the page behind it: a block begins at a multiple of 16, as malloc's does.</summary>
        private const byte Watched = 0xC3;

        /// <summary>The block's memory; null before the first.</summary>
        private CodingRoom? memory;

        /// <summary>The block's octets.</summary>
        private long size;

        /// <summary>The block, and the decoder in it.</summary>
        private byte* decoder;

        /// <summary>The octets of the body that were used, and those of its content that came.</summary>
        private int used, made;

        /// <summary>A block's size, up to where the next one could begin.</summary>
        /// <param name="octets">The size.</param>
        /// <returns>The next multiple of 16.</returns>
        private static long Whole(long octets) => (octets + 15) & -16;

        /// <summary>Memory for a block, what lies between it and the page behind it watched.</summary>
        /// <param name="octets">The block's size.</param>
        /// <returns>The memory, and the block in it.</returns>
        private static (CodingRoom Memory, nint Block) Block(long octets)
        {
            var room = new CodingRoom(Whole(octets));
            byte* block = room.End - Whole(octets);
            new Span<byte>(block + octets, (int)(Whole(octets) - octets)).Fill(Watched);
            return (room, (nint)block);
        }

        /// <summary>Carries the decoder into a block, and leaves rubbish in the one it had.</summary>
        /// <param name="octets">The new block's size.</param>
        /// <returns>False: the library refused.</returns>
        private bool Move(long octets)
        {
            (CodingRoom other, nint block) = Block(octets);
            if (Native.DecoderMove((byte*)block, (nuint)octets, decoder) != 0)
            {
                other.Dispose();
                return false;
            }

            new Span<byte>(decoder, checked((int)size)).Fill(0xEE);
            memory?.Dispose();
            memory = other;
            decoder = (byte*)block;
            size = octets;
            return true;
        }

        /// <summary>Decodes the body.</summary>
        /// <param name="first">The first block's size.</param>
        /// <param name="wanted">The largest block that the decoder had, by what it asked for.</param>
        /// <returns>What went wrong; null: nothing.</returns>
        public string? Run(long first, out long wanted)
        {
            wanted = first;
            using var pieces = new CodingRoom(Math.Max(body.Length, 1));
            using var rooms = new CodingRoom(Rooms);
            try
            {
                (memory, nint block) = Block(first);
                decoder = (byte*)block;
                size = first;
                new Span<byte>(decoder, checked((int)size)).Fill((byte)random.Next(256));
                return Native.DecoderInit(decoder, (nuint)size, coding) != 0 ? "init refused" : Decode(pieces, rooms, ref wanted);
            }
            finally
            {
                memory?.Dispose();
            }
        }

        /// <summary>The calls, one after another, up to the body's end or the decoder's.</summary>
        /// <param name="pieces">Where the input lies.</param>
        /// <param name="rooms">Where the output goes.</param>
        /// <param name="wanted">The largest block it asked for so far.</param>
        /// <returns>What went wrong; null: nothing.</returns>
        private string? Decode(CodingRoom pieces, CodingRoom rooms, ref long wanted)
        {
            bool asked = false;                                             // whether it asked for more memory at any time
            int still = 0;
            int passed = 0;
            while (true)
            {
                if (moves != 0 && random.Next(moves) == 0)
                {
                    long least = (long)Native.DecoderWanted(decoder);
                    if (least > size && !asked)
                    {
                        return $"wants {least} of {size} unasked, after {made}";
                    }

                    long next = random.Next(3) == 0 ? least + random.Next(320_000) : least;
                    if (!Move(next))
                    {
                        return $"a move into {next} was refused, after {made}";
                    }
                }

                int give = Math.Min(body.Length - used, random.Next(8) switch { 0 => 0, 1 => 1, 2 => random.Next(40), 3 or 4 => random.Next(3_000), 5 => random.Next(40_000), 6 => random.Next(200_000), _ => int.MaxValue });
                int room = Math.Min(Rooms, random.Next(8) switch { 0 => 0, 1 => 1, 2 => random.Next(40), 3 or 4 => random.Next(5_000), 5 => random.Next(40_000), 6 => random.Next(32_768, 70_000), _ => int.MaxValue });
                body.AsSpan(used, give).CopyTo(new Span<byte>(pieces.End - give, give));
                var io = new DecoderIo { In = give == 0 ? null : pieces.End - give, InLeft = (nuint)give, Out = room == 0 ? null : rooms.End - room, OutLeft = (nuint)room };
                int says = Native.DecoderDecode(decoder, &io);
                if (io.InLeft > (nuint)give || io.OutLeft > (nuint)room)
                {
                    return "it used more than there was";
                }

                int took = give - (int)io.InLeft;
                int gave = room - (int)io.OutLeft;
                if (new ReadOnlySpan<byte>(decoder + size, (int)(Whole(size) - size)).ContainsAnyExcept(Watched))
                {
                    return $"it wrote past its block of {size} octets";
                }

                if (made + gave > content.Length || !new ReadOnlySpan<byte>(rooms.End - room, gave).SequenceEqual(content.AsSpan(made, gave)))
                {
                    return $"other octets than there should be, the first at {made + new ReadOnlySpan<byte>(rooms.End - room, gave).CommonPrefixLength(content.AsSpan(made))} of {content.Length}";
                }

                used += took;
                made += gave;
                still = took + gave == 0 ? still + 1 : 0;
                if (still > 300)
                {
                    return $"it does not go on: {says} at {used} of {body.Length}, {made} of {content.Length}";
                }

                switch (says)
                {
                    case Coding.Input or Coding.Done when io.InLeft == 0 && used < body.Length:
                    case Coding.Output when io.OutLeft == 0:
                        continue;
                    case Coding.Room:
                        asked = true;
                        long more = (long)Native.DecoderWanted(decoder);
                        if (more <= size || more > most)
                        {
                            return $"it asks for {more}, has {size}, and there are never more than {most}";
                        }

                        if (moves != 0 && passed < 3 && random.Next(3) == 0)
                        {
                            passed++;
                            continue;                                       // (the caller goes on as it is, and is asked again or not)
                        }

                        passed = 0;
                        wanted = Math.Max(wanted, more);
                        if (moves != 0 && random.Next(3) == 0)
                        {
                            more = Math.Min(most + 100_000, more + random.Next(2_000_000));
                        }

                        if (!Move(more))
                        {
                            return $"a move into the {more} that it asked for was refused";
                        }

                        continue;
                    default:
                        return says != answer || made != content.Length || (says == Coding.Done && used != end)
                            ? $"{says} at {used} of {body.Length}, after {made} octets; {answer} at {end} after {content.Length} was to come"
                            : Stays(pieces, rooms, says);
                }
            }
        }

        /// <summary>Behind its end a decoder says the same again, wherever it is carried, and uses nothing. (One that waits for input would take it.)</summary>
        /// <param name="pieces">Where the input lies.</param>
        /// <param name="rooms">Where the output goes.</param>
        /// <param name="said">Its answer.</param>
        /// <returns>What went wrong; null: nothing.</returns>
        private string? Stays(CodingRoom pieces, CodingRoom rooms, int said)
        {
            long least = (long)Native.DecoderWanted(decoder);
            if (moves != 0 && !Move(least))
            {
                return $"a move into {least} was refused behind the end";
            }

            if (said == Coding.Input)
            {
                return null;
            }

            pieces.End[-1] = 0;
            var io = new DecoderIo { In = pieces.End - 1, InLeft = 1, Out = rooms.End - 100, OutLeft = 100 };
            int then = Native.DecoderDecode(decoder, &io);
            if (then != said || io.InLeft != 1 || io.OutLeft != 100)
            {
                return $"{then} behind the end, with {io.InLeft} of 1 and {io.OutLeft} of 100 left; {said} before";
            }

            io = default;
            then = Native.DecoderDecode(decoder, &io);
            return then == said ? null : $"{then} behind the end, without input or room; {said} before";
        }
    }
}
