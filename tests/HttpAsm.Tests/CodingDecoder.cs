using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>How a body's decoding ended (<see cref="CodingDecoder"/>).</summary>
/// <param name="Answer">The last answer: <see cref="Coding.Done"/> for a whole body, <see cref="Coding.Input"/> for one cut
/// short, <see cref="Coding.Room"/> when it wanted more memory than the caller gives, or an error, negated.</param>
/// <param name="Content">Every octet given out before it; none where they were handed on as they came.</param>
/// <param name="Used">How many octets of the body were used, or taken in, until then.</param>
/// <param name="Wanted">The memory the decoder wanted in the end (httpasm_decoder_wanted).</param>
internal sealed record CodingEnd(int Answer, byte[] Content, int Used, long Wanted);

/// <summary>
/// Memory whose last octet is the last before an inaccessible page: a read or a write past what a piece of input, a room or a
/// decoder's block has kills the test process instead of passing silently. <see cref="GuardedBuffer"/> for more than a page.
/// </summary>
/// <remarks>Linux only (mmap and mprotect). Dispose unmaps it.</remarks>
internal sealed unsafe class CodingRoom : IDisposable
{
    /// <summary>The mapping's first octet.</summary>
    private readonly nint mapping;

    /// <summary>The mapping's octets, the inaccessible page's included.</summary>
    private readonly nuint length;

    /// <summary>Maps so many octets, rounded up to pages, and an inaccessible page behind them.</summary>
    /// <param name="capacity">The most octets a piece placed there will have.</param>
    /// <exception cref="InvalidOperationException">mmap or mprotect failed (the errno is in the message).</exception>
    public CodingRoom(long capacity)
    {
        long pages = (capacity + GuardedBuffer.PageSize - 1) / GuardedBuffer.PageSize;
        length = (nuint)((pages + 1) * GuardedBuffer.PageSize);
        mapping = Native.Mmap(0, length, Native.ProtReadWrite, Native.MapPrivateAnonymous, -1, 0);
        if (mapping == -1)
        {
            throw new InvalidOperationException($"mmap failed: errno {Marshal.GetLastPInvokeError()}");
        }

        End = (byte*)(mapping + (nint)(pages * GuardedBuffer.PageSize));
        if (Native.Mprotect((nint)End, GuardedBuffer.PageSize, Native.ProtNone) != 0)
        {
            throw new InvalidOperationException($"mprotect failed: errno {Marshal.GetLastPInvokeError()}");
        }
    }

    /// <summary>The first octet that may not be touched: a piece of n octets begins at End - n.</summary>
    public byte* End { get; }

    /// <summary>Unmaps the memory; pointers into it are dangling afterwards.</summary>
    public void Dispose() => _ = Native.Munmap(mapping, length);
}

/// <summary>
/// The content codings' decoder (httpasm_decoder_*, C5) as a caller drives it: a body in pieces of any size into rooms of any
/// size, the block grown when the decoder asks. Every answer is checked for being true (all input used, the room full, a
/// larger block really wanted) and for going on; every piece, every room and every block ends at an inaccessible page; and
/// a block holds garbage when a decoder begins in it.
/// </summary>
internal static unsafe class CodingDecoder
{
    /// <summary>Decodes a body.</summary>
    /// <param name="coding"><see cref="Coding"/>'s id.</param>
    /// <param name="body">The body.</param>
    /// <param name="input">The size of the next piece of input, by where it begins; null: all of it at once. It may name more
    /// than there is, and 0 as long as it does not do so for ever.</param>
    /// <param name="room">The size of every room for output.</param>
    /// <param name="most">The largest block the caller gives; a decoder that wants more ends with <see cref="Coding.Room"/>.</param>
    /// <param name="moving">Whether the decoder is carried to another block before every call, one of the least octets it says
    /// it can be carried into.</param>
    /// <param name="first">The octets of the first block; 0: as many as httpasm_decoder_room says.</param>
    /// <param name="taken">Gets every call's octets, for a content that no array holds; null: they are kept.</param>
    /// <returns>How it ended.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">An answer that is not true, or a decoder that does not go on.</exception>
    public static CodingEnd Decode(uint coding, byte[] body, Func<int, int>? input = null, int room = 1 << 16, long most = long.MaxValue, bool moving = false, long first = 0,
                                    Action<ReadOnlySpan<byte>>? taken = null)
    {
        long size = first == 0 ? (long)Native.DecoderRoom(coding) : first;
        var block = new CodingRoom(size);
        using var pieces = new CodingRoom(Math.Max(body.Length, 1));
        using var rooms = new CodingRoom(room);
        try
        {
            byte* d = block.End - size;
            new Span<byte>(d, checked((int)size)).Fill(0xA7);
            Assert.Equal(0, Native.DecoderInit(d, (nuint)size, coding));
            var content = new MemoryStream();
            int at = 0;
            int still = 0;
            while (true)
            {
                if (moving)
                {
                    long least = (long)Native.DecoderWanted(d);
                    Assert.True(least <= size, $"{least} octets wanted without having been asked for, there are {size}");
                    var other = new CodingRoom(least);
                    Assert.Equal(0, Native.DecoderMove(other.End - least, (nuint)least, d));
                    block.Dispose();
                    block = other;
                    size = least;
                    d = block.End - size;
                }

                int give = Math.Min(input?.Invoke(at) ?? int.MaxValue, body.Length - at);
                body.AsSpan(at, give).CopyTo(new Span<byte>(pieces.End - give, give));
                var io = new DecoderIo { In = pieces.End - give, InLeft = (nuint)give, Out = rooms.End - room, OutLeft = (nuint)room };
                int answer = Native.DecoderDecode(d, &io);
                int used = give - (int)io.InLeft;
                int got = room - (int)io.OutLeft;
                Assert.True(io.InLeft <= (nuint)give && io.OutLeft <= (nuint)room, "more was used than there was");
                Assert.True(io.In == pieces.End - (nint)io.InLeft && io.Out == rooms.End - (nint)io.OutLeft, "the io's pointers and counts do not go together");
                if (taken is null)
                {
                    content.Write(new ReadOnlySpan<byte>(rooms.End - room, got));
                }
                else
                {
                    taken(new ReadOnlySpan<byte>(rooms.End - room, got));
                }

                at += used;
                still = used + got == 0 ? still + 1 : 0;
                Assert.True(still < 100, $"the decoder does not go on: {answer}");
                switch (answer)
                {
                    case Coding.Input:
                        Assert.Equal(0u, io.InLeft);
                        if (at < body.Length)
                        {
                            continue;
                        }

                        break;
                    case Coding.Output:
                        Assert.Equal(0u, io.OutLeft);
                        continue;
                    case Coding.Room:
                        long wanted = (long)Native.DecoderWanted(d);
                        Assert.True(wanted > size, $"{wanted} octets wanted, there are {size}");
                        if (wanted > most)
                        {
                            break;
                        }

                        var larger = new CodingRoom(wanted);
                        Assert.Equal(-22, Native.DecoderMove(larger.End - wanted, (nuint)(wanted - 1), d));
                        Assert.Equal(0, Native.DecoderMove(larger.End - wanted, (nuint)wanted, d));
                        block.Dispose();
                        block = larger;
                        size = wanted;
                        d = block.End - size;
                        continue;
                    case Coding.Done when at < body.Length && io.InLeft == 0:
                        continue;                                   // (what follows may be another member, or frame)
                    default:
                        Assert.InRange(answer, Coding.BadDictionary, Coding.Done);
                        byte octet = 0;
                        var again = new DecoderIo { In = pieces.End - (nint)io.InLeft, InLeft = io.InLeft, Out = &octet, OutLeft = 1 };
                        Assert.Equal(answer, Native.DecoderDecode(d, &again));                  // it stays so,
                        Assert.True(again.InLeft == io.InLeft && again.OutLeft == 1);           // and uses nothing more
                        break;
                }

                return new CodingEnd(answer, content.ToArray(), at, (long)Native.DecoderWanted(d));
            }
        }
        finally
        {
            block.Dispose();
        }
    }
}
