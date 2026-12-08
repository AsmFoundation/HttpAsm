using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>HTTP/3's numbers as the tests use them (httpasm.h's HTTPASM_H3_*, M4 step 7b; RFC 9114 6.2, 7.2, 8.1).</summary>
internal static class H3
{
    /// <summary>Frame types (RFC 9114 7.2).</summary>
    public const ulong Data = 0x00, Headers = 0x01, CancelPush = 0x03, Settings = 0x04, PushPromise = 0x05, Goaway = 0x07,
        MaxPushId = 0x0d;

    /// <summary>Unidirectional stream types (RFC 9114 6.2, RFC 9204 4.2).</summary>
    public const ulong ControlStream = 0x00, PushStream = 0x01, EncoderStream = 0x02, DecoderStream = 0x03;

    /// <summary>The settings this side knows (RFC 9114 7.2.4.1, RFC 9204 5).</summary>
    public const ulong QpackMaxTableCapacity = 0x01, MaxFieldSectionSize = 0x06, QpackBlockedStreams = 0x07;

    /// <summary>Error codes (RFC 9114 8.1): httpasm_h3_read and httpasm_h3_reader_end return them negated.</summary>
    public const int NoError = 0x100, StreamCreationError = 0x103, ClosedCriticalStream = 0x104, FrameUnexpected = 0x105,
        FrameError = 0x106, IdError = 0x108, SettingsError = 0x109, MissingSettings = 0x10a;

    /// <summary>httpasm_h3_reader_init's kinds.</summary>
    public const uint ReadRequest = 0, ReadUni = 1, FromServer = 0x100;

    /// <summary>httpasm_h3_read's events.</summary>
    public const uint EventNone = 0, EventFrame = 1, EventPayload = 2, EventEnd = 3, EventSetting = 4, EventStream = 5;

    /// <summary>A reader's octets (HTTPASM_H3_READER_SIZE).</summary>
    public const int ReaderSize = 48;

    /// <summary>The largest value a variable-length integer holds (RFC 9000 16).</summary>
    public const ulong VarintMax = (1UL << 62) - 1;

    /// <summary>The reserved ("grease") code of index n, 0x1f * n + 0x21 (RFC 9114 6.2.3, 7.2.8, 7.2.4.1, 8.1): one
    /// that means nothing wherever it appears.</summary>
    /// <param name="n">The index: 0 to (2^62 - 0x22) / 0x1f.</param>
    /// <returns>The code.</returns>
    public static ulong Grease(ulong n) => 0x1f * n + 0x21;
}

/// <summary>One event as the tests compare them: what httpasm_h3_read reported, with a PAYLOAD's octets copied out
/// while the input lived (as hex: records compare it by value).</summary>
/// <param name="Event">HTTPASM_H3_EVENT_*.</param>
/// <param name="Type">The frame's or stream's type.</param>
/// <param name="Value">FRAME's value, SETTING's value.</param>
/// <param name="Id">The push ID, or SETTING's identifier.</param>
/// <param name="Data">PAYLOAD's octets in hex; "" for any other event.</param>
internal sealed record H3Seen(uint Event, ulong Type, ulong Value, ulong Id, string Data)
{
    /// <summary>A FRAME event.</summary>
    /// <param name="type">The frame's type.</param>
    /// <param name="value">The payload's or field section's length, or the frame's one value.</param>
    /// <param name="id">PUSH_PROMISE's push ID.</param>
    /// <returns>The event.</returns>
    public static H3Seen Frame(ulong type, ulong value, ulong id = 0) => new(H3.EventFrame, type, value, id, "");

    /// <summary>A PAYLOAD event (or several in a row, merged by <see cref="H3Reader.Normalize"/>).</summary>
    /// <param name="type">The frame's type, or a QPACK stream's.</param>
    /// <param name="data">The octets.</param>
    /// <returns>The event.</returns>
    public static H3Seen Payload(ulong type, ReadOnlySpan<byte> data) => new(H3.EventPayload, type, 0, 0, Convert.ToHexString(data));

    /// <summary>An END event.</summary>
    /// <param name="type">The frame whose payload is complete.</param>
    /// <returns>The event.</returns>
    public static H3Seen End(ulong type) => new(H3.EventEnd, type, 0, 0, "");

    /// <summary>A SETTING event.</summary>
    /// <param name="id">The identifier.</param>
    /// <param name="value">The value.</param>
    /// <returns>The event.</returns>
    public static H3Seen Setting(ulong id, ulong value) => new(H3.EventSetting, H3.Settings, value, id, "");

    /// <summary>A STREAM event.</summary>
    /// <param name="type">The unidirectional stream's type.</param>
    /// <param name="id">A push stream's push ID.</param>
    /// <returns>The event.</returns>
    public static H3Seen Stream(ulong type, ulong id = 0) => new(H3.EventStream, type, 0, id, "");
}

/// <summary>What feeding a stream to a reader gave: the events, normalized (a run of PAYLOAD events of one type merged,
/// so any way of cutting the stream gives the same list), and the connection error, 0 when none.</summary>
/// <param name="Events">The events, in order.</param>
/// <param name="Error">The error's code (positive), or 0.</param>
internal sealed record H3Outcome(IReadOnlyList<H3Seen> Events, int Error)
{
    /// <inheritdoc/>
    public bool Equals(H3Outcome? other) => other is not null && Error == other.Error && Events.SequenceEqual(other.Events);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(Error, Events.Count);

    /// <summary>The outcome as text, for a failing assertion's message.</summary>
    /// <returns>The error and one event per line.</returns>
    public override string ToString() => $"error 0x{Error:x}: " + string.Join(" | ", Events);
}

/// <summary>
/// One httpasm_h3_reader in native memory, fed the way QUIC feeds it: each piece of the stream in a native buffer of its
/// own that is overwritten and freed as soon as its calls end, so a reader that kept a pointer into an earlier piece -
/// rather than the octets it needed - reads poison. Every call is checked against the API's promises: the octets taken
/// within the input, NONE only once every octet was taken, the fields an event does not name 0, a PAYLOAD's octets the
/// input's own at the cursor.
/// </summary>
internal sealed unsafe class H3Reader : IDisposable
{
    /// <summary>The reader's memory (null once disposed).</summary>
    private byte* memory;

    /// <summary>Allocates and initializes a reader.</summary>
    /// <param name="kind">H3.ReadRequest or H3.ReadUni, with H3.FromServer when the peer is the server.</param>
    /// <exception cref="InvalidOperationException">httpasm_h3_reader_init refused the kind.</exception>
    public H3Reader(uint kind)
    {
        memory = (byte*)NativeMemory.Alloc(H3.ReaderSize);
        new Span<byte>(memory, H3.ReaderSize).Fill(0xA5);     // init must set every octet it relies on
        if (Native.H3ReaderInit(memory, kind) != 0)
        {
            NativeMemory.Free(memory);
            memory = null;
            throw new InvalidOperationException($"httpasm_h3_reader_init refused kind 0x{kind:x}");
        }
    }

    /// <summary>The reader's memory, for tests that look at it whole.</summary>
    public byte* Memory => memory;

    /// <summary>httpasm_h3_reader_end: the stream's clean end.</summary>
    /// <returns>0, or the negated HTTP/3 error code.</returns>
    public int End() => Native.H3ReaderEnd(memory);

    /// <summary>Feeds the stream whole, in one piece.</summary>
    /// <param name="stream">The stream's octets.</param>
    /// <returns>The events and the error.</returns>
    public H3Outcome Feed(byte[] stream) => Feed(stream, [stream.Length]);

    /// <summary>Feeds the stream in pieces of the given lengths (their sum the stream's length; a 0 is a call with no
    /// octet), reading each until NONE or a connection error.</summary>
    /// <param name="stream">The stream's octets.</param>
    /// <param name="pieces">The pieces' lengths, in order.</param>
    /// <returns>The events, normalized, and the error (0 when none; nothing is fed after one).</returns>
    /// <exception cref="ArgumentException">The pieces do not add up to the stream.</exception>
    public H3Outcome Feed(byte[] stream, IEnumerable<int> pieces)
    {
        List<H3Seen> events = [];
        int at = 0;
        foreach (int piece in pieces)
        {
            if (piece < 0 || at + piece > stream.Length)
            {
                throw new ArgumentException("the pieces do not cut this stream", nameof(pieces));
            }

            int error = FeedPiece(stream.AsSpan(at, piece), events);
            at += piece;
            if (error != 0)
            {
                return new H3Outcome(Normalize(events), error);
            }
        }

        if (at != stream.Length)
        {
            throw new ArgumentException("the pieces do not cover the stream", nameof(pieces));
        }

        return new H3Outcome(Normalize(events), 0);
    }

    /// <summary>Reads one piece in a buffer of its own, until NONE or an error; the buffer is poisoned and freed after.</summary>
    /// <param name="piece">The piece's octets.</param>
    /// <param name="events">Receives the events.</param>
    /// <returns>0, or the connection error's code.</returns>
    private int FeedPiece(ReadOnlySpan<byte> piece, List<H3Seen> events)
    {
        byte* buffer = (byte*)NativeMemory.Alloc((nuint)Math.Max(piece.Length, 1));
        try
        {
            piece.CopyTo(new Span<byte>(buffer, piece.Length));
            int offset = 0;
            // A call may report an event and take no octet (END, an empty payload's frame), never two in a row without
            // a state change: a reader that loops in place shows as more events than this piece could give.
            for (int calls = 0; ; calls++)
            {
                Assert.True(calls < (piece.Length + 8) * 4, "the reader made no progress");
                H3Event ev;
                long taken = Native.H3Read(memory, buffer + offset, (nuint)(piece.Length - offset), &ev);
                if (taken < 0)
                {
                    Assert.Equal(H3.EventNone, ev.Event);   // an error reports nothing else
                    return (int)-taken;
                }

                Assert.InRange(taken, 0, piece.Length - offset);
                Assert.Equal(0u, ev.Reserved);
                int before = offset;
                offset += (int)taken;
                switch (ev.Event)
                {
                    case H3.EventNone:
                        Assert.Equal(piece.Length, offset);   // NONE: every octet given was taken
                        Assert.Equal(default, (ev.Type, ev.Value, ev.Id, (nint)ev.Data, ev.Size));
                        return 0;
                    case H3.EventPayload:
                        Assert.True(ev.Data == buffer + before, "a PAYLOAD's octets start at the cursor");
                        Assert.Equal((nuint)taken, ev.Size);
                        Assert.True(ev.Size > 0, "a PAYLOAD is never empty");
                        Assert.Equal(default, (ev.Value, ev.Id));
                        events.Add(H3Seen.Payload(ev.Type, new ReadOnlySpan<byte>(ev.Data, (int)ev.Size)));
                        break;
                    default:
                        Assert.InRange(ev.Event, H3.EventFrame, H3.EventStream);
                        Assert.True(ev.Data == null && ev.Size == 0, "only a PAYLOAD carries octets");
                        events.Add(new H3Seen(ev.Event, ev.Type, ev.Value, ev.Id, ""));
                        break;
                }
            }
        }
        finally
        {
            new Span<byte>(buffer, Math.Max(piece.Length, 1)).Fill(0xEE);
            NativeMemory.Free(buffer);
        }
    }

    /// <summary>Merges each run of PAYLOAD events of one type into one, so the list does not depend on how the stream
    /// was cut.</summary>
    /// <param name="events">The events as reported.</param>
    /// <returns>The events, merged.</returns>
    public static List<H3Seen> Normalize(IEnumerable<H3Seen> events)
    {
        List<H3Seen> merged = [];
        foreach (H3Seen e in events)
        {
            if (e.Event == H3.EventPayload && merged.Count > 0 && merged[^1] is { Event: H3.EventPayload } last && last.Type == e.Type)
            {
                merged[^1] = last with { Data = last.Data + e.Data };
            }
            else
            {
                merged.Add(e);
            }
        }

        return merged;
    }

    /// <summary>Frees the reader.</summary>
    public void Dispose()
    {
        if (memory != null)
        {
            NativeMemory.Free(memory);
            memory = null;
        }
    }
}

/// <summary>
/// HTTP/3's wire, written by the tests themselves (RFC 9000 16's integers, RFC 9114 7.1's frames), independent of the
/// library's writers: the frames a test feeds - well-formed or not, every integer at any of its four lengths - and the
/// writers' output is held to.
/// </summary>
internal static class H3Wire
{
    /// <summary>The variable-length integer of value in the given octets (RFC 9000 16: any length that holds it).</summary>
    /// <param name="value">The value, at most 2^62 - 1.</param>
    /// <param name="octets">1, 2, 4 or 8; 0 for the shortest.</param>
    /// <returns>The encoding.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The value does not fit the length, or the length is not one of
    /// the four.</exception>
    public static byte[] Varint(ulong value, int octets = 0)
    {
        if (octets == 0)
        {
            octets = value <= 63 ? 1 : value <= 16383 ? 2 : value <= 0x3FFFFFFF ? 4 : 8;
        }

        int bits = octets switch { 1 => 0, 2 => 1, 4 => 2, 8 => 3, _ => throw new ArgumentOutOfRangeException(nameof(octets)) };
        if (value > H3.VarintMax || (octets < 8 && value >> (octets * 8 - 2) != 0))
        {
            throw new ArgumentOutOfRangeException(nameof(value), $"{value} does not fit {octets} octets");
        }

        byte[] encoded = new byte[octets];
        for (int i = 0; i < octets; i++)
        {
            encoded[i] = (byte)(value >> ((octets - 1 - i) * 8));
        }

        encoded[0] |= (byte)(bits << 6);
        return encoded;
    }

    /// <summary>A frame whose Length is its payload's.</summary>
    /// <param name="type">The type.</param>
    /// <param name="payload">The payload.</param>
    /// <param name="typeOctets">The type's encoding length (0: shortest).</param>
    /// <param name="lengthOctets">The Length's (0: shortest).</param>
    /// <returns>The frame.</returns>
    public static byte[] Frame(ulong type, ReadOnlySpan<byte> payload, int typeOctets = 0, int lengthOctets = 0) =>
        [.. Varint(type, typeOctets), .. Varint((ulong)payload.Length, lengthOctets), .. payload];

    /// <summary>A frame header alone: what a frame cut short, or one whose Length disagrees with what follows, starts
    /// with.</summary>
    /// <param name="type">The type.</param>
    /// <param name="length">The Length to declare.</param>
    /// <returns>The header.</returns>
    public static byte[] Head(ulong type, ulong length) => [.. Varint(type), .. Varint(length)];

    /// <summary>A SETTINGS frame of the pairs, in order, each integer shortest.</summary>
    /// <param name="pairs">The identifiers and values.</param>
    /// <returns>The frame.</returns>
    public static byte[] Settings(params (ulong Id, ulong Value)[] pairs)
    {
        List<byte> payload = [];
        foreach ((ulong id, ulong value) in pairs)
        {
            payload.AddRange(Varint(id));
            payload.AddRange(Varint(value));
        }

        return Frame(H3.Settings, payload.ToArray());
    }

    /// <summary>A frame of one varint (CANCEL_PUSH, GOAWAY, MAX_PUSH_ID).</summary>
    /// <param name="type">The type.</param>
    /// <param name="value">The value.</param>
    /// <param name="octets">The value's encoding length (0: shortest).</param>
    /// <returns>The frame.</returns>
    public static byte[] Value(ulong type, ulong value, int octets = 0) => Frame(type, Varint(value, octets));

    /// <summary>A PUSH_PROMISE frame: the push ID, then the field section.</summary>
    /// <param name="pushId">The push ID.</param>
    /// <param name="section">The encoded field section.</param>
    /// <returns>The frame.</returns>
    public static byte[] Promise(ulong pushId, ReadOnlySpan<byte> section) => Frame(H3.PushPromise, [.. Varint(pushId), .. section]);

    /// <summary>The parts, one after another.</summary>
    /// <param name="parts">The parts.</param>
    /// <returns>Their octets.</returns>
    public static byte[] Join(params byte[][] parts) => [.. parts.SelectMany(p => p)];
}
