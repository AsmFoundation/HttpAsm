using System.Runtime.CompilerServices;

namespace HttpAsm.Tests;

/// <summary>
/// HTTP/3's frames and unidirectional stream headers (M4 step 7b: RFC 9114 6.2, 7, 9; src/HttpAsm.Core/h3/h3_frame.asm)
/// through the C ABI. Every stream is fed every way QUIC could cut it - whole, an octet at a time, at every single cut,
/// in seeded random pieces with empty calls among them - each piece in a buffer poisoned once its calls end, and every
/// way must give the same events, the same error and the same end (<see cref="FeedAllWays"/>). The frames are written by
/// the tests (<see cref="H3Wire"/>), so the writers are held to an encoding they did not produce.
/// </summary>
public sealed unsafe class H3FrameTests
{
    /// <summary>A control stream's opening from its first octet: the type, an empty SETTINGS.</summary>
    private static readonly byte[] ControlOpening = H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings());

    /// <summary>The events <see cref="ControlOpening"/> gives.</summary>
    private static readonly H3Seen[] ControlOpened =
        [H3Seen.Stream(H3.ControlStream), H3Seen.Frame(H3.Settings, 0), H3Seen.End(H3.Settings)];

    /// <summary>Feeds stream to fresh readers of the kind in every cut pattern and checks they all agree: the events,
    /// the error and what <c>httpasm_h3_reader_end</c> says after.</summary>
    /// <param name="kind">The reader's kind.</param>
    /// <param name="stream">The stream's octets.</param>
    /// <param name="seed">The random cuts' seed.</param>
    /// <returns>The outcome and the end's answer, alike for every cut.</returns>
    private static (H3Outcome Outcome, int End) FeedAllWays(uint kind, byte[] stream, int seed = 7)
    {
        (H3Outcome Outcome, int End)? first = null;
        foreach (int[] cut in Cuts(stream.Length, seed))
        {
            using H3Reader reader = new(kind);
            H3Outcome outcome = reader.Feed(stream, cut);
            int end = reader.End();
            if (first is null)
            {
                first = (outcome, end);
                continue;
            }

            Assert.True(first.Value.Outcome.Equals(outcome), $"cut [{string.Join(",", cut)}] gave {outcome}, whole gave {first.Value.Outcome}");
            Assert.Equal(first.Value.End, end);
        }

        return first!.Value;
    }

    /// <summary>The cut patterns for a stream of the length: whole first, then an octet at a time, every single cut
    /// (both pieces of each), and 24 seeded random patterns of 0- to 9-octet pieces (a 0 is a call given nothing).</summary>
    /// <param name="length">The stream's octets.</param>
    /// <param name="seed">The random patterns' seed.</param>
    /// <returns>The patterns: each a list of piece lengths adding up to length.</returns>
    private static IEnumerable<int[]> Cuts(int length, int seed)
    {
        yield return [length];
        yield return [.. Enumerable.Repeat(1, length)];
        for (int at = 1; at < length; at++)
        {
            yield return [at, length - at];
        }

        Random random = new(seed);
        for (int pattern = 0; pattern < 24; pattern++)
        {
            List<int> pieces = [];
            for (int left = length; left > 0;)
            {
                int piece = Math.Min(left, random.Next(0, 10));
                pieces.Add(piece);
                left -= piece;
            }

            pieces.Add(0);
            yield return [.. pieces];
        }
    }

    /// <summary>The outcome of no error and these events.</summary>
    /// <param name="events">The events.</param>
    /// <returns>The outcome.</returns>
    private static H3Outcome Events(params H3Seen[] events) => new(events, 0);

    /// <summary>The outcome of these events, then the error.</summary>
    /// <param name="error">The error's code.</param>
    /// <param name="events">The events before it.</param>
    /// <returns>The outcome.</returns>
    private static H3Outcome Failed(int error, params H3Seen[] events) => new(events, error);

    /// <summary>The .NET copies of the structures have the library's sizes, and the reader's opaque size is the one
    /// httpasm.h gives. (The table's end is QuicProtectTests.SealItemMatchesTheLibrary's to check since M4 step 10
    /// added id 96.)</summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(48u, Native.StructSize(93));
        Assert.Equal((uint)sizeof(H3Event), Native.StructSize(93));
        Assert.Equal(16u, Native.StructSize(94));
        Assert.Equal((uint)sizeof(H3Setting), Native.StructSize(94));
        Assert.Equal((uint)H3.ReaderSize, Native.StructSize(95));
    }

    /// <summary>httpasm_h3_reader_init takes a request stream and a unidirectional one, either side, and refuses every
    /// other kind without touching the reader.</summary>
    /// <param name="kind">The kind given.</param>
    /// <param name="taken">Whether it is one.</param>
    [Theory]
    [InlineData(H3.ReadRequest, true)]
    [InlineData(H3.ReadUni, true)]
    [InlineData(H3.ReadRequest | H3.FromServer, true)]
    [InlineData(H3.ReadUni | H3.FromServer, true)]
    [InlineData(2u, false)]
    [InlineData(3u, false)]
    [InlineData(2u | H3.FromServer, false)]
    [InlineData(0x200u, false)]
    [InlineData(0x80000000u, false)]
    [InlineData(0xFFFFFFFFu, false)]
    public void InitTakesTheTwoKindsAndRefusesTheRest(uint kind, bool taken)
    {
        Platform.RequireLinuxX64();
        byte[] memory = new byte[H3.ReaderSize];
        Array.Fill(memory, (byte)0x5A);
        fixed (byte* m = memory)
        {
            Assert.Equal(taken ? 0 : -1, Native.H3ReaderInit(m, kind));
        }

        if (!taken)
        {
            Assert.All(memory, b => Assert.Equal(0x5A, b));
        }
    }

    /// <summary>A request stream as a server reads it: HEADERS, DATA (one empty), trailers, and frames of types this
    /// side does not know - reserved ones and unassigned ones, before, between and after - skipped whole, meaning
    /// nothing.</summary>
    [Fact]
    [Requirement("RFC9114-7.2.8-1#2", "RFC9114-9-4#1", "RFC9114-7.1-5#1")]
    public void ReadsARequestStreamsFrames()
    {
        Platform.RequireLinuxX64();
        byte[] section = [0x00, 0x00, 0xD1, 0xD7];
        byte[] stream = H3Wire.Join(
            H3Wire.Frame(H3.Grease(0), [1, 2, 3]),
            H3Wire.Frame(H3.Headers, section),
            H3Wire.Frame(0x0a, []),
            H3Wire.Frame(H3.Data, "hello"u8),
            H3Wire.Frame(H3.Grease(1000), new byte[70], typeOctets: 8, lengthOctets: 4),
            H3Wire.Frame(H3.Data, []),
            H3Wire.Frame(H3.Data, " world"u8, lengthOctets: 8),
            H3Wire.Frame(0x0e, [9]),
            H3Wire.Frame(H3.Headers, [0x00, 0x00, 0x5F, 0x1D], typeOctets: 2),
            H3Wire.Frame(H3.VarintMax, [7]));
        (H3Outcome outcome, int end) = FeedAllWays(H3.ReadRequest, stream);
        Assert.Equal(Events(
            H3Seen.Frame(H3.Headers, 4), H3Seen.Payload(H3.Headers, section), H3Seen.End(H3.Headers),
            H3Seen.Frame(H3.Data, 5), H3Seen.Payload(H3.Data, "hello"u8), H3Seen.End(H3.Data),
            H3Seen.Frame(H3.Data, 0), H3Seen.End(H3.Data),
            H3Seen.Frame(H3.Data, 6), H3Seen.Payload(H3.Data, " world"u8), H3Seen.End(H3.Data),
            H3Seen.Frame(H3.Headers, 4), H3Seen.Payload(H3.Headers, [0x00, 0x00, 0x5F, 0x1D]), H3Seen.End(H3.Headers)), outcome);
        Assert.Equal(0, end);
    }

    /// <summary>Where each frame type may come on a request stream, by who sends it: DATA and HEADERS from either side,
    /// PUSH_PROMISE only from a server; the control frames never; HTTP/2's reserved types never; the rest skipped.</summary>
    /// <param name="type">The frame's type.</param>
    /// <param name="fromServer">Whether the peer is the server.</param>
    /// <param name="error">The connection error it must be, or 0 when it is taken.</param>
    [Theory]
    [InlineData(H3.Data, false, 0)]
    [InlineData(H3.Headers, false, 0)]
    [InlineData(0x02ul, false, H3.FrameUnexpected)]
    [InlineData(H3.CancelPush, false, H3.FrameUnexpected)]
    [InlineData(H3.Settings, false, H3.FrameUnexpected)]
    [InlineData(H3.PushPromise, false, H3.FrameUnexpected)]
    [InlineData(0x06ul, false, H3.FrameUnexpected)]
    [InlineData(H3.Goaway, false, H3.FrameUnexpected)]
    [InlineData(0x08ul, false, H3.FrameUnexpected)]
    [InlineData(0x09ul, false, H3.FrameUnexpected)]
    [InlineData(0x0aul, false, 0)]
    [InlineData(0x0bul, false, 0)]
    [InlineData(0x0cul, false, 0)]
    [InlineData(H3.MaxPushId, false, H3.FrameUnexpected)]
    [InlineData(0x0eul, false, 0)]
    [InlineData(0x0ful, false, 0)]
    [InlineData(0x10ul, false, 0)]
    [InlineData(0x21ul, false, 0)]
    [InlineData(H3.Data, true, 0)]
    [InlineData(H3.Headers, true, 0)]
    [InlineData(0x02ul, true, H3.FrameUnexpected)]
    [InlineData(H3.CancelPush, true, H3.FrameUnexpected)]
    [InlineData(H3.Settings, true, H3.FrameUnexpected)]
    [InlineData(H3.PushPromise, true, 0)]
    [InlineData(0x06ul, true, H3.FrameUnexpected)]
    [InlineData(H3.Goaway, true, H3.FrameUnexpected)]
    [InlineData(0x08ul, true, H3.FrameUnexpected)]
    [InlineData(0x09ul, true, H3.FrameUnexpected)]
    [InlineData(0x0aul, true, 0)]
    [InlineData(0x0bul, true, 0)]
    [InlineData(0x0cul, true, 0)]
    [InlineData(H3.MaxPushId, true, H3.FrameUnexpected)]
    [InlineData(0x0eul, true, 0)]
    [InlineData(0x0ful, true, 0)]
    [InlineData(0x40ul, true, 0)]
    [Requirement("RFC9114-7.2.3-5", "RFC9114-7.2.4-3#2", "RFC9114-7.2.5-9#2", "RFC9114-7.2.6-5", "RFC9114-7.2.7-2",
        "RFC9114-7.2.8-3#2", "RFC9114-9-4#1")]
    public void PlacesEachFrameOnARequestStream(ulong type, bool fromServer, int error) =>
        Place(H3.ReadRequest | (fromServer ? H3.FromServer : 0), [], [], type, error);

    /// <summary>Where each frame type may come on the control stream (after its SETTINGS), by who sends it:
    /// CANCEL_PUSH and GOAWAY from either side, MAX_PUSH_ID only from a client; DATA, HEADERS, PUSH_PROMISE and a second
    /// SETTINGS never; HTTP/2's reserved types never; the rest skipped. (M4 step 12a) DATA there belongs to no request or
    /// response (RFC 9114 7.2.1-2#1): H3_FRAME_UNEXPECTED.</summary>
    /// <param name="type">The frame's type.</param>
    /// <param name="fromServer">Whether the peer is the server.</param>
    /// <param name="error">The connection error it must be, or 0 when it is taken.</param>
    [Theory]
    [InlineData(H3.Data, false, H3.FrameUnexpected)]
    [InlineData(H3.Headers, false, H3.FrameUnexpected)]
    [InlineData(0x02ul, false, H3.FrameUnexpected)]
    [InlineData(H3.CancelPush, false, 0)]
    [InlineData(H3.Settings, false, H3.FrameUnexpected)]
    [InlineData(H3.PushPromise, false, H3.FrameUnexpected)]
    [InlineData(0x06ul, false, H3.FrameUnexpected)]
    [InlineData(H3.Goaway, false, 0)]
    [InlineData(0x08ul, false, H3.FrameUnexpected)]
    [InlineData(0x09ul, false, H3.FrameUnexpected)]
    [InlineData(0x0aul, false, 0)]
    [InlineData(H3.MaxPushId, false, 0)]
    [InlineData(0x0eul, false, 0)]
    [InlineData(0x21ul, false, 0)]
    [InlineData(H3.Data, true, H3.FrameUnexpected)]
    [InlineData(H3.Headers, true, H3.FrameUnexpected)]
    [InlineData(0x02ul, true, H3.FrameUnexpected)]
    [InlineData(H3.CancelPush, true, 0)]
    [InlineData(H3.Settings, true, H3.FrameUnexpected)]
    [InlineData(H3.PushPromise, true, H3.FrameUnexpected)]
    [InlineData(0x06ul, true, H3.FrameUnexpected)]
    [InlineData(H3.Goaway, true, 0)]
    [InlineData(0x08ul, true, H3.FrameUnexpected)]
    [InlineData(0x09ul, true, H3.FrameUnexpected)]
    [InlineData(0x0bul, true, 0)]
    [InlineData(H3.MaxPushId, true, H3.FrameUnexpected)]
    [InlineData(0x0ful, true, 0)]
    [InlineData(0x3ffful, true, 0)]
    [Requirement("RFC9114-7.2.1-2#2", "RFC9114-7.2.2-3", "RFC9114-7.2.4-2#3", "RFC9114-7.2.5-8",
        "RFC9114-7.2.5-9#2", "RFC9114-7.2.7-3#2", "RFC9114-7.2.8-3#2", "RFC9114-9-4#1", "RFC9114-7.2.1-2#1")]
    public void PlacesEachFrameOnTheControlStream(ulong type, bool fromServer, int error) =>
        Place(H3.ReadUni | (fromServer ? H3.FromServer : 0), ControlOpening, ControlOpened, type, error);

    /// <summary>Where each frame type may come on a push stream (a server's, after its push ID): DATA and HEADERS; the
    /// control frames and PUSH_PROMISE never; HTTP/2's reserved types never; the rest skipped. (M4 step 12a) A pushed
    /// response's PUSH_PROMISE is RFC 9114 4.1-8#2's H3_FRAME_UNEXPECTED.</summary>
    /// <param name="type">The frame's type.</param>
    /// <param name="error">The connection error it must be, or 0 when it is taken.</param>
    [Theory]
    [InlineData(H3.Data, 0)]
    [InlineData(H3.Headers, 0)]
    [InlineData(0x02ul, H3.FrameUnexpected)]
    [InlineData(H3.CancelPush, H3.FrameUnexpected)]
    [InlineData(H3.Settings, H3.FrameUnexpected)]
    [InlineData(H3.PushPromise, H3.FrameUnexpected)]
    [InlineData(0x06ul, H3.FrameUnexpected)]
    [InlineData(H3.Goaway, H3.FrameUnexpected)]
    [InlineData(0x08ul, H3.FrameUnexpected)]
    [InlineData(0x09ul, H3.FrameUnexpected)]
    [InlineData(0x0cul, 0)]
    [InlineData(H3.MaxPushId, H3.FrameUnexpected)]
    [InlineData(0x0eul, 0)]
    [InlineData(0x52ul, 0)]
    [Requirement("RFC9114-7.2.3-5", "RFC9114-7.2.4-3#2", "RFC9114-7.2.6-5", "RFC9114-7.2.7-2", "RFC9114-7.2.8-3#2",
        "RFC9114-4.1-8#2")]
    public void PlacesEachFrameOnAPushStream(ulong type, int error) =>
        Place(H3.ReadUni | H3.FromServer, H3Wire.Join(H3Wire.Varint(H3.PushStream), H3Wire.Varint(9)),
            [H3Seen.Stream(H3.PushStream, 9)], type, error);

    /// <summary>Feeds the opening then one frame of the type, with a payload its type takes, and checks it is taken
    /// with its events or refused with the error - refused from its header alone, before any of its payload.</summary>
    /// <param name="kind">The reader's kind.</param>
    /// <param name="opening">The stream's octets before the frame.</param>
    /// <param name="opened">Their events.</param>
    /// <param name="type">The frame's type.</param>
    /// <param name="error">The error, or 0.</param>
    private static void Place(uint kind, byte[] opening, H3Seen[] opened, ulong type, int error)
    {
        Platform.RequireLinuxX64();
        (byte[] payload, H3Seen[] events) = type switch
        {
            H3.Data or H3.Headers => ("xy"u8.ToArray(), new[] { H3Seen.Frame(type, 2), H3Seen.Payload(type, "xy"u8), H3Seen.End(type) }),
            H3.CancelPush or H3.Goaway or H3.MaxPushId => (H3Wire.Varint(8), new[] { H3Seen.Frame(type, 8) }),
            H3.PushPromise => (H3Wire.Join(H3Wire.Varint(1), "zz"u8.ToArray()),
                new[] { H3Seen.Frame(type, 2, 1), H3Seen.Payload(type, "zz"u8), H3Seen.End(type) }),
            H3.Settings => (Array.Empty<byte>(), new[] { H3Seen.Frame(type, 0), H3Seen.End(type) }),
            _ => ("q"u8.ToArray(), Array.Empty<H3Seen>()),
        };
        (H3Outcome outcome, _) = FeedAllWays(kind, H3Wire.Join(opening, H3Wire.Frame(type, payload)));
        Assert.Equal(new H3Outcome([.. opened, .. (error == 0 ? events : [])], error), outcome);
        if (error != 0)
        {
            (H3Outcome headOnly, int end) = FeedAllWays(kind, H3Wire.Join(opening, H3Wire.Head(type, (ulong)payload.Length)));
            Assert.Equal(Failed(error, opened), headOnly);
            Assert.Equal(-error, end);
        }
    }

    /// <summary>The control stream's first frame must be SETTINGS: any other first - DATA, a control frame, HTTP/2's,
    /// one of a type this side does not know or a reserved one - is H3_MISSING_SETTINGS; after it, a second SETTINGS is
    /// H3_FRAME_UNEXPECTED.</summary>
    /// <param name="type">The first frame's type.</param>
    [Theory]
    [InlineData(H3.Data)]
    [InlineData(H3.Headers)]
    [InlineData(0x02ul)]
    [InlineData(H3.CancelPush)]
    [InlineData(H3.PushPromise)]
    [InlineData(H3.Goaway)]
    [InlineData(0x08ul)]
    [InlineData(0x0aul)]
    [InlineData(H3.MaxPushId)]
    [InlineData(0x0ful)]
    [InlineData(0x21ul)]
    [InlineData(0x3ffffffffffffffful)]
    [Requirement("RFC9114-6.2.1-2#2", "RFC9114-9-4#3", "RFC9114-7.2.4-2#3")]
    public void TheControlStreamStartsWithSettings(ulong type)
    {
        Platform.RequireLinuxX64();
        foreach (uint side in new[] { 0u, H3.FromServer })
        {
            (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni | side,
                H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Frame(type, H3Wire.Varint(4)), H3Wire.Settings()));
            Assert.Equal(Failed(H3.MissingSettings, H3Seen.Stream(H3.ControlStream)), outcome);
            Assert.Equal(-H3.MissingSettings, end);
        }

        (H3Outcome second, _) = FeedAllWays(H3.ReadUni, H3Wire.Join(ControlOpening, H3Wire.Settings((H3.MaxFieldSectionSize, 4))));
        Assert.Equal(Failed(H3.FrameUnexpected, ControlOpened), second);
    }

    /// <summary>A SETTINGS frame reports the three settings this side knows, in order, at any encoding of their
    /// integers, and ignores every identifier it does not know - reserved ones (0x1f * N + 0x21), extensions', a
    /// repeated unknown one - without an event.</summary>
    [Fact]
    [Requirement("RFC9114-7.2.4-9", "RFC9114-7.2.4.1-3#2", "RFC9114-9-4#1")]
    public void ReportsTheSettingsItKnowsAndIgnoresTheRest()
    {
        Platform.RequireLinuxX64();
        byte[] payload = H3Wire.Join(
            H3Wire.Varint(0x08), H3Wire.Varint(1),
            H3Wire.Varint(H3.QpackMaxTableCapacity, 8), H3Wire.Varint(4096, 4),
            H3Wire.Varint(H3.Grease(0)), H3Wire.Varint(77),
            H3Wire.Varint(H3.MaxFieldSectionSize, 2), H3Wire.Varint(H3.VarintMax),
            H3Wire.Varint(H3.Grease(0x1000000), 8), H3Wire.Varint(0),
            H3Wire.Varint(0x33), H3Wire.Varint(1),
            H3Wire.Varint(0x33), H3Wire.Varint(2),
            H3Wire.Varint(H3.QpackBlockedStreams), H3Wire.Varint(0, 8),
            H3Wire.Varint(H3.VarintMax), H3Wire.Varint(H3.VarintMax));
        foreach (uint side in new[] { 0u, H3.FromServer })
        {
            (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni | side,
                H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Frame(H3.Settings, payload, lengthOctets: 2)));
            Assert.Equal(Events(H3Seen.Stream(H3.ControlStream), H3Seen.Frame(H3.Settings, (ulong)payload.Length),
                H3Seen.Setting(H3.QpackMaxTableCapacity, 4096), H3Seen.Setting(H3.MaxFieldSectionSize, H3.VarintMax),
                H3Seen.Setting(H3.QpackBlockedStreams, 0), H3Seen.End(H3.Settings)), outcome);
            Assert.Equal(-H3.ClosedCriticalStream, end);
        }
    }

    /// <summary>HTTP/2's settings (0x00, 0x02-0x05) are H3_SETTINGS_ERROR wherever they come in the frame.</summary>
    /// <param name="id">The identifier.</param>
    [Theory]
    [InlineData(0x00ul)]
    [InlineData(0x02ul)]
    [InlineData(0x03ul)]
    [InlineData(0x04ul)]
    [InlineData(0x05ul)]
    [Requirement("RFC9114-7.2.4.1-5#2")]
    public void RefusesHttp2Settings(ulong id)
    {
        Platform.RequireLinuxX64();
        (H3Outcome first, int end) = FeedAllWays(H3.ReadUni, H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings((id, 0))));
        Assert.Equal(Failed(H3.SettingsError, H3Seen.Stream(H3.ControlStream), H3Seen.Frame(H3.Settings, 2)), first);
        Assert.Equal(-H3.SettingsError, end);
        (H3Outcome later, _) = FeedAllWays(H3.ReadUni | H3.FromServer, H3Wire.Join(H3Wire.Varint(H3.ControlStream),
            H3Wire.Settings((H3.QpackMaxTableCapacity, 100), (0x21, 1), (id, 1), (H3.QpackBlockedStreams, 2))));
        Assert.Equal(Failed(H3.SettingsError, H3Seen.Stream(H3.ControlStream), H3Seen.Frame(H3.Settings, 9),
            H3Seen.Setting(H3.QpackMaxTableCapacity, 100)), later);
    }

    /// <summary>A setting this side knows, given twice in the frame, is H3_SETTINGS_ERROR - the MAY taken: a peer that
    /// says two things means neither - whatever comes between and whatever the values.</summary>
    /// <param name="id">The identifier.</param>
    [Theory]
    [InlineData(H3.QpackMaxTableCapacity)]
    [InlineData(H3.MaxFieldSectionSize)]
    [InlineData(H3.QpackBlockedStreams)]
    [Requirement("RFC9114-7.2.4-6#2")]
    public void RefusesAKnownSettingTwice(ulong id)
    {
        Platform.RequireLinuxX64();
        (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni, H3Wire.Join(H3Wire.Varint(H3.ControlStream),
            H3Wire.Settings((id, 5), (0x21, 0), (id, 5))));
        Assert.Equal(Failed(H3.SettingsError, H3Seen.Stream(H3.ControlStream), H3Seen.Frame(H3.Settings, 6), H3Seen.Setting(id, 5)),
            outcome);
        Assert.Equal(-H3.SettingsError, end);
    }

    /// <summary>A SETTINGS payload that ends inside a pair - after an identifier, inside one, inside a value - is
    /// H3_FRAME_ERROR, decided when the payload's last octet comes, whatever follows the frame.</summary>
    /// <param name="hex">The payload, in hex.</param>
    /// <param name="settings">The SETTING events before the cut.</param>
    [Theory]
    [InlineData("06", 0)]
    [InlineData("4006", 0)]
    [InlineData("40", 0)]
    [InlineData("0640", 0)]
    [InlineData("06C000000000", 0)]
    [InlineData("01000680", 1)]
    [InlineData("0100210207", 1)]
    [Requirement("RFC9114-7.1-5#2", "RFC9114-10.8-1")]
    public void RefusesASettingsPayloadThatEndsInsideAPair(string hex, int settings)
    {
        Platform.RequireLinuxX64();
        byte[] payload = Convert.FromHexString(hex);
        (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni, H3Wire.Join(H3Wire.Varint(H3.ControlStream),
            H3Wire.Frame(H3.Settings, payload), H3Wire.Frame(H3.Grease(3), [1, 2, 3, 4, 5, 6, 7, 8])));
        H3Seen[] before = [H3Seen.Stream(H3.ControlStream), H3Seen.Frame(H3.Settings, (ulong)payload.Length)];
        Assert.Equal(Failed(H3.FrameError, [.. before, .. settings == 1 ? [H3Seen.Setting(H3.QpackMaxTableCapacity, 0)] : Array.Empty<H3Seen>()]),
            outcome);
        Assert.Equal(-H3.FrameError, end);
    }

    /// <summary>CANCEL_PUSH, GOAWAY and MAX_PUSH_ID carry one varint, at any of its lengths, and are reported whole with
    /// it, as soon as its last octet comes.</summary>
    /// <param name="value">The value.</param>
    /// <param name="octets">Its encoding's length.</param>
    [Theory]
    [InlineData(0ul, 1)]
    [InlineData(0ul, 8)]
    [InlineData(60ul, 1)]
    [InlineData(60ul, 2)]
    [InlineData(64ul, 2)]
    [InlineData(16380ul, 2)]
    [InlineData(16384ul, 4)]
    [InlineData(16384ul, 8)]
    [InlineData(0x3FFFFFFCul, 4)]
    [InlineData(0x40000000ul, 8)]
    [InlineData(0x3FFFFFFFFFFFFFFCul, 8)]
    [Requirement("RFC9114-7.1-5#1", "RFC9114-7.1-5#3", "RFC9114-10.8-1")]
    public void ReadsAOneValueFrameAtEveryLength(ulong value, int octets)
    {
        Platform.RequireLinuxX64();
        foreach ((ulong type, uint side) in new[] { (H3.CancelPush, 0u), (H3.CancelPush, H3.FromServer), (H3.Goaway, 0u),
            (H3.Goaway, H3.FromServer), (H3.MaxPushId, 0u) })
        {
            (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni | side, H3Wire.Join(ControlOpening, H3Wire.Value(type, value, octets)));
            Assert.Equal(Events([.. ControlOpened, H3Seen.Frame(type, value)]), outcome);
            Assert.Equal(-H3.ClosedCriticalStream, end);
        }
    }

    /// <summary>A one-value frame whose payload is not exactly its varint - empty, ending inside it, or holding octets
    /// after it - is H3_FRAME_ERROR, decided as soon as the mismatch shows: a Length past 8, a varint's most, fails at the
    /// frame's header with none of its payload awaited (M4 step 12b: h3spec's GOAWAY claims 2^30 octets and sends none -
    /// the cases with no octets after the header fail only that way); a Length past the varint's own fails once the
    /// varint is read, not after the rest of the payload.</summary>
    /// <param name="length">The Length declared.</param>
    /// <param name="hex">The payload's octets that follow, in hex.</param>
    [Theory]
    [InlineData(0ul, "")]
    [InlineData(0ul, "05")]
    [InlineData(1ul, "40")]
    [InlineData(1ul, "4005")]
    [InlineData(3ul, "80000005")]
    [InlineData(7ul, "C000000000000005")]
    [InlineData(2ul, "0500")]
    [InlineData(3ul, "400500")]
    [InlineData(9ul, "C00000000000000500")]
    [InlineData(0x3FFFFFFFFFFFFFFFul, "05")]
    [InlineData(16384ul, "4005")]
    [InlineData(9ul, "")]
    [InlineData(0x40000000ul, "")]
    [InlineData(0x3FFFFFFFFFFFFFFFul, "")]
    [Requirement("RFC9114-7.1-5#2", "RFC9114-10.8-1")]
    public void RefusesAOneValueFrameThatIsNotExactlyItsValue(ulong length, string hex)
    {
        Platform.RequireLinuxX64();
        foreach (ulong type in new[] { H3.CancelPush, H3.Goaway, H3.MaxPushId })
        {
            (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni,
                H3Wire.Join(ControlOpening, H3Wire.Head(type, length), Convert.FromHexString(hex)));
            Assert.Equal(Failed(H3.FrameError, ControlOpened), outcome);
            Assert.Equal(-H3.FrameError, end);
        }
    }

    /// <summary>A server's GOAWAY names a client-initiated bidirectional stream (an ID divisible by 4): any other ID is
    /// H3_ID_ERROR at the client. A client's names a push ID, any value.</summary>
    /// <param name="id">The ID.</param>
    [Theory]
    [InlineData(0ul)]
    [InlineData(1ul)]
    [InlineData(2ul)]
    [InlineData(3ul)]
    [InlineData(4ul)]
    [InlineData(5ul)]
    [InlineData(6ul)]
    [InlineData(7ul)]
    [InlineData(400ul)]
    [InlineData(401ul)]
    [InlineData(0x3FFFFFFFFFFFFFFCul)]
    [InlineData(0x3FFFFFFFFFFFFFFFul)]
    [Requirement("RFC9114-7.2.6-3")]
    public void HoldsAServersGoawayToAClientsBidirectionalStream(ulong id)
    {
        Platform.RequireLinuxX64();
        (H3Outcome fromServer, int end) = FeedAllWays(H3.ReadUni | H3.FromServer, H3Wire.Join(ControlOpening, H3Wire.Value(H3.Goaway, id)));
        Assert.Equal(id % 4 == 0 ? Events([.. ControlOpened, H3Seen.Frame(H3.Goaway, id)]) : Failed(H3.IdError, ControlOpened), fromServer);
        Assert.Equal(id % 4 == 0 ? -H3.ClosedCriticalStream : -H3.IdError, end);
        (H3Outcome fromClient, _) = FeedAllWays(H3.ReadUni, H3Wire.Join(ControlOpening, H3Wire.Value(H3.Goaway, id)));
        Assert.Equal(Events([.. ControlOpened, H3Seen.Frame(H3.Goaway, id)]), fromClient);
    }

    /// <summary>A server's PUSH_PROMISE on a request stream: FRAME with the push ID (any length of its varint) and the
    /// field section's length, the section in place, END; an empty section passes the reader (QPACK refuses it).</summary>
    /// <param name="pushId">The push ID.</param>
    /// <param name="octets">Its encoding's length.</param>
    /// <param name="sectionLength">The section's octets.</param>
    [Theory]
    [InlineData(0ul, 1, 3)]
    [InlineData(5ul, 8, 3)]
    [InlineData(63ul, 1, 0)]
    [InlineData(16383ul, 2, 200)]
    [InlineData(0x3FFFFFFFFFFFFFFFul, 8, 1)]
    [Requirement("RFC9114-7.1-5#1", "RFC9114-7.1-5#3")]
    public void ReadsAPushPromiseOnAClientsRequestStream(ulong pushId, int octets, int sectionLength)
    {
        Platform.RequireLinuxX64();
        byte[] section = [.. Enumerable.Range(0, sectionLength).Select(i => (byte)(i * 7))];
        byte[] stream = H3Wire.Join(H3Wire.Frame(H3.PushPromise, H3Wire.Join(H3Wire.Varint(pushId, octets), section)),
            H3Wire.Frame(H3.Headers, [1]));
        (H3Outcome outcome, int end) = FeedAllWays(H3.ReadRequest | H3.FromServer, stream);
        List<H3Seen> events = [H3Seen.Frame(H3.PushPromise, (ulong)sectionLength, pushId)];
        if (sectionLength > 0)
        {
            events.Add(H3Seen.Payload(H3.PushPromise, section));
        }

        events.AddRange([H3Seen.End(H3.PushPromise), H3Seen.Frame(H3.Headers, 1), H3Seen.Payload(H3.Headers, [1]), H3Seen.End(H3.Headers)]);
        Assert.Equal(Events([.. events]), outcome);
        Assert.Equal(0, end);
    }

    /// <summary>A PUSH_PROMISE whose payload ends inside its push ID is H3_FRAME_ERROR, once its payload ends.</summary>
    /// <param name="length">The Length declared.</param>
    /// <param name="hex">The octets after the header, in hex.</param>
    [Theory]
    [InlineData(0ul, "")]
    [InlineData(0ul, "0011")]
    [InlineData(1ul, "4001")]
    [InlineData(3ul, "80000001AA")]
    [InlineData(5ul, "C000000000000001")]
    [Requirement("RFC9114-7.1-5#2")]
    public void RefusesAPushPromiseThatEndsInsideItsPushId(ulong length, string hex)
    {
        Platform.RequireLinuxX64();
        (H3Outcome outcome, int end) = FeedAllWays(H3.ReadRequest | H3.FromServer,
            H3Wire.Join(H3Wire.Head(H3.PushPromise, length), Convert.FromHexString(hex)));
        Assert.Equal(Failed(H3.FrameError), outcome);
        Assert.Equal(-H3.FrameError, end);
    }

    /// <summary>A unidirectional stream's type comes first, at any of its encoding's lengths, and is reported before
    /// anything after it is read: the control stream's frames follow, a push stream's push ID (reported with the type)
    /// then frames, QPACK's streams' octets as they are, and a stream of any other type - reserved ones, extensions',
    /// the largest - is dropped octet by octet without an error.</summary>
    /// <param name="type">The stream's type.</param>
    /// <param name="octets">Its encoding's length.</param>
    [Theory]
    [InlineData(H3.ControlStream, 1)]
    [InlineData(H3.ControlStream, 8)]
    [InlineData(H3.PushStream, 1)]
    [InlineData(H3.PushStream, 4)]
    [InlineData(H3.EncoderStream, 1)]
    [InlineData(H3.EncoderStream, 2)]
    [InlineData(H3.DecoderStream, 1)]
    [InlineData(H3.DecoderStream, 8)]
    [InlineData(0x04ul, 1)]
    [InlineData(0x21ul, 1)]
    [InlineData(0x40ul, 2)]
    [InlineData(0x54ul, 8)]
    [InlineData(0x3FFFFFFFFFFFFFFFul, 8)]
    [Requirement("RFC9114-6.2-7#1", "RFC9114-6.2-7#3", "RFC9114-6.2-8", "RFC9114-6.2.3-1#2", "RFC9114-9-4#2")]
    public void ReadsAUnidirectionalStreamsType(ulong type, int octets)
    {
        Platform.RequireLinuxX64();
        byte[] rest = type switch
        {
            H3.ControlStream => H3Wire.Join(H3Wire.Settings((H3.QpackBlockedStreams, 3)), H3Wire.Value(H3.Goaway, 8)),
            H3.PushStream => H3Wire.Join(H3Wire.Varint(0x1234, 4), H3Wire.Frame(H3.Headers, [0, 0])),
            _ => H3Wire.Join(H3Wire.Settings(), [0x3F, 0xE1, 0x1F, 0x00, 0x00, 0x00]),
        };
        H3Seen[] events = type switch
        {
            H3.ControlStream => [H3Seen.Stream(type), H3Seen.Frame(H3.Settings, 2), H3Seen.Setting(H3.QpackBlockedStreams, 3),
                H3Seen.End(H3.Settings), H3Seen.Frame(H3.Goaway, 8)],
            H3.PushStream => [H3Seen.Stream(type, 0x1234), H3Seen.Frame(H3.Headers, 2), H3Seen.Payload(H3.Headers, [0, 0]),
                H3Seen.End(H3.Headers)],
            H3.EncoderStream or H3.DecoderStream => [H3Seen.Stream(type), H3Seen.Payload(type, rest)],
            _ => [H3Seen.Stream(type)],
        };
        (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni | H3.FromServer, H3Wire.Join(H3Wire.Varint(type, octets), rest));
        Assert.Equal(Events(events), outcome);
        Assert.Equal(type is H3.ControlStream or H3.EncoderStream or H3.DecoderStream ? -H3.ClosedCriticalStream : 0, end);
    }

    /// <summary>Only a server pushes: a push stream from a client is H3_STREAM_CREATION_ERROR as soon as its type is
    /// read, before any push ID; the other types a client's stream may carry are read as from a server.</summary>
    [Fact]
    [Requirement("RFC9114-6.2.2-3")]
    public void RefusesAPushStreamFromAClient()
    {
        Platform.RequireLinuxX64();
        (H3Outcome outcome, int end) = FeedAllWays(H3.ReadUni, H3Wire.Join(H3Wire.Varint(H3.PushStream, 2), H3Wire.Varint(3)));
        Assert.Equal(Failed(H3.StreamCreationError), outcome);
        Assert.Equal(-H3.StreamCreationError, end);
        (H3Outcome typeOnly, _) = FeedAllWays(H3.ReadUni, H3Wire.Varint(H3.PushStream));
        Assert.Equal(Failed(H3.StreamCreationError), typeOnly);
    }

    /// <summary>A stream's clean end: no error between frames; H3_FRAME_ERROR inside a frame - its header, its payload,
    /// a skipped frame's, a value not whole; H3_CLOSED_CRITICAL_STREAM for the control stream and QPACK's streams
    /// whatever they were in; no error for a unidirectional stream that ends before its header is whole, or one of a
    /// type dropped.</summary>
    /// <param name="kind">The reader's kind.</param>
    /// <param name="hex">The stream's octets before its end, in hex.</param>
    /// <param name="error">The error the end is, or 0.</param>
    [Theory]
    [InlineData(H3.ReadRequest, "", 0)]
    [InlineData(H3.ReadRequest, "000161", 0)]
    [InlineData(H3.ReadRequest, "00", H3.FrameError)]
    [InlineData(H3.ReadRequest, "4000", H3.FrameError)]
    [InlineData(H3.ReadRequest, "0040", H3.FrameError)]
    [InlineData(H3.ReadRequest, "000261", H3.FrameError)]
    [InlineData(H3.ReadRequest, "0002", H3.FrameError)]
    [InlineData(H3.ReadRequest, "210300", H3.FrameError)]
    [InlineData(H3.ReadRequest, "2103000000", 0)]
    [InlineData(H3.ReadRequest | H3.FromServer, "050240", H3.FrameError)]
    [InlineData(H3.ReadRequest | H3.FromServer, "050201", H3.FrameError)]
    [InlineData(H3.ReadRequest | H3.FromServer, "05020101", 0)]
    [InlineData(H3.ReadUni, "", 0)]
    [InlineData(H3.ReadUni, "40", 0)]
    [InlineData(H3.ReadUni | H3.FromServer, "01", 0)]
    [InlineData(H3.ReadUni | H3.FromServer, "0180", 0)]
    [InlineData(H3.ReadUni | H3.FromServer, "0103", 0)]
    [InlineData(H3.ReadUni | H3.FromServer, "010300", H3.FrameError)]
    [InlineData(H3.ReadUni | H3.FromServer, "010300026162", 0)]
    [InlineData(H3.ReadUni, "21", 0)]
    [InlineData(H3.ReadUni, "21000000", 0)]
    [InlineData(H3.ReadUni, "00", H3.ClosedCriticalStream)]
    [InlineData(H3.ReadUni, "0004", H3.ClosedCriticalStream)]
    [InlineData(H3.ReadUni, "0004020106", H3.ClosedCriticalStream)]
    [InlineData(H3.ReadUni, "000400", H3.ClosedCriticalStream)]
    [InlineData(H3.ReadUni, "00040007", H3.ClosedCriticalStream)]
    [InlineData(H3.ReadUni, "02", H3.ClosedCriticalStream)]
    [InlineData(H3.ReadUni, "023fe11f", H3.ClosedCriticalStream)]
    [InlineData(H3.ReadUni | H3.FromServer, "03", H3.ClosedCriticalStream)]
    [Requirement("RFC9114-7.1-6", "RFC9114-6.2.1-2#6", "RFC9114-6.2-10", "RFC9204-4.2-4#3")]
    public void JudgesTheStreamsEnd(uint kind, string hex, int error)
    {
        Platform.RequireLinuxX64();
        (H3Outcome outcome, int end) = FeedAllWays(kind, Convert.FromHexString(hex));
        Assert.Equal(0, outcome.Error);
        Assert.Equal(-error, end);
    }

    /// <summary>A frame whose payload was all handed over ends cleanly even before its END is collected - the stream's
    /// FIN may come with the payload's last octets - and so does an empty one whose FRAME alone was.</summary>
    [Fact]
    [Requirement("RFC9114-7.1-6")]
    public void EndsCleanlyAtAPayloadsEndBeforeItsEndEvent()
    {
        Platform.RequireLinuxX64();
        using H3Reader reader = new(H3.ReadRequest);
        byte[] frame = H3Wire.Frame(H3.Data, "abc"u8);
        fixed (byte* f = frame)
        {
            H3Event ev;
            Assert.Equal(2, Native.H3Read(reader.Memory, f, (nuint)frame.Length, &ev));
            Assert.Equal(H3.EventFrame, ev.Event);
            Assert.Equal(-H3.FrameError, reader.End());
            Assert.Equal(3, Native.H3Read(reader.Memory, f + 2, 3, &ev));
            Assert.Equal(H3.EventPayload, ev.Event);
            Assert.Equal(0, reader.End());
            Assert.Equal(0, Native.H3Read(reader.Memory, f + 5, 0, &ev));
            Assert.Equal(H3.EventEnd, ev.Event);
            Assert.Equal(0, reader.End());
        }

        using H3Reader empty = new(H3.ReadRequest);
        byte[] head = H3Wire.Frame(H3.Headers, []);
        fixed (byte* h = head)
        {
            H3Event ev;
            Assert.Equal(2, Native.H3Read(empty.Memory, h, 2, &ev));
            Assert.Equal(H3.EventFrame, ev.Event);
            Assert.Equal(0, empty.End());
        }
    }

    /// <summary>After a connection error the reader takes nothing more: every call reports the error again, with or
    /// without octets, and so does the stream's end.</summary>
    /// <param name="kind">The reader's kind.</param>
    /// <param name="hex">The stream that fails, in hex.</param>
    /// <param name="error">Its error.</param>
    [Theory]
    [InlineData(H3.ReadRequest, "0400", H3.FrameUnexpected)]
    [InlineData(H3.ReadUni, "000000", H3.MissingSettings)]
    [InlineData(H3.ReadUni, "0004020002", H3.SettingsError)]
    [InlineData(H3.ReadUni, "00040007020500", H3.FrameError)]
    [InlineData(H3.ReadUni | H3.FromServer, "000400070105", H3.IdError)]
    [InlineData(H3.ReadUni, "01", H3.StreamCreationError)]
    public void KeepsReportingItsError(uint kind, string hex, int error)
    {
        Platform.RequireLinuxX64();
        using H3Reader reader = new(kind);
        Assert.Equal(error, reader.Feed(Convert.FromHexString(hex)).Error);
        byte[] more = H3Wire.Frame(H3.Data, "abc"u8);
        fixed (byte* m = more)
        {
            for (int length = 0; length <= more.Length; length += more.Length)
            {
                H3Event ev;
                Assert.Equal(-error, Native.H3Read(reader.Memory, m, (nuint)length, &ev));
                Assert.Equal(H3.EventNone, ev.Event);
            }
        }

        Assert.Equal(-error, reader.End());
    }

    /// <summary>Streams of random frames - every type a stream may carry, unknown and reserved ones, integers at random
    /// lengths, payloads of 0 to 300 octets - read the same events however they are cut, and exactly the events their
    /// frames were written to give: 40 streams of each kind and side, seeded.</summary>
    [Fact]
    [Requirement("RFC9114-7.1-5#1", "RFC9114-9-4#1")]
    public void ReadsRandomStreamsTheSameHoweverTheyAreCut()
    {
        Platform.RequireLinuxX64();
        Random random = new(20261208);
        foreach ((uint kind, int stream) in new[] { (H3.ReadRequest, 0), (H3.ReadRequest | H3.FromServer, 1), (H3.ReadUni, 2),
            (H3.ReadUni | H3.FromServer, 3), (H3.ReadUni | H3.FromServer, 4) })
        {
            for (int round = 0; round < 40; round++)
            {
                (byte[] octets, List<H3Seen> expected) = RandomStream(random, stream);
                (H3Outcome outcome, _) = FeedAllWays(kind, octets, seed: round);
                Assert.Equal(Events([.. H3Reader.Normalize(expected)]), outcome);
            }
        }
    }

    /// <summary>A random stream of one kind and the events it must give.</summary>
    /// <param name="random">The randomness.</param>
    /// <param name="stream">0 a client's request stream, 1 a server's (PUSH_PROMISE too), 2 a client's control
    /// stream, 3 a server's, 4 a server's push stream.</param>
    /// <returns>The octets and the events.</returns>
    private static (byte[] Octets, List<H3Seen> Events) RandomStream(Random random, int stream)
    {
        List<byte> octets = [];
        List<H3Seen> events = [];
        // An encoding length for value, at random among those that hold it (RFC 9000 16: any of them is valid).
        int LengthFor(ulong value) => Math.Max(random.Next(4) switch { 0 => 1, 1 => 2, 2 => 4, _ => 8 }, H3Wire.Varint(value).Length);
        byte[] Varint(ulong value) => H3Wire.Varint(value, LengthFor(value));
        byte[] Frame(ulong type, byte[] payload) => H3Wire.Frame(type, payload, LengthFor(type), LengthFor((ulong)payload.Length));
        switch (stream)
        {
            case 2 or 3:
                octets.AddRange(Varint(H3.ControlStream));
                events.Add(H3Seen.Stream(H3.ControlStream));
                List<(ulong, ulong)> pairs = [];
                foreach (ulong id in new[] { H3.QpackMaxTableCapacity, 0x21ul, H3.MaxFieldSectionSize, 0x33ul, H3.QpackBlockedStreams })
                {
                    if (random.Next(2) == 0)
                    {
                        ulong value = (ulong)random.NextInt64(0, 1L << 40);
                        pairs.Add((id, value));
                    }
                }

                List<byte> payload = [];
                foreach ((ulong id, ulong value) in pairs)
                {
                    payload.AddRange(Varint(id));
                    payload.AddRange(Varint(value));
                }

                octets.AddRange(Frame(H3.Settings, payload.ToArray()));
                events.Add(H3Seen.Frame(H3.Settings, (ulong)payload.Count));
                events.AddRange(pairs.Where(p => p.Item1 is H3.QpackMaxTableCapacity or H3.MaxFieldSectionSize or H3.QpackBlockedStreams)
                    .Select(p => H3Seen.Setting(p.Item1, p.Item2)));
                events.Add(H3Seen.End(H3.Settings));
                break;
            case 4:
                ulong push = (ulong)random.NextInt64(0, 1L << 30);
                octets.AddRange(Varint(H3.PushStream));
                octets.AddRange(Varint(push));
                events.Add(H3Seen.Stream(H3.PushStream, push));
                break;
        }

        for (int frames = random.Next(1, 8); frames > 0; frames--)
        {
            int pick = random.Next(5);
            byte[] body = new byte[random.Next(0, 300)];
            random.NextBytes(body);
            if (pick == 0)
            {
                // A type this side does not know: reserved, unassigned, or an extension's, skipped whole.
                ulong type = random.Next(3) switch { 0 => H3.Grease((ulong)random.Next(0, 1 << 20)), 1 => 0x0a, _ => 0x10 + (ulong)random.Next(0, 1000) };
                octets.AddRange(Frame(type, body));
                continue;
            }

            if (stream is 2 or 3)
            {
                // The control stream's own frames: MAX_PUSH_ID only from a client, a server's GOAWAY a client-initiated
                // bidirectional stream's ID.
                ulong type = (stream, random.Next(3)) switch { (_, 0) => H3.CancelPush, (_, 1) => H3.Goaway, (2, _) => H3.MaxPushId, _ => H3.CancelPush };
                ulong value = (ulong)random.NextInt64(0, 1L << 40) & (type == H3.Goaway && stream == 3 ? ~3ul : ~0ul);
                octets.AddRange(Frame(type, Varint(value)));
                events.Add(H3Seen.Frame(type, value));
                continue;
            }

            if (stream == 1 && pick == 1)
            {
                ulong pushId = (ulong)random.NextInt64(0, 1L << 40);
                octets.AddRange(Frame(H3.PushPromise, [.. Varint(pushId), .. body]));
                events.Add(H3Seen.Frame(H3.PushPromise, (ulong)body.Length, pushId));
            }
            else
            {
                ulong type = pick % 2 == 0 ? H3.Data : H3.Headers;
                octets.AddRange(Frame(type, body));
                events.Add(H3Seen.Frame(type, (ulong)body.Length));
            }

            ulong framed = events[^1].Type;
            if (body.Length > 0)
            {
                events.Add(H3Seen.Payload(framed, body));
            }

            events.Add(H3Seen.End(framed));
        }

        return (octets.ToArray(), events);
    }

    /// <summary>httpasm_h3_write_head writes DATA's, HEADERS' and any type's that RFC 9114 does not define - every
    /// integer in its shortest encoding - and the reader reads back what it wrote.</summary>
    /// <param name="type">The type.</param>
    /// <param name="length">The payload's length.</param>
    [Theory]
    [InlineData(H3.Data, 0ul)]
    [InlineData(H3.Data, 63ul)]
    [InlineData(H3.Headers, 64ul)]
    [InlineData(H3.Headers, 16383ul)]
    [InlineData(0x0aul, 16384ul)]
    [InlineData(0x0bul, 0x3FFFFFFFul)]
    [InlineData(0x0cul, 0x40000000ul)]
    [InlineData(0x0eul, 1ul)]
    [InlineData(0x0ful, 1ul)]
    [InlineData(0x10ul, 5ul)]
    [InlineData(0x21ul, 0x3FFFFFFFFFFFFFFFul)]
    [InlineData(0x3FFFFFFFFFFFFFFFul, 2ul)]
    [Requirement("RFC9114-7.2.8-1#1")]
    public void WritesFrameHeads(ulong type, ulong length)
    {
        Platform.RequireLinuxX64();
        byte[] expected = H3Wire.Head(type, length);
        byte[] output = new byte[24];
        fixed (byte* o = output)
        {
            Assert.Equal((nuint)expected.Length, Native.H3WriteHead(o, (nuint)output.Length, type, length));
            Assert.Equal((nuint)expected.Length, Native.H3WriteHead(o, (nuint)expected.Length, type, length));
            for (int cap = 0; cap < expected.Length; cap++)
            {
                Assert.Equal(0u, Native.H3WriteHead(o, (nuint)cap, type, length));
            }
        }

        Assert.Equal(expected, output[..expected.Length]);
    }

    /// <summary>httpasm_h3_write_head refuses the types with structured payloads (their own writers write them) and
    /// HTTP/2's reserved types, which are never sent, and integers past 2^62 - 1.</summary>
    /// <param name="type">The type.</param>
    /// <param name="length">The length.</param>
    [Theory]
    [InlineData(0x02ul, 0ul)]
    [InlineData(H3.CancelPush, 1ul)]
    [InlineData(H3.Settings, 0ul)]
    [InlineData(H3.PushPromise, 1ul)]
    [InlineData(0x06ul, 0ul)]
    [InlineData(H3.Goaway, 1ul)]
    [InlineData(0x08ul, 0ul)]
    [InlineData(0x09ul, 0ul)]
    [InlineData(H3.MaxPushId, 1ul)]
    [InlineData(0x4000000000000000ul, 1ul)]
    [InlineData(ulong.MaxValue, 1ul)]
    [InlineData(H3.Data, 0x4000000000000000ul)]
    [InlineData(H3.Headers, ulong.MaxValue)]
    [Requirement("RFC9114-7.2.8-3#1")]
    public void RefusesHeadsItMayNotWrite(ulong type, ulong length)
    {
        Platform.RequireLinuxX64();
        byte[] output = new byte[24];
        fixed (byte* o = output)
        {
            Assert.Equal(0u, Native.H3WriteHead(o, (nuint)output.Length, type, length));
        }
    }

    /// <summary>httpasm_h3_write_value writes CANCEL_PUSH, GOAWAY and MAX_PUSH_ID with the value's shortest encoding as
    /// the whole payload; one byte short of the room, it writes nothing at all.</summary>
    /// <param name="value">The value.</param>
    [Theory]
    [InlineData(0ul)]
    [InlineData(63ul)]
    [InlineData(64ul)]
    [InlineData(16383ul)]
    [InlineData(16384ul)]
    [InlineData(0x3FFFFFFFul)]
    [InlineData(0x40000000ul)]
    [InlineData(0x3FFFFFFFFFFFFFFFul)]
    [Requirement("RFC9114-7.1-5#1")]
    public void WritesOneValueFrames(ulong value)
    {
        Platform.RequireLinuxX64();
        foreach (ulong type in new[] { H3.CancelPush, H3.Goaway, H3.MaxPushId })
        {
            byte[] expected = H3Wire.Value(type, value);
            byte[] output = new byte[16];
            fixed (byte* o = output)
            {
                for (int cap = 0; cap < expected.Length; cap++)
                {
                    Array.Fill(output, (byte)0xCC);
                    Assert.Equal(0u, Native.H3WriteValue(o, (nuint)cap, type, value));
                    Assert.All(output, b => Assert.Equal(0xCC, b));
                }

                Assert.Equal((nuint)expected.Length, Native.H3WriteValue(o, (nuint)expected.Length, type, value));
            }

            Assert.Equal(expected, output[..expected.Length]);
            using H3Reader reader = new(H3.ReadUni);
            Assert.Equal(Events([.. ControlOpened, H3Seen.Frame(type, value)]), reader.Feed(H3Wire.Join(ControlOpening, expected)));
        }
    }

    /// <summary>httpasm_h3_write_value refuses every other type, and a value past 2^62 - 1, writing nothing.</summary>
    /// <param name="type">The type.</param>
    /// <param name="value">The value.</param>
    [Theory]
    [InlineData(H3.Data, 1ul)]
    [InlineData(H3.Headers, 1ul)]
    [InlineData(0x02ul, 1ul)]
    [InlineData(H3.Settings, 1ul)]
    [InlineData(H3.PushPromise, 1ul)]
    [InlineData(0x06ul, 1ul)]
    [InlineData(0x08ul, 1ul)]
    [InlineData(0x0cul, 1ul)]
    [InlineData(0x0eul, 1ul)]
    [InlineData(0x21ul, 1ul)]
    [InlineData(0x103ul, 1ul)]
    [InlineData(H3.CancelPush, 0x4000000000000000ul)]
    [InlineData(H3.Goaway, ulong.MaxValue)]
    [InlineData(H3.MaxPushId, 0x4000000000000000ul)]
    public void RefusesOneValueFramesItMayNotWrite(ulong type, ulong value)
    {
        Platform.RequireLinuxX64();
        byte[] output = new byte[16];
        Array.Fill(output, (byte)0xCC);
        fixed (byte* o = output)
        {
            Assert.Equal(0u, Native.H3WriteValue(o, (nuint)output.Length, type, value));
        }

        Assert.All(output, b => Assert.Equal(0xCC, b));
    }

    /// <summary>httpasm_h3_write_promise writes PUSH_PROMISE's head - its Length the push ID's octets and the section's
    /// - which the reader reads back with the section after it; it refuses a push ID or Length past 2^62 - 1 and a cap
    /// too small.</summary>
    /// <param name="pushId">The push ID.</param>
    /// <param name="sectionLength">The section's octets.</param>
    [Theory]
    [InlineData(0ul, 0ul)]
    [InlineData(63ul, 5ul)]
    [InlineData(64ul, 16378ul)]
    [InlineData(0x40000000ul, 0x3FFFFFFFFFFFFFF7ul)]
    [InlineData(0x3FFFFFFFFFFFFFFFul, 1ul)]
    public void WritesPushPromiseHeads(ulong pushId, ulong sectionLength)
    {
        Platform.RequireLinuxX64();
        byte[] id = H3Wire.Varint(pushId);
        byte[] expected = H3Wire.Join(H3Wire.Head(H3.PushPromise, (ulong)id.Length + sectionLength), id);
        byte[] output = new byte[24];
        fixed (byte* o = output)
        {
            for (int cap = 0; cap < expected.Length; cap++)
            {
                Assert.Equal(0u, Native.H3WritePromise(o, (nuint)cap, pushId, sectionLength));
            }

            Assert.Equal((nuint)expected.Length, Native.H3WritePromise(o, (nuint)output.Length, pushId, sectionLength));
        }

        Assert.Equal(expected, output[..expected.Length]);
        if (sectionLength <= 5)
        {
            byte[] section = new byte[sectionLength];
            Array.Fill(section, (byte)0x51);
            using H3Reader reader = new(H3.ReadRequest | H3.FromServer);
            H3Seen[] payload = sectionLength > 0 ? [H3Seen.Payload(H3.PushPromise, section)] : [];
            Assert.Equal(Events([H3Seen.Frame(H3.PushPromise, sectionLength, pushId), .. payload, H3Seen.End(H3.PushPromise)]),
                reader.Feed(H3Wire.Join(expected, section)));
        }
    }

    /// <summary>httpasm_h3_write_promise refuses a push ID past 2^62 - 1, and a field section whose Length would pass
    /// it - whatever the section's own value, so a sum that wraps never slips through.</summary>
    /// <param name="pushId">The push ID.</param>
    /// <param name="sectionLength">The section's octets.</param>
    [Theory]
    [InlineData(0x4000000000000000ul, 0ul)]
    [InlineData(ulong.MaxValue, 0ul)]
    [InlineData(0ul, 0x3FFFFFFFFFFFFFFFul)]
    [InlineData(64ul, 0x3FFFFFFFFFFFFFFEul)]
    [InlineData(0ul, 0x4000000000000000ul)]
    [InlineData(1ul, ulong.MaxValue)]
    [InlineData(1ul, 0x7FFFFFFFFFFFFFFFul)]
    [InlineData(0ul, 0xFFFFFFFFFFFFFFF8ul)]
    [InlineData(0x40000000ul, 0xFFFFFFFFFFFFFFF8ul)]
    public void RefusesPushPromiseHeadsPastTheIntegersRange(ulong pushId, ulong sectionLength)
    {
        Platform.RequireLinuxX64();
        byte[] output = new byte[24];
        fixed (byte* o = output)
        {
            Assert.Equal(0u, Native.H3WritePromise(o, (nuint)output.Length, pushId, sectionLength));
        }
    }

    /// <summary>httpasm_h3_write_settings writes the settings in order, shortest integers - none, three, an
    /// extension's and a reserved one among them, the most it takes - exactly as the tests' own writer does, and the
    /// reader reports the ones this side knows; one octet short of the room it writes nothing at all.</summary>
    /// <param name="count">How many settings: the known three, then reserved and unknown identifiers.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(20)]
    [InlineData(64)]
    [Requirement("RFC9114-7.2.4-6#1", "RFC9114-7.2.4.1-5#1")]
    public void WritesSettingsFrames(int count)
    {
        Platform.RequireLinuxX64();
        ulong[] known = [H3.QpackMaxTableCapacity, H3.MaxFieldSectionSize, H3.QpackBlockedStreams];
        H3Setting[] settings = [.. Enumerable.Range(0, count).Select(i => new H3Setting(
            i < 3 ? known[i] : i % 2 == 0 ? H3.Grease((ulong)i * 1000) : 0x100 + (ulong)i, i == 1 ? H3.VarintMax : (ulong)i * 7919))];
        byte[] expected = H3Wire.Settings([.. settings.Select(s => (s.Id, s.Value))]);
        byte[] output = new byte[expected.Length + 8];
        fixed (byte* o = output)
        fixed (H3Setting* s = settings)
        {
            for (int cap = expected.Length - 1; cap >= Math.Max(0, expected.Length - 3); cap--)
            {
                Array.Fill(output, (byte)0xCC);
                Assert.Equal(0u, Native.H3WriteSettings(o, (nuint)cap, s, (uint)count));
                Assert.All(output, b => Assert.Equal(0xCC, b));
            }

            Assert.Equal((nuint)expected.Length, Native.H3WriteSettings(o, (nuint)output.Length, s, (uint)count));
        }

        Assert.Equal(expected, output[..expected.Length]);
        ulong payloadLength = (ulong)settings.Sum(x => H3Wire.Varint(x.Id).Length + H3Wire.Varint(x.Value).Length);
        using H3Reader reader = new(H3.ReadUni);
        Assert.Equal(Events([H3Seen.Stream(H3.ControlStream), H3Seen.Frame(H3.Settings, payloadLength),
            .. settings.Take(3).Select(x => H3Seen.Setting(x.Id, x.Value)), H3Seen.End(H3.Settings)]),
            reader.Feed(H3Wire.Join(H3Wire.Varint(H3.ControlStream), expected)));
    }

    /// <summary>httpasm_h3_write_settings sizes its frame before it writes an octet: a payload of 63 octets takes a
    /// one-octet Length, of 64 a two-octet one - each frame written into exactly its room, nothing past it, and refused
    /// with nothing written one octet short (mutation testing's W20 and W21: the Length's size at its edge, the room
    /// check at equality).</summary>
    /// <param name="payload">The payload's octets: 63 or 64.</param>
    [Theory]
    [InlineData(63)]
    [InlineData(64)]
    public void WritesSettingsAtTheLengthsEdge(int payload)
    {
        Platform.RequireLinuxX64();
        // Pairs of a one-octet identifier (unknown ones, 0x21 reserved) and an eight-octet value, nine octets each; 64
        // takes six of them and a two-octet identifier's ten.
        List<H3Setting> settings = [.. Enumerable.Range(0, payload == 63 ? 7 : 6).Select(i => new H3Setting(0x21 + (ulong)i, H3.VarintMax))];
        if (payload == 64)
        {
            settings.Add(new H3Setting(0x40, H3.VarintMax));
        }

        H3Setting[] list = [.. settings];
        byte[] expected = H3Wire.Settings([.. list.Select(s => (s.Id, s.Value))]);
        Assert.Equal(payload + (payload <= 63 ? 2 : 3), expected.Length);
        byte[] output = new byte[expected.Length + 4];
        Array.Fill(output, (byte)0xCC);
        fixed (byte* o = output)
        fixed (H3Setting* s = list)
        {
            Assert.Equal(0u, Native.H3WriteSettings(o, (nuint)expected.Length - 1, s, (uint)list.Length));
            Assert.All(output, b => Assert.Equal(0xCC, b));
            Assert.Equal((nuint)expected.Length, Native.H3WriteSettings(o, (nuint)expected.Length, s, (uint)list.Length));
        }

        Assert.Equal(expected, output[..expected.Length]);
        Assert.All(output[expected.Length..], b => Assert.Equal(0xCC, b));
    }

    /// <summary>httpasm_h3_write_settings writes nothing for HTTP/2's identifiers, an identifier given twice (any
    /// identifier, known or not), an identifier or value past 2^62 - 1, or more than 64 settings.</summary>
    /// <param name="id">The identifier the last setting gets.</param>
    /// <param name="value">Its value.</param>
    /// <param name="count">How many settings: the others distinct and valid.</param>
    [Theory]
    [InlineData(0x00ul, 1ul, 2)]
    [InlineData(0x02ul, 1ul, 2)]
    [InlineData(0x03ul, 1ul, 1)]
    [InlineData(0x04ul, 1ul, 3)]
    [InlineData(0x05ul, 1ul, 2)]
    [InlineData(H3.QpackMaxTableCapacity, 1ul, 2)]
    [InlineData(0x1000ul, 1ul, 5)]
    [InlineData(0x4000000000000000ul, 1ul, 2)]
    [InlineData(0x21ul, 0x4000000000000000ul, 2)]
    [InlineData(0x21ul, ulong.MaxValue, 1)]
    [InlineData(0x7777ul, 1ul, 65)]
    [Requirement("RFC9114-7.2.4-6#1", "RFC9114-7.2.4.1-5#1")]
    public void RefusesSettingsItMayNotWrite(ulong id, ulong value, int count)
    {
        Platform.RequireLinuxX64();
        H3Setting[] settings = new H3Setting[count];
        for (int i = 0; i < count - 1; i++)
        {
            settings[i] = new H3Setting(i == 0 ? H3.QpackMaxTableCapacity : i == 3 ? 0x1000ul : 0x10000 + (ulong)i, 9);
        }

        settings[^1] = new H3Setting(id, value);
        byte[] output = new byte[2048];
        Array.Fill(output, (byte)0xCC);
        fixed (byte* o = output)
        fixed (H3Setting* s = settings)
        {
            Assert.Equal(0u, Native.H3WriteSettings(o, (nuint)output.Length, s, (uint)count));
        }

        Assert.All(output, b => Assert.Equal(0xCC, b));
    }
}
