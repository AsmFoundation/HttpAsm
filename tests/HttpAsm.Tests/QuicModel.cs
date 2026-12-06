using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// Copies of test inputs that never move and stay alive long enough for the views the library filled to be checked: the
/// codec tests read each input from a guard-page buffer that is unmapped when the call returns, then rebase the view's
/// pointers onto one of these copies. Kept on the pinned object heap and referenced here, so the GC neither moves nor
/// frees them while a test compares a view (the oldest half is released past 4,096, long after their views were checked).
/// </summary>
internal static class PinnedCopies
{
    /// <summary>The copies kept alive.</summary>
    private static readonly List<byte[]> Kept = new();

    /// <summary>A pinned copy of octets (one octet at least, so its address is always valid).</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The copy.</returns>
    internal static byte[] Of(ReadOnlySpan<byte> octets)
    {
        byte[] copy = GC.AllocateArray<byte>(Math.Max(octets.Length, 1), pinned: true);
        octets.CopyTo(copy);
        lock (Kept)
        {
            Kept.Add(copy);
            if (Kept.Count > 4096)
            {
                Kept.RemoveRange(0, 2048);
            }
        }

        return copy;
    }
}

/// <summary>
/// An independent C# reading of QUIC's codecs, written from the RFCs' text rather than from the assembly: variable-length
/// integers (RFC 9000 16), frames (12.4, 12.5, 19; RFC 9221 4), transport parameters (7.4, 18; RFC 9368 3, 4; RFC 9221 3;
/// RFC 9287 3) and packet headers (17; RFC 9369 3.2; RFC 8999 5). The codec tests hold httpasm_quic_frame_read / _write,
/// httpasm_quic_params_read / _write and httpasm_quic_header against it field by field, on the RFCs' own packets and on
/// random and mutated inputs. Where an RFC leaves a choice, the model makes the library's documented one, each marked
/// "(choice)" below, so a disagreement always means one of the two is wrong.
/// </summary>
internal static class QuicModel
{
    /// <summary>FRAME_ENCODING_ERROR (RFC 9000 20.1).</summary>
    internal const int FrameEncodingError = 0x07;

    /// <summary>TRANSPORT_PARAMETER_ERROR.</summary>
    internal const int TransportParameterError = 0x08;

    /// <summary>PROTOCOL_VIOLATION.</summary>
    internal const int ProtocolViolation = 0x0a;

    /// <summary>2^62 - 1: the largest variable-length integer.</summary>
    internal const ulong VarintMax = (1UL << 62) - 1;

    /// <summary>
    /// Appends value as a variable-length integer in <paramref name="octets"/> octets (1, 2, 4 or 8), or in its shortest
    /// encoding when octets is 0 - a longer one is legal for every field but a frame type (RFC 9000 16, 12.4).
    /// </summary>
    /// <param name="output">Receives the encoding.</param>
    /// <param name="value">The integer, 2^62 - 1 at most.</param>
    /// <param name="octets">The encoding's length, or 0 for the shortest.</param>
    /// <exception cref="ArgumentOutOfRangeException">The value does not fit the length asked for.</exception>
    internal static void PutVarint(List<byte> output, ulong value, int octets = 0)
    {
        if (octets == 0)
        {
            octets = value <= 63 ? 1 : value <= 16383 ? 2 : value <= 0x3FFFFFFF ? 4 : 8;
        }

        ulong limit = octets switch { 1 => 63, 2 => 16383, 4 => 0x3FFFFFFF, 8 => VarintMax, _ => 0 };
        if (value > limit || limit == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(value), $"{value} in {octets} octets");
        }

        int prefix = octets switch { 1 => 0, 2 => 1, 4 => 2, _ => 3 };
        for (int i = octets - 1; i >= 0; i--)
        {
            byte b = (byte)(value >> (8 * i));
            if (i == octets - 1)
            {
                b |= (byte)(prefix << 6);
            }

            output.Add(b);
        }
    }

    /// <summary>The shortest encoding's length of value (RFC 9000 16, Table 4).</summary>
    /// <param name="value">The integer.</param>
    /// <returns>1, 2, 4 or 8.</returns>
    internal static int VarintSize(ulong value) => value <= 63 ? 1 : value <= 16383 ? 2 : value <= 0x3FFFFFFF ? 4 : 8;

    /// <summary>Reads a variable-length integer at input[at..], moving at past it.</summary>
    /// <param name="input">The octets.</param>
    /// <param name="at">The position; moved past the encoding when it fits.</param>
    /// <param name="value">The integer.</param>
    /// <returns>False (at unmoved) when the encoding runs past the input.</returns>
    internal static bool TakeVarint(ReadOnlySpan<byte> input, ref int at, out ulong value)
    {
        value = 0;
        if (at >= input.Length)
        {
            return false;
        }

        int octets = 1 << (input[at] >> 6);
        if (at + octets > input.Length)
        {
            return false;
        }

        value = (ulong)(input[at] & 0x3F);
        for (int i = 1; i < octets; i++)
        {
            value = (value << 8) | input[at + i];
        }

        at += octets;
        return true;
    }

    /// <summary>One frame, in the library's field mapping (httpasm_quic_frame: V1..V4, Data, Ecn).</summary>
    internal sealed class Frame
    {
        /// <summary>The type as sent.</summary>
        public ulong Type;

        /// <summary>The integer fields in the frame's order.</summary>
        public ulong V1, V2, V3, V4;

        /// <summary>The octets field (the NEW_CONNECTION_ID's ID followed by its token: Data holds the ID, Token the 16).</summary>
        public byte[]? Data;

        /// <summary>NEW_CONNECTION_ID's stateless reset token.</summary>
        public byte[]? Token;

        /// <summary>ACK_ECN's three counts.</summary>
        public ulong[] Ecn = new ulong[3];

        /// <summary>A field-by-field description for assertion messages.</summary>
        /// <returns>The frame's type and fields.</returns>
        public override string ToString() =>
            $"type {Type:x} v1 {V1} v2 {V2} v3 {V3} v4 {V4} data {(Data is null ? "null" : Convert.ToHexString(Data))} " +
            $"token {(Token is null ? "-" : Convert.ToHexString(Token))} ecn {Ecn[0]},{Ecn[1]},{Ecn[2]}";
    }

    /// <summary>
    /// Whether a frame type may appear in a packet of an encryption level (RFC 9000 12.4 Table 3, 12.5; RFC 9221 4):
    /// Initial and Handshake take PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE 0x1c; 0-RTT takes what Table 3 marks
    /// "0" minus RETIRE_CONNECTION_ID (choice: RFC9000-12.5-3's MAY, taken); 1-RTT takes everything; DATAGRAM 0-RTT and
    /// 1-RTT.
    /// </summary>
    /// <param name="type">A known frame type.</param>
    /// <param name="level">0 Initial, 1 0-RTT, 2 Handshake, 3 1-RTT.</param>
    /// <returns>Whether it is permitted.</returns>
    internal static bool Permitted(ulong type, int level)
    {
        bool datagram = type is 0x30 or 0x31;
        return level switch
        {
            0 or 2 => type is 0x00 or 0x01 or 0x02 or 0x03 or 0x06 or 0x1c,
            1 => datagram || type is 0x00 or 0x01 or 0x04 or 0x05 or (>= 0x08 and <= 0x18) or 0x1a or 0x1c or 0x1d,
            3 => true,
            _ => false,
        };
    }

    /// <summary>Whether the library knows a frame type (RFC 9000 19's 0x00-0x1e, RFC 9221's 0x30-0x31).</summary>
    /// <param name="type">The type.</param>
    /// <returns>Whether it is known.</returns>
    internal static bool Known(ulong type) => type <= 0x1e || type is 0x30 or 0x31;

    /// <summary>
    /// Reads one frame of payload[at..] sent at a level, as RFC 9000 19 describes each frame, judging what 12.4 and 19
    /// require: a known type in more than one octet is PROTOCOL_VIOLATION (choice: 12.4-18#2's MAY), an unknown type
    /// FRAME_ENCODING_ERROR (12.4-16), a frame the level does not permit PROTOCOL_VIOLATION (12.4-12, judged before its
    /// fields), then the fields: past the payload, ACK ranges below 0 (19.3.1-14), CRYPTO or STREAM data past 2^62 - 1
    /// (choice: FRAME_ENCODING_ERROR of 19.6-7's and 19.8-9's two codes), an empty NEW_TOKEN (19.7), MAX_STREAMS and
    /// STREAMS_BLOCKED past 2^60 (choice of 19.14's two codes: FRAME_ENCODING_ERROR), a NEW_CONNECTION_ID's ID outside
    /// 1-20 octets or retiring past itself (19.15) - each FRAME_ENCODING_ERROR. PADDING takes its whole run of zeros.
    /// </summary>
    /// <param name="span">The payload (copied: the reader's local functions keep it).</param>
    /// <param name="level">The packet's encryption level.</param>
    /// <param name="frame">The frame read (null on an error).</param>
    /// <returns>The frame's octets, 0 at the end, or -error.</returns>
    internal static long ReadFrame(ReadOnlySpan<byte> span, int level, out Frame? frame)
    {
        byte[] payload = span.ToArray();    // (local functions below cannot capture a span)
        frame = null;
        if (payload.Length == 0)
        {
            return 0;
        }

        int at = 0;
        if (!TakeVarint(payload, ref at, out ulong type))
        {
            return -FrameEncodingError;
        }

        if (!Known(type))
        {
            return -FrameEncodingError;
        }

        if (at > 1)
        {
            return -ProtocolViolation;
        }

        if (!Permitted(type, level))
        {
            return -ProtocolViolation;
        }

        Frame f = new() { Type = type };
        bool ok = true;

        ulong Next()
        {
            if (!ok || !TakeVarint(payload, ref at, out ulong v))
            {
                ok = false;
                return 0;
            }

            return v;
        }

        byte[]? Octets(ulong count)
        {
            if (!ok || count > (ulong)(payload.Length - at))
            {
                ok = false;
                return null;
            }

            byte[] b = payload.AsSpan(at, (int)count).ToArray();
            at += (int)count;
            return b;
        }

        switch (type)
        {
            case 0x00:
                while (at < payload.Length && payload[at] == 0)
                {
                    at++;
                }

                f.V1 = (ulong)at;
                break;
            case 0x01:
            case 0x1e:
                break;
            case 0x02:
            case 0x03:
            {
                f.V1 = Next();
                f.V2 = Next();
                f.V3 = Next();
                f.V4 = Next();
                if (!ok)
                {
                    break;
                }

                if (f.V4 > f.V1)
                {
                    return -FrameEncodingError;
                }

                ulong smallest = f.V1 - f.V4;
                int start = at;
                for (ulong r = 0; r < f.V3; r++)
                {
                    ulong gap = Next();
                    ulong length = Next();
                    if (!ok)
                    {
                        break;
                    }

                    // the next range's largest: smallest - gap - 2; its smallest: that - length (19.3.1)
                    if (smallest < gap + 2)
                    {
                        return -FrameEncodingError;
                    }

                    ulong largest = smallest - gap - 2;
                    if (largest < length)
                    {
                        return -FrameEncodingError;
                    }

                    smallest = largest - length;
                }

                if (!ok)
                {
                    break;
                }

                f.Data = payload.AsSpan(start, at - start).ToArray();
                if (type == 0x03)
                {
                    f.Ecn[0] = Next();
                    f.Ecn[1] = Next();
                    f.Ecn[2] = Next();
                }

                break;
            }

            case 0x04:
                f.V1 = Next();
                f.V2 = Next();
                f.V3 = Next();
                break;
            case 0x05:
            case 0x11:
            case 0x15:
                f.V1 = Next();
                f.V2 = Next();
                break;
            case 0x06:
            {
                f.V1 = Next();
                ulong length = Next();
                f.Data = Octets(length);
                if (ok && f.V1 + length > VarintMax)
                {
                    return -FrameEncodingError;
                }

                break;
            }

            case 0x07:
            {
                ulong length = Next();
                if (ok && length == 0)
                {
                    return -FrameEncodingError;
                }

                f.Data = Octets(length);
                break;
            }

            case >= 0x08 and <= 0x0f:
            {
                f.V1 = Next();
                if ((type & 0x04) != 0)
                {
                    f.V2 = Next();
                }

                ulong length = (type & 0x02) != 0 ? Next() : (ulong)(payload.Length - at);
                f.Data = Octets(length);
                if (ok && f.V2 + length > VarintMax)
                {
                    return -FrameEncodingError;
                }

                break;
            }

            case 0x10:
            case 0x14:
            case 0x19:
                f.V1 = Next();
                break;
            case 0x12:
            case 0x13:
            case 0x16:
            case 0x17:
                f.V1 = Next();
                if (ok && f.V1 > 1UL << 60)
                {
                    return -FrameEncodingError;
                }

                break;
            case 0x18:
            {
                f.V1 = Next();
                f.V2 = Next();
                if (ok && f.V2 > f.V1)
                {
                    return -FrameEncodingError;
                }

                if (ok && at >= payload.Length)
                {
                    ok = false;
                    break;
                }

                if (!ok)
                {
                    break;
                }

                int length = payload[at++];
                if (length is < 1 or > 20)
                {
                    return -FrameEncodingError;
                }

                if (length + 16 > payload.Length - at)
                {
                    ok = false;
                    break;
                }

                f.Data = Octets((ulong)length);
                f.Token = Octets(16);
                break;
            }

            case 0x1a:
            case 0x1b:
                f.Data = Octets(8);
                break;
            case 0x1c:
            case 0x1d:
            {
                f.V1 = Next();
                if (type == 0x1c)
                {
                    f.V2 = Next();
                }

                ulong length = Next();
                f.Data = Octets(length);
                break;
            }

            case 0x30:
                f.Data = Octets((ulong)(payload.Length - at));
                break;
            case 0x31:
                f.Data = Octets(Next());
                break;
        }

        if (!ok)
        {
            return -FrameEncodingError;
        }

        frame = f;
        return at;
    }

    /// <summary>
    /// Writes a frame with every integer in its shortest encoding, the inverse of <see cref="ReadFrame"/> (PADDING: V1
    /// zeros; ACK's Data the ranges as encoded; NEW_CONNECTION_ID its Data then its Token).
    /// </summary>
    /// <param name="f">The frame.</param>
    /// <returns>Its octets.</returns>
    /// <exception cref="ArgumentException">The type is not one RFC 9000 19 or RFC 9221 defines.</exception>
    /// <exception cref="ArgumentOutOfRangeException">An integer field exceeds 2^62 - 1.</exception>
    internal static byte[] WriteFrame(Frame f)
    {
        List<byte> o = new() { (byte)f.Type };
        switch (f.Type)
        {
            case 0x00:
                for (ulong i = 1; i < f.V1; i++)
                {
                    o.Add(0);
                }

                break;
            case 0x01:
            case 0x1e:
                break;
            case 0x02:
            case 0x03:
                PutVarint(o, f.V1);
                PutVarint(o, f.V2);
                PutVarint(o, f.V3);
                PutVarint(o, f.V4);
                o.AddRange(f.Data ?? []);
                if (f.Type == 0x03)
                {
                    PutVarint(o, f.Ecn[0]);
                    PutVarint(o, f.Ecn[1]);
                    PutVarint(o, f.Ecn[2]);
                }

                break;
            case 0x04:
                PutVarint(o, f.V1);
                PutVarint(o, f.V2);
                PutVarint(o, f.V3);
                break;
            case 0x05:
            case 0x11:
            case 0x15:
                PutVarint(o, f.V1);
                PutVarint(o, f.V2);
                break;
            case 0x06:
                PutVarint(o, f.V1);
                PutVarint(o, (ulong)f.Data!.Length);
                o.AddRange(f.Data);
                break;
            case 0x07:
                PutVarint(o, (ulong)f.Data!.Length);
                o.AddRange(f.Data);
                break;
            case >= 0x08 and <= 0x0f:
                PutVarint(o, f.V1);
                if ((f.Type & 0x04) != 0)
                {
                    PutVarint(o, f.V2);
                }

                if ((f.Type & 0x02) != 0)
                {
                    PutVarint(o, (ulong)f.Data!.Length);
                }

                o.AddRange(f.Data!);
                break;
            case 0x10:
            case 0x12:
            case 0x13:
            case 0x14:
            case 0x16:
            case 0x17:
            case 0x19:
                PutVarint(o, f.V1);
                break;
            case 0x18:
                PutVarint(o, f.V1);
                PutVarint(o, f.V2);
                o.Add((byte)f.Data!.Length);
                o.AddRange(f.Data);
                o.AddRange(f.Token!);
                break;
            case 0x1a:
            case 0x1b:
                o.AddRange(f.Data!);
                break;
            case 0x1c:
            case 0x1d:
                PutVarint(o, f.V1);
                if (f.Type == 0x1c)
                {
                    PutVarint(o, f.V2);
                }

                PutVarint(o, (ulong)f.Data!.Length);
                o.AddRange(f.Data);
                break;
            case 0x30:
                o.AddRange(f.Data!);
                break;
            case 0x31:
                PutVarint(o, (ulong)f.Data!.Length);
                o.AddRange(f.Data!);
                break;
            default:
                throw new ArgumentException($"type {f.Type:x}");
        }

        return [.. o];
    }

    /// <summary>The transport parameters as the model holds them, in the library's mapping (httpasm_quic_params).</summary>
    internal sealed class Parameters
    {
        /// <summary>The integer parameters by identifier (0x01, 0x03-0x0b, 0x0e, 0x20), defaults applied.</summary>
        public SortedDictionary<ulong, ulong> Integers = new();

        /// <summary>The identifiers that came (the library's present bits: n, or 33 for 0x2ab2).</summary>
        public ulong Present;

        /// <summary>The connection IDs by identifier (0x00, 0x0f, 0x10).</summary>
        public Dictionary<ulong, byte[]> Cids = new();

        /// <summary>stateless_reset_token.</summary>
        public byte[]? ResetToken;

        /// <summary>preferred_address's value as sent.</summary>
        public byte[]? Preferred;

        /// <summary>version_information's Chosen Version.</summary>
        public uint Chosen;

        /// <summary>version_information's Available Versions.</summary>
        public uint[] Available = [];
    }

    /// <summary>The present bit of an identifier (n up to 0x20, 33 for grease_quic_bit), or -1 for one the library does not know.</summary>
    /// <param name="id">The identifier.</param>
    /// <returns>The bit, or -1.</returns>
    internal static int ParameterBit(ulong id) => id <= 0x11 || id == 0x20 ? (int)id : id == 0x2ab2 ? 33 : -1;

    /// <summary>
    /// Reads transport parameters as RFC 9000 7.4 and 18.2, RFC 9368 3-4, RFC 9221 3 and RFC 9287 3 describe them:
    /// TRANSPORT_PARAMETER_ERROR for a parameter cut short, a known one repeated (choice: 7.4-7#2's SHOULD, taken), a
    /// server-only one from a client (18.2-8#2), an invalid value (7.4-6) - each integer exactly one varint, 18.2's
    /// bounds, RFC 9287's empty value, preferred_address's layout - or a version_information that does not parse
    /// (RFC 9368 4); unknown identifiers skipped (7.4.2-1).
    /// </summary>
    /// <param name="input">The extension's contents.</param>
    /// <param name="fromServer">Whether a server sent them.</param>
    /// <param name="result">The values (null on an error).</param>
    /// <returns>0, or -TRANSPORT_PARAMETER_ERROR.</returns>
    internal static int ReadParameters(ReadOnlySpan<byte> input, bool fromServer, out Parameters? result)
    {
        result = null;
        Parameters p = new();
        p.Integers[0x03] = 65527;
        p.Integers[0x0a] = 3;
        p.Integers[0x0b] = 25;
        p.Integers[0x0e] = 2;
        int at = 0;
        while (at < input.Length)
        {
            if (!TakeVarint(input, ref at, out ulong id) || !TakeVarint(input, ref at, out ulong length) ||
                length > (ulong)(input.Length - at))
            {
                return -TransportParameterError;
            }

            ReadOnlySpan<byte> value = input.Slice(at, (int)length);
            at += (int)length;
            int bit = ParameterBit(id);
            if (bit < 0)
            {
                continue;
            }

            if ((p.Present & (1UL << bit)) != 0)
            {
                return -TransportParameterError;
            }

            p.Present |= 1UL << bit;
            if (!fromServer && id is 0x00 or 0x02 or 0x0d or 0x10)
            {
                return -TransportParameterError;
            }

            switch (id)
            {
                case 0x00:
                case 0x0f:
                case 0x10:
                    if (value.Length > 20)
                    {
                        return -TransportParameterError;
                    }

                    p.Cids[id] = value.ToArray();
                    break;
                case 0x02:
                    if (value.Length != 16)
                    {
                        return -TransportParameterError;
                    }

                    p.ResetToken = value.ToArray();
                    break;
                case 0x0c:
                case 0x2ab2:
                    if (value.Length != 0)
                    {
                        return -TransportParameterError;
                    }

                    break;
                case 0x0d:
                    if (value.Length < 42 || value[24] is < 1 or > 20 || value.Length != 41 + value[24])
                    {
                        return -TransportParameterError;
                    }

                    p.Preferred = value.ToArray();
                    break;
                case 0x11:
                {
                    if (value.Length < 4 || value.Length % 4 != 0)
                    {
                        return -TransportParameterError;
                    }

                    p.Chosen = BinaryPrimitives.ReadUInt32BigEndian(value);
                    p.Available = new uint[(value.Length - 4) / 4];
                    for (int i = 0; i < p.Available.Length; i++)
                    {
                        p.Available[i] = BinaryPrimitives.ReadUInt32BigEndian(value.Slice(4 + 4 * i));
                    }

                    if (p.Chosen == 0 || p.Available.Contains(0u) || (!fromServer && !p.Available.Contains(p.Chosen)))
                    {
                        return -TransportParameterError;
                    }

                    break;
                }

                default:
                {
                    int v = 0;
                    if (!TakeVarint(value, ref v, out ulong n) || v != value.Length)
                    {
                        return -TransportParameterError;
                    }

                    bool invalid = id switch
                    {
                        0x03 => n < 1200,
                        0x08 or 0x09 => n > 1UL << 60,
                        0x0a => n > 20,
                        0x0b => n >= 1UL << 14,
                        0x0e => n < 2,
                        _ => false,
                    };
                    if (invalid)
                    {
                        return -TransportParameterError;
                    }

                    p.Integers[id] = n;
                    break;
                }
            }
        }

        result = p;
        return 0;
    }

    /// <summary>A parsed packet header in the library's mapping (httpasm_quic_header_view).</summary>
    /// <param name="Version">The long header's version, 0 for short.</param>
    /// <param name="Type">0 Initial, 1 0-RTT, 2 Handshake, 3 1-RTT, 4 Retry, 5 Version Negotiation, 6 unknown.</param>
    /// <param name="Dcid">The Destination Connection ID.</param>
    /// <param name="Scid">The Source Connection ID (empty for a short header).</param>
    /// <param name="Token">The token (Initial, Retry), empty when none.</param>
    /// <param name="Length">The packet's octets in the datagram.</param>
    /// <param name="PnOffset">The packet number's offset (0 where there is none).</param>
    internal sealed record Header(uint Version, int Type, byte[] Dcid, byte[] Scid, byte[] Token, int Length, int PnOffset);

    /// <summary>
    /// Reads a packet's header as RFC 9000 17 (and RFC 9369 3.2's type bits, RFC 8999 5's invariants) lays it out, or
    /// null for what a receiver drops: cut short, a version 1 or 2 connection ID over 20 octets (17.2), a Length past the
    /// datagram, a Retry without room for its tag.
    /// </summary>
    /// <param name="datagram">The octets from the packet's start to the datagram's end.</param>
    /// <param name="cidLength">Our connection IDs' length (for a short header).</param>
    /// <returns>The header, or null.</returns>
    internal static Header? ReadHeader(ReadOnlySpan<byte> datagram, int cidLength)
    {
        if (datagram.Length == 0 || cidLength > 20)
        {
            return null;
        }

        byte first = datagram[0];
        if ((first & 0x80) == 0)
        {
            if (1 + cidLength > datagram.Length)
            {
                return null;
            }

            return new Header(0, 3, datagram.Slice(1, cidLength).ToArray(), [], [], datagram.Length, 1 + cidLength);
        }

        if (datagram.Length < 6)
        {
            return null;
        }

        uint version = BinaryPrimitives.ReadUInt32BigEndian(datagram[1..]);
        bool spoken = version is 1 or 0x6b3343cf;
        int at = 5;
        byte[]? Cid(ReadOnlySpan<byte> d)
        {
            if (at >= d.Length)
            {
                return null;
            }

            int n = d[at++];
            if ((spoken && n > 20) || at + n > d.Length)
            {
                return null;
            }

            byte[] cid = d.Slice(at, n).ToArray();
            at += n;
            return cid;
        }

        byte[]? dcid = Cid(datagram);
        byte[]? scid = dcid is null ? null : Cid(datagram);
        if (scid is null)
        {
            return null;
        }

        if (version == 0)
        {
            return new Header(0, 5, dcid!, scid, [], datagram.Length, 0);
        }

        if (!spoken)
        {
            return new Header(version, 6, dcid!, scid, [], datagram.Length, 0);
        }

        int bits = (first >> 4) & 3;
        int type = version == 1 ? bits : (bits + 3) & 3;     // v2: Initial 0b01, 0-RTT 0b10, Handshake 0b11, Retry 0b00
        if (type == 3)
        {
            int rest = datagram.Length - at;
            if (rest < 16)
            {
                return null;
            }

            return new Header(version, 4, dcid!, scid, datagram.Slice(at, rest - 16).ToArray(), datagram.Length, 0);
        }

        byte[] token = [];
        if (type == 0)
        {
            if (!TakeVarint(datagram, ref at, out ulong tokenLength) || tokenLength > (ulong)(datagram.Length - at))
            {
                return null;
            }

            token = datagram.Slice(at, (int)tokenLength).ToArray();
            at += (int)tokenLength;
        }

        if (!TakeVarint(datagram, ref at, out ulong length) || length > (ulong)(datagram.Length - at))
        {
            return null;
        }

        return new Header(version, type, dcid!, scid, token, at + (int)length, at);
    }
}
