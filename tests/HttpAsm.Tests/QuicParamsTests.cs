using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_quic_params_read and httpasm_quic_params_write (RFC 9000 7.4, 18; RFC 9368 3-4's version_information;
/// RFC 9221 3's max_datagram_frame_size; RFC 9287 3's grease_quic_bit) through the C ABI (M4 step 4a): every parameter
/// written and read back in both roles; random sets - in random orders, random encodings, among unknown and reserved
/// parameters - read alike by the library and <see cref="QuicModel"/>; each rule of 7.4, 18.2, RFC 9368 4 and RFC 9287 3
/// at its boundary; random mutations judged alike. Inputs sit against a guard page.
/// </summary>
public sealed unsafe class QuicParamsTests
{
    /// <summary>
    /// Every parameter a server may send, then every one a client may, written by the library and read back: the same
    /// values, the same present bits, the defaults left where nothing came; the model reads the library's octets the same.
    /// (M4 step 12a) The reader refuses a parameter given twice (7.4-7#2), so what the writer wrote holds each once
    /// (RFC 9000 7.4-7#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-18.2-4.6.1#2", "RFC9221-3-4")]
    [Requirement("RFC9000-7.4-7#1")]
    public void WritesAndReadsBackEveryParameter()
    {
        Platform.RequireLinuxX64();
        foreach (bool server in new[] { true, false })
        {
            QuicParams p = Full(server);
            byte[] versions = [0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf];
            fixed (byte* v = versions)
            {
                p.AvailableVersions = v;
                p.AvailableCount = 2;
                p.ChosenVersion = 1;
                byte[] encoded = WriteParams(p, server);
                (int result, QuicParams read, _) = ReadParams(encoded, server);
                Assert.Equal(0, result);
                AssertSameValues(p, read);
                Assert.Equal(0, QuicModel.ReadParameters(encoded, server, out QuicModel.Parameters? model));
                AssertSame(model!, read);
            }
        }
    }

    /// <summary>
    /// Random parameter sets, 3,000 per role: each known parameter present or not with a random valid value, in a random
    /// order, its identifier, length and integer value in randomly longer encodings than needed (legal: RFC 9000 16), with
    /// unknown and reserved (31N + 27) parameters between them - read by the library as the model reads them, field by
    /// field, the unknown ones skipped (7.4.2-1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.4.2-1", "RFC9000-18.2-4.6.1#2")]
    public void ReadsRandomParametersAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        Random random = new(4201);
        for (int i = 0; i < 6000; i++)
        {
            bool fromServer = i % 2 == 0;
            byte[] encoded = RandomParameters(random, fromServer, unknown: true);
            Assert.Equal(0, QuicModel.ReadParameters(encoded, fromServer, out QuicModel.Parameters? model));
            (int result, QuicParams read, _) = ReadParams(encoded, fromServer);
            Assert.True(result == 0, $"{result} for {Convert.ToHexString(encoded)}");
            AssertSame(model!, read);
        }
    }

    /// <summary>A known parameter twice - each one, both roles, with the same or another value - is
    /// TRANSPORT_PARAMETER_ERROR (RFC9000-7.4-7#2's SHOULD, taken); an unknown one twice is skipped twice.</summary>
    [Fact]
    [Requirement("RFC9000-7.4-7#2")]
    public void RefusesARepeatedParameter()
    {
        Platform.RequireLinuxX64();
        foreach (ulong id in KnownIds)
        {
            byte[] once = Encode(id, ValidValue(id, 1));
            byte[] twice = [.. once, .. Encode(id, ValidValue(id, 2))];
            Assert.Equal(0, ReadParams(once, fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(twice, fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, QuicModel.ReadParameters(twice, true, out _));
        }

        byte[] unknown = [.. Encode(0x99, [1, 2]), .. Encode(0x99, [3])];
        Assert.Equal(0, ReadParams(unknown, fromServer: false).Result);
    }

    /// <summary>
    /// The server-only parameters - original_destination_connection_id, stateless_reset_token, preferred_address,
    /// retry_source_connection_id - read from a server, refused from a client with TRANSPORT_PARAMETER_ERROR
    /// (RFC9000-18.2-8#2); the writer refuses to send any of them as a client (18.2-8#1, 18.2-4.6.1#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-18.2-8#1", "RFC9000-18.2-8#2", "RFC9000-18.2-4.6.1#1")]
    public void RefusesServerOnlyParametersFromAClient()
    {
        Platform.RequireLinuxX64();
        foreach (ulong id in new ulong[] { 0x00, 0x02, 0x0d, 0x10 })
        {
            byte[] encoded = Encode(id, ValidValue(id, 1));
            Assert.Equal(0, ReadParams(encoded, fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(encoded, fromServer: false).Result);

            QuicParams p = Full(server: true);
            p.Present = 1UL << (int)id;
            Assert.True(WriteRaw(p, server: true, 512) > 0);
            Assert.Equal(-1, WriteRaw(p, server: false, 512));
        }
    }

    /// <summary>
    /// Each value RFC 9000 18.2, RFC 9221 3 and RFC 9287 3 bound, at its edge (7.4-6: an invalid value is
    /// TRANSPORT_PARAMETER_ERROR): max_udp_payload_size 1199 refused and 1200 read; ack_delay_exponent 20 read, 21 refused;
    /// max_ack_delay 2^14 - 1 read, 2^14 refused; initial_max_streams_* 2^60 read, 2^60 + 1 refused (4.6);
    /// active_connection_id_limit 2 read, 0 and 1 refused (18.2-6.2.1#2); an integer not exactly one varint (empty, with
    /// an octet after it); connection IDs of 20 octets read, 21 refused; a reset token of 15 or 17 octets;
    /// disable_active_migration and grease_quic_bit with a value (RFC9287-3-1); preferred_address with an ID of 0 or 21
    /// octets or not exactly its fields (18.2-4.38.1#3). The writer refuses the same values.
    /// (M4 step 12a) A stream count past 2^60 in a transport parameter is RFC 9000 4.6-2's TRANSPORT_PARAMETER_ERROR.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.4-6", "RFC9000-18.2-6.2.1#1", "RFC9000-18.2-6.2.1#2", "RFC9000-18.2-4.38.1#2", "RFC9000-18.2-4.38.1#3",
        "RFC9287-3-1")]
    [Requirement("RFC9000-4.6-2")]
    public void RefusesInvalidValues()
    {
        Platform.RequireLinuxX64();
        (ulong Id, ulong Good, ulong Bad)[] bounds =
        [
            (0x03, 1200, 1199), (0x0a, 20, 21), (0x0b, (1UL << 14) - 1, 1UL << 14), (0x08, 1UL << 60, (1UL << 60) + 1),
            (0x09, 1UL << 60, (1UL << 60) + 1), (0x0e, 2, 1), (0x0e, 2, 0),
        ];
        foreach ((ulong id, ulong good, ulong bad) in bounds)
        {
            Assert.Equal(0, ReadParams(Encode(id, Varint(good)), fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(id, Varint(bad)), fromServer: true).Result);
            QuicParams p = default;
            p.Present = 1UL << (int)id;
            SetInteger(ref p, id, good);
            Assert.True(WriteRaw(p, server: true, 64) > 0);
            SetInteger(ref p, id, bad);
            Assert.Equal(-1, WriteRaw(p, server: true, 64));
        }

        foreach (ulong id in new ulong[] { 0x01, 0x03, 0x04, 0x0a, 0x0e, 0x20 })
        {
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(id, []), fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(id, [.. ValidValue(id, 1), 0]), fromServer: true).Result);
        }

        foreach (ulong id in new ulong[] { 0x00, 0x0f, 0x10 })
        {
            Assert.Equal(0, ReadParams(Encode(id, new byte[20]), fromServer: true).Result);
            Assert.Equal(0, ReadParams(Encode(id, []), fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(id, new byte[21]), fromServer: true).Result);
        }

        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x02, new byte[15]), fromServer: true).Result);
        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x02, new byte[17]), fromServer: true).Result);
        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x0c, [0]), fromServer: true).Result);
        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x2ab2, [0]), fromServer: false).Result);
        Assert.Equal(0, ReadParams(Encode(0x2ab2, []), fromServer: false).Result);

        foreach (int cid in new[] { 0, 1, 20, 21 })
        {
            byte[] preferred = Preferred(cid);
            int expected = cid is >= 1 and <= 20 ? 0 : -QuicModel.TransportParameterError;
            Assert.Equal(expected, ReadParams(Encode(0x0d, preferred), fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x0d, [.. preferred, 0]), fromServer: true).Result);
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x0d, preferred.AsSpan(0, preferred.Length - 1).ToArray()), fromServer: true).Result);
        }
    }

    /// <summary>
    /// version_information (RFC 9368 3, 4): Chosen and Available Versions read and written in network order; an empty
    /// Available Versions from a server read (3-7.4.1); reserved versions among them kept (3-8); a value under 4 octets or
    /// not a multiple of 4, a zero Chosen or Available Version, and - from a client - a Chosen Version missing from its
    /// Available Versions, each TRANSPORT_PARAMETER_ERROR (4-3#2-#5); the writer refuses a client's list without its chosen
    /// version (3-7.2.1#1) and any zero version.
    /// </summary>
    [Fact]
    [Requirement("RFC9368-4-3#1", "RFC9368-4-3#2", "RFC9368-4-3#3", "RFC9368-4-3#4", "RFC9368-4-3#5", "RFC9368-3-7.2.1#1",
        "RFC9368-3-7.4.1", "RFC9368-3-8")]
    public void ReadsVersionInformationAsRfc9368Says()
    {
        Platform.RequireLinuxX64();
        byte[] both = Versions(1, 1, 0x6b3343cf, 0x1a2a3a4a);
        foreach (bool server in new[] { true, false })
        {
            (int result, QuicParams p, byte[] pinned) = ReadParams(Encode(0x11, both), server);
            Assert.Equal(0, result);
            Assert.Equal(1u, p.ChosenVersion);
            Assert.Equal(3u, p.AvailableCount);
            Assert.Equal(Convert.ToHexString(both.AsSpan(4)), Convert.ToHexString(new ReadOnlySpan<byte>(p.AvailableVersions, 12)));
            GC.KeepAlive(pinned);
        }

        Assert.Equal(0, ReadParams(Encode(0x11, Versions(1)), fromServer: true).Result);
        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x11, Versions(1)), fromServer: false).Result);
        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x11, Versions(1, 0x6b3343cf)), fromServer: false).Result);
        Assert.Equal(0, ReadParams(Encode(0x11, Versions(1, 0x6b3343cf)), fromServer: true).Result);
        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x11, Versions(0, 1)), fromServer: true).Result);
        Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x11, Versions(1, 1, 0)), fromServer: true).Result);
        foreach (int length in new[] { 0, 1, 2, 3, 5, 6, 7, 9 })
        {
            Assert.Equal(-QuicModel.TransportParameterError, ReadParams(Encode(0x11, both.AsSpan(0, length).ToArray()), fromServer: true).Result);
        }

        byte[] list = [0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf];
        fixed (byte* l = list)
        {
            QuicParams p = default;
            p.Present = 1UL << 0x11;
            p.AvailableVersions = l;
            p.AvailableCount = 2;
            p.ChosenVersion = 0x6b3343cf;
            Assert.True(WriteRaw(p, server: false, 64) > 0);
            p.ChosenVersion = 0x5a5a5a5a;
            Assert.Equal(-1, WriteRaw(p, server: false, 64));
            Assert.True(WriteRaw(p, server: true, 64) > 0);            // a server's list need not hold it
            p.ChosenVersion = 0;
            Assert.Equal(-1, WriteRaw(p, server: true, 64));
            p.ChosenVersion = 1;
            list[7] = 0;
            list[6] = 0;
            list[5] = 0;
            list[4] = 0;
            Assert.Equal(-1, WriteRaw(p, server: true, 64));
        }
    }

    /// <summary>
    /// A reserved parameter (RFC 9000 18.1: 31N + 27) written last with an empty value when asked, for N from 0 to the
    /// largest that fits a varint, and skipped by the reader; any other identifier refused.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.4.2-1")]
    public void WritesAReservedParameter()
    {
        Platform.RequireLinuxX64();
        foreach (ulong n in new ulong[] { 0, 1, 2, 1000, (QuicModel.VarintMax - 27) / 31 })
        {
            QuicParams p = default;
            p.Present = 1UL << 0x01;
            p.MaxIdleTimeout = 30000;
            p.ReservedId = 31 * n + 27;
            byte[] encoded = WriteParams(p, server: false);
            byte[] expected = [.. Encode(0x01, Varint(30000)), .. Encode(31 * n + 27, [])];
            Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(encoded));
            (int result, QuicParams read, _) = ReadParams(encoded, fromServer: false);
            Assert.Equal(0, result);
            Assert.Equal(1UL << 0x01, read.Present);
        }

        foreach (ulong id in new ulong[] { 26, 28, 31 * 5 + 26, 31 * 5 + 28 })
        {
            QuicParams p = default;
            p.ReservedId = id;
            Assert.Equal(-1, WriteRaw(p, server: true, 64));
        }

        QuicParams unknownBit = default;
        unknownBit.Present = 1UL << 0x12;
        Assert.Equal(-1, WriteRaw(unknownBit, server: true, 64));
        unknownBit.Present = 1UL << 40;
        Assert.Equal(-1, WriteRaw(unknownBit, server: true, 64));
    }

    /// <summary>
    /// What the writer refuses to send because the reader would refuse it (RFC 9000 18.2): a connection ID parameter of 21
    /// octets (each of the three), a preferred_address whose ID is 0 or 21 octets (18.2-4.38.1#2), and an integer past
    /// 2^62 - 1, which no variable-length integer holds (RFC 9000 16).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-18.2-4.38.1#2")]
    public void RefusesToWriteWhatTheReaderWouldRefuse()
    {
        Platform.RequireLinuxX64();
        foreach (ulong id in new ulong[] { 0x00, 0x0f, 0x10 })
        {
            QuicParams p = default;
            p.Present = 1UL << (int)id;
            p.OriginalDcidLength = id == 0x00 ? (byte)21 : (byte)0;
            p.InitialScidLength = id == 0x0f ? (byte)21 : (byte)0;
            p.RetryScidLength = id == 0x10 ? (byte)21 : (byte)0;
            Assert.Equal(-1, WriteRaw(p, server: true, 128));
            p.OriginalDcidLength = p.InitialScidLength = p.RetryScidLength = 20;
            Assert.Equal(22, WriteRaw(p, server: true, 128));
        }

        foreach (byte cid in new byte[] { 0, 21 })
        {
            QuicParams p = default;
            p.Present = 1UL << 0x0d;
            p.PreferredCidLength = cid;
            Assert.Equal(-1, WriteRaw(p, server: true, 128));
        }

        foreach (ulong id in new ulong[] { 0x01, 0x04, 0x20 })
        {
            QuicParams p = default;
            p.Present = 1UL << (int)id;
            SetInteger(ref p, id, QuicModel.VarintMax);
            Assert.True(WriteRaw(p, server: true, 64) > 0);
            SetInteger(ref p, id, QuicModel.VarintMax + 1);
            Assert.Equal(-1, WriteRaw(p, server: true, 64));
        }
    }

    /// <summary>
    /// Every capacity short of a full set's encoding refused by the writer, the encoding's own written whole, against the
    /// guard page.
    /// </summary>
    [Fact]
    public void RefusesToWritePastItsRoom()
    {
        Platform.RequireLinuxX64();
        QuicParams p = Full(server: true);
        byte[] versions = [0, 0, 0, 1];
        fixed (byte* v = versions)
        {
            p.AvailableVersions = v;
            p.AvailableCount = 1;
            p.ChosenVersion = 1;
            p.ReservedId = 27;
            byte[] encoded = WriteParams(p, server: true);
            for (int capacity = 0; capacity < encoded.Length; capacity++)
            {
                Assert.Equal(-1, WriteRaw(p, server: true, capacity));
            }

            Assert.Equal(encoded.Length, WriteRaw(p, server: true, encoded.Length));
        }
    }

    /// <summary>
    /// Random parameter sets mutated at random (octets flipped, replaced, cut, inserted), 20,000 in all, judged by the
    /// library and the model alike: the same answer, and the same values when read.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.4-6")]
    public void JudgesMutatedParametersAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        Random random = new(4202);
        for (int i = 0; i < 20000; i++)
        {
            bool fromServer = random.Next(2) == 0;
            byte[] encoded = RandomParameters(random, fromServer, unknown: random.Next(2) == 0);
            byte[] mutated = Mutate(random, encoded);
            int expected = QuicModel.ReadParameters(mutated, fromServer, out QuicModel.Parameters? model);
            (int result, QuicParams read, _) = ReadParams(mutated, fromServer);
            Assert.True(expected == result, $"{result}, model {expected}, for {Convert.ToHexString(mutated)}");
            if (result == 0)
            {
                AssertSame(model!, read);
            }
        }
    }

    /// <summary>The parameters the library knows, by identifier.</summary>
    private static readonly ulong[] KnownIds = [.. Enumerable.Range(0, 0x12).Select(i => (ulong)i), 0x20, 0x2ab2];

    /// <summary>Reads parameters placed against a guard page; the view's version pointer is rebased onto a pinned copy.</summary>
    /// <param name="encoded">The parameters (at most a page).</param>
    /// <param name="fromServer">Whether a server sent them.</param>
    /// <returns>The reader's answer, the values, and the pinned copy the values point into.</returns>
    private static (int Result, QuicParams Values, byte[] Pinned) ReadParams(byte[] encoded, bool fromServer)
    {
        using GuardedBuffer guarded = new();
        byte* start = guarded.AtPageEnd(encoded);
        QuicParams p;
        int result = Native.QuicParamsRead(start, (nuint)encoded.Length, fromServer ? 1 : 0, &p);
        byte[] copy = PinnedCopies.Of(encoded);
        if (p.AvailableVersions != null)
        {
            fixed (byte* c = copy)
            {
                p.AvailableVersions = c + (p.AvailableVersions - start);
            }
        }

        return (result, p, copy);
    }

    /// <summary>Writes parameters with the library, asserting it succeeds.</summary>
    /// <param name="p">The values.</param>
    /// <param name="server">Whether a server sends them.</param>
    /// <returns>The encoding.</returns>
    private static byte[] WriteParams(QuicParams p, bool server)
    {
        byte[] output = new byte[4096];
        fixed (byte* o = output)
        {
            long written = Native.QuicParamsWrite(&p, server ? 1 : 0, o, (nuint)output.Length);
            Assert.True(written >= 0, $"write {written}");
            return output.AsSpan(0, (int)written).ToArray();
        }
    }

    /// <summary>Writes parameters into exactly capacity octets against a guard page.</summary>
    /// <param name="p">The values.</param>
    /// <param name="server">Whether a server sends them.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>The writer's answer.</returns>
    private static long WriteRaw(QuicParams p, bool server, int capacity)
    {
        using GuardedBuffer guarded = new();
        byte* output = guarded.AtPageEnd(new byte[capacity]);
        return Native.QuicParamsWrite(&p, server ? 1 : 0, output, (nuint)capacity);
    }

    /// <summary>A full set of the parameters a sender may send, the version_information left for the caller.</summary>
    /// <param name="server">Whether for a server (the server-only ones too).</param>
    /// <returns>The values with their present bits.</returns>
    private static QuicParams Full(bool server)
    {
        QuicParams p = default;
        p.MaxIdleTimeout = 30000;
        p.MaxUdpPayloadSize = 1472;
        p.InitialMaxData = 1 << 20;
        p.InitialMaxStreamDataBidiLocal = 1 << 18;
        p.InitialMaxStreamDataBidiRemote = 1 << 17;
        p.InitialMaxStreamDataUni = 1 << 16;
        p.InitialMaxStreamsBidi = 100;
        p.InitialMaxStreamsUni = 3;
        p.AckDelayExponent = 8;
        p.MaxAckDelay = 26;
        p.ActiveConnectionIdLimit = 4;
        p.MaxDatagramFrameSize = 65535;
        p.InitialScidLength = 8;
        for (int i = 0; i < 8; i++)
        {
            p.InitialScid[i] = (byte)(0xa0 + i);
        }

        p.Present = (1UL << 0x01) | (1UL << 0x03) | (1UL << 0x04) | (1UL << 0x05) | (1UL << 0x06) | (1UL << 0x07) | (1UL << 0x08) |
                    (1UL << 0x09) | (1UL << 0x0a) | (1UL << 0x0b) | (1UL << 0x0c) | (1UL << 0x0e) | (1UL << 0x0f) | (1UL << 0x11) |
                    (1UL << 0x20) | (1UL << 33);
        if (server)
        {
            p.OriginalDcidLength = 20;
            p.RetryScidLength = 0;
            for (int i = 0; i < 20; i++)
            {
                p.OriginalDcid[i] = (byte)i;
            }

            for (int i = 0; i < 16; i++)
            {
                p.StatelessResetToken[i] = (byte)(0xf0 ^ i);
                p.PreferredToken[i] = (byte)(0x10 + i);
            }

            p.PreferredIpv4[0] = 192;
            p.PreferredIpv4[3] = 7;
            p.PreferredIpv4Port = 443;
            p.PreferredIpv6[15] = 1;
            p.PreferredIpv6Port = 8443;
            p.PreferredCidLength = 8;
            for (int i = 0; i < 8; i++)
            {
                p.PreferredCid[i] = (byte)(0x77 + i);
            }

            p.Present |= (1UL << 0x00) | (1UL << 0x02) | (1UL << 0x0d) | (1UL << 0x10);
        }

        return p;
    }

    /// <summary>Asserts read values equal the values written (every field the present bits cover, the defaults elsewhere).</summary>
    /// <param name="written">The values written.</param>
    /// <param name="read">The values read back.</param>
    private static void AssertSameValues(QuicParams written, QuicParams read)
    {
        Assert.Equal(written.Present, read.Present);
        Assert.Equal(written.MaxIdleTimeout, read.MaxIdleTimeout);
        Assert.Equal(written.MaxUdpPayloadSize, read.MaxUdpPayloadSize);
        Assert.Equal(written.InitialMaxData, read.InitialMaxData);
        Assert.Equal(written.InitialMaxStreamDataBidiLocal, read.InitialMaxStreamDataBidiLocal);
        Assert.Equal(written.InitialMaxStreamDataBidiRemote, read.InitialMaxStreamDataBidiRemote);
        Assert.Equal(written.InitialMaxStreamDataUni, read.InitialMaxStreamDataUni);
        Assert.Equal(written.InitialMaxStreamsBidi, read.InitialMaxStreamsBidi);
        Assert.Equal(written.InitialMaxStreamsUni, read.InitialMaxStreamsUni);
        Assert.Equal(written.AckDelayExponent, read.AckDelayExponent);
        Assert.Equal(written.MaxAckDelay, read.MaxAckDelay);
        Assert.Equal(written.ActiveConnectionIdLimit, read.ActiveConnectionIdLimit);
        Assert.Equal(written.MaxDatagramFrameSize, read.MaxDatagramFrameSize);
        Assert.Equal(written.ChosenVersion, read.ChosenVersion);
        Assert.Equal(written.AvailableCount, read.AvailableCount);
        Assert.Equal(Convert.ToHexString(new ReadOnlySpan<byte>(written.AvailableVersions, (int)written.AvailableCount * 4)),
            Convert.ToHexString(new ReadOnlySpan<byte>(read.AvailableVersions, (int)read.AvailableCount * 4)));
        Assert.Equal((written.OriginalDcidLength, written.InitialScidLength, written.RetryScidLength),
            (read.OriginalDcidLength, read.InitialScidLength, read.RetryScidLength));
        Assert.Equal(Hex(written.OriginalDcid, 20), Hex(read.OriginalDcid, 20));
        Assert.Equal(Hex(written.InitialScid, 20), Hex(read.InitialScid, 20));
        Assert.Equal(Hex(written.RetryScid, 20), Hex(read.RetryScid, 20));
        Assert.Equal(Hex(written.StatelessResetToken, 16), Hex(read.StatelessResetToken, 16));
        Assert.Equal((written.PreferredIpv4Port, written.PreferredIpv6Port, written.PreferredCidLength),
            (read.PreferredIpv4Port, read.PreferredIpv6Port, read.PreferredCidLength));
        Assert.Equal(Hex(written.PreferredIpv4, 4), Hex(read.PreferredIpv4, 4));
        Assert.Equal(Hex(written.PreferredIpv6, 16), Hex(read.PreferredIpv6, 16));
        Assert.Equal(Hex(written.PreferredCid, 20), Hex(read.PreferredCid, 20));
        Assert.Equal(Hex(written.PreferredToken, 16), Hex(read.PreferredToken, 16));
    }

    /// <summary>Asserts the library's values hold the model's: integers with their defaults, present bits, IDs, token,
    /// preferred address (its fields as sent), version information.</summary>
    /// <param name="model">The model's reading.</param>
    /// <param name="read">The library's.</param>
    private static void AssertSame(QuicModel.Parameters model, QuicParams read)
    {
        Assert.Equal(model.Present, read.Present);
        ulong[] integers =
        [
            read.MaxIdleTimeout, read.MaxUdpPayloadSize, read.InitialMaxData, read.InitialMaxStreamDataBidiLocal,
            read.InitialMaxStreamDataBidiRemote, read.InitialMaxStreamDataUni, read.InitialMaxStreamsBidi, read.InitialMaxStreamsUni,
            read.AckDelayExponent, read.MaxAckDelay, read.ActiveConnectionIdLimit, read.MaxDatagramFrameSize,
        ];
        ulong[] ids = [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0e, 0x20];
        for (int i = 0; i < ids.Length; i++)
        {
            Assert.Equal(model.Integers.GetValueOrDefault(ids[i]), integers[i]);
        }

        Assert.Equal(Convert.ToHexString(model.Cids.GetValueOrDefault(0x00UL) ?? []), Hex(read.OriginalDcid, read.OriginalDcidLength));
        Assert.Equal(Convert.ToHexString(model.Cids.GetValueOrDefault(0x0fUL) ?? []), Hex(read.InitialScid, read.InitialScidLength));
        Assert.Equal(Convert.ToHexString(model.Cids.GetValueOrDefault(0x10UL) ?? []), Hex(read.RetryScid, read.RetryScidLength));
        Assert.Equal(Convert.ToHexString(model.ResetToken ?? new byte[16]), Hex(read.StatelessResetToken, 16));
        if (model.Preferred is { } preferred)
        {
            Assert.Equal(Convert.ToHexString(preferred.AsSpan(0, 4)), Hex(read.PreferredIpv4, 4));
            Assert.Equal(BinaryPrimitives.ReadUInt16BigEndian(preferred.AsSpan(4)), read.PreferredIpv4Port);
            Assert.Equal(Convert.ToHexString(preferred.AsSpan(6, 16)), Hex(read.PreferredIpv6, 16));
            Assert.Equal(BinaryPrimitives.ReadUInt16BigEndian(preferred.AsSpan(22)), read.PreferredIpv6Port);
            Assert.Equal(preferred[24], read.PreferredCidLength);
            Assert.Equal(Convert.ToHexString(preferred.AsSpan(25, preferred[24])), Hex(read.PreferredCid, read.PreferredCidLength));
            Assert.Equal(Convert.ToHexString(preferred.AsSpan(25 + preferred[24], 16)), Hex(read.PreferredToken, 16));
        }

        Assert.Equal(model.Chosen, read.ChosenVersion);
        Assert.Equal((uint)model.Available.Length, read.AvailableCount);
        for (int i = 0; i < model.Available.Length; i++)
        {
            Assert.Equal(model.Available[i], BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(read.AvailableVersions + 4 * i, 4)));
        }
    }

    /// <summary>One parameter: its identifier, its value's length, its value (shortest encodings).</summary>
    /// <param name="id">The identifier.</param>
    /// <param name="value">The value.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Encode(ulong id, byte[] value)
    {
        List<byte> o = new();
        QuicModel.PutVarint(o, id);
        QuicModel.PutVarint(o, (ulong)value.Length);
        o.AddRange(value);
        return [.. o];
    }

    /// <summary>A value's shortest encoding.</summary>
    /// <param name="value">The integer.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Varint(ulong value)
    {
        List<byte> o = new();
        QuicModel.PutVarint(o, value);
        return [.. o];
    }

    /// <summary>A version_information value: the chosen version, then the available ones, network order.</summary>
    /// <param name="versions">The chosen version first.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Versions(params uint[] versions)
    {
        byte[] o = new byte[versions.Length * 4];
        for (int i = 0; i < versions.Length; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(o.AsSpan(4 * i), versions[i]);
        }

        return o;
    }

    /// <summary>A preferred_address value whose connection ID has cid octets (its other fields fixed).</summary>
    /// <param name="cid">The ID's length as sent.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Preferred(int cid) =>
        [192, 0, 2, 1, 0x01, 0xbb, .. new byte[15], 1, 0x20, 0xfb, (byte)cid, .. Enumerable.Range(0, cid).Select(i => (byte)i), .. new byte[16]];

    /// <summary>A valid value for a known parameter, varied by a seed.</summary>
    /// <param name="id">The identifier.</param>
    /// <param name="seed">Varies integers and octets.</param>
    /// <returns>The value's octets.</returns>
    private static byte[] ValidValue(ulong id, int seed) => id switch
    {
        0x00 or 0x0f or 0x10 => Enumerable.Range(0, 8).Select(i => (byte)(i + seed)).ToArray(),
        0x02 => Enumerable.Range(0, 16).Select(i => (byte)(i * seed)).ToArray(),
        0x0c or 0x2ab2 => [],
        0x0d => Preferred(8),
        0x11 => Versions(1, 1, (uint)(0x0a0a0a0a + seed)),
        0x03 => Varint(1200UL + (ulong)seed),
        0x0e => Varint(2UL + (ulong)seed),
        _ => Varint((ulong)seed),
    };

    /// <summary>Sets an integer parameter's field by its identifier.</summary>
    /// <param name="p">The values.</param>
    /// <param name="id">0x01, 0x03-0x0b, 0x0e or 0x20.</param>
    /// <param name="value">The integer.</param>
    /// <exception cref="ArgumentOutOfRangeException">The identifier is not an integer parameter's.</exception>
    private static void SetInteger(ref QuicParams p, ulong id, ulong value)
    {
        switch (id)
        {
            case 0x01: p.MaxIdleTimeout = value; break;
            case 0x03: p.MaxUdpPayloadSize = value; break;
            case 0x04: p.InitialMaxData = value; break;
            case 0x05: p.InitialMaxStreamDataBidiLocal = value; break;
            case 0x06: p.InitialMaxStreamDataBidiRemote = value; break;
            case 0x07: p.InitialMaxStreamDataUni = value; break;
            case 0x08: p.InitialMaxStreamsBidi = value; break;
            case 0x09: p.InitialMaxStreamsUni = value; break;
            case 0x0a: p.AckDelayExponent = value; break;
            case 0x0b: p.MaxAckDelay = value; break;
            case 0x0e: p.ActiveConnectionIdLimit = value; break;
            case 0x20: p.MaxDatagramFrameSize = value; break;
            default: throw new ArgumentOutOfRangeException(nameof(id));
        }
    }

    /// <summary>
    /// A random valid set of parameters: each known one present or not, a random valid value, in a random order, with
    /// identifiers, lengths and integer values in randomly longer encodings; unknown and reserved parameters between them
    /// when asked.
    /// </summary>
    /// <param name="random">The source.</param>
    /// <param name="fromServer">Whether a server sends them (the server-only ones possible).</param>
    /// <param name="unknown">Whether unknown parameters are mixed in.</param>
    /// <returns>The encoding.</returns>
    private static byte[] RandomParameters(Random random, bool fromServer, bool unknown)
    {
        List<byte[]> parameters = new();

        void Put(List<byte> o, ulong value)
        {
            int size = QuicModel.VarintSize(value);
            int[] sizes = new[] { 1, 2, 4, 8 }.Where(s => s >= size).ToArray();
            QuicModel.PutVarint(o, value, random.Next(3) == 0 ? sizes[random.Next(sizes.Length)] : size);
        }

        byte[] Parameter(ulong id, byte[] value)
        {
            List<byte> o = new();
            Put(o, id);
            Put(o, (ulong)value.Length);
            o.AddRange(value);
            return [.. o];
        }

        byte[] Integer(ulong value)
        {
            List<byte> o = new();
            Put(o, value);
            return [.. o];
        }

        byte[] Bytes(int n) => Enumerable.Range(0, n).Select(_ => (byte)random.Next(256)).ToArray();

        foreach (ulong id in KnownIds)
        {
            if (random.Next(2) == 0 || (!fromServer && id is 0x00 or 0x02 or 0x0d or 0x10))
            {
                continue;
            }

            byte[] value = id switch
            {
                0x00 or 0x0f or 0x10 => Bytes(random.Next(21)),
                0x02 => Bytes(16),
                0x0c or 0x2ab2 => [],
                0x0d => [.. Bytes(24), (byte)random.Next(1, 21)],
                0x11 => [],
                0x03 => Integer((ulong)random.Next(1200, 65528)),
                0x08 or 0x09 => Integer((ulong)random.NextInt64(1L << 60) + (ulong)random.Next(2)),
                0x0a => Integer((ulong)random.Next(21)),
                0x0b => Integer((ulong)random.Next(1 << 14)),
                0x0e => Integer((ulong)random.Next(2, 1000)),
                _ => Integer(random.Next(4) == 0 ? QuicModel.VarintMax : (ulong)random.NextInt64(1L << 40)),
            };
            if (id == 0x0d)
            {
                value = [.. value, .. Bytes(value[24] + 16)];
            }
            else if (id == 0x11)
            {
                uint[] available = Enumerable.Range(0, random.Next(4)).Select(_ => (uint)random.Next(1, int.MaxValue)).ToArray();
                uint chosen = !fromServer || (available.Length > 0 && random.Next(2) == 0)
                    ? (available.Length > 0 ? available[random.Next(available.Length)] : 0)
                    : (uint)random.Next(1, int.MaxValue);
                if (chosen == 0)
                {
                    chosen = 1;
                    available = [1];
                }

                value = Versions([chosen, .. available]);
            }

            parameters.Add(Parameter(id, value));
        }

        if (unknown)
        {
            for (int u = random.Next(4); u > 0; u--)
            {
                ulong id = random.Next(3) switch
                {
                    0 => 31 * (ulong)random.Next(1000) + 27,
                    1 => (ulong)random.Next(0x12, 0x20),
                    _ => (ulong)random.NextInt64(0x21, long.MaxValue) & QuicModel.VarintMax,
                };
                if (QuicModel.ParameterBit(id) >= 0)
                {
                    continue;
                }

                parameters.Add(Parameter(id, Bytes(random.Next(12))));
            }
        }

        return [.. parameters.OrderBy(_ => random.Next()).SelectMany(p => p)];
    }

    /// <summary>One to three random mutations: a flip, a replacement, a cut, an insertion.</summary>
    /// <param name="random">The source.</param>
    /// <param name="input">The octets.</param>
    /// <returns>The mutated copy.</returns>
    private static byte[] Mutate(Random random, byte[] input)
    {
        List<byte> o = [.. input];
        int count = random.Next(1, 4);
        for (int i = 0; i < count && o.Count > 0; i++)
        {
            int at = random.Next(o.Count);
            switch (random.Next(4))
            {
                case 0:
                    o[at] ^= (byte)(1 << random.Next(8));
                    break;
                case 1:
                    o[at] = (byte)random.Next(256);
                    break;
                case 2:
                    o.RemoveRange(at, o.Count - at);
                    break;
                default:
                    o.Insert(at, (byte)random.Next(256));
                    break;
            }
        }

        return [.. o];
    }

    /// <summary>The hex of a fixed buffer's first octets.</summary>
    /// <param name="p">The buffer.</param>
    /// <param name="length">How many octets.</param>
    /// <returns>Their hex.</returns>
    private static string Hex(byte* p, int length) => Convert.ToHexString(new ReadOnlySpan<byte>(p, length));
}
