using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_quic_header, httpasm_quic_version_negotiation, httpasm_quic_retry and httpasm_quic_stateless_reset (RFC 9000
/// 5.2, 6, 10.3, 12.2, 17; RFC 9369 3.2; RFC 9368 2.1; RFC 8999 5-6) through the C ABI (M4 step 4a): RFC 9001's and RFC
/// 9369's own packets read; their Retries built octet for octet; coalesced packets walked; random headers of every kind,
/// and their mutations, read alike by the library and <see cref="QuicModel"/>; each builder's rules at their edges. Inputs
/// sit against a guard page.
/// </summary>
public sealed unsafe class QuicPacketTests
{
    /// <summary>QUIC version 2 (RFC 9369 3.1).</summary>
    private const uint V2 = 0x6b3343cf;

    /// <summary>The Destination Connection ID of the RFCs' client Initial (RFC 9001 A.2).</summary>
    private static readonly byte[] Dcid = Convert.FromHexString("8394c8f03e515708");

    /// <summary>The server's connection ID in the RFCs' examples (A.3, A.4).</summary>
    private static readonly byte[] ServerCid = Convert.FromHexString("f067a5502a4262b5");

    /// <summary>The two documents with their versions.</summary>
    /// <returns>(9001, 1) and (9369, 0x6b3343cf).</returns>
    public static TheoryData<int, uint> Versions() => new() { { 9001, 1 }, { 9369, V2 } };

    /// <summary>
    /// Appendix A's packets read as published: A.2's client Initial (its DCID, no SCID, no token, a Length of 1,182
    /// after an 18-octet header: 1,200 octets), A.3's server Initial (the server's SCID), A.4's Retry (the token "token",
    /// the tag after it), A.5's short header (no connection ID, the packet number at offset 1) - under both versions,
    /// RFC 9369's type bits mapped to the same kinds.
    /// </summary>
    /// <param name="rfc">9001 or 9369.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    [Requirement("RFC9369-3-1")]
    public void ReadsTheRfcsPackets(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        byte[] client = QuicVectors.Hex(QuicVectors.Artworks(rfc, "sample-client-initial")[3]);
        (int result, QuicHeaderView view, byte[] _) = Header(client, 8);
        Assert.Equal(0, result);
        Assert.Equal((version, (byte)0), (view.Version, view.Type));
        Assert.Equal(Convert.ToHexString(Dcid), Hex(view.Dcid, view.DcidLength));
        Assert.Equal(0, view.ScidLength);
        Assert.Equal(0UL, view.TokenLength);
        Assert.Equal(18UL, view.PnOffset);
        Assert.Equal(1200UL, view.Length);
        Assert.Equal(1200, client.Length);

        byte[] server = QuicVectors.Hex(QuicVectors.Artworks(rfc, "server-initial")[3]);
        (result, view, _) = Header(server, 8);
        Assert.Equal(0, result);
        Assert.Equal((version, (byte)0, (byte)0), (view.Version, view.Type, view.DcidLength));
        Assert.Equal(Convert.ToHexString(ServerCid), Hex(view.Scid, view.ScidLength));
        Assert.Equal((ulong)server.Length, view.Length);

        byte[] retry = QuicVectors.Hex(QuicVectors.Artworks(rfc, "retry")[0]);
        (result, view, _) = Header(retry, 8);
        Assert.Equal(0, result);
        Assert.Equal((version, (byte)4), (view.Version, view.Type));
        Assert.Equal("token", System.Text.Encoding.ASCII.GetString(new ReadOnlySpan<byte>(view.Token, (int)view.TokenLength)));
        Assert.Equal((ulong)retry.Length, view.Length);

        byte[] shortHeader = QuicVectors.Assignments(QuicVectors.Artworks(rfc, "chacha20-poly1305-short-header-packet")[3])["packet"];
        (result, view, _) = Header(shortHeader, 0);
        Assert.Equal(0, result);
        Assert.Equal((0u, (byte)3, (byte)0), (view.Version, view.Type, view.DcidLength));
        Assert.Equal(1UL, view.PnOffset);
        Assert.Equal((ulong)shortHeader.Length, view.Length);
    }

    /// <summary>
    /// A.4's Retry built from A.2's client Initial - the server's connection ID f067a5502a4262b5 and the token "token" -
    /// octet for octet under both versions (the version's Retry type bits, the four unused bits set as the examples set
    /// them, the client's empty SCID as the DCID, the tag over the client's DCID); it verifies, and reads back as a Retry.
    /// </summary>
    /// <param name="rfc">9001 or 9369.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    [Requirement("RFC9000-17.2.5-3", "RFC9000-17.2.5.1-2#3", "RFC9369-4.1-2#1")]
    public void BuildsTheRfcsRetry(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        byte[] client = QuicVectors.Hex(QuicVectors.Artworks(rfc, "sample-client-initial")[3]);
        byte[] expected = QuicVectors.Hex(QuicVectors.Artworks(rfc, "retry")[0]);
        (int result, QuicHeaderView received, byte[] pinned) = Header(client, 8);
        Assert.Equal(0, result);
        Assert.Equal(version, received.Version);
        byte[] built = Retry(received, ServerCid, "token"u8.ToArray(), 256);
        GC.KeepAlive(pinned);
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(built));
        fixed (byte* o = Dcid, r = built)
        {
            Assert.Equal(0, Native.QuicRetryVerify(version, o, (nuint)Dcid.Length, r, (nuint)built.Length));
        }
    }

    /// <summary>
    /// Coalesced packets (RFC 9000 12.2): an Initial, a Handshake and a 1-RTT packet in one datagram, under both versions,
    /// each found where the one before ended (view.length), the 1-RTT one taking the datagram's rest; a 0-RTT packet between
    /// them read too; a Length one past the datagram drops the packet.
    /// </summary>
    /// <param name="rfc">9001 or 9369 (the version's type bits).</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    [Requirement("RFC9000-12.2-2", "RFC9000-12.2-5#1")]
    public void WalksCoalescedPackets(int rfc, uint version)
    {
        Platform.RequireLinuxX64();
        _ = rfc;
        byte[] cid = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] initial = Long(version, 0, cid, [9, 9], token: [0xaa, 0xbb], payloadLength: 40);
        byte[] early = Long(version, 1, cid, [9, 9], token: null, payloadLength: 30);
        byte[] handshake = Long(version, 2, cid, [9, 9], token: null, payloadLength: 50);
        byte[] oneRtt = [0x40, .. cid, .. new byte[33]];
        byte[] datagram = [.. initial, .. early, .. handshake, .. oneRtt];
        int at = 0;
        int[] kinds = [0, 1, 2, 3];
        int[] lengths = [initial.Length, early.Length, handshake.Length, oneRtt.Length];
        for (int i = 0; i < 4; i++)
        {
            (int result, QuicHeaderView view, _) = Header(datagram.AsSpan(at).ToArray(), 8);
            Assert.Equal(0, result);
            Assert.Equal(kinds[i], view.Type);
            Assert.Equal((ulong)lengths[i], view.Length);
            Assert.Equal(Convert.ToHexString(cid), Hex(view.Dcid, view.DcidLength));
            at += (int)view.Length;
        }

        Assert.Equal(datagram.Length, at);
        byte[] over = Long(version, 2, cid, [9], token: null, payloadLength: 20);
        Assert.Equal(-1, Header(over.AsSpan(0, over.Length - 1).ToArray(), 8).Result);
    }

    /// <summary>
    /// Random headers of every kind - versions 1 and 2 (every packet type, random IDs of 0-20 octets, tokens, Lengths in
    /// random encodings), Version Negotiation, unknown versions with IDs up to 255 octets, short headers for our IDs of 0-20
    /// octets - each read alike by the library and the model, then mutated (flips, replacements, cuts, insertions) and read
    /// alike again: 20,000 in all.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2-3.12.1#2", "RFC9000-17.2-3.16.1#2", "RFC9000-17.2-3.12.1#3", "RFC9000-17.2-3.16.1#3")]
    public void ReadsHeadersAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        Random random = new(4301);
        for (int i = 0; i < 10000; i++)
        {
            int cidLength = random.Next(24);           // 21-23: lengths the reader refuses
            byte[] packet = RandomPacket(random, cidLength);
            Compare(packet, cidLength);
            Compare(Mutate(random, packet), cidLength);
        }

        void Compare(byte[] packet, int cidLength)
        {
            QuicModel.Header? model = QuicModel.ReadHeader(packet, cidLength);
            (int result, QuicHeaderView view, _) = Header(packet, cidLength);
            Assert.True((model is null ? -1 : 0) == result, $"{result} for {Convert.ToHexString(packet)}");
            if (model is null)
            {
                return;
            }

            Assert.Equal((model.Version, model.Type), (view.Version, (int)view.Type));
            Assert.Equal(packet[0], view.First);
            Assert.Equal(Convert.ToHexString(model.Dcid), Hex(view.Dcid, view.DcidLength));
            Assert.Equal(Convert.ToHexString(model.Scid), Hex(view.Scid, view.ScidLength));
            Assert.Equal(Convert.ToHexString(model.Token), Hex(view.Token, (int)view.TokenLength));
            Assert.Equal((ulong)model.Length, view.Length);
            Assert.Equal((ulong)model.PnOffset, view.PnOffset);
        }
    }

    /// <summary>
    /// Connection ID lengths (RFC 9000 17.2): 20 octets read and 21 dropped in versions 1 and 2, both IDs; 255 octets
    /// read in a version the library does not speak - and in Version Negotiation - so a server can answer it; our own
    /// length over 20 refused for any packet (a caller's mistake: no version 1 or 2 endpoint issues one).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2-3.12.1#1", "RFC9000-17.2-3.12.1#2", "RFC9000-17.2-3.12.1#3", "RFC9000-17.2-3.16.1#1",
        "RFC9000-17.2-3.16.1#2", "RFC9000-17.2-3.16.1#3")]
    public void CapsConnectionIdsAt20InVersions1And2()
    {
        Platform.RequireLinuxX64();
        foreach (uint version in new uint[] { 1, V2 })
        {
            Assert.Equal(0, Header(Long(version, 2, new byte[20], new byte[20], null, 20), 8).Result);
            Assert.Equal(-1, Header(Long(version, 2, new byte[21], [], null, 20), 8).Result);
            Assert.Equal(-1, Header(Long(version, 2, [], new byte[21], null, 20), 8).Result);
        }

        foreach (uint version in new uint[] { 0, 0x1a2a3a4a, 0xff00001d })
        {
            byte[] packet = [0xc0, .. BigEndian(version), 255, .. new byte[255], 255, .. new byte[255], 0, 0, 0, 1];
            (int result, QuicHeaderView view, _) = Header(packet, 8);
            Assert.Equal(0, result);
            Assert.Equal(version == 0 ? 5 : 6, view.Type);
            Assert.Equal((255, 255), (view.DcidLength, view.ScidLength));
        }

        Assert.Equal(-1, Header([0x40, .. new byte[40]], 21).Result);
        Assert.Equal(-1, Header(Long(1, 2, new byte[8], [], null, 20), 21).Result);   // refused whatever the form
        Assert.Equal(0, Header([0x40, .. new byte[40]], 20).Result);
    }

    /// <summary>
    /// A Version Negotiation packet for a client's packet in an unknown version: the first octet's form bit and 0x40 set
    /// (17.2.1-5#2) and its other bits from random, Version 0 (17.2.1-6), the client's SCID as the DCID and its DCID as the
    /// SCID (17.2.1-7, RFC 8999 6-7), every offered version in network order (RFC9368-2.1-1#1) and a reserved one,
    /// 0x?a?a?a?a (RFC9368-2.1-1#2, RFC 9000 6.3); it reads back as a Version Negotiation. (4a-2) A version 1 Initial
    /// to a server offering version 2 alone is answered too. Refused: for a Version Negotiation (6.1-1), for a version
    /// offered, for a packet that starts no connection (a Handshake packet), for a datagram under 1,200 octets
    /// (5.2.2-1#3), with no version or more than 256, without room.
    /// (M4 step 12a) The reserved version listed is RFC 9000 15-6's and 15-7#2's MAY, taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2.1-5#2", "RFC9000-17.2.1-6", "RFC9000-17.2.1-7#1", "RFC9000-17.2.1-7#2", "RFC8999-6-7#1", "RFC8999-6-7#2",
        "RFC9368-2.1-1#1", "RFC9368-2.1-1#2", "RFC9000-6.3-2#1", "RFC9000-6.1-1", "RFC9000-5.2.2-1#1", "RFC9000-5.2.2-1#3")]
    [Requirement("RFC9000-15-6", "RFC9000-15-7#2")]
    public void AnswersAnUnknownVersionWithVersionNegotiation()
    {
        Platform.RequireLinuxX64();
        byte[] dcid = Enumerable.Range(1, 30).Select(i => (byte)i).ToArray();
        byte[] scid = [0xee, 0xdd];
        byte[] first = [0xc0, .. BigEndian(0x1a2a3a4a), (byte)dcid.Length, .. dcid, (byte)scid.Length, .. scid];
        byte[] datagram = [.. first, .. new byte[1200 - first.Length]];
        (int result, QuicHeaderView received, byte[] pinned) = Header(datagram, 8);
        Assert.Equal(0, result);
        Assert.Equal(6, received.Type);
        uint[] offered = [1, V2];
        foreach (uint random in new uint[] { 0, 0xffffffff, 0x12345678 })
        {
            byte[] vn = VersionNegotiation(received, datagram.Length, offered, random, 512);
            Assert.Equal(0xc0 | (int)(random & 0x3f), vn[0]);
            Assert.Equal(0u, BinaryPrimitives.ReadUInt32BigEndian(vn.AsSpan(1)));
            Assert.Equal(Convert.ToHexString([(byte)scid.Length, .. scid, (byte)dcid.Length, .. dcid]),
                Convert.ToHexString(vn.AsSpan(5, 2 + scid.Length + dcid.Length)));
            int list = 5 + 2 + scid.Length + dcid.Length;
            Assert.Equal(list + 12, vn.Length);
            Assert.Equal(1u, BinaryPrimitives.ReadUInt32BigEndian(vn.AsSpan(list)));
            Assert.Equal(V2, BinaryPrimitives.ReadUInt32BigEndian(vn.AsSpan(list + 4)));
            uint reserved = BinaryPrimitives.ReadUInt32BigEndian(vn.AsSpan(list + 8));
            Assert.Equal(0x0a0a0a0au, reserved & 0x0f0f0f0f);
            Assert.Equal(random & 0xf0f0f0f0, reserved & 0xf0f0f0f0);
            (int back, QuicHeaderView view, _) = Header(vn, 8);
            Assert.Equal(0, back);
            Assert.Equal(5, view.Type);
        }

        GC.KeepAlive(pinned);
        Assert.Equal(-1, VersionNegotiationRaw(received, 1200, offered, 0, 512, count: 0));
        Assert.Equal(-1, VersionNegotiationRaw(received, 1200, new uint[257], 0, 4096, count: 257));
        uint[] many = [.. Enumerable.Range(1, 256).Select(i => (uint)i)];
        Assert.Equal(5 + 2 + scid.Length + dcid.Length + 4 * 257, VersionNegotiationRaw(received, 1200, many, 0, 4096, count: 256));
        int size = 5 + 2 + scid.Length + dcid.Length + 12;
        for (int capacity = 0; capacity < size; capacity++)
        {
            Assert.Equal(-1, VersionNegotiationRaw(received, 1200, offered, 0, capacity, count: 2));
        }

        Assert.Equal(size, VersionNegotiationRaw(received, 1200, offered, 0, size, count: 2));

        // Not for a small datagram, a Version Negotiation, a version offered, or a packet that starts no connection.
        Assert.Equal(-1, VersionNegotiationRaw(received, 1199, offered, 0, 512, count: 2));
        Assert.Equal(-1, VersionNegotiationRaw(received, 1200, [0x1a2a3a4a, 1], 0, 512, count: 2));
        byte[] vnPacket = VersionNegotiation(received, 1200, offered, 7, 512);
        (_, QuicHeaderView vnView, byte[] p2) = Header([.. vnPacket, .. new byte[1300]], 8);
        Assert.Equal(-1, VersionNegotiationRaw(vnView, 1300 + vnPacket.Length, offered, 0, 512, count: 2));
        byte[] v1Initial = [.. Long(1, 0, dcid.AsSpan(0, 20).ToArray(), scid, [], 1180)];
        (_, QuicHeaderView initialView, byte[] p3) = Header(v1Initial, 8);
        Assert.Equal(0, initialView.Type);
        Assert.Equal(-1, VersionNegotiationRaw(initialView, v1Initial.Length, offered, 0, 512, count: 2));
        byte[] answer = VersionNegotiation(initialView, v1Initial.Length, [V2], 7, 512);
        Assert.Equal(V2, BinaryPrimitives.ReadUInt32BigEndian(answer.AsSpan(5 + 2 + scid.Length + 20)));
        byte[] v1Handshake = [.. Long(1, 2, dcid.AsSpan(0, 20).ToArray(), scid, [], 1180)];
        (_, QuicHeaderView handshakeView, byte[] p4) = Header(v1Handshake, 8);
        Assert.Equal(2, handshakeView.Type);
        Assert.Equal(-1, VersionNegotiationRaw(handshakeView, v1Handshake.Length, [V2], 0, 512, count: 1));
        GC.KeepAlive(p2);
        GC.KeepAlive(p3);
        GC.KeepAlive(p4);
    }

    /// <summary>
    /// A Retry's refusals (RFC 9000 17.2.5): for a Handshake or a 1-RTT packet (an Initial's or a 0-RTT's alone:
    /// 17.2.5.1-3#1), with an SCID equal to the client's DCID (17.2.5.1-2#1) - the empty pair included - an empty token
    /// (a client discards it: 17.2.5.2-2#2), an SCID over 20 octets, without room; a 0-RTT packet answered, the Retry's
    /// own version kept (RFC9369-4.1-2#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2.5.1-2#1", "RFC9000-17.2.5.1-3#1", "RFC9000-17.2.5.2-2#2", "RFC9369-4.1-2#1")]
    public void RefusesARetryItMayNotSend()
    {
        Platform.RequireLinuxX64();
        byte[] cid = [1, 2, 3, 4, 5, 6, 7, 8];
        foreach (uint version in new uint[] { 1, V2 })
        {
            (_, QuicHeaderView initial, byte[] p1) = Header(Long(version, 0, cid, [5, 5], [], 1180), 8);
            (_, QuicHeaderView early, byte[] p2) = Header(Long(version, 1, cid, [5, 5], null, 100), 8);
            (_, QuicHeaderView handshake, byte[] p3) = Header(Long(version, 2, cid, [5, 5], null, 100), 8);
            (_, QuicHeaderView oneRtt, byte[] p4) = Header([0x40, .. cid, .. new byte[30]], 8);
            byte[] token = [1, 2, 3];
            Assert.True(RetryRaw(initial, [9, 9], token, 512) > 0);
            byte[] fromEarly = Retry(early, [9, 9], token, 512);
            (_, QuicHeaderView view, _) = Header(fromEarly, 8);
            Assert.Equal((version, (byte)4), (view.Version, view.Type));
            Assert.Equal(-1, RetryRaw(handshake, [9, 9], token, 512));
            Assert.Equal(-1, RetryRaw(oneRtt, [9, 9], token, 512));
            Assert.Equal(-1, RetryRaw(initial, cid, token, 512));
            Assert.Equal(-1, RetryRaw(initial, [9, 9], [], 512));
            Assert.Equal(-1, RetryRaw(initial, new byte[21], token, 512));
            Assert.True(RetryRaw(initial, Enumerable.Range(0x40, 20).Select(i => (byte)i).ToArray(), token, 512) > 0);   // 20 octets: the most
            byte[] full = Retry(initial, [9, 9], token, 512);
            for (int capacity = 0; capacity < full.Length; capacity++)
            {
                Assert.Equal(-1, RetryRaw(initial, [9, 9], token, capacity));
            }

            (_, QuicHeaderView empty, byte[] p5) = Header(Long(version, 0, [], [5], [], 1180), 8);
            Assert.Equal(-1, RetryRaw(empty, [], token, 512));
            Assert.True(RetryRaw(empty, [1], token, 512) > 0);

            // A token length past what a size can add up to (refused before the token is read: its pointer is a
            // three-octet array), and a Retry too long for its tag's pseudo-packet (RFC 9001 5.8: 4,096 octets with the
            // ODCID - httpasm_quic_retry_tag refuses it).
            fixed (byte* s = new byte[] { 9, 9 }, t = token)
            {
                byte[] room = new byte[64];
                fixed (byte* o = room)
                {
                    Assert.Equal(-1, Native.QuicRetry(&initial, s, 2, t, nuint.MaxValue, o, 64));
                    ulong carry = ulong.MaxValue - (ulong)(initial.ScidLength + 2) - 5;
                    Assert.Equal(-1, Native.QuicRetry(&initial, s, 2, t, (nuint)carry, o, 64));
                }
            }

            // The pseudo-packet: 1 + the ODCID (8) + the Retry before its tag (11 + the token): 4,096 at most, so a
            // 4,076-octet token is the longest.
            byte[] longToken = new byte[4077];
            byte[] big = new byte[8192];
            fixed (byte* s = new byte[] { 9, 9 }, t = longToken, o = big)
            {
                Assert.Equal(-1, Native.QuicRetry(&initial, s, 2, t, (nuint)longToken.Length, o, (nuint)big.Length));
                Assert.True(Native.QuicRetry(&initial, s, 2, t, (nuint)(longToken.Length - 1), o, (nuint)big.Length) > 0);
            }

            GC.KeepAlive((p1, p2, p3, p4, p5));
        }
    }

    /// <summary>
    /// A Stateless Reset for datagrams of 22 to 1,500 octets: always smaller than what it answers (10.3.3-2), one octet
    /// smaller up to 43 (10.3-11#2), from 43 to the datagram less one (1,200 at most) above that, never three times larger
    /// (10.3-13); a short header's 0b01 first (10.3-15#1); the unpredictable octets the random source's (10.3-9); the token
    /// last. Refused for 21 octets or fewer, without room, when the random source fails.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3.3-2", "RFC9000-10.3-11#2", "RFC9000-10.3-13", "RFC9000-10.3-15#1", "RFC9000-10.3-9", "RFC9000-10.3-1")]
    public void SendsAStatelessResetSmallerThanWhatItAnswers()
    {
        Platform.RequireLinuxX64();
        byte[] token = Enumerable.Range(0x30, 16).Select(i => (byte)i).ToArray();
        HashSet<int> sizes = new();
        for (int received = 22; received <= 1500; received += received < 120 ? 1 : 37)
        {
            for (int trial = 0; trial < 4; trial++)
            {
                byte[] reset = Reset(token, received, 1500, out long result);
                Assert.Equal(reset.Length, result);
                Assert.True(reset.Length < received && reset.Length >= 21, $"{reset.Length} for {received}");
                if (received <= 43)
                {
                    Assert.Equal(received - 1, reset.Length);
                }
                else
                {
                    Assert.InRange(reset.Length, 43, Math.Min(received - 1, 1200));
                    sizes.Add(reset.Length);
                }

                Assert.Equal(0x40, reset[0] & 0xc0);
                Assert.Equal(Convert.ToHexString(token), Convert.ToHexString(reset.AsSpan(reset.Length - 16)));
                Assert.True(reset.AsSpan(1, reset.Length - 17).ToArray().Any(b => b != 0) || reset.Length - 17 < 4);
            }
        }

        Assert.True(sizes.Count > 50, $"{sizes.Count} sizes");             // the size itself varies
        Assert.Equal(-1, ResetRaw(token, 21, 1500, fail: false));
        Assert.Equal(-1, ResetRaw(token, 0, 1500, fail: false));
        Assert.Equal(-1, ResetRaw(token, 30, 28, fail: false));
        Assert.Equal(29, ResetRaw(token, 30, 29, fail: false));
        Assert.Equal(-1, ResetRaw(token, 30, 1500, fail: true));
        Assert.Equal(-1, ResetRaw(token, 300, 1500, fail: true));
        Assert.Equal(-1, ResetFailingOnce(token, 300, 1500));            // the size's draw failing alone refuses it too
        Assert.Equal(-1, ResetFailingOnce(token, 30, 1500));             // (no size drawn up to 43: its one draw, the fill, fails)
    }

    /// <summary>A short header, a Version Negotiation and an Initial cut at every length short of their headers: dropped
    /// (-1) exactly where the model drops them.</summary>
    [Fact]
    [Requirement("RFC9000-10.3-14")]
    public void DropsAHeaderCutShort()
    {
        Platform.RequireLinuxX64();
        byte[][] packets =
        [
            Long(1, 0, [1, 2, 3, 4], [5, 6], [7, 8, 9], 40),
            Long(V2, 2, new byte[20], new byte[20], null, 300),
            [0xc0, 0, 0, 0, 0, 3, 1, 2, 3, 2, 4, 5, 0, 0, 0, 1],
            [0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ];
        foreach (byte[] packet in packets)
        {
            for (int cut = 0; cut <= packet.Length; cut++)
            {
                byte[] part = packet.AsSpan(0, cut).ToArray();
                int expected = QuicModel.ReadHeader(part, 8) is null ? -1 : 0;
                Assert.True(expected == Header(part, 8).Result, $"cut {cut} of {Convert.ToHexString(packet)}");
            }
        }
    }

    /// <summary>Reads a header placed against a guard page; the view's pointers are rebased onto a pinned copy.</summary>
    /// <param name="packet">The octets from the packet's start (at most a page).</param>
    /// <param name="cidLength">Our connection IDs' length.</param>
    /// <returns>The reader's answer, the view, and the pinned copy it points into.</returns>
    private static (int Result, QuicHeaderView View, byte[] Pinned) Header(byte[] packet, int cidLength)
    {
        using GuardedBuffer guarded = new();
        byte* start = guarded.AtPageEnd(packet);
        QuicHeaderView view;
        int result = Native.QuicHeader(start, (nuint)packet.Length, (nuint)cidLength, &view);
        byte[] copy = PinnedCopies.Of(packet);
        fixed (byte* c = copy)
        {
            if (view.Dcid != null)
            {
                view.Dcid = c + (view.Dcid - start);
            }

            if (view.Scid != null)
            {
                view.Scid = c + (view.Scid - start);
            }

            if (view.Token != null)
            {
                view.Token = c + (view.Token - start);
            }
        }

        return (result, view, copy);
    }

    /// <summary>Builds a Retry, asserting it succeeds.</summary>
    /// <param name="received">The client packet's view.</param>
    /// <param name="scid">Our connection ID.</param>
    /// <param name="token">The token.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>The Retry.</returns>
    private static byte[] Retry(QuicHeaderView received, byte[] scid, byte[] token, int capacity)
    {
        byte[] output = new byte[capacity];
        fixed (byte* s = scid, t = token, o = output)
        {
            long written = Native.QuicRetry(&received, s, (nuint)scid.Length, t, (nuint)token.Length, o, (nuint)capacity);
            Assert.True(written > 0, $"retry {written}");
            return output.AsSpan(0, (int)written).ToArray();
        }
    }

    /// <summary>Builds a Retry into exactly capacity octets against a guard page.</summary>
    /// <param name="received">The client packet's view.</param>
    /// <param name="scid">Our connection ID.</param>
    /// <param name="token">The token.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>The builder's answer.</returns>
    private static long RetryRaw(QuicHeaderView received, byte[] scid, byte[] token, int capacity)
    {
        using GuardedBuffer guarded = new();
        byte* output = guarded.AtPageEnd(new byte[capacity]);
        fixed (byte* s = scid, t = token)
        {
            return Native.QuicRetry(&received, s, (nuint)scid.Length, t, (nuint)token.Length, output, (nuint)capacity);
        }
    }

    /// <summary>Builds a Version Negotiation packet, asserting it succeeds.</summary>
    /// <param name="received">The client packet's view.</param>
    /// <param name="size">Its datagram's octets.</param>
    /// <param name="versions">The versions offered.</param>
    /// <param name="random">The randomness.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>The packet.</returns>
    private static byte[] VersionNegotiation(QuicHeaderView received, int size, uint[] versions, uint random, int capacity)
    {
        byte[] output = new byte[capacity];
        fixed (uint* v = versions)
        fixed (byte* o = output)
        {
            long written = Native.QuicVersionNegotiation(&received, (nuint)size, v, (nuint)versions.Length, random, o, (nuint)capacity);
            Assert.True(written > 0, $"version negotiation {written}");
            return output.AsSpan(0, (int)written).ToArray();
        }
    }

    /// <summary>Builds a Version Negotiation packet into exactly capacity octets against a guard page.</summary>
    /// <param name="received">The client packet's view.</param>
    /// <param name="size">Its datagram's octets.</param>
    /// <param name="versions">The versions offered.</param>
    /// <param name="random">The randomness.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="count">How many versions to pass.</param>
    /// <returns>The builder's answer.</returns>
    private static long VersionNegotiationRaw(QuicHeaderView received, int size, uint[] versions, uint random, int capacity, int count)
    {
        using GuardedBuffer guarded = new();
        byte* output = guarded.AtPageEnd(new byte[Math.Min(capacity, GuardedBuffer.PageSize)]);
        fixed (uint* v = versions)
        {
            return Native.QuicVersionNegotiation(&received, (nuint)size, v, (nuint)count, random, output, (nuint)capacity);
        }
    }

    /// <summary>A counter the deterministic random source advances, so resets differ from one another.</summary>
    private static long randomCounter;

    /// <summary>A random source (httpasm_tls_random_fn) filling with a hashed counter; never fails.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="output">Receives the octets.</param>
    /// <param name="length">How many.</param>
    /// <returns>0.</returns>
    [UnmanagedCallersOnly]
    private static int FillRandom(void* context, byte* output, nuint length)
    {
        _ = context;
        ulong state = (ulong)Interlocked.Increment(ref randomCounter) * 0x9E3779B97F4A7C15UL;
        for (nuint i = 0; i < length; i++)
        {
            state ^= state >> 29;
            state *= 0xBF58476D1CE4E5B9UL;
            state ^= state >> 32;
            output[i] = (byte)state;
        }

        return 0;
    }

    /// <summary>A random source that always fails.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="output">Untouched.</param>
    /// <param name="length">Unused.</param>
    /// <returns>-1.</returns>
    [UnmanagedCallersOnly]
    private static int FailRandom(void* context, byte* output, nuint length)
    {
        _ = context;
        _ = length;
        _ = output;
        return -1;
    }

    /// <summary>
    /// A random source that fails its first call and serves the later ones, counting calls in the int at context - so a
    /// reset whose size is drawn first (a datagram over 43 octets) meets the failure at that draw, not at the fill.
    /// </summary>
    /// <param name="context">An int counting the calls.</param>
    /// <param name="output">Receives the octets (from the second call on).</param>
    /// <param name="length">How many.</param>
    /// <returns>-1 on the first call, 0 after.</returns>
    [UnmanagedCallersOnly]
    private static int FailFirst(void* context, byte* output, nuint length)
    {
        int* calls = (int*)context;
        if ((*calls)++ == 0)
        {
            return -1;
        }

        for (nuint i = 0; i < length; i++)
        {
            output[i] = (byte)(i * 31 + 7);
        }

        return 0;
    }

    /// <summary>Builds a stateless reset into exactly capacity octets against a guard page, its first random draw failing.</summary>
    /// <param name="token">The token.</param>
    /// <param name="received">The datagram's octets.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>The builder's answer.</returns>
    private static long ResetFailingOnce(byte[] token, int received, int capacity)
    {
        using GuardedBuffer guarded = new();
        byte* output = guarded.AtPageEnd(new byte[capacity]);
        int calls = 0;
        fixed (byte* t = token)
        {
            return Native.QuicStatelessReset(t, (nuint)received, &FailFirst, &calls, output, (nuint)capacity);
        }
    }

    /// <summary>Builds a stateless reset with the working random source.</summary>
    /// <param name="token">The token.</param>
    /// <param name="received">The datagram's octets.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="result">The builder's answer.</param>
    /// <returns>The reset's octets (empty when refused).</returns>
    private static byte[] Reset(byte[] token, int received, int capacity, out long result)
    {
        byte[] output = new byte[capacity];
        fixed (byte* t = token, o = output)
        {
            result = Native.QuicStatelessReset(t, (nuint)received, &FillRandom, null, o, (nuint)capacity);
        }

        return result > 0 ? output.AsSpan(0, (int)result).ToArray() : [];
    }

    /// <summary>Builds a stateless reset into exactly capacity octets against a guard page.</summary>
    /// <param name="token">The token.</param>
    /// <param name="received">The datagram's octets.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="fail">Whether the random source fails.</param>
    /// <returns>The builder's answer.</returns>
    private static long ResetRaw(byte[] token, int received, int capacity, bool fail)
    {
        using GuardedBuffer guarded = new();
        byte* output = guarded.AtPageEnd(new byte[capacity]);
        fixed (byte* t = token)
        {
            return fail
                ? Native.QuicStatelessReset(t, (nuint)received, &FailRandom, null, output, (nuint)capacity)
                : Native.QuicStatelessReset(t, (nuint)received, &FillRandom, null, output, (nuint)capacity);
        }
    }

    /// <summary>
    /// A long header packet of version 1 or 2: the first octet with the version's type bits (and the fixed bit), the
    /// IDs, an Initial's token, a Length (shortest encoding) and that many octets of "packet number and payload".
    /// </summary>
    /// <param name="version">1 or 0x6b3343cf.</param>
    /// <param name="type">0 Initial, 1 0-RTT, 2 Handshake.</param>
    /// <param name="dcid">The Destination Connection ID.</param>
    /// <param name="scid">The Source Connection ID.</param>
    /// <param name="token">An Initial's token (null for the others).</param>
    /// <param name="payloadLength">The Length field's value.</param>
    /// <returns>The packet.</returns>
    private static byte[] Long(uint version, int type, byte[] dcid, byte[] scid, byte[]? token, int payloadLength)
    {
        int bits = version == 1 ? type : (type + 1) & 3;
        List<byte> o = [(byte)(0xc0 | (bits << 4)), .. BigEndian(version), (byte)dcid.Length, .. dcid, (byte)scid.Length, .. scid];
        if (type == 0)
        {
            QuicModel.PutVarint(o, (ulong)(token?.Length ?? 0));
            o.AddRange(token ?? []);
        }

        QuicModel.PutVarint(o, (ulong)payloadLength);
        o.AddRange(new byte[payloadLength]);
        return [.. o];
    }

    /// <summary>A random packet start of any kind (its payload short), for the model comparison.</summary>
    /// <param name="random">The source.</param>
    /// <param name="cidLength">Our connection IDs' length (short headers).</param>
    /// <returns>The octets.</returns>
    private static byte[] RandomPacket(Random random, int cidLength)
    {
        byte[] Bytes(int n) => Enumerable.Range(0, n).Select(_ => (byte)random.Next(256)).ToArray();
        switch (random.Next(5))
        {
            case 0:
                return [(byte)(0x40 | random.Next(64)), .. Bytes(cidLength + random.Next(60))];
            case 1:
            {
                uint version = random.Next(2) == 0 ? 1 : V2;
                int type = random.Next(3);
                List<byte> o = new();
                int bits = version == 1 ? type : (type + 1) & 3;
                o.Add((byte)(0xc0 | (bits << 4) | random.Next(16)));
                o.AddRange(BigEndian(version));
                foreach (int n in new[] { random.Next(21), random.Next(21) })
                {
                    o.Add((byte)n);
                    o.AddRange(Bytes(n));
                }

                if (type == 0)
                {
                    int t = random.Next(20);
                    QuicModel.PutVarint(o, (ulong)t, Longer(random, (ulong)t));
                    o.AddRange(Bytes(t));
                }

                int length = random.Next(80);
                QuicModel.PutVarint(o, (ulong)length, Longer(random, (ulong)length));
                o.AddRange(Bytes(length + random.Next(3) * random.Next(20)));
                return [.. o];
            }

            case 2:
            {
                uint version = random.Next(2) == 0 ? 1 : V2;
                int bits = version == 1 ? 3 : 0;
                List<byte> o = [(byte)(0xc0 | (bits << 4) | random.Next(16)), .. BigEndian(version)];
                foreach (int n in new[] { random.Next(21), random.Next(21) })
                {
                    o.Add((byte)n);
                    o.AddRange(Bytes(n));
                }

                o.AddRange(Bytes(random.Next(40)));
                return [.. o];
            }

            case 3:
            {
                List<byte> o = [(byte)(0x80 | random.Next(128)), 0, 0, 0, 0];
                foreach (int n in new[] { random.Next(256), random.Next(256) })
                {
                    o.Add((byte)n);
                    o.AddRange(Bytes(n));
                }

                o.AddRange(Bytes(4 * random.Next(5)));
                return [.. o];
            }

            default:
            {
                uint version = (uint)random.Next(2, int.MaxValue);
                List<byte> o = [(byte)(0x80 | random.Next(128)), .. BigEndian(version)];
                foreach (int n in new[] { random.Next(256), random.Next(256) })
                {
                    o.Add((byte)n);
                    o.AddRange(Bytes(n));
                }

                o.AddRange(Bytes(random.Next(40)));
                return [.. o];
            }
        }
    }

    /// <summary>A random encoding length for value: its shortest, or any longer one (legal for a field: RFC 9000 16).</summary>
    /// <param name="random">The source.</param>
    /// <param name="value">The integer.</param>
    /// <returns>1, 2, 4 or 8, never too short for value.</returns>
    private static int Longer(Random random, ulong value)
    {
        int[] sizes = new[] { 1, 2, 4, 8 }.Where(s => s >= QuicModel.VarintSize(value)).ToArray();
        return sizes[random.Next(sizes.Length)];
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

    /// <summary>A 32-bit value in network order.</summary>
    /// <param name="value">The value.</param>
    /// <returns>Its four octets.</returns>
    private static byte[] BigEndian(uint value)
    {
        byte[] o = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(o, value);
        return o;
    }

    /// <summary>The hex of octets at a pointer (empty for none).</summary>
    /// <param name="p">The octets.</param>
    /// <param name="length">How many.</param>
    /// <returns>Their hex.</returns>
    private static string Hex(byte* p, int length) => p == null || length == 0 ? "" : Convert.ToHexString(new ReadOnlySpan<byte>(p, length));
}
