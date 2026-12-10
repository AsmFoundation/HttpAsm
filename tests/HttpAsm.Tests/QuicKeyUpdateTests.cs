// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's key update (M4 step 4d; RFC 9001 6, quic/quic_rekey.asm): ours on request and before AES-GCM's
/// confidentiality limit, the peer's followed - both directions moving together, the Key Phase bit flipping -, the
/// previous read generation kept three PTOs for late packets and then wiped, the rules on when an update may go, the
/// checks RFC 9001's MAYs offer (consecutive updates, an acknowledgment under older keys than what it names), and the
/// integrity limit across every key. Each packet crosses the tests' wire, which reads every generation (QuicWire.Read),
/// or is forged under the peer's real secrets of the generation a test names.
/// </summary>
public sealed unsafe class QuicKeyUpdateTests
{
    /// <summary>KEY_UPDATE_ERROR (RFC 9001 6, RFC 9000 20.1).</summary>
    private const ulong KeyUpdateError = 0x0e;

    /// <summary>AEAD_LIMIT_REACHED (RFC 9001 6.6, RFC 9000 20.1).</summary>
    private const ulong AeadLimitReached = 0x0f;

    /// <summary>A 1-RTT packet from the client to the server under the client's secret's generation
    /// <paramref name="generation"/>, its Key Phase that generation's (even 0, odd 1), its header masked with the first
    /// generation's key (RFC 9001 6), its frames padded to 32 octets (the sample's room).</summary>
    /// <param name="link">The link (the client's 1-RTT write secret, the server's handshake ID).</param>
    /// <param name="pn">The packet number (past the client's own).</param>
    /// <param name="frames">The frames.</param>
    /// <param name="generation">The key generation.</param>
    /// <returns>The protected packet.</returns>
    private static byte[] ToServer(QuicLink link, ulong pn, byte[] frames, int generation)
    {
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        return QuicWire.Short(QuicApi.V1, link.Server!.Scid, pn, [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite,
            QuicWire.Generation(QuicApi.V1, suite, secret, generation), bits: (byte)((generation & 1) << 2), hpSecret: secret);
    }

    /// <summary>The CLOSED event's error a side reported, or null.</summary>
    /// <param name="e">The side.</param>
    /// <returns>The error.</returns>
    private static ulong? Error(QuicEndpoint e) => e.Events.FirstOrDefault(v => v.Kind == QuicApi.EventClosed)?.A;

    /// <summary>A side's PTO as it stands (RFC 9002 6.2.1, without backoff): smoothed RTT + max(4 RTTVAR, 1 ms) + the peer's
    /// max_ack_delay - the harness's sides announce none, so the default 25 ms. Valid once an RTT sample was taken (any
    /// connected side's).</summary>
    /// <param name="e">The side.</param>
    /// <returns>The PTO, microseconds.</returns>
    private static ulong Pto(QuicEndpoint e) => QuicPaths.SmoothedRtt(e) + Math.Max(4 * QuicPaths.RttVar(e), 1000) + 25_000;

    /// <summary>Every datagram each side owes now crosses, the client's first, <paramref name="rounds"/> times, the clock a
    /// link delay on after each side's, and each side's timers that are due run before it sends (a delayed ACK goes only
    /// once httpasm_quic_expire made it due) - the idle timeout's never comes within a few rounds.</summary>
    /// <param name="link">The link.</param>
    /// <param name="rounds">The rounds.</param>
    private static void Exchange(QuicLink link, int rounds = 1)
    {
        for (int r = 0; r < rounds; r++)
        {
            if (link.Client.Deadline() <= link.Now)
            {
                link.Client.Expire(link.Now);
            }

            foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            link.Now += link.Delay;
            if (link.Server!.Deadline() <= link.Now)
            {
                link.Server.Expire(link.Now);
            }

            foreach ((byte[] d, QuicPath p) in link.Server.SendAll(link.Now))
            {
                link.Cross(false, d, p);
            }

            link.Now += link.Delay;
        }
    }

    /// <summary>
    /// Our update and the peer's answer (RFC 9001 6.1, 6.2): once the handshake is confirmed and a packet of the first
    /// generation acknowledged, three PTOs on (6.5-6), the client updates - its next packet carries Key Phase 1 under the
    /// next keys; the server, taking it under its next read keys (made ahead: 6.3-5's two sets), moves its write side too
    /// before it sends anything (6.2-2#1) - so its first packet, which acknowledges the client's, is of phase 1 (6.2-2#2) -
    /// and keeps its old read keys (6.1-8#1, #2) for three PTOs (6.5-7#1); the client follows the answer. The stream's data
    /// crosses under the new keys, and each side wipes the previous read generation once its three PTOs ran (6.5-7#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6-1", "RFC9001-6.2-2#1", "RFC9001-6.2-2#2", "RFC9001-6.1-8#1", "RFC9001-6.1-8#2", "RFC9001-6.3-5",
        "RFC9001-6.5-7#1", "RFC9001-6.5-7#2")]
    public void UpdatesBothWaysAndForgetsTheOldKeys()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Equal(QuicKeys.TxAcked, QuicKeys.Flags(c) & QuicKeys.TxAcked);
        link.Now = Math.Max(link.Now, QuicKeys.UpdateAt(c));
        Assert.Equal(0, c.UpdateKeys(link.Now));
        Assert.Equal((1, 0), (QuicKeys.WritePhase(c), QuicKeys.ReadPhase(c)));
        int mark = link.Wire.Count;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "updated"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal((1, 1), (QuicKeys.ReadPhase(s), QuicKeys.WritePhase(s)));
        Assert.Equal(QuicKeys.Previous, QuicKeys.Flags(s) & QuicKeys.Previous);
        link.Now = Math.Max(link.Now, s.Deadline());                    // the server's ACK waits for its max_ack_delay,
        s.Expire(link.Now);                                             // which the timer then makes due
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        Assert.Equal((1, 1), (QuicKeys.ReadPhase(c), QuicKeys.WritePhase(c)));
        Assert.Equal("updated"u8.ToArray(), s.Delivered((ulong)stream).Data);
        List<(bool FromClient, QuicPath Path, int Datagram, QuicWire.Packet Packet)> oneRtt =
            [.. QuicPaths.Packets(link, mark).Where(p => p.Packet.Header.Type == 3)];
        Assert.Contains(oneRtt, p => !p.FromClient && p.Packet.Frames.Any(f => f.Type is 0x02 or 0x03));
        Assert.All(oneRtt, p => Assert.Equal(0x04, p.Packet.First & 0x04));

        // the previous read generation: kept until three PTOs after the update, then wiped
        foreach (QuicEndpoint e in new[] { c, s })
        {
            ulong until = QuicKeys.PreviousUntil(e);
            e.Expire(until - 1);
            Assert.Equal(QuicKeys.Previous, QuicKeys.Flags(e) & QuicKeys.Previous);
            e.Expire(until);
            Assert.Equal(0, QuicKeys.Flags(e) & QuicKeys.Previous);
        }
    }

    /// <summary>
    /// An update goes only when it may (RFC 9001 6.1-5, 6.5-6): not before the handshake is confirmed - a client that has
    /// completed but whose HANDSHAKE_DONE is still on its way -; the first then at once (6.1-5#2 binds subsequent updates
    /// alone); the next not before the new generation's packets are acknowledged, not within three PTOs of that
    /// acknowledgment, and not while the previous read generation is still kept (one update in flight) - each refused by
    /// -1, nothing changed - and then it goes.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.1-5#1", "RFC9001-6.1-5#2", "RFC9001-6.5-6")]
    public void UpdatesOnlyWhenItMay()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(-1, c.UpdateKeys(link.Now));                       // not connected
        List<(byte[] Datagram, QuicPath Path)> held = [];
        for (int r = 0; r < 8 && !(link.Server?.State == QuicApi.StateConnected && held.Count > 0); r++)
        {
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            link.Now += link.Delay;
            foreach ((byte[] d, QuicPath p) in link.Server?.SendAll(link.Now) ?? [])
            {
                if (link.Server!.State == QuicApi.StateConnected)
                {
                    held.Add((d, p));                                   // the server's 1-RTT flight: HANDSHAKE_DONE
                }
                else
                {
                    link.Cross(false, d, p);
                }
            }

            link.Now += link.Delay;
        }

        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.NotEmpty(held);
        Assert.Equal(-1, c.UpdateKeys(link.Now));                       // connected, not confirmed (6.1-5#1)
        foreach ((byte[] d, QuicPath p) in held)
        {
            link.Cross(false, d, p);
        }

        Assert.Equal(QuicKeys.TxAcked, QuicKeys.Flags(c) & QuicKeys.TxAcked);   // the first generation: as acknowledged
        Assert.Equal(0, c.UpdateKeys(link.Now));                        // confirmed: the first goes at once
        Assert.Equal(1, QuicKeys.WritePhase(c));
        Assert.Equal(-1, c.UpdateKeys(link.Now));                       // the new generation unacknowledged (6.1-5#2)
        Assert.Equal(0, c.Ping());                                      // a packet of it, for the server to answer
        Exchange(link, 6);
        Assert.Equal((1, 1), (QuicKeys.WritePhase(c), QuicKeys.ReadPhase(c)));
        Assert.Equal(QuicKeys.TxAcked, QuicKeys.Flags(c) & QuicKeys.TxAcked);
        ulong at = QuicKeys.UpdateAt(c), until = QuicKeys.PreviousUntil(c), go = Math.Max(at, until);
        Assert.True(at > link.Now, $"{at} {link.Now}");                 // three PTOs after the acknowledgment (6.5-6)
        Assert.Equal(QuicKeys.Previous, QuicKeys.Flags(c) & QuicKeys.Previous);
        Assert.Equal(-1, c.UpdateKeys(go));                             // both times past, but no expire has wiped the
        Assert.Equal(1, QuicKeys.WritePhase(c));                        // previous generation: one update in flight
        c.Expire(go - 1);
        Assert.Equal(-1, c.UpdateKeys(go - 1));                         // within them, or the previous generation kept
        Assert.Equal(1, QuicKeys.WritePhase(c));
        c.Expire(go);
        Assert.Equal(0, QuicKeys.Flags(c) & QuicKeys.Previous);
        Assert.Equal(0, c.UpdateKeys(go));
        Assert.Equal(0, QuicKeys.WritePhase(c));                        // generation 2: phase 0 again
    }

    /// <summary>
    /// The peer's update followed, and the packets around it read (RFC 9001 6.2, 6.4, 6.5): the client (forged) updates at
    /// packet 100 - the server opens it under its next read keys and moves both sides -; a packet of the old phase numbered
    /// below 100 is the previous generation's and opens (its stream's octets delivered: 6.1-8#1); one of the old phase
    /// numbered past 100 is taken for the next generation's, does not open, and is dropped unread, counted as a forgery
    /// (6.4-2: protected with older keys than a lower number was, it is never opened); once the previous generation's three
    /// PTOs ran, an old packet below 100 no longer opens either - it is tried under the next generation's keys all the same,
    /// one open as every packet gets whatever its bits say (6.3-1: no drop that skips the open and times apart), and counts
    /// as a forgery too. (M4 step 12a) The old phase's packet numbered past 100 is RFC 9001 5.5-1#1's: a higher number than
    /// one received, which neither its key nor the next can unprotect - discarded.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.2-2#1", "RFC9001-6.4-2#1", "RFC9001-6.4-2#2", "RFC9001-6.1-8#1", "RFC9001-6.5-5#1", "RFC9001-6.5-7#2",
        "RFC9001-5.5-1#1")]
    public void FollowsThePeersUpdateAndReadsAroundIt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Receive(ToServer(link, 100, [0x01], 1), link.Now);
        Assert.Equal((1, 1, 100UL), (QuicKeys.ReadPhase(s), QuicKeys.WritePhase(s), QuicKeys.ReadFirstPn(s)));
        ulong forged = QuicKeys.ForgedTotal(s);

        s.Receive(ToServer(link, 99, [0x0b, 0x00, 0x03, (byte)'o', (byte)'l', (byte)'d'], 0), link.Now);
        Assert.Equal("old"u8.ToArray(), s.Delivered(0).Data);
        s.Receive(ToServer(link, 101, [0x0b, 0x04, 0x03, (byte)'b', (byte)'a', (byte)'d'], 0), link.Now);
        Assert.Empty(s.Delivered(4).Data);
        Assert.Equal(forged + 1, QuicKeys.ForgedTotal(s));
        Assert.Equal(QuicApi.StateConnected, s.State);

        QuicKey* appTx = *(QuicKey**)(s.Connection + 4720 + (3 * 8));     // KS_APP_TX: KS_PREVIOUS_RX is three slots on
        Assert.Contains(new ReadOnlySpan<byte>(appTx + 3, sizeof(QuicKey)).ToArray(), b => b != 0);
        s.Expire(QuicKeys.PreviousUntil(s));
        Assert.All(new ReadOnlySpan<byte>(appTx + 3, sizeof(QuicKey)).ToArray(), b => Assert.Equal(0, b));   // wiped (6.5-7#2)
        s.Receive(ToServer(link, 98, [0x0b, 0x08, 0x03, (byte)'g', (byte)'o', (byte)'n'], 0), link.Now);
        Assert.Empty(s.Delivered(8).Data);
        Assert.Equal(forged + 2, QuicKeys.ForgedTotal(s));             // tried, under the next generation's keys
        Assert.Equal(QuicApi.StateConnected, s.State);
    }

    /// <summary>
    /// A packet the next generation's keys open though it is numbered below the current generation's first is
    /// KEY_UPDATE_ERROR (RFC 9001 6.4-2#1 forbids its sender newer keys on a lower number than a packet of older keys - the
    /// mirror of 6.4-2#2): the client (forged) updates at 100; once the server's previous generation is gone, a packet
    /// numbered 98 under the generation after (phase 0 again) gets the open every packet of the old phase below 100 gets
    /// then - under the next keys (6.3-1: no drop that skips the open) - and opens: the server closes with that error, its
    /// STREAM frame not taken, no generation moved.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.3-1")]
    public void RefusesNewerKeysBelowTheCurrentGeneration()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Receive(ToServer(link, 100, [0x01], 1), link.Now);
        Assert.Equal((1, 1, 100UL), (QuicKeys.ReadPhase(s), QuicKeys.WritePhase(s), QuicKeys.ReadFirstPn(s)));
        s.Expire(link.Now + 30_000);                                    // its ACK of 100 goes: a later update would be
        Assert.NotEmpty(s.SendAll(link.Now + 30_000));                  // no consecutive one (6.2-3), so the error below is
        Assert.Equal(101UL, QuicKeys.AckSentNext(s));                   // the stale route's own
        s.Expire(QuicKeys.PreviousUntil(s));
        Assert.Equal(0, QuicKeys.Flags(s) & QuicKeys.Previous);
        ulong forged = QuicKeys.ForgedTotal(s);
        s.Receive(ToServer(link, 98, [0x0b, 0x00, 0x03, (byte)'n', (byte)'e', (byte)'w'], 2), link.Now);
        Assert.Equal(forged, QuicKeys.ForgedTotal(s));                  // it opened
        Assert.Equal(KeyUpdateError, Error(s));
        Assert.Equal(QuicApi.StateClosing, s.State);
        Assert.Empty(s.Delivered(0).Data);
        Assert.Equal((1, 1), (QuicKeys.ReadPhase(s), QuicKeys.WritePhase(s)));
    }

    /// <summary>
    /// A peer's update before any acknowledgment of ours named a packet of its current generation - it cannot have had the
    /// acknowledgment RFC 9001 6.1-5#2 requires before updating again - is KEY_UPDATE_ERROR (6.2-3's MAY, taken): the client
    /// (forged) updates at 100, the server sends nothing, and the client updates again at 101.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.2-3")]
    public void RefusesUpdatesInARow()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Receive(ToServer(link, 100, [0x01], 1), link.Now);
        Assert.Equal(1, QuicKeys.ReadPhase(s));
        s.Receive(ToServer(link, 101, [0x01], 2), link.Now);
        Assert.Equal(KeyUpdateError, Error(s));
    }

    /// <summary>
    /// The same second update is followed once an acknowledgment of the server's named a packet of the generation before
    /// it (RFC 9001 6.2-3: only an update the peer could not have earned is refused): the server's ACK of packet 100 goes
    /// out, then the client's update to generation 2 at 101 opens and moves both sides again - and the server's packets
    /// after it, read back from the wire, open under generation 2 with Key Phase 0 (the reader takes only the generation
    /// a packet's bit names: a write side moved to phase 0 but sealing under generation 1, its secret not carried on, is
    /// what a real peer could not read).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.2-3")]
    public void FollowsASecondUpdateOnceTheFirstWasAcknowledged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Receive(ToServer(link, 100, [0x01], 1), link.Now);
        Assert.NotEmpty(s.SendAll(link.Now + 30_000));                  // its ACK of 100 (max_ack_delay later)
        Assert.Equal(101UL, QuicKeys.AckSentNext(s));
        s.Receive(ToServer(link, 101, [0x01], 2), link.Now + 30_000);
        Assert.Null(Error(s));
        Assert.Equal((0, 0, 101UL), (QuicKeys.ReadPhase(s), QuicKeys.WritePhase(s), QuicKeys.ReadFirstPn(s)));
        int mark = link.Wire.Count;
        ulong later = link.Now + 90_000;                                // its ACK of 101, due by then
        s.Expire(later);
        foreach ((byte[] d, QuicPath p) in s.SendAll(later))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        List<QuicWire.Packet> sent = [.. QuicPaths.Packets(link, mark).Where(p => !p.FromClient).Select(p => p.Packet)];
        Assert.NotEmpty(sent);
        Assert.All(sent, p => Assert.True(p.Pn != ulong.MaxValue && (p.First & 0x04) == 0, $"packet {p.Pn}, first {p.First:x2}"));
    }

    /// <summary>
    /// An acknowledgment carried under older keys than the packet it names (RFC 9001 6.2-4's MAY, taken): the client
    /// (forged) updates at 100, the server answers with a packet of generation 1; then a packet of generation 0 numbered
    /// below 100 - opened under the previous read keys - acknowledges that answer, which the peer could only have read
    /// after updating (6.2-2#2): KEY_UPDATE_ERROR. An ACK of the same kind naming only packets of generation 0 is fine.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.2-4")]
    public void RefusesAnAcknowledgmentUnderOlderKeys()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        ulong old = QuicPaths.NextPn(s) - 1;                            // the server's last packet of generation 0
        s.Receive(ToServer(link, 100, [0x01], 1), link.Now);
        Assert.Equal(0, s.Write((ulong)s.OpenStream(), [1], fin: true));
        Assert.NotEmpty(s.SendAll(link.Now));
        ulong answer = QuicPaths.NextPn(s) - 1;
        Assert.True(answer >= QuicKeys.WriteFirstPn(s));

        s.Receive(ToServer(link, 98, QuicPaths.Ack(old), 0), link.Now);      // generation 0 named: fine
        Assert.Null(Error(s));
        s.Receive(ToServer(link, 99, QuicPaths.Ack(answer), 0), link.Now);   // generation 1 named under 0's keys
        Assert.Equal(KeyUpdateError, Error(s));
    }

    /// <summary>
    /// The integrity limit across every key (RFC 9001 6.6-6): the connection counts each packet that fails to open,
    /// whichever key it was tried with; at exactly 2^52 forgeries under AES-128-GCM the connection stays open - the limit
    /// itself is allowed -, and the next forgery closes it with AEAD_LIMIT_REACHED.
    /// (M4 step 12a) Packets that fail to open are progress for no one: counted, and past the limit a connection error
    /// (RFC 9000 21.9-4).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-6#1", "RFC9001-6.6-6#2", "RFC9001-6.6-10#2")]
    [Requirement("RFC9000-21.9-4#1", "RFC9000-21.9-4#2")]
    public void ClosesPastTheAesGcmIntegrityLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        byte[] forged = ToServer(link, 200, [0x01], 0);
        forged[^1] ^= 1;                                                // the tag broken
        QuicKeys.ForgedTotal(s) = (1UL << 52) - 1;
        s.Receive(forged, link.Now);
        Assert.Equal(1UL << 52, QuicKeys.ForgedTotal(s));
        Assert.Equal(QuicApi.StateConnected, s.State);
        byte[] flipped = ToServer(link, 201, [0x01], 3);                // a phase bit no generation of ours opens
        s.Receive(flipped, link.Now);
        Assert.Equal(AeadLimitReached, Error(s));
    }

    /// <summary>The integrity limit under ChaCha20-Poly1305 is 2^36 forgeries (RFC 9001 6.6, Appendix B): a server of that
    /// suite alone closes with AEAD_LIMIT_REACHED at the forgery past it.</summary>
    [Fact]
    [Requirement("RFC9001-6.6-6#2", "RFC9001-6.6-10#2")]
    public void ClosesPastTheChaChaIntegrityLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, serverTls: c =>
        {
            c->Suites[0] = (ushort)QuicProtectTests.ChaCha;
            c->SuiteCount = 1;
        });
        using var client = new QuicSide(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        Assert.Equal(QuicProtectTests.ChaCha, link.SealedUnder(true, 3)!.Value.Suite);
        byte[] forged = ToServer(link, 200, [0x01], 0);
        forged[^1] ^= 1;
        QuicKeys.ForgedTotal(s) = 1UL << 36;
        s.Receive(forged, link.Now);
        Assert.Equal(AeadLimitReached, Error(s));
    }

    /// <summary>ChaCha20-Poly1305 has no confidentiality limit a connection can reach (RFC 9001 6.6: past 2^62 packets),
    /// so AES-GCM's marks mean nothing to it: a server of that suite alone, its 1-RTT key past 2^23 packets, neither
    /// updates nor closes - its PING goes under the same key.</summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#1")]
    public void KeepsAChaChaKeyPastTheAesGcmMarks()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, serverTls: c =>
        {
            c->Suites[0] = (ushort)QuicProtectTests.ChaCha;
            c->SuiteCount = 1;
        });
        using var client = new QuicSide(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        QuicKey* key = *(QuicKey**)(s.Connection + 4720 + (3 * 8));
        Assert.Equal((uint)QuicProtectTests.ChaCha, key->Suite);
        key->Sealed = 1UL << 23;
        Assert.Equal(0, s.Ping());
        Assert.NotEmpty(s.SendAll(link.Now));
        Assert.Equal((0, QuicApi.StateConnected), (QuicKeys.WritePhase(s), s.State));
        Assert.Equal((1UL << 23) + 1, key->Sealed);
    }

    /// <summary>
    /// The key update under TLS_AES_256_GCM_SHA384 (RFC 9001 6.1: the next secret by HKDF-Expand-Label over SHA-384, 48
    /// octets): a server of that suite alone; the client updates and both sides move; the stream's octets cross; and every
    /// 1-RTT packet on the wire, read back with the tests' own HKDF from the secrets TLS handed over, opens under the
    /// generation its Key Phase bit names - a side that kept a secret short (its first 32 octets) would agree with itself
    /// and with nobody else.
    /// </summary>
    [Fact]
    public void UpdatesUnderASha384Suite()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, serverTls: c =>
        {
            c->Suites[0] = (ushort)QuicProtectTests.Aes256;
            c->SuiteCount = 1;
        });
        using var client = new QuicSide(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        Assert.Equal(QuicProtectTests.Aes256, link.SealedUnder(true, 3)!.Value.Suite);
        QuicEndpoint c = link.Client, s = link.Server!;
        link.Now = Math.Max(link.Now, QuicKeys.UpdateAt(c));
        Assert.Equal(0, c.UpdateKeys(link.Now));
        int mark = link.Wire.Count;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "sha384"u8.ToArray(), fin: true));
        Exchange(link, 4);
        Assert.Equal((1, 1, 1, 1), (QuicKeys.WritePhase(c), QuicKeys.ReadPhase(c), QuicKeys.WritePhase(s), QuicKeys.ReadPhase(s)));
        Assert.Equal("sha384"u8.ToArray(), s.Delivered((ulong)stream).Data);
        List<QuicWire.Packet> oneRtt = [.. QuicPaths.Packets(link, mark).Where(p => p.Packet.Header.Type == 3).Select(p => p.Packet)];
        Assert.Contains(oneRtt, p => (p.First & 0x04) != 0);
        Assert.All(oneRtt, p => Assert.True(p.Pn != ulong.MaxValue, $"a packet of first octet {p.First:x2} did not open"));
    }

    /// <summary>
    /// The consecutive-update check at its edge (RFC 9001 6.2-3): the server's ACK named everything below 100 - its last
    /// ACK named 99 - and then the client updates at 100 and again at 101 before any ACK of the server's named 100 itself:
    /// KEY_UPDATE_ERROR. (One number more acknowledged - 100 - and the second update is followed:
    /// FollowsASecondUpdateOnceTheFirstWasAcknowledged.)
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.2-3")]
    public void RefusesUpdatesInARowAtTheEdge()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Receive(ToServer(link, 99, [0x01], 0), link.Now);
        s.Expire(link.Now + 30_000);
        Assert.NotEmpty(s.SendAll(link.Now + 30_000));                  // its ACK of 99
        Assert.Equal(100UL, QuicKeys.AckSentNext(s));
        s.Receive(ToServer(link, 100, [0x01], 1), link.Now + 30_000);
        Assert.Equal((1, 100UL), (QuicKeys.ReadPhase(s), QuicKeys.ReadFirstPn(s)));
        s.Receive(ToServer(link, 101, [0x01], 2), link.Now + 30_000);
        Assert.Equal(KeyUpdateError, Error(s));
    }

    /// <summary>
    /// The previous read generation's end and the deadline that names it (RFC 9001 6.5-7#1: three PTOs after the update):
    /// the client (forged) updates at 100, the server follows at that moment and keeps generation 0 until exactly three of
    /// its PTOs later; once its ACK went, that end is the earliest of its timers - httpasm_quic_deadline's answer.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.5-7#1")]
    public void TimesThePreviousGenerationsEnd()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        ulong t = link.Now + 5;
        s.Receive(ToServer(link, 100, [0x01], 1), t);
        Assert.Equal(t + (3 * Pto(s)), QuicKeys.PreviousUntil(s));
        s.Expire(t + 30_000);                                           // its ACK of 100, due
        Assert.NotEmpty(s.SendAll(t + 30_000));
        Assert.Equal(QuicKeys.PreviousUntil(s), s.Deadline());
    }

    /// <summary>
    /// Our next update's earliest time (RFC 9001 6.5-6): three PTOs after the acknowledgment that confirmed the last one -
    /// the first that named a packet of the new generation, at the moment it came -, and later acknowledgments leave it:
    /// the client updates and pings, the server's ACK of that PING comes at t and sets it to t plus three PTOs (the RTT
    /// sample of that same ACK taken first: the PING is the frame's largest); another PING and its ACK change nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.5-6")]
    public void WaitsThreePtosFromTheFirstAcknowledgment()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        link.Now = Math.Max(link.Now, QuicKeys.UpdateAt(c));
        Assert.Equal(0, c.UpdateKeys(link.Now));
        Assert.Equal(0, c.Ping());
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        link.Now = Math.Max(link.Now + link.Delay, s.Deadline());       // the server's ACK, at its max_ack_delay
        s.Expire(link.Now);
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        ulong t = link.Now + link.Delay;                                // when the client took it
        Assert.Equal(QuicKeys.TxAcked, QuicKeys.Flags(c) & QuicKeys.TxAcked);
        ulong at = QuicKeys.UpdateAt(c);
        Assert.Equal(t + (3 * Pto(c)), at);
        link.Now = t + 100_000;
        Assert.Equal(0, c.Ping());
        Exchange(link, 4);
        Assert.Equal(at, QuicKeys.UpdateAt(c));
    }

    /// <summary>A closing connection updates no keys, even at AES-GCM's update mark (RFC 9001 6.6-4: the close's own
    /// reserve is there for it): the client closes with its key at the mark, and its CONNECTION_CLOSE goes under the same
    /// key, Key Phase 0.</summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#2")]
    public void UpdatesNoKeysOnceClosing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicKey* key = *(QuicKey**)(c.Connection + 4720 + (3 * 8));
        Assert.Equal(0, c.Close(0x99, true));
        key->Sealed = (1UL << 23) - (1UL << 16);
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Equal((0, QuicApi.StateClosing), (QuicKeys.WritePhase(c), c.State));
        QuicWire.Packet close = Assert.Single(QuicPaths.Packets(link, mark), p => p.FromClient).Packet;
        Assert.Equal(0, close.First & 0x04);
        Assert.Contains(close.Frames, f => f.Type == 0x1d);
        Assert.Equal((1UL << 23) - (1UL << 16) + 1, key->Sealed);
    }

    /// <summary>
    /// AES-GCM's confidentiality limit (RFC 9001 6.6-4): 65,536 packets before the key's 2^23 the connection updates by
    /// itself as it next sends - the MUST of 6.6-4#3, ahead of 6.5-6's wait, a previous read generation still kept dropped
    /// first - its next packet of the next generation; one packet fewer under the key, it does not. (M4 step 12a) RFC 9001
    /// 5.3-9's MUST likewise: the key update before any limit of the AEAD is passed.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#3", "RFC9001-6.6-4#1", "RFC9001-5.3-9")]
    public void UpdatesBeforeTheConfidentialityLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicKey* key = *(QuicKey**)(c.Connection + 4720 + (3 * 8));
        Assert.Equal(0x1301u, key->Suite);
        key->Sealed = (1UL << 23) - (1UL << 16) - 1;
        Assert.Equal(0, c.Ping());
        Assert.Single(c.Send(link.Now));                                // one call: judged before it sealed
        Assert.Equal(0, QuicKeys.WritePhase(c));                        // one under the mark: the same key sealed it
        Assert.Equal((1UL << 23) - (1UL << 16), key->Sealed);
        Assert.Equal(0, c.Ping());
        Assert.Single(c.Send(link.Now));
        Assert.Equal(1, QuicKeys.WritePhase(c));                        // at the mark: the next generation's
        Assert.Equal(1UL, key->Sealed);
    }

    /// <summary>
    /// With no update possible as AES-GCM's limit nears - nothing of the current generation acknowledged - the connection
    /// waits while the margin lasts, then, 64 packets before the limit, closes with AEAD_LIMIT_REACHED (RFC 9001 6.6-4#5):
    /// its CONNECTION_CLOSE goes under the old key, the packets left before the limit carrying it. The send call has no
    /// events array, so the CLOSED event is owed: the deadline answers 0 until an expire tells it.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#4", "RFC9001-6.6-4#5")]
    public void ClosesWhenNoUpdateCanGoInTime()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicKey* key = *(QuicKey**)(c.Connection + 4720 + (3 * 8));
        c.Connection[8346] &= unchecked((byte)~QuicKeys.TxAcked);      // nothing of the generation acknowledged
        key->Sealed = (1UL << 23) - (1UL << 16);
        Assert.Equal(0, c.Ping());
        Assert.NotEmpty(c.SendAll(link.Now));                           // waits: the margin lasts
        Assert.Equal((0, QuicApi.StateConnected), (QuicKeys.WritePhase(c), c.State));
        key->Sealed = (1UL << 23) - 64;
        int mark = link.Wire.Count;
        Assert.Equal(0, c.Ping());
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal(QuicApi.StateClosing, c.State);
        Assert.Null(Error(c));                                          // owed: no array in a send
        Assert.Equal(0UL, c.Deadline());
        Assert.Empty(c.ExpireWith(link.Now, 0));                        // an array with no room: still owed
        Assert.Equal(0UL, c.Deadline());
        c.Expire(link.Now);
        Assert.Equal(AeadLimitReached, Error(c));
        Assert.NotEqual(0UL, c.Deadline());
        Assert.Contains(QuicPaths.Packets(link, mark), p => p.FromClient && p.Packet.Frames.Any(f => f.Type == 0x1c));
        Assert.Equal(AeadLimitReached, link.Server!.Events.First(v => v.Kind == QuicApi.EventClosed).A);
    }

    /// <summary>
    /// The last 64 packets under an AES-GCM key are a CONNECTION_CLOSE's alone (RFC 9001 6.6-4#5: the close must still
    /// go): a client no update can save (nothing of its generation acknowledged) three packets short of that reserve, with
    /// 20 KB of stream data owed, seals three packets in one send call and then stops - the data waits rather than spend
    /// the close's packets, however large the call's room - and its next call closes with AEAD_LIMIT_REACHED, the close
    /// sealed inside the reserve.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#5")]
    public void KeepsTheLastPacketsForTheClose()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicKey* key = *(QuicKey**)(c.Connection + 4720 + (3 * 8));
        c.Connection[8346] &= unchecked((byte)~QuicKeys.TxAcked);      // nothing of the generation acknowledged
        const ulong reserveStarts = (1UL << 23) - 64;
        key->Sealed = reserveStarts - 3;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, new byte[20_000], fin: true));
        Assert.Equal(3, c.Send(link.Now).Count);
        Assert.Equal((reserveStarts, QuicApi.StateConnected), (key->Sealed, c.State));
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Equal(QuicApi.StateClosing, c.State);
        Assert.Equal(reserveStarts + 1, key->Sealed);
        QuicWire.Packet close = Assert.Single(QuicPaths.Packets(link, mark), p => p.FromClient).Packet;
        Assert.Contains(close.Frames, f => f.Type == 0x1c && f.V1 == AeadLimitReached);
    }

    /// <summary>
    /// No key update before the handshake is confirmed, even at AES-GCM's limit (RFC 9001 6.1-5#1 outranks 6.6-4#3: with
    /// no update possible the connection stops, 6.6-4#4): a client whose handshake is complete but whose HANDSHAKE_DONE
    /// has not come, its 1-RTT key past the update's mark, sends without updating; at the close's reserve it closes with
    /// AEAD_LIMIT_REACHED, its write phase still 0.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.1-5#1", "RFC9001-6.6-4#4")]
    public void ClosesAtTheLimitBeforeConfirmationRatherThanUpdate()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d, link.Client.LastPath);
        }

        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Now += link.Delay;
        QuicEndpoint c = link.Client;
        Assert.Equal(QuicApi.StateConnected, c.State);
        QuicKey* key = *(QuicKey**)(c.Connection + 4720 + (3 * 8));
        key->Sealed = (1UL << 23) - (1UL << 16);
        Assert.Equal(0, c.Ping());
        c.SendAll(link.Now);                                            // its Finished, the PING: no update
        Assert.Equal((0, QuicApi.StateConnected), (QuicKeys.WritePhase(c), c.State));
        key->Sealed = (1UL << 23) - 64;
        Assert.Equal(0, c.Ping());
        c.SendAll(link.Now);
        Assert.Equal((0, QuicApi.StateClosing), (QuicKeys.WritePhase(c), c.State));
        c.Expire(link.Now);
        Assert.Equal(AeadLimitReached, Error(c));
    }

    /// <summary>
    /// At AES-GCM's update mark with the previous read generation still kept, the update goes all the same and that
    /// generation goes first (RFC 9001 6.6-4#3's MUST before 6.5-7's three PTOs; 6.1-8#1 is kept - a packet of the
    /// current generation opened before it became the previous): the client (forged) updates at 100, the server follows
    /// and its answer is acknowledged; with its key at the mark, the server's next send moves it to generation 2 and
    /// wipes generation 0 early - a late packet of generation 0 no longer opens.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#3")]
    public void UpdatesAtTheLimitDroppingThePreviousGenerationFirst()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Receive(ToServer(link, 100, [0x01], 1), link.Now);
        s.Expire(link.Now + 30_000);                                    // its ACK of 100, due
        Assert.NotEmpty(s.SendAll(link.Now + 30_000));
        ulong answer = QuicPaths.NextPn(s) - 1;                         // its packet of generation 1
        List<byte> ack = [0x02];
        QuicModel.PutVarint(ack, answer);
        ack.AddRange([0x00, 0x00, 0x00]);                               // delay 0, no more ranges, that one packet
        s.Receive(ToServer(link, 101, [.. ack], 1), link.Now + 40_000);
        Assert.Equal(QuicKeys.TxAcked | QuicKeys.Previous, QuicKeys.Flags(s) & (QuicKeys.TxAcked | QuicKeys.Previous));
        QuicKey* key = *(QuicKey**)(s.Connection + 4720 + (3 * 8));
        key->Sealed = (1UL << 23) - (1UL << 16);
        Assert.Equal(0, s.Ping());
        Assert.NotEmpty(s.SendAll(link.Now + 40_000));
        Assert.Equal((0, 0), (QuicKeys.WritePhase(s), QuicKeys.Flags(s) & QuicKeys.Previous));
        ulong forged = QuicKeys.ForgedTotal(s);
        s.Receive(ToServer(link, 99, [0x0b, 0x00, 0x03, (byte)'o', (byte)'l', (byte)'d'], 0), link.Now + 40_000);
        Assert.Empty(s.Delivered(0).Data);
        Assert.Equal(forged + 1, QuicKeys.ForgedTotal(s));
    }

    /// <summary>
    /// The next read keys are made ahead and kept (RFC 9001 6.3-1, 6.3-4, 9.5-3): a packet whose phase bit is flipped but
    /// whose keys are no generation's - a forgery - is tried with the next keys, fails, and changes nothing: the next
    /// generation's own packet opens after it as if it never came. (M4 step 12a) The forgery is RFC 9001 5.5-1#2's packet
    /// that appears to start a key update but cannot be unprotected: discarded.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.3-1", "RFC9001-6.3-4", "RFC9001-9.5-3", "RFC9001-5.5-1#2")]
    public void KeepsTheNextKeysPastAForgedPhase()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Receive(ToServer(link, 100, [0x01], 3), link.Now);            // phase 1, generation 3's keys: no open
        Assert.Equal((0, 0), (QuicKeys.ReadPhase(s), QuicKeys.WritePhase(s)));
        s.Receive(ToServer(link, 101, [0x01], 1), link.Now);
        Assert.Equal((1, 1, 101UL), (QuicKeys.ReadPhase(s), QuicKeys.WritePhase(s), QuicKeys.ReadFirstPn(s)));
    }
}
