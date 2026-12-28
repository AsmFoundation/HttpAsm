// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// (2026-12-28) What is left in a connection's memory once httpasm_quic_wipe ran. The memory goes back to its owner after that, or to the
/// next connection, so a key, a token or somebody's data that stays there is readable by whoever has it next - and the wipe zeroes what was
/// written, not the whole of the memory, so every mark it goes by (a length, a count of blocks, a flag) has to be true.
/// <para>Two judges that see different faults. The first knows what must be gone: secrets, the keys made of them, and octets that a test
/// put into data, tokens and reasons; it finds each of them in the memory before the wipe, or its silence afterwards would say nothing. The second
/// knows nothing: it looks for whatever is no number (<see cref="Octets"/>), and so finds what nobody thought to plant.</para>
/// </summary>
public sealed unsafe class QuicWipeTests
{
    /// <summary>More tokens than a test sends octets: the pacer holds nothing back, so a burst is what the window allows.</summary>
    private const ulong Unheld = 1 << 24;

    /// <summary>So many octets make one place where the second judge looks: a secret is twice as long, and two numbers of a record side by
    /// side - 64 bits each, whose upper octets are zero - never fill it.</summary>
    private const int Window = 16;

    /// <summary>
    /// The places in a memory that hold octets and no numbers: sixteen in a row, none of them zero, of eight values at least. Random
    /// octets are so sixteen times in seventeen, so a secret of 32 is missed about once in thirty (each is there as keys and round keys too);
    /// packet numbers, times, offsets, pointers and bit maps never are. (QuicConnRulesTests judges by it what a refused first datagram leaves.)
    /// </summary>
    /// <param name="memory">The memory.</param>
    /// <returns>Where they begin, each run of them once.</returns>
    internal static List<int> Octets(ReadOnlySpan<byte> memory)
    {
        List<int> places = [];
        int row = 0;
        bool told = false;
        Span<bool> seen = stackalloc bool[256];
        for (int i = 0; i < memory.Length; i++)
        {
            row = memory[i] == 0 ? 0 : row + 1;
            told &= row != 0;
            if (row < Window || told)
            {
                continue;
            }

            seen.Clear();
            int values = 0;
            foreach (byte b in memory.Slice(i + 1 - Window, Window))
            {
                values += seen[b] ? 0 : 1;
                seen[b] = true;
            }

            if (values >= 8)
            {
                places.Add(i + 1 - Window);
                told = true;
            }
        }

        return places;
    }

    /// <summary>Random octets, none of them zero: a mark that both judges see.</summary>
    /// <param name="length">How many.</param>
    /// <returns>The octets.</returns>
    private static byte[] Mark(int length)
    {
        byte[] mark = new byte[length];
        for (int i = 0; i < length; i++)
        {
            mark[i] = (byte)RandomNumberGenerator.GetInt32(1, 256);
        }

        return mark;
    }

    /// <summary>Whether the connection or its memory holds some octets.</summary>
    /// <param name="e">The endpoint.</param>
    /// <param name="octets">The octets.</param>
    /// <returns>True when either does.</returns>
    private static bool Holds(QuicEndpoint e, ReadOnlySpan<byte> octets) =>
        e.Memory.IndexOf(octets) >= 0 || new ReadOnlySpan<byte>(e.Connection, QuicApi.ConnectionSize).IndexOf(octets) >= 0;

    /// <summary>
    /// Wipes a connection and judges what is left: each planted secret was there before and is in neither part afterwards, the
    /// memory holds nothing but numbers, and the connection's own octets are zero but for its state.
    /// </summary>
    /// <param name="e">The endpoint, not wiped yet.</param>
    /// <param name="planted">What must be gone, by the name a failure tells.</param>
    private static void Wipe(QuicEndpoint e, IReadOnlyDictionary<string, byte[]> planted)
    {
        foreach ((string what, byte[] octets) in planted)
        {
            Assert.True(Holds(e, octets), $"{what}: not in the memory before the wipe, so its absence afterwards would prove nothing");
        }

        Assert.NotEmpty(Octets(e.Memory));
        Native.QuicWipe(e.Connection);
        Assert.Equal(QuicApi.StateClosed, e.State);
        foreach ((string what, byte[] octets) in planted)
        {
            Assert.False(Holds(e, octets), $"{what}: still in the memory behind the wipe");
        }

        List<int> left = Octets(e.Memory);
        Assert.True(left.Count == 0, left.Count == 0 ? "" : $"{left.Count} places of {e.MemorySize} octets still hold no numbers, the first at "
            + $"{left[0]}: {Convert.ToHexString(e.Memory.Slice(left[0], 32))}");
        Assert.Equal(1, new ReadOnlySpan<byte>(e.Connection, QuicApi.ConnectionSize).ToArray().Count(b => b != 0));
    }

    /// <summary>
    /// Plants what a secret became in a connection: itself, and the packet protection made of it - the IV, the AEAD's key and the header
    /// protection's, each by its first octets.
    /// </summary>
    /// <param name="planted">Where to.</param>
    /// <param name="what">The secret's name.</param>
    /// <param name="secret">The secret and its suite (null: the test's own fault, there is none).</param>
    /// <param name="version">The version whose labels made the keys.</param>
    private static void Plant(Dictionary<string, byte[]> planted, string what, (byte[] Secret, int Suite)? secret, uint version = QuicApi.V1)
    {
        Assert.True(secret is not null, $"{what}: there is no such secret");
        QuicKey key;
        fixed (byte* s = secret.Value.Secret)
        {
            Assert.Equal(0, Native.QuicKeyInit(&key, version, secret.Value.Suite, s));
        }

        ReadOnlySpan<byte> made = new(&key, sizeof(QuicKey));
        planted[what] = secret.Value.Secret;
        planted[what + ", its IV"] = made.Slice(24, 12).ToArray();
        planted[what + ", its AEAD key"] = made.Slice(48, 16).ToArray();
        planted[what + ", its header protection key"] = made.Slice(48 + 1024, 16).ToArray();
    }

    /// <summary>The CRYPTO octets that datagrams carried in one kind of packet, in the order sent.</summary>
    /// <param name="link">The link (its secrets open them).</param>
    /// <param name="fromClient">The client sent them.</param>
    /// <param name="type">The packets' type: 0 Initial, 2 Handshake, 3 1-RTT.</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <returns>Each frame's offset and octets.</returns>
    private static List<(ulong At, byte[] Data)> Crypto(QuicLink link, bool fromClient, int type, IEnumerable<byte[]> datagrams)
    {
        link.Capture();
        var track = new QuicWire.Track();
        return [.. datagrams.SelectMany(d => QuicWire.Read(d, fromClient, link, link.InitialIds, 8, track)).Where(p => p.Header.Type == type)
            .SelectMany(p => p.Frames).Where(f => f.Type == 0x06).Select(f => (f.V1, f.Data!))];
    }

    /// <summary>A first connection's session, and the clocks a second later.</summary>
    /// <param name="world">The world.</param>
    /// <param name="client">The client.</param>
    /// <param name="server">The server, whose tickets allow 0-RTT.</param>
    /// <returns>The session, and the time.</returns>
    private static (byte[] Session, ulong Later) FirstSession(QuicWorld world, QuicSide client, QuicSide server)
    {
        using QuicLink first = QuicPaths.Connected(client, server);
        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        return (first.Client.Sessions[0], first.Now + 1_000_000);
    }

    /// <summary>A server's configuration whose certificate chain takes eight datagrams.</summary>
    /// <param name="world">The world.</param>
    /// <returns>The configuration.</returns>
    private static QuicSide LongServer(QuicWorld world)
    {
        byte[] leaf = QuicWorld.P256.Certificate;
        return new QuicSide(world, true, chain: [.. Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1)]);
    }

    /// <summary>
    /// The second judge sees what it is for and nothing else: secrets of 32 octets nearly always, wherever they begin; and none of what a
    /// connection's records keep - times, packet numbers, offsets, pointers, -1, bit maps.
    /// </summary>
    [Fact]
    public void JudgesOctetsAndNoNumbers()
    {
        int seen = 0;
        for (int i = 0; i < 1000; i++)
        {
            byte[] memory = new byte[256];
            RandomNumberGenerator.GetBytes(32).CopyTo(memory, 1 + (i % 200));
            seen += Octets(memory).Count > 0 ? 1 : 0;
        }

        Assert.InRange(seen, 900, 1000);
        ulong[] numbers = [1_000_000_123, 0x7f12_3456_789a, 77, ulong.MaxValue, 0x0000_0010_0000_04b0, 0x7ffe_dcba_9876, ulong.MaxValue, ulong.MaxValue,
            0x5dde_adbe_ef12_3456 >> 16, 1 << 20, 0xffff_ffff_0000_ffff, 3];
        byte[] records = [.. Enumerable.Repeat(numbers, 40).SelectMany(n => n).SelectMany(BitConverter.GetBytes)];
        Assert.Empty(Octets(records));
        Assert.Empty(Octets(Enumerable.Repeat((byte)0xff, 100).ToArray()));
    }

    /// <summary>
    /// A client that comes again, before its server says a word: its token, its hello - with the session's identity in it and the binder made
    /// of its key -, the server's parameters it remembers, and its 0-RTT secret and keys are gone.
    /// </summary>
    [Fact]
    public void LeavesNothingOfAResumedClientsFirstFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later) = FirstSession(world, client, server);
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        byte[] token = Mark(700);
        Assert.Equal(0, link.Client.SetToken(token));
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Wire.AddRange(flight.Select(d => (true, d)));
        List<(ulong At, byte[] Data)> hello = Crypto(link, true, 0, flight);
        Assert.NotEmpty(hello);
        Dictionary<string, byte[]> planted = new()
        {
            ["the token's first octets"] = token[..32],
            ["the token's last octets"] = token[^32..],
            ["the hello's random"] = hello[0].Data[6..38],
            ["the hello's binder"] = hello[^1].Data[^32..],
            ["the parameters remembered"] = session[^40..^10],      // (behind them the version and the session's own mark: 10 octets)
        };
        Plant(planted, "the 0-RTT secret", link.Client.Secret(1, true));
        Wipe(link.Client, planted);
    }

    /// <summary>
    /// A client in the middle of its handshake, one of its server's datagrams lost: the CRYPTO octets that wait for those in between, a 1-RTT
    /// packet that waits for its key, and both directions' Handshake secrets and keys are gone.
    /// </summary>
    [Fact]
    public void LeavesNothingOfAClientsHandshake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = LongServer(world);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        List<(byte[] Datagram, QuicPath Path)> flight = link.Server!.SendAll(link.Now);
        Assert.True(flight.Count >= 4, $"{flight.Count}");
        for (int i = 0; i < flight.Count; i++)
        {
            if (i == flight.Count - 3)              // (two wait for it: the ring keeps 4,096 octets, and more would end the connection)
            {
                QuicPaths.Lose(link, false, flight[i].Datagram, flight[i].Path);
            }
            else
            {
                link.Cross(false, flight[i].Datagram, flight[i].Path);
            }
        }

        link.Capture();
        byte[] ahead = QuicPaths.ToClient(link, 7, [0x01, .. new byte[900]]);
        link.Client.Receive(ahead, link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        List<(ulong At, byte[] Data)> waiting = Crypto(link, false, 2, [flight[^1].Datagram]);
        Dictionary<string, byte[]> planted = new()
        {
            ["CRYPTO octets that wait for others"] = waiting[^1].Data[^40..],
            ["a packet that waits for its key"] = ahead[^64..],
        };
        Plant(planted, "the Handshake secret we write under", link.Client.Secret(2, true));
        Plant(planted, "the Handshake secret we read under", link.Client.Secret(2, false));
        Wipe(link.Client, planted);
    }

    /// <summary>
    /// A server whose client's last flight is on its way: the packet of the client's that overtook it, the flight it would send again, the
    /// reset token among its parameters, and its secrets and keys - of the Handshake, of 1-RTT, and with 0-RTT the early one's - are gone.
    /// </summary>
    /// <param name="early">The client came again and sent 0-RTT data.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesNothingOfAServersHandshake(bool early)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[]? session, ulong now) = early ? FirstSession(world, client, server) : ((byte[]?)null, 0UL);
        using var link = new QuicLink(client, server, now: now, session: session, early: early);
        if (early)
        {
            Assert.Equal(0, link.Client.OpenStream());
            Assert.Equal(0, link.Client.Write(0, Mark(300), fin: true));
        }

        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        List<(byte[] Datagram, QuicPath Path)> flight = link.Server!.SendAll(link.Now);
        foreach ((byte[] d, QuicPath p) in flight)
        {
            link.Cross(false, d, p);
        }

        // Its Finished is lost and what it says next is not: that packet waits for its key, whose secret the server has since its own flight.
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        link.Capture();
        byte[] ahead = QuicPaths.ToServer(link, 40, [0x01, .. new byte[900]]);
        link.Server.Receive(ahead, link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);

        byte[] reset = new byte[16], id = link.Server.Scid;
        fixed (byte* k = server.ResetKeyOctets, c = id, t = reset)
        {
            Native.QuicResetToken(k, (nuint)server.ResetKeyOctets.Length, c, (nuint)id.Length, t);
        }

        List<(ulong At, byte[] Data)> sent = Crypto(link, false, 2, flight.Select(f => f.Datagram));
        Dictionary<string, byte[]> planted = new()
        {
            ["a packet that waits for its key"] = ahead[^64..],
            ["the flight's last octets"] = sent[^1].Data[^32..],
            ["the reset token"] = reset,
        };
        Plant(planted, "the Handshake secret we write under", link.Server.Secret(2, true));
        Plant(planted, "the Handshake secret we read under", link.Server.Secret(2, false));
        Plant(planted, "the 1-RTT secret we write under", link.Server.Secret(3, true));
        if (early)
        {
            Plant(planted, "the 0-RTT secret", link.Server.Secret(1, false));
        }

        Wipe(link.Server, planted);
    }

    /// <summary>
    /// A connection that has lived: stream data that waited for others and was delivered since, more that waits, CRYPTO octets that came too far
    /// ahead, datagrams that wait to go, the reason it was closed with, a server's tickets, and the keys of both generations around a key
    /// update are gone.
    /// </summary>
    /// <param name="ofServer">The server's side is judged, and the client is the peer (else the other way round).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesNothingOfAConnection(bool ofServer)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams parameters = QuicSide.DefaultParams();
        parameters.MaxDatagramFrameSize = 1200;
        parameters.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: parameters, maxEarlyData: 16384);
        using var client = new QuicSide(world, false, parameters: parameters);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint e = ofServer ? link.Server! : link.Client, peer = ofServer ? link.Client : link.Server!;

        // Data whose first datagram is the last to come: all the others wait in the pool's blocks, and are delivered from there.
        byte[] data = Mark(9000);
        long delivered = peer.OpenStream(), waits = peer.OpenStream();
        List<(byte[] Datagram, QuicPath Path)> sent = Burst(peer, delivered, data);
        foreach ((byte[] d, QuicPath p) in sent.Skip(1).Append(sent[0]))
        {
            link.Cross(ofServer, d, p);
        }

        Assert.Equal(data, e.Delivered((ulong)delivered).Data);
        link.Run();

        // And data whose first datagram is lost: the rest is still there when the connection ends.
        byte[] held = Mark(5000);
        sent = Burst(peer, waits, held);
        QuicPaths.Lose(link, ofServer, sent[0].Datagram, sent[0].Path);
        foreach ((byte[] d, QuicPath p) in sent.Skip(1))
        {
            link.Cross(ofServer, d, p);
        }

        // Post-handshake CRYPTO octets ahead of their place.
        byte[] far = Mark(50);
        byte[] frame = [0x06, .. TlsQuic.Varint(3000), .. TlsQuic.Varint((ulong)far.Length), .. far];
        ulong pn = QuicPaths.NextPn(peer) + 100;
        e.Receive(ofServer ? QuicPaths.ToServer(link, pn, frame) : QuicPaths.ToClient(link, pn, frame), link.Now);
        Assert.Equal(QuicApi.StateConnected, e.State);

        // The keys, before the update and after it: the next generation's are made ahead, the last one's stay a while.
        (byte[] Secret, int Suite) read = e.Secret(3, false)!.Value, write = e.Secret(3, true)!.Value;
        Dictionary<string, byte[]> planted = [], keys = [];
        Plant(keys, "the 1-RTT secret we read under", read);
        Plant(keys, "the 1-RTT secret we write under", write);
        Plant(keys, "the next secret we read under", Next(read));
        Plant(keys, "the next secret we write under", Next(write));
        link.Now = Math.Max(link.Now, QuicKeys.UpdateAt(e));
        Assert.Equal(0, e.UpdateKeys(link.Now));
        byte[] queued = Mark(400), reason = Mark(60);
        Assert.True(e.SendDatagram(queued) >= 0);
        Assert.Equal(0, e.Close(7, true, reason));
        foreach ((string what, byte[] octets) in keys.Where(k => Holds(e, k.Value)))
        {
            planted[what] = octets;
        }

        Assert.True(planted.Count(k => k.Key.EndsWith("IV", StringComparison.Ordinal)) >= 3, string.Join("; ", planted.Keys));
        planted["data delivered"] = data[6000..6100];
        planted["data that waits"] = held[^100..];
        planted["CRYPTO octets ahead of their place"] = far;
        planted["a datagram that waits to go"] = queued;
        planted["the reason"] = reason;
        if (ofServer)
        {
            List<(ulong At, byte[] Data)> tickets = Crypto(link, false, 3, link.Wire.Where(w => !w.FromClient).Select(w => w.Datagram));
            Assert.NotEmpty(tickets);
            planted["a ticket"] = tickets[0].Data[^64..];
        }

        Wipe(e, planted);

        // One stream's data, all that the window lets out at once.
        List<(byte[] Datagram, QuicPath Path)> Burst(QuicEndpoint from, long stream, byte[] octets)
        {
            Assert.True(stream >= 0);
            Assert.Equal(0, from.Write((ulong)stream, octets));
            QuicCc.SetTokens(from, Unheld, link.Now);
            List<(byte[] Datagram, QuicPath Path)> burst = from.SendAll(link.Now);
            Assert.True(burst.Count >= 4, $"{burst.Count}: {link.Describe()}");
            return burst;
        }

        // The next generation's secret (RFC 9001 6.1).
        static (byte[] Secret, int Suite) Next((byte[] Secret, int Suite) of)
        {
            QuicKey now, next;
            byte[] secret = new byte[of.Secret.Length];
            fixed (byte* s = of.Secret, n = secret)
            {
                Assert.Equal(0, Native.QuicKeyInit(&now, QuicApi.V1, of.Suite, s));
                Assert.Equal(0, Native.QuicKeyUpdate(&now, s, n, &next));
            }

            return (secret, of.Suite);
        }
    }

    /// <summary>
    /// A token that another one replaces is gone at once, whole: the application's by a shorter one of the application's, and by a server's Retry.
    /// (The wipe goes by the last one's length.)
    /// </summary>
    /// <param name="byRetry">A Retry brings the second one.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesNothingOfATokenThatAnotherReplaces(bool byRetry)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        byte[] first = Mark(1024), second = Mark(16);
        Assert.Equal(0, link.Client.SetToken(first));
        Assert.True(Holds(link.Client, first));
        if (byRetry)
        {
            foreach ((byte[] d, _) in link.Client.SendAll(link.Now))
            {
                byte[] bare = QuicWire.Long(0, QuicApi.V1, QuicModel.ReadHeader(d, 0)!.Dcid, link.Client.Scid, [], 0, [0x01, .. new byte[1200]],
                    QuicProtectTests.Aes128, QuicWire.InitialSecrets(QuicApi.V1, QuicModel.ReadHeader(d, 0)!.Dcid).Client);
                byte[] retry = QuicConnTests.RetryGate(link, bare)!;
                second = QuicModel.ReadHeader(retry, 0)!.Token;
                link.Client.Receive(retry, link.Now);
                break;
            }
        }
        else
        {
            Assert.Equal(0, link.Client.SetToken(second));
        }

        for (int at = 0; at < first.Length; at += Window)
        {
            Assert.False(Holds(link.Client, first.AsSpan(at, Window)), $"the first token's octets from {at} on are still there");
        }

        Wipe(link.Client, new Dictionary<string, byte[]> { ["the second token"] = second });
    }

    /// <summary>
    /// A first flight that begins again in another version leaves nothing of the one before: that hello named a session, so it was the longer of the
    /// two, and its token was the first version's. Every sixteen octets of either are gone at once.
    /// </summary>
    [Fact]
    public void LeavesNothingOfTheFlightAVersionNegotiationEnds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var both = new QuicSide(world, true, versions: [QuicApi.V1, QuicApi.V2], maxEarlyData: 16384);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        (byte[] session, ulong later) = FirstSession(world, client, both);
        using var link = new QuicLink(client, both, now: later, session: session, early: true);
        byte[] token = Mark(600);
        Assert.Equal(0, link.Client.SetToken(token));
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Wire.AddRange(flight.Select(d => (true, d)));
        byte[] hello = [.. Crypto(link, true, 0, flight).OrderBy(f => f.At).SelectMany(f => f.Data)];
        Assert.True(Holds(link.Client, hello.AsSpan(hello.Length - 32)) && Holds(link.Client, token));
        link.Client.Receive(QuicConnTests.VersionGate(flight[0], QuicApi.V2)!, link.Now);
        Assert.False(Holds(link.Client, hello.AsSpan(hello.Length - 32)), "the first hello's binder is still there");
        for (int at = 0; at < token.Length - Window; at += Window)
        {
            Assert.False(Holds(link.Client, token.AsSpan(at, Window)), $"the first version's token from {at} on is still there");
        }

        List<byte[]> again = link.Client.Send(link.Now);
        Assert.Equal(QuicApi.V2, QuicModel.ReadHeader(again[0], 0)!.Version);
        Wipe(link.Client, new Dictionary<string, byte[]>());
    }

    /// <summary>What is wiped has no memory any more: every call refuses it, httpasm_quic_set_token too, and a second wipe finds nothing to do.</summary>
    [Fact]
    public void RefusesATokenBehindTheWipe()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        Assert.Equal(0, endpoint.SetToken(Mark(20)));
        Assert.Equal(0, endpoint.Close(1, false));
        Assert.Equal(-1, endpoint.SetToken(Mark(20)));              // closed before it said a word: it says none with a token either
        Wipe(endpoint, new Dictionary<string, byte[]>());
        Assert.Equal(-1, endpoint.SetToken(Mark(20)));
        Native.QuicWipe(endpoint.Connection);
        Assert.Equal(QuicApi.StateClosed, endpoint.State);
    }
}
