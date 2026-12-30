using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's edges (M4 step 4a-2): what the handshake tests never meet - a random source that fails at each
/// draw, configurations and calls at their limits, tokens crafted under the server's own key to meet each rule a server
/// judges one by, sessions cut short or from another version, the close's reason at its 512 octets and its UTF-8 cut,
/// sends without room or burst, and a server's amplification allowance that ends inside a datagram.
/// </summary>
public sealed unsafe class QuicConnEdgeTests
{
    /// <summary>INTERNAL_ERROR (RFC 9000 20.1).</summary>
    private const ulong InternalError = 0x01;

    /// <summary>CRYPTO_ERROR for TLS's internal_error alert (0x100 + 80: RFC 9001 4.8).</summary>
    private const ulong CryptoInternalError = 0x150;

    /// <summary>INVALID_TOKEN.</summary>
    private const ulong InvalidToken = 0x0b;

    /// <summary>
    /// A random source that fails at any one draw of a side's handshake (RandomScript.FailAt walked over every draw a whole
    /// handshake makes, and one past) never breaks the connection's state: each failure ends as a refused start (every
    /// draw a client makes comes at connect; a server's setup, IDs and TLS's at accept), a close with INTERNAL_ERROR or
    /// TLS's internal_error (CRYPTO_ERROR 0x150), or nothing at all when the draw was one a connection can do without (a
    /// NEW_TOKEN's nonce: no token this connection). A server's outcome is its first accepted connection's: a refused
    /// accept loses the client's datagram, which nothing sends again before recovery (step 5).
    /// </summary>
    /// <param name="failServer">The server's source fails (else the client's).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SurvivesARandomSourceThatFailsAtAnyDraw(bool failServer)
    {
        Platform.RequireLinuxX64();
        int draws;
        using (var world = new QuicWorld())
        {
            var counting = new RandomScript();
            using var server = new QuicSide(world, true, random: failServer ? counting : null);
            using var client = new QuicSide(world, false, random: failServer ? null : counting);
            using var link = new QuicLink(client, server);
            link.Run();
            Assert.Equal(QuicApi.StateConnected, link.Client.State);
            draws = counting.Lengths.Count;
        }

        var outcomes = new SortedSet<string>();
        for (int k = 1; k <= draws + 1; k++)
        {
            using var world = new QuicWorld();
            var failing = new RandomScript { FailAt = k };
            using var server = new QuicSide(world, true, random: failServer ? failing : null);
            using var client = new QuicSide(world, false, random: failServer ? null : failing);
            QuicLink link;
            try
            {
                link = new QuicLink(client, server);
            }
            catch (InvalidOperationException)
            {
                Assert.False(failServer);
                outcomes.Add("refused");
                continue;
            }

            using (link)
            {
                link.Run();
                IEnumerable<QuicEndpoint> failing_ = failServer ? link.Accepted.Take(1) : [link.Client];
                foreach (QuicEndpoint e in failing_)
                {
                    if (e.StartAnswer == -1)
                    {
                        outcomes.Add("refused");
                    }
                    else if (e.State == QuicApi.StateConnected)
                    {
                        outcomes.Add("connected");
                    }
                    else if (e.StartAnswer == -2)
                    {
                        outcomes.Add("closed at accept");
                    }
                    else
                    {
                        QuicSeen? closed = e.Events.FirstOrDefault(v => v.Kind == QuicApi.EventClosed);
                        Assert.True(closed is not null && closed.A is InternalError or CryptoInternalError,
                            $"draw {k} of {draws}: state {e.State}\n{link.Describe()}");
                        outcomes.Add("closed");
                    }
                }
            }
        }

        Assert.Contains("refused", outcomes);
        Assert.Contains("connected", outcomes);
        Assert.True(!failServer || outcomes.Contains("closed") || outcomes.Contains("closed at accept"), string.Join(", ", outcomes));
    }

    /// <summary>
    /// The close's error and reason at their limits (httpasm_quic_close): an error of 2^62 is refused (no variable-length
    /// integer holds it); a null reason with a length is no reason; 600 octets are cut to 512; a cut that would split a
    /// UTF-8 character falls before it, one that ends at the cut is kept; 600 continuation octets (no character starts
    /// in them) are cut to nothing - each seen in the CONNECTION_CLOSE the peer reads.
    /// </summary>
    /// <param name="what">The case.</param>
    /// <param name="expected">The reason's octets the frame carries.</param>
    [Theory]
    [InlineData("null", 0)]
    [InlineData("600", 512)]
    [InlineData("split", 510)]
    [InlineData("whole", 512)]
    [InlineData("continuations", 0)]
    [Requirement("RFC9000-19.19-6.8.1")]
    public void KeepsTheCloseReasonWithinItsLimits(string what, int expected)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        Assert.Equal(-1, link.Client.Close(1UL << 62, false));
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        byte[] euro = "€"u8.ToArray();                        // a 3-octet character
        int answer = what switch
        {
            "null" => Native.QuicClose(link.Client.Connection, 7, 0, null, 5),
            "600" => link.Client.Close(7, false, [.. Enumerable.Repeat((byte)'a', 600)]),
            "split" => link.Client.Close(7, false, [.. Enumerable.Repeat((byte)'a', 510), .. euro, (byte)'b']),
            "continuations" => link.Client.Close(7, false, [.. Enumerable.Repeat((byte)0x80, 600)]),
            _ => link.Client.Close(7, false, [.. Enumerable.Repeat((byte)'a', 509), .. euro, (byte)'b']),
        };
        Assert.Equal(0, answer);
        int before = link.Wire.Count;
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        QuicSeen closed = Assert.Single(link.Server!.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.Equal(expected, closed.Data?.Length ?? 0);
        if (what == "whole")
        {
            Assert.Equal(euro, closed.Data![509..]);           // the character ends at 512: kept whole
        }

        Assert.True(link.Wire.Count > before);
    }

    /// <summary>
    /// A close whose reason does not fit its packet goes without it (httpasm_quic_close's contract; RFC 9000 19.19: the
    /// reason is for people, and one cut to the room could split a UTF-8 character): a client whose Initial carries a
    /// 1,000-octet token closes before any answer with a 512-octet reason - its Initial packet, the only one it can send,
    /// has room for the frame and not the reason, so the CONNECTION_CLOSE goes with an empty one.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.19-6.8.1")]
    public void LeavesOutAReasonThatDoesNotFit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using QuicEndpoint c = QuicEndpoint.Connect(client, 1000);
        Assert.Equal(0, c.SetToken(new byte[1000]));
        Assert.Equal(0, c.Close(7, false, [.. Enumerable.Repeat((byte)'a', 512)]));
        byte[] datagram = Assert.Single(c.Send(1000));
        byte[] odcid = QuicModel.ReadHeader(datagram, 8)!.Dcid;
        QuicWire.Packet initial = Assert.Single(QuicWire.Read(datagram, true, null, [odcid], 8, new QuicWire.Track()));
        QuicModel.Frame close = initial.Frames.Single(f => f.Type == 0x1c);
        Assert.Equal(7UL, close.V1);
        Assert.Empty(close.Data ?? []);
    }

    /// <summary>
    /// A server that sends neither tickets (no ticket keys, no store) nor tokens (no token key) still confirms the
    /// handshake (RFC 9001 4.1.2: HANDSHAKE_DONE as soon as it completes): its 1-RTT packets carry HANDSHAKE_DONE with no
    /// CRYPTO and no NEW_TOKEN - nothing else was owed - and the client reports no session and no token.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.1.2-1")]
    public void ConfirmsWithoutTicketsOrTokens()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, tokenKey: false, serverTls: c => c->TicketKeys = null);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.DoesNotContain(link.Client.Events, e => e.Kind is QuicApi.EventSession or QuicApi.EventNewToken);
        var track = new QuicWire.Track();
        List<QuicModel.Frame> frames = [];
        foreach ((bool fromClient, byte[] datagram) in link.Wire)
        {
            if (!fromClient)
            {
                frames.AddRange(QuicWire.Read(datagram, false, link, link.InitialIds, link.Client.Scid.Length, track)
                    .Where(p => p.Header.Type == 3).SelectMany(p => p.Frames));
            }
        }

        Assert.Single(frames, f => f.Type == 0x1e);
        Assert.DoesNotContain(frames, f => f.Type is 0x06 or 0x07);
    }

    /// <summary>
    /// What a configuration's TLS side must be (httpasm_quic_config_init): a client's without HTTPASM_TLS_QUIC, a server
    /// that carries a client's TLS configuration too, a server without its own, a client that carries a server's, a
    /// server's TLS without HTTPASM_TLS_QUIC, a client whose first version the library does not speak, a list naming a
    /// version it does not speak after one it does, a CRYPTO room past 2^24 - each refused; parameters given (max_udp_payload_size,
    /// ack_delay_exponent, max_ack_delay, active_connection_id_limit present) are kept as given.
    /// </summary>
    /// <param name="what">The fault, or "given" for parameters that are kept.</param>
    [Theory]
    [InlineData("client tls without quic")]
    [InlineData("server with client tls")]
    [InlineData("server without tls")]
    [InlineData("client with server tls")]
    [InlineData("server tls without quic")]
    [InlineData("client version 3")]
    [InlineData("unknown version listed")]
    [InlineData("room past 2^24")]
    [InlineData("given")]
    public void JudgesAConfigurationsTlsSideAndKeepsGivenParameters(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var other = new QuicSide(world, false);
        using var otherServer = new QuicSide(world, true);
        bool server = what.StartsWith("server", StringComparison.Ordinal);
        QuicParams given = QuicSide.DefaultParams();
        given.MaxUdpPayloadSize = 1500;
        given.AckDelayExponent = 5;
        given.MaxAckDelay = 40;
        given.ActiveConnectionIdLimit = 4;
        given.Present |= (1UL << 0x03) | (1UL << 0x0a) | (1UL << 0x0b) | (1UL << 0x0e);
        using var side = new QuicSide(world, server, parameters: what == "given" ? given : null, configure: c =>
        {
            switch (what)
            {
                case "client tls without quic":
                    c->TlsClient->Flags &= ~TlsEngine.Quic;
                    break;
                case "server with client tls":
                    c->TlsClient = other.TlsClient;
                    break;
                case "server without tls":
                    c->TlsServer = null;
                    break;
                case "client with server tls":
                    c->TlsServer = otherServer.TlsServer;
                    break;
                case "server tls without quic":
                    c->TlsServer->Flags &= ~TlsEngine.Quic;
                    break;
                case "client version 3":
                    c->Versions[0] = QuicApi.V1;
                    c->Version = 3;
                    break;
                case "unknown version listed":
                    c->Versions[0] = QuicApi.V1;
                    c->Versions[1] = 3;
                    break;
                case "room past 2^24":
                    c->CryptoRoom = (1u << 24) + 1;
                    break;
            }
        });
        if (what != "given")
        {
            Assert.Equal(-1, side.Answer);
            return;
        }

        Assert.Equal(0, side.Answer);
        Assert.Equal((1500UL, 5UL, 40UL, 4UL), (side.Config->Params.MaxUdpPayloadSize, side.Config->Params.AckDelayExponent,
            side.Config->Params.MaxAckDelay, side.Config->Params.ActiveConnectionIdLimit));
    }

    /// <summary>
    /// The configuration's parameters within the room a server's 0-RTT context gives them (httpasm_quic_config_init): a
    /// server's parameters - grown here by a version_information of the caller's, 4 octets a version (the connection
    /// writes its own in their place) - that encode in at most 2,032 octets (HTTPASM_TLS_QUIC_PARAMS_MAX less the 16 of
    /// the version list the context goes on with) pass, and a server of them accepts a client and completes its handshake;
    /// 4 octets more are refused at config_init. The check took the whole 2,048 until M4 step 4a-2's part 3, and a
    /// server of 2,033 to 2,048 octets then refused every client at accept. (M4 step 7c) An application context
    /// (config.context, HTTP/3's settings) ends the 0-RTT context and takes its octets from the same room: with
    /// HTTPASM_QUIC_CONTEXT_MAX of them, parameters of 2,032 less it pass - the accept writing all three into the 2,048 -
    /// and 4 octets more are refused.
    /// </summary>
    /// <param name="context">The server's application context's octets (0: none).</param>
    [Theory]
    [InlineData(0u)]
    [InlineData(QuicApi.ContextMax)]
    public void BoundsItsParametersByTheEarlyDataContext(uint context)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte* octets = (byte*)System.Runtime.InteropServices.NativeMemory.Alloc(QuicApi.ContextMax);
        new Span<byte>(octets, (int)QuicApi.ContextMax).Fill(0xC7);
        QuicConfigSetter withContext = c =>
        {
            c->Context = context > 0 ? octets : null;
            c->ContextLength = context;
        };
        uint* versions = (uint*)System.Runtime.InteropServices.NativeMemory.Alloc(4 * 600);
        try
        {
            for (int i = 0; i < 600; i++)
            {
                versions[i] = BinaryPrimitives.ReverseEndianness(i % 2 == 0 ? QuicApi.V1 : QuicApi.V2);
            }

            QuicParams With(uint count)
            {
                QuicParams p = QuicSide.DefaultParams();
                p.Present |= 1UL << 0x11;
                p.ChosenVersion = QuicApi.V1;
                p.AvailableVersions = (byte*)versions;
                p.AvailableCount = count;
                return p;
            }

            long Length(uint count)
            {
                QuicParams p = With(count);
                byte* o = stackalloc byte[4096];
                return Native.QuicParamsWrite(&p, 1, o, 4096);
            }

            uint fits = 1;
            long room = 2032 - context;
            while (Length(fits + 1) <= room)
            {
                fits++;
            }

            Assert.InRange(Length(fits + 1), room + 1, room + 16);     // the room without the list (or the context) took it
            using (var refused = new QuicSide(world, true, parameters: With(fits + 1), configure: withContext))
            {
                Assert.Equal(-1, refused.Answer);
            }

            using var server = new QuicSide(world, true, parameters: With(fits), configure: withContext);
            Assert.Equal(0, server.Answer);
            using var client = new QuicSide(world, false);
            using var link = new QuicLink(client, server);
            link.Run();
            Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
                && link.Server.State == QuicApi.StateConnected, link.Describe());
        }
        finally
        {
            System.Runtime.InteropServices.NativeMemory.Free(versions);
            System.Runtime.InteropServices.NativeMemory.Free(octets);
        }
    }

    /// <summary>
    /// A server's Initial CRYPTO ring holds a whole ClientHello (the hello is read whole before TLS takes it): with a CRYPTO
    /// room larger than TLS's largest message the room is kept as it is; the handshake completes either way.
    /// (M4 step 12a) A room past 4,096 octets is RFC 9000 7.5-2#2's MAY: the caller's to take.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.5-2#2")]
    public void SizesTheServersHelloRingFromTheRoomOrTheLargestMessage()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, configure: c => c->CryptoRoom = 1 << 20);
        using var client = new QuicSide(world, false);
        Assert.Equal(0, server.Answer);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
    }

    /// <summary>
    /// The calls' optional pointers: a connection started without a path (its path all zero), a send without a burst to
    /// describe (the octets alone), a send with less than a datagram's room (nothing written), an expiry of a closed
    /// connection (-1); and the one that is not optional - connect without memory, however long it says it is, is
    /// refused (-1) before anything is written to it.
    /// </summary>
    [Fact]
    public void TakesItsOptionalPointersAbsent()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        byte* connection = (byte*)System.Runtime.InteropServices.NativeMemory.AlignedAlloc(QuicApi.ConnectionSize, 16);
        byte* memory = (byte*)System.Runtime.InteropServices.NativeMemory.AllocZeroed((nuint)client.Config->Memory);
        byte* output = (byte*)System.Runtime.InteropServices.NativeMemory.AllocZeroed(4096);
        try
        {
            Assert.Equal(-1, Native.QuicConnect(connection, client.Config, null, (nuint)client.Config->Memory, null, null, 1000));
            Assert.Equal(0, Native.QuicConnect(connection, client.Config, memory, (nuint)client.Config->Memory, null, null, 1000));
            Assert.Equal(0L, Native.QuicSend(connection, output, 1199, 1000, null));
            long n = Native.QuicSend(connection, output, 4096, 1000, null);
            Assert.True(n >= QuicApi.MinDatagram);
            Native.QuicWipe(connection);
            Assert.Equal(-1L, Native.QuicExpire(connection, 2000, null, 0));
            Assert.Equal(ulong.MaxValue, Native.QuicDeadline(connection));
        }
        finally
        {
            System.Runtime.InteropServices.NativeMemory.AlignedFree(connection);
            System.Runtime.InteropServices.NativeMemory.Free(memory);
            System.Runtime.InteropServices.NativeMemory.Free(output);
        }
    }

    /// <summary>
    /// A session given to connect that is not a whole QUIC session is never resumed: one too short for the trailer or
    /// without its "QSN1" goes to TLS as it is, which refuses it (connect's -1: TLS's own judgment of sessions); one whose
    /// trailer names parameters past what is there or past the room (HTTPASM_TLS_QUIC_PARAMS_MAX: 0xFFFF), or another
    /// version (RFC9369-5-1), is dropped and the client connects with a full handshake. A session_save without room for
    /// the parameters after TLS's part is refused, and so is a session asked of a client before its handshake gave it
    /// the server's parameters. 0-RTT asked for without a session is a full handshake too, nothing sent early.
    /// </summary>
    [Fact]
    [Requirement("RFC9369-5-1")]
    public void DropsSessionsThatAreNotWhole()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        byte[] session;
        ulong later;
        using (QuicEndpoint fresh = QuicEndpoint.Connect(client, 1000))
        {
            Assert.Null(fresh.SaveSession(0));
        }

        using (var first = new QuicLink(client, server))
        {
            first.Run();
            // (7c) the session saved as its ticket came: the ticket's octets lie in the datagram that carried it
            session = first.Client.Sessions[0];
            Assert.NotNull(session);
            Assert.Null(first.Client.SaveSession(0, capacity: session.Length - 1));   // (refused before the ticket is read)
            later = first.Now + 1_000_000;
        }

        int length = BinaryPrimitives.ReadUInt16BigEndian(session.AsSpan(session.Length - 10));
        byte[] longer = (byte[])session.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(longer.AsSpan(session.Length - 10), (ushort)(session.Length));
        byte[] past = (byte[])session.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(past.AsSpan(session.Length - 10), 2000);
        byte[] huge = (byte[])session.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(huge.AsSpan(session.Length - 10), 0xFFFF);
        // as long as its trailer says: 65,535 octets of parameters past the room the connection keeps for them
        // (HTTPASM_TLS_QUIC_PARAMS_MAX), which must be dropped by their count, never copied
        byte[] vast = [.. new byte[70_000], 0xFF, 0xFF, .. session[^8..]];
        byte[] v2 = (byte[])session.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(v2.AsSpan(session.Length - 8), QuicApi.V2);
        byte[] magic = (byte[])session.Clone();
        magic[^1] ^= 1;
        Assert.True(length > 0);
        foreach (byte[] cut in new[] { session[..9], magic })
        {
            using QuicEndpoint refused = QuicEndpoint.Connect(client, later, session: cut);
            Assert.Equal(-1, refused.StartAnswer);
        }

        foreach (byte[] broken in new[] { longer, past, huge, vast, v2 })
        {
            using var link = new QuicLink(client, server, now: later, session: broken);
            link.Run();
            Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
            Assert.Equal(0u, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags & QuicApi.EfResumed);
            later += 1_000_000;
        }

        using var asked = new QuicLink(client, server, now: later, early: true);
        asked.Run();
        Assert.True(asked.Client.State == QuicApi.StateConnected, asked.Describe());
        Assert.Equal(0u, Assert.Single(asked.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags
            & (QuicApi.EfResumed | QuicApi.EfEarly));
        Assert.Null(asked.Client.Secret(1, true));                    // no 0-RTT key
    }

    /// <summary>
    /// A server's amplification allowance that ends inside a datagram (RFC 9000 8.1): a client datagram of 1,250 octets
    /// (its Initial and 50 octets after it) leaves the server, after three full datagrams, 150 octets - not enough for a
    /// padded Initial, so the rest goes as a smaller Handshake-only datagram - and the handshake completes.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1-4#1")]
    public void SpendsAnAllowanceThatEndsInsideADatagram()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, chain: Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray());
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Cross(true, [.. flight[0], .. new byte[50]]);
        for (int i = 1; i < flight.Count; i++)
        {
            link.Cross(true, flight[i]);
        }

        long received = flight.Sum(d => (long)d.Length) + 50;
        List<byte[]> sent = link.Server!.Send(link.Now);
        Assert.Equal(3 * received, sent.Sum(d => (long)d.Length));
        Assert.True(sent[^1].Length < QuicApi.MinDatagram, $"{sent[^1].Length}");
        foreach (byte[] d in sent)
        {
            link.Cross(false, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server.State == QuicApi.StateConnected, link.Describe());
    }

    /// <summary>
    /// (M4 step 12c) The Handshake flight before the 1-RTT packets at every end of an amplification allowance (RFC 9000
    /// 8.1; quic_send.asm's rule of a flight before the packets that need it): a server whose flight - a long chain -
    /// passes three times what came, with 0.5-RTT data owed (its application wrote on a stream of its own as the client's
    /// flight came), the client's datagram longer by 0 to 100 octets, so the allowance's last datagram has 0 to 300 octets
    /// after three full ones. Whatever its size, the Handshake packet takes it all - a room the 96 octets reserved for the
    /// later packet overdraw (96 and less), a room under the reserve too small for the Handshake header, its octet and its
    /// tag (46 octets: under 142), one that holds those but not a CRYPTO frame's fields and an octet (144), or a room the
    /// flight overflows (the rest); a last datagram of 48 octets holds the header but no frame, and goes unwritten - so
    /// no 1-RTT packet goes before the flight's last octet, which lies past the allowance: there is none in the
    /// allowance at all. Every octet of it a Handshake
    /// packet can use goes (all but a last datagram under 51 octets - the header's 29, a CRYPTO frame's 5 fields, an
    /// octet of data, the tag - which carries nothing), and delivered, the handshake completes and the client reads the
    /// stream. (Before, a last datagram of 142 octets or more left the 1-RTT packet its 96, and a smaller one went to it
    /// whole.)
    /// </summary>
    /// <param name="extra">Octets past the client's 1,200: the last datagram's room is three times as many.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(20)]
    [InlineData(32)]
    [InlineData(40)]
    [InlineData(47)]
    [InlineData(48)]
    [InlineData(50)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(100)]
    [Requirement("RFC9000-8.1-4#1")]
    public void SendsItsHandshakeFlightFirstAtEveryAllowance(int extra)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, chain: Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray());
        using var client = new QuicSide(world, false, clientTls: c =>
        {
            c->Groups[0] = TlsEngine.X25519;
            c->GroupCount = 1;
            c->ShareCount = 1;
        });
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        Assert.Single(flight);                                      // (an X25519 ClientHello: one datagram)
        link.Cross(true, [.. flight[0], .. new byte[extra]]);
        long received = flight[0].Length + extra;
        long id = link.Server!.OpenStream(unidirectional: true);
        Assert.True(id >= 0, $"stream {id}");
        Assert.Equal(0, link.Server.Write((ulong)id, "an answer at 0.5-RTT"u8.ToArray(), fin: true));
        List<byte[]> sent = link.Server.Send(link.Now);
        long full = 3L * QuicApi.MinDatagram;
        long tail = (3 * received) - full;
        Assert.Equal(full + (tail >= 51 ? tail : 0), sent.Sum(d => (long)d.Length));
        link.Capture();
        var track = new QuicWire.Track();
        List<QuicWire.Packet> packets = [.. sent.SelectMany(d => QuicWire.Read(d, false, link, link.InitialIds, link.Client.Scid.Length, track))];
        Assert.DoesNotContain(packets, p => p.Header.Type == 3);
        Assert.Null(QuicWire.FlightBeforeLaterPackets(packets));
        foreach (byte[] d in sent)
        {
            link.Cross(false, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal("an answer at 0.5-RTT"u8.ToArray(), link.Client.Delivered((ulong)id).Data);
    }

    /// <summary>
    /// A server without a token key issues no NEW_TOKEN and cannot tell any token (8.1.3): the handshake completes with no
    /// NEW_TOKEN event, and a client's token is taken as no token at all.
    /// </summary>
    [Fact]
    public void ServesWithoutATokenKey()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, tokenKey: false);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        Assert.Equal(0, link.Client.SetToken([1, 2, 3, 4]));
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventNewToken);
    }

    /// <summary>The client's address as a server's tokens bind it: the family, then (a Retry's) the port, then its 16
    /// octets - host-order words, as ha_quic_token_address lays them out.</summary>
    /// <param name="withPort">A Retry's (with the port).</param>
    /// <param name="portShift">(M4 step 12a) Added to the port bound (0: the client's own) - a token bound to another port
    /// of the client's address.</param>
    /// <returns>18 or 20 octets.</returns>
    private static byte[] TokenAddress(bool withPort, ushort portShift = 0)
    {
        HttpAsmAddress remote = QuicLink.ServerPath.Remote;
        List<byte> a = [(byte)remote.Family, (byte)(remote.Family >> 8)];
        if (withPort)
        {
            ushort port = (ushort)(remote.Port + portShift);
            a.AddRange([(byte)port, (byte)(port >> 8)]);
        }

        for (int i = 0; i < 16; i++)
        {
            a.Add(remote.Address[i]);
        }

        return [.. a];
    }

    /// <summary>A token sealed under a server's own key (httpasm_quic_token_seal) with the content given - what a test
    /// crafts to meet each rule ha_quic_token_in judges.</summary>
    /// <param name="server">The server's side (its token key).</param>
    /// <param name="content">The content: kind, version (little-endian), time (little-endian), a Retry's IDs.</param>
    /// <param name="withPort">Bound to the address with its port (a Retry's) or without (a NEW_TOKEN's).</param>
    /// <param name="portShift">(M4 step 12a) Added to the port bound (0: the client's own port).</param>
    /// <returns>The token.</returns>
    private static byte[] Seal(QuicSide server, byte[] content, bool withPort, ushort portShift = 0)
    {
        byte[] nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(12);
        byte[] address = TokenAddress(withPort, portShift);
        byte[] output = new byte[256];
        fixed (byte* n = nonce, a = address, c = content, o = output)
        {
            long length = Native.QuicTokenSeal(server.TokenKey, n, a, (nuint)address.Length, c, (nuint)content.Length, o, 256);
            Assert.True(length > 0);
            return output[..(int)length];
        }
    }

    /// <summary>A token's content: kind, version, time, then (when given) the original and the Retry's IDs with their
    /// lengths.</summary>
    /// <param name="kind">1 Retry, 2 NEW_TOKEN, or another.</param>
    /// <param name="version">The version.</param>
    /// <param name="time">When it was made, microseconds.</param>
    /// <param name="odcid">A Retry's original Destination ID (null: none).</param>
    /// <param name="rscid">A Retry's own ID (null: none).</param>
    /// <returns>The content.</returns>
    private static byte[] Content(byte kind, uint version, ulong time, byte[]? odcid = null, byte[]? rscid = null)
    {
        List<byte> c = [kind];
        c.AddRange(BitConverter.GetBytes(version));
        c.AddRange(BitConverter.GetBytes(time));
        if (odcid is not null)
        {
            c.Add((byte)odcid.Length);
            c.AddRange(odcid);
        }

        if (rscid is not null)
        {
            c.Add((byte)rscid.Length);
            c.AddRange(rscid);
        }

        return [.. c];
    }

    /// <summary>A client's tokens, each with what it does for the client's address: "validated"; "unvalidated", as none would leave it; or "invalid", a
    /// Retry's that does not hold. One list for a server that serves an unproven address and for one that has every address proven first.</summary>
    public static TheoryData<string, string> Tokens => new()
    {
        { "none", "unvalidated" },
        { "new token", "validated" },
        { "new token, short life set", "validated" },
        { "new token, other version", "unvalidated" },
        { "new token, future", "unvalidated" },
        { "new token, future, any life", "unvalidated" },
        { "new token, too old", "unvalidated" },
        { "kind 3", "unvalidated" },
        { "kind 3 with port", "unvalidated" },
        { "too short", "unvalidated" },
        { "new token, other length", "unvalidated" },
        { "new token, an observation", "validated" },
        { "not ours", "unvalidated" },
        { "too long", "unvalidated" },
        { "retry kind without port", "unvalidated" },
        { "retry, other port", "unvalidated" },
        { "retry", "validated" },
        { "retry, life set", "validated" },
        { "retry, other version", "invalid" },
        { "retry, future", "invalid" },
        { "retry, too old", "invalid" },
        { "retry, odcid 21", "invalid" },
        { "retry, rscid 21", "invalid" },
        { "retry, extra octet", "invalid" },
        { "retry, other length", "invalid" },
        { "retry, other id", "invalid" },
    };

    /// <summary>
    /// Every rule a server judges a client's token by (ha_quic_token_in; RFC 9000 8.1.2-8.1.4), each met by a token sealed
    /// under the server's own key or another's: a NEW_TOKEN token that holds validates the address (the server's first
    /// flight, past three times the client's datagrams, goes out whole); one from another version, from the server's
    /// future (under any lifetime: its age would wrap), past its lifetime (a day, at a clock past a day), of an unknown kind (bound to the address alone, or with
    /// its port as a Retry's), too short, (5d) of a length no token of ours has - a NEW_TOKEN token's content is 13 octets,
    /// or 47 with an observation (Careful Resume's; one validates the address like the plain one, whatever the server's
    /// configuration) -, not ours (it does not open), or longer than any of ours leaves the client
    /// unvalidated (8.1.3-10#2: no more than three times); a Retry token that does not hold - another
    /// version, the future, past the Retry lifetime, its IDs longer than 20, its fields not exactly there, its Retry ID
    /// not the Initial's Destination ID - closes with INVALID_TOKEN (8.1.2-5: accept's -2). (M4 step 12a) A Retry token
    /// carries the version (RFC 9369 4.1's MAY, taken): a client that switched versions after a Retry presents one of
    /// another version, and its connection ends with INVALID_TOKEN - 8.1.2-5's answer to a Retry token that does not hold,
    /// where 4.1 would have the packet dropped: the client takes no second Retry, so it would only wait.
    /// (M4 step 12a) The kind tells the server how it gave each token (RFC 9000 8.1.1-1); lifetimes - a day, a Retry's
    /// 10 seconds - bound each (8.1.3-3) and so its replay (8.1.4-5#1, 21.3-2). A Retry token bound to another port of the
    /// client's address opens to nothing - the port is bound in (8.1.4-3: the source port held constant) - and leaves the
    /// client unvalidated, as any token not ours, or none at all.
    /// </summary>
    /// <param name="what">The token's case.</param>
    /// <param name="expected">"validated", "unvalidated" or "invalid".</param>
    [Theory]
    [MemberData(nameof(Tokens))]
    [Requirement("RFC9000-8.1.3-10#1", "RFC9000-8.1.3-10#2", "RFC9000-8.1.2-5", "RFC9000-8.1.4-4#2", "RFC9369-5-2", "RFC9369-4.1-2#3")]
    [Requirement("RFC9000-8.1.1-1", "RFC9000-8.1.3-3", "RFC9000-8.1.4-5#1", "RFC9000-21.3-2", "RFC9000-8.1.4-3")]
    public void JudgesAClientsTokenByEveryRule(string what, string expected) => JudgeToken(what, expected, proven: false);

    /// <summary>
    /// (2026-12-30) The same tokens at a server that gives a connection only to an address that is proven (HTTPASM_QUIC_CF_RETRY). One that holds
    /// gets its connection at once, and a Retry token that does not hold its INVALID_TOKEN, as from any server. Every other token does what none
    /// would: httpasm_quic_accept answers -3 and keeps nothing - all of the memory that a connection would have had holds numbers alone -, and the
    /// client that is then sent a Retry comes back with the Retry's token and connects (RFC 9000 8.1.3-10#2). Until then such a server had no way to
    /// learn that a token had proven nothing, and served its client.
    /// </summary>
    /// <param name="what">The token's case.</param>
    /// <param name="expected">"validated", "unvalidated" or "invalid".</param>
    [Theory]
    [MemberData(nameof(Tokens))]
    [Requirement("RFC9000-8.1.3-10#2", "RFC9000-8.1.3-10#3", "RFC9000-8.1.2-5")]
    public void GivesAConnectionToAProvenAddressAloneWhenAsked(string what, string expected) => JudgeToken(what, expected, proven: true);

    /// <summary>One client with one token at one server, for the two theories above.</summary>
    /// <param name="what">The token's case.</param>
    /// <param name="expected">What the token does for the client's address: "validated", "unvalidated" or "invalid".</param>
    /// <param name="proven">Whether the server gives a connection to a proven address alone (HTTPASM_QUIC_CF_RETRY).</param>
    private static void JudgeToken(string what, string expected, bool proven)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, flags: proven ? QuicApi.CfRetry : 0,
            chain: Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray(), configure: c =>
            {
                if (what.Contains("life set", StringComparison.Ordinal))
                {
                    c->TokenLifetime = 60_000_000;
                    c->RetryLifetime = 5_000_000;
                }

                if (what.Contains("any life", StringComparison.Ordinal))
                {
                    c->TokenLifetime = ulong.MaxValue;              // (a future token is refused for its time alone)
                }
            });
        // the client's IDs scripted (setup's grease draw, then its own ID, then the server's first): a Retry token names
        // the Destination ID the Initial carries
        byte[] dcid = [0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8];
        byte[] odcid = [0x0d, 1, 2, 3, 4, 5, 6, 7];
        using var client = new QuicSide(world, false, random: new RandomScript().Then(new byte[8], [1, 2, 3, 4, 5, 6, 7, 8], dcid));
        // a token past a day's life needs a clock past a day (else its time is before the clock's zero)
        ulong now = what == "new token, too old" ? 200_000_000_000UL : 10_000_000_000UL;
        using var other = new QuicSide(world, true);
        byte[] token = what switch
        {
            "none" => [],
            "new token" or "new token, short life set" => Seal(server, Content(2, QuicApi.V1, now - 30_000_000), false),
            "new token, other version" => Seal(server, Content(2, QuicApi.V2, now - 1000), false),
            "new token, future" or "new token, future, any life" => Seal(server, Content(2, QuicApi.V1, now + 60_000_000), false),
            "new token, too old" => Seal(server, Content(2, QuicApi.V1, now - 86_400_000_001UL - 100_000), false),
            "kind 3" => Seal(server, Content(3, QuicApi.V1, now - 1000), false),
            "kind 3 with port" => Seal(server, Content(3, QuicApi.V1, now - 1000), true),
            "too short" => Seal(server, Content(2, QuicApi.V1, now - 1000)[..12], false),
            "new token, other length" => Seal(server, [.. Content(2, QuicApi.V1, now - 1000), 0], false),
            "new token, an observation" => Seal(server, [.. Content(2, QuicApi.V1, now - 1000), .. new byte[34]], false),
            "not ours" => Seal(other, Content(2, QuicApi.V1, now - 1000), false),
            "too long" => [.. Seal(server, Content(2, QuicApi.V1, now - 1000), false), .. new byte[60]],
            "retry kind without port" => Seal(server, Content(1, QuicApi.V1, now - 1000, odcid, dcid), false),
            "retry, other port" => Seal(server, Content(1, QuicApi.V1, now - 1000, odcid, dcid), true, portShift: 1),
            "retry" or "retry, life set" => Seal(server, Content(1, QuicApi.V1, now - 1_000_000, odcid, dcid), true),
            "retry, other version" => Seal(server, Content(1, QuicApi.V2, now - 1000, odcid, dcid), true),
            "retry, future" => Seal(server, Content(1, QuicApi.V1, now + 1_000_000, odcid, dcid), true),
            "retry, too old" => Seal(server, Content(1, QuicApi.V1, now - 10_000_001 - 100_000, odcid, dcid), true),
            "retry, odcid 21" => Seal(server, Content(1, QuicApi.V1, now - 1000, new byte[21], dcid), true),
            "retry, rscid 21" => Seal(server, Content(1, QuicApi.V1, now - 1000, odcid, new byte[21]), true),
            "retry, extra octet" => Seal(server, [.. Content(1, QuicApi.V1, now - 1000, odcid, dcid), 0], true),
            "retry, other length" => Seal(server, Content(1, QuicApi.V1, now - 1000, odcid, dcid[..7]), true),
            _ => Seal(server, Content(1, QuicApi.V1, now - 1000, odcid, [.. dcid[..7], 0xff]), true),
        };
        using var link = new QuicLink(client, server, now: now);
        if (token.Length != 0)
        {
            Assert.Equal(0, link.Client.SetToken(token));
        }

        List<byte[]> flight = link.Client.Send(link.Now);
        Assert.Equal(dcid, QuicModel.ReadHeader(flight[0], 8)!.Dcid);
        foreach (byte[] d in flight)
        {
            link.Cross(true, d);
        }

        if (proven && expected == "unvalidated")
        {
            Assert.Null(link.Server);
            Assert.All(link.Accepted, e =>
            {
                Assert.Equal((-3, QuicApi.StateClosed), (e.StartAnswer, e.State));
                Assert.Empty(QuicWipeTests.Octets(e.Memory));
            });
            int asked = link.Accepted.Count;
            link.Run();                             // (the link has answered each with a Retry; the client takes the first)
            Assert.Equal(asked + 1, link.Accepted.Count);
            Assert.Equal((0, QuicApi.StateConnected), (link.Accepted[^1].StartAnswer, link.Server!.State));
            Assert.Equal(QuicApi.StateConnected, link.Client.State);
            return;
        }

        QuicEndpoint accepted = Assert.Single(link.Accepted);
        if (expected == "invalid")
        {
            Assert.Equal((-2, QuicApi.StateClosing), (accepted.StartAnswer, accepted.State));
            link.Run();
            Assert.Equal(InvalidToken, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventClosed).A);
            return;
        }

        Assert.Equal(0, accepted.StartAnswer);
        int received = flight.Sum(d => d.Length);
        int sent = link.Server!.Send(link.Now).Sum(d => d.Length);
        if (expected == "validated")
        {
            Assert.True(sent > 3 * received, $"{sent} of {received}");
        }
        else
        {
            Assert.Equal(3 * received, sent);
        }
    }

    /// <summary>
    /// What httpasm_quic_send_retry refuses (nothing to send): a client's configuration, a configuration without a token
    /// key, a received packet that is not an Initial, a Destination ID under 8 octets or a Source ID past 20 (no Retry can
    /// name them), no path (the token binds the client's address), and a random source that fails at its first draw (the
    /// token's nonce) or its second (the Retry's new ID); and with all of it right, a Retry whose integrity tag verifies
    /// under the client's ID.
    /// </summary>
    [Fact]
    public void RefusesARetryItCannotMake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var keyless = new QuicSide(world, true, tokenKey: false);
        using var broken = new QuicSide(world, true, random: new RandomScript { Broken = true });
        // the draws a server's configuration makes before any Retry, so the second failure lands on the Retry's ID
        var counting = new RandomScript();
        using (new QuicSide(world, true, random: counting))
        {
        }

        var secondDraw = new RandomScript { FailAt = counting.Lengths.Count + 2 };
        using var failsSecond = new QuicSide(world, true, random: secondDraw);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        byte[] first = link.Client.Send(link.Now)[0];
        long Retry(QuicSide side, byte[] datagram, bool noPath = false)
        {
            fixed (byte* d = datagram)
            {
                QuicHeaderView view;
                if (Native.QuicHeader(d, (nuint)datagram.Length, 8, &view) != 0)
                {
                    return -100;
                }

                byte[] out_ = new byte[512];
                QuicPath path = QuicLink.ServerPath;
                fixed (byte* o = out_)
                {
                    return Native.QuicSendRetry(side.Config, &view, noPath ? null : &path, link.Now, o, 512);
                }
            }
        }

        Assert.True(Retry(server, first) > 0);
        Assert.Equal(-1, Retry(client, first));
        Assert.Equal(-1, Retry(keyless, first));
        Assert.Equal(-1, Retry(server, first, noPath: true));
        Assert.Equal(-1, Retry(broken, first));
        int drawn = secondDraw.Lengths.Count;
        Assert.Equal(-1, Retry(failsSecond, first));
        Assert.Equal(new[] { 12, 8 }, secondDraw.Lengths.Skip(drawn));   // the nonce, then the ID that failed
        byte[] handshake = QuicWire.Long(2, QuicApi.V1, link.OriginalDcid, link.Client.Scid, [], 0, new byte[32],
            QuicProtectTests.Aes128, new byte[32]);
        Assert.Equal(-1, Retry(server, handshake));
        byte[] shortId = QuicWire.Long(0, QuicApi.V1, [1, 2, 3, 4, 5, 6, 7], link.Client.Scid, [], 0, new byte[32],
            QuicProtectTests.Aes128, new byte[32]);
        Assert.Equal(-1, Retry(server, shortId));
    }

    /// <summary>
    /// (M4 step 12a) A NEW_TOKEN token validates once with a claims register (config.token_claims; RFC 9000 8.1.4-5#3: such
    /// tokens SHOULD NOT be accepted multiple times): a token of the server's, made an hour ago, validates its client's
    /// address - the server's first flight, past three times what came, goes out whole - and the same token on a second
    /// connection leaves that client unvalidated (exactly three times). Without a register the same token validates both
    /// connections (bound to its client's address and its lifetime alone). (2026-12-30) So a server that has every address proven
    /// gives the second no connection, but asks for another proof.
    /// </summary>
    /// <param name="register">The server keeps a claims register.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9000-8.1.4-5#3")]
    public void TakesANewTokenTokenOnceWithAClaimsRegister(bool register)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims(tolerance: 86_400_000);
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, chain: Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray(),
            configure: c => c->TokenClaims = register ? claims.Filter : null);
        // (a clock past the register's first generation - two tolerances, two days here, from its start at 0 - which
        // refuses every claim)
        const ulong now = 200_000_000_000UL;
        // (an hour: its age in the register's milliseconds well inside the day, in microseconds well past it)
        byte[] token = Seal(server, Content(2, QuicApi.V1, now - 3_600_000_000), false);

        // One connection presenting the token: whether the server's first flight passed three times what came.
        bool Validated()
        {
            using var client = new QuicSide(world, false);
            using var link = new QuicLink(client, server, now: now);
            Assert.Equal(0, link.Client.SetToken(token));
            List<byte[]> flight = link.Client.Send(link.Now);
            foreach (byte[] d in flight)
            {
                link.Cross(true, d);
            }

            int received = flight.Sum(d => d.Length);
            int sent = link.Server!.Send(link.Now).Sum(d => d.Length);
            Assert.True(sent >= 3 * received, $"{sent} of {received}");
            return sent > 3 * received;
        }

        Assert.True(Validated());
        Assert.Equal(!register, Validated());
        server.Config->Flags |= QuicApi.CfRetry;
        using var third = new QuicSide(world, false);
        using var again = new QuicLink(third, server, now: now);
        Assert.Equal(0, again.Client.SetToken(token));
        again.Cross(true, again.Client.Send(again.Now)[0]);
        Assert.Equal(register ? -3 : 0, again.Accepted[0].StartAnswer);
    }

    /// <summary>
    /// (M4 step 12a) A server's stateless refusal of a new connection (httpasm_quic_send_refusal; RFC 9000 5.2.2-5): for a
    /// client's first datagram, in version 1 and in version 2, an Initial to the client's Source ID carrying
    /// CONNECTION_CLOSE with CONNECTION_REFUSED - 31 to 71 octets, far smaller than the 1,200-octet datagram it answers,
    /// taking exactly its room - which the client takes and ends with at once: CLOSED with CONNECTION_REFUSED and no frame
    /// type, draining. Refused (-1): a client's configuration, a packet that is no Initial, a Destination ID under 8
    /// octets or past 20 (a view no parse makes: RFC 9000 17.2's limit), a version whose Initial keys the library cannot
    /// make, a room one octet short, a random source that fails.
    /// </summary>
    /// <param name="version">The client's version (the server's too).</param>
    [Theory]
    [InlineData(QuicApi.V1)]
    [InlineData(QuicApi.V2)]
    [Requirement("RFC9000-5.2.2-5")]
    public void RefusesANewConnectionStatelessly(uint version)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [version]);
        using var broken = new QuicSide(world, true, versions: [version], random: new RandomScript { Broken = true });
        using var client = new QuicSide(world, false, versions: [version], version: version);
        using var link = new QuicLink(client, server);
        byte[] first = link.Client.Send(link.Now)[0];
        Assert.True(first.Length >= QuicApi.MinDatagram);
        byte[] refusal = [];                                        // (the last refusal made)
        long Refuse(QuicSide side, byte[] datagram, int room = 512, Func<QuicHeaderView, QuicHeaderView>? edit = null)
        {
            fixed (byte* d = datagram)
            {
                QuicHeaderView view;
                Assert.Equal(0, Native.QuicHeader(d, (nuint)datagram.Length, 8, &view));
                if (edit is not null)
                {
                    view = edit(view);
                }

                byte[] out_ = new byte[512];
                fixed (byte* o = out_)
                {
                    long n = Native.QuicSendRefusal(side.Config, &view, o, (nuint)room);
                    refusal = n > 0 ? out_[..(int)n] : [];
                    return n;
                }
            }
        }

        long n = Refuse(server, first);
        Assert.True(n is >= 31 and <= 71, $"{n} octets");
        byte[] made = refusal;
        Assert.Equal(n, Refuse(server, first, room: (int)n));
        Assert.Equal(-1, Refuse(server, first, room: (int)n - 1));
        Assert.Equal(-1, Refuse(client, first));
        Assert.Equal(-1, Refuse(broken, first));
        Assert.Equal(-1, Refuse(server, first, edit: v => { v.Type = 2; return v; }));
        Assert.Equal(-1, Refuse(server, first, edit: v => { v.DcidLength = 7; return v; }));
        Assert.Equal(-1, Refuse(server, first, edit: v => { v.DcidLength = 21; return v; }));   // (the view's octets past
                                                                                                // the ID are the datagram's)
        Assert.Equal(-1, Refuse(server, first, edit: v => { v.Version = 0xff00001d; return v; }));
        QuicModel.Header h = QuicModel.ReadHeader(made, 8)!;
        Assert.Equal((0, version, Convert.ToHexString(link.Client.Scid)), (h.Type, h.Version, Convert.ToHexString(h.Dcid)));
        link.Client.Receive(made, link.Now);
        QuicSeen closed = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.Equal((0x02UL, 0UL), (closed.A, closed.B));
        Assert.Equal(QuicApi.StateDraining, link.Client.State);
    }

    /// <summary>
    /// What httpasm_quic_accept refuses before there is a connection (-1, nothing to answer): a client's configuration; a
    /// datagram of 1,200 octets whose header does not parse (a Destination ID of 21 octets in version 1, RFC 9000 17.2);
    /// a client Initial whose Destination ID is under 8 octets (7.2-3#1) and whose token is nobody's - only our own
    /// Retry's token can make such an ID stand. The same Initial with an 8-octet ID and the same token is a connection,
    /// its token ignored (8.1.3-10#2). (2026-12-30) A server that has every address proven refuses the short one no less, for a Retry names a
    /// client's first ID and this is none's (-1, not -3); and asks the other for its proof.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.2-3#1")]
    public void RefusesWhatIsNoClientsFirstInitial()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var asks = new QuicSide(world, true, flags: QuicApi.CfRetry);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        using (QuicEndpoint asClient = QuicEndpoint.Accept(client, flight[0], link.Now))
        {
            Assert.Equal(-1, asClient.StartAnswer);
        }

        byte[] unparsed = [0xC3, 0x00, 0x00, 0x00, 0x01, 21, .. new byte[1194]];
        using (QuicEndpoint none = QuicEndpoint.Accept(server, unparsed, link.Now))
        {
            Assert.Equal(-1, none.StartAnswer);
        }

        byte[] garbage = System.Security.Cryptography.RandomNumberGenerator.GetBytes(30);
        byte[] Initial(byte[] dcid)
        {
            byte[] secret = QuicWire.InitialSecrets(QuicApi.V1, dcid).Client;
            byte[] packet = QuicWire.Long(0, QuicApi.V1, dcid, link.Client.Scid, garbage, 0, [0x01, .. new byte[1100]],
                QuicProtectTests.Aes128, secret);
            return [.. packet, .. new byte[Math.Max(0, 1200 - packet.Length)]];
        }

        using (QuicEndpoint shortId = QuicEndpoint.Accept(server, Initial([1, 2, 3, 4]), link.Now))
        {
            Assert.Equal(-1, shortId.StartAnswer);
        }

        using (QuicEndpoint shortId = QuicEndpoint.Accept(asks, Initial([1, 2, 3, 4]), link.Now))
        {
            Assert.Equal(-1, shortId.StartAnswer);
        }

        using QuicEndpoint taken = QuicEndpoint.Accept(server, Initial([1, 2, 3, 4, 5, 6, 7, 8]), link.Now);
        Assert.Equal(0, taken.StartAnswer);
        using QuicEndpoint asked = QuicEndpoint.Accept(asks, Initial([1, 2, 3, 4, 5, 6, 7, 8]), link.Now);
        Assert.Equal(-3, asked.StartAnswer);
    }

    /// <summary>(2026-12-30) httpasm_quic_config_init takes HTTPASM_QUIC_CF_RETRY where a proof can be judged: from a server with a token key. A
    /// client's, or a server's without the key, would have been ignored, or would have left every client outside: -1.</summary>
    [Fact]
    public void RefusesToAskForAProofItCannotJudge()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var asks = new QuicSide(world, true, flags: QuicApi.CfRetry);
        Assert.Equal(0, asks.Answer);
        using var keyless = new QuicSide(world, true, flags: QuicApi.CfRetry, tokenKey: false);
        Assert.Equal(-1, keyless.Answer);
        AesGcmKey* key = asks.TokenKey;                     // (a key of its own, so that the role alone refuses it)
        using var client = new QuicSide(world, false, flags: QuicApi.CfRetry, configure: c => c->TokenKey = key);
        Assert.Equal(-1, client.Answer);
    }

    /// <summary>
    /// The most tickets a server sends (HTTPASM_TLS_TICKETS_MAX, 8), each named by its ticket store with the longest
    /// identity (HTTPASM_TLS_IDENTITY_MAX, 1,024 octets), all leave in the 1-RTT CRYPTO data after the handshake - eight
    /// NewSessionTickets read back from the wire, each carrying its 1,024 octets - and the connection stays up: the
    /// room the connection keeps for them (HA_QUIC_TICKET_ROOM) is 8 NewSessionTickets of that identity, fields and
    /// extension included. It was 4,096 octets until this test (M4 step 4a-2): TLS's own output holds all eight (its
    /// output_min counts them), the 1-RTT CRYPTO area did not, and the server closed with INTERNAL_ERROR right after its
    /// handshake. The client keeps what its own room holds (one ticket of that size: RFC 9846 4.7.1 lets it drop the
    /// rest), and SESSION says so.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.9-4#1")]
    public void SendsTheMostTicketsOfTheLongestIdentities()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var store = new TicketStore { Naming = i => Enumerable.Repeat((byte)('a' + i), TlsEngine.IdentityMax).ToArray() };
        using var server = new QuicSide(world, true, serverTls: c =>
        {
            // the store names every ticket (no sealed tickets), and the most a full handshake sends
            c->TicketKeys = null;
            c->Tickets = TlsEngine.TicketsMax;
            store.Settings(c);
        });
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        Assert.Empty(store.Failures);
        Assert.Equal(TlsEngine.TicketsMax, store.Stored.Count);
        Assert.DoesNotContain(link.Server.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventClosed);
        // the server's 1-RTT CRYPTO data, read back from the wire by offset: NewSessionTickets alone (RFC 9846 4.6.1)
        var track = new QuicWire.Track();
        var crypto = new SortedDictionary<ulong, byte[]>();
        foreach ((bool fromClient, byte[] datagram) in link.Wire)
        {
            if (fromClient)
            {
                continue;
            }

            foreach (QuicWire.Packet p in QuicWire.Read(datagram, false, link, link.InitialIds, link.Client.Scid.Length, track))
            {
                foreach (QuicModel.Frame f in p.Header.Type == 3 ? p.Frames.Where(f => f.Type == 0x06) : [])
                {
                    crypto[f.V1] = f.Data!;
                }
            }
        }

        byte[] stream = [.. crypto.Values.SelectMany(v => v)];
        List<int> identities = [];
        for (int at = 0; at < stream.Length;)
        {
            Assert.Equal(4, stream[at]);                                       // new_session_ticket
            int length = (stream[at + 1] << 16) | (stream[at + 2] << 8) | stream[at + 3];
            int nonce = stream[at + 4 + 8];                                    // past lifetime and age_add
            identities.Add(BinaryPrimitives.ReadUInt16BigEndian(stream.AsSpan(at + 4 + 8 + 1 + nonce)));
            at += 4 + length;
        }

        Assert.Equal(Enumerable.Repeat(TlsEngine.IdentityMax, TlsEngine.TicketsMax), identities);
        Assert.True(link.Client.Events.Where(e => e.Kind == QuicApi.EventSession).Max(e => e.A) >= 1);
        // (7c) the sessions saved as their tickets came: each ticket's octets lie in the datagram that carried it
        Assert.NotEmpty(link.Client.Sessions);
        Assert.All(link.Client.Sessions, session => Assert.True(session.Length > TlsEngine.IdentityMax));
    }
}
