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
    /// UTF-8 character falls before it, one that ends at the cut is kept - each seen in the CONNECTION_CLOSE the peer
    /// reads.
    /// </summary>
    /// <param name="what">The case.</param>
    /// <param name="expected">The reason's octets the frame carries.</param>
    [Theory]
    [InlineData("null", 0)]
    [InlineData("600", 512)]
    [InlineData("split", 510)]
    [InlineData("whole", 512)]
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
    /// What a configuration's TLS side must be (httpasm_quic_config_init): a client's without HTTPASM_TLS_QUIC, a server
    /// that carries a client's TLS configuration too, a server's TLS without HTTPASM_TLS_QUIC, a client whose first
    /// version the library does not speak, a CRYPTO room past 2^24 - each refused; parameters given (max_udp_payload_size,
    /// ack_delay_exponent, max_ack_delay, active_connection_id_limit present) are kept as given.
    /// </summary>
    /// <param name="what">The fault, or "given" for parameters that are kept.</param>
    [Theory]
    [InlineData("client tls without quic")]
    [InlineData("server with client tls")]
    [InlineData("server tls without quic")]
    [InlineData("client version 3")]
    [InlineData("room past 2^24")]
    [InlineData("given")]
    public void JudgesAConfigurationsTlsSideAndKeepsGivenParameters(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var other = new QuicSide(world, false);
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
                case "server tls without quic":
                    c->TlsServer->Flags &= ~TlsEngine.Quic;
                    break;
                case "client version 3":
                    c->Versions[0] = QuicApi.V1;
                    c->Version = 3;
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
    /// A server's Initial CRYPTO ring holds a whole ClientHello (the hello is read whole before TLS takes it): with a CRYPTO
    /// room larger than TLS's largest message the room is kept as it is; the handshake completes either way.
    /// </summary>
    [Fact]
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
    /// connection (-1).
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
    /// trailer names parameters past what is there or past the room, or another version (RFC9369-5-1), is dropped and the
    /// client connects with a full handshake. A session_save without room for the parameters after TLS's part is
    /// refused.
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
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            session = first.Client.SaveSession(0)!;
            Assert.NotNull(session);
            Assert.Null(first.Client.SaveSession(0, capacity: session.Length - 1));
            later = first.Now + 1_000_000;
        }

        int length = BinaryPrimitives.ReadUInt16BigEndian(session.AsSpan(session.Length - 10));
        byte[] longer = (byte[])session.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(longer.AsSpan(session.Length - 10), (ushort)(session.Length));
        byte[] past = (byte[])session.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(past.AsSpan(session.Length - 10), 2000);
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

        foreach (byte[] broken in new[] { longer, past, v2 })
        {
            using var link = new QuicLink(client, server, now: later, session: broken);
            link.Run();
            Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
            Assert.Equal(0u, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags & QuicApi.EfResumed);
            later += 1_000_000;
        }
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
    /// <returns>18 or 20 octets.</returns>
    private static byte[] TokenAddress(bool withPort)
    {
        QuicAddress remote = QuicLink.ServerPath.Remote;
        List<byte> a = [(byte)remote.Family, (byte)(remote.Family >> 8)];
        if (withPort)
        {
            a.AddRange([(byte)remote.Port, (byte)(remote.Port >> 8)]);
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
    /// <returns>The token.</returns>
    private static byte[] Seal(QuicSide server, byte[] content, bool withPort)
    {
        byte[] nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(12);
        byte[] address = TokenAddress(withPort);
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

    /// <summary>
    /// Every rule a server judges a client's token by (ha_quic_token_in; RFC 9000 8.1.2-8.1.4), each met by a token sealed
    /// under the server's own key or another's: a NEW_TOKEN token that holds validates the address (the server's first
    /// flight, past three times the client's datagrams, goes out whole); one from another version, from the server's
    /// future, past its lifetime, of an unknown kind, too short, not ours (it does not open), or longer than any of ours
    /// leaves the client unvalidated (8.1.3-10#2: no more than three times); a Retry token that does not hold - another
    /// version, the future, past the Retry lifetime, its IDs longer than 20, its fields not exactly there, its Retry ID
    /// not the Initial's Destination ID - closes with INVALID_TOKEN (8.1.2-5: accept's -2).
    /// </summary>
    /// <param name="what">The token's case.</param>
    /// <param name="expected">"validated", "unvalidated" or "invalid".</param>
    [Theory]
    [InlineData("new token", "validated")]
    [InlineData("new token, short life set", "validated")]
    [InlineData("new token, other version", "unvalidated")]
    [InlineData("new token, future", "unvalidated")]
    [InlineData("new token, too old", "unvalidated")]
    [InlineData("kind 3", "unvalidated")]
    [InlineData("too short", "unvalidated")]
    [InlineData("not ours", "unvalidated")]
    [InlineData("too long", "unvalidated")]
    [InlineData("retry kind without port", "unvalidated")]
    [InlineData("retry", "validated")]
    [InlineData("retry, life set", "validated")]
    [InlineData("retry, other version", "invalid")]
    [InlineData("retry, future", "invalid")]
    [InlineData("retry, too old", "invalid")]
    [InlineData("retry, odcid 21", "invalid")]
    [InlineData("retry, rscid 21", "invalid")]
    [InlineData("retry, extra octet", "invalid")]
    [InlineData("retry, other length", "invalid")]
    [InlineData("retry, other id", "invalid")]
    [Requirement("RFC9000-8.1.3-10#1", "RFC9000-8.1.3-10#2", "RFC9000-8.1.2-5", "RFC9000-8.1.4-4#2", "RFC9369-5-2")]
    public void JudgesAClientsTokenByEveryRule(string what, string expected)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, chain: Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray(),
            configure: c =>
            {
                if (what.Contains("life set", StringComparison.Ordinal))
                {
                    c->TokenLifetime = 60_000_000;
                    c->RetryLifetime = 5_000_000;
                }
            });
        // the client's IDs scripted (setup's grease draw, then its own ID, then the server's first): a Retry token names
        // the Destination ID the Initial carries
        byte[] dcid = [0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8];
        byte[] odcid = [0x0d, 1, 2, 3, 4, 5, 6, 7];
        using var client = new QuicSide(world, false, random: new RandomScript().Then(new byte[8], [1, 2, 3, 4, 5, 6, 7, 8], dcid));
        ulong now = 10_000_000_000;
        using var other = new QuicSide(world, true);
        byte[] token = what switch
        {
            "new token" or "new token, short life set" => Seal(server, Content(2, QuicApi.V1, now - 30_000_000), false),
            "new token, other version" => Seal(server, Content(2, QuicApi.V2, now - 1000), false),
            "new token, future" => Seal(server, Content(2, QuicApi.V1, now + 60_000_000), false),
            "new token, too old" => Seal(server, Content(2, QuicApi.V1, now - 86_400_000_001UL - 100_000), false),
            "kind 3" => Seal(server, Content(3, QuicApi.V1, now - 1000), false),
            "too short" => Seal(server, Content(2, QuicApi.V1, now - 1000)[..12], false),
            "not ours" => Seal(other, Content(2, QuicApi.V1, now - 1000), false),
            "too long" => [.. Seal(server, Content(2, QuicApi.V1, now - 1000), false), .. new byte[60]],
            "retry kind without port" => Seal(server, Content(1, QuicApi.V1, now - 1000, odcid, dcid), false),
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
        Assert.Equal(0, link.Client.SetToken(token));
        List<byte[]> flight = link.Client.Send(link.Now);
        Assert.Equal(dcid, QuicModel.ReadHeader(flight[0], 8)!.Dcid);
        foreach (byte[] d in flight)
        {
            link.Cross(true, d);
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
    /// What httpasm_quic_send_retry refuses (nothing to send): a configuration without a token key, a received packet
    /// that is not an Initial, a Destination ID under 8 octets or a Source ID past 20 (no Retry can name them), and a
    /// random source that fails; and with all of it right, a Retry whose integrity tag verifies under the client's ID.
    /// </summary>
    [Fact]
    public void RefusesARetryItCannotMake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var keyless = new QuicSide(world, true, tokenKey: false);
        using var broken = new QuicSide(world, true, random: new RandomScript { Broken = true });
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        byte[] first = link.Client.Send(link.Now)[0];
        long Retry(QuicSide side, byte[] datagram)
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
                    return Native.QuicSendRetry(side.Config, &view, &path, link.Now, o, 512);
                }
            }
        }

        Assert.True(Retry(server, first) > 0);
        Assert.Equal(-1, Retry(keyless, first));
        Assert.Equal(-1, Retry(broken, first));
        byte[] handshake = QuicWire.Long(2, QuicApi.V1, link.OriginalDcid, link.Client.Scid, [], 0, new byte[32],
            QuicProtectTests.Aes128, new byte[32]);
        Assert.Equal(-1, Retry(server, handshake));
        byte[] shortId = QuicWire.Long(0, QuicApi.V1, [1, 2, 3, 4, 5, 6, 7], link.Client.Scid, [], 0, new byte[32],
            QuicProtectTests.Aes128, new byte[32]);
        Assert.Equal(-1, Retry(server, shortId));
    }
}
