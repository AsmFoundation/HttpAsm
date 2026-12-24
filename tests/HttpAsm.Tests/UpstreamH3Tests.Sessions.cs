using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4e) What an HTTP/3 member's connections are given for later ones: TLS's session tickets, which let the next
/// handshake go without a certificate, and address tokens (NEW_TOKEN), which prove the client's address at once. Every worker of the
/// upstream finds them, each is used once, and what a server at one address gave goes to no other. The origin's side tells: which
/// handshakes resumed, which ticket each hello named (<see cref="TicketStore"/>), which token its first datagram carried.
/// </summary>
public sealed unsafe partial class UpstreamH3Tests
{
    /// <summary>TLS's certificate_unknown alert as QUIC closes with it (RFC 9001 4.8).</summary>
    private const ulong CertificateUnknown = 0x0100 + 46;

    /// <summary>An origin that answers each request with its connection's number and the target.</summary>
    /// <param name="tls">Changes its TLS configuration - its tickets (null: two after a full handshake, one after a resumed
    /// one).</param>
    /// <returns>The origin.</returns>
    private static RawH3Origin Numbering(ConfigSetter? tls = null) =>
        new((peer, request) => peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}")), RawH3Origin.NoSettings, tls: tls);

    /// <summary>A TLS configuration whose tickets are the store's.</summary>
    /// <param name="store">The store.</param>
    /// <param name="tickets">Tickets after a full handshake.</param>
    /// <param name="resumed">After a resumed one.</param>
    /// <returns>The setter.</returns>
    internal static ConfigSetter Storing(TicketStore store, byte tickets, byte resumed = 1) => c =>
    {
        store.Settings(c);
        c->TicketKeys = null;
        c->Tickets = tickets;
        c->TicketsResumed = resumed;
    };

    /// <summary>One request's answer.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>Its body.</returns>
    private static string Ask(H2Engine engine, nint upstream, string target = "/")
    {
        H2Call call = engine.Send(upstream, "GET", target);
        call.Wait();
        Assert.Equal(0, call.Error);
        return call.BodyText;
    }

    /// <summary>Whether a connection's handshake resumed a session.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="peer">The connection's number.</param>
    /// <returns>True when it did.</returns>
    private static bool Resumed(RawH3Origin origin, int peer) =>
        (origin.Await(e => e.Kind == QuicApi.EventConnected, $"connection {peer}'s handshake", peer).Flags & QuicApi.EfResumed) != 0;

    /// <summary>The address token a connection's first datagram carried.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="peer">The connection's number.</param>
    /// <returns>Its octets, in hex; empty: none.</returns>
    internal static string Token(RawH3Origin origin, int peer)
    {
        fixed (byte* d = origin.Peers()[peer - 1].First)
        {
            QuicHeaderView view;
            Assert.Equal(0, Native.QuicHeader(d, 1200, 8, &view));
            return Convert.ToHexString(new ReadOnlySpan<byte>(view.Token, (int)view.TokenLength));
        }
    }

    /// <summary>The server closes a connection - its client has what it gave by then - and the client learns of it.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="peer">The connection's number.</param>
    /// <param name="error">The code.</param>
    /// <param name="application">An application's.</param>
    internal static void End(RawH3Origin origin, int peer, ulong error = H3Codes.NoError, bool application = true)
    {
        Pause.AtLeast(50);
        origin.Do(p => p.Connection.Close(error, application), peer);
        Pause.AtLeast(50);
    }

    /// <summary>
    /// Every connection after the first resumes a session and brings an address token, none used before; with
    /// HTTPASM_UPSTREAM_NO_RESUMPTION none does: each is as the first. An IPv6 server is told by its whole address, as an IPv4 one.
    /// </summary>
    /// <param name="keeps">Without the flag.</param>
    /// <param name="ipv6">The server is at ::1.</param>
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [Requirement("RFC9001-4.5-4", "RFC9000-8.1.3-6#1", "RFC9000-8.1.3-6#3", "RFC9000-8.1.3-8")]
    public void ResumesItsLaterConnections(bool keeps, bool ipv6)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}")),
            RawH3Origin.NoSettings, ipv6: ipv6);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            var tokens = new HashSet<string>();
            for (int i = 1; i <= 4; i++)
            {
                Assert.Equal($"{i} /", Ask(engine, upstream));
                Assert.Equal(keeps && i > 1, Resumed(origin, i));
                string token = Token(origin, i);
                Assert.Equal(keeps && i > 1, token.Length > 0);
                Assert.True(token.Length == 0 || tokens.Add(token), $"connection {i} brought a token that was used before");
                End(origin, i);
            }
        }, o =>
        {
            if (ipv6)
            {
                o.Members->Address = HttpAsmAddress.Loopback6(origin.Port);
            }

            return o with { Flags = o.Flags | (keeps ? 0 : UpstreamAbi.NoResumption) };
        });
    }

    /// <summary>
    /// Each member has its own: two servers in turn, and the second connection to each resumes the session that one gave, which the other could do
    /// nothing with. What is left of both goes with the upstream (the leak judge of the Heap=checked run looks).
    /// </summary>
    [Fact]
    public void KeepsEachMembersApart()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin first = Numbering(), second = Numbering();
        using var client = new H3UpstreamConfig();
        UpstreamMember* members = stackalloc UpstreamMember[2]
        {
            new() { Address = HttpAsmAddress.Loopback(first.Port), Flags = UpstreamAbi.MemberH3 },
            new() { Address = HttpAsmAddress.Loopback(second.Port), Flags = UpstreamAbi.MemberH3 },
        };
        var options = new UpstreamOptions
        {
            Members = members, MemberCount = 2, Policy = UpstreamAbi.RoundRobin, Flags = UpstreamAbi.FailFast, Quic = client.Config, TlsOptions = client.Options,
        };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.Equal(0, error);
        try
        {
            using var engine = new H2Engine();
            for (int round = 1; round <= 3; round++)
            {
                Assert.Equal([$"{round} /", $"{round} /"], [Ask(engine, upstream), Ask(engine, upstream)]);
                foreach (RawH3Origin origin in (RawH3Origin[])[first, second])
                {
                    Assert.Equal(round, origin.Peers().Count);
                    Assert.Equal(round > 1, Resumed(origin, round));
                    End(origin, round);
                }
            }

            first.AssertNoFailure();
            second.AssertNoFailure();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Each ticket goes into one hello, the newest first; when none is left the handshake is a full one.</summary>
    [Fact]
    public void OffersEachTicketOnceTheNewestFirst()
    {
        Platform.RequireLinuxX64();
        using var store = new TicketStore { Naming = i => i < 3 ? [(byte)i] : null };      // (the fourth on: none given)
        using RawH3Origin origin = Numbering(Storing(store, tickets: 3));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 1; i <= 5; i++)
            {
                Assert.Equal($"{i} /", Ask(engine, upstream));
                Assert.Equal(i is > 1 and < 5, Resumed(origin, i));
                End(origin, i);
            }

            Assert.Equal([2, 1, 0], store.Asked.Select(name => (int)name[0]));
            Assert.Empty(store.Failures);
        });
    }

    /// <summary>
    /// Eight are kept, the newest. Four connections are given four each (TLS keeps no more of one message), all but the first taking one: of
    /// the ten the third leaves the two oldest go, of the eleven the fourth leaves the three oldest, and are never offered.
    /// </summary>
    [Fact]
    public void KeepsTheNewestEightTickets()
    {
        Platform.RequireLinuxX64();
        using var store = new TicketStore { Naming = i => i < 16 ? [(byte)i] : null };
        using RawH3Origin origin = Numbering(Storing(store, tickets: 4, resumed: 4));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 1; i <= 13; i++)
            {
                Assert.Equal($"{i} /", Ask(engine, upstream));
                Assert.Equal(i is > 1 and < 13, Resumed(origin, i));
                End(origin, i);
            }

            Assert.Equal([3, 7, 11, 15, 14, 13, 12, 10, 9, 8, 6], store.Asked.Select(name => (int)name[0]));
            Assert.Empty(store.Failures);
        });
    }

    /// <summary>What is forgotten leaves its room: eight tickets are kept, TLS's alert has them all forgotten, and the four of the next connection
    /// are kept and offered, the newest first.</summary>
    [Fact]
    public void KeepsAsManyAgainOnceItForgot()
    {
        Platform.RequireLinuxX64();
        using var store = new TicketStore { Naming = i => i < 16 ? [(byte)i] : null };
        using RawH3Origin origin = Numbering(Storing(store, tickets: 4, resumed: 4));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 1; i <= 9; i++)
            {
                Assert.Equal($"{i} /", Ask(engine, upstream));
                Assert.Equal(i is not (1 or 4 or 9), Resumed(origin, i));
                End(origin, i, i == 3 ? CertificateUnknown : H3Codes.NoError, application: i != 3);
            }

            Assert.Equal([3, 7, 15, 14, 13, 12], store.Asked.Select(name => (int)name[0]));
            Assert.Empty(store.Failures);
        });
    }

    /// <summary>
    /// A handshake that failed with a session offered takes the member's other sessions with it: the next hello offers none, whatever
    /// the first failed for - here a server that says nothing.
    /// </summary>
    [Fact]
    public void ForgetsItsTicketsWhenAHandshakeFails()
    {
        Platform.RequireLinuxX64();
        using var store = new TicketStore { Naming = i => i < 3 ? [(byte)i] : null };
        using RawH3Origin origin = Numbering(Storing(store, tickets: 3));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("1 /", Ask(engine, upstream));
            End(origin, 1);
            origin.Deaf = true;
            H2Call failed = engine.Send(upstream, "GET", "/");
            failed.Wait();
            Assert.Equal(DialError.Of(-110), failed.Error);
            Pause.AtLeast(50);
            origin.Deaf = false;
            Assert.Equal("2 /", Ask(engine, upstream));
            Assert.False(Resumed(origin, 2));
            Assert.Empty(store.Asked);
        }, o => o with { ConnectTimeoutMs = 300 });
    }

    /// <summary>
    /// "Servers and clients MUST forget the secret values and keys established in failed connections, with the exception of the PSKs associated with
    /// session tickets, which SHOULD be discarded if possible": TLS's alert ends a connection that was open, and the next one's handshake
    /// is a full one. Another end leaves them; an upstream that keeps none has none to forget.
    /// </summary>
    /// <param name="alert">TLS's alert; else a transport error of the server's.</param>
    /// <param name="keeps">Without HTTPASM_UPSTREAM_NO_RESUMPTION.</param>
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [Requirement("RFC9846-6-3#4")]
    public void ForgetsItsTicketsAfterAnAlert(bool alert, bool keeps)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin origin = Numbering();
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("1 /", Ask(engine, upstream));
            End(origin, 1, alert ? CertificateUnknown : 0x01, application: false);
            Assert.Equal("2 /", Ask(engine, upstream));
            Assert.Equal(!alert, Resumed(origin, 2));
            Assert.Equal(keeps, Token(origin, 2) != "");            // (a token proves an address, whatever TLS said)
        }, o => o with { Flags = o.Flags | (keeps ? 0 : UpstreamAbi.NoResumption) });
    }

    /// <summary>
    /// "Clients MUST NOT use a session ticket or token from a QUIC version 1 connection to initiate a QUIC version 2 connection, and vice versa":
    /// a server that prefers version 2 moves each connection there, and what it gives them is kept for none, for each dial begins in
    /// version 1.
    /// </summary>
    [Fact]
    [Requirement("RFC9369-5-1", "RFC9000-8.1.3-13")]
    public void KeepsNothingOfAnotherVersion()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}")),
            RawH3Origin.NoSettings, versions: [QuicApi.V2, QuicApi.V1]);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 1; i <= 3; i++)
            {
                Assert.Equal($"{i} /", Ask(engine, upstream));
                Assert.Equal(QuicApi.V2, origin.Await(e => e.Kind == QuicApi.EventConnected, $"connection {i}'s handshake", i).A);
                Assert.False(Resumed(origin, i));
                Assert.Equal("", Token(origin, i));
                End(origin, i);
            }
        });
    }

    /// <summary>Tickets past their lifetime are passed over, all of them: the handshake goes on in full.</summary>
    [Fact]
    public void PassesOverTicketsPastTheirLifetime()
    {
        Platform.RequireLinuxX64();
        using var store = new TicketStore { Naming = i => i < 3 ? [(byte)i] : null };
        using RawH3Origin origin = Numbering(c =>
        {
            Storing(store, tickets: 3)(c);
            c->TicketLifetime = 1;
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("1 /", Ask(engine, upstream));
            End(origin, 1);
            Pause.AtLeast(1_100);
            Assert.Equal("2 /", Ask(engine, upstream));
            Assert.False(Resumed(origin, 2));
            Assert.Empty(store.Asked);
        });
    }

    /// <summary>
    /// A server's ticket may have up to 65,535 octets; TLS keeps none past 4,096, the room its hello has. One of 4,096 is offered to the server by
    /// the next connection, a longer one leaves nothing to offer, and the connection it came on goes on either way.
    /// </summary>
    /// <param name="ticket">The ticket's octets.</param>
    /// <param name="kept">Whether it is kept.</param>
    [Theory]
    [InlineData(4_096, true)]
    [InlineData(4_097, false)]
    public void KeepsTheLongestTicketTlsKeeps(int ticket, bool kept)
    {
        Platform.RequireLinuxX64();
        using var store = new TicketStore { Naming = _ => null };   // (it makes none of its own: the test's is TLS's first message after the handshake)
        using RawH3Origin origin = Numbering(Storing(store, tickets: 1));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("1 /", Ask(engine, upstream));

            // NewSessionTicket (RFC 9846 4.7.1): an hour, a number, a nonce of one octet, the ticket, no extension.
            byte[] body = [0, 0, 0x0E, 0x10, 1, 2, 3, 4, 1, 0, (byte)(ticket >> 8), (byte)ticket, .. Enumerable.Repeat((byte)'t', ticket), 0, 0];
            byte[] message = [4, 0, (byte)(body.Length >> 8), (byte)body.Length, .. body];
            origin.Do(peer =>
            {
                for (int at = 0; at < message.Length; at += 1_000)
                {
                    byte[] part = message[at..Math.Min(at + 1_000, message.Length)];
                    peer.Forge([0x06, .. H3Wire.Varint((ulong)at), .. H3Wire.Varint((ulong)part.Length), .. part]);
                }
            });
            Pause.AtLeast(50);
            Assert.Equal("1 /", Ask(engine, upstream));
            End(origin, 1);
            Assert.Equal("2 /", Ask(engine, upstream));
            Assert.False(Resumed(origin, 2));                       // (the server never made it)
            Assert.Equal(kept ? [ticket] : [], store.Asked.Select(name => name.Length));
        });
    }

    /// <summary>
    /// The workers of an upstream share what it keeps, and no ticket or token goes twice: four of them make a connection for every request,
    /// eight requests at a time, each connection given a ticket and a token, or taking one, while the others do.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-C.4-1#1", "RFC9000-8.1.3-8")]
    public void SharesWhatItKeepsAmongItsWorkers()
    {
        Platform.RequireLinuxX64();
        int stored = 0;
        using var store = new TicketStore { Naming = _ => BitConverter.GetBytes(Interlocked.Increment(ref stored)) };
        using RawH3Origin origin = Numbering(Storing(store, tickets: 2));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine(workers: 4);
            for (int round = 0; round < 25; round++)
            {
                H2Call[] calls = [.. Enumerable.Range(0, 8).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                Assert.All(calls, call =>
                {
                    call.Wait();
                    Assert.Equal((0, 200), (call.Error, call.Status));
                });
                Pause.AtLeast(2);                                   // (every connection past its lifetime: the next requests dial)
            }

            int connections = origin.Peers().Count;
            Assert.True(connections > 50, $"{connections} connections");
            string[] tokens = [.. Enumerable.Range(1, connections).Select(i => Token(origin, i)).Where(token => token != "")];
            Assert.Equal(tokens.Length, tokens.Distinct().Count());
            Assert.Equal(store.Asked.Count, store.Asked.Select(Convert.ToHexString).Distinct().Count());
            Assert.True(store.Asked.Count > connections / 2 && tokens.Length > connections / 2,
                $"{store.Asked.Count} tickets and {tokens.Length} tokens in {connections} connections");
            Assert.Empty(store.Failures);
        }, o => o with { LifetimeMs = 1 });
    }
}
