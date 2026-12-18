// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// Careful Resume (M4 step 5d; RFC 9959, quic/quic_resume.asm): a server with HTTPASM_QUIC_CF_RESUME observes what one round
/// trip of its packets delivers to a client and puts it in its NEW_TOKEN tokens; the client's next connection that brings
/// such a token - within the Lifetime, from the same address to the same server address, the first at a time - starts at
/// the initial window (Reconnaissance), jumps to half the observation once the initial data is acknowledged and the window
/// or the pacer holds data back (Unvalidated, paced at the window per round trip), validates the jump by its acknowledgments
/// (Validating) and retreats below half of what was delivered at the first sign of congestion (Safe Retreat). The cases
/// arm a server with a token sealed under its own key (the observation each case needs), drive its sending with
/// acknowledgments forged from the client's side - ACK_ECN frames whose counts keep the path ECN-capable, so a case can
/// make an ECN-CE event whenever it needs one - and read Careful Resume's state white-box (<see cref="QuicCc.ResumePhase"/>
/// and the rest of conn.inc's 5d tail); the observation and a returning client's resume run end to end over a network of
/// real delay (<see cref="Flow"/>).
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>The saved_rtt the cases' tokens carry, microseconds: the link's round trip (10 ms: a datagram crosses at once,
    /// its answer a round later) is above half of it and below ten times it, so the path is confirmed - and a forged
    /// acknowledgment at least 7.5 ms after its packet keeps the least RTT above half of it.</summary>
    private const ulong SavedRtt = 15_000;

    /// <summary>A server's stream the cases send on: its first unidirectional one (RFC 9000 2.1).</summary>
    private const ulong ServerStream = 3;

    /// <summary>config.resume_lifetime's default: five minutes, microseconds.</summary>
    private const ulong DefaultLifetime = 300_000_000;

    /// <summary>The forged packets from the client the current test made (xunit runs one class's tests one at a time on a
    /// thread; <see cref="Resumed"/> starts the count again).</summary>
    [ThreadStatic]
    private static ulong forgedToServer;

    /// <summary>A packet a server sent: its number and its datagram's octets (each 1-RTT packet goes in a datagram of its
    /// own: its size is what the bytes in flight count).</summary>
    /// <param name="Pn">The packet number.</param>
    /// <param name="Size">The octets.</param>
    private readonly record struct Sent(ulong Pn, ulong Size);

    /// <summary>A server configured for Careful Resume on the IPv4 link MTU: HTTPASM_QUIC_CF_RESUME (unless
    /// <paramref name="resume"/> is false), the claims register given, a token key (the side's own).</summary>
    /// <param name="world">The world.</param>
    /// <param name="claims">The claims register.</param>
    /// <param name="cc">config.cc.</param>
    /// <param name="lifetime">config.resume_lifetime (0: five minutes).</param>
    /// <param name="maxJump">config.resume_max_jump (0: none).</param>
    /// <param name="slowStart">config.slow_start.</param>
    /// <param name="resume">The flag set (false: a server that never resumes, the register given all the same).</param>
    /// <returns>The side, disposed by the caller.</returns>
    private static QuicSide ResumeServer(QuicWorld world, ResumeClaims claims, uint cc = QuicCc.NewReno, ulong lifetime = 0,
        ulong maxJump = 0, uint slowStart = QuicCc.StandardSlowStart, bool resume = true) =>
        QuicPaths.Side(world, true, flags: resume ? QuicApi.CfResume : 0, more: c =>
        {
            c->ResumeClaims = claims.Filter;
            c->Cc = cc;
            c->SlowStart = slowStart;
            c->ResumeLifetime = lifetime;
            c->ResumeMaxJump = maxJump;
        });

    /// <summary>A client with room for megabytes on the server's streams (its flow-control limits never hold the server's
    /// sending in these cases), consuming what comes.</summary>
    /// <param name="world">The world.</param>
    /// <returns>The side, disposed by the caller.</returns>
    private static QuicSide RoomyClient(QuicWorld world) =>
        QuicPaths.Side(world, false, more: c =>
        {
            c->Params.InitialMaxData = 1UL << 28;
            c->Params.InitialMaxStreamDataUni = 1UL << 27;
            c->Params.InitialMaxStreamDataBidiLocal = 1UL << 27;
            c->Params.InitialMaxStreamDataBidiRemote = 1UL << 27;
        });

    /// <summary>A NEW_TOKEN token's content with an observation, as quic_conn.asm's ha_quic_token_make lays it out: kind 2,
    /// version 1, the time, saved_cwnd, saved_rtt (little-endian), then the server's address - its family, then its 16
    /// octets.</summary>
    /// <param name="time">When the observation stood, microseconds.</param>
    /// <param name="savedCwnd">saved_cwnd, octets.</param>
    /// <param name="savedRtt">saved_rtt, microseconds.</param>
    /// <param name="local">The server's address it names (null: the link's server address).</param>
    /// <returns>47 octets.</returns>
    private static byte[] ResumeContent(ulong time, ulong savedCwnd, ulong savedRtt, HttpAsmAddress? local = null)
    {
        HttpAsmAddress a = local ?? QuicLink.ServerPath.Local;
        List<byte> c = [2];
        c.AddRange(BitConverter.GetBytes(QuicApi.V1));
        c.AddRange(BitConverter.GetBytes(time));
        c.AddRange(BitConverter.GetBytes(savedCwnd));
        c.AddRange(BitConverter.GetBytes(savedRtt));
        c.AddRange(BitConverter.GetBytes(a.Family));
        for (int i = 0; i < 16; i++)
        {
            c.Add(a.Address[i]);
        }

        return [.. c];
    }

    /// <summary>A token sealed under a server's own key (httpasm_quic_token_seal) with the content given, bound to a client's
    /// address without its port - a NEW_TOKEN token's binding.</summary>
    /// <param name="server">The server's side (its token key).</param>
    /// <param name="content">The content.</param>
    /// <param name="client">The client's address as the server sees it (null: the link's client address).</param>
    /// <returns>The token.</returns>
    private static byte[] SealFor(QuicSide server, byte[] content, HttpAsmAddress? client = null)
    {
        HttpAsmAddress a = client ?? QuicLink.ServerPath.Remote;
        List<byte> bound = [(byte)a.Family, (byte)(a.Family >> 8)];
        for (int i = 0; i < 16; i++)
        {
            bound.Add(a.Address[i]);
        }

        byte[] nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(12);
        byte[] address = [.. bound];
        byte[] output = new byte[256];
        fixed (byte* n = nonce, ad = address, c = content, o = output)
        {
            long length = Native.QuicTokenSeal(server.TokenKey, n, ad, (nuint)address.Length, c, (nuint)content.Length, o, 256);
            Assert.True(length > 0);
            return output[..(int)length];
        }
    }

    /// <summary>A token's content opened under a server's key with a client's address (httpasm_quic_token_open), or null
    /// when it does not open.</summary>
    /// <param name="server">The server's side.</param>
    /// <param name="token">The token.</param>
    /// <param name="client">The client's address (null: the link's).</param>
    /// <returns>The content.</returns>
    private static byte[]? OpenToken(QuicSide server, byte[] token, HttpAsmAddress? client = null)
    {
        HttpAsmAddress a = client ?? QuicLink.ServerPath.Remote;
        List<byte> bound = [(byte)a.Family, (byte)(a.Family >> 8)];
        for (int i = 0; i < 16; i++)
        {
            bound.Add(a.Address[i]);
        }

        byte[] address = [.. bound];
        byte[] copy = [.. token];
        fixed (byte* ad = address, t = copy)
        {
            long length = Native.QuicTokenOpen(server.TokenKey, ad, (nuint)address.Length, t, (nuint)copy.Length);
            return length < 0 ? null : copy[12..(12 + (int)length)];
        }
    }

    /// <summary>
    /// A server configured for Careful Resume and a roomy client, the client's first Initial carrying the token
    /// <paramref name="token"/> makes (null: none) from the server's side and the link's clock, the handshake run - both
    /// connected and quiet. The forged packets' counts start again.
    /// </summary>
    /// <param name="world">The world.</param>
    /// <param name="claims">The claims register.</param>
    /// <param name="token">The token, from the server's side and the clock (null: none).</param>
    /// <param name="cc">config.cc.</param>
    /// <param name="lifetime">config.resume_lifetime.</param>
    /// <param name="maxJump">config.resume_max_jump.</param>
    /// <param name="slowStart">config.slow_start.</param>
    /// <returns>The link and the two sides.</returns>
    private static (QuicLink Link, QuicSide Server, QuicSide Client) Resumed(QuicWorld world, ResumeClaims claims,
        Func<QuicSide, ulong, byte[]?> token, uint cc = QuicCc.NewReno, ulong lifetime = 0, ulong maxJump = 0,
        uint slowStart = QuicCc.StandardSlowStart)
    {
        forged = 0;
        forgedToServer = 0;
        QuicSide s = ResumeServer(world, claims, cc, lifetime, maxJump, slowStart);
        QuicSide c = RoomyClient(world);
        var link = new QuicLink(c, s) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        if (token(s, link.Now) is { } t)
        {
            Assert.Equal(0, link.Client.SetToken(t));
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return (link, s, c);
    }

    /// <summary>Hands the server a 1-RTT packet forged from the client (under its real key), padded to 32 octets, at the
    /// link's clock.</summary>
    /// <param name="link">The link.</param>
    /// <param name="payload">The frames.</param>
    /// <returns>The events the server reported.</returns>
    private static List<QuicSeen> ToServer(QuicLink link, byte[] payload) =>
        link.Server!.Receive(QuicPaths.ToServer(link, FirstPn + forgedToServer++, payload), link.Now);

    /// <summary>An ACK_ECN frame from the client acknowledging every packet in <paramref name="acked"/>, the
    /// <paramref name="fresh"/> newly acknowledged ones counted ECT(0) (every packet of the server's goes marked: its path
    /// proved ECN in the handshake) - or, with <paramref name="ce"/>, one of them CE - over the counts that last validated.</summary>
    /// <param name="link">The link.</param>
    /// <param name="acked">Every packet acknowledged so far, the new ones among them.</param>
    /// <param name="fresh">How many of them are new.</param>
    /// <param name="ce">One of the new ones arrived CE-marked (an ECN-CE count grown: a congestion event).</param>
    private static void AckToServer(QuicLink link, List<ulong> acked, int fresh, bool ce = false)
    {
        (ulong ect0, ulong _, ulong ceCount) = QuicCc.Validated(link.Server!, QuicLoss.Application);
        ToServer(link, Ack([.. acked], (ect0 + (ulong)fresh - (ce ? 1UL : 0UL), 0, ceCount + (ce ? 1UL : 0UL))));
    }

    /// <summary>Every burst the server has at the link's clock, its pacer's bucket set first (white-box) to
    /// <paramref name="tokens"/> octets (null: more than any case spends - the window alone holds what goes) unless
    /// <paramref name="keepTokens"/> leaves the pacer as it stands, each packet read with the tests' reader under the track
    /// given (the numbers decode against what it saw before).</summary>
    /// <param name="link">The link.</param>
    /// <param name="track">The track of the server's packets.</param>
    /// <param name="tokens">The bucket (null: plenty).</param>
    /// <param name="keepTokens">The bucket left as it is (its fill to now the pacer's own).</param>
    /// <returns>The packets, in order.</returns>
    private static List<Sent> ServerSends(QuicLink link, QuicWire.Track track, ulong? tokens = null, bool keepTokens = false)
    {
        QuicEndpoint s = link.Server!;
        if (!keepTokens)
        {
            QuicCc.SetTokens(s, tokens ?? Plenty, link.Now);
        }

        List<Sent> sent = [];
        foreach ((byte[] d, QuicPath _) in s.SendAll(link.Now))
        {
            List<QuicWire.Packet> packets = QuicWire.Read(d, false, link, link.InitialIds, 8, track);
            QuicWire.Packet p = Assert.Single(packets);
            sent.Add(new Sent(p.Pn, (ulong)d.Length));
        }

        return sent;
    }

    /// <summary>The octets of the packets given (what acknowledging them adds to PipeSize).</summary>
    /// <param name="packets">The packets.</param>
    /// <returns>Their sizes' sum.</returns>
    private static ulong Octets(IEnumerable<Sent> packets) => packets.Aggregate(0UL, (sum, p) => sum + p.Size);

    /// <summary>The server's stream opened and given <paramref name="octets"/> octets to send.</summary>
    /// <param name="s">The server.</param>
    /// <param name="octets">The octets.</param>
    private static void Respond(QuicEndpoint s, int octets)
    {
        Assert.Equal((long)ServerStream, s.OpenStream(true));
        Assert.Equal(0, s.Write(ServerStream, new byte[octets]));
    }

    /// <summary>
    /// The jump made (white-box start: the path confirmed, as after any handshake of these cases): the server's window filled
    /// - its bucket exactly the window's room, so the window, not the pacer, holds the next datagram - and the hold jumps; the
    /// bucket then holds <paramref name="after"/> datagrams more, which go under the jump's window, unvalidated, and the pacer
    /// holds the rest. Returns what went before the jump and after it, and the flight at the jump (PipeSize's start).
    /// </summary>
    /// <param name="link">The link.</param>
    /// <param name="track">The track of the server's packets.</param>
    /// <param name="after">The datagrams the bucket lets go past the jump.</param>
    /// <returns>The packets before the jump, after it, and the flight at the jump.</returns>
    private static (List<Sent> Before, List<Sent> After, ulong Flight) Jump(QuicLink link, QuicWire.Track track, int after)
    {
        QuicEndpoint s = link.Server!;
        Assert.Equal(QuicCc.ResumeFixed | QuicCc.ResumeConfirmed, QuicCc.ResumeFlags(s));
        ulong room = QuicCc.Window(s) - QuicLoss.BytesInFlight(s);
        ulong flight = QuicLoss.BytesInFlight(s);
        List<Sent> sent = ServerSends(link, track, room + ((ulong)after * Mds));
        ulong first = QuicCc.ResumeMarks(s).First;
        List<Sent> before = [.. sent.Where(p => p.Pn < first)];
        List<Sent> later = [.. sent.Where(p => p.Pn >= first)];
        return (before, later, flight + Octets(before));
    }

    /// <summary>
    /// The set a NEW_TOKEN token carries, judged at accept (quic_resume.asm's ha_quic_cr_arm): a set the server may use arms
    /// Careful Resume's Reconnaissance Phase - saved_cwnd, saved_rtt and the observation's time kept - and every other leaves
    /// the connection as one without a set, its address validated all the same (the token is the server's, for this client):
    /// a server that does not resume; a set past the Lifetime (RFC 9959 3.2-6.4.1: five minutes by default - one exactly that
    /// old still serves); one made from another server address, or the same octets under another family (3.2-6.3.1: the
    /// Remote Endpoint is not the one the set was saved for); a zero saved_cwnd or saved_rtt (never a server's); a register in its first generation
    /// (it cannot know whose claim came before). A plain token arms nothing; a NEW_TOKEN token of any other length is not the
    /// server's (unvalidated).
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("set")]
    [InlineData("at the lifetime")]
    [InlineData("past the lifetime")]
    [InlineData("other server address")]
    [InlineData("other family")]
    [InlineData("no saved_cwnd")]
    [InlineData("no saved_rtt")]
    [InlineData("not resuming")]
    [InlineData("fresh register")]
    [InlineData("plain")]
    [InlineData("other length")]
    [Requirement("RFC9959-3.2-6.4.1", "RFC9959-3.2-6.3.1")]
    public void ArmsOnlyWithASetItMayUse(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        ulong now = 1_000_000_000;
        using var claims = new ResumeClaims(start: what == "fresh register" ? now / 1000 : 0);
        using QuicSide server = ResumeServer(world, claims, resume: what != "not resuming");
        using QuicSide client = RoomyClient(world);
        ulong arrival = now + 10_000;                               // (the link's datagrams arrive a delay after they go)
        HttpAsmAddress other = QuicPaths.V4(198, 51, 100, 8, 443);
        HttpAsmAddress v6 = QuicLink.ServerPath.Local;
        v6.Family = 10;                                             // (the same 16 octets: the family alone differs)
        byte[] content = what switch
        {
            "at the lifetime" => ResumeContent(arrival - DefaultLifetime, 400 * Mds, SavedRtt),
            "past the lifetime" => ResumeContent(arrival - DefaultLifetime - 1, 400 * Mds, SavedRtt),
            "other server address" => ResumeContent(now - 1000, 400 * Mds, SavedRtt, other),
            "other family" => ResumeContent(now - 1000, 400 * Mds, SavedRtt, v6),
            "no saved_cwnd" => ResumeContent(now - 1000, 0, SavedRtt),
            "no saved_rtt" => ResumeContent(now - 1000, 400 * Mds, 0),
            "plain" => ResumeContent(now - 1000, 400 * Mds, SavedRtt)[..13],
            "other length" => [.. ResumeContent(now - 1000, 400 * Mds, SavedRtt), 0],
            _ => ResumeContent(now - 1000, 400 * Mds, SavedRtt),
        };
        using var link = new QuicLink(client, server, now: now);
        Assert.Equal(0, link.Client.SetToken(SealFor(server, content)));
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        QuicEndpoint s = Assert.Single(link.Accepted);
        Assert.Equal(0, s.StartAnswer);
        bool armed = what is "set" or "at the lifetime";
        Assert.Equal(armed ? QuicCc.Reconnaissance : QuicCc.NotResuming, QuicCc.ResumePhase(s));
        Assert.Equal(0, QuicCc.ResumeFlags(s));
        if (armed)
        {
            ulong time = what == "set" ? now - 1000 : arrival - DefaultLifetime;
            Assert.Equal((400 * Mds, SavedRtt, time), QuicCc.Saved(s));
        }

        // the address: validated by every token of the server's (the first path's PF_VALIDATED, white-box)
        Assert.Equal(what != "other length", (QuicPaths.PathFlags(s, 0) & QuicPaths.Validated) != 0);
    }

    /// <summary>
    /// One connection at a time per Remote Endpoint resumes (RFC 9959 3.2-6.2.1: "only one connection can use a specific set
    /// of saved CC parameters"; 4.2: concurrent connections to a server would jump on the same capacity): with a claims
    /// register of a 100 ms tolerance, a client's first connection with a set arms; its second at the same time - another
    /// token, another set, the same client address and server address - does not, nor a third with the first's own token;
    /// another client address, its own set, arms (its own endpoint), and so does the first client toward another address
    /// of the server's (the Remote Endpoint's other half: the set saved there); and once the first claim's generations are over
    /// (two to four tolerances: half a second later) the client's address arms again. The server keeps no set of its own
    /// (3.1-3.3.1#1: it retains none for any endpoint - each travels in the client's newest token), so the claim is the one
    /// thing it holds per endpoint.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.2-6.2.1", "RFC9959-3.1-3.3.1#1")]
    public void ResumesOneConnectionAtATimePerClient()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims(tolerance: 100);
        using QuicSide server = ResumeServer(world, claims);
        HttpAsmAddress home = QuicPaths.V4(192, 0, 2, 1, 50000);
        HttpAsmAddress away = QuicPaths.V4(192, 0, 2, 9, 50001);
        HttpAsmAddress second = QuicPaths.V4(198, 51, 100, 8, 443);        // (another address of the server's)
        QuicPath serverAddress = QuicLink.ServerPath;
        ulong now = 1_000_000_000;
        byte[] first = SealFor(server, ResumeContent(now - 1000, 400 * Mds, SavedRtt), home);

        int Phase(HttpAsmAddress from, byte[] token, ulong at, HttpAsmAddress? to = null)
        {
            using QuicSide client = RoomyClient(world);
            using var link = new QuicLink(client, server, now: at, at: QuicPaths.Path(from, to ?? serverAddress.Local));
            Assert.Equal(0, link.Client.SetToken(token));
            foreach (byte[] d in link.Client.Send(link.Now))
            {
                link.Cross(true, d, link.Client.LastPath);
            }

            return QuicCc.ResumePhase(Assert.Single(link.Accepted));
        }

        Assert.Equal(QuicCc.Reconnaissance, Phase(home, first, now));
        Assert.Equal(QuicCc.NotResuming, Phase(home, SealFor(server, ResumeContent(now - 500, 300 * Mds, SavedRtt), home), now + 1000));
        Assert.Equal(QuicCc.NotResuming, Phase(home, first, now + 2000));
        Assert.Equal(QuicCc.Reconnaissance, Phase(away, SealFor(server, ResumeContent(now - 1000, 400 * Mds, SavedRtt), away), now + 3000));
        Assert.Equal(QuicCc.Reconnaissance, Phase(home, SealFor(server, ResumeContent(now - 1000, 400 * Mds, SavedRtt, second), home),
            now + 4000, second));
        Assert.Equal(QuicCc.Reconnaissance, Phase(home, first, now + 500_000));
    }

    /// <summary>
    /// The path confirmed, then the jump (RFC 9959 3.2, 3.3): a resumed server whose initial data is not acknowledged yet
    /// (white-box: its flags cleared after a handshake that confirmed it, so the next packets are the initial data) sends what
    /// its window allows and holds the rest - no jump. The first acknowledgment fixes the initial data's end at the last
    /// packet sent (CR_FIXED) without reaching it: not confirmed, and what the slow start's growth lets go then does not move
    /// the end. The acknowledgment of all of it confirms the path (3.2-9.1.1#1) - with nothing more due, nothing jumps
    /// (3.2-9.1.1#2: deferred until more is due than congestion control allows). The next send the pacer holds - one
    /// datagram, the bucket then empty, the window with room still - jumps (the pacer's rate is the window's: a paced slow
    /// start is held by its pacer, never by its window): the window min(saved_cwnd / 2, max_jump) = half of 400 datagrams
    /// (3.3-3.2.1), PipeSize the flight at the jump (3.3), the first unvalidated packet the one sent next, the phase's start
    /// now, none sent yet; the next two datagrams the bucket holds go unvalidated. A second resumed connection jumps on its
    /// window's hold (the bucket past the window's room), the two datagrams the bucket still held going under the jump's
    /// window and the pacer holding the rest.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.2-9.1.1#1", "RFC9959-3.2-9.1.1#2", "RFC9959-3.3-3.2.1")]
    public void ConfirmsThePathThenJumpsWhenCongestionControlHoldsData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        ulong made = 0;
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims, (s, now) =>
        {
            made = now - 60_000_000;
            return SealFor(s, ResumeContent(made, 400 * Mds, SavedRtt));
        });
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Assert.Equal(QuicCc.Reconnaissance, QuicCc.ResumePhase(s));
            Assert.Equal(QuicCc.ResumeFixed | QuicCc.ResumeConfirmed, QuicCc.ResumeFlags(s));
            Assert.Equal((400 * Mds, SavedRtt, made), QuicCc.Saved(s));
            QuicCc.SetResumeFlags(s, 0);
            Respond(s, 1 << 20);

            // the initial data: the window's worth, held there - no jump before the path is confirmed
            ulong window = QuicCc.Window(s);
            List<Sent> initial = ServerSends(link, track);
            Assert.True(initial.Count > 2);
            Assert.Equal((QuicCc.Reconnaissance, 0, window), (QuicCc.ResumePhase(s), QuicCc.ResumeFlags(s), QuicCc.Window(s)));
            Assert.Equal(initial[^1].Pn, QuicCc.ResumeMarks(s).Recon);
            Assert.Empty(ServerSends(link, track));

            // the first acknowledgment fixes the end; slow start's growth goes, the end stays
            link.Now += 12_000;
            List<ulong> acked = [initial[0].Pn];
            AckToServer(link, acked, 1);
            Assert.Equal(QuicCc.ResumeFixed, QuicCc.ResumeFlags(s));
            Assert.NotEmpty(ServerSends(link, track));
            Assert.Equal(initial[^1].Pn, QuicCc.ResumeMarks(s).Recon);
            Assert.Equal(QuicCc.Reconnaissance, QuicCc.ResumePhase(s));

            // all of it acknowledged: confirmed - and nothing due beyond the window now, so no jump yet
            link.Now += 1_000;
            acked.AddRange(initial.Skip(1).Select(p => p.Pn));
            AckToServer(link, acked, initial.Count - 1);
            Assert.Equal(QuicCc.ResumeFixed | QuicCc.ResumeConfirmed, QuicCc.ResumeFlags(s));
            Assert.Equal(QuicCc.Reconnaissance, QuicCc.ResumePhase(s));

            // the pacer's hold, the window still with room, jumps: none unvalidated sent yet (the bucket empty)
            ulong room = QuicCc.Window(s) - QuicLoss.BytesInFlight(s);
            Assert.True(room > 2 * Mds);
            ulong flight = QuicLoss.BytesInFlight(s);
            Sent one = Assert.Single(ServerSends(link, track, Mds));
            Assert.Equal((QuicCc.Unvalidated, 200 * Mds, flight + one.Size), (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.Pipe(s)));
            (ulong _, ulong first, ulong last, ulong end, ulong start) = QuicCc.ResumeMarks(s);
            Assert.Equal((one.Pn + 1, one.Pn, one.Pn, link.Now), (first, last, end, start));
            List<Sent> unvalidated = ServerSends(link, track, 2 * Mds);
            Assert.Equal(2, unvalidated.Count);
            Assert.Equal((first, unvalidated[^1].Pn, unvalidated[^1].Pn), (unvalidated[0].Pn, QuicCc.ResumeMarks(s).Last,
                QuicCc.ResumeMarks(s).End));
            QuicLoss.AssertCounts(s);
        }

        // a second resumed connection: the window's hold jumps
        using var claims2 = new ResumeClaims();
        (QuicLink link2, QuicSide server2, QuicSide client2) = Resumed(world, claims2,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server2)
        using (client2)
        using (link2)
        {
            QuicEndpoint s = link2.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            (List<Sent> before, List<Sent> after, ulong pipe) = Jump(link2, track, 2);
            Assert.Equal(QuicCc.Unvalidated, QuicCc.ResumePhase(s));
            Assert.Equal(200 * Mds, QuicCc.Window(s));
            Assert.Equal(pipe, QuicCc.Pipe(s));
            (ulong _, ulong first, ulong last, ulong end, ulong start) = QuicCc.ResumeMarks(s);
            Assert.Equal(2, after.Count);
            Assert.Equal((after[0].Pn, after[^1].Pn, after[^1].Pn, link2.Now), (first, last, end, start));
            Assert.Equal(before[^1].Pn + 1, first);
            Assert.NotEqual(0, QuicCc.Flags(s) & QuicCc.Paced);
            QuicLoss.AssertCounts(s);
        }
    }

    /// <summary>
    /// The initial data is the Application space's (RFC 9959 3.2-9.1.1#1: what the Reconnaissance Phase sent, whose
    /// acknowledgment confirms the path): the handshake's own acknowledgments - the client's Initial and Handshake ACK
    /// frames, which reach the server before any Application acknowledgment can - fix nothing and confirm nothing, though
    /// they complete the handshake; the Application packets that follow it, acknowledged, confirm the path. (No Initial or
    /// Handshake packet goes in flight after an Application packet while Reconnaissance stands - see ha_quic_cr_sent - so
    /// the initial data's end is an Application packet's number by construction.)
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.2-9.1.1#1")]
    public void ConfirmsThePathByTheApplicationSpaceAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        using QuicSide server = ResumeServer(world, claims);
        using QuicSide client = RoomyClient(world);
        forged = 0;
        forgedToServer = 0;
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        Assert.Equal(0, link.Client.SetToken(SealFor(server, ResumeContent(link.Now - 1000, 400 * Mds, SavedRtt))));

        // Every datagram one side has, across (each arrives a link delay later: the clock moves with it).
        void Answer(bool fromClient)
        {
            QuicEndpoint e = fromClient ? link.Client : link.Server!;
            foreach ((byte[] d, QuicPath p) in e.SendAll(link.Now))
            {
                link.Cross(fromClient, d, p);
            }

            link.Now += link.Delay;
        }

        // the client's Initial: accepted, armed by the token
        Answer(true);
        QuicEndpoint s = link.Server!;
        Assert.Equal((QuicCc.Reconnaissance, 0), (QuicCc.ResumePhase(s), QuicCc.ResumeFlags(s)));

        // the server's flight across, the client's answer - its Initial and Handshake acknowledgments, its Finished: the
        // handshake done, nothing fixed, nothing confirmed (no Application packet went yet)
        Answer(false);
        Answer(true);
        Assert.Equal(QuicApi.StateConnected, s.State);
        Assert.Equal((QuicCc.Reconnaissance, 0), (QuicCc.ResumePhase(s), QuicCc.ResumeFlags(s)));

        // the Application packets that follow the handshake, acknowledged: the path confirmed
        link.Run();
        Assert.Equal((QuicCc.Reconnaissance, QuicCc.ResumeFixed | QuicCc.ResumeConfirmed),
            (QuicCc.ResumePhase(s), QuicCc.ResumeFlags(s)));
    }

    /// <summary>
    /// The jump comes inside the send call that was held, and that call sends on under the jump's window (quic_send.asm
    /// goes on at ha_quic_cr_held's answer - RFC 9959 3.2-9.1.1#2: the jump is made when more data is due than normal
    /// congestion control permits, and that data goes then, paced): the path confirmed, the window white-box with room for
    /// three datagrams and the pacer's bucket plenty, one call's burst carries the three, then - the jump made - the
    /// unvalidated packets, as many as the burst holds.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.2-9.1.1#2")]
    public void SendsOnUnderTheJumpInTheCallThatWasHeld()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            Assert.Equal(QuicCc.ResumeFixed | QuicCc.ResumeConfirmed, QuicCc.ResumeFlags(s));
            QuicCc.SetWindow(s, QuicLoss.BytesInFlight(s) + (3 * Mds));
            QuicCc.SetTokens(s, Plenty, link.Now);
            List<ulong> pns = [.. s.Send(link.Now).Select(d => Assert.Single(QuicWire.Read(d, false, link, link.InitialIds, 8, track)).Pn)];
            Assert.Equal((QuicCc.Unvalidated, 200 * Mds), (QuicCc.ResumePhase(s), QuicCc.Window(s)));
            ulong first = QuicCc.ResumeMarks(s).First;
            Assert.True(pns.Count > 4, $"{pns.Count} datagrams in the call");
            Assert.Equal(3, pns.Count(pn => pn < first));
            Assert.Equal(first, pns[3]);
        }
    }

    /// <summary>
    /// jump_cwnd (RFC 9959 3.3-3.2.1: "no more than half of the saved_cwnd ... less than or equal to Min(max_jump,
    /// (saved_cwnd/2))"): the window the jump opens is half the observation, or config.resume_max_jump when that is less, and
    /// never past the window's ceiling (2^48 octets: a set of 2^60 jumps to it); a jump no larger than the window already
    /// ends Careful Resume without touching the window (3.2: "Careful Resume does not modify the CWND before it exits").
    /// </summary>
    /// <param name="saved">saved_cwnd.</param>
    /// <param name="maxJump">config.resume_max_jump (0: none).</param>
    /// <param name="jump">The window expected (0: no jump - the window as it was).</param>
    [Theory]
    [InlineData(480_000UL, 0UL, 240_000UL)]
    [InlineData(480_000UL, 100_000UL, 100_000UL)]
    [InlineData(480_000UL, 300_000UL, 240_000UL)]
    [InlineData(1UL << 60, 0UL, 1UL << 48)]
    [InlineData(2_400UL, 0UL, 0UL)]
    [Requirement("RFC9959-3.3-3.2.1")]
    public void JumpsToHalfTheObservationAtMost(ulong saved, ulong maxJump, ulong jump)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, saved, SavedRtt)), maxJump: maxJump);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            ulong window = QuicCc.Window(s);
            Jump(link, track, 2);
            Assert.Equal(jump == 0 ? (QuicCc.NotResuming, window) : (QuicCc.Unvalidated, jump), (QuicCc.ResumePhase(s), QuicCc.Window(s)));
        }
    }

    /// <summary>
    /// The Reconnaissance Phase ends without a jump (RFC 9959 3.2): a loss or an ECN-CE count - normal CC reacts (3.2-6.1.1:
    /// the cut NewReno makes, the threshold half the window) and Careful Resume is over; and, judged at the jump, a least RTT
    /// at half saved_rtt or below (3.2-6.5.1: a set saved at 1 s, the link's 10 ms), more than ten times it (4.2.1: a set
    /// saved at 0.5 ms), or a set whose Lifetime ran out since accept (3.2-6.4.1: armed 1 ms short of five minutes old, it
    /// is past them by the time the window holds data) - each ends it with the window as it stood and the data held as any
    /// connection's would be.
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("loss")]
    [InlineData("ce")]
    [InlineData("rtt at half")]
    [InlineData("rtt past ten")]
    [InlineData("lifetime")]
    [Requirement("RFC9959-3.2-6.1.1", "RFC9959-3.2-6.5.1", "RFC9959-3.2-6.4.1")]
    public void EndsReconnaissanceWithoutAJump(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims, (s, now) => SealFor(s, what switch
        {
            "rtt at half" => ResumeContent(now - 1000, 400 * Mds, 1_000_000),
            "rtt past ten" => ResumeContent(now - 1000, 400 * Mds, 500),
            "lifetime" => ResumeContent(now + 10_000 - DefaultLifetime + 1000, 400 * Mds, SavedRtt),   // (accept: a delay on)
            _ => ResumeContent(now - 1000, 400 * Mds, SavedRtt),
        }));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Assert.Equal(QuicCc.Reconnaissance, QuicCc.ResumePhase(s));
            Respond(s, 1 << 20);
            if (what is "loss" or "ce")
            {
                QuicCc.SetResumeFlags(s, QuicCc.ResumeFixed);       // (the initial data not all acknowledged: no jump)
                List<Sent> sent = ServerSends(link, track);
                ulong window = QuicCc.Window(s);
                link.Now += 12_000;
                if (what == "loss")
                {
                    AckToServer(link, [.. sent.Skip(3).Select(p => p.Pn)], sent.Count - 3);
                }
                else
                {
                    AckToServer(link, [.. sent.Select(p => p.Pn)], sent.Count, ce: true);
                }

                Assert.Equal(QuicCc.NotResuming, QuicCc.ResumePhase(s));
                Assert.Equal((window / 2, window / 2, link.Now), State(s));
                return;
            }

            if (what == "lifetime")
            {
                Assert.True(link.Now - QuicCc.Saved(s).At > DefaultLifetime);
            }

            ulong held = QuicCc.Window(s);
            Jump(link, track, 2);
            Assert.Equal((QuicCc.NotResuming, held), (QuicCc.ResumePhase(s), QuicCc.Window(s)));
            Assert.Empty(ServerSends(link, track));                // the window holds, as any connection's
        }
    }

    /// <summary>
    /// The jump's own judging at its exact bounds (RFC 9959 3.2; the set white-box once the handshake made min_rtt and the
    /// clock): a set exactly config.resume_lifetime old jumps, one a microsecond older does not (3.2-6.4.1); saved_rtt
    /// exactly twice the least RTT does not (3.2-6.5.1: "less than or equal to (saved_rtt / 2)"), a microsecond more does;
    /// a least RTT exactly ten times saved_rtt jumps (4.2.1: "more than ten times" is another path), and so does one against
    /// a saved_rtt whose ten times pass 64 bits (2^63: no least RTT is that far - min_rtt white-box above its half); a jump
    /// exactly the window does not (nothing to resume), one octet more does.
    /// </summary>
    /// <param name="what">The bound.</param>
    /// <param name="jumps">Whether the window's hold jumps.</param>
    [Theory]
    [InlineData("at the lifetime", true)]
    [InlineData("past the lifetime", false)]
    [InlineData("rtt exactly half", false)]
    [InlineData("rtt above half", true)]
    [InlineData("rtt exactly ten", true)]
    [InlineData("rtt ten past 64 bits", true)]
    [InlineData("jump the window", false)]
    [InlineData("jump past the window", true)]
    [Requirement("RFC9959-3.2-6.4.1", "RFC9959-3.2-6.5.1")]
    public void JudgesTheJumpAtItsBounds(string what, bool jumps)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            ulong min = QuicCc.MinRtt(s), window = QuicCc.Window(s);
            Assert.Equal(0UL, min % 10);
            (ulong cwnd, ulong rtt, ulong at) = what switch
            {
                "at the lifetime" => (400 * Mds, min, link.Now - DefaultLifetime),
                "past the lifetime" => (400 * Mds, min, link.Now - DefaultLifetime - 1),
                "rtt exactly half" => (400 * Mds, 2 * min, link.Now),
                "rtt above half" => ((ulong)(400 * Mds), (2 * min) - 1, link.Now),
                "rtt exactly ten" => (400 * Mds, min / 10, link.Now),
                "rtt ten past 64 bits" => (400 * Mds, 1UL << 63, link.Now),
                "jump the window" => (2 * window, min, link.Now),
                _ => ((2 * window) + 2, min, link.Now),
            };
            QuicCc.SetSaved(s, cwnd, rtt, at);
            if (what == "rtt ten past 64 bits")
            {
                QuicCc.SetMinRtt(s, (1UL << 62) + 1);               // (above half of it, white-box: no clock gives this)
            }

            Jump(link, track, 2);
            Assert.Equal(jumps ? QuicCc.Unvalidated : QuicCc.NotResuming, QuicCc.ResumePhase(s));
            Assert.Equal(jumps ? cwnd / 2 : window, QuicCc.Window(s));
        }
    }

    /// <summary>
    /// The jump goes paced at the window per smoothed RTT (RFC 9959 3.3-5.1.1: "pacing based on the current RTT"; 4.3.2's
    /// inter-packet time, RTT x MPS / jump_cwnd) - not RFC 9002 7.7's 1.25 windows: held after the bucket's datagrams, the
    /// pacer names the time a 1.0 rate fills the bucket for the next quantum (quic_cc.asm's qc_wait, computed here the same
    /// way), a quarter later than the usual rate would; the Validating Phase, its window the flight, paces at 1.25 again.
    /// </summary>
    /// <param name="maxJump">config.resume_max_jump: 0, the jump 200 datagrams (its quantum capped at the bucket: the
    /// rate shows in the time), or 100,000 octets (its quantum - 1 ms of the rate - under the bucket: the rate shows in the
    /// quantum's size, the time 1 ms either way).</param>
    [Theory]
    [InlineData(0UL)]
    [InlineData(100_000UL)]
    [Requirement("RFC9959-3.3-5.1.1")]
    public void PacesTheJumpAtTheWindowPerRoundTrip(ulong maxJump)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)), maxJump: maxJump);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            Jump(link, track, 2);
            Assert.Equal(QuicCc.Unvalidated, QuicCc.ResumePhase(s));
            Assert.Equal(PaceNextFor(s, 4, link.Now), QuicCc.PaceNext(s));
            if (maxJump == 0)
            {
                // (the quantum capped at the bucket: the usual rate would fill it a fifth sooner - uncapped, a quantum is
                // 1 ms of whichever rate, so the time is 1 ms at both and the quantum itself tells them apart)
                Assert.NotEqual(PaceNextFor(s, 5, link.Now), QuicCc.PaceNext(s));
            }

            // the bucket fills at the same rate: a pause brings elapsed x the window / the RTT, floored (quic_cc.asm's
            // qc_fill), so that many whole datagrams go - the pause the first (in steps of 100 us) whose whole datagrams
            // differ between the two rates
            ulong srtt = Math.Clamp(QuicPaths.SmoothedRtt(s), 1, 1UL << 40);
            ulong pause = 100, fill, usual;
            while (true)
            {
                fill = (ulong)((UInt128)pause * (4 * QuicCc.Window(s)) / (4 * srtt));
                usual = (ulong)((UInt128)pause * (5 * QuicCc.Window(s)) / (4 * srtt));
                if (fill / Mds != usual / Mds || pause >= 5_000)
                {
                    break;
                }

                pause += 100;
            }

            Assert.True(fill / Mds != usual / Mds && usual <= Initial, $"{fill} {usual}");
            QuicCc.SetTokens(s, 0, link.Now);
            link.Now += pause;
            Assert.Equal((int)(fill / Mds), ServerSends(link, track, null, keepTokens: true).Count);
            Assert.Equal(QuicCc.Unvalidated, QuicCc.ResumePhase(s));

            // spent at once (the bucket white-box full): Validating, the window the flight - and, the window given room
            // white-box and the bucket emptied, the pacer holds at 1.25 windows per RTT again
            ServerSends(link, track, QuicCc.Window(s));
            Assert.Equal(QuicCc.Validating, QuicCc.ResumePhase(s));
            QuicCc.SetTokens(s, 0, link.Now);
            link.Now += 1;
            QuicCc.SetWindow(s, QuicCc.Window(s) + (4 * Mds));
            Assert.Empty(s.Send(link.Now));
            Assert.Equal(PaceNextFor(s, 5, link.Now), QuicCc.PaceNext(s));
        }
    }

    /// <summary>
    /// When the pacer, held at <paramref name="now"/> with the bucket as it stands, lets the next datagram go at a rate of
    /// <paramref name="quarters"/> quarter windows per smoothed RTT: quic_cc.asm's qc_wait - the target the larger of the
    /// datagram and the quantum (1 ms of the rate, the bucket's size at most), its missing octets' time rounded up.
    /// </summary>
    /// <param name="e">The connection (its window, RTT and bucket read white-box).</param>
    /// <param name="quarters">The rate: 5 for 1.25 windows per RTT, 4 for one.</param>
    /// <param name="now">When the pacer held.</param>
    /// <returns>The time it names.</returns>
    private static ulong PaceNextFor(QuicEndpoint e, ulong quarters, ulong now)
    {
        ulong srtt = Math.Clamp(QuicPaths.SmoothedRtt(e), 1, 1UL << 40);
        ulong bucket = QuicCc.InitialWindow(Mds);
        UInt128 product = (UInt128)QuicCc.Window(e) * (250 * quarters);
        ulong quantum = product / srtt > bucket ? bucket : (ulong)(product / srtt);
        ulong target = Math.Max(quantum, Mds);
        ulong octets = target - QuicCc.Tokens(e);
        UInt128 rate = (UInt128)quarters * QuicCc.Window(e);
        UInt128 time = (((UInt128)octets * (4 * srtt)) + rate - 1) / rate;
        return now + (ulong)time;
    }

    /// <summary>
    /// The Unvalidated Phase's end and what it leaves (RFC 9959 3.3: "check flight_size" upon each ending event, after the
    /// acknowledgments that came): the jump's window spent (its room under a datagram after a packet - the bucket white-box
    /// full), the first unvalidated packet acknowledged with the initial data, or a smoothed RTT past the phase's start (a
    /// send call judges it first) - each with more in flight than PipeSize leaves the window the flight and Validating
    /// (3.3-10). With every packet acknowledged the flight is under the initial window, and with the initial data and half
    /// the jump's packets acknowledged it is no more than PipeSize: the jump went unused, the window PipeSize and Careful
    /// Resume over (no congestion came: never under the initial window - with the window white-box at 11,000 before the
    /// jump, nothing past it sent and a round trip gone by, it is the initial window, PipeSize being less - and so with the
    /// window at 9,000 and one unvalidated packet sent, the flight past PipeSize but under the initial window: "less than the
    /// IW" alone ends it). A flight exactly PipeSize is "less than or equal": over too. The round trip is a bound: exactly
    /// one smoothed RTT after the phase began it still runs ("more than one RTT"), a microsecond later it ends. The frame that
    /// ends the phase grows nothing (it is the Unvalidated Phase's). Spent, the window ends exactly at the jump's: the
    /// phase ends at the packet that left less than a datagram's room, not at the one that left exactly one.
    /// </summary>
    /// <param name="how">The ending.</param>
    [Theory]
    [InlineData("spent")]
    [InlineData("first acknowledged")]
    [InlineData("round trip")]
    [InlineData("all acknowledged")]
    [InlineData("half acknowledged")]
    [InlineData("exactly the pipe")]
    [InlineData("under the initial window")]
    [InlineData("under the initial window, past the pipe")]
    [Requirement("RFC9959-3.3-10")]
    public void EndsTheUnvalidatedPhase(string how)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            if (how.StartsWith("under the initial window", StringComparison.Ordinal))
            {
                QuicCc.SetWindow(s, how == "under the initial window" ? 11_000UL : 9_000UL);
            }

            int sent = how switch { "under the initial window" => 0, "under the initial window, past the pipe" => 1, _ => 60 };
            (List<Sent> before, List<Sent> after, ulong pipe) = Jump(link, track, sent);
            Assert.Equal(QuicCc.Unvalidated, QuicCc.ResumePhase(s));
            ulong start = link.Now;
            if (how is not ("round trip" or "under the initial window" or "under the initial window, past the pipe"))
            {
                link.Now += 12_000;
            }

            List<ulong> acked = [.. before.Select(p => p.Pn)];
            switch (how)
            {
                case "spent":
                    ServerSends(link, track, QuicCc.Window(s));
                    break;
                case "first acknowledged":
                    acked.Add(after[0].Pn);
                    AckToServer(link, acked, acked.Count);
                    pipe += Octets(before) + after[0].Size;
                    break;
                case "round trip" or "under the initial window" or "under the initial window, past the pipe":
                    // exactly a round trip: not more than one - still unvalidated; a microsecond more ends it
                    link.Now = start + QuicPaths.SmoothedRtt(s);
                    ServerSends(link, track, 0);
                    Assert.Equal(QuicCc.Unvalidated, QuicCc.ResumePhase(s));
                    link.Now++;
                    ServerSends(link, track, 0);
                    break;
                case "exactly the pipe":
                    // the initial data and as many unvalidated packets as leave the flight exactly PipeSize
                    int k = (int)(Octets(before) / Mds);
                    acked.AddRange(after.Take(30 - k).Select(p => p.Pn));
                    AckToServer(link, acked, acked.Count);
                    pipe += Octets(before) + Octets(after.Take(30 - k));
                    Assert.Equal(pipe, QuicLoss.BytesInFlight(s));
                    break;
                case "all acknowledged":
                    acked.AddRange(after.Select(p => p.Pn));
                    AckToServer(link, acked, acked.Count);
                    pipe += Octets(before) + Octets(after);
                    break;
                default:
                    acked.AddRange(after.Take(30).Select(p => p.Pn));
                    AckToServer(link, acked, acked.Count);
                    pipe += Octets(before) + Octets(after.Take(30));
                    break;
            }

            Assert.Equal(pipe, QuicCc.Pipe(s));
            if (how is "spent" or "first acknowledged" or "round trip")
            {
                Assert.Equal((QuicCc.Validating, QuicLoss.BytesInFlight(s)), (QuicCc.ResumePhase(s), QuicCc.Window(s)));
                Assert.True(QuicLoss.BytesInFlight(s) > pipe);
                if (how == "spent")
                {
                    // to the octet: the phase ended at the packet that left the window less than a datagram's room, not
                    // at the one before, which left exactly a datagram's (RFC 9959 3.3: "less than one maximum-sized packet")
                    Assert.Equal(0UL, pipe % Mds);
                    Assert.Equal(200 * Mds, QuicCc.Window(s));
                }
            }
            else
            {
                Assert.Equal(QuicCc.NotResuming, QuicCc.ResumePhase(s));
                Assert.Equal(Math.Max(pipe, Initial), QuicCc.Window(s));
                Assert.Equal(how.StartsWith("under the initial window", StringComparison.Ordinal), pipe < Initial);
                if (how == "under the initial window, past the pipe")
                {
                    Assert.True(QuicLoss.BytesInFlight(s) > pipe && QuicLoss.BytesInFlight(s) < Initial);
                }
            }

            QuicLoss.AssertCounts(s);
        }
    }

    /// <summary>
    /// What leaves the Unvalidated Phase as it is, and a round trip that ends it from an acknowledgment (RFC 9959 3.3): a
    /// frame acknowledging initial data alone - the first unvalidated packet not among it, the phase not a round trip old
    /// - ends nothing, PipeSize growing by its octets; nor does a frame that took no RTT sample (it fills a hole below a
    /// largest acknowledged already: no sample to judge the path by); nor a send call at a clock that went back before
    /// the phase's start (not "more than one RTT"). A frame of initial data alone more than a smoothed RTT after the
    /// phase began ends it (the acknowledgment's own judging of the round trip, without a send call): the window the
    /// flight, Validating.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.3-10")]
    public void KeepsTheUnvalidatedPhaseUntilAnEndComes()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            (List<Sent> before, List<Sent> after, ulong pipe) = Jump(link, track, 60);
            Assert.True(before.Count >= 6);
            ulong start = link.Now;

            // initial data alone, a hole left: nothing ends
            link.Now += 12_000;
            AckToServer(link, [before[0].Pn, before[2].Pn], 2);
            pipe += before[0].Size + before[2].Size;
            Assert.Equal((QuicCc.Unvalidated, pipe), (QuicCc.ResumePhase(s), QuicCc.Pipe(s)));

            // the hole filled: no sample (the largest acknowledged was acknowledged before) - nothing ends
            link.Now += 1_000;
            AckToServer(link, [before[0].Pn, before[1].Pn, before[2].Pn], 1);
            pipe += before[1].Size;
            Assert.Equal((QuicCc.Unvalidated, pipe), (QuicCc.ResumePhase(s), QuicCc.Pipe(s)));

            // a send call at a clock gone back: not a round trip
            ulong now = link.Now;
            link.Now = start - 1_000;
            ServerSends(link, track, 0);
            Assert.Equal(QuicCc.Unvalidated, QuicCc.ResumePhase(s));
            link.Now = now;

            // more initial data alone, a round trip after the phase began: the acknowledgment ends it
            link.Now = start + QuicPaths.SmoothedRtt(s) + 1;
            List<ulong> acked = [.. before.Select(p => p.Pn)];
            AckToServer(link, acked, before.Count - 3);
            pipe += Octets(before.Skip(3));
            Assert.Equal(pipe, QuicCc.Pipe(s));
            Assert.Equal((QuicCc.Validating, QuicLoss.BytesInFlight(s)), (QuicCc.ResumePhase(s), QuicCc.Window(s)));
            Assert.Equal(Octets(after), QuicLoss.BytesInFlight(s));
        }
    }

    /// <summary>
    /// PipeSize is held to the window's ceiling, 2^48 octets, as every controller's window is (RFC 9959 3.3: what the phases
    /// make of it - the window PipeSize, the threshold PipeSize x Beta - stays in the controllers' range): PipeSize white-box
    /// 100 octets under it, the acknowledgment of a 1,200-octet packet of the initial data leaves it exactly 2^48, the phase
    /// as it was.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.3-10")]
    public void HoldsPipeSizeAtTheWindowsCeiling()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            (List<Sent> before, _, _) = Jump(link, track, 4);
            Assert.Equal(Mds, before[0].Size);
            QuicCc.SetPipe(s, (1UL << 48) - 100);
            link.Now += 12_000;
            AckToServer(link, [before[0].Pn], 1);
            Assert.Equal((QuicCc.Unvalidated, 1UL << 48), (QuicCc.ResumePhase(s), QuicCc.Pipe(s)));
        }
    }

    /// <summary>
    /// Safe Retreat (RFC 9959 3.5) at the first sign of congestion while the jump is unvalidated (3.3-7.2.1) or validating
    /// (3.4) - a loss (an initial-data packet, or an unvalidated one, three numbers short of what is acknowledged) or an
    /// ECN-CE count -, under NewReno and CUBIC: the controller's own cut first (a recovery period from now, the window and
    /// threshold half or 0.7 of it), then the window no more than PipeSize / 2, two datagrams at least (3.5-3.2.1); every
    /// acknowledgment after grows PipeSize and never the window (3.5-5.2.1); the acknowledgment of the last packet sent in
    /// the Unvalidated or Validating Phase ends it - the threshold PipeSize x Beta (3.5-6: 0.5 under NewReno, CUBIC's 0.7), and
    /// CUBIC's W_max and cwnd_prior PipeSize - and Careful Resume is over, the window as the retreat left it. Packets the
    /// Validating Phase sent extend it: the last unvalidated packet acknowledged, it waits for theirs (3.5's "the last
    /// packet number ... sent in the Unvalidated or Validating Phase").
    /// </summary>
    /// <param name="phase">Where the congestion comes: "unvalidated", "validating", "validating, sent more" (five packets
    /// sent in it first, the window given room white-box), or "unvalidated" with PipeSize set white-box to 3,000 (its half
    /// under the two-datagram floor) or 1,000,000 (its half past the cut, which the retreat never raises).</param>
    /// <param name="ce">An ECN-CE count (else a loss).</param>
    /// <param name="cubic">The server runs CUBIC (else NewReno).</param>
    [Theory]
    [InlineData("unvalidated", false, false)]
    [InlineData("unvalidated", true, false)]
    [InlineData("validating", false, false)]
    [InlineData("validating", true, false)]
    [InlineData("unvalidated", false, true)]
    [InlineData("validating", true, true)]
    [InlineData("validating, sent more", true, false)]
    [InlineData("unvalidated, small pipe", true, false)]
    [InlineData("unvalidated, large pipe", true, false)]
    [Requirement("RFC9959-3.3-7.2.1", "RFC9959-3.5-3.2.1", "RFC9959-3.5-5.2.1", "RFC9959-3.5-6")]
    public void RetreatsAtTheFirstSignOfCongestion(string phase, bool ce, bool cubic)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)), cc: cubic ? QuicCc.Cubic : QuicCc.NewReno);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            (List<Sent> before, List<Sent> after, ulong _) = Jump(link, track, 60);
            link.Now += 12_000;
            List<ulong> acked = [];
            List<Sent> validating = [];
            if (phase.StartsWith("validating", StringComparison.Ordinal))
            {
                acked.AddRange(before.Select(p => p.Pn));
                acked.Add(after[0].Pn);
                AckToServer(link, acked, acked.Count);
                Assert.Equal(QuicCc.Validating, QuicCc.ResumePhase(s));
                link.Now += 1_000;
                if (phase == "validating, sent more")
                {
                    QuicCc.SetWindow(s, QuicCc.Window(s) + (5 * Mds));
                    validating = ServerSends(link, track, 5 * Mds);
                    Assert.Equal(5, validating.Count);
                    Assert.Equal(validating[^1].Pn, QuicCc.ResumeMarks(s).End);
                }
            }

            // the event: the window cut, then the retreat (a loss: three packets short of the first acknowledged) - PipeSize
            // set white-box small (its half under two datagrams: the floor) or large (its half past the cut: never raised)
            if (phase.EndsWith("pipe", StringComparison.Ordinal))
            {
                QuicCc.SetPipe(s, phase == "unvalidated, small pipe" ? 3_000UL : 1_000_000UL);
            }

            ulong window = QuicCc.Window(s), pipe = QuicCc.Pipe(s);
            bool unvalidated = phase.StartsWith("unvalidated", StringComparison.Ordinal);
            List<Sent> fresh = unvalidated ? [.. before.Skip(ce ? 0 : 3)] : [.. after.Skip(ce ? 1 : 4).Take(10)];
            int next = unvalidated ? 0 : (ce ? 11 : 14);    // the first unvalidated packet not acknowledged yet
            acked.AddRange(fresh.Select(p => p.Pn));
            AckToServer(link, acked, fresh.Count, ce);
            ulong cut = cubic ? Math.Max(window * 7 / 10, ce ? Mds : 2 * Mds) : Math.Max(window / 2, 2 * Mds);
            ulong retreat = Math.Min(cut, Math.Max(pipe / 2, 2 * Mds));
            Assert.Equal((QuicCc.SafeRetreat, retreat, link.Now), (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.RecoveryStart(s)));
            Assert.Equal(phase switch { "unvalidated, small pipe" => 2 * Mds, "unvalidated, large pipe" => cut, _ => retreat }, retreat);
            ulong grown = pipe + Octets(fresh);
            Assert.Equal(grown, QuicCc.Pipe(s));

            // acknowledgments - in order from there: nothing more lost - grow PipeSize, never the window
            link.Now += 1_000;
            List<Sent> more = [.. after.Skip(next).Take(20)];
            acked.AddRange(more.Select(p => p.Pn));
            AckToServer(link, acked, more.Count);
            grown += Octets(more);
            Assert.Equal((QuicCc.SafeRetreat, retreat, grown), (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.Pipe(s)));

            // the last unvalidated packet acknowledged - and the Validating Phase's, when it sent any: the retreat over, the
            // threshold PipeSize x Beta
            link.Now += 1_000;
            List<Sent> rest = [.. after.Skip(next + 20)];
            acked.AddRange(rest.Select(p => p.Pn));
            AckToServer(link, acked, rest.Count);
            grown += Octets(rest);
            if (validating.Count > 0)
            {
                Assert.Equal((QuicCc.SafeRetreat, retreat, grown), (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.Pipe(s)));
                link.Now += 1_000;
                acked.AddRange(validating.Select(p => p.Pn));
                AckToServer(link, acked, validating.Count);
                grown += Octets(validating);
            }

            Assert.Equal((validating.Count > 0 ? validating : after)[^1].Pn, QuicCc.ResumeMarks(s).End);
            Assert.Equal((QuicCc.NotResuming, retreat, grown), (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.Pipe(s)));
            Assert.Equal(cubic ? grown * 7 / 10 : grown / 2, QuicCc.Threshold(s));
            if (cubic)
            {
                CubicModel.State state = QuicCc.CubicState(s);
                Assert.Equal((grown, grown), (state.Wmax, state.Prior));
            }
        }
    }

    /// <summary>
    /// A sample that puts the least RTT at half saved_rtt or below while the jump is unvalidated is another path (RFC 9959
    /// 3.3-7.1.1: "a change in the RTT"): Safe Retreat, without a congestion event - the window no more than PipeSize / 2,
    /// no recovery period - though the same frame acknowledged the first unvalidated packet (the path's change outranks the
    /// phase's end).
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.3-7.1.1")]
    public void RetreatsWhenTheRoundTripHalves()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            (List<Sent> before, List<Sent> after, ulong _) = Jump(link, track, 60);
            ulong recovery = QuicCc.RecoveryStart(s);
            link.Now += SavedRtt / 2;
            List<ulong> acked = [.. before.Select(p => p.Pn), after[0].Pn];
            AckToServer(link, acked, acked.Count);
            Assert.Equal(SavedRtt / 2, QuicCc.MinRtt(s));
            ulong pipe = QuicCc.Pipe(s);
            Assert.Equal((QuicCc.SafeRetreat, Math.Max(pipe / 2, 2 * Mds), recovery),
                (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.RecoveryStart(s)));
        }
    }

    /// <summary>
    /// The Validating Phase (RFC 9959 3.4): the window grows by the normal rules - slow start, every octet acknowledged - as
    /// the unvalidated packets are acknowledged, PipeSize with it; the acknowledgment of the last unvalidated packet ends
    /// Careful Resume (the packets the jump sent were delivered without congestion), the window as the growth left it -
    /// and the observation starts again (4.4: "permitted to start observing").
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.3-10")]
    public void ValidatesTheJumpByItsAcknowledgments()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            (List<Sent> before, List<Sent> after, ulong _) = Jump(link, track, 60);
            link.Now += 12_000;
            List<ulong> acked = [.. before.Select(p => p.Pn), after[0].Pn];
            AckToServer(link, acked, acked.Count);
            Assert.Equal(QuicCc.Validating, QuicCc.ResumePhase(s));
            ulong window = QuicCc.Window(s), pipe = QuicCc.Pipe(s);

            // slow start: every octet acknowledged grows the window
            List<ulong> some = [.. after.Skip(1).Take(20).Select(p => p.Pn)];
            acked.AddRange(some);
            AckToServer(link, acked, some.Count);
            Assert.Equal((QuicCc.Validating, window + (20 * Mds), pipe + (20 * Mds)),
                (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.Pipe(s)));

            // the last unvalidated packet acknowledged: over, the window as it grew
            List<ulong> rest = [.. after.Skip(21).Select(p => p.Pn)];
            acked.AddRange(rest);
            AckToServer(link, acked, rest.Count);
            Assert.Equal((QuicCc.NotResuming, window + ((20 + (ulong)rest.Count) * Mds)), (QuicCc.ResumePhase(s), QuicCc.Window(s)));
            Assert.Equal((QuicPaths.NextPn(s), 0UL, 0UL), (QuicCc.Observation(s).End, QuicCc.Observation(s).Acked,
                QuicCc.Observation(s).Cwnd));
        }
    }

    /// <summary>
    /// Persistent congestion ends Careful Resume wherever it stands (RFC 9959 3.6): validating a jump, the server sends four
    /// more packets more than the persistent congestion period after the last unvalidated one (its window given room
    /// white-box), and an acknowledgment of the last alone 30 ms on declares every packet before it lost - their send times
    /// spanning the period, nothing between acknowledged: the congestion event retreats, then persistent congestion ends
    /// it - the window at the minimum, two datagrams (RFC 9002 7.6.2-6), no recovery period, Careful Resume over - and the
    /// frame's own acknowledged packet grows it by its octets in slow start, as after any persistent congestion (B.8 resets
    /// the recovery period before B.5 runs; nothing of Careful Resume holds the growth any more).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.6.2-6")]
    public void EndsAtPersistentCongestion()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            Jump(link, track, 1);
            const ulong latest = 30_000;
            link.Now += PeriodAfter(s, latest) + 1;
            ServerSends(link, track, 0);                            // (a round trip gone: Validating, the window the flight)
            Assert.Equal(QuicCc.Validating, QuicCc.ResumePhase(s));
            QuicCc.SetWindow(s, QuicCc.Window(s) + (4 * Mds));
            List<Sent> late = ServerSends(link, track, 4 * Mds);
            Assert.Equal(4, late.Count);
            link.Now += latest;
            AckToServer(link, [late[^1].Pn], 1);
            Assert.Equal((QuicCc.NotResuming, 3 * Mds, 0UL), (QuicCc.ResumePhase(s), QuicCc.Window(s), QuicCc.RecoveryStart(s)));
        }
    }

    /// <summary>
    /// A move ends Careful Resume (RFC 9959 3.2-6.3.1: a signal that the path is now different; 3.3-7.1.1 in the Unvalidated
    /// Phase - RFC 9000 9.4's reset is more than a retreat: the new path starts at the initial window and the old one gets
    /// nothing new) and a port-only change keeps it (the Remote Endpoint is the addresses, and RFC 9000 9.4-2#2 keeps the
    /// controller): the client's address under another port leaves the phase as it was; another address brings the
    /// controller back to its start - the initial window - and the phase to none, the observation from the start.
    /// </summary>
    /// <param name="unvalidated">The move comes after the jump (else in Reconnaissance).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9959-3.2-6.3.1", "RFC9959-3.3-7.1.1")]
    public void EndsWhenTheClientMoves(bool unvalidated)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            int phase = QuicCc.Reconnaissance;
            if (unvalidated)
            {
                Respond(s, 1 << 20);
                Jump(link, track, 2);
                phase = QuicCc.Unvalidated;
            }

            ulong window = QuicCc.Window(s);
            void Moved(HttpAsmAddress remote) => s.Receive(QuicPaths.ToServer(link, FirstPn + forgedToServer++, [0x01], s.Scid), link.Now,
                QuicPaths.Path(QuicPaths.ServerAddress, remote));

            Moved(QuicPaths.ClientOtherPort);
            Assert.Equal((phase, window), (QuicCc.ResumePhase(s), QuicCc.Window(s)));
            Moved(QuicPaths.ClientElsewhere);
            Assert.Equal((QuicCc.NotResuming, 0, Initial), (QuicCc.ResumePhase(s), QuicCc.ResumeFlags(s), QuicCc.Window(s)));
        }
    }

    /// <summary>
    /// A move starts the observation again (quic_resume.asm's ha_quic_cr_start: the new path's capacity is not the old
    /// one's): an observing server mid-round - octets counted, an observation made, the round's data held back - moves with
    /// its client to another address: the round from the packet sent next, nothing counted, nothing observed, no flag; what
    /// the last token carried stays (the client holds that token until the move's own NEW_TOKEN replaces it).
    /// </summary>
    [Fact]
    public void StartsTheObservationAgainWhenTheClientMoves()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims, (_, _) => null);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            QuicCc.SetObservationRound(s, QuicPaths.NextPn(s) + 5, 7_000, 80 * Mds, 70 * Mds);
            QuicCc.SetResumeFlags(s, QuicCc.RoundFull);
            s.Receive(QuicPaths.ToServer(link, FirstPn + forgedToServer++, [0x01], s.Scid), link.Now,
                QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere));
            Assert.Equal((QuicPaths.NextPn(s), 0UL, 0UL, 70 * Mds), QuicCc.Observation(s));
            Assert.Equal((QuicCc.NotResuming, 0), (QuicCc.ResumePhase(s), QuicCc.ResumeFlags(s)));
        }
    }

    /// <summary>
    /// The observation's rounds and the tokens they owe, at the rules' bounds (RFC 9959 3.1; quic_resume.asm): an observing
    /// server's round - its packets held back by the pacer after n datagrams (a round that used its allowance), all
    /// acknowledged 20 ms on in one frame - gives what it delivered as the observation, and a token its end owes rides in the
    /// next round's first packet. 40 datagrams, exactly four initial windows (48,000 octets), are worth saving (3.1: "less
    /// than four times the IW" is not): the next round carries them. 49 (58,800) moved less than a quarter from what was
    /// told: nothing. 50 (60,000) moved exactly a quarter: a token. 34 (40,800) fall under four windows: a plain token
    /// replaces the client's set, and what was told is none. 42 (50,400) then owe one again (from none). An
    /// application-limited round (nothing held back: the round's flag cleared white-box) of 30, lower than the observation,
    /// leaves it and owes nothing (4.1: discounted).
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.1-3.3.1#2")]
    public void TellsTheObservationAtTheRulesBounds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims, (_, _) => null);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 22);
            List<ulong> acked = [];
            QuicCc.SetObservationRound(s, QuicPaths.NextPn(s), 0, QuicCc.Observation(s).Cwnd, QuicCc.Observation(s).Told);

            // One round of n datagrams, all acknowledged in one frame; returns the NEW_TOKEN its packets carried - owed by
            // the round before - opened (null: none).
            byte[]? Round(int n, bool full = true)
            {
                QuicCc.SetWindow(s, QuicLoss.BytesInFlight(s) + ((ulong)(n + 10) * Mds));
                QuicCc.SetTokens(s, (ulong)n * Mds, link.Now);
                byte[]? token = null;
                int count = 0;
                foreach ((byte[] d, QuicPath _) in s.SendAll(link.Now))
                {
                    QuicWire.Packet p = Assert.Single(QuicWire.Read(d, false, link, link.InitialIds, 8, track));
                    Assert.Equal((int)Mds, d.Length);
                    if (p.Frames.FirstOrDefault(f => f.Type == 0x07) is { } f)
                    {
                        token = OpenToken(server, f.Data!);
                    }

                    acked.Add(p.Pn);
                    count++;
                }

                Assert.Equal(n, count);
                if (!full)
                {
                    QuicCc.SetResumeFlags(s, 0);                    // (as if the application had run dry)
                }

                link.Now += 20_000;
                AckToServer(link, acked, n);
                return token;
            }

            Assert.Null(Round(40));
            Assert.Equal((40 * Mds, 0UL), (QuicCc.Observation(s).Cwnd, QuicCc.Observation(s).Told));
            byte[]? t = Round(49);
            Assert.Equal((47, 40 * Mds), (t!.Length, BitConverter.ToUInt64(t, 13)));
            Assert.Equal((49 * Mds, 40 * Mds), (QuicCc.Observation(s).Cwnd, QuicCc.Observation(s).Told));
            Assert.Null(Round(50));
            t = Round(34);
            Assert.Equal((47, 50 * Mds), (t!.Length, BitConverter.ToUInt64(t, 13)));
            t = Round(42);
            Assert.Equal((13, 0UL), (t!.Length, QuicCc.Observation(s).Told));
            t = Round(30, full: false);
            Assert.Equal((47, 42 * Mds), (t!.Length, BitConverter.ToUInt64(t, 13)));
            Assert.Equal(42 * Mds, QuicCc.Observation(s).Cwnd);
            Assert.Null(Round(10));
        }
    }

    /// <summary>
    /// HyStart++ seeing the round trip rise in the Reconnaissance Phase ends Careful Resume (RFC 9959 4.2.1: a design
    /// considers whether an RTT increase stops it - here the queue building before any jump does): the round's least RTT 20
    /// ms against the last round's 10 ms (past RttThresh, 4 ms), the eighth sample: Conservative Slow Start, and no jump.
    /// </summary>
    [Fact]
    public void EndsReconnaissanceWhenTheRoundTripRises()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims,
            (s, now) => SealFor(s, ResumeContent(now - 1000, 400 * Mds, SavedRtt)), slowStart: QuicCc.HyStart);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            Respond(s, 1 << 20);
            QuicCc.SetResumeFlags(s, QuicCc.ResumeFixed);           // (not confirmed: the window's hold jumps nowhere)
            List<Sent> sent = ServerSends(link, track);
            QuicCc.SetHyStartState(s, 1UL << 62, 10_000, ulong.MaxValue, 7, QuicCc.SlowStartState);
            link.Now += 20_000;
            AckToServer(link, [sent[0].Pn], 1);
            Assert.Equal(QuicCc.CssState, QuicCc.HyStartState(s).State);
            Assert.Equal(QuicCc.NotResuming, QuicCc.ResumePhase(s));
        }
    }

    /// <summary>
    /// Runs the link as a network whose every datagram arrives one link delay after it went (no bottleneck): each side sends
    /// all it has whenever a datagram arrives or its deadline passes (its timers expired first), so the window and the
    /// pacer - not the link's rounds - shape what goes; <paramref name="drop"/> loses the datagrams it picks. Stops when
    /// <paramref name="done"/> holds, when nothing is in flight and no timer is due, or past the horizon.
    /// </summary>
    /// <param name="link">The link (connected).</param>
    /// <param name="done">The end.</param>
    /// <param name="drop">Picks datagrams to lose - (from the client, the datagram) - or null: none.</param>
    /// <param name="watch">Called after each step (null: none): a case's look at the state as it moves.</param>
    /// <param name="horizon">How long the run may last, microseconds.</param>
    private static void Flow(QuicLink link, Func<bool> done, Func<bool, byte[], bool>? drop = null, Action? watch = null,
        ulong horizon = 60_000_000)
    {
        QuicEndpoint c = link.Client;
        QuicEndpoint s = link.Server!;
        var arrivals = new PriorityQueue<(bool FromClient, byte[] Datagram, QuicPath Path, uint Ecn), (ulong At, long Seq)>();
        long seq = 0;
        ulong end = link.Now + horizon;
        bool Out(QuicEndpoint e, bool fromClient)
        {
            bool went = false;
            for (int i = 0; i < 256; i++)
            {
                List<byte[]> burst = e.Send(link.Now);
                if (burst.Count == 0)
                {
                    break;
                }

                went = true;
                foreach (byte[] d in burst)
                {
                    if (drop is null || !drop(fromClient, d))
                    {
                        arrivals.Enqueue((fromClient, d, e.LastPath, e.LastBurst.Ecn), (link.Now + link.Delay, seq++));
                    }
                }
            }

            return went;
        }

        bool moved = Out(c, true) | Out(s, false);
        while (!done() && link.Now <= end)
        {
            ulong next = Math.Min(c.TimerDeadline(), s.TimerDeadline());
            if (arrivals.TryPeek(out _, out (ulong At, long Seq) first))
            {
                next = Math.Min(next, first.At);
            }

            if (next == ulong.MaxValue)
            {
                return;
            }

            link.Now = Math.Max(next, moved ? link.Now : link.Now + 1);
            moved = false;
            while (arrivals.TryPeek(out (bool FromClient, byte[] Datagram, QuicPath Path, uint Ecn) a, out (ulong At, long Seq) key)
                && key.At <= link.Now)
            {
                arrivals.Dequeue();
                QuicPath at = new() { Local = a.Path.Remote, Remote = a.Path.Local };
                (a.FromClient ? s : c).Receive(a.Datagram, link.Now, at, ecn: a.Ecn);
                moved = true;
            }

            if (c.Deadline() <= link.Now)
            {
                c.Expire(link.Now);
            }

            if (s.Deadline() <= link.Now)
            {
                s.Expire(link.Now);
            }

            moved |= Out(c, true) | Out(s, false);
            watch?.Invoke();
        }
    }

    /// <summary>
    /// A round the application left short only raises the observation (RFC 9959 4.1: a rate-limited round's delivery is
    /// discounted), whatever the round before it was - each round's end forgets whether the round was held: a first round
    /// the pacer held after 40 datagrams gives the observation, 40 x 1,200 octets; the next is held by nothing (the client's
    /// stream credit runs out first - the application's own limit, as congestion control sees it), and what it delivered,
    /// less, leaves the observation as it was.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.1-3.3.1#2")]
    public void OnlyRaisesTheObservationAfterARoundTheApplicationLimits()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        using QuicSide server = ResumeServer(world, claims);
        using QuicSide client = QuicPaths.Side(world, false, more: c =>
        {
            c->Params.InitialMaxData = 1UL << 28;
            c->Params.InitialMaxStreamDataUni = 60_000;         // 40 datagrams' data and some ten more
        });
        forged = 0;
        forgedToServer = 0;
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        link.Run();
        QuicEndpoint s = link.Server!;
        Assert.Equal((QuicApi.StateConnected, QuicCc.NotResuming), (s.State, QuicCc.ResumePhase(s)));
        var track = new QuicWire.Track();
        Respond(s, 1 << 20);
        QuicCc.SetObservationRound(s, QuicPaths.NextPn(s), 0, 0, 0);
        List<ulong> acked = [];

        // One round: the window room for (n + 50) datagrams, the bucket for n (null: plenty), every packet acknowledged in
        // one frame 20 ms later; returns the packets' octets and whether the round was held (white-box: before the frame).
        (ulong Octets, bool Held) Round(int? n)
        {
            QuicCc.SetWindow(s, QuicLoss.BytesInFlight(s) + ((ulong)((n ?? 0) + 50) * Mds));
            QuicCc.SetTokens(s, n is { } k ? (ulong)k * Mds : Plenty, link.Now);
            ulong octets = 0;
            int count = 0;
            foreach ((byte[] d, QuicPath _) in s.SendAll(link.Now))
            {
                acked.Add(Assert.Single(QuicWire.Read(d, false, link, link.InitialIds, 8, track)).Pn);
                octets += (ulong)d.Length;
                count++;
            }

            bool held = (QuicCc.ResumeFlags(s) & QuicCc.RoundFull) != 0;
            link.Now += 20_000;
            AckToServer(link, acked, count);
            return (octets, held);
        }

        Assert.Equal((40 * Mds, true), Round(40));
        Assert.Equal(40 * Mds, QuicCc.Observation(s).Cwnd);
        (ulong less, bool limited) = Round(null);
        Assert.False(limited);
        Assert.InRange(less, Mds, 20 * Mds);
        Assert.Equal(40 * Mds, QuicCc.Observation(s).Cwnd);
    }

    /// <summary>
    /// Observing (RFC 9959 3.1) and the set a server's tokens carry: a server with Careful Resume sends 2 MiB over a network
    /// of 10 ms each way (no bottleneck); round by round what one round trip delivered becomes the observation, and each
    /// time the value a token would carry moved a quarter - past four initial windows (3.1: smaller ones are not saved) - a
    /// NEW_TOKEN goes with it (3.1-3.3.1#2: the set updated after a later observation; the client keeps the newest). The
    /// connection's first token, at confirmation, is plain; each later one opens under the server's key, bound to the
    /// client's address, to the observation, the least RTT and the server's own address - the newest one the last
    /// observation told.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.1-3.3.1#2")]
    public void ObservesWhatARoundTripDeliversAndTellsTheClient()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        (QuicLink link, QuicSide server, QuicSide client) = Resumed(world, claims, (_, _) => null);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            QuicEndpoint c = link.Client;
            Respond(s, 2 << 20);
            Flow(link, () => c.Delivered(ServerStream).Data.Length == 2 << 20);
            Assert.Equal(2 << 20, c.Delivered(ServerStream).Data.Length);
            List<byte[]> tokens = [.. c.Events.Where(e => e.Kind == QuicApi.EventNewToken).Select(e => e.Data!)];
            Assert.True(tokens.Count >= 3, $"{tokens.Count} tokens");
            List<byte[]> contents = [.. tokens.Select(t => OpenToken(server, t)!)];
            Assert.Equal(13, contents[0].Length);
            ulong told = 0;
            foreach (byte[] content in contents.Skip(1))
            {
                ulong carried = content.Length == 47 ? BitConverter.ToUInt64(content, 13) : 0;
                ulong moved = carried > told ? carried - told : told - carried;
                Assert.True(moved > 0 && moved >= told / 4, $"{carried} after {told}");
                Assert.True(carried == 0 || carried >= 4 * Initial, $"{carried}");
                told = carried;
            }

            byte[] last = contents[^1];
            Assert.Equal(47, last.Length);
            Assert.Equal(QuicCc.Observation(s).Told, BitConverter.ToUInt64(last, 13));
            Assert.Equal(QuicCc.MinRtt(s), BitConverter.ToUInt64(last, 21));
            Assert.Equal(ResumeContent(0, 0, 0)[29..], last[29..]);
        }
    }

    /// <summary>
    /// A server without HTTPASM_QUIC_CF_RESUME observes nothing (quic_resume.asm's observation runs for a server that
    /// resumes alone): 1 MiB over the network leaves its observation empty, and every token it sends plain.
    /// </summary>
    [Fact]
    public void ObservesNothingWithoutTheFlag()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        using QuicSide server = ResumeServer(world, claims, resume: false);
        using QuicSide client = RoomyClient(world);
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        link.Run();
        QuicEndpoint s = link.Server!;
        QuicEndpoint c = link.Client;
        Respond(s, 1 << 20);
        Flow(link, () => c.Delivered(ServerStream).Data.Length == 1 << 20);
        Assert.Equal(1 << 20, c.Delivered(ServerStream).Data.Length);
        Assert.Equal((0UL, 0UL, 0UL), (QuicCc.Observation(s).Acked, QuicCc.Observation(s).Cwnd, QuicCc.Observation(s).Told));
        Assert.All(c.Events.Where(e => e.Kind == QuicApi.EventNewToken), e => Assert.Equal(13, OpenToken(server, e.Data!)!.Length));
    }

    /// <summary>
    /// A returning client's connection starts near its last rate (the architecture's promise; RFC 9959 1.4): a first
    /// connection's 2 MiB leave the client the newest token, its observation inside; a second connection that brings it
    /// arms Careful Resume, confirms the path, jumps, validates and ends - the same 2 MiB arriving sooner than on a third
    /// connection without a token, from a server that takes the same path from the initial window by slow start.
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.2-9.1.1#1")]
    public void ResumesAReturningClientNearItsLastRate()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        using QuicSide server = ResumeServer(world, claims);
        ulong now = 1_000_000_000;

        // One connection: the response's time from the write to its last octet, the phases Careful Resume went through,
        // and the client's newest token.
        (ulong Time, HashSet<int> Phases, byte[]? Token) Fetch(byte[]? token)
        {
            using QuicSide cside = RoomyClient(world);
            using var link = new QuicLink(cside, server, now: now) { ServerConsumes = true };
            link.Client.AutoConsume = true;
            if (token is not null)
            {
                Assert.Equal(0, link.Client.SetToken(token));
            }

            link.Run();
            QuicEndpoint s = link.Server!;
            QuicEndpoint c = link.Client;
            HashSet<int> phases = [QuicCc.ResumePhase(s)];
            Respond(s, 2 << 20);
            ulong start = link.Now;
            Flow(link, () => c.Delivered(ServerStream).Data.Length == 2 << 20, watch: () => phases.Add(QuicCc.ResumePhase(s)));
            Assert.Equal(2 << 20, c.Delivered(ServerStream).Data.Length);
            ulong time = link.Now - start;
            now = link.Now + 1_000_000;
            return (time, phases, c.Events.LastOrDefault(e => e.Kind == QuicApi.EventNewToken)?.Data);
        }

        (ulong _, HashSet<int> firstPhases, byte[]? newest) = Fetch(null);
        Assert.Equal([QuicCc.NotResuming], firstPhases);
        Assert.NotNull(newest);
        Assert.Equal(47, OpenToken(server, newest!)!.Length);
        (ulong resumed, HashSet<int> phases, byte[]? _) = Fetch(newest);
        Assert.Superset(new HashSet<int> { QuicCc.Reconnaissance, QuicCc.Unvalidated, QuicCc.NotResuming }, phases);
        Assert.DoesNotContain(QuicCc.SafeRetreat, phases);
        (ulong cold, HashSet<int> _, byte[]? _) = Fetch(null);
        Assert.True(resumed + 20_000 < cold, $"resumed {resumed} us, cold {cold} us");
    }

    /// <summary>
    /// The Lifetime's default (RFC 9959 4.3.1-3 quotes RFC 7661: the non-validated period "SHOULD NOT exceed five minutes";
    /// 4.3.1 lets a stable path's operator choose longer): config_init writes five minutes for 0, with the flag or without
    /// it, and keeps a value given; and refuses Careful Resume where it cannot run - a client's (the observation rides in a
    /// server's tokens), a server without a token key, a server without a claims register (3.2-6.2.1 could not hold).
    /// </summary>
    [Fact]
    [Requirement("RFC9959-4.3.1-3")]
    public void DefaultsTheLifetimeToFiveMinutes()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        using (QuicSide s = ResumeServer(world, claims))
        {
            Assert.Equal((0, DefaultLifetime), (s.Answer, s.Config->ResumeLifetime));
        }

        using (QuicSide s = ResumeServer(world, claims, lifetime: 3_600_000_000))
        {
            Assert.Equal((0, 3_600_000_000UL), (s.Answer, s.Config->ResumeLifetime));
        }

        using (QuicSide s = ResumeServer(world, claims, resume: false))
        {
            Assert.Equal((0, DefaultLifetime), (s.Answer, s.Config->ResumeLifetime));
        }

        using (QuicSide keyed = ResumeServer(world, claims))
        using (QuicSide c = QuicPaths.Side(world, false, flags: QuicApi.CfResume, more: x =>
        {
            x->ResumeClaims = claims.Filter;
            x->TokenKey = keyed.TokenKey;                           // (a key of its own: the role alone refuses it)
        }))
        {
            Assert.Equal(-1, c.Answer);
        }

        using (QuicSide s = QuicPaths.Side(world, true, flags: QuicApi.CfResume, tokenKey: false, more: x => x->ResumeClaims = claims.Filter))
        {
            Assert.Equal(-1, s.Answer);
        }

        using (QuicSide s = QuicPaths.Side(world, true, flags: QuicApi.CfResume))
        {
            Assert.Equal(-1, s.Answer);
        }
    }
}
