using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4c) What a raced member learns from its origin about its HTTP/3 (RFC 7838; altsvc.asm): another port, another
/// host, none any more. The origin says it in Alt-Svc fields over HTTP/1.1, HTTP/2 and HTTP/3, and in HTTP/2's ALTSVC frames; two
/// scripted QUIC servers stand at the two places, and what each was asked is what the tests judge.
/// </summary>
public sealed unsafe partial class UpstreamRaceTests
{
    // -------------------------------------------------------------------------------------------------- the pieces, Alt-Svc

    /// <summary>A TCP side whose answers carry more fields, each "h2#N TARGET" or "h1#N TARGET" and, after "|", its request's
    /// content.</summary>
    /// <param name="protocol">"h2" or "http/1.1".</param>
    /// <param name="fields">The fields of the answer to a target, asked at each request.</param>
    /// <param name="status">The answers' status, by target (null: 200).</param>
    /// <param name="open">Runs as an HTTP/2 connection opened, after its SETTINGS (null: nothing).</param>
    /// <param name="before">Runs before an HTTP/2 request is answered, given its stream (null: nothing).</param>
    /// <param name="hold">Runs before each connection's handshake - what makes TCP slow -, or null.</param>
    /// <param name="each">Each connection's protocol by its number, in place of <paramref name="protocol"/> (null: that one).</param>
    /// <param name="credential">Its key and certificate (null: the tests' own, for no name in particular).</param>
    /// <returns>The origin.</returns>
    private static RawH2Origin Saying(string protocol, Func<string, (string Name, string Value)[]> fields, Func<string, int>? status = null,
        Action<H2Peer>? open = null, Action<H2Peer, int>? before = null, Action<int>? hold = null, Func<int, string>? each = null,
        TlsInteropTests.Credential? credential = null) =>
        new((peer, index) =>
        {
            try
            {
                if ((each?.Invoke(index) ?? protocol) == "h2")
                {
                    peer.Handshake();
                    open?.Invoke(peer);
                    while (peer.ReadRequest() is { } request)
                    {
                        string target = request.Pseudo(":path");
                        before?.Invoke(peer, request.Stream);
                        peer.Respond(request.Stream, status?.Invoke(target) ?? 200,
                            Encoding.Latin1.GetBytes($"h2#{index} {target}|{Encoding.Latin1.GetString(request.Body)}"), fields(target));
                    }
                }
                else
                {
                    while (true)
                    {
                        string target = peer.ReadHttp11Head().Split(' ', 3)[1];
                        string body = $"h1#{index} {target}|";
                        string more = string.Concat(fields(target).Select(f => $"{f.Name}: {f.Value}\r\n"));
                        peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 {status?.Invoke(target) ?? 200} OK\r\n{more}Content-Length: {body.Length}\r\n\r\n{body}"));
                    }
                }
            }
            catch (IOException)
            {
                // the client closed
            }
        }, tls: index =>
        {
            hold?.Invoke(index);
            return UpstreamH2TlsTests.Engine(credential ?? TlsClientTests.Credential("p256"), each?.Invoke(index) ?? protocol);
        });

    /// <summary>A UDP side with a name: each answer "NAME TARGET|ALT-USED".</summary>
    /// <param name="name">Its name.</param>
    /// <param name="port">Its port (0: one the kernel chooses).</param>
    /// <param name="fields">More fields of the answer to a target, asked at each request (null: none).</param>
    /// <param name="ipv6">On ::1.</param>
    /// <param name="tls">Changes the server's TLS configuration (null: as it is).</param>
    /// <param name="credential">Its key and certificate (null: the tests' own, for no name in particular).</param>
    /// <returns>The origin.</returns>
    private static RawH3Origin At(string name, int port = 0, Func<string, (string Name, string Value)[]>? fields = null, bool ipv6 = false,
        ConfigSetter? tls = null, TlsInteropTests.Credential? credential = null) =>
        new((peer, request) => peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{name} {request.Path}|{request.Field("alt-used")}"), 200,
            fields?.Invoke(request.Path) ?? []), RawH3Origin.NoSettings, port: port, ipv6: ipv6, tls: tls, credential: credential);

    /// <summary>Alt-Svc's fields for a value: one a line of it; none for null.</summary>
    /// <param name="value">The value, or null.</param>
    /// <param name="age">An Age field's value, or null.</param>
    /// <returns>The fields.</returns>
    private static (string Name, string Value)[] Says(string? value, string? age = null) =>
        [.. age is null ? Array.Empty<(string, string)>() : [("age", age)],
            .. (value?.Split('\n') ?? []).Select(v => ("alt-svc", v))];

    /// <summary>Sends requests until one is answered by a side; every one before it was answered too, by another.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="name">How its answers begin.</param>
    /// <returns>Its first answer's body.</returns>
    private static string UntilFrom(H2Engine engine, nint upstream, string name)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            H2Call call = Get(engine, upstream, "/until");
            Assert.Equal(0, call.Error);
            if (call.BodyText.StartsWith(name + " ", StringComparison.Ordinal))
            {
                return call.BodyText;
            }

            Assert.True(clock.ElapsedMilliseconds < 10_000, $"no answer from {name} in 10 s; the last: {call.BodyText}");
            Pause.AtLeast(5);
        }
    }

    /// <summary>The names a server's clients asked for (TLS's server_name), kept by its SNI callback.</summary>
    private sealed class ServerNames : IDisposable
    {
        /// <summary>This object, for the callback's context.</summary>
        private GCHandle handle;

        /// <summary>Makes the record.</summary>
        public ServerNames() => handle = GCHandle.Alloc(this);

        /// <summary>The names so far, in order; "" for a client that sent none.</summary>
        public ConcurrentQueue<string> Seen { get; } = new();

        /// <summary>Sets a server's callback to this.</summary>
        /// <param name="config">The server's configuration.</param>
        public void Record(TlsServerConfig* config)
        {
            config->Sni = &OnName;
            config->SniContext = (void*)GCHandle.ToIntPtr(handle);
        }

        /// <summary>Frees the handle. Footgun: the server must be gone first.</summary>
        public void Dispose() => handle.Free();

        /// <summary>The callback: the name kept, the configuration left as it is.</summary>
        /// <param name="context">The record.</param>
        /// <param name="name">The name's octets.</param>
        /// <param name="length">Their count.</param>
        /// <param name="chosen">Where another configuration would go: untouched.</param>
        /// <returns>0: the handshake goes on.</returns>
        [UnmanagedCallersOnly]
        private static int OnName(void* context, byte* name, nuint length, TlsServerConfig** chosen)
        {
            ((ServerNames)GCHandle.FromIntPtr((nint)context).Target!).Seen.Enqueue(Encoding.Latin1.GetString(name, (int)length));
            return 0;
        }
    }

    /// <summary>What on_alternative told, in order, and what is done about it on the worker.</summary>
    private sealed class Alternatives : IDisposable
    {
        /// <summary>This object, for the callback's context.</summary>
        private GCHandle handle;

        /// <summary>Makes the record.</summary>
        public Alternatives() => handle = GCHandle.Alloc(this);

        /// <summary>Each one: the member, "host:port", its lifetime and whether it persists.</summary>
        public ConcurrentQueue<(uint Member, string Where, uint MaxAge, bool Persist)> Heard { get; } = new();

        /// <summary>Runs inside the callback: the upstream, the member and the alternative (null: nothing).</summary>
        public Action<nint, uint, AltSvc>? Then { get; set; }

        /// <summary>The options with this as their on_alternative.</summary>
        /// <param name="options">The options.</param>
        /// <returns>Them, changed.</returns>
        public UpstreamOptions Told(UpstreamOptions options) => options with { OnAlternative = &OnAlternative, AlternativeContext = GCHandle.ToIntPtr(handle) };

        /// <summary>Frees the handle. Footgun: the engine and the upstream must be gone first.</summary>
        public void Dispose() => handle.Free();

        /// <summary>The callback.</summary>
        /// <param name="context">The record.</param>
        /// <param name="upstream">The upstream.</param>
        /// <param name="member">The member's index.</param>
        /// <param name="alternative">The alternative, the library's for this call.</param>
        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static void OnAlternative(nint context, nint upstream, uint member, AltSvc* alternative)
        {
            var self = (Alternatives)GCHandle.FromIntPtr(context).Target!;
            string host = Encoding.Latin1.GetString(alternative->Host, alternative->HostLength);
            self.Heard.Enqueue((member, string.Create(CultureInfo.InvariantCulture, $"{host}:{alternative->Port}"), alternative->MaxAge,
                alternative->Persist == 1));
            self.Then?.Invoke(upstream, member, *alternative);
        }
    }

    /// <summary>An alternative as a caller gives it.</summary>
    /// <param name="host">Its host ("": the origin's own).</param>
    /// <param name="port">Its port.</param>
    /// <param name="maxAge">Its lifetime, seconds.</param>
    /// <param name="persist">Whether it outlives a change of network.</param>
    /// <param name="protocol">Its protocol.</param>
    /// <returns>The alternative.</returns>
    private static AltSvc Alternative(string host, int port, uint maxAge = 3600, bool persist = false, string protocol = "h3")
    {
        var made = new AltSvc
        {
            MaxAge = maxAge, Port = (ushort)port, Persist = (byte)(persist ? 1 : 0), ProtocolLength = (byte)protocol.Length, HostLength = (byte)host.Length,
        };
        Encoding.Latin1.GetBytes(protocol, new Span<byte>(made.Protocol, 256));
        Encoding.Latin1.GetBytes(host, new Span<byte>(made.Host, 256));
        return made;
    }

    /// <summary>httpasm_upstream_alternative for a member.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="alternative">The alternative.</param>
    /// <param name="address">Its address.</param>
    /// <param name="port">Its port.</param>
    /// <param name="member">The member.</param>
    /// <returns>Its answer.</returns>
    private static int Give(nint upstream, AltSvc alternative, IPAddress address, int port, uint member = 0)
    {
        HttpAsmAddress at = HttpAsmAddress.From(address, port);
        return Native.UpstreamAlternative(upstream, member, &alternative, &at);
    }

    // ------------------------------------------------------------------------------------------------- another port, as said

    /// <summary>
    /// An origin whose HTTP/3 is on another port than TCP's says so in its answers: HTTP/3, refused at TCP's port and resting for ten
    /// minutes, is dialled there at once in the background, and takes the requests from then on. They are the caller's still - the
    /// path, the authority and the name TLS asks for the origin's -, and each says which service it went to: Alt-Used.
    /// </summary>
    /// <param name="protocol">What TCP speaks.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    [Requirement("RFC7838-2-p10", "RFC7838-2.3-p1", "RFC7838-2.4-p1", "RFC7838-2.4-p2", "RFC7838-5-p4", "RFC9114-3.1.1-4")]
    public void FollowsHttp3ToThePortItsOriginNames(string protocol)
    {
        Platform.RequireLinuxX64();
        using var names = new ServerNames();
        using RawH3Origin alt = At("alt", tls: names.Record);
        using RawH2Origin tcp = Saying(protocol, _ => Says($"h3=\":{alt.Port}\"; ma=3600"));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal((0, protocol == "h2" ? "h2#1 /1|" : "h1#1 /1|"), Outcome(engine, upstream, "/1"));
            Assert.Equal($"alt /until|localhost:{alt.Port}", UntilFrom(engine, upstream, "alt"));
            H3ScriptRequest seen = alt.Peers()[0].Requests[0];
            Assert.Equal(("GET", "https", "post.test", "/until"),
                (seen.Field(":method"), seen.Field(":scheme"), seen.Field(":authority"), seen.Path));
            Assert.Equal(["localhost"], names.Seen);
            for (int i = 0; i < 5; i++)
            {
                Assert.Equal((0, $"alt /{i}|localhost:{alt.Port}"), Outcome(engine, upstream, $"/{i}"));
            }

            Assert.Single(alt.Peers());
        }, udp: alt);
    }

    /// <summary>
    /// Which alternative of a value is taken, and until when: the first "h3" that a client without a resolver can use - the
    /// origin's own host, named or not, whatever its letters' case - and that is fresh still, its ma less the answer's Age. A
    /// malformed member ends its own field alone; "clear" anywhere takes everything back. {0} is where HTTP/3 is, {1} a port that must
    /// never be tried; a line is a field of its own.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="age">The answer's Age, or null.</param>
    /// <param name="used">Whether HTTP/3 goes there.</param>
    [Theory]
    [InlineData("h3=\":{0}\"", null, true)]
    [InlineData("h2=\":{1}\", h3-29=\":{1}\", hq=\":{1}\", h3=\":{0}\"", null, true)]
    [InlineData("h3=\":{0}\", h3=\":{1}\"", null, true)]
    [InlineData("h3=\"LocalHost:{0}\"; ma=60", null, true)]
    [InlineData("h3=\"localhosu:{1}\", h3=\"local:{1}\", h3=\"other.example:{1}\", h3=\":{0}\"", null, true)]
    [InlineData("h3=\":{1}\"; ma=0, h3=\":{0}\"; ma=60", null, true)]
    [InlineData("h3=\":{0}\"; ma=60", "57", true)]
    [InlineData("h3=\":{0}\"; ma=60", "60", false)]
    [InlineData("h3=\":{0}\"; ma=60", "soon", true)]
    [InlineData("h3=\":{0}\"; ma=60", "", true)]
    [InlineData("h3=\":{0}\"; ma=60", "4294967296", false)]
    [InlineData("h3=\":{0}\"; ma=60", "99999999999999999999", false)]
    [InlineData("h3=\":{0}\"; ma=0", null, false)]
    [InlineData("h3=\":{0}\"; ma=soon", null, false)]
    [InlineData("h3=:{0}", null, false)]
    [InlineData("h3=\":{0}\", =", null, true)]
    [InlineData("=\nh3=\":{0}\"", null, true)]
    [InlineData("h2=\":{1}\"\nh3=\":{0}\"", null, true)]
    [InlineData("h3=\":{0}\", clear", null, false)]
    [InlineData("h3=\":{0}\"\nclear", null, false)]
    [Requirement("RFC7838-3-p25#1", "RFC7838-3-p25#2")]
    public void TakesTheFirstAlternativeItCanUse(string value, string? age, bool used)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        using var wrong = new UdpProbe();
        using RawH2Origin tcp = Saying("h2", _ => Says(string.Format(CultureInfo.InvariantCulture, value, alt.Port, wrong.Port), age));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Get(engine, upstream).Error);
            if (used)
            {
                UntilFrom(engine, upstream, "alt");
            }
            else
            {
                for (int i = 0; i < 3; i++)
                {
                    Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                    Pause.AtLeast(30);
                }

                Assert.Empty(alt.Peers());
            }

            Assert.Equal(0, wrong.Clients);
        }, udp: alt);
    }

    /// <summary>... and once one is taken, another host named after it is no one's to resolve.</summary>
    [Fact]
    public void AsksNoOneForAHostNamedLater()
    {
        Platform.RequireLinuxX64();
        using var told = new Alternatives();
        using RawH3Origin alt = At("alt");
        using RawH2Origin tcp = Saying("h2", _ => Says($"h3=\":{alt.Port}\", h3=\"other.example:443\""));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Get(engine, upstream).Error);
            Assert.Equal($"alt /until|localhost:{alt.Port}", UntilFrom(engine, upstream, "alt"));
            Assert.Empty(told.Heard);
        }, told.Told, udp: alt);
    }

    /// <summary>
    /// An alternative is HTTP/3's place for as long as the origin says: its time over ("ma=1"), named no more, the member's own port
    /// named instead, or another host no address of which is known yet, or taken back by the caller (httpasm_upstream_alternative
    /// with NULLs), HTTP/3 is at the member's own address again. A connection to it goes on until the new one opened when the origin says
    /// so - and for good, its time over: freshness is for new connections.
    /// </summary>
    /// <param name="how">How it ends.</param>
    [Theory]
    [InlineData("time")]
    [InlineData("named no more")]
    [InlineData("itself")]
    [InlineData("another host")]
    [InlineData("the caller")]
    [Requirement("RFC7838-9.4-p3")]
    public void ComesBackToTheMembersAddress(string how)
    {
        Platform.RequireLinuxX64();
        string? says = null, ends = null;
        using var told = new Alternatives();
        using RawH3Origin alt = At("alt", fields: _ => Says(Volatile.Read(ref ends)));
        (TcpProbe tcp, RawH3Origin own) = OnePort(() => new TcpProbe(), p => p.Port, port => At("own", port, _ => Says(Volatile.Read(ref says))));
        ends = how switch
        {
            "named no more" => "h2=\":443\"",
            "itself" => $"h3=\":{tcp.Port}\"",
            "another host" => "h3=\"b.example:443\"",
            _ => null,
        };
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal((0, "own /1|"), Outcome(engine, upstream, "/1"));
                Volatile.Write(ref says, $"h3=\":{alt.Port}\"; ma={(how == "time" ? 1 : 3600)}");
                UntilFrom(engine, upstream, "alt");
                Volatile.Write(ref says, null);
                switch (how)
                {
                    case "time":
                        Pause.AtLeast(1_100);
                        Assert.StartsWith("alt ", Outcome(engine, upstream, "/still").Body, StringComparison.Ordinal);
                        EndHttp3(alt, 1);
                        Assert.Equal((0, "own /2|"), Outcome(engine, upstream, "/2"));
                        break;
                    case "the caller":
                        Assert.Equal(0, Native.UpstreamAlternative(upstream, 0, null, null));
                        goto default;
                    default:
                        Assert.Equal("own /until|", UntilFrom(engine, upstream, "own"));
                        Assert.Equal((ulong)H3Codes.NoError, alt.CloseCode());
                        break;
                }

                Assert.Equal(2, own.Peers().Count);
                Assert.Single(alt.Peers());
                Assert.Equal(how == "another host" ? 1 : 0, told.Heard.Count);
            }, told.Told, udp: own);
        }
    }

    /// <summary>
    /// A connection dialled for one HTTP/1.1 request, as to an origin that chose it before, whose server chooses h2 this time: adopted
    /// as HTTP/2, it is the race's like any other, and its answers' Alt-Svc is heard.
    /// </summary>
    [Fact]
    public void HearsAConnectionItAdopted()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        using RawH2Origin tcp = Saying("", target => target == "/1" ? [("Connection", "close")] : Says($"h3=\":{alt.Port}\""),
            each: index => index == 1 ? "http/1.1" : "h2");
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal((0, "h1#1 /1|"), Outcome(engine, upstream, "/1"));
            Pause.AtLeast(20);                                                      // (HTTP/3 refused: it rests)
            Assert.Equal((0, "h2#2 /2|"), Outcome(engine, upstream, "/2"));
            UntilFrom(engine, upstream, "alt");
        }, udp: alt);
    }

    /// <summary>
    /// A value that cannot be read changes nothing: the alternative known before it stays. (TCP joins a known place's dial that takes longer than the last one did, so on a busy machine it may
    /// have the answer first: in one of five tries at least the alternative has it, and forgotten it could in none.)
    /// </summary>
    [Fact]
    public void KeepsAnAlternativeThroughAValueItCannotRead()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using RawH3Origin alt = At("alt", fields: _ => Says("="));
            using RawH2Origin tcp = Saying("h2", _ => Says($"h3=\":{alt.Port}\""));
            (int, string) after = default;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(0, Get(engine, upstream).Error);
                UntilFrom(engine, upstream, "alt");
                Assert.Equal((0, $"alt /1|localhost:{alt.Port}"), Outcome(engine, upstream, "/1"));
                EndHttp3(alt, 1);
                after = Outcome(engine, upstream, "/2");
            }, udp: alt);
            if (after == (0, $"alt /2|localhost:{alt.Port}"))
            {
                return;
            }

            Assert.True(attempt < 5, $"{after}");
        }
    }

    /// <summary>
    /// A connection reads a value it has just heard once a second; another value is read at once, whichever of an answer's fields
    /// changed. (In one of five tries at least: this one is judged by the clock.)
    /// </summary>
    [Fact]
    public void ReadsAChangedValueAtOnce()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using RawH3Origin alt = At("alt");
            string first = "h2=\":444\"";
            using RawH2Origin tcp = Saying("h2", _ => Says($"{Volatile.Read(ref first)}\nh2=\":443\""));
            long took = 0;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(0, Get(engine, upstream).Error);
                Volatile.Write(ref first, $"h3=\":{alt.Port}\"");
                var clock = Stopwatch.StartNew();
                UntilFrom(engine, upstream, "alt");
                took = clock.ElapsedMilliseconds;
            }, udp: alt);
            if (took < 700)
            {
                return;
            }

            Assert.True(attempt < 5, $"heard after {took} ms");
        }
    }

    /// <summary>
    /// What was learned of a dial is of the place it went to, and of the network it crossed: at a new place, back where it was once its
    /// origin names that place no more, and after a change of network, HTTP/3 is raced again from the first, where a known origin's dial
    /// goes alone. (TCP joins that one where it takes longer than the last one did, as on a busy machine it may: in one of five tries at least it
    /// goes alone.)
    /// </summary>
    /// <param name="change">What changed.</param>
    /// <param name="dials">TCP's connections after the second dial.</param>
    [Theory]
    [InlineData("nothing", 1)]
    [InlineData("the place", 2)]
    [InlineData("the place forgotten", 2)]
    [InlineData("the network", 2)]
    public void RacesAnewWhatItDoesNotKnow(string change, int dials)
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            int dialled = 0;
            using RawH3Origin alt = At("alt", fields: change == "the place forgotten" ? _ => Says("h3=\"other.example:443\"") : null);  // (no one resolves it)
            (TcpProbe tcp, RawH3Origin own) = OnePort(() => new TcpProbe(), p => p.Port, port => At("own", port));
            using (tcp)
            using (own)
            {
                Race(tcp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    RawH3Origin at = change == "the place forgotten" ? alt : own;
                    if (at == alt)
                    {
                        Assert.Equal(0, Give(upstream, Alternative("", alt.Port), IPAddress.Loopback, alt.Port));
                    }

                    at.Asleep = true;
                    H2Call first = engine.Send(upstream, "GET", "/1");
                    Pause.AtLeast(100);                             // (remembered: TCP would join a known origin's dial after 150 ms)
                    at.Asleep = false;
                    first.Wait();
                    Assert.Equal((0, at == alt ? "alt /1|" : "own /1|"), (first.Error, first.BodyText));
                    EndHttp3(at, 1);
                    if (change == "the place")
                    {
                        Assert.Equal(0, Give(upstream, Alternative("", alt.Port), IPAddress.Loopback, alt.Port));
                    }
                    else if (change == "the network")
                    {
                        Native.UpstreamNetworkChanged(upstream);
                    }

                    Assert.Equal((0, change == "the place" ? "alt /2|" : "own /2|"), Outcome(engine, upstream, "/2"));
                    Pause.AtLeast(20);
                    dialled = tcp.Connections().Count;
                }, udp: own);
            }

            if (dialled == dials)
            {
                return;
            }

            Assert.True(attempt < 5, $"{dialled} connections of TCP's");
        }
    }

    /// <summary>
    /// How long a handshake took goes with the place, and with a rest: HTTP/3 named again after a "clear", or at the member's own address after
    /// a 421 from another, is raced from the first, TCP dialled at once beside it. TCP speaks HTTP/1.1 here and closes after each
    /// answer, so that nothing of its side is left to serve; and the handshake remembered wrongly would be one of a tenth of a second,
    /// far longer than the next.
    /// </summary>
    /// <param name="how">What began the rest.</param>
    [Theory]
    [InlineData("clear")]
    [InlineData("421")]
    public void RacesAnewAfterARestItsOriginEnded(string how)
    {
        Platform.RequireLinuxX64();
        using var answered = new ManualResetEventSlim();
        int port = 0;
        using var alt = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "no"u8.ToArray(), 421), RawH3Origin.NoSettings);
        // TCP's first connection is the first race's side, which must lose; its first answer names the member's own port.
        (RawH2Origin tcp, RawH3Origin own) = OnePort(
            () => Saying("http/1.1", _ => [("Connection", "close"), .. Says($"h3=\":{Volatile.Read(ref port)}\"")], hold: index =>
            {
                if (index == 1)
                {
                    answered.Wait(10_000);
                }
            }), t => t.Port, p => At("own", p, target => Says(target == "/1" ? "clear" : null)));
        using (tcp)
        using (own)
        {
            Volatile.Write(ref port, tcp.Port);
            RawH3Origin first = how == "clear" ? own : alt;
            first.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                if (how == "421")
                {
                    Assert.Equal(0, Give(upstream, Alternative("", alt.Port), IPAddress.Loopback, alt.Port));
                }

                H2Call call = engine.Send(upstream, "GET", "/1");
                Pause.AtLeast(100);
                first.Asleep = false;
                call.Wait();
                answered.Set();
                Assert.Equal((0, how == "clear" ? "own /1|" : "h1#2 /1|"), (call.Error, call.BodyText));
                if (how == "clear")
                {
                    Assert.Equal((0, "h1#2 /2|"), Outcome(engine, upstream, "/2"));
                }

                Assert.Equal(2, tcp.Connections);
                Assert.Equal(0, Get(engine, upstream, "/3").Error);         // (either may answer: they race)
                Until(() => tcp.Connections == 3, "TCP's side, dialled at once");
            }, udp: own);
        }
    }

    /// <summary>
    /// What comes of a dial to a place HTTP/3 has left says nothing of the one it is at: that it opened at last ends no rest of the new
    /// place's, that it failed begins none. One worker still dials the member's own address here while the other goes where the origin, or
    /// the caller, said.
    /// </summary>
    /// <param name="opens">The old place opens, the new one having failed; else it fails, the new one serving.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void HearsNothingOfTheNewPlaceFromTheOld(bool opens)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = opens ? new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, protocols: ["hq-interop"]) : At("alt");
        (RawH2Origin tcp, RawH3Origin own) = OnePort(() => Saying("h2", _ => opens ? Says($"h3=\":{alt.Port}\"") : []), t => t.Port, port => At("own", port));
        using (tcp)
        using (own)
        {
            own.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine(workers: 2);
                Assert.Equal((0, "h2#1 /1|"), Outcome(engine, upstream, "/1"));     // the one worker, its HTTP/3 still dialling
                if (!opens)
                {
                    Assert.Equal(0, Give(upstream, Alternative("", alt.Port), IPAddress.Loopback, alt.Port));
                }

                Assert.Equal(0, Get(engine, upstream, "/2").Error);                 // the other
                if (opens)
                {
                    Until(() => alt.Peers().Count == 1, "the new place's dial");
                    Pause.AtLeast(50);
                    own.Asleep = false;
                    UntilFrom(engine, upstream, "own");
                    for (int i = 0; i < 10; i++)
                    {
                        Assert.Equal(0, Get(engine, upstream).Error);
                        Pause.AtLeast(5);
                    }

                    Assert.Single(alt.Peers());
                }
                else
                {
                    FromBoth(engine, upstream, "alt");                              // its dial's window over, the one worker goes there too
                    Assert.Empty(own.Peers());
                }
            }, o => o with { ConnectTimeoutMs = opens ? 9_000u : 500 }, udp: alt);
        }
    }

    /// <summary>
    /// The end of a rest is told to every worker's connections: one that went on through it at the place that failed - another worker's
    /// request had a 421 there - goes to the new one once that is named again.
    /// </summary>
    [Fact]
    public void TellsEveryWorkerThatARestIsOver()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        (RawH2Origin tcp, RawH3Origin own) = OnePort(() => Saying("h2", _ => []), t => t.Port, port => new RawH3Origin(
            (peer, request) => peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"own {request.Path}"), request.Path == "/wrong" ? 421 : 200),
            RawH3Origin.NoSettings, port: port));
        using (tcp)
        using (own)
        {
            alt.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine(workers: 2);
                FromBoth(engine, upstream, "own");
                AltSvc alternative = Alternative("", alt.Port);
                Assert.Equal(0, Give(upstream, alternative, IPAddress.Loopback, alt.Port));
                Assert.StartsWith("h2#", Outcome(engine, upstream, "/wrong").Body, StringComparison.Ordinal);
                Assert.Equal((0, "own /on"), Outcome(engine, upstream, "/on"));     // the other worker's, which looked during the rest
                Assert.Equal(0, Give(upstream, alternative, IPAddress.Loopback, alt.Port));
                alt.Asleep = false;
                FromBoth(engine, upstream, "alt");
            }, udp: alt);
            own.AssertNoFailure();
        }
    }

    /// <summary>Sends requests, one to each of two workers in turn, until two in a row are answered by a side: both workers' are.</summary>
    /// <param name="engine">The engine, of two workers.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="name">How its answers begin.</param>
    private static void FromBoth(H2Engine engine, nint upstream, string name)
    {
        var clock = Stopwatch.StartNew();
        for (int inARow = 0; inARow < 2;)
        {
            H2Call call = Get(engine, upstream, "/both");
            Assert.Equal(0, call.Error);
            inARow = call.BodyText.StartsWith(name + " ", StringComparison.Ordinal) ? inARow + 1 : 0;
            Assert.True(clock.ElapsedMilliseconds < 10_000, $"not from {name} by both workers in 10 s; the last: {call.BodyText}");
            Pause.AtLeast(5);
        }
    }

    /// <summary>
    /// An open HTTP/3 connection serves on while the origin's new place is dialled - here for as long as that server sleeps -, then
    /// the requests go there; the old connection closes once its last stream ended.
    /// </summary>
    [Fact]
    [Requirement("RFC7838-2.4-p2")]
    public void ServesOnUntilTheNewPlaceAnswers()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        alt.Asleep = true;
        var held = new List<(H3Peer Peer, ulong Stream)>();
        (TcpProbe tcp, RawH3Origin own) = OnePort(() => new TcpProbe(), p => p.Port, port => new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/held")
            {
                held.Add((peer, request.Stream));
            }
            else
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes("own " + request.Path), 200, Says($"h3=\":{alt.Port}\""));
            }
        }, RawH3Origin.NoSettings, port: port));
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call last = engine.Send(upstream, "GET", "/held");
                for (int i = 0; i < 10; i++)
                {
                    Assert.Equal((0, $"own /{i}"), Outcome(engine, upstream, $"/{i}"));
                    Pause.AtLeast(5);
                }

                alt.Asleep = false;
                UntilFrom(engine, upstream, "alt");
                Assert.Equal((0, $"alt /after|localhost:{alt.Port}"), Outcome(engine, upstream, "/after"));
                own.Do(peer => Assert.DoesNotContain(peer.Connection.Events, e => e.Kind == QuicApi.EventClosed));
                own.Do(_ => held[0].Peer.Answer(held[0].Stream, "last"u8.ToArray()));
                last.Wait();
                Assert.Equal((0, "last"), (last.Error, last.BodyText));
                Assert.Equal((ulong)H3Codes.NoError, own.CloseCode());
                Assert.Equal((1, 1), (own.Peers().Count, alt.Peers().Count));
            }, udp: own);
            alt.AssertNoFailure();
        }
    }

    /// <summary>
    /// ... and where that place has no HTTP/3 it goes on serving: the dial is made once, not again for every request, though this
    /// connection works - it leads elsewhere.
    /// </summary>
    [Fact]
    [Requirement("RFC7838-2.4-p7#1")]
    public void ServesOnWhereTheNewPlaceFails()
    {
        Platform.RequireLinuxX64();
        using var alt = new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, protocols: ["hq-interop"]);
        (TcpProbe tcp, RawH3Origin own) = OnePort(() => new TcpProbe(), p => p.Port, port => At("own", port, _ => Says($"h3=\":{alt.Port}\"")));
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                for (int i = 0; i < 20; i++)
                {
                    Assert.Equal((0, $"own /{i}|"), Outcome(engine, upstream, $"/{i}"));
                    Pause.AtLeast(10);
                }

                Assert.Equal((1, 1), (own.Peers().Count, alt.Peers().Count));
            }, udp: own);
        }
    }

    /// <summary>
    /// (C4d) One connection more, for what finds the only stream of the first taken, goes where that one is and works, by the same name. Its
    /// origin names another place by now: one without HTTP/3, or one still shaking hands - whose dial goes on, and is made once.
    /// </summary>
    /// <param name="fails">The other place has no HTTP/3; else it says nothing.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DialsOneMoreWhereTheFullOneIs(bool fails)
    {
        Platform.RequireLinuxX64();
        var held = new List<(H3Peer Peer, ulong Stream)>();
        string? says = null;
        using RawH3Origin own = new((peer, request) =>
        {
            if (request.Path.StartsWith("/held", StringComparison.Ordinal))
            {
                held.Add((peer, request.Stream));
                return;
            }

            peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}|{request.Field("alt-used")}"), 200, Says(Volatile.Read(ref says)));
        }, RawH3Origin.NoSettings, p => p with { InitialMaxStreamsBidi = 1 });
        using var silent = new UdpProbe();
        using var alt = new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, protocols: ["hq-interop"]);
        using RawH2Origin tcp = Tcp("h2");
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Give(upstream, Alternative("first.example", own.Port), IPAddress.Loopback, own.Port));
            string used = $"first.example:{own.Port}";
            Until(() => Get(engine, upstream, "/a").Version == 30, "HTTP/3 where its caller said");
            Volatile.Write(ref says, $"h3=\":{(fails ? alt.Port : silent.Port)}\"");
            Pause.AtLeast(50);                                                  // (each time: its one stream allowed again)
            Assert.Equal($"1 /b|{used}", Get(engine, upstream, "/b").BodyText);
            Pause.AtLeast(50);
            Assert.Equal($"1 /c|{used}", Get(engine, upstream, "/c").BodyText);        // (it looks: the dial elsewhere begins)
            Until(() => fails ? alt.Peers().Count == 1 : silent.Clients == 1, "the dial to the other place");
            Pause.AtLeast(100);                                                 // (and its failure)
            H2Call first = engine.Send(upstream, "GET", "/held");
            Until(() => own.Peers()[0].Requests[^1].Path == "/held", "the only stream taken");
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal($"2 /{i}|{used}", Get(engine, upstream, $"/{i}").BodyText);
            }

            Assert.Equal((2, 1), (own.Peers().Count, fails ? alt.Peers().Count : silent.Clients));
            own.Do(_ => held[0].Peer.Answer(held[0].Stream, "last"u8.ToArray()));
            first.Wait();
            Assert.Equal((0, "last"), (first.Error, first.BodyText));
        }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections, MaxConnections = 2, ConnectTimeoutMs = 9_000 }, udp: own);
    }

    /// <summary>
    /// "clear": the origin wants its clients off every alternative. An open HTTP/3 connection takes no new request and closes, TCP
    /// carries them, and HTTP/3 is not tried again, however often the origin repeats itself - until it names an "h3", its own address
    /// among them.
    /// </summary>
    /// <param name="protocol">What TCP speaks.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    public void LeavesHttp3WhenItsOriginSaysClear(string protocol)
    {
        Platform.RequireLinuxX64();
        string says = "clear";
        using var answered = new ManualResetEventSlim();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Saying(protocol, _ => Says(Volatile.Read(ref says)), hold: _ => answered.Wait(10_000)), t => t.Port,
            port => At("own", port, _ => Says(Volatile.Read(ref says))));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal((0, "own /1|"), Outcome(engine, upstream, "/1"));
                answered.Set();
                for (int i = 0; i < 4; i++)
                {
                    Assert.StartsWith(protocol == "h2" ? "h2#" : "h1#", Outcome(engine, upstream, $"/{i}").Body, StringComparison.Ordinal);
                    Pause.AtLeast(400);                             // (over a second: the value is read again)
                }

                Assert.Equal((ulong)H3Codes.NoError, udp.CloseCode());
                Assert.Single(udp.Peers());
                Volatile.Write(ref says, $"h3=\":{udp.Port}\"");
                Assert.Equal("own /until|", UntilFrom(engine, upstream, "own"));
                Assert.Equal(2, udp.Peers().Count);
                if (protocol == "http/1.1")
                {
                    // TCP's idle connection is still there when "clear" comes again: it serves at once.
                    int connections = tcp.Connections;
                    Volatile.Write(ref says, "clear");
                    Assert.Equal((0, "own /2|"), Outcome(engine, upstream, "/2"));
                    Assert.StartsWith("h1#", Outcome(engine, upstream, "/3").Body, StringComparison.Ordinal);
                    Assert.Equal(connections, tcp.Connections);
                }
            }, udp: udp);
        }
    }

    /// <summary>An open HTTP/3 connection leaves at a "clear" under a rest too - one that began when the place its origin had named failed -,
    /// which it went on through until then.</summary>
    [Fact]
    public void LeavesHttp3AtAClearDuringARest()
    {
        Platform.RequireLinuxX64();
        using var alt = new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, protocols: ["hq-interop"]);
        string says = $"h3=\":{alt.Port}\"";
        (RawH2Origin tcp, RawH3Origin own) = OnePort(() => Saying("h2", _ => []), t => t.Port, port => At("own", port, _ => Says(Volatile.Read(ref says))));
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                UntilFrom(engine, upstream, "own");
                Until(() => Outcome(engine, upstream, "/dial").Error == 0 && alt.Peers().Count == 1, "the dial to the named place");
                Pause.AtLeast(50);
                Assert.Equal((0, "own /on|"), Outcome(engine, upstream, "/on"));
                Volatile.Write(ref says, "clear");
                Until(() => Outcome(engine, upstream, "/off").Body.StartsWith("h2#", StringComparison.Ordinal), "an answer over TCP");
                Assert.Equal((ulong)H3Codes.NoError, own.CloseCode());
                Assert.Equal((1, 1), (own.Peers().Count, alt.Peers().Count));
            }, udp: own);
        }
    }

    /// <summary>A "clear" stands though a handshake begun before it ends well after it: that connection carries no request, and TCP
    /// serves.</summary>
    [Fact]
    public void KeepsAClearThoughHttp3Opens()
    {
        Platform.RequireLinuxX64();
        using var opened = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin own) = OnePort(() => Saying("h2", _ => Says("clear")), t => t.Port, port => Udp(port, connected: _ => opened.Release()));
        using (tcp)
        using (own)
        {
            own.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                own.Asleep = false;
                Opened(opened, "HTTP/3");
                for (int i = 0; i < 5; i++)
                {
                    Assert.Equal(20, Get(engine, upstream).Version);
                    Pause.AtLeast(5);
                }

                Assert.Equal((ulong)H3Codes.NoError, own.CloseCode());
                Assert.Empty(own.Peers()[0].Requests);
                Assert.Single(own.Peers());
            }, udp: own);
        }
    }

    /// <summary>
    /// "clear" takes the alternative with it, and what failed before it: its rest over (300 ms here), HTTP/3 is tried at the member's own
    /// address, the origin saying nothing more; and where that had failed, naming it ends the rest a "clear" began, though it would not
    /// end the failure's.
    /// </summary>
    /// <param name="named">The own address is named after the "clear"; else its rest runs out, the alternative known before it.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ForgetsWhatWasBeforeAClear(bool named)
    {
        Platform.RequireLinuxX64();
        using var wrong = new UdpProbe();
        string? says = named ? "h2=\":443\"" : $"h3=\":{wrong.Port}\"";
        using RawH2Origin tcp = Saying("h2", _ => Says(Volatile.Read(ref says)));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Get(engine, upstream).Error);           // (nothing listens at its own UDP port: refused)
            Pause.AtLeast(20);
            Volatile.Write(ref says, "clear");
            Assert.Equal(0, Get(engine, upstream).Error);
            int dialled = named ? 0 : 1;                            // (as that request was sent: the alternative was still known)
            Until(() => wrong.Clients == dialled, "the dial to the place named");
            Volatile.Write(ref says, named ? $"h3=\":{tcp.Port}\"" : null);
            using RawH3Origin own = At("own", tcp.Port);
            Pause.AtLeast(named ? 20 : 350);
            Assert.StartsWith("own /until|", UntilFrom(engine, upstream, "own"), StringComparison.Ordinal);
            Assert.Equal(dialled, wrong.Clients);
            EndHttp3(own, 1);
            // It works: no rest. (TCP may answer first where a machine is busy, but then HTTP/3 was dialled beside it, as it is not during a rest.)
            string again = Outcome(engine, upstream, "/again").Body;
            if (!again.StartsWith("own /again|", StringComparison.Ordinal))
            {
                Assert.StartsWith("h2#", again, StringComparison.Ordinal);
                Until(() => own.Peers().Count == 2, "HTTP/3's dial beside TCP's");
            }
        }, o => o with { QuicRestMs = named ? 0u : 300u });
    }

    /// <summary>
    /// HTTP/3's rest ends when the origin names another place, not when it repeats the one that failed - as it does on every answer, also
    /// to a client whose network drops UDP. The value changes each time here, so that every answer is read.
    /// </summary>
    [Fact]
    public void RestsOnWhileItsOriginRepeatsItself()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        int port = 0, age = 0;
        (RawH2Origin tcp, UdpProbe udp) = OnePort(
            () => Saying("h2", _ => Says($"h3=\":{Volatile.Read(ref port)}\"; ma={3600 + Interlocked.Increment(ref age)}")), t => t.Port, p => new UdpProbe(p));
        using (tcp)
        using (udp)
        {
            Volatile.Write(ref port, tcp.Port);
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(0, Get(engine, upstream).Error);
                Pause.AtLeast(900);                                 // HTTP/3's window over
                for (int i = 0; i < 20; i++)
                {
                    Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                    Pause.AtLeast(5);
                }

                Assert.Equal(1, udp.Clients);
                Volatile.Write(ref port, alt.Port);
                UntilFrom(engine, upstream, "alt");
                Assert.Equal(1, udp.Clients);
            }, o => o with { ConnectTimeoutMs = 700 }, udp: alt);
        }
    }

    /// <summary>The same of a caller that gives an address twice, an IPv6 one: the second time says nothing new of what failed.</summary>
    [Fact]
    public void RestsOnWhileItsCallerRepeatsItself()
    {
        Platform.RequireLinuxX64();
        using var silent = new UdpProbe(ipv6: true);
        using RawH2Origin tcp = Tcp("h2");
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            AltSvc alternative = Alternative("alt.example", silent.Port);
            Assert.Equal(0, Give(upstream, alternative, IPAddress.IPv6Loopback, silent.Port));
            Assert.Equal(0, Get(engine, upstream).Error);
            Pause.AtLeast(900);                                     // HTTP/3's window over
            for (int i = 0; i < 5; i++)
            {
                Assert.Equal(0, Give(upstream, alternative, IPAddress.IPv6Loopback, silent.Port));
                H2Call call = Get(engine, upstream);
                Assert.Equal((0, 20), (call.Error, call.Version));
                Pause.AtLeast(10);
            }

            Assert.Equal(1, silent.Clients);
        }, o => o with { ConnectTimeoutMs = 700 });
    }

    /// <summary>
    /// An address is what its family says of it: what IPv4 leaves unused of the struct may hold anything, in the member as in what a
    /// caller gives, and the member's own address is no alternative - no Alt-Used.
    /// </summary>
    [Fact]
    public void KnowsAnAddressWhateverLiesBehindIt()
    {
        Platform.RequireLinuxX64();
        (TcpProbe tcp, RawH3Origin own) = OnePort(() => new TcpProbe(), p => p.Port, port => At("own", port));
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                AltSvc alternative = Alternative("alt.example", own.Port);
                foreach (byte filler in new byte[] { 0, 0x5a })
                {
                    HttpAsmAddress at = Filled(own.Port, filler);
                    Assert.Equal(0, Native.UpstreamAlternative(upstream, 0, &alternative, &at));
                    Assert.Equal((0, "own /1|"), Outcome(engine, upstream, "/1"));
                    Assert.DoesNotContain(own.Peers()[^1].Requests[0].Fields, f => f.Name == "alt-used");
                    EndHttp3(own, own.Peers().Count);
                }
            }, o =>
            {
                o.Members->Address = Filled(own.Port, 0xa5);
                return o;
            }, udp: own);
        }

        static HttpAsmAddress Filled(int port, byte filler)
        {
            var made = new HttpAsmAddress { Family = 2, Port = (ushort)port, ScopeId = filler * 0x01010101u };
            new Span<byte>(made.Address, 16).Fill(filler);
            IPAddress.Loopback.TryWriteBytes(new Span<byte>(made.Address, 4), out _);
            return made;
        }
    }

    /// <summary>... and what IPv6 says of one is all sixteen octets: here 127.0.0.1's (RFC 4291 2.5.5.2), whose first ten are zeros.</summary>
    [Fact]
    public void KnowsAnIpv6AddressWhole()
    {
        Platform.RequireLinuxX64();
        (TcpProbe tcp, RawH3Origin own) = OnePort(() => new TcpProbe(), p => p.Port, port => At("own", port));
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal((0, "own /1|"), Outcome(engine, upstream, "/1"));
            }, o =>
            {
                o.Members->Address = HttpAsmAddress.From(IPAddress.Loopback.MapToIPv6(), tcp.Port);
                return o;
            }, udp: own);
        }
    }

    /// <summary>
    /// An origin without a name - TLS was told none -: a port of its own host is used all the same, without Alt-Used; a host named is
    /// another's, though the caller called it by that name; and an ALTSVC frame that names an origin, or none after "https://", names
    /// none we know.
    /// </summary>
    /// <param name="options">Whether TLS's options are there, without a name in them.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ServesAnOriginWithoutAName(bool options)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        using var wrong = new UdpProbe();
        int port = 0;
        string? says = null;
        using RawH2Origin tcp = Saying("h2", _ => Says(Volatile.Read(ref says)), open: peer =>
        {
            byte[] name = Encoding.Latin1.GetBytes($"https://localhost:{Volatile.Read(ref port)}");
            peer.SendFrame(0x0a, 0, 0, [0, (byte)name.Length, .. name, .. Encoding.Latin1.GetBytes($"h3=\":{wrong.Port}\"")]);
            name = Encoding.Latin1.GetBytes("https://");
            peer.SendFrame(0x0a, 0, 0, [0, (byte)name.Length, .. name, .. Encoding.Latin1.GetBytes($"h3=\":{wrong.Port}\"")]);
        });
        Volatile.Write(ref port, tcp.Port);
        var nameless = (TlsClientOptions*)NativeMemory.AllocZeroed((nuint)sizeof(TlsClientOptions));
        try
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                for (int i = 0; i < 3; i++)                         // the frames alone, first
                {
                    Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                    Pause.AtLeast(10);
                }

                Assert.Equal(0, wrong.Clients);
                Volatile.Write(ref says, $"h3=\"localhost:{wrong.Port}\", h3=\":{alt.Port}\"");
                Assert.Equal("alt /until|", UntilFrom(engine, upstream, "alt"));
                Assert.Equal(0, wrong.Clients);
            }, o => o with { TlsOptions = options ? nameless : null }, udp: alt);
        }
        finally
        {
            NativeMemory.Free(nameless);
        }
    }

    /// <summary>
    /// The name an origin goes by is the one its certificate is judged by, the URI's host (httpasm_tls13_client_options.identity): an address
    /// where it is reached by one, for which TLS has no server name; and that name rather than the one sent, where the two differ. An
    /// alternative that names it is on the origin's own host, no one asked to resolve it; Alt-Used says it; and so does an ALTSVC frame's
    /// Origin. An IPv6 address without the brackets a uri-host has is no name for either: another port of its host is used all the same,
    /// without Alt-Used.
    /// </summary>
    /// <param name="identity">The identity.</param>
    /// <param name="sent">The server name, or null.</param>
    /// <param name="frame">Said in an ALTSVC frame on stream 0, else in a field.</param>
    /// <param name="own">Whether that names the origin.</param>
    [Theory]
    [InlineData("127.0.0.1", null, false, true)]
    [InlineData("127.0.0.1", null, true, true)]
    [InlineData("[::1]", null, false, true)]
    [InlineData("[::1]", null, true, true)]
    [InlineData("::1", null, false, false)]
    [InlineData("::1", null, true, false)]
    [InlineData("alias.example", "localhost", false, true)]
    [InlineData("alias.example", "localhost", true, true)]
    [Requirement("RFC7838-5-p4", "RFC7838-4-p14#1")]
    public void KnowsAnOriginByTheNameItIsJudgedBy(string identity, string? sent, bool frame, bool own)
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Alternative Root");
        using Cert leaf = root.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Ip("127.0.0.1"), Gn.Ip("::1"), Gn.Dns("alias.example")),
            Pki.ExtendedKeyUsage(ValidationPki.ServerAuth));
        var credential = new TlsInteropTests.Credential(leaf.Key.ExportPkcs8PrivateKey(), leaf.Der);
        using var trust = new NativeTrust(root.Der);
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        ClientConfigSetter judges = c =>
        {
            c->Trust = trust.Store;
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
        };
        using var over = new HttpsClientConfig(["h2"], configure: judges);
        using var quic = new H3UpstreamConfig(tls: judges);
        using var told = new Alternatives();
        using RawH3Origin alt = At("alt", credential: credential);
        string host = identity == "::1" ? "[::1]" : identity;
        string? says = frame ? null : $"h3=\"{host}:{alt.Port}\"";
        int port = 0;
        using RawH2Origin tcp = Saying("h2", _ => Says(Volatile.Read(ref says)), open: peer =>
        {
            if (frame)
            {
                byte[] name = Encoding.Latin1.GetBytes($"https://{host}:{Volatile.Read(ref port)}");
                peer.SendFrame(0x0a, 0, 0, [0, (byte)name.Length, .. name, .. Encoding.Latin1.GetBytes($"h3=\":{alt.Port}\"")]);
            }
        }, credential: credential);
        Volatile.Write(ref port, tcp.Port);
        byte[] text = Encoding.Latin1.GetBytes(identity + sent);
        var options = (TlsClientOptions*)NativeMemory.AllocZeroed((nuint)(sizeof(TlsClientOptions) + text.Length));
        try
        {
            byte* octets = (byte*)(options + 1);
            text.CopyTo(new Span<byte>(octets, text.Length));
            options->Identity = octets;
            options->IdentityLength = (nuint)identity.Length;
            options->ServerName = sent is null ? null : octets + identity.Length;
            options->ServerNameLength = (nuint)(sent?.Length ?? 0);
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                if (own)
                {
                    Assert.Equal($"alt /until|{identity}:{alt.Port}", UntilFrom(engine, upstream, "alt"));
                    Assert.Empty(told.Heard);
                    return;
                }

                for (int i = 0; i < 3; i++)
                {
                    Pause.AtLeast(10);
                    Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                }

                Assert.Empty(alt.Peers());
                Assert.Equal(frame ? 0 : 1, told.Heard.Count);
                Volatile.Write(ref says, $"h3=\":{alt.Port}\"");
                Assert.Equal("alt /until|", UntilFrom(engine, upstream, "alt"));
            }, o => told.Told(o) with { Tls = over.Pointer, TlsOptions = options }, udp: alt, quic: quic);
        }
        finally
        {
            NativeMemory.Free(options);
        }
    }

    /// <summary>
    /// The place an origin names may have no HTTP/3 - its server speaks another protocol over QUIC -: that dial failed, HTTP/3 rests, and
    /// TCP serves on, every request answered.
    /// </summary>
    [Fact]
    [Requirement("RFC7838-2.4-p7#1", "RFC7838-2.4-p7#2")]
    public void StaysOnTcpWhereTheNamedPlaceSpeaksNoHttp3()
    {
        Platform.RequireLinuxX64();
        using var alt = new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, protocols: ["hq-interop"]);
        using RawH2Origin tcp = Saying("h2", _ => Says($"h3=\":{alt.Port}\""));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 20; i++)
            {
                Assert.Equal((0, $"h2#1 /{i}|"), Outcome(engine, upstream, $"/{i}"));
                Pause.AtLeast(10);
            }

            Assert.Single(alt.Peers());
        });
    }

    // ----------------------------------------------------------------------------------------------------------- frames

    /// <summary>
    /// HTTP/2's ALTSVC frame says what the field says, of the origin it names: on stream 0 the connection's own - "https://", TLS's
    /// server name, the port -, on a request's stream that request's, and then it names none. Every other is ignored: another
    /// origin's, one that names none on stream 0 or one on a request's, one of no request of ours, one cut short; and the
    /// connection goes on. {0} is TCP's port.
    /// </summary>
    /// <param name="where">"connection": stream 0, as the connection opens; "request": the stream answered next; "other": a stream of no
    /// request.</param>
    /// <param name="origin">Its Origin field.</param>
    /// <param name="used">Whether HTTP/3 goes where it says.</param>
    [Theory]
    [InlineData("connection", "https://localhost:{0}", true)]
    [InlineData("connection", "https://LOCALHOST:{0}", true)]
    [InlineData("connection", "https://localhost", false)]
    [InlineData("connection", "https://localhost:{0}0", false)]
    [InlineData("connection", "https://localhosu:{0}", false)]
    [InlineData("connection", "https://other.example:{0}", false)]
    [InlineData("connection", "http2://localhost:{0}", false)]
    [InlineData("connection", "", false)]
    [InlineData("request", "", true)]
    [InlineData("request", "https://localhost:{0}", false)]
    [InlineData("other", "", false)]
    [Requirement("RFC7838-4-p4", "RFC7838-4-p10", "RFC7838-4-p14#1", "RFC7838-4-p14#2")]
    public void HearsAnAltsvcFrameOfItsOrigin(string where, string origin, bool used)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        int port = 0;
        using RawH2Origin tcp = Saying("h2", _ => [], open: peer =>
        {
            if (where != "request")
            {
                Send(peer, where == "other" ? 7 : 0);
            }
        }, before: (peer, stream) =>
        {
            if (where == "request")
            {
                Send(peer, stream);
            }
        });
        Volatile.Write(ref port, tcp.Port);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
            if (used)
            {
                UntilFrom(engine, upstream, "alt");
            }
            else
            {
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                Pause.AtLeast(50);
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                Assert.Empty(alt.Peers());
            }
        }, udp: alt);

        void Send(H2Peer peer, int stream)
        {
            byte[] name = Encoding.Latin1.GetBytes(string.Format(CultureInfo.InvariantCulture, origin, Volatile.Read(ref port)));
            peer.SendFrame(0x0a, 0, stream, [(byte)(name.Length >> 8), (byte)name.Length, .. name, .. Encoding.Latin1.GetBytes($"h3=\":{alt.Port}\"")]);
        }
    }

    /// <summary>ALTSVC frames too short for what they declare are ignored: nothing at all, one octet of the Origin's length, an Origin
    /// longer than the frame - ours, too, where what the frame before it left in the connection's input would make it whole -; the
    /// connection answers on.</summary>
    [Fact]
    public void IgnoresAltsvcFramesCutShort()
    {
        Platform.RequireLinuxX64();
        int port = 0;
        using RawH2Origin tcp = Saying("h2", _ => [], open: peer =>
        {
            peer.SendFrame(0x0a, 0, 0, []);
            peer.SendFrame(0x0a, 0, 0, [0]);
            peer.SendFrame(0x0a, 0, 0, [0, 5, .. "http"u8]);
            peer.SendFrame(0x0a, 0, 0, [0xff, 0xff]);
            peer.Sync();                                            // (each frame below alone in the client's input)
            byte[] ours = Encoding.Latin1.GetBytes($"https://localhost:{Volatile.Read(ref port)}");
            peer.SendFrame(0x0a, 0, 0, [0, (byte)ours.Length, .. ours, (byte)'=']);
            peer.Sync();
            peer.SendFrame(0x0a, 0, 0, [0, (byte)ours.Length, .. "https://"u8]);
            Pause.AtLeast(50);                                      // (a frame behind it in the same read would write over what is left)
            peer.Sync();
        });
        Volatile.Write(ref port, tcp.Port);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
            }
        });
    }

    // ------------------------------------------------------------------------------------------------------ another host

    /// <summary>
    /// An alternative on another host is the caller's to resolve: on_alternative hears of it, and HTTP/3 goes to the address given, an IPv6
    /// one here, under the origin's name all the same: TLS asks for it, the requests carry their own authority, and Alt-Used names the
    /// other host.
    /// </summary>
    [Fact]
    [Requirement("RFC7838-2.3-p1", "RFC7838-2.4-p2", "RFC7838-5-p4")]
    public void AsksItsCallerForAnotherHost()
    {
        Platform.RequireLinuxX64();
        using var names = new ServerNames();
        using var told = new Alternatives();
        using RawH3Origin alt = At("alt", ipv6: true, tls: names.Record);
        using RawH2Origin tcp = Saying("h2", _ => Says($"h2=\":443\", h3=\"alt.example:{alt.Port}\"; ma=100; persist=1, h3=\":443\"", "10"));
        told.Then = (upstream, member, alternative) => Assert.Equal(0, Give(upstream, alternative, IPAddress.IPv6Loopback, alt.Port, member));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal((0, "h2#1 /1|"), Outcome(engine, upstream, "/1"));
            Assert.Equal($"alt /until|alt.example:{alt.Port}", UntilFrom(engine, upstream, "alt"));
            Assert.Equal([(0u, $"alt.example:{alt.Port}", 90u, true)], told.Heard);
            Assert.Equal("post.test", alt.Peers()[0].Requests[0].Field(":authority"));
            Assert.Equal(["localhost"], names.Seen);
        }, told.Told, udp: alt);
    }

    /// <summary>
    /// The caller is asked for each host once: not again while the origin repeats itself, which keeps the alternative fresh (two
    /// seconds at a time here, for more than that); again when another is named, one as long or one that only begins alike, when no
    /// address came of it, and when its time was over. A lifetime past thirty days is thirty.
    /// </summary>
    [Fact]
    public void AsksItsCallerForEachHostOnce()
    {
        Platform.RequireLinuxX64();
        using var told = new Alternatives();
        using var there = new UdpProbe();
        string says = "h3=\"a.example:443\"; ma=12";
        using RawH2Origin tcp = Saying("h2", _ => Says(Volatile.Read(ref says), "10"));
        told.Then = (upstream, member, alternative) => Assert.Equal(0, Give(upstream, alternative, IPAddress.Loopback, there.Port, member));
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 10; i++)
            {
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                Pause.AtLeast(300);
            }

            Assert.Equal([(0u, "a.example:443", 2u, false)], told.Heard);
            Next("h3=\"b.example:443\"; ma=99999999", "b.example:443", 2_592_000);
            Next("h3=\"b.example:4430\"; ma=11", "b.example:4430", 1);
            Pause.AtLeast(1_050);                                   // its time over, and the value read again
            Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
            Assert.Equal(4, told.Heard.Count);
            told.Then = null;
            var clock = Stopwatch.StartNew();
            Next("h3=\"c.example:443\"", "c.example:443", 86_390);
            for (int i = 0; i < 20; i++)
            {
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
            }

            int asked = told.Heard.Count;
            Assert.True(asked == 5 || clock.ElapsedMilliseconds >= 1_000, $"asked {asked - 4} times within {clock.ElapsedMilliseconds} ms");      // twenty times within a second: asked once
            Pause.AtLeast(1_050);
            Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
            Assert.Equal(asked + 1, told.Heard.Count);              // no address came of it

            void Next(string value, string where, uint maxAge)
            {
                int heard = told.Heard.Count;
                Volatile.Write(ref says, value);
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                Assert.Equal(heard + 1, told.Heard.Count);
                Assert.Equal((0u, where, maxAge, false), told.Heard.Last());
            }
        }, o => told.Told(o) with { ConnectTimeoutMs = 9_000 });
    }

    /// <summary>
    /// The certificate of an alternative service is judged by the origin's name, whatever host was named: one that proves "localhost" is
    /// taken at "alt.example", one that proves "alt.example" is not - that dial failed, and TCP serves on.
    /// </summary>
    /// <param name="proves">The name the alternative's certificate holds.</param>
    [Theory]
    [InlineData("localhost")]
    [InlineData("alt.example")]
    [Requirement("RFC7838-2.1-p1", "RFC7838-9.2-p6")]
    public void JudgesAnAlternativeByTheOriginsName(string proves)
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Alternative Root");
        using Cert leaf = root.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns(proves)), Pki.ExtendedKeyUsage(ValidationPki.ServerAuth));
        using var trust = new NativeTrust(root.Der);
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using RawH3Origin alt = At("alt", credential: new TlsInteropTests.Credential(leaf.Key.ExportPkcs8PrivateKey(), leaf.Der));
        using RawH2Origin tcp = Saying("h2", _ => []);
        using var quic = new H3UpstreamConfig(tls: c =>
        {
            c->Trust = trust.Store;
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
        });
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Give(upstream, Alternative("alt.example", alt.Port), IPAddress.Loopback, alt.Port));
            Assert.Equal(0, Get(engine, upstream).Error);
            if (proves == "localhost")
            {
                Assert.Equal($"alt /until|alt.example:{alt.Port}", UntilFrom(engine, upstream, "alt"));
                return;
            }

            for (int i = 0; i < 10; i++)
            {
                Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
                Pause.AtLeast(10);
            }

            Assert.Empty(alt.Peers()[0].Requests);
            Assert.Single(alt.Peers());
        }, udp: alt, quic: quic);
    }

    /// <summary>What httpasm_upstream_alternative takes: a raced member's "h3" at an IPv4 or IPv6 address with a port, both or neither;
    /// everything else is -EINVAL and changes nothing.</summary>
    [Fact]
    public void RefusesAlternativesItCannotUse()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        using RawH2Origin tcp = Saying("h2", _ => []);
        Race(tcp.Port, upstream =>
        {
            AltSvc good = Alternative("alt.example", alt.Port);
            AltSvc h2 = Alternative("alt.example", alt.Port, protocol: "h2");
            AltSvc h34 = Alternative("alt.example", alt.Port, protocol: "h34");
            HttpAsmAddress at = HttpAsmAddress.From(IPAddress.Loopback, alt.Port);
            HttpAsmAddress portless = HttpAsmAddress.From(IPAddress.Loopback, 0);
            HttpAsmAddress unix = at with { Family = 1 };
            Assert.Equal(Einval, Native.UpstreamAlternative(0, 0, &good, &at));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 1, &good, &at));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, uint.MaxValue, &good, &at));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 0, &h2, &at));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 0, &h34, &at));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 0, &good, &portless));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 0, &good, &unix));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 0, &good, null));
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 0, null, &at));
            using var engine = new H2Engine();
            Assert.Equal((0, "h2#1 /|"), Outcome(engine, upstream, "/"));
            Assert.Equal(0, Native.UpstreamAlternative(upstream, 0, null, null));
            Assert.Equal(0, Native.UpstreamAlternative(upstream, 0, &good, &at));
            UntilFrom(engine, upstream, "alt");
            Native.UpstreamNetworkChanged(0);
        }, udp: alt);
        Race(tcp.Port, upstream =>
        {
            AltSvc good = Alternative("alt.example", alt.Port);
            HttpAsmAddress at = HttpAsmAddress.From(IPAddress.Loopback, alt.Port);
            Assert.Equal(Einval, Native.UpstreamAlternative(upstream, 0, &good, &at));      // TLS alone
            Native.UpstreamNetworkChanged(upstream);
        }, o => o with { Quic = null }, flags: UpstreamAbi.MemberTls);
    }

    /// <summary>Alt-Used leaves https's own port out, and a caller's own Alt-Used stands alone.</summary>
    [Fact]
    public void NamesTheServiceItUses()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        using RawH2Origin tcp = Saying("h2", _ => []);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Give(upstream, Alternative("alt.example", 443), IPAddress.Loopback, alt.Port));
            Assert.Equal("alt /until|alt.example", UntilFrom(engine, upstream, "alt"));
            H2Call own = engine.Send(upstream, "GET", "/own", fields: [("x-a", "1"), ("Alt-Used", "mine:1"), ("alt-usee", "2")]);
            own.Wait();
            Assert.Equal((0, "alt /own|mine:1"), (own.Error, own.BodyText));
            Assert.Single(alt.Peers()[0].Requests[^1].Fields, f => f.Name == "alt-used");
            H2Call beside = engine.Send(upstream, "GET", "/beside", fields: [("alt-usee", "2"), ("alt-used-by", "3")]);
            beside.Wait();
            Assert.Equal((0, "alt /beside|alt.example"), (beside.Error, beside.BodyText));
        }, udp: alt);
    }

    /// <summary>
    /// Alt-Used is said over HTTP/3 alone: none of three hundred requests on one HTTP/2 connection of a raced member carries it - each with a
    /// field of its own, so that the connection's HPACK table, which lies where an HTTP/3 connection keeps the service's name, fills.
    /// </summary>
    [Fact]
    public void NamesNoServiceOverHttp2()
    {
        Platform.RequireLinuxX64();
        using RawH2Origin tcp = Tcp("h2", (peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Get("x-n")}|{request.Get("alt-used")}|"));
            }
        });
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 300; i++)
            {
                H2Call call = engine.Send(upstream, "GET", "/", fields: [("x-n", $"{i}")]);
                call.Wait();
                Assert.Equal((0, 20, $"{i}||"), (call.Error, call.Version, call.BodyText));
            }

            Assert.Equal(1, tcp.Connections);
        });
    }

    /// <summary>The same place by another name: the connection open there stays - its certificate was the origin's all along -, and its
    /// requests say the name the service has now; a name taken back by the member's own address, none.</summary>
    [Fact]
    public void NamesTheServiceAsItIsCalledNow()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        using RawH2Origin tcp = Saying("h2", _ => []);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            foreach (string name in new[] { "a.example", "b.example", "longer.example", "b.example", "b.exampl" })
            {
                Assert.Equal(0, Give(upstream, Alternative(name, 443), IPAddress.Loopback, alt.Port));
                Assert.Equal($"alt /until|{name}", UntilFrom(engine, upstream, "alt"));
                Assert.Equal((0, $"alt /2|{name}"), Outcome(engine, upstream, "/2"));
            }

            Assert.Equal(0, Give(upstream, Alternative("", 443), IPAddress.Loopback, alt.Port));
            Assert.Equal((0, "alt /3|"), Outcome(engine, upstream, "/3"));
            Assert.Single(alt.Peers());
        }, udp: alt);
    }

    // --------------------------------------------------------------------------------------------- misdirected requests

    /// <summary>
    /// 421 (Misdirected Request) over HTTP/3 - from the place the origin named, or from its own address -: the request goes again over TCP
    /// whatever its method, with its content; the place is forgotten and HTTP/3 rests, though TCP's answers name it again and again;
    /// and the Alt-Svc of the 421 itself is ignored.
    /// </summary>
    /// <param name="method">The request's method.</param>
    /// <param name="named">The place was named by an Alt-Svc; else it is the member's own address.</param>
    [Theory]
    [InlineData("GET", true)]
    [InlineData("POST", true)]
    [InlineData("GET", false)]
    [Requirement("RFC7838-6-p2#1", "RFC7838-6-p2#2", "RFC7838-6-p3")]
    public void SendsAMisdirectedRequestOverTcp(string method, bool named)
    {
        Platform.RequireLinuxX64();
        using var wrong = new UdpProbe();
        int age = 0;
        RawH3Origin? alt = null;
        (RawH2Origin tcp, RawH3Origin quic) = OnePort(
            () => Saying("h2", _ => named ? Says($"h3=\":{alt?.Port}\"; ma={3600 + Interlocked.Increment(ref age)}") : []), t => t.Port,
            port => new RawH3Origin((peer, request) =>
            {
                // (its content still on its way, from the member's own address: nobody wants it)
                (string, string)[] head = [(":status", "421"), .. Says($"h3=\":{wrong.Port}\"")];
                peer.Write(request.Stream, [.. peer.Head(request.Stream, head), .. H3Peer.Data("no"u8.ToArray())], fin: named);
            }, RawH3Origin.NoSettings, port: named ? 0 : port));
        using (tcp)
        using (quic)
        {
            Volatile.Write(ref alt, quic);
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                byte[]? body = method == "POST" ? "content"u8.ToArray() : null;
                for (int i = 0; i < 100 && quic.Peers() is not [{ Requests.Count: > 0 }, ..]; i++)
                {
                    H2Call call = engine.Send(upstream, method, "/x", body);
                    call.Wait();
                    Assert.Equal((0, 200, $"/x|{(body is null ? "" : "content")}"), (call.Error, call.Status, FromTcp(call.BodyText)));
                    Pause.AtLeast(5);
                }

                Assert.Single(quic.Peers()[0].Requests);
                for (int i = 0; i < 10; i++)
                {
                    Assert.Equal($"/{i}|", FromTcp(Outcome(engine, upstream, $"/{i}").Body));
                    Pause.AtLeast(5);
                }

                Assert.Equal((ulong)H3Codes.NoError, quic.CloseCode());
                Assert.Single(quic.Peers());
                Assert.Equal(0, wrong.Clients);
                if (!named)
                {
                    Assert.Equal([(ulong)H3Codes.RequestCancelled], quic.CancelCodes());
                }
            }, udp: quic);
        }

        static string FromTcp(string body)
        {
            Assert.StartsWith("h2#", body, StringComparison.Ordinal);       // (which of TCP's connections, no matter)
            return body[(body.IndexOf(' ', StringComparison.Ordinal) + 1)..];
        }
    }

    /// <summary>
    /// ... over TCP at once, though another HTTP/3 connection to that place is open: it speaks for the origin no better. (Its only stream is
    /// taken here, so a request sent there would wait.)
    /// </summary>
    [Fact]
    public void SendsAMisdirectedRequestPastAnotherHttp3Connection()
    {
        Platform.RequireLinuxX64();
        var held = new List<(H3Peer Peer, ulong Stream)>();
        using var holding = new ManualResetEventSlim();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Saying("h2", _ => [], hold: _ => holding.Wait(10_000)), t => t.Port, port => new RawH3Origin(
            (peer, request) =>
            {
                if (request.Path == "/held")
                {
                    held.Add((peer, request.Stream));
                }
                else
                {
                    peer.Answer(request.Stream, "no"u8.ToArray(), 421);
                }
            }, parameters: p => p with { InitialMaxStreamsBidi = 1 }, settings: RawH3Origin.NoSettings, port: port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call full = engine.Send(upstream, "GET", "/held");
                Until(() => udp.Peers() is [{ Requests.Count: 1 }], "the only stream held");
                holding.Set();
                H2Call wrong = Get(engine, upstream, "/wrong");
                Assert.Equal((0, 200, 20), (wrong.Error, wrong.Status, wrong.Version));
                Assert.Equal(2, udp.Peers().Count);
                Assert.Equal((ulong)H3Codes.NoError, udp.CloseCode(2));
                udp.Do(_ => held[0].Peer.Answer(held[0].Stream, "last"u8.ToArray()));
                full.Wait();
                Assert.Equal((0, 30, "last"), (full.Error, full.Version, full.BodyText));
            }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
        }
    }

    /// <summary>
    /// A place that answered 421 is forgotten, not only for its rest (300 ms here): after it HTTP/3 is tried at the member's own address. A place
    /// that another's 421 came beside is not: it is where HTTP/3 goes still.
    /// </summary>
    /// <param name="named">The 421 comes from the place the caller named; else from the member's own address, the named one asleep.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC7838-6-p2#2")]
    public void ForgetsThePlaceThatMisdirects(bool named)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = Misdirecting("alt", 0, named);
        (RawH2Origin tcp, RawH3Origin own) = OnePort(() => Saying("h2", _ => []), t => t.Port, port => Misdirecting("own", port, !named));
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                if (!named)
                {
                    UntilFrom(engine, upstream, "own");
                    alt.Asleep = true;
                }

                Assert.Equal(0, Give(upstream, Alternative("", alt.Port), IPAddress.Loopback, alt.Port));
                Until(() => Outcome(engine, upstream, "/wrong").Body.StartsWith("h2#", StringComparison.Ordinal)
                    && (named ? alt : own).Peers() is [{ Requests: [.., { Path: "/wrong" }] }], "a 421, and the answer over TCP");
                alt.Asleep = false;
                if (!named)
                {
                    UntilFrom(engine, upstream, "alt");
                    EndHttp3(alt, 1);
                }

                Pause.AtLeast(350);
                UntilFrom(engine, upstream, named ? "own" : "alt");
                Assert.Equal(named ? (1, 1) : (1, 2), (own.Peers().Count, alt.Peers().Count));
            }, o => o with { QuicRestMs = 300 }, udp: own);
            alt.AssertNoFailure();
        }

        static RawH3Origin Misdirecting(string name, int port, bool wrong) => new((peer, request) =>
            peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{name} {request.Path}"), wrong && request.Path == "/wrong" ? 421 : 200),
            RawH3Origin.NoSettings, port: port);
    }

    /// <summary>An upload one of whose pieces went back to its caller cannot go again: the 421 is its answer.</summary>
    [Fact]
    public void AnswersAMisdirectedUploadWithThe421()
    {
        Platform.RequireLinuxX64();
        (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port,
            port => Udp(port, (peer, request) => peer.Answer(request.Stream, "no"u8.ToArray(), 421)));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var streams = new StreamEngine(1);
                StreamCall call = streams.PostUpload(upstream, "/up", null);
                Assert.Equal(0, call.Send("some"u8));
                call.WaitSent(1);
                Assert.Equal(0, call.Send("more"u8, last: true));
                call.WaitHead();
                Assert.Equal((0, 421), (call.HeadError, call.Status));
                call.WaitSent(2);
                Assert.Equal([(0, 0), (1, 0)], call.SentPieces);
            }, udp: udp);
        }
    }

    /// <summary>
    /// (C5) Nor can one that its server would serve over a lower version (H3_VERSION_FALLBACK, RFC 9114 8.1), though TCP is there for it: its caller hears that it is wanted over HTTP/1.1, and not that it may be sent again as it is, which would
    /// come to the same server by the same way.
    /// </summary>
    [Fact]
    public void TellsTheCallerOfAnUploadThatIsWantedLower()
    {
        Platform.RequireLinuxX64();
        (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port,
            port => Udp(port, (peer, request) => peer.Connection.ResetStream(request.Stream, VersionFallback)));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var streams = new StreamEngine(1);
                StreamCall call = streams.PostUpload(upstream, "/up", null);
                Assert.Equal(0, call.Send("some"u8));
                call.WaitSent(1);
                Assert.Equal(0, call.Send("more"u8, last: true));
                call.WaitHead();
                Assert.Equal(-UpstreamPinTests.Http11Required, call.HeadError);
                call.WaitSent(2);
            }, udp: udp);
        }
    }

    /// <summary>A 421 over TCP, HTTP/2 or HTTP/1.1, is its request's answer, and its Alt-Svc is ignored.</summary>
    /// <param name="protocol">What TCP speaks.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    [Requirement("RFC7838-6-p3")]
    public void IgnoresAltSvcInA421(string protocol)
    {
        Platform.RequireLinuxX64();
        using var wrong = new UdpProbe();
        using RawH2Origin tcp = Saying(protocol, _ => Says($"h3=\":{wrong.Port}\""), _ => 421);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 3; i++)
            {
                H2Call call = Get(engine, upstream);
                Assert.Equal((0, 421), (call.Error, call.Status));
                Pause.AtLeast(20);
            }

            Assert.Equal(0, wrong.Clients);
        });
    }

    /// <summary>
    /// (C4e) What an origin gives for later connections is of one place, where its HTTP/3 is now. A connection to the place it left, whose last
    /// answer still runs, brings a session ticket or an address token: neither is kept, and the next connection to the new place resumes
    /// the session that one gave.
    /// </summary>
    /// <param name="ticket">A ticket; else a token.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void KeepsNothingFromAPlaceItLeft(bool ticket)
    {
        Platform.RequireLinuxX64();
        using RawH3Origin alt = At("alt");
        (RawH2Origin tcp, RawH3Origin own) = OnePort(() => Saying("h2", _ => []), t => t.Port, port => new RawH3Origin((peer, request) =>
        {
            if (request.Path != "/held")
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes("own " + request.Path));
            }
        }, RawH3Origin.NoSettings, port: port, tls: c => c->TicketKeys = null));     // (no ticket of its own: the test's is TLS's first message there)
        using (tcp)
        using (own)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                UntilFrom(engine, upstream, "own");
                H2Call held = engine.Send(upstream, "GET", "/held");
                Until(() => own.Peers() is [{ Requests: [.., { Path: "/held" }] }], "the held request");     // (others follow it there)
                Assert.Equal(0, Give(upstream, Alternative("", alt.Port), IPAddress.Loopback, alt.Port));
                UntilFrom(engine, upstream, "alt");

                // NewSessionTicket (RFC 9846 4.7.1): an hour, a number, a nonce of 1 octet, a ticket of 16 and no extension, in CRYPTO; or NEW_TOKEN.
                byte[] body = [0, 0, 0x0E, 0x10, 1, 2, 3, 4, 1, 0, 0, 16, .. new byte[16], 0, 0];
                byte[] message = [4, 0, 0, (byte)body.Length, .. body];
                own.Do(peer =>
                {
                    peer.Forge(ticket ? [0x06, 0, (byte)message.Length, .. message] : [0x07, 4, 1, 2, 3, 4]);
                    peer.Answer(peer.Requests.Single(r => r.Path == "/held").Stream, "held"u8.ToArray());
                });
                held.Wait();
                Assert.Equal((0, "held"), (held.Error, held.BodyText));
                EndHttp3(alt, 1);
                UntilFrom(engine, upstream, "alt");
                Assert.NotEqual(0u, alt.Await(e => e.Kind == QuicApi.EventConnected, "the next handshake there", 2).Flags & QuicApi.EfResumed);
                Assert.NotEqual("", UpstreamH3Tests.Token(alt, 2));
            }, udp: own);
            alt.AssertNoFailure();
        }
    }

    // -------------------------------------------------------------------------------------------------- another network

    /// <summary>
    /// The machine's network changed (httpasm_upstream_network_changed): an alternative that did not say "persist=1" is forgotten - HTTP/3
    /// is at the member's own address again -, one that did stays. Whether the origin said it or a caller; the last word counts.
    /// </summary>
    /// <param name="who">Who names the alternative: its "caller", the "origin", or the "host" it names, its caller's address known.</param>
    /// <param name="persist">Whether it persists.</param>
    [Theory]
    [InlineData("caller", false)]
    [InlineData("caller", true)]
    [InlineData("origin", false)]
    [InlineData("origin", true)]
    [InlineData("host", false)]
    [InlineData("host", true)]
    [Requirement("RFC7838-2.2-p5")]
    public void ForgetsAlternativesWhenTheNetworkChanges(string who, bool persist)
    {
        Platform.RequireLinuxX64();
        string? says = null;
        using RawH3Origin alt = At("alt", fields: _ => Says(Volatile.Read(ref says)));
        (TcpProbe tcp, RawH3Origin own) = OnePort(() => new TcpProbe(), p => p.Port, port => At("own", port));
        using (tcp)
        using (own)
        {
            // Its first word is the opposite of its last, which the answer to the first request brings.
            string host = who == "host" ? "alt.example" : "";
            Volatile.Write(ref says, who == "caller" ? null : $"h3=\"{host}:{alt.Port}\"{(persist ? "; persist=1" : "")}");
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(0, Give(upstream, Alternative(host, alt.Port, persist: who == "caller" ? persist : !persist), IPAddress.Loopback, alt.Port));
                Assert.StartsWith("alt /1|", Outcome(engine, upstream, "/1").Body, StringComparison.Ordinal);
                Native.UpstreamNetworkChanged(upstream);
                Volatile.Write(ref says, null);
                if (persist)
                {
                    EndHttp3(alt, 1);
                    Assert.StartsWith("alt /2|", Outcome(engine, upstream, "/2").Body, StringComparison.Ordinal);
                    Assert.Empty(own.Peers());
                }
                else
                {
                    UntilFrom(engine, upstream, "own");
                    Assert.Single(alt.Peers());
                }
            }, o => o with { OnAlternative = &Never }, udp: own);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        static void Never(nint context, nint upstream, uint member, AltSvc* alternative) =>
            Environment.FailFast("on_alternative for a host whose address is known");
    }

    /// <summary>... and what failed on the network before is tried again on this one: HTTP/3 where UDP was refused, and a member that rests
    /// for its refused TCP.</summary>
    [Fact]
    public void ForgetsFailuresWhenTheNetworkChanges()
    {
        Platform.RequireLinuxX64();
        using RawH2Origin tcp = Tcp("h2");
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(20, Get(engine, upstream).Version);
            Pause.AtLeast(50);                                      // HTTP/3 refused: it rests for ten minutes
            using RawH3Origin udp = Udp(tcp.Port);
            for (int i = 0; i < 5; i++)
            {
                Assert.Equal(20, Get(engine, upstream).Version);
                Pause.AtLeast(10);
            }

            Assert.Empty(udp.Peers());
            Native.UpstreamNetworkChanged(upstream);
            UntilOver(engine, upstream, 30);
        });

        for (int attempt = 1, error = -1; error != 0; attempt++)    // (in one of ten tries at least: HTTP/3 has 100 ms from TCP's next refusal)
        {
            Assert.True(attempt <= 10, "HTTP/3 opened too late ten times over");
            using var closed = new TcpClosedPort();
            Race(closed.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call waits = engine.Send(upstream, "GET", "/");   // refused both ways: the member rests for 30 s, the request waits
                Pause.AtLeast(300);
                using RawH3Origin udp = Udp(closed.Port);
                Pause.AtLeast(400);
                Assert.Empty(udp.Peers());
                Native.UpstreamNetworkChanged(upstream);
                waits.Wait();                                       // at its next look, a quarter of a second at most
                error = waits.Error;
                Assert.True((error, waits.Version) == (0, 30) || (error == DialError.Of(Econnrefused) && udp.Peers().Count == 1), $"{error}, HTTP version {waits.Version}, {udp.Peers().Count} dials");
            }, o => o with { Flags = 0, TryDurationMs = 10_000 });
        }
    }

    /// <summary>... of every member.</summary>
    [Fact]
    public void ForgetsWhatItKnowsOfEveryMember()
    {
        Platform.RequireLinuxX64();
        using RawH2Origin first = Tcp("h2"), second = Tcp("h2");
        var members = (UpstreamMember*)NativeMemory.AllocZeroed(2, (nuint)sizeof(UpstreamMember));
        try
        {
            members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(first.Port), Flags = UpstreamAbi.MemberRaced };
            members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(second.Port), Flags = UpstreamAbi.MemberRaced };
            Race(first.Port, upstream =>
            {
                using var engine = new H2Engine();
                for (int i = 0; i < 4; i++)
                {
                    Assert.Equal(20, Get(engine, upstream).Version);
                    Pause.AtLeast(20);                              // HTTP/3 refused, each: it rests for ten minutes
                }

                using RawH3Origin one = Udp(first.Port), two = Udp(second.Port);
                Native.UpstreamNetworkChanged(upstream);
                Until(() => Get(engine, upstream).Version == 30 && Get(engine, upstream).Version == 30, "HTTP/3 to both");
            }, o => o with { Members = members, MemberCount = 2, Policy = UpstreamAbi.RoundRobin });
        }
        finally
        {
            NativeMemory.Free(members);
        }
    }

    /// <summary>... and TCP alone, which rests by itself under an open HTTP/3 connection: a request sent lower waits for it no longer.</summary>
    [Fact]
    public void ForgetsTcpsRestWhenTheNetworkChanges()
    {
        Platform.RequireLinuxX64();
        int hangsUp = 1;
        using var opened = new ManualResetEventSlim();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => new RawH2Origin((peer, index) =>
        {
            if (Volatile.Read(ref hangsUp) == 1)
            {
                return;                                             // TLS done, and gone: a failed dial
            }

            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, "h2"u8.ToArray());
            }
        }, tls: _ =>
        {
            opened.Wait(20_000);                                    // (not before HTTP/3 has opened, which has 100 ms more from the moment that TCP fails, and a busy machine lets them pass)
            return Volatile.Read(ref hangsUp) == 1 ? throw new IOException("hangs up") : UpstreamH2TlsTests.Engine("h2");
        }), t => t.Port,
            port => Udp(port, (peer, request) =>
            {
                if (request.Path == "/lower")
                {
                    peer.Connection.ResetStream(request.Stream, VersionFallback);
                }
                else
                {
                    peer.Answer(request.Stream, "h3"u8.ToArray());
                }
            }));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(30, Get(engine, upstream).Version);
                opened.Set();
                H2Call lower = engine.Send(upstream, "GET", "/lower");
                Until(() => tcp.Connections == 2, "TCP's dial for the request that may not go over HTTP/3");     // (the first was beside HTTP/3's)
                Pause.AtLeast(400);
                int connections = tcp.Connections;
                Volatile.Write(ref hangsUp, 0);
                Pause.AtLeast(600);
                Assert.Equal((-1, connections), (lower.Status, tcp.Connections));   // TCP rests: it waits
                Native.UpstreamNetworkChanged(upstream);
                lower.Wait();
                Assert.Equal((0, 20, "h2"), (lower.Error, lower.Version, lower.BodyText));
            }, o => o with { Flags = 0, TryDurationMs = 10_000 }, udp: udp);
        }
    }

    /// <summary>
    /// (C4e) What a server gave its connections for later ones is of the endpoint they went to: the first dial of the place its origin names now
    /// brings no ticket and no token, and the second resumes what that place gave. Back where it was, nothing is left of the first.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1.3-6#2")]
    public void OffersAPlaceWhatThatPlaceGave()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin first = At("first"), second = At("second");
        using RawH2Origin tcp = Tcp("h2");
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Give(upstream, Alternative("a.example", first.Port), IPAddress.Loopback, first.Port));
            UntilFrom(engine, upstream, "first");
            UpstreamH3Tests.End(first, 1);
            UntilFrom(engine, upstream, "first");
            Assert.True(Brought(first, 2));
            Assert.Equal(0, Give(upstream, Alternative("b.example", second.Port), IPAddress.Loopback, second.Port));
            UntilFrom(engine, upstream, "second");
            Assert.False(Brought(second, 1));
            UpstreamH3Tests.End(second, 1);
            UntilFrom(engine, upstream, "second");
            Assert.True(Brought(second, 2));
            Assert.Equal(0, Give(upstream, Alternative("a.example", first.Port), IPAddress.Loopback, first.Port));
            UntilFrom(engine, upstream, "first");
            Assert.False(Brought(first, 3));
        });

        static bool Brought(RawH3Origin origin, int peer)
        {
            bool resumed = (origin.Await(e => e.Kind == QuicApi.EventConnected, $"connection {peer}'s handshake", peer).Flags & QuicApi.EfResumed) != 0;
            Assert.Equal(resumed, UpstreamH3Tests.Token(origin, peer) != "");
            return resumed;
        }
    }

    // ------------------------------------------------------------------------------------------------------ and the others

    /// <summary>An upstream's other members learn nothing, and no one hears what they say: TLS's alone, over HTTP/2 and HTTP/1.1, and one of
    /// HTTP/3 alone, whose answers name a place of their own, or another host - beside a raced member, and where none is.</summary>
    /// <param name="protocol">What the member speaks.</param>
    /// <param name="beside">Beside a raced member, the two in turn; else alone.</param>
    [Theory]
    [InlineData("h2", true)]
    [InlineData("http/1.1", true)]
    [InlineData("h3", true)]
    [InlineData("h2", false)]
    [InlineData("http/1.1", false)]
    [InlineData("h3", false)]
    public void KeepsAlternativesToRacedMembers(string protocol, bool beside)
    {
        Platform.RequireLinuxX64();
        using var wrong = new UdpProbe();
        using var told = new Alternatives();
        (TcpProbe listens, RawH3Origin answers) = OnePort(() => new TcpProbe(), p => p.Port, on => At("raced", on));
        using TcpProbe silent = listens;                            // (TCP is taken there, and never answered: where it is refused, HTTP/3 has 100 ms from then on, and a busy machine lets them pass)
        using RawH3Origin raced = answers;
        string own = $"h3=\":{wrong.Port}\"", another = $"h3=\"other.example:{wrong.Port}\"";
        Func<string, (string, string)[]> says = target => Says(target is "/0" or "/4" ? own : another);
        using IDisposable other = protocol == "h3" ? At("other", fields: says) : Saying(protocol, says,
            before: (peer, stream) => peer.SendFrame(0x0a, 0, stream, [0, 0, .. Encoding.Latin1.GetBytes(another)]));
        int port = other is RawH3Origin h3 ? h3.Port : ((RawH2Origin)other).Port;
        var members = (UpstreamMember*)NativeMemory.AllocZeroed(2, (nuint)sizeof(UpstreamMember));
        try
        {
            members[0] = new UpstreamMember
            {
                Address = HttpAsmAddress.Loopback(port), Flags = protocol == "h3" ? UpstreamAbi.MemberH3 : UpstreamAbi.MemberTls,
            };
            members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(raced.Port), Flags = UpstreamAbi.MemberRaced };
            Race(port, upstream =>
            {
                using var engine = new H2Engine();
                for (int i = 0; i < 6; i++)
                {
                    H2Call call = Get(engine, upstream, $"/{i}");
                    Assert.Equal((0, 200), (call.Error, call.Status));
                    Assert.StartsWith((beside && i % 2 == 1, protocol) switch { (true, _) => "raced ", (_, "h2") => "h2#1 ", (_, "h3") => "other ", _ => "h1#1 " },
                        call.BodyText, StringComparison.Ordinal);
                    Pause.AtLeast(10);
                }

                Assert.Equal(0, wrong.Clients);
                Assert.Empty(told.Heard);
                Assert.Equal(Einval, Give(upstream, Alternative("", wrong.Port), IPAddress.Loopback, wrong.Port));
                Assert.Equal(beside ? 0 : Einval, Give(upstream, Alternative("", raced.Port), IPAddress.Loopback, raced.Port, member: 1));
            }, o => told.Told(o) with
            {
                Members = members, MemberCount = beside ? 2u : 1, Policy = UpstreamAbi.RoundRobin,
                Tls = protocol == "h3" && !beside ? null : o.Tls, Quic = protocol != "h3" && !beside ? null : o.Quic,      // (each with a member of its kind)
            });
        }
        finally
        {
            NativeMemory.Free(members);
        }
    }

    /// <summary>
    /// What is known of a member, changed by several threads at once while two workers send requests over what it says: every
    /// request is answered, over whichever, names the service it went to and no other - never half of one alternative and half of
    /// another -, and the last word stands.
    /// </summary>
    [Fact]
    public void SurvivesManyVoicesAtOnce()
    {
        Platform.RequireLinuxX64();
        using RawH3Origin a = At("a"), b = At("b");
        using RawH2Origin tcp = Tcp("h2");
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine(workers: 2);
            bool stop = false;
            Task[] voices = [.. Enumerable.Range(0, 4).Select(n => Task.Factory.StartNew(() =>
            {
                for (int i = 0; !Volatile.Read(ref stop); i++)
                {
                    RawH3Origin to = ((i + n) & 1) == 0 ? a : b;
                    Assert.Equal(0, Give(upstream, Alternative($"v{n}.example", to.Port, persist: (i & 2) == 0), IPAddress.Loopback, to.Port));
                    if (i % 7 == n)
                    {
                        Native.UpstreamNetworkChanged(upstream);
                    }

                    if (i % 64 == 0)
                    {
                        Thread.Yield();
                    }
                }
            }, TaskCreationOptions.LongRunning))];
            try
            {
                var clock = Stopwatch.StartNew();
                while (clock.ElapsedMilliseconds < 1_000)
                {
                    H2Call[] calls = [.. Enumerable.Range(0, 8).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                    foreach (H2Call call in calls)
                    {
                        call.Wait();
                        Assert.Equal((0, 200), (call.Error, call.Status));
                        if (call.Version == 30)
                        {
                            RawH3Origin from = call.BodyText.StartsWith("a ", StringComparison.Ordinal) ? a : b;
                            Assert.EndsWith($".example:{from.Port}", call.BodyText, StringComparison.Ordinal);
                        }
                    }
                }
            }
            finally
            {
                Volatile.Write(ref stop, true);
                Task.WaitAll(voices, TestContext.Current.CancellationToken);
            }

            Assert.Equal(0, Give(upstream, Alternative("last.example", b.Port), IPAddress.Loopback, b.Port));
            var last = Stopwatch.StartNew();
            while (Get(engine, upstream).BodyText != $"b /|last.example:{b.Port}")
            {
                Assert.True(last.ElapsedMilliseconds < 10_000, "the last word is not heard");
                Pause.AtLeast(5);
            }
        });
    }
}
