using System.Diagnostics;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A content whose end is still on its way as its answer ends, over HTTP/2: up to 1 MiB in the client's output, taken from the caller and told as sent, that the socket had no room for, and up to 4 MiB more in the socket. The server gets
/// it, whatever would close the connection meanwhile, and whatever the server says while it reads. (HTTP/3's own, which waits for the acknowledgments: <see cref="UpstreamH3Tests.SendsTheRestOfAContentBehindItsAnswer"/>.) A class of its own, for its
/// tests wait for seconds and other classes run beside it.
/// </summary>
public sealed unsafe class UpstreamLingerTests
{
    /// <summary>
    /// One upload to a server that opened its windows wide and reads nothing: it fills the socket, then the client's output, 1 MiB. Then the server takes a quarter of that, which lets the content's end into the output, and answers: the request is over
    /// for the client, and the rest of its content lies there for as long as the test likes. (How much a socket holds is the kernel's own affair, so the pieces tell: one that finds no room does not come back.)
    /// </summary>
    private sealed class Filling : IDisposable
    {
        /// <summary>What the server takes at a time.</summary>
        internal const int Quarter = 262_144;

        /// <summary>Nothing reads what the client sends any more.</summary>
        private readonly ManualResetEventSlim _shut = new();

        /// <summary>Neither the socket nor the client's output takes more.</summary>
        private readonly ManualResetEventSlim _full = new();

        /// <summary>The content's end lies in the client's output.</summary>
        private readonly ManualResetEventSlim _taken = new();

        /// <summary>The test is done with the time between the answer and the rest of the content.</summary>
        private readonly ManualResetEventSlim _on = new();

        /// <summary>The TLS configuration, or null in the clear.</summary>
        private readonly HttpsClientConfig? _config;

        /// <summary>The client.</summary>
        private readonly StreamEngine _streams = new(1);

        /// <summary>What the content's pieces hold but for the last.</summary>
        private readonly byte[] _piece;

        /// <summary>What the last one holds.</summary>
        private readonly byte[] _end;

        /// <summary>How many pieces go before the last; 0: until one finds no room.</summary>
        private readonly int _most;

        /// <summary>Both sockets hold a few KiB.</summary>
        private readonly bool _narrow;

        /// <summary>The last piece never comes.</summary>
        private readonly bool _cut;

        /// <summary>Another request is open meanwhile, sent before this one.</summary>
        private readonly bool _held;

        /// <summary>How many pieces went before the last.</summary>
        private int _pieces;

        /// <summary>The upstream was released.</summary>
        private bool _released;

        /// <summary>The octets that the server took, the frames' own among them.</summary>
        private int _took;

        /// <summary>Starts the server and makes the client's upstream.</summary>
        /// <param name="tls">Over TLS.</param>
        /// <param name="change">The upstream's options.</param>
        /// <param name="goaway">A GOAWAY goes with the answer.</param>
        /// <param name="between">What the server does between its answer and <paramref name="behind"/>, with what takes octets of content, what sends frames, and what says how many are to come still, at the least; null: it waits for
        /// <see cref="GoOn"/> and 150 ms more.</param>
        /// <param name="behind">What it does then, on the connection's thread, everything read again.</param>
        /// <param name="end">How many octets the content's last piece has.</param>
        /// <param name="most">How many pieces of 64 KiB go before the last; 0: until one finds no room. Sixteen lie in the socket, and the client's output is empty.</param>
        /// <param name="narrow">Both sockets hold a few KiB, and the pieces before the last, of 1,000 octets each, go until the server's has no room: what is left then is less than a record of TLS's.</param>
        /// <param name="cut">The last piece never comes: the answer ends a content that is not whole.</param>
        /// <param name="held">Another request, without a content, was sent before the upload and is answered behind it; and the upload's answer comes in two parts, its end in the second.</param>
        internal Filling(bool tls, Func<UpstreamOptions, UpstreamOptions> change, bool goaway, Action<Action<int>, Action<byte[]>, Func<int>>? between, Action<H2Peer> behind, int end = 1_000, int most = 0, bool narrow = false,
            bool cut = false, bool held = false)
        {
            _most = most;
            _narrow = narrow;
            _cut = cut;
            _held = held;
            _piece = UpstreamH2Tests.Pattern(narrow ? 1_000 : 65_536);
            _end = UpstreamH2Tests.Pattern(end);
            Origin = new RawH2Origin((peer, index) =>
            {
                peer.Handshake((4, 0x7FFFFFFF));                                // SETTINGS_INITIAL_WINDOW_SIZE
                peer.AutoGrant = false;
                peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
                if (index != 1)
                {
                    peer.Respond(peer.Next().Stream, 200, "next"u8.ToArray());
                    peer.WaitForClose();
                    return;
                }

                void Fill(Func<int, int> take, Action<byte[]> send)
                {
                    _shut.Set();
                    Assert.True(_full.Wait(8_000), "the client's output never filled");
                    byte[] ping = H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]);
                    while (!_taken.Wait(most != 0 || narrow ? 8_000 : 100))
                    {
                        Assert.True(most == 0 && !narrow, "the content's end found no room though the output was empty");
                        Take(Quarter);
                        send(ping);                                             // (it brings the client to its output, however little room the socket has)
                    }

                    byte[] answer = H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders | (held ? 0 : H2Peer.EndStream), held ? 3 : 1, peer.Block((":status", "200")));
                    send(goaway ? [.. answer, .. H2Peer.Frame(H2Peer.GoAway, 0, 0, [0, 0, 0, 1, 0, 0, 0, 0])] : answer);
                    if (held)
                    {
                        Pause.AtLeast(50);                                      // (a turn of its own for the answer's end, and one for the other request's answer)
                        send(H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, 3, [.. "ok"u8]));
                        Pause.AtLeast(50);
                        send(H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders | H2Peer.EndStream, 1, peer.Block((":status", "200"))));
                    }

                    if (between is not null)
                    {
                        between(Take, send, () => _pieces * _piece.Length + _end.Length - _took);
                        return;
                    }

                    Assert.True(_on.Wait(8_000), "the test never went on");
                    Pause.AtLeast(150);

                    void Take(int octets) => _took += take(octets);             // (more than it asked for, as a rule)
                }

                if (held)
                {
                    Assert.Equal("/held", peer.Next().Pseudo(":path"));
                }

                peer.Sync();                                                    // (the client has the windows)
                if (peer.Tls is { } bridge)
                {
                    // On the bridge's own thread, which reads nothing of the client's meanwhile.
                    bridge.Run(engine => Fill(octets =>
                    {
                        int had = engine.Plain.Count;
                        bool came = engine.Pump(p => p.Plain.Count >= had + octets);
                        Assert.True(came, $"the client sent {engine.Plain.Count - had} octets more of {octets}{(engine.Ended ? ", and closed" : "")}, {_took} came before of a content of {(_pieces * _piece.Length) + _end.Length}");
                        return engine.Plain.Count - had;
                    }, frames => engine.Write(frames)));
                }
                else
                {
                    Fill(peer.ReadAhead, frames => peer.SendRaw(frames));
                }

                behind(peer);
            }, receiveBuffer: narrow ? 4_096 : 65_536, tls: tls ? _ => UpstreamH2TlsTests.Engine("h2") : null);
            _config = tls ? new HttpsClientConfig(["h2"]) : null;
            var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(Origin.Port), Flags = UpstreamAbi.MemberH2c | (tls ? UpstreamAbi.MemberTls : 0) };
            UpstreamOptions options = change(new UpstreamOptions { Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast, Tls = tls ? _config!.Pointer : null });
            int error = 0;
            Upstream = Native.UpstreamCreate(&options, &error);
            Assert.NotEqual(0, Upstream);
        }

        /// <summary>The server.</summary>
        internal RawH2Origin Origin { get; }

        /// <summary>The upstream of one member.</summary>
        internal nint Upstream { get; }

        /// <summary>The content as the server must hear it.</summary>
        internal byte[] Content
        {
            get
            {
                var content = new List<byte>();
                for (int i = 0; i < _pieces; i++)
                {
                    content.AddRange(_piece);
                }

                content.AddRange(_end);
                return [.. content];
            }
        }

        /// <summary>Sends the content until it is taken whole, and hears its answer.</summary>
        internal void Send()
        {
            StreamCall? held = _held ? _streams.Post(Upstream, "/held", pull: true) : null;
            StreamCall call = _streams.PostUpload(Upstream, "/up", length: null);
            Assert.True(SpinWait.SpinUntil(() => _shut.IsSet || Origin.Failed, 20_000), "the server never had the connection");
            if (_narrow)
            {
                int socket = OwnSocket.To(Origin.Port);
                OwnSocket.Narrow(socket);
                do
                {
                    Assert.InRange(_pieces, 0, 63);
                    Assert.Equal(0, call.Send(_piece));
                    call.WaitSent(++_pieces);
                    Pause.AtLeast(20);                                          // (it leaves the output at the end of the turn that took it)
                }
                while (!OwnSocket.IsFull(socket));
            }
            else
            {
                do
                {
                    Assert.Equal(0, call.Send(_piece));
                    _pieces++;
                }
                while (SpinWait.SpinUntil(() => call.SentPieces.Count >= _pieces, 500) && _pieces != _most);    // (a piece comes back once it lies in the output)
            }

            _full.Set();
            if (!_cut)
            {
                Assert.Equal(0, call.Send(_end, last: true));
            }

            call.WaitSent(_pieces + (_cut ? 0 : 1));
            _taken.Set();
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            if (held is not null)
            {
                Assert.Null(call.WholeBody);
                Assert.Equal(1, call.ReadToEnd(1_000));
                Assert.Equal("ok"u8.ToArray(), call.Body);
                held.WaitHead();
                Assert.Equal((0, 200), (held.HeadError, held.Status));
            }
        }

        /// <summary>A request behind it.</summary>
        /// <returns>What its answer holds.</returns>
        internal string Next()
        {
            StreamCall call = _streams.Post(Upstream, "/next", pull: true);
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            if (call.WholeBody is null)
            {
                Assert.Equal(1, call.ReadToEnd(1_000));
            }

            return call.WholeBody ?? Encoding.Latin1.GetString(call.Body);
        }

        /// <summary>Another upload over the same connection, which its caller gives up once neither the socket nor the client's output takes more of it.</summary>
        internal void GiveUpAnother()
        {
            StreamCall call = _streams.PostUpload(Upstream, "/another", length: null);
            FillWith(call, _piece, int.MaxValue);
            Assert.Equal(0, call.Cancel());
            call.WaitHead();
            Assert.Equal(Ecanceled, call.HeadError);
        }

        /// <summary>Lets the server read on, 150 ms from now.</summary>
        internal void GoOn() => _on.Set();

        /// <summary>The caller lets go of the upstream: its workers close what they have of it.</summary>
        internal void Release()
        {
            _released = true;
            Native.UpstreamDestroy(Upstream);
        }

        /// <summary>Stops the client's worker, and waits for its end.</summary>
        internal void Stop() => _streams.Dispose();

        /// <summary>Waits until the worker has nothing of the upstream any more.</summary>
        /// <returns>How long that took, in ms; -1: twenty seconds, and it has.</returns>
        internal long Gone()
        {
            var clock = Stopwatch.StartNew();
            return SpinWait.SpinUntil(() => Native.UpstreamInUse(Upstream) == 0, 20_000) ? clock.ElapsedMilliseconds : -1;
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            foreach (ManualResetEventSlim gate in new[] { _full, _taken, _on })
            {
                gate.Set();
            }

            _streams.Dispose();
            if (!_released)
            {
                Native.UpstreamDestroy(Upstream);
            }

            Origin.Dispose();
            _config?.Dispose();
        }
    }

    /// <summary>
    /// The connection closes behind the content: at once where its lifetime is over or a GOAWAY came, else when the keep-alive has run from its last octet on - and not behind the longer window that a content on its way has. A request that comes behind
    /// the end of the lifetime goes over another connection, and leaves this one its content. (Until 2026-12-25 each of these closed the connection with the content's end unsent.)
    /// </summary>
    /// <param name="what">What would close it.</param>
    /// <param name="tls">Over TLS, where records are sealed and wait as well.</param>
    [Theory]
    [InlineData(UpstreamH3Tests.Closes.Keepalive, false)]
    [InlineData(UpstreamH3Tests.Closes.Keepalive, true)]
    [InlineData(UpstreamH3Tests.Closes.Lifetime, false)]
    [InlineData(UpstreamH3Tests.Closes.LifetimeAndRequest, false)]
    [InlineData(UpstreamH3Tests.Closes.Goaway, false)]
    [InlineData(UpstreamH3Tests.Closes.Goaway, true)]
    public void SendsTheRestOfAContentBehindItsAnswer(UpstreamH3Tests.Closes what, bool tls)
    {
        Platform.RequireLinuxX64();
        byte[] heard = [];
        long closed = -1;
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(tls, o => o with
        {
            KeepaliveMs = what == UpstreamH3Tests.Closes.Keepalive ? 50u : 30_000,
            LifetimeMs = what is UpstreamH3Tests.Closes.Lifetime or UpstreamH3Tests.Closes.LifetimeAndRequest ? 50u : 0,
        }, what == UpstreamH3Tests.Closes.Goaway, null, peer =>
        {
            heard = peer.Next().Body;                               // (it throws where the connection ends in the middle of the content)
            var clock = Stopwatch.StartNew();
            peer.WaitForClose();
            closed = clock.ElapsedMilliseconds;
            over.Set();
        });
        filling.Send();
        if (what == UpstreamH3Tests.Closes.LifetimeAndRequest)
        {
            Assert.Equal("next", filling.Next());
        }

        filling.GoOn();
        Assert.True(SpinWait.SpinUntil(() => over.IsSet || filling.Origin.Failed, 30_000), "the connection stayed");
        filling.Origin.AssertNoFailures();
        Assert.Equal(UpstreamH2Tests.Digest(filling.Content), UpstreamH2Tests.Digest(heard));
        Assert.InRange(closed, 0, 4_000);                           // (UH2_LINGER_LEAST is over with the content)
        Assert.Equal(what == UpstreamH3Tests.Closes.LifetimeAndRequest ? 2 : 1, filling.Origin.Connections);
    }

    /// <summary>
    /// What has left the client's output is with the socket, and not with the server yet. A socket that is closed answers the server's next word with a reset, and drops what it still has: and this server says PING before each 32 KiB that it takes, as any
    /// that reads a content says WINDOW_UPDATE. So the connection closes in stages: its FIN goes behind the content, and what comes is read and passed over until the server closes too. (Until 2026-12-25 the server got as much as it had read by then.)
    /// </summary>
    /// <remarks>Over TLS the last of the content may be sealed already while the socket has no room for its record: nothing waits in the client's output then, and the connection stays all the same.</remarks>
    /// <param name="tls">Over TLS.</param>
    /// <param name="sealedWhole">All that is left of the content as its answer comes is one record, as long as the client makes them, of which the socket takes a part.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void SendsTheRestOfAContentToAServerThatTalks(bool tls, bool sealedWhole)
    {
        Platform.RequireLinuxX64();
        byte[] heard = [];
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(tls, o => o with { KeepaliveMs = 30_000 }, true, (take, send, left) =>
        {
            Pause.AtLeast(150);                                     // (the client has read the answer by then, and what it had sent still fills both sockets)
            TalkAndTake(take, send, left);
        }, peer =>
        {
            heard = peer.Next().Body;                               // (it throws where the connection ends in the middle of the content)
            over.Set();
            peer.WaitForClose();
        }, end: sealedWhole ? 10_900 : 1_000, narrow: sealedWhole); // (10,922 octets are a record, a frame's head among them)
        filling.Send();
        Assert.InRange(filling.Gone(), 0, 15_000);
        Assert.True(SpinWait.SpinUntil(() => over.IsSet || filling.Origin.Failed, 10_000), "the server never read the content's end");      // (over TLS its other thread closes, and this one may still be at the content then)
        filling.Origin.AssertNoFailures();
        Assert.Equal(UpstreamH2Tests.Digest(filling.Content), UpstreamH2Tests.Digest(heard));
    }

    /// <summary>Takes a content to its end, 32 KiB at a time and a PING before each.</summary>
    /// <param name="take">Takes octets.</param>
    /// <param name="send">Sends frames.</param>
    /// <param name="left">How many are to come still.</param>
    private static void TalkAndTake(Action<int> take, Action<byte[]> send, Func<int> left)
    {
        byte[] ping = H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]);
        for (int more = left(); more > 0; more = left())
        {
            send(ping);
            take(Math.Min(more, 32_768));
        }
    }

    /// <summary>What ends a connection whose content the socket has, and the server has not.</summary>
    public enum Ends
    {
        /// <summary>Its server's GOAWAY, right behind the answer.</summary>
        Goaway,

        /// <summary>Its keep-alive, 50 ms. A request that comes then goes over another connection.</summary>
        Keepalive,

        /// <summary>Its upstream has no owner any more.</summary>
        Release,

        /// <summary>Its worker stops.</summary>
        Stop,
    }

    /// <summary>A content of 1 MiB that lies in the socket whole as its answer comes: the server gets all of it, whatever ends the connection before it reads, and though it talks while it does. (In the clear its last piece is empty: a frame alone.)</summary>
    /// <param name="how">What ends it.</param>
    /// <param name="tls">Over TLS.</param>
    [Theory]
    [InlineData(Ends.Goaway, false)]
    [InlineData(Ends.Goaway, true)]
    [InlineData(Ends.Keepalive, false)]
    [InlineData(Ends.Keepalive, true)]
    [InlineData(Ends.Release, false)]
    [InlineData(Ends.Stop, false)]
    [InlineData(Ends.Stop, true)]
    public void SendsWhatTheSocketHasWhateverEndsTheConnection(Ends how, bool tls)
    {
        Platform.RequireLinuxX64();
        byte[] heard = [];
        bool goodbye = !tls;
        using var ended = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(tls, o => o with { KeepaliveMs = how == Ends.Keepalive ? 50u : 30_000 }, how == Ends.Goaway, (take, send, left) =>
        {
            Assert.True(ended.Wait(8_000), "nothing ended the connection");
            Pause.AtLeast(how == Ends.Stop ? 700 : 150);
            TalkAndTake(take, send, left);
        }, peer =>
        {
            heard = peer.Next().Body;                               // (it throws where the connection ends in the middle of the content)
            peer.WaitForClose();
            peer.Tls?.Run(engine => goodbye = engine.PeerClosed);   // (close_notify came before the FIN)
            over.Set();
        }, end: tls ? 1_000 : 0, most: 16);
        filling.Send();
        long stopped = 0;
        if (how == Ends.Keepalive)
        {
            Pause.AtLeast(300);
            Assert.Equal("next", filling.Next());
        }
        else if (how == Ends.Release)
        {
            filling.Release();
        }

        ended.Set();
        if (how == Ends.Stop)
        {
            var clock = Stopwatch.StartNew();
            filling.Stop();
            stopped = clock.ElapsedMilliseconds;
        }

        Assert.True(SpinWait.SpinUntil(() => over.IsSet || filling.Origin.Failed, 30_000), "the connection stayed");
        filling.Origin.AssertNoFailures();
        Assert.Equal(UpstreamH2Tests.Digest(filling.Content), UpstreamH2Tests.Digest(heard));
        Assert.Equal(how == Ends.Keepalive ? 2 : 1, filling.Origin.Connections);
        Assert.True(goodbye, "the client's side of TLS ended without a word");
        Assert.InRange(stopped, how == Ends.Stop ? 600 : 0, 4_500);     // (the stop waited for the content, and not to its grace's end)
    }

    /// <summary>
    /// What the server's kernel has, its program need not have read. This one answers first and reads on, and what ends the connection comes as the last of the content has just come to its socket and lies there unread. Then it pauses for longer than
    /// the client's looks are apart, says PING, and reads the rest: the connection waited for it. (Until 2026-12-27 nothing was on its way any more there, so it closed at once, and the server's next word met a reset.)
    /// </summary>
    /// <remarks>It reads on once the client has the answer. What its kernel had whole by then passes for read (uh2_content_wanted), and a client that waits for a processor may be that late: a server that read on at once met the reset in 17 of 432 rounds
    /// beside two busy loops, where the client's worker had waited for the server's own processor.</remarks>
    /// <param name="how">What ends it.</param>
    /// <param name="tls">Over TLS.</param>
    /// <param name="waits">The content's end waits in the client's output as the answer ends; else the socket has all of it.</param>
    /// <param name="held">Another request, sent before this one, is answered behind it: that says nothing of a content which came after it.</param>
    [Theory]
    [InlineData(Ends.Goaway, false, false, false)]
    [InlineData(Ends.Keepalive, false, false, false)]
    [InlineData(Ends.Keepalive, true, false, false)]
    [InlineData(Ends.Release, false, false, false)]                 // (its worker hears of that with the PING. Over TLS the octets around that PING's acknowledgment would pass for some of the content: nothing would be shown)
    [InlineData(Ends.Release, false, true, false)]
    [InlineData(Ends.Release, false, false, true)]
    [InlineData(Ends.Stop, false, false, false)]
    [InlineData(Ends.Stop, true, false, false)]
    public void WaitsForAServerThatReadsWhatItsKernelHas(Ends how, bool tls, bool waits, bool held)
    {
        Platform.RequireLinuxX64();
        for (int round = 1; !Round(); round++)
        {
            Assert.True(round < 10, "in each of ten rounds the server had read it all by then, or was away for longer than a worker that stops waits for it");
        }

        bool Round()
        {
            byte[] heard = [];
            int port = 0, unread = -1;
            long took = 0;
            using var answered = new ManualResetEventSlim();
            using var had = new ManualResetEventSlim();
            using var over = new ManualResetEventSlim();
            using var filling = new Filling(tls, o => o with { KeepaliveMs = how == Ends.Keepalive ? 1_500u : 30_000 }, false, (take, send, left) =>
            {
                Assert.True(answered.Wait(8_000), "the client never had the answer");
                int socket = OwnSocket.To(Volatile.Read(ref port));

                // Its socket is full while the client's has something unsent: one piece taken makes room. Where the client's has nothing for a moment, the library's output may have the rest yet, of which more comes than there is room for: then the
                // acknowledgment of it stays away, and it goes on. (Until that was asked in here, one of 36 passes of the suite on CI's machines waited for it for ever.)
                while (left() > 0 && (OwnSocket.NotSent(socket) > 65_536 || !SpinWait.SpinUntil(() => OwnSocket.NotSent(socket) == 0, 20) || !SpinWait.SpinUntil(() => OwnSocket.OnTheWay(socket) == 0, 500)))
                {
                    take(1);
                }

                unread = Math.Max(0, left());
                if (how == Ends.Goaway)
                {
                    send(H2Peer.Frame(H2Peer.GoAway, 0, 0, [0, 0, 0, 1, 0, 0, 0, 0]));
                }

                var since = Stopwatch.StartNew();
                had.Set();
                try
                {
                    Pause.AtLeast(how switch { Ends.Keepalive => 2_000, Ends.Stop => 600, _ => 400 });      // (a worker that stops looks after 250 ms, and after 500 again)
                    send(H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]));
                    Pause.AtLeast(20);                              // (a closed socket answers this one with a reset, and the next one fails)
                    TalkAndTake(take, send, left);
                }
                finally
                {
                    Volatile.Write(ref took, since.ElapsedMilliseconds);
                }
            }, peer =>
            {
                heard = peer.Next().Body;                           // (it throws where the connection ends in the middle of the content)
                peer.WaitForClose();
                over.Set();
            }, most: waits ? 0 : 16, held: held);
            Volatile.Write(ref port, filling.Origin.Port);
            filling.Send();
            answered.Set();
            Assert.True(SpinWait.SpinUntil(() => had.IsSet || filling.Origin.Failed, 20_000), "the server's socket never had all of it");
            var clock = Stopwatch.StartNew();
            if (how == Ends.Release)
            {
                filling.Release();
            }
            else if (how == Ends.Stop)
            {
                filling.Stop();
            }

            long stopped = clock.ElapsedMilliseconds;
            Assert.True(SpinWait.SpinUntil(() => over.IsSet || filling.Origin.Failed, 30_000), "the connection stayed");
            if (unread == 0 || (how == Ends.Stop && Volatile.Read(ref took) > 1_000))
            {
                return false;                                       // (nothing was shown: the server had read it all, or a stopping worker's second was over, on a machine that had no processor for the server)
            }

            filling.Origin.AssertNoFailures();                      // (a connection that did not wait: the server's second word met its reset)
            Assert.Equal(UpstreamH2Tests.Digest(filling.Content), UpstreamH2Tests.Digest(heard));
            Assert.Equal(1, filling.Origin.Connections);
            Assert.InRange(stopped, 0, 4_500);                      // (a stop does not wait to its grace's end)
            return true;
        }
    }

    /// <summary>
    /// The answer to a later request says that the server has read what came before it. So a connection owes a content that was answered early nothing any more: it closes at once when its server says GOAWAY, though this one keeps its own side open, for
    /// which it would wait thirty seconds else.
    /// </summary>
    [Fact]
    public void ClosesAtOnceBehindALaterAnswer()
    {
        Platform.RequireLinuxX64();
        byte[] heard = [];
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(false, o => o with { KeepaliveMs = 30_000 }, false, null, peer =>
        {
            heard = peer.Next().Body;
            H2Request next = peer.Next();
            peer.Respond(next.Stream, 200, "next"u8.ToArray());
            peer.SendGoAway(next.Stream, H2Peer.NoError);
            over.Wait(40_000);
        }, most: 16);
        filling.Send();
        filling.GoOn();
        Assert.Equal("next", filling.Next());
        Assert.InRange(filling.Gone(), 0, 5_000);
        over.Set();
        filling.Origin.AssertNoFailures();
        Assert.Equal(UpstreamH2Tests.Digest(filling.Content), UpstreamH2Tests.Digest(heard));
    }

    /// <summary>
    /// A server that has all of the content, and the client's FIN behind it, and does not close: it may be reading still, so the connection waits for it, five seconds here (UH2_LINGER_LEAST), and then goes. A worker that stops gives it one of them (UH2_PARTED_STOP).
    /// </summary>
    /// <param name="stops">The worker stops meanwhile.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WaitsForAServerThatHasAllToClose(bool stops)
    {
        Platform.RequireLinuxX64();
        using var had = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(false, o => o with { KeepaliveMs = 200 }, true, (take, send, left) =>
        {
            Pause.AtLeast(150);                                         // (the client has read the GOAWAY by then, and all of the content is still on its way)
            TalkAndTake(take, send, left);
        }, peer =>
        {
            _ = peer.Next();
            peer.WaitForClose();                                        // (the client's side of it)
            had.Set();
            over.Wait(20_000);
        }, most: 16);
        filling.Send();
        Assert.True(SpinWait.SpinUntil(() => had.IsSet || filling.Origin.Failed, 20_000), "the server never had it all");
        var clock = Stopwatch.StartNew();
        if (stops)
        {
            filling.Stop();
            Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);
        }
        else
        {
            Assert.InRange(filling.Gone(), 4_000, 9_000);
        }

        over.Set();
        filling.Origin.AssertNoFailures();
    }

    /// <summary>
    /// What is on its way behind the content alone keeps no connection: a server that read a content, short or long, and then none of the acknowledgments of 20,000 PINGs, some 340 KB, has its GOAWAY obeyed at once, and not after the 30 seconds of the
    /// keep-alive. Nor does a content that was read before its answer, with nothing behind it at all. (The last octets of the content are the empty frame that ends it.)
    /// </summary>
    /// <param name="octets">The content's length. One of 64 KiB and more is asked after as its answer ends.</param>
    /// <param name="pings">How many PINGs go with the answer.</param>
    [Theory]
    [InlineData(6, 20_000)]
    [InlineData(200_000, 20_000)]
    [InlineData(200_000, 0)]
    public void ClosesAtOnceWhereTheServerHasTheContent(int octets, int pings)
    {
        Platform.RequireLinuxX64();
        using var over = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            Assert.Equal(UpstreamH2Tests.Digest(UpstreamH2Tests.Pattern(octets)), UpstreamH2Tests.Digest(request.Body));
            peer.SendRaw([.. Enumerable.Repeat(H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]), pings).SelectMany(frame => frame)]);
            peer.Respond(request.Stream, 200, "ok"u8.ToArray());
            peer.SendGoAway(request.Stream, H2Peer.NoError);
            over.Wait(20_000);
        }, receiveBuffer: 4_096);
        using var streams = new StreamEngine(workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port, o => o with { KeepaliveMs = 30_000 });
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/", null);
            Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(octets)));
            call.WaitSent(1);
            Assert.Equal(0, call.Send([], last: true));
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            var clock = Stopwatch.StartNew();
            Assert.True(SpinWait.SpinUntil(() => Native.UpstreamInUse(upstream) == 0, 20_000), "the connection stayed");
            Assert.InRange(clock.ElapsedMilliseconds, 0, 5_000);
            over.Set();
            origin.AssertNoFailures();
        }
        finally
        {
            over.Set();
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Nor does a content that its answer cut short: nobody wants what the socket has of it, a megabyte here, so a GOAWAY closes the connection at once, though this server reads nothing.
    /// </summary>
    [Fact]
    public void ClosesAtOnceWhereTheAnswerCutTheContent()
    {
        Platform.RequireLinuxX64();
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(false, o => o with { KeepaliveMs = 30_000 }, true, (_, _, _) => over.Wait(20_000), _ => { }, most: 16, cut: true);
        filling.Send();
        long closed = filling.Gone();
        over.Set();
        Assert.InRange(closed, 0, 3_000);
        filling.Origin.AssertNoFailures();
    }

    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>Sends pieces of a content until one finds no room - half a second is long for a client that has some -, or until so many went.</summary>
    /// <param name="call">The upload.</param>
    /// <param name="piece">Each piece's octets.</param>
    /// <param name="most">How many go at the most; the last of them ends the content.</param>
    /// <returns>Whether every piece found room.</returns>
    private static bool FillWith(StreamCall call, byte[] piece, int most)
    {
        for (int pieces = 1; ; pieces++)
        {
            int sent = pieces;
            Assert.InRange(sent, 1, 500);                               // (32 MB: no socket takes so much)
            Assert.Equal(0, call.Send(piece, last: sent == most));
            if (!SpinWait.SpinUntil(() => call.SentPieces.Count >= sent, 500))
            {
                return false;
            }

            if (sent == most)
            {
                return true;
            }
        }
    }

    /// <summary>A content whose request its caller gave up, and where it was then.</summary>
    public enum GivenUp
    {
        /// <summary>The socket and the client's output are full of it, and more was to come.</summary>
        Going,

        /// <summary>The same, behind a request whose content the server has read and answered.</summary>
        GoingBehindAnother,

        /// <summary>All of it is with the socket, its end among it, and the server's side has room for a part.</summary>
        Sent,

        /// <summary>One buffer of records has all that left the client's output of it, and the socket a part of that, behind a request whose content the server has read and answered.</summary>
        Sealed,
    }

    /// <summary>
    /// Nobody waits for a content whose request was given up, wherever it lies: its connection closes at once when its server says GOAWAY, and a worker that stops does not wait for it - a program that cancels an upload to a server that has
    /// stopped reading, and then disposes its client, would stand still for five seconds. (From 2026-12-25 to the next day it did: whatever waited for the socket passed for a content that was answered.)
    /// </summary>
    /// <param name="what">What was given up.</param>
    /// <param name="tls">Over TLS, where records are sealed and wait as well.</param>
    /// <param name="stops">The client's worker stops; else the server says GOAWAY, and the keep-alive has thirty seconds.</param>
    [Theory]
    [InlineData(GivenUp.Going, false, false)]
    [InlineData(GivenUp.Going, false, true)]
    [InlineData(GivenUp.Going, true, false)]
    [InlineData(GivenUp.Going, true, true)]
    [InlineData(GivenUp.GoingBehindAnother, false, false)]
    [InlineData(GivenUp.GoingBehindAnother, false, true)]
    [InlineData(GivenUp.GoingBehindAnother, true, false)]
    [InlineData(GivenUp.GoingBehindAnother, true, true)]
    [InlineData(GivenUp.Sent, false, false)]
    [InlineData(GivenUp.Sent, false, true)]
    [InlineData(GivenUp.Sent, true, false)]
    [InlineData(GivenUp.Sent, true, true)]
    [InlineData(GivenUp.Sealed, true, false)]
    [InlineData(GivenUp.Sealed, true, true)]
    public void WaitsForNoContentThatWasGivenUp(GivenUp what, bool tls, bool stops)
    {
        Platform.RequireLinuxX64();
        bool behindAnother = what is GivenUp.GoingBehindAnother or GivenUp.Sealed;
        using var quiet = new ManualResetEventSlim();
        using var goodbye = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var config = tls ? new HttpsClientConfig(["h2"]) : null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));                            // SETTINGS_INITIAL_WINDOW_SIZE
            peer.AutoGrant = false;
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
            if (behindAnother)
            {
                H2Request first = peer.Next();
                Assert.Equal("little"u8.ToArray(), first.Body);
                peer.Respond(first.Stream, 200, "ok"u8.ToArray());
            }

            peer.Sync();                                                // (the client has the windows)
            void Rest(Action<byte[]> send)
            {
                quiet.Set();                                            // nothing reads what the client sends from now on
                Assert.True(goodbye.Wait(20_000), "nothing was given up");
                if (!stops)
                {
                    send(H2Peer.Frame(H2Peer.GoAway, 0, 0, [0, 0, 0, 3, 0, 0, 0, 0]));
                }

                over.Wait(20_000);
            }

            if (peer.Tls is { } bridge)
            {
                bridge.Run(engine => Rest(frames => engine.Write(frames)));     // (on the bridge's own thread, which would read on)
            }
            else
            {
                Rest(frames => peer.SendRaw(frames));
            }
        }, receiveBuffer: what == GivenUp.Sealed ? 4_096 : 65_536, tls: tls ? _ => UpstreamH2TlsTests.Engine("h2") : null);
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port), Flags = UpstreamAbi.MemberH2c | (tls ? UpstreamAbi.MemberTls : 0) };
        var options = new UpstreamOptions { Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast, Tls = tls ? config!.Pointer : null, KeepaliveMs = 30_000 };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.NotEqual(0, upstream);
        var streams = new StreamEngine(workers: 1);
        try
        {
            if (behindAnother)
            {
                StreamCall first = streams.PostUpload(upstream, "/first", length: null);
                Assert.Equal(0, first.Send("little"u8, last: true));
                first.WaitHead();
                Assert.Equal((0, 200), (first.HeadError, first.Status));
            }

            StreamCall call = streams.PostUpload(upstream, "/up", length: null);
            Assert.True(SpinWait.SpinUntil(() => quiet.IsSet || origin.Failed, 20_000), "the server never had the connection");
            if (what == GivenUp.Sealed)
            {
                int socket = OwnSocket.To(origin.Port);
                OwnSocket.Narrow(socket);
                Assert.Equal(0, call.Send(UpstreamH2Tests.Pattern(60_000)));
                call.WaitSent(1);
                Assert.True(SpinWait.SpinUntil(() => OwnSocket.IsFull(socket), 20_000), "the socket had room for all of it");
            }
            else
            {
                Assert.Equal(what == GivenUp.Sent, FillWith(call, UpstreamH2Tests.Pattern(65_536), what == GivenUp.Sent ? 12 : int.MaxValue));
            }

            Assert.Equal(0, call.Cancel());
            call.WaitHead();
            Assert.Equal(Ecanceled, call.HeadError);

            var clock = Stopwatch.StartNew();
            goodbye.Set();
            if (stops)
            {
                streams.Dispose();
            }
            else
            {
                Assert.True(SpinWait.SpinUntil(() => Native.UpstreamInUse(upstream) == 0, 20_000), "the connection stayed");
            }

            Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);
            over.Set();
            origin.AssertNoFailures();
        }
        finally
        {
            goodbye.Set();
            over.Set();
            streams.Dispose();
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An upload that was given up takes no other content along: one of 1 MiB that was answered before lies in the socket whole, the client's output and the rest of the socket are full of what nobody wants any more, and the server gets the
    /// first one to its end, though it talks while it reads. The octets that had no room yet go nowhere, over TLS as in the clear. Nor does the next answer, to a request without a content, make the first one's forgotten.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    /// <param name="stops">The client's worker stops; else the upstream loses its last owner.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void SendsAnAnsweredContentAheadOfOneThatWasGivenUp(bool tls, bool stops)
    {
        Platform.RequireLinuxX64();
        byte[] heard = [];
        using var ended = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(tls, o => o with { KeepaliveMs = 30_000 }, false, (take, send, left) =>
        {
            Assert.True(ended.Wait(20_000), "nothing ended the connection");
            Pause.AtLeast(300);
            TalkAndTake(take, send, left);
        }, peer =>
        {
            heard = peer.Next().Body;                                   // (it throws where the connection ends in the middle of the content)
            peer.WaitForClose();
            over.Set();
        }, most: 16, held: true);
        filling.Send();
        filling.GiveUpAnother();
        var clock = Stopwatch.StartNew();
        ended.Set();
        if (stops)
        {
            filling.Stop();
            Assert.InRange(clock.ElapsedMilliseconds, 300, 4_500);      // (it waited for the content, and not to its grace's end)
        }
        else
        {
            filling.Release();
        }

        Assert.True(SpinWait.SpinUntil(() => over.IsSet || filling.Origin.Failed, 30_000), "the connection stayed");
        filling.Origin.AssertNoFailures();
        Assert.Equal(UpstreamH2Tests.Digest(filling.Content), UpstreamH2Tests.Digest(heard));
        Assert.Equal(1, filling.Origin.Connections);
    }

    /// <summary>
    /// A server that goes on taking the content behind its answer has the time it needs, however slowly it does. This one takes 70 KB a second for seven seconds, in which the client's socket makes room for nothing more: that comes a third of
    /// its buffer at a time, some 0.9 MB. (Until 2026-12-27 the client went by what its socket took. It left the server after five seconds, UH2_LINGER_LEAST, with up to a megabyte of the content unsent, for which it had been answered.)
    /// </summary>
    [Fact]
    public void GoesOnBehindItsAnswerToAServerThatTakesItSlowly()
    {
        Platform.RequireLinuxX64();
        byte[] heard = [];
        long slowly = 0;
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(false, o => o with { KeepaliveMs = 200 }, false, (take, _, _) =>
        {
            var clock = Stopwatch.StartNew();
            while (clock.ElapsedMilliseconds < 7_000)
            {
                take(35_000);
                Pause.AtLeast(500);
            }

            slowly = clock.ElapsedMilliseconds;
        }, peer =>
        {
            heard = peer.Next().Body;                               // (it throws where the connection ends in the middle of the content)
            over.Set();
        });
        filling.Send();
        Assert.True(SpinWait.SpinUntil(() => over.IsSet || filling.Origin.Failed, 30_000), "the content never came to its end");
        filling.Origin.AssertNoFailures();
        Assert.Equal(UpstreamH2Tests.Digest(filling.Content), UpstreamH2Tests.Digest(heard));
        Assert.True(slowly >= 7_000, $"{slowly} ms: the server was not slow");
        Assert.Equal(1, filling.Origin.Connections);
    }

    /// <summary>
    /// A server that answers and takes no more of the content keeps no connection: it closes five seconds behind the last octet that went (UH2_LINGER_LEAST), however short the keep-alive is and whatever the server says meanwhile - what the client's output
    /// has, and as well what the socket has. This one takes a quarter of a megabyte after a second, and from there on says PING and reads nothing.
    /// </summary>
    /// <param name="socket">The socket has all of it, and a GOAWAY came; else the output is full.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesAServerThatTakesNoMore(bool socket)
    {
        Platform.RequireLinuxX64();
        using var last = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var filling = new Filling(false, o => o with { KeepaliveMs = 200 }, socket, (take, send, _) =>
        {
            byte[] ping = H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]);
            Pause.AtLeast(1_000);
            take(Filling.Quarter);
            send(ping);
            last.Set();
            while (!SpinWait.SpinUntil(() => over.IsSet, 300))
            {
                send(ping);
            }
        }, _ => { }, most: socket ? 16 : 0);
        filling.Send();
        Assert.True(SpinWait.SpinUntil(() => last.IsSet || filling.Origin.Failed, 20_000), "the server never took more");
        long closed = filling.Gone();
        over.Set();
        Assert.InRange(closed, 4_500, 9_000);
        filling.Origin.AssertNoFailures();
    }
}
