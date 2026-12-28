using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) on_tunnel and httpasm_upstream_tunnel_authorize: who is asked before a CONNECT goes, what becomes of the answer whenever and
/// from wherever it comes - before the callback has returned, after the dial's window ended, after a stop, twice, from two threads at once -,
/// over which connection the dial goes on after a refusal, and how who was asked hears that a dial's way is over. A .NET handler answers from its
/// thread pool, so these are its every day.
/// </summary>
public sealed class TunnelAskTests
{
    /// <summary>-EINVAL and -ECANCELED.</summary>
    private const int Einval = -22, Ecanceled = -125;

    /// <summary>Linux's errno's behind HTTPASM_ERROR_PROXY.</summary>
    private const int Eacces = 13, Econnreset = 104, Econnrefused = 111, Etimedout = 110;

    /// <summary>What a 200 to CONNECT looks like.</summary>
    private const string Opens = "HTTP/1.1 200 Connection established\r\n\r\n";

    /// <summary>What a server says, before it closes, to a client that sent no request in its time (HAProxy's words).</summary>
    private const string TimedOut = "HTTP/1.1 408 Request Time-out\r\nContent-length: 0\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";

    /// <summary>The value of a head's Proxy-Authorization, or null.</summary>
    /// <param name="head">The head.</param>
    /// <returns>It.</returns>
    private static string? ValueOf(string head)
    {
        const string name = "Proxy-Authorization: ";
        return head.Split("\r\n").SingleOrDefault(l => l.StartsWith(name, StringComparison.Ordinal))?[name.Length..];
    }

    /// <summary>A proxy that lets in who brings this value, and refuses any other with an answer of the test's own.</summary>
    /// <param name="origin">The origin's port.</param>
    /// <param name="value">The value.</param>
    /// <param name="refusal">What it says to any other; "\0" at its end: it closes then, and waits for the next CONNECT if not.</param>
    /// <returns>It.</returns>
    private static ScriptedProxy Guards(int origin, string value, string refusal) => new(hop =>
    {
        while (hop.ReadHead() is { } head)
        {
            if (ValueOf(head) == value)
            {
                hop.Send(Opens);
                hop.Relay(origin);
                return;
            }

            hop.Send(refusal.TrimEnd('\0'));
            if (refusal.EndsWith('\0'))
            {
                return;
            }
        }
    });

    // ---- the answer, whenever it comes ------------------------------------------------------------------------------------------------

    /// <summary>How a test answers a question (public: a theory's parameter).</summary>
    public enum From
    {
        /// <summary>From inside the callback.</summary>
        Inside,

        /// <summary>From another thread, which has answered before the callback returns.</summary>
        BeforeItReturns,

        /// <summary>From another thread, 100 ms after it returned.</summary>
        Later,

        /// <summary>Inside, a value; and the same number again with another value, from another thread.</summary>
        Twice,

        /// <summary>From two threads at the same moment, each with a value of its own.</summary>
        TwoThreads,
    }

    /// <summary>A question answered in each of these ways, in the clear and over HTTP/2, on epoll and io_uring alike: the dial goes on with the
    /// answer - the first, where there are two -, and one CONNECT leaves for it.</summary>
    /// <param name="from">How it is answered.</param>
    [Theory]
    [InlineData(From.Inside)]
    [InlineData(From.BeforeItReturns)]
    [InlineData(From.Later)]
    [InlineData(From.Twice)]
    [InlineData(From.TwoThreads)]
    public void TakesAnAnswerWheneverItComes(From from)
    {
        Platform.RequireLinuxX64();
        foreach (Spoken spoken in new[] { Spoken.Http1, Spoken.Http2 })
        {
            using var origin = new EchoOrigin(spoken);
            using var proxy = ScriptedProxy.Tunnels(origin.Port);
            using var engine = new H2Engine();
            var answers = new ConcurrentQueue<int>();
            var threads = new ConcurrentQueue<Thread>();
            void Answer(ulong tunnel, string value) => answers.Enqueue(TunnelUpstream.Authorize(engine.Server, tunnel, value));
            Thread Start(Action act)
            {
                var thread = new Thread(() => act()) { IsBackground = true };
                thread.Start();
                threads.Enqueue(thread);
                return thread;
            }

            using var upstream = new TunnelUpstream
            {
                Proxies = [proxy.Port], Member = origin.Member, Authorization = "Options value",
                OnTunnel = ask =>
                {
                    switch (from)
                    {
                        case From.Inside:
                            Answer(ask.Tunnel, "First one");
                            break;
                        case From.BeforeItReturns:
                            Start(() => Answer(ask.Tunnel, "First one")).Join();
                            break;
                        case From.Later:
                            Start(() =>
                            {
                                Pause.AtLeast(100);
                                Answer(ask.Tunnel, "First one");
                            });
                            break;
                        case From.Twice:
                            Answer(ask.Tunnel, "First one");
                            Start(() => Answer(ask.Tunnel, "Second one")).Join();
                            break;
                        default:
                            var both = new Barrier(2);
                            foreach (string value in new[] { "First one", "Second one" })
                            {
                                Start(() =>
                                {
                                    both.SignalAndWait();
                                    Answer(ask.Tunnel, value);
                                });
                            }

                            break;
                    }

                    return 1;
                },
            }.Open();
            for (int round = 0; round < (from == From.TwoThreads ? 20 : 2); round++)
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", $"/{round}", requestFlags: Abi.RequestClose);
                call.Wait();
                Assert.Equal((0, origin.Echo("GET", $"/{round}")), (call.Error, call.BodyText));
            }

            Assert.All(threads, t => Assert.True(t.Join(TunnelAbi.Patience)));
            Assert.All(answers, a => Assert.Equal(0, a));
            string[] values = [.. proxy.Heads.Select(h => ValueOf(h)!)];
            Assert.Equal(proxy.Connections, values.Length);                             // one CONNECT for each question
            Assert.All(values, v => Assert.True(v == "First one" || (from == From.TwoThreads && v == "Second one"), v));
            Assert.All(upstream.Asks, a => Assert.Equal(0, a.Status));
            Assert.Equal(upstream.Asks.Count, upstream.Asks.Select(a => a.Tunnel).Distinct().Count());
            Assert.Empty(upstream.Failures);
            proxy.AssertNoFailures();
            origin.AssertNoFailures();
        }
    }

    /// <summary>Nobody has a value: a callback that returns 0, and one whose answer is NULL, leave the first CONNECT as the options have it - with
    /// their value, or without any -, and a refusal standing, whatever its status. So does one that says both, a value and that none comes: what
    /// it returned counts, and the value finds nobody.</summary>
    /// <param name="value">The options' value, or null.</param>
    /// <param name="how">What the callback does: "0" returns 0; "NULL" answers NULL and returns 1; "both" answers with a value and returns 0.</param>
    [Theory]
    [InlineData(null, "0")]
    [InlineData(null, "NULL")]
    [InlineData(null, "both")]
    [InlineData("Options value", "0")]
    [InlineData("Options value", "NULL")]
    [InlineData("Options value", "both")]
    public void GoesOnWithoutAnAnswer(string? value, string how)
    {
        Platform.RequireLinuxX64();
        foreach (int status in new[] { 407, 403 })
        {
            using var proxy = Guards(1, "Never this", $"HTTP/1.1 {status} No\r\nX-Why: because\r\nContent-Length: 4\r\n\r\nno.\n");
            using var engine = new H2Engine();
            using var upstream = new TunnelUpstream
            {
                Proxies = [proxy.Port], Authorization = value, Member = UpstreamAbi.MemberH2c,
                OnTunnel = ask =>
                {
                    Assert.Equal(0, how == "0" ? 0 : TunnelUpstream.Authorize(engine.Server, ask.Tunnel, how == "NULL" ? null : "For nobody"));
                    return how == "NULL" ? 1 : 0;
                },
            }.Open();
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            Assert.Equal(-(TunnelAbi.ErrorStatus + status), call.Error);
            Assert.Equal(value, ValueOf(Assert.Single(proxy.Heads)));
            Assert.Equal([0, status], upstream.Asks.Select(a => a.Status));
            Assert.Equal("because", upstream.Asks.Last().Field("X-Why"));
            Assert.Empty(upstream.Failures);
        }
    }

    /// <summary>Answers to nobody: one that comes after the window ended, after the request was cancelled, after its tunnel opened, with a number
    /// that was never given, or from a second server's side find nothing, change nothing, and are no error - the next request goes its own
    /// way.</summary>
    [Fact]
    public void ForgetsAnAnswerNobodyWaitsFor()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var engine = new H2Engine();
        using var other = new H2Engine();
        using var asked = new SemaphoreSlim(0);
        bool quick = false;
        using var hasty = new TunnelUpstream
        {
            Proxies = [proxy.Port], Change = o => o with { ConnectTimeoutMs = 400 },
            OnTunnel = _ =>
            {
                asked.Release();
                return 1;
            },
        }.Open();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port],
            OnTunnel = ask =>
            {
                if (quick)
                {
                    Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "In time"));
                }

                asked.Release();
                return 1;
            },
        }.Open();
        ulong Asked(TunnelUpstream by)
        {
            Assert.True(asked.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken));
            return by.Asks.Last().Tunnel;
        }

        H2Call late = engine.Send(hasty.Pointer, "GET", "/late");
        ulong first = Asked(hasty);
        late.Wait();
        Assert.Equal(-(TunnelAbi.Error + Etimedout), late.Error);
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, first, "Too late"));

        H2Call cancelled = engine.Send(upstream.Pointer, "GET", "/cancelled");
        ulong second = Asked(upstream);
        Assert.Equal(0, engine.Cancel(cancelled));
        cancelled.Wait();
        Assert.Equal(Ecanceled, cancelled.Error);
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, second, "Too late"));

        quick = true;
        H2Call answered = engine.Send(upstream.Pointer, "GET", "/answered");
        ulong third = Asked(upstream);
        answered.Wait();
        Assert.Equal((0, origin.Echo("GET", "/answered")), (answered.Error, answered.BodyText));
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, third, "Once more"));
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, third + (1ul << 40), "Nobody's"));
        Assert.Equal(0, TunnelUpstream.Authorize(other.Server, third, "Elsewhere"));

        H2Call next = engine.Send(upstream.Pointer, "GET", "/next");
        next.Wait();
        Assert.Equal((0, origin.Echo("GET", "/next")), (next.Error, next.BodyText));
        Assert.Equal(["In time"], proxy.Heads.Select(ValueOf));
        Assert.Empty(upstream.Failures);
    }

    /// <summary>What an answer may not be is refused where it is given, and the question stays open: no server, no number, another server's worker;
    /// no octets, more than 1 MiB, a control character, whitespace at an end. A value of 1 MiB, HTABs and octets above ASCII within one are
    /// what a field value may have.</summary>
    [Fact]
    public void RefusesWhatIsNoAnswer()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var engine = new H2Engine(workers: 2);
        using var asked = new BlockingCollection<ulong>();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port],
            OnTunnel = ask =>
            {
                asked.Add(ask.Tunnel, TestContext.Current.CancellationToken);
                return 1;
            },
        }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        ulong tunnel = asked.Take(TestContext.Current.CancellationToken);
        Assert.InRange(tunnel & 0xFF_FFFF, 0ul, 1ul);                                   // the worker's index, in its lowest 24 bits
        Assert.Equal(Einval, TunnelUpstream.Authorize(0, tunnel, "x"));
        Assert.Equal(Einval, TunnelUpstream.Authorize(engine.Server, 0, "x"));
        Assert.Equal(Einval, TunnelUpstream.Authorize(engine.Server, tunnel & 0xFF_FFFF, "x"));
        Assert.Equal(Einval, TunnelUpstream.Authorize(engine.Server, (tunnel | 0xFF_FFFF) - 0xFF_FFFF + 2, "x"));
        foreach (string value in new[] { "", " x", "x ", "\tx", "x\t", "a\r\nX: y", "a\nb", "a\rb", "a\0b", "a\u007Fb", "\u0001", "x\u001F", new string('x', 1_048_577) })
        {
            Assert.Equal(Einval, TunnelUpstream.Authorize(engine.Server, tunnel, value));
        }

        string longest = "a\tb \u00FC\u00FF" + new string('x', 1_048_576 - 6);
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, tunnel, longest));
        call.Wait();
        Assert.Equal(0, call.Error);
        Assert.Equal(longest, ValueOf(Assert.Single(proxy.Heads)));
    }

    /// <summary>A stop while a question is open: within its grace the answer still opens the tunnel and the request is answered; once the server
    /// stopped, the request has heard -ECANCELED and an answer is refused with the same.</summary>
    [Fact]
    public void AnswersAcrossAStop()
    {
        Platform.RequireLinuxX64();
        foreach (bool inTime in new[] { true, false })
        {
            using var origin = new EchoOrigin(Spoken.Http1);
            using var proxy = ScriptedProxy.Tunnels(origin.Port);
            using var engine = new H2Engine();
            using var asked = new BlockingCollection<ulong>();
            using var upstream = new TunnelUpstream
            {
                Proxies = [proxy.Port], Change = o => o with { ConnectTimeoutMs = TunnelAbi.Patience },
                OnTunnel = ask =>
                {
                    asked.Add(ask.Tunnel, TestContext.Current.CancellationToken);
                    return 1;
                },
            }.Open();
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            ulong tunnel = asked.Take(TestContext.Current.CancellationToken);
            var stop = new Thread(() => Native.ServerStop(engine.Server)) { IsBackground = true };
            stop.Start();
            if (inTime)
            {
                Pause.AtLeast(100);                                                     // (the stop is under way: its grace is seconds)
                Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, tunnel, "In time"));
                call.Wait();
                Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
            }

            Assert.True(stop.Join(TunnelAbi.Patience), "the stop never ended");
            if (!inTime)
            {
                call.Wait();
                Assert.Equal(Ecanceled, call.Error);
            }

            Assert.Equal(Ecanceled, TunnelUpstream.Authorize(engine.Server, tunnel, "Too late"));
        }
    }

    /// <summary>Many dials ask at once on several workers, and are answered from eight threads at once, each answer behind hundreds that are for no dial: each number brings its answer to
    /// its own dial, for each CONNECT names the request's own value.</summary>
    /// <remarks>The threads go from worker to worker together, so their posts meet at one worker's stack time and again, and the later one tries once more (the loop in httpasm_upstream_tunnel_authorize). Until 2026-12-28 one thread gave all
    /// the answers, the suite took that second try once in a while, and the coverage gate had it by luck, mostly from the sweeps of failing calls.</remarks>
    [Fact]
    public void BringsEveryAnswerToItsOwnDial()
    {
        Platform.RequireLinuxX64();
        const int dials = 48, posters = 8, nobodys = 400;
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var engine = new H2Engine(workers: 4);
        using var asked = new CountdownEvent(dials);
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port],
            OnTunnel = _ =>
            {
                asked.Signal();
                return 1;
            },
        }.Open();
        H2Call[] calls = [.. Enumerable.Range(0, dials).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
        Assert.True(asked.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), $"{asked.CurrentCount} dials never asked");
        ulong[] numbers = [.. upstream.Asks.Select(a => a.Tunnel)];
        Assert.Equal(dials, numbers.Distinct().Count());
        Assert.InRange(numbers.Select(n => n & 0xFF_FFFF).Distinct().Count(), 2, 4);
        ulong[] byWorker = [.. numbers.OrderBy(n => n & 0xFF_FFFF).ThenByDescending(n => n)];     // (the number's low part names the worker; the last that asked is answered first)
        var refused = new ConcurrentQueue<int>();
        void Say(ulong number, string value)
        {
            if (TunnelUpstream.Authorize(engine.Server, number, value) is not 0 and var error)
            {
                refused.Enqueue(error);
            }
        }

        using var together = new Barrier(posters);
        Thread[] threads = [.. Enumerable.Range(0, posters).Select(p => new Thread(() =>
        {
            for (int i = p; i < dials; i += posters)
            {
                together.SignalAndWait();                                       // (eight neighbours in the order by worker: most of them at the same one)
                for (int n = 1; n <= nobodys; n++)
                {
                    Say(byWorker[i] + ((ulong)n << 40), "Nobody's");            // (no dial has had that number yet)
                }

                Say(byWorker[i], byWorker[i].ToString(CultureInfo.InvariantCulture));
            }
        }))];
        foreach (Thread thread in threads)
        {
            thread.Start();
        }

        foreach (Thread thread in threads)
        {
            Assert.True(thread.Join(TunnelAbi.Patience), "an answer was never taken");
        }

        Assert.Empty(refused);

        for (int i = 0; i < dials; i++)
        {
            calls[i].Wait();
            Assert.Equal((0, origin.Echo("GET", $"/{i}")), (calls[i].Error, calls[i].BodyText));
        }

        Assert.Equal(numbers.Order(), proxy.Heads.Select(h => ulong.Parse(ValueOf(h)!, CultureInfo.InvariantCulture)).Order());
    }

    // ---- the connection the next CONNECT takes ----------------------------------------------------------------------------------------

    /// <summary>
    /// After a refusal the next CONNECT takes the same connection where the proxy keeps it and its content ended within bounds with nothing behind it;
    /// a new one where the proxy closes, says that it will, or goes on too long: one 64 KiB of a content are read out for it. on_tunnel hears which
    /// it will be before it answers.
    /// </summary>
    /// <param name="refusal">The refusal; "\0" at its end: the proxy closes after it.</param>
    /// <param name="kept">Whether the connection is kept.</param>
    [Theory]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n", true)]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: 5\r\n\r\nagain", true)]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nagain\r\n0\r\n\r\n", true)]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nagain\r\n2\r\n!!\r\n0\r\nT: 1\r\nU: 2\r\n\r\n", true)]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n5  \r\nagain\r\n0  \r\nT: 1\r\n 2\r\n\r\n", true)]
    [InlineData("HTTP/1.0 407 No\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nno", true)]
    [InlineData("HTTP/1.1 304 Odd\r\nContent-Length: 7\r\n\r\n", true)]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: *65536*\r\n\r\n", true)]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: *65537*\r\n\r\n", false)]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n*70000*0\r\n\r\n", false)]
    [InlineData("HTTP/1.1 407 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", false)]
    [InlineData("HTTP/1.1 407 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n\0", false)]
    [InlineData("HTTP/1.0 407 No\r\nContent-Length: 2\r\n\r\nno\0", false)]
    [InlineData("HTTP/1.1 407 No\r\n\r\nuntil the end\0", false)]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: 9\r\n\r\ncut\0", false)]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: 2\r\n\r\nno and more", false)]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nmore", false)]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", false)]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad trailer\r\n\r\n", false)]
    [Requirement("RFC9110-15.5.8-1#2")]
    public void GoesOnOverTheConnectionTheProxyKeeps(string refusal, bool kept)
    {
        Platform.RequireLinuxX64();
        // "*n*" stands for a length, or a chunk, of n octets, which follow the head (a test's name is no place for them).
        string[] parts = refusal.Split('*');
        if (parts.Length == 3)
        {
            int n = int.Parse(parts[1], CultureInfo.InvariantCulture);
            refusal = parts[0].EndsWith("Content-Length: ", StringComparison.Ordinal) ? parts[0] + parts[1] + parts[2] + new string('x', n)
                : parts[0] + n.ToString("x", CultureInfo.InvariantCulture) + "\r\n" + new string('x', n) + "\r\n" + parts[2];
        }

        foreach (Spoken spoken in new[] { Spoken.Http1, Spoken.Http2 })
        {
            using var origin = new EchoOrigin(spoken);
            using var proxy = Guards(origin.Port, "The right one", refusal);
            using var engine = new H2Engine();
            using var upstream = new TunnelUpstream
            {
                Proxies = [proxy.Port], Member = origin.Member, Authorization = "A wrong one",
                OnTunnel = ask => ask.Status == 0 ? 0 : TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "The right one") == 0 ? 1 : 0,
            }.Open();
            H2Call[] calls;
            using (engine.Gather())
            {
                calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
            }

            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal((0, origin.Echo("GET", $"/{i}")), (calls[i].Error, calls[i].BodyText));
            }

            int dials = spoken == Spoken.Http1 ? 3 : 1;
            Assert.Equal(kept ? dials : 2 * dials, proxy.Connections);
            Assert.Equal(2 * dials, proxy.Heads.Count);
            TunnelAsk[] refused = [.. upstream.Asks.Where(a => a.Status != 0)];
            Assert.Equal(dials, refused.Length);
            Assert.All(refused, a => Assert.Equal(kept, a.Kept));
            Assert.Empty(upstream.Failures);
            proxy.AssertNoFailures();
            origin.AssertNoFailures();
        }
    }

    /// <summary>
    /// What waited on the connection that a refusal ended goes over to the next one with the dial, and is that one's in everything: the callers read their answers there in small pieces, and one gives its answer up in the middle.
    /// </summary>
    [Fact]
    public void ReadsOverTheConnectionThatTheDialWentOnWith()
    {
        Platform.RequireLinuxX64();
        byte[] content = Encoding.Latin1.GetBytes(new string('c', 300_000));        // (more than a stream's window: its reads open that again, over the connection)
        using var origin = new EchoOrigin(Spoken.Http2);
        using var proxy = Guards(origin.Port, "The right one", "HTTP/1.1 407 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        using var engine = new StreamEngine(1);
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = origin.Member, Authorization = "A wrong one",
            OnTunnel = ask => ask.Status == 0 ? 0 : TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "The right one") == 0 ? 1 : 0,
        }.Open();
        StreamCall[] calls = [.. Enumerable.Range(0, 4).Select(i => engine.Post(upstream.Pointer, $"/{i}", pull: true, body: content))];
        for (int i = 0; i < calls.Length; i++)
        {
            calls[i].WaitHead();                                                    // (the origin answers one after the other, each as far as its reader opens the window)
            Assert.Equal((i, 0, 200), (i, calls[i].HeadError, calls[i].Status));
            if (i == calls.Length - 1)
            {
                calls[i].Read(1_000);
                calls[i].Cancel();
                break;
            }

            Assert.Equal(1, calls[i].ReadToEnd(10_000));
            Assert.EndsWith($"/{i} {new string('c', content.Length)}", Encoding.Latin1.GetString(calls[i].Body), StringComparison.Ordinal);
        }

        Assert.Equal((2, 1), (proxy.Connections, upstream.Asks.Count(a => a.Status != 0)));
        Assert.Empty(upstream.Failures);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// A refusal's content is read out behind its head, which stays where it is for on_tunnel: with less than 1 KiB of the input's room left there, and where a trailer section does not fit
    /// behind it whole, the connection is not kept. The room is 16 KiB for a dial of HTTP/1.1's, doubled while a head does not fit, and 64 KiB for one of HTTP/2's.
    /// </summary>
    /// <param name="spoken">What the dial is for.</param>
    /// <param name="room">The input's room once the head is whole.</param>
    [Theory]
    [InlineData(Spoken.Http1, 16_384)]
    [InlineData(Spoken.Http1, 32_768)]
    [InlineData(Spoken.Http1, 65_536)]
    [InlineData(Spoken.Http2, 65_536)]
    public void KeepsAConnectionWithRoomForTheContent(Spoken spoken, int room)
    {
        Platform.RequireLinuxX64();
        const string wide = "HTTP/1.1 407 No\r\nContent-Length: 2\r\nX-Wide: ", chunked = "HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n", last = "0\r\n", end = "\r\n\r\n";
        int first = spoken == Spoken.Http1 ? 16_384 : room;                             // (the chunked refusal's head is a short one)
        var cases = new List<(string Refusal, bool Kept)>();
        foreach (int past in new[] { 0, 1 })
        {
            cases.Add((wide + new string('w', room - 1_024 + past - wide.Length - end.Length) + end + "no", past == 0));
            cases.Add((chunked + last + "T: " + new string('w', first + past - chunked.Length - "T: ".Length - end.Length) + end, past == 0));
        }

        foreach ((string refusal, bool kept) in cases)
        {
            using var origin = new EchoOrigin(spoken);
            using var proxy = Guards(origin.Port, "The right one", refusal);
            using var engine = new H2Engine();
            using var upstream = new TunnelUpstream
            {
                Proxies = [proxy.Port], Member = origin.Member, OnTunnel = ask => ask.Status == 0 ? 0 : TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "The right one") == 0 ? 1 : 0,
            }.Open();
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
            Assert.Equal((kept, kept ? 1 : 2), (upstream.Asks.Last().Kept, proxy.Connections));
            Assert.Empty(upstream.Failures);
            proxy.AssertNoFailures();
        }
    }

    /// <summary>A refusal that comes octet by octet, its content and its trailers too: read out all the same, and the connection kept.</summary>
    /// <param name="refusal">The refusal.</param>
    [Theory]
    [InlineData("HTTP/1.1 407 No\r\nVia: 1.1 p\r\nContent-Length: 5\r\n\r\nagain")]
    [InlineData("HTTP/1.1 407 No\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nagain\r\n0\r\nT: 1\r\n\r\n")]
    public void ReadsARefusalHoweverItIsCut(string refusal)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.SendCut(Encoding.Latin1.GetBytes(refusal), [.. Enumerable.Range(1, refusal.Length - 1)]);
            hop.ReadHead();
            hop.Send(Opens);
            hop.Relay(origin.Port);
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], OnTunnel = ask => ask.Status == 0 ? 0 : TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Second") == 0 ? 1 : 0,
        }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
        Assert.Equal((1, true), (proxy.Connections, upstream.Asks.Last().Kept));
        Assert.Equal([null, "Second"], proxy.Heads.Select(ValueOf));
        proxy.AssertNoFailures();
    }

    /// <summary>Three messages on one connection, as NTLM has them: the challenge of each refusal reaches the caller, and its answer the same
    /// connection.</summary>
    [Fact]
    public void HoldsTheConnectionForAnAuthenticationOfSeveralMessages()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = new ScriptedProxy(hop =>
        {
            Assert.Equal("NTLM negotiate", ValueOf(hop.ReadHead()!));
            hop.Send("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM challenge\r\nContent-Length: 0\r\n\r\n");
            Assert.Equal("NTLM authenticate", ValueOf(hop.ReadHead()!));
            hop.Send(Opens);
            hop.Relay(origin.Port);
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port],
            OnTunnel = ask =>
            {
                string? value = ask.Status == 0 ? "NTLM negotiate" : ask.Kept && ask.Field("Proxy-Authenticate") == "NTLM challenge" ? "NTLM authenticate" : null;
                return TunnelUpstream.Authorize(engine.Server, ask.Tunnel, value) == 0 ? 1 : 0;
            },
        }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
        Assert.Equal(1, proxy.Connections);
        proxy.AssertNoFailures();
    }

    /// <summary>A caller that has an answer to every refusal ends all the same: sixteen CONNECTs, and the last refusal stands.</summary>
    /// <param name="refusal">The refusal, on a kept connection or a closed one.</param>
    [Theory]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n\0")]
    public void EndsWithTheSixteenthRefusal(string refusal)
    {
        Platform.RequireLinuxX64();
        using var proxy = Guards(1, "Never this", refusal);
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], OnTunnel = ask => TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Again") == 0 ? 1 : 0 }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(-(TunnelAbi.ErrorStatus + 407), call.Error);
        Assert.Equal((16, 16), (proxy.Heads.Count, upstream.Asks.Count));
        Assert.Equal(refusal.EndsWith('\0') ? 16 : 1, proxy.Connections);
    }

    /// <summary>
    /// The window is the dial's, not a connection's: refusals that each take a while and a new connection end it on time. And a content that
    /// stalls hides no refusal: what was said is told when the time is over.
    /// </summary>
    [Fact]
    public void CountsOneWindowOverEveryConnection()
    {
        Platform.RequireLinuxX64();
        using var slow = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            Pause.AtLeast(150);
            hop.Send("HTTP/1.1 407 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [slow.Port], Change = o => o with { ConnectTimeoutMs = 500 }, OnTunnel = ask => TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Again") == 0 ? 1 : 0,
        }.Open();
        long from = Environment.TickCount64;
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(-(TunnelAbi.Error + Etimedout), call.Error);
        Assert.True(Environment.TickCount64 - from >= 450, "the window ended early");
        Assert.InRange(slow.Connections, 1, 4);                                         // (a window for each connection would see sixteen)

        using var stalls = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 407 No\r\nContent-Length: 100\r\n\r\nthis much");
            hop.ReadToEnd();
        });
        using var stalled = new TunnelUpstream { Proxies = [stalls.Port], Change = o => o with { ConnectTimeoutMs = 2_000 }, OnTunnel = ask => ask.Status == 0 ? 0 : 1 }.Open();
        H2Call told = engine.Send(stalled.Pointer, "GET", "/");
        told.Wait();
        Assert.Equal(-(TunnelAbi.ErrorStatus + 407), told.Error);                       // (the refusal had two seconds to come in: 300 ms were too few once on a loaded machine, and the time's end was told)
    }

    /// <summary>A proxy that is gone when the next CONNECT needs a new connection: the connect's error, the proxy's.</summary>
    [Fact]
    public void TellsAProxyGoneBetweenTwoConnects()
    {
        Platform.RequireLinuxX64();
        ScriptedProxy? proxy = null;
        using var once = proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 407 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [once.Port],
            OnTunnel = ask =>
            {
                if (ask.Status == 0)
                {
                    return 0;
                }

                proxy.Dispose();
                while (Listens(once.Port))
                {
                    Thread.Sleep(1);                                                    // (its accept may hold the listener for a moment more, and a connection made then is reset, not refused)
                }

                return TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Again") == 0 ? 1 : 0;
            },
        }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(-(TunnelAbi.Error + Econnrefused), call.Error);
        Assert.Empty(upstream.Failures);
    }

    /// <summary>Whether a port of 127.0.0.1 takes a connection still.</summary>
    /// <param name="port">The port.</param>
    /// <returns>False once a connection to it is refused.</returns>
    private static bool Listens(int port)
    {
        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            probe.Connect(IPAddress.Loopback, port);
            return true;
        }
        catch (SocketException e)
        {
            return e.SocketErrorCode != SocketError.ConnectionRefused;
        }
    }

    // ---- whose question it is, and how its way ended ----------------------------------------------------------------------------------

    /// <summary>
    /// Many dials on several workers, each refused twice: every question after a dial's first says which one it follows, and so does the end. The proxy says each
    /// CONNECT's value back, and the value is its question's number: what a caller began under one number (NTLM's first message) it finds again under
    /// that of the next, however the dials overlap.
    /// </summary>
    [Fact]
    public void SaysWhichQuestionEachFollows()
    {
        Platform.RequireLinuxX64();
        const int dials = 48;
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = new ScriptedProxy(hop =>
        {
            for (int refused = 0; refused < 2; refused++)
            {
                hop.Send($"HTTP/1.1 407 No\r\nX-Said: {ValueOf(hop.ReadHead()!)}\r\nContent-Length: 0\r\n\r\n");
            }

            hop.Send($"HTTP/1.1 200 Yes\r\nX-Said: {ValueOf(hop.ReadHead()!)}\r\n\r\n");
            hop.Relay(origin.Port);
        });
        using var engine = new H2Engine(workers: 4);
        static void Follows(TunnelAsk ask)
        {
            if (ask.Status != 0)
            {
                Assert.Equal(ask.Before.ToString(CultureInfo.InvariantCulture), ask.Field("X-Said"));
            }
        }

        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port],
            OnTunnel = ask =>
            {
                Follows(ask);
                return TunnelUpstream.Authorize(engine.Server, ask.Tunnel, ask.Tunnel.ToString(CultureInfo.InvariantCulture)) == 0 ? 1 : 0;
            },
            OnOver = ask =>
            {
                Follows(ask);
                return 0;
            },
        }.Open();
        H2Call[] calls = [.. Enumerable.Range(0, dials).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
        for (int i = 0; i < dials; i++)
        {
            calls[i].Wait();
            Assert.Equal((0, origin.Echo("GET", $"/{i}")), (calls[i].Error, calls[i].BodyText));
        }

        Assert.Empty(upstream.Failures);
        Assert.Equal((proxy.Connections * 3, proxy.Connections, 0), (upstream.Asks.Count, upstream.Ends.Count, upstream.Unended));
        Assert.All(upstream.Ends, e => Assert.Equal(200, e.Status));
        proxy.AssertNoFailures();
    }

    /// <summary>What ends the way of a dial (public: a theory's parameter).</summary>
    public enum End
    {
        /// <summary>The proxy opens the tunnel at once.</summary>
        Opens,

        /// <summary>It opens it with a 204 after two refusals, over a second connection.</summary>
        OpensInTheEnd,

        /// <summary>It opens it, and the connection ends before an octet of the origin's.</summary>
        OpensForNothing,

        /// <summary>on_tunnel has nothing to say to a refusal.</summary>
        Refused,

        /// <summary>The proxy closes without an answer.</summary>
        Closes,

        /// <summary>Its answer is no HTTP.</summary>
        NoHttp,

        /// <summary>It is gone when the next CONNECT needs a new connection.</summary>
        Gone,

        /// <summary>The window ends while a value is awaited.</summary>
        OutOfTime,

        /// <summary>The requests are cancelled while it is awaited.</summary>
        Cancelled,

        /// <summary>The server stops while it is awaited.</summary>
        Stopped,
    }

    /// <summary>
    /// Whatever ended it, a dial that asked anything says so once: by its last question's number, with the 2xx that opened the tunnel or a status of 0. Then nothing kept under
    /// a number is left behind, and after the server's stop nothing more is said. What the callback returns where no tunnel opened changes nothing.
    /// </summary>
    /// <param name="end">What ends it.</param>
    [Theory]
    [InlineData(End.Opens)]
    [InlineData(End.OpensInTheEnd)]
    [InlineData(End.OpensForNothing)]
    [InlineData(End.Refused)]
    [InlineData(End.Closes)]
    [InlineData(End.NoHttp)]
    [InlineData(End.Gone)]
    [InlineData(End.OutOfTime)]
    [InlineData(End.Cancelled)]
    [InlineData(End.Stopped)]
    public void SaysOnceHowAWayEnded(End end)
    {
        Platform.RequireLinuxX64();
        foreach (Spoken spoken in new[] { Spoken.Http1, Spoken.Http2 })
        {
            using var origin = new EchoOrigin(spoken);
            ScriptedProxy? gone = null;
            // The value of the n-th CONNECT of a dial is "n", as the callback below counts them.
            using var proxy = gone = new ScriptedProxy(hop =>
            {
                while (hop.ReadHead() is { } head)
                {
                    string said = ValueOf(head)!;
                    switch (end)
                    {
                        case End.Opens:
                        case End.OpensInTheEnd when said == "3":
                            hop.Send(end == End.Opens ? Opens : "HTTP/1.1 204 No Content\r\n\r\n");
                            hop.Relay(origin.Port);
                            return;
                        case End.OpensInTheEnd:
                            hop.Send($"HTTP/1.1 407 No\r\nContent-Length: 0\r\n{(said == "1" ? "" : "Connection: close\r\n")}\r\n");
                            if (said != "1")
                            {
                                return;
                            }

                            break;
                        case End.OpensForNothing:
                            hop.Send(Opens);
                            return;
                        case End.Closes:
                            return;
                        case End.NoHttp:
                            hop.Send("SSH-2.0-none\r\n\r\n");
                            return;
                        default:
                            hop.Send($"HTTP/1.1 407 No\r\nContent-Length: 0\r\n{(end == End.Gone ? "Connection: close\r\n" : "")}\r\n");
                            break;
                    }
                }
            });
            using HeldPort? nobody = end == End.Gone ? proxy.KeepPort() : null;                 // (gone, it is nobody's port, not the next server's)
            using var asked = new SemaphoreSlim(0);
            var counts = new ConcurrentDictionary<ulong, int>();
            var engine = new H2Engine();
            using var upstream = new TunnelUpstream
            {
                Proxies = [proxy.Port], Member = origin.Member,
                Change = o => o with { ConnectTimeoutMs = end is End.OutOfTime or End.Cancelled ? 500u : TunnelAbi.Patience },
                OnTunnel = ask =>
                {
                    int n = ask.Before == 0 ? 1 : counts[ask.Before] + 1;
                    counts[ask.Tunnel] = n;
                    if (n > 1 && end == End.Refused)
                    {
                        return 0;
                    }

                    if (end is End.OutOfTime or End.Cancelled or End.Stopped)
                    {
                        asked.Release();
                        return 1;
                    }

                    if (n > 1 && end == End.Gone)
                    {
                        gone.Dispose();
                    }

                    return TunnelUpstream.Authorize(engine.Server, ask.Tunnel, n.ToString(CultureInfo.InvariantCulture)) == 0 ? 1 : 0;
                },
                OnOver = ask => ask.Status == 0 ? 1 : 0,
            }.Open();
            using (engine)
            {
                H2Call[] calls;
                using (engine.Gather())
                {
                    calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
                }

                int dials = spoken == Spoken.Http1 ? 3 : 1;
                for (int i = 0; i < dials && end is End.Cancelled or End.Stopped; i++)
                {
                    Assert.True(asked.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), "a dial never asked");
                }

                if (end == End.Cancelled)
                {
                    Assert.All(calls, c => Assert.Equal(0, engine.Cancel(c)));
                }
                else if (end == End.Stopped)
                {
                    Native.ServerStop(engine.Server);
                }

                foreach (H2Call call in calls)
                {
                    call.Wait();
                    Assert.Equal(end is End.Opens or End.OpensInTheEnd, call.Error == 0);
                }

                // (a dial that is shared outlives its cancelled requests, to the end of its window)
                Assert.True(SpinWait.SpinUntil(() => upstream.Unended == 0, TunnelAbi.Patience), $"{spoken}: {upstream.Unended} ways never ended");
            }

            Assert.Empty(upstream.Failures);
            int[] statuses = [.. upstream.Ends.Select(e => e.Status)];
            Assert.Equal(upstream.Asks.Count(a => a.Before == 0), statuses.Length);
            Assert.NotEmpty(statuses);
            Assert.All(statuses, s => Assert.Equal(end switch { End.Opens or End.OpensForNothing => 200, End.OpensInTheEnd => 204, _ => 0 }, s));
        }
    }

    /// <summary>
    /// The answer that opened the tunnel is heard with its status and its fields - where a proxy proves itself (Negotiate's last token), or says what the next CONNECT needs (Digest's next
    /// nonce) -, and before anything goes into the tunnel: a proxy that did not prove itself gets nothing of the origin's TLS nor of a request, whatever the origin speaks, and
    /// the requests hear that it was refused. The next request asks anew.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    [Theory]
    [InlineData(Spoken.Http1)]
    [InlineData(Spoken.Tls)]
    [InlineData(Spoken.Http2Tls)]
    [InlineData(Spoken.Http2)]
    public void LeavesAProxyThatDidNotProveItself(Spoken spoken)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(spoken);
        int refused = 0, heard = 0;
        bool proves = false;
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            // (Octets behind the head of the one who is turned away: the fields must be told where they still lie.)
            hop.Send($"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 299 Odd\r\nProxy-Authentication-Info: nextnonce=\"n\"\r\nX-Proof: {(proves ? "right" : "wrong")}\r\nContent-Length: 7\r\n\r\n"
                + (proves ? "" : new string('x', 500)));
            if (proves)
            {
                hop.Relay(origin.Port);
                return;
            }

            Interlocked.Add(ref heard, hop.ReadToEnd());
            Interlocked.Increment(ref refused);
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = origin.Member, OriginTls = origin.Tls, OnTunnel = _ => 0,
            OnOver = ask =>
            {
                Assert.Equal((299, "nextnonce=\"n\""), (ask.Status, ask.Field("Proxy-Authentication-Info")));
                return ask.Field("X-Proof") == "right" ? 0 : 1;
            },
        }.Open();
        H2Call[] calls;
        using (engine.Gather())
        {
            calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
        }

        foreach (H2Call call in calls)
        {
            call.Wait();
            Assert.Equal(-(TunnelAbi.Error + Eacces), call.Error);
        }

        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref refused) == proxy.Connections, TunnelAbi.Patience), "a refused tunnel stayed open");
        Assert.Equal(0, heard);
        proves = true;
        H2Call next = engine.Send(upstream.Pointer, "GET", "/next");
        next.Wait();
        Assert.Equal((0, origin.Echo("GET", "/next")), (next.Error, next.BodyText));
        Assert.Equal((upstream.Asks.Count, 0), (upstream.Ends.Count, upstream.Unended));
        Assert.Empty(upstream.Failures);
        proxy.AssertNoFailures();
    }

    // ---- while an answer is awaited ---------------------------------------------------------------------------------------------------

    /// <summary>
    /// A proxy that closes, or resets, while the answer is awaited neither ends the dial nor keeps the worker busy with its hang-up; the
    /// CONNECT then goes over a new connection. And a request that another waits beside - HTTP/2's queue - is cancelled alone.
    /// </summary>
    /// <param name="reset">A reset rather than a FIN.</param>
    /// <param name="refused">After a refusal on a connection that the proxy said it keeps, rather than before a dial's first CONNECT.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void SurvivesAProxyThatClosesMeanwhile(bool reset, bool refused)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http2);
        using var closed = new ManualResetEventSlim();
        using var questioned = new ManualResetEventSlim();
        using var proxy = new ScriptedProxy(hop =>
        {
            if (hop.Number == 1)
            {
                if (refused)
                {
                    hop.ReadHead();
                    hop.Send("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n");
                }

                // It goes once the question was asked: a reset before that throws away the refusal that waits in the socket, or fails the dial itself, and then nobody would ask. (Until 2026-12-25 a pause of
                // 100 ms stood behind the refusal, and until 2026-12-26 nothing without one: on a machine without time the test waited for a question that never came.)
                questioned.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken);
                if (reset)
                {
                    hop.Reset();
                }
                else
                {
                    hop.Socket.Shutdown(SocketShutdown.Both);
                    hop.Socket.Close();
                }

                closed.Set();
                return;
            }

            hop.ReadHead();
            hop.Send(Opens);
            hop.Relay(origin.Port);
        });
        using var engine = new H2Engine();
        using var asked = new BlockingCollection<(ulong Tunnel, int Thread)>();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = UpstreamAbi.MemberH2c,
            OnTunnel = ask =>
            {
                if (refused && ask.Status == 0)
                {
                    return 0;
                }

                asked.Add((ask.Tunnel, Native.Gettid()), TestContext.Current.CancellationToken);
                questioned.Set();
                return 1;
            },
        }.Open();
        H2Call[] calls;
        using (engine.Gather())
        {
            calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
        }

        Assert.True(asked.TryTake(out (ulong Tunnel, int Thread) question, TunnelAbi.Patience, TestContext.Current.CancellationToken), "on_tunnel was never asked");
        (ulong tunnel, int thread) = question;
        Assert.True(closed.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken));
        Assert.Equal(0, engine.Cancel(calls[1]));
        calls[1].Wait();
        Assert.Equal(Ecanceled, calls[1].Error);
        long before = Ticks(thread);
        Pause.AtLeast(700);
        Assert.InRange(Ticks(thread) - before, 0, 20);                                  // (hundredths of a second: a spinning worker takes 70)
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, tunnel, "Now"));
        foreach (int i in new[] { 0, 2 })
        {
            calls[i].Wait();
            Assert.Equal((0, origin.Echo("GET", $"/{i}")), (calls[i].Error, calls[i].BodyText));
        }

        Assert.Equal(2, proxy.Connections);
        Assert.Equal("Now", ValueOf(proxy.Heads.Last()));
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// What a proxy says while the answer is awaited is no answer to the CONNECT that has not left yet (RFC 9112 9.2): its 408 (Request Timeout) to a connection over which nothing came in its time, or something behind a refusal that nobody had
    /// asked for, a 2xx even. The CONNECT goes over a new connection, as one does whose proxy only closed.
    /// </summary>
    /// <param name="refused">After a refusal on a connection that the proxy said it keeps, rather than before a dial's first CONNECT.</param>
    /// <param name="says">What it says.</param>
    /// <param name="closes">Whether it closes then.</param>
    /// <param name="tls">Whether all of it goes over TLS to the proxy.</param>
    /// <param name="value">The answer: a value, or null: none after all, and the CONNECT goes as the options have it.</param>
    [Theory]
    [InlineData(false, TimedOut, true, false, "Now")]
    [InlineData(false, TimedOut, true, true, "Now")]
    [InlineData(true, TimedOut, true, false, "Now")]
    [InlineData(true, Opens, false, false, "Now")]
    [InlineData(true, Opens, false, true, "Now")]
    [InlineData(false, "H", false, false, "Now")]
    [InlineData(false, TimedOut, true, false, null)]
    [InlineData(false, "", true, false, null)]
    [InlineData(false, "", true, true, null)]
    [Requirement("RFC9112-9.2-3#1")]
    public void TakesNothingSaidMeanwhileForAnAnswer(bool refused, string says, bool closes, bool tls, string? value)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var pki = new TlsTestPki(["proxy.test"]);
        using var question = new ManualResetEventSlim();
        using var said = new ManualResetEventSlim();
        using var proxy = new ScriptedProxy(hop =>
        {
            if (hop.Number == 1)
            {
                if (refused)
                {
                    hop.ReadHead();
                    hop.Send("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n");
                }

                Assert.True(question.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken));    // (what comes sooner is read with the refusal)
                hop.Send(says);
                if (closes)
                {
                    hop.End();
                }

                said.Set();
                hop.ReadToEnd();
                return;
            }

            hop.ReadHead();
            hop.Send(Opens);
            hop.Relay(origin.Port);
        }, tls ? pki.Server : null);
        using var proxyTls = new HttpsClientConfig();
        using var asked = new BlockingCollection<ulong>();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], ProxyTls = tls ? proxyTls : null, ProxyName = tls ? "proxy.test" : null,
            OnTunnel = ask =>
            {
                if ((refused && ask.Status == 0) || question.IsSet)
                {
                    return 0;                                                           // (nothing more is asked but where that was taken for an answer: it stands then)
                }

                asked.Add(ask.Tunnel, TestContext.Current.CancellationToken);
                question.Set();
                return 1;
            },
        }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        ulong tunnel = asked.Take(TestContext.Current.CancellationToken);
        Assert.True(said.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken));
        Pause.AtLeast(50);                                                              // (it has come by then)
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, tunnel, value));
        call.Wait();
        Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
        Assert.Equal(2, proxy.Connections);
        Assert.Equal(refused ? [null, value] : [value], proxy.Heads.Select(ValueOf));    // (nothing went over the first one any more)
        Assert.Single(upstream.Ends);
        Assert.Empty(upstream.Failures);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>A proxy that closes in the very moment the CONNECT comes, after a wait for on_tunnel's answer, had closed for the client's silence as far as anybody can tell: the same CONNECT goes once more, over a new
    /// connection, and only once.</summary>
    /// <param name="again">Whether it closes so at the second one, too: that is its failure, for that connection had waited for nobody.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SaysOnceMoreWhatMetAClose(bool again)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            if (hop.Number == 1 || again)
            {
                return;                                                                 // (closed without an octet)
            }

            hop.Send(Opens);
            hop.Relay(origin.Port);
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], OnTunnel = ask => TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Heard") == 0 ? 1 : 0,
        }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(again ? (-(TunnelAbi.Error + Econnreset), "") : (0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
        Assert.Equal(["Heard", "Heard"], proxy.Heads.Select(ValueOf));
        Assert.Single(upstream.Asks);
        Assert.Single(upstream.Ends);
        Assert.Empty(upstream.Failures);
        proxy.AssertNoFailures();
    }

    /// <summary>An answer that a proxy began and did not end is its failure, after a wait for on_tunnel's answer as well: this CONNECT it had
    /// heard, so it is not said again over a new connection, as one is that met a connection closed meanwhile.</summary>
    /// <param name="spoken">What the dial is for.</param>
    /// <param name="reset">A reset rather than a FIN.</param>
    [Theory]
    [InlineData(Spoken.Http1, false)]
    [InlineData(Spoken.Http1, true)]
    [InlineData(Spoken.Http2, false)]
    [InlineData(Spoken.Http2, true)]
    public void TellsAnAnswerCutAfterTheWait(Spoken spoken, bool reset)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(spoken);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 200 O");
            OwnSocket.AwaitRead(hop.Socket);
            Pause.AtLeast(50);
            if (reset)
            {
                hop.Reset();
            }
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = origin.Member, OnTunnel = ask => TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Heard") == 0 ? 1 : 0,
        }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(-(TunnelAbi.Error + Econnreset), call.Error);
        Assert.Equal((1, "Heard"), (proxy.Connections, ValueOf(Assert.Single(proxy.Heads))));
        Assert.Single(upstream.Asks);
        Assert.Empty(upstream.Failures);
        proxy.AssertNoFailures();
    }

    /// <summary>A thread's CPU time so far.</summary>
    /// <param name="thread">Its kernel ID.</param>
    /// <returns>User and system time, in hundredths of a second (proc(5): utime and stime, the 12th and 13th words after the name).</returns>
    private static long Ticks(int thread)
    {
        string stat = File.ReadAllText($"/proc/self/task/{thread}/stat");
        string[] words = stat[(stat.LastIndexOf(')') + 2)..].Split(' ');
        return long.Parse(words[11], CultureInfo.InvariantCulture) + long.Parse(words[12], CultureInfo.InvariantCulture);
    }

    /// <summary>The caller releases the upstream while a question is open: the dial has its own hold on it, and goes on.</summary>
    [Fact]
    public void OutlivesItsUpstreamsOwner()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var engine = new H2Engine();
        using var asked = new BlockingCollection<ulong>();
        var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Authorization = "Options value",
            OnTunnel = ask =>
            {
                asked.Add(ask.Tunnel, TestContext.Current.CancellationToken);
                return 1;
            },
        }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        ulong tunnel = asked.Take(TestContext.Current.CancellationToken);
        Native.UpstreamDestroy(upstream.Pointer);
        Pause.AtLeast(50);
        Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, tunnel, null));
        call.Wait();
        Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
        Assert.Equal("Options value", ValueOf(Assert.Single(proxy.Heads)));
    }

    /// <summary>The same questions over a proxy's TLS: a refusal on a kept connection goes on in the same TLS session, a closing one in a new
    /// one.</summary>
    /// <param name="kept">Whether the proxy keeps it.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GoesOnOverTheProxysTls(bool kept)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["proxy.test"]);
        using var origin = new EchoOrigin(Spoken.Http2Tls);
        using var proxy = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                if (ValueOf(head) == "Right")
                {
                    hop.Send(Opens);
                    hop.Relay(origin.Port);
                    return;
                }

                hop.Send($"HTTP/1.1 407 No\r\nContent-Length: 2\r\n{(kept ? "" : "Connection: close\r\n")}\r\nno");
                if (!kept)
                {
                    return;
                }
            }
        }, pki.Server);
        using var proxyTls = new HttpsClientConfig();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = origin.Member, OriginTls = origin.Tls, ProxyTls = proxyTls, ProxyName = "proxy.test",
            OnTunnel = ask => ask.Status == 0 ? 0 : Answer(ask.Tunnel),
        };
        using (var engine = new H2Engine())
        {
            server = engine.Server;
            upstream.Open();
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
        }

        Assert.Equal(kept ? 1 : 2, proxy.ServerNames.Count);
        Assert.Equal([null, "Right"], proxy.Heads.Select(ValueOf));
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>The server <see cref="GoesOnOverTheProxysTls"/>'s callback answers on: made after the callback is.</summary>
    private nint server;

    /// <summary>Answers a question of <see cref="GoesOnOverTheProxysTls"/>.</summary>
    /// <param name="tunnel">Its number.</param>
    /// <returns>1: an answer comes.</returns>
    private int Answer(ulong tunnel) => TunnelUpstream.Authorize(server, tunnel, "Right") == 0 ? 1 : 0;
}
