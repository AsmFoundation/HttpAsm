using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3e and C4g) How a client engine's worker is scheduled (upstream.asm's up_schedule): SCHED_BATCH while many requests a second come to
/// it and it is woken in time, SCHED_OTHER otherwise. Each test reads the worker's policy from /proc while requests that post the next one from
/// their own done(), on the worker, keep a rate no other thread's scheduling takes away. Alone on the machine: another test's threads on the
/// worker's CPU are what makes it leave SCHED_BATCH, whichever process they are of.
/// </summary>
[Collection(nameof(QuietCollection))]
public sealed unsafe class UpstreamSchedulingTests
{
    /// <summary>sched(7)'s SCHED_OTHER.</summary>
    private const int Other = 0;

    /// <summary>sched(7)'s SCHED_BATCH.</summary>
    private const int Batch = 3;

    /// <summary>sched(7)'s SCHED_IDLE: a policy a thread may give itself without a privilege, and no worker's own.</summary>
    private const int Idle = 5;

    /// <summary>Many requests, over each protocol, and the worker takes SCHED_BATCH; a few a second, and it is back to SCHED_OTHER with the next. Nor
    /// are many at once after a pause a rate: a hundred posted together after 50 ms of nothing find it as it was.</summary>
    /// <param name="version">11: HTTP/1.1; 20: HTTP/2; 30: HTTP/3.</param>
    [Theory]
    [InlineData(11)]
    [InlineData(20)]
    [InlineData(30)]
    public void TakesSchedBatchWhileManyRequestsCome(int version)
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/late")
            {
                Thread.Sleep(50);
            }

            x.Respond(200, "ok"u8.ToArray());
        }, workers: 2, edit: version == 30 ? quic.Options() : null);
        using H3UpstreamConfig? client = version == 30 ? new H3UpstreamConfig() : null;
        nint upstream = client?.Upstream(server.Port)
            ?? UpstreamH2Tests.Upstream(server.Port, o => { o.Members->Flags = version == 20 ? UpstreamAbi.MemberH2c : 0; return o; });
        try
        {
            using var engine = new H2Engine(workers: 1);
            H2Call one = engine.Send(upstream, "GET", "/");
            one.Wait();
            Assert.Equal((version, Other), (one.Version, one.Policy));

            // (Posted from the done() of an answer that took 50 ms: its turn takes them all as one batch, and goes by the clock of its own wake. Behind
            // H2Engine.Gather the worker would take them by the clock of before the pause.)
            H2Call[] burst = [];
            engine.Send(upstream, "GET", "/late", then: _ => burst = [.. Enumerable.Range(0, 100).Select(_ => engine.Send(upstream, "GET", "/"))]).Wait();
            Array.ForEach(burst, call => call.Wait());
            Assert.All(burst, call => Assert.Equal(Other, call.Policy));

            using (var loops = new Loops(engine.Server, upstream, 32))
            {
                loops.Until(Batch, "many requests a second");
            }

            var clock = Stopwatch.StartNew();
            int policy;
            do
            {
                Thread.Sleep(20);                                           // (some fifty a second)
                H2Call call = engine.Send(upstream, "GET", "/");
                call.Wait();
                policy = call.Policy;
            }
            while (policy != Other && clock.ElapsedMilliseconds < 10_000);
            Assert.Equal(Other, policy);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A busy thread on the worker's CPU, from its first answer on: under SCHED_BATCH each of its wakes waits for that thread's slice, so it goes back to
    /// SCHED_OTHER though as many requests come as before, and tries SCHED_BATCH again a second later. Kept waiting again it rests twice as long - not
    /// always the next time: a wake that is in time by luck halves the rest. Once the CPU is its own it stays with SCHED_BATCH, and the next time it is
    /// kept waiting it rests a second again.
    /// </summary>
    [Fact]
    public void LeavesSchedBatchWhereItIsKeptWaiting()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 2);
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        try
        {
            using var engine = new H2Engine(workers: 1);
            using var loops = new Loops(engine.Server, upstream, 128, busy: true);
            using (loops.Busy())
            {
                List<double> rests = [];
                do
                {
                    rests.Add(loops.Rest());
                    Assert.True(rests.Sum() < 40, $"no rest of two seconds: {string.Join(", ", rests.Select(r => r.ToString("F2", CultureInfo.InvariantCulture)))}");
                }
                while (rests[^1] < 1.6);
            }

            // A second. Or that and the two behind it, where the try between them, some milliseconds long, passed while this thread waited for a CPU; a rest that had stayed as long as it was would be four.
            // Two seconds are the second rest alone: the worker had left SCHED_BATCH before this thread first looked, and what was timed was the next one (CI, 2026-12-28: 2.01). A rest that was not forgotten
            // would be no shorter the next time either, so it is asked again, twice at the most.
            double rest = 0;
            for (int asked = 0; asked < 3 && rest is not ((> 0.7 and < 1.5) or (> 2.7 and < 3.5)); asked++)
            {
                loops.Holds(Batch, TimeSpan.FromMilliseconds(300), "a CPU of its own again");
                using (loops.Busy())
                {
                    rest = loops.Rest();
                }
            }

            Assert.True(rest is (> 0.7 and < 1.5) or (> 2.7 and < 3.5), $"it rested for {rest.ToString("F2", CultureInfo.InvariantCulture)} s");
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>The first late wake of an engine's life has SCHED_BATCH rest as any later one does: it is not tried again at the next look. Five engines, for
    /// a first wake on a busy CPU may also come in time by luck, and the rest is then set by that.</summary>
    [Fact]
    public void RestsFromTheFirstLateWakeOn()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 2);
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        try
        {
            for (int i = 0; i < 5; i++)
            {
                using var engine = new H2Engine(workers: 1);
                using var loops = new Loops(engine.Server, upstream, 128, busy: true);
                loops.Until(Batch, "many requests a second");
                loops.Until(Other, "a late wake");
                loops.Stays(Other, TimeSpan.FromMilliseconds(300));
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Answers that take their time are no late wakes: a server that pauses 5 ms before every hundredth keeps the worker waiting that long, with
    /// many requests a second all the same, and SCHED_BATCH stays. The wait that is timed ends after a millisecond whatever comes.</summary>
    [Fact]
    public void KeepsSchedBatchWhereTheServerTakesItsTime()
    {
        Platform.RequireLinuxX64();
        int answers = 0;
        using var server = new TestServer(x =>
        {
            if (++answers % 100 == 0)
            {
                Thread.Sleep(5);
            }

            x.Respond(200, "ok"u8.ToArray());
        }, workers: 1);
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        try
        {
            using var engine = new H2Engine(workers: 1);
            using var loops = new Loops(engine.Server, upstream, 200);
            loops.Holds(Batch, TimeSpan.FromMilliseconds(300), "answers that take their time");
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Deadlines are met under SCHED_BATCH as ever: a hundred requests nobody answers, each with a millisecond more to wait than the one before, fail
    /// when they should beside the many that are answered. As long as one of them is that near, no wait is cut short to be timed: it is as short by itself.</summary>
    [Fact]
    public void MeetsItsDeadlinesUnderSchedBatch()
    {
        Platform.RequireLinuxX64();
        const int First = 100;
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 2);
        using var mute = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        mute.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        mute.Listen(256);                                                   // (connections wait in its queue, which nobody reads)
        int port = ((IPEndPoint)mute.LocalEndPoint!).Port;
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        nint[] silent = [.. Enumerable.Range(0, 100).Select(i => UpstreamH2Tests.Upstream(port, o =>
        {
            o.Members->Flags = 0;
            o.ResponseTimeoutMs = (uint)(First + i);
            return o;
        }))];
        try
        {
            using var engine = new H2Engine(workers: 1);
            using var loops = new Loops(engine.Server, upstream, 32);
            loops.Until(Batch, "many requests a second");
            var clock = Stopwatch.StartNew();
            long[] ended = new long[silent.Length];
            H2Call[] calls = [.. silent.Select((nowhere, i) => engine.Send(nowhere, "GET", "/", then: _ => ended[i] = clock.ElapsedMilliseconds))];
            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal(-110, calls[i].Error);                         // (-ETIMEDOUT)
                Assert.InRange(ended[i], First + i - 10, First + i + 2_000);   // (the worker's clock steps by up to 4 ms; a shared machine may be late)
            }
        }
        finally
        {
            Array.ForEach(silent, Native.UpstreamDestroy);
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A worker with nothing to do sleeps, under SCHED_BATCH too: only a wait in ten milliseconds is cut short to be timed, and only after
    /// something happened. Every wait cut short would wake an idle client a thousand times a second for as long as it lives.</summary>
    [Fact]
    public void SleepsUnderSchedBatchWhenNothingHappens()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 2);
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        try
        {
            using var engine = new H2Engine(workers: 1);
            for (var clock = Stopwatch.StartNew();;)
            {
                using var loops = new Loops(engine.Server, upstream, 32);
                loops.Until(Batch, "many requests a second");
                loops.End();
                Thread.Sleep(50);                                           // (the connection's last acknowledgments are behind it)
                long before = loops.Wakes;
                Thread.Sleep(300);
                long wakes = loops.Wakes - before;
                if (loops.Policy == Batch)                                  // (else the loops' last wait was late, and the idle worker is under SCHED_OTHER)
                {
                    Assert.InRange(wakes, 0, 20);
                    return;
                }

                Assert.True(clock.ElapsedMilliseconds < 30_000, "never idle under SCHED_BATCH");
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>An engine stopped while its worker ran under SCHED_BATCH, and started again: its worker is another thread, under SCHED_OTHER as any,
    /// and takes SCHED_BATCH by itself.</summary>
    [Fact]
    public void TakesSchedBatchAgainAfterARestart()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 2);
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        try
        {
            using var engine = new H2Engine(workers: 1);
            for (int start = 0; start < 2; start++)
            {
                // Stopped under SCHED_BATCH: a last wait that came late would have it stop under SCHED_OTHER, and the second start say nothing.
                for (int policy = Other; policy != Batch;)
                {
                    using var loops = new Loops(engine.Server, upstream, 32);
                    loops.Until(Batch, $"start {start}'s many requests");
                    loops.End();
                    policy = loops.Policy;
                }

                Native.ServerStop(engine.Server);
                Assert.Equal(0, Native.ServerStart(engine.Server));
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A worker inherits the policy of the thread that starts its server: one the program chose is the program's, and is neither left for
    /// SCHED_BATCH, however many requests come, nor, where it is SCHED_BATCH, for SCHED_OTHER when few do.</summary>
    /// <param name="policy">The policy: SCHED_IDLE, which a kernel lets nobody leave without a privilege anyway, or SCHED_BATCH, which anyone may.</param>
    [Theory]
    [InlineData(Idle)]
    [InlineData(Batch)]
    public void KeepsThePolicyItsProgramGave(int policy)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 2);
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        H2Engine? engine = null;
        var starter = new Thread(() =>
        {
            int priority = 0;
            Assert.Equal(0, SchedSetScheduler(0, policy, &priority));
            engine = new H2Engine(workers: 1);
        });
        starter.Start();
        starter.Join();
        try
        {
            using (engine)
            {
                using (var loops = new Loops(engine!.Server, upstream, 32))
                {
                    loops.Until(policy, "the starter's policy");
                    loops.Stays(policy, TimeSpan.FromMilliseconds(500));
                }

                for (int i = 0; i < 5; i++)
                {
                    Thread.Sleep(20);
                    H2Call few = engine.Send(upstream, "GET", "/");
                    few.Wait();
                    Assert.Equal(policy, few.Policy);
                }
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A server that listens never runs under SCHED_BATCH, whatever is posted to it: its workers answer clients.</summary>
    [Fact]
    public void LeavesAListeningServersWorkerAsItIs()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 2);
        nint upstream = UpstreamH2Tests.Upstream(server.Port);
        try
        {
            using var forwards = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 1);
            using var loops = new Loops(forwards.Pointer, upstream, 32);
            loops.Until(Other, "its policy");
            loops.Stays(Other, TimeSpan.FromMilliseconds(500));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>int sched_setscheduler(pid_t pid, int policy, const struct sched_param *param).</summary>
    /// <param name="pid">The thread (0: the caller).</param>
    /// <param name="policy">SCHED_*.</param>
    /// <param name="priority">sched_param's one field: 0 for the policies here.</param>
    /// <returns>0, or -1.</returns>
    [DllImport("libc.so.6", EntryPoint = "sched_setscheduler")]
    private static extern int SchedSetScheduler(int pid, int policy, int* priority);

    /// <summary>int sched_setaffinity(pid_t pid, size_t cpusetsize, const cpu_set_t *mask).</summary>
    /// <param name="pid">The thread (0: the caller).</param>
    /// <param name="size">The mask's octets.</param>
    /// <param name="mask">The CPUs, a bit each.</param>
    /// <returns>0, or -1.</returns>
    [DllImport("libc.so.6", EntryPoint = "sched_setaffinity")]
    private static extern int SchedSetAffinity(int pid, nuint size, ulong* mask);

    /// <summary>int sched_getcpu(void).</summary>
    /// <returns>The CPU the caller runs on.</returns>
    [DllImport("libc.so.6", EntryPoint = "sched_getcpu")]
    private static extern int SchedGetCpu();

    /// <summary>The calling thread on one CPU alone.</summary>
    /// <param name="cpu">The CPU (1,024 at most, cpu_set_t's).</param>
    private static void Pin(int cpu)
    {
        ulong* mask = stackalloc ulong[16];
        mask[cpu / 64] = 1UL << (cpu % 64);
        Assert.Equal(0, SchedSetAffinity(0, 128, mask));
    }

    /// <summary>Requests in flight for as long as it lives, each posting the next from its done(), and the eye on the one worker they run on.</summary>
    private sealed class Loops : IDisposable
    {
        /// <summary>The server whose worker takes the posts.</summary>
        private readonly nint server;

        /// <summary>Where they go.</summary>
        private readonly nint upstream;

        /// <summary>This object, done()'s context.</summary>
        private GCHandle self;

        /// <summary>The worker is pinned to the CPU it is met on, and a thread that never sleeps joins it there at once.</summary>
        private readonly bool busy;

        /// <summary>That thread, until <see cref="Busy"/> gives it away.</summary>
        private volatile IDisposable? hog;

        /// <summary>The worker's thread id, once met.</summary>
        private volatile int worker;

        /// <summary>The CPU it is pinned to.</summary>
        private volatile int cpu = -1;

        /// <summary>Set to let every request be its loop's last.</summary>
        private volatile bool ending;

        /// <summary>The loops that go on.</summary>
        private int running;

        /// <summary>What went wrong on the worker, for the test's thread to throw.</summary>
        private volatile string? failure;

        /// <summary>Starts the loops and waits until the worker is known.</summary>
        /// <param name="server">The server.</param>
        /// <param name="upstream">The upstream.</param>
        /// <param name="count">How many requests are in flight.</param>
        /// <param name="busy">Keeps the worker on one CPU, and that CPU busy from its first answer on, until <see cref="Busy"/>'s result is
        /// disposed.</param>
        public Loops(nint server, nint upstream, int count, bool busy = false)
        {
            (this.server, this.upstream, this.busy) = (server, upstream, busy);
            self = GCHandle.Alloc(this);
            running = count;
            for (int i = 0; i < count; i++)
            {
                Post();
            }

            Await(() => worker != 0, "the worker");
        }

        /// <summary>The worker's policy now, as /proc says (its 41st field, the 39th behind the name's parenthesis).</summary>
        public int Policy
        {
            get
            {
                string stat = File.ReadAllText($"/proc/self/task/{worker}/stat");
                return int.Parse(stat[(stat.LastIndexOf(')') + 2)..].Split(' ')[38], CultureInfo.InvariantCulture);
            }
        }

        /// <summary>How many times the worker has gone to sleep and been woken since it started, as /proc says.</summary>
        public long Wakes => long.Parse(File.ReadLines($"/proc/self/task/{worker}/status")
            .First(line => line.StartsWith("voluntary_ctxt_switches:", StringComparison.Ordinal)).Split(':')[1], CultureInfo.InvariantCulture);

        /// <summary>Waits until the worker runs under a policy.</summary>
        /// <param name="policy">The policy.</param>
        /// <param name="why">What brings it there, for the failure.</param>
        public void Until(int policy, string why) => Await(() => Policy == policy, $"policy {policy} for {why}, not {Policy}");

        /// <summary>The worker runs under a policy for some time, whenever looked at.</summary>
        /// <param name="policy">The policy.</param>
        /// <param name="time">How long.</param>
        public void Stays(int policy, TimeSpan time)
        {
            for (var clock = Stopwatch.StartNew(); clock.Elapsed < time;)
            {
                Assert.Equal(policy, Policy);
            }

            Assert.Null(failure);
        }

        /// <summary>Waits until the worker has run under a policy for some time on end: what else runs on this machine may take its CPU meanwhile, and it
        /// then begins anew.</summary>
        /// <param name="policy">The policy.</param>
        /// <param name="time">How long on end.</param>
        /// <param name="why">What brings it there, for the failure.</param>
        public void Holds(int policy, TimeSpan time, string why)
        {
            var since = Stopwatch.StartNew();
            Await(() =>
            {
                if (Policy != policy)
                {
                    since.Restart();
                }

                return since.Elapsed >= time;
            }, $"policy {policy} held for {why}");
        }

        /// <summary>The next time the worker leaves SCHED_BATCH: how long it is under SCHED_OTHER until it takes SCHED_BATCH again.</summary>
        /// <returns>Seconds.</returns>
        public double Rest()
        {
            Await(() => Policy == Batch, "SCHED_BATCH");
            Await(() => Policy == Other, "SCHED_BATCH left");
            var clock = Stopwatch.StartNew();
            Await(() => Policy == Batch, "SCHED_BATCH tried again");
            return clock.Elapsed.TotalSeconds;
        }

        /// <summary>A thread that never sleeps on the worker's CPU, until the result is disposed: the one there since the start, or a new one.</summary>
        /// <returns>What ends it.</returns>
        public IDisposable Busy()
        {
            IDisposable thread = hog ?? new BusyThread(cpu);
            hog = null;
            return thread;
        }

        /// <summary>Ends the loops and waits for their last answers: from then on the worker has nothing to do.</summary>
        public void End()
        {
            ending = true;
            SpinWait.SpinUntil(() => Volatile.Read(ref running) == 0, 20_000);
        }

        /// <summary>Ends the loops: the server and the upstream are the caller's again.</summary>
        public void Dispose()
        {
            End();
            hog?.Dispose();
            if (self.IsAllocated)
            {
                self.Free();
            }
        }

        /// <summary>Waits for something without sleeping long: a try of SCHED_BATCH on a busy CPU lasts milliseconds.</summary>
        /// <param name="condition">What.</param>
        /// <param name="what">Its name, for the failure.</param>
        private void Await(Func<bool> condition, string what)
        {
            for (var clock = Stopwatch.StartNew(); !condition(); Thread.Yield())
            {
                Assert.True(failure is null, failure);
                Assert.True(clock.ElapsedMilliseconds < 30_000, $"waited 30 s for {what}");
            }
        }

        /// <summary>Posts one GET. From the test's thread at first, then from done().</summary>
        private void Post()
        {
            fixed (byte* text = "GET/loop.test"u8)
            {
                var request = new HttpRequest { Method = text, MethodLength = 3, Target = text + 3, TargetLength = 1, Authority = text + 4, AuthorityLength = 9 };
                int result = Native.UpstreamPost(server, upstream, &request, null, 0,
                    (nint)(delegate* unmanaged[Cdecl]<nint, nint, ClientResponse*, int, void>)&OnDone, GCHandle.ToIntPtr(self));
                if (result != 0)
                {
                    failure = $"httpasm_upstream_post: {result}";
                    Interlocked.Decrement(ref running);
                }
            }
        }

        /// <summary>done(), on the worker: notes the worker, gives it its one CPU and company there, once, and posts the loop's next request.</summary>
        /// <param name="context">The loops.</param>
        /// <param name="exchange">None.</param>
        /// <param name="response">The answer, or null.</param>
        /// <param name="error">0, or the failure.</param>
        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static void OnDone(nint context, nint exchange, ClientResponse* response, int error)
        {
            var loops = (Loops)GCHandle.FromIntPtr(context).Target!;
            if (loops.worker == 0)
            {
                if (loops.busy)
                {
                    loops.cpu = SchedGetCpu();
                    Pin(loops.cpu);
                    loops.hog = new BusyThread(loops.cpu);
                }

                loops.worker = Native.Gettid();
            }

            if (error != 0)
            {
                loops.failure = $"a request failed: {error}";
            }

            if (error != 0 || loops.ending)
            {
                Interlocked.Decrement(ref loops.running);
                return;
            }

            loops.Post();
        }
    }

    /// <summary>A thread that spins on one CPU.</summary>
    private sealed class BusyThread : IDisposable
    {
        /// <summary>The thread.</summary>
        private readonly Thread thread;

        /// <summary>Set to end it.</summary>
        private volatile bool stop;

        /// <summary>Starts it, and returns once it spins.</summary>
        /// <param name="cpu">The CPU.</param>
        public BusyThread(int cpu)
        {
            using var started = new ManualResetEventSlim();
            thread = new Thread(() =>
            {
                Pin(cpu);
                started.Set();
                while (!stop)
                {
                }
            }) { IsBackground = true };
            thread.Start();
            started.Wait();
        }

        /// <summary>Ends it.</summary>
        public void Dispose()
        {
            stop = true;
            thread.Join();
        }
    }
}
