// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Globalization;
using System.Text;
using System.Text.Json;

namespace HttpAsm.Tests;

/// <summary>
/// The controllers measured on the simulator (M4 step 5e; the architecture: "the default is the best across the grid of
/// bandwidth, round trip, loss and competing traffic"): every configuration of controller and slow start over a grid of
/// bottleneck rates, round trips, loss rates and competition, each cell on a few seeds. Run only on demand - it takes
/// minutes, and its numbers are a decision's evidence, not a pass or fail: <c>HTTPASM_QUIC_GRID=&lt;folder&gt;</c> names
/// where the runs (runs.jsonl, a line each) and the summary (summary.md) go, <c>HTTPASM_QUIC_GRID_SET</c> picks the grid
/// (quick: a corner of it, one seed - a look while building; full: the decision's; pacing: shallow and one-BDP queues at
/// 10 and 100 Mbit/s, alone and in pairs - the pacer's quantum, run once per library built with each quantum; burst: the
/// pacer's burst limit (M4 step 10), shallow and one-BDP queues at 100 Mbit/s and 1 Gbit/s over 0.2, 2 and 20 ms, alone and in
/// pairs, the default configuration alone - run once per library built with each limit).
/// </summary>
/// <remarks>
/// A run's numbers: each flow's steady goodput (its octets delivered between two marks - after slow start and the
/// first competition settled - over the time between them), the bottleneck's mean and largest queueing delay, its drops,
/// the senders' overhead (octets sent over octets delivered); and, on cells without competition, the time a 1 MiB
/// transfer takes from the client's start (slow start's cost: the handshake, the climb, its overshoot). Everything is
/// deterministic: the same build gives the same numbers.
/// </remarks>
public sealed unsafe class QuicNetGrid
{
    /// <summary>A megabit per second.</summary>
    private const ulong Mbps = 1_000_000;

    /// <summary>The datagrams' size on these links (config.mtu 1,228: 1,200-octet datagrams, no search).</summary>
    private const ulong Mds = 1200;

    /// <summary>Every side's config.flight: past any window the grid's paths allow (100 Mbit/s over 160 ms with a queue of
    /// four bandwidth-delay products holds 10 MB: 8,334 datagrams), so the controllers - not the ring of sent records -
    /// decide what is in flight. (The default 256 holds 307,200 octets: 30 Mbit/s over 80 ms.)</summary>
    private const uint Flight = 16_384;

    /// <summary>One configuration measured: config.cc and config.slow_start, and its label.</summary>
    /// <param name="Cc">config.cc.</param>
    /// <param name="SlowStart">config.slow_start.</param>
    /// <param name="Label">How the summary names it.</param>
    private sealed record Config(uint Cc, uint SlowStart, string Label);

    /// <summary>One cell of the grid.</summary>
    /// <param name="Rate">The bottleneck's rate, bits per second.</param>
    /// <param name="Rtt">The round trip's propagation, microseconds.</param>
    /// <param name="Loss">The bottleneck's random loss (the downlink's).</param>
    /// <param name="Buffer">The bottleneck's queue in bandwidth-delay products (16 datagrams at least): 1 the classic
    /// rule of thumb, 4 a deep buffer - where a slow start's overshoot lands, and what HyStart++ is for -, 0 the shallow
    /// floor alone (16 datagrams: where a pacer's bursts show).</param>
    /// <param name="Competition">alone; pair (a second flow of the same configuration); vs NewReno; vs CUBIC (a second flow
    /// of that controller with its own slow start).</param>
    private sealed record Cell(ulong Rate, ulong Rtt, double Loss, int Buffer, string Competition);

    /// <summary>The four configurations: each controller with each slow start.</summary>
    private static readonly Config[] Configs =
    [
        new(QuicCc.NewReno, QuicCc.StandardSlowStart, "NewReno"),
        new(QuicCc.NewReno, QuicCc.HyStart, "NewReno+HyStart++"),
        new(QuicCc.Cubic, QuicCc.StandardSlowStart, "CUBIC (standard slow start)"),
        new(QuicCc.Cubic, QuicCc.HyStart, "CUBIC+HyStart++"),
    ];

    /// <summary>The cells of a set, its seeds and the configurations it measures.</summary>
    /// <param name="set">quick, pacing, burst or full (any other name: full).</param>
    /// <returns>The cells, the seeds and the configurations: every one of <see cref="Configs"/>, but under burst the
    /// library's default alone (CUBIC with HyStart++, chosen by 5e's full grid) - the pacer's burst limit is the same
    /// under every controller, and a gigabit cell is minutes of simulation a configuration.</returns>
    private static (List<Cell> Cells, int[] Seeds, Config[] Configs) Grid(string set)
    {
        (ulong[] rates, ulong[] rtts, double[] losses, int[] buffers, string[] competition, int[] seeds) = set switch
        {
            "quick" => (new[] { 10 * Mbps, 50 * Mbps }, new[] { 20_000UL, 80_000UL }, new[] { 0, 0.01 }, new[] { 1, 4 },
                new[] { "alone" }, new[] { 1 }),
            "pacing" => (new[] { 10 * Mbps, 100 * Mbps }, new[] { 10_000UL, 40_000UL }, new[] { 0.0 }, new[] { 0, 1 },
                new[] { "alone", "pair" }, new[] { 1, 2 }),
            // (Above 100 Mbit/s, where 1 ms of a pacing rate passes the initial window and a larger limit would differ:
            // the shallow floor shows what a burst past a queue costs, one BDP what it does not.)
            "burst" => (new[] { 100 * Mbps, 1000 * Mbps }, new[] { 200UL, 2_000UL, 20_000UL }, new[] { 0.0 }, new[] { 0, 1 },
                new[] { "alone", "pair" }, new[] { 1, 2 }),
            _ => (new[] { 5 * Mbps, 20 * Mbps, 100 * Mbps }, new[] { 10_000UL, 40_000UL, 160_000UL }, new[] { 0, 0.001, 0.01 },
                new[] { 1, 4 }, new[] { "alone", "pair", "vs NewReno", "vs CUBIC" }, new[] { 1, 2, 3 }),
        };
        Config[] configs = set == "burst" ? [Configs.Single(c => c.Cc == QuicCc.Cubic && c.SlowStart == QuicCc.HyStart)] : Configs;
        List<Cell> cells = [];
        foreach (ulong rate in rates)
        {
            foreach (ulong rtt in rtts)
            {
                foreach (double loss in losses)
                {
                    foreach (int buffer in buffers)
                    {
                        foreach (string c in competition)
                        {
                            cells.Add(new Cell(rate, rtt, loss, buffer, c));
                        }
                    }
                }
            }
        }

        return (cells, seeds, configs);
    }

    /// <summary>
    /// Runs the grid when <c>HTTPASM_QUIC_GRID</c> names a folder (skipped otherwise): every configuration on every cell and
    /// seed, a line per run in runs.jsonl, and summary.md - per configuration, the steady goodput as a share of the best
    /// configuration's in each cell (their geometric mean across cells the score), the queueing delay, the losses, the
    /// competition's shares and the 1 MiB transfer's time.
    /// </summary>
    [Fact]
    public void Measures()
    {
        string? folder = Environment.GetEnvironmentVariable("HTTPASM_QUIC_GRID");
        if (string.IsNullOrEmpty(folder))
        {
            Assert.Skip("the controllers' measurement runs on demand: set HTTPASM_QUIC_GRID to a folder");
        }

        Platform.RequireLinuxX64();
        string set = Environment.GetEnvironmentVariable("HTTPASM_QUIC_GRID_SET") ?? "quick";
        Directory.CreateDirectory(folder);
        (List<Cell> cells, int[] seeds, Config[] configs) = Grid(set);
        using var world = new QuicWorld();
        using var runs = new StreamWriter(Path.Combine(folder, "runs.jsonl"));
        var results = new List<(Cell Cell, Config Config, int Seed, Run Run)>();
        foreach (Cell cell in cells)
        {
            foreach (Config config in configs)
            {
                foreach (int seed in seeds)
                {
                    Run run = Steady(world, cell, config, seed);
                    if (cell.Competition == "alone")
                    {
                        run = run with { Startup = Startup(world, cell, config, seed) };
                    }

                    results.Add((cell, config, seed, run));
                    runs.WriteLine(JsonSerializer.Serialize(new
                    {
                        rate = cell.Rate, rtt = cell.Rtt, loss = cell.Loss, buffer = cell.Buffer, competition = cell.Competition,
                        config = config.Label,
                        seed, goodput = run.Goodput, other = run.Other, queueMean = run.QueueMean, queueMax = run.QueueMax,
                        drops = run.Drops, overhead = run.Overhead, startup = run.Startup, failure = run.Failure,
                        wakeups = run.Wakeups,
                    }));
                    runs.Flush();
                }
            }
        }

        File.WriteAllText(Path.Combine(folder, "summary.md"), Summarize(set, results, configs));
    }

    /// <summary>A run's numbers.</summary>
    /// <param name="Goodput">The measured flow's steady goodput, bits per second.</param>
    /// <param name="Other">The competing flow's (0: none).</param>
    /// <param name="QueueMean">The bottleneck's mean queueing delay, microseconds.</param>
    /// <param name="QueueMax">Its largest, microseconds.</param>
    /// <param name="Drops">The bottleneck's drops (the full queue's and the wire's).</param>
    /// <param name="Overhead">The measured flow's sender's octets sent over the octets delivered (1: nothing sent twice).</param>
    /// <param name="Startup">The 1 MiB transfer's time on an idle path, microseconds (0: not measured).</param>
    /// <param name="Failure">A flow's failure, or null.</param>
    /// <param name="Wakeups">The measured flow's sender's timer wakeups per second between the marks (the pacer's releases
    /// above all: the CPU side of its quantum).</param>
    private sealed record Run(double Goodput, double Other, double QueueMean, double QueueMax, long Drops, double Overhead,
        double Startup, string? Failure, double Wakeups = 0);

    /// <summary>The marks a steady run measures between: from max(3 s, 25 round trips) after the start to 10 s or 60 round
    /// trips later, whichever is longer - slow start and the second flow's arrival (at a quarter of the first mark) are
    /// behind.</summary>
    /// <param name="cell">The cell.</param>
    /// <returns>The marks, microseconds after the network's start.</returns>
    private static (ulong From, ulong To) Marks(Cell cell)
    {
        ulong from = Math.Max(3_000_000, 25 * cell.Rtt);
        return (from, from + Math.Max(10_000_000, 60 * cell.Rtt));
    }

    /// <summary>The cell's network: the downlink its bottleneck (a queue of the cell's bandwidth-delay products, 16 datagrams
    /// at least; the cell's random loss), the uplink as fast and lossless.</summary>
    /// <param name="cell">The cell.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The network, no flows yet.</returns>
    private static QuicNet Network(Cell cell, int seed)
    {
        ulong bdp = cell.Rate / 8 * cell.Rtt / 1_000_000;
        ulong buffer = Math.Max((ulong)cell.Buffer * bdp, 16 * Mds);
        var down = new QuicNetLink { Rate = cell.Rate, Buffer = buffer, Delay = cell.Rtt / 2, Loss = cell.Loss };
        var up = new QuicNetLink { Rate = cell.Rate, Buffer = 4 * buffer, Delay = cell.Rtt / 2 };
        return new QuicNet(seed, down, up);
    }

    /// <summary>
    /// The steady run: the configuration's flow downloading - and, by the cell's competition, a second flow from a quarter
    /// of the first mark - each with more octets than the run can carry; each flow's octets delivered read at both marks.
    /// </summary>
    /// <param name="world">The certificates.</param>
    /// <param name="cell">The cell.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>Its numbers.</returns>
    private static Run Steady(QuicWorld world, Cell cell, Config config, int seed)
    {
        (ulong from, ulong to) = Marks(cell);
        ulong octets = (cell.Rate / 8 * (to / 1_000_000 + 2)) + (8UL << 20);
        using QuicNet net = Network(cell, seed);
        QuicNetFlow main = net.Add(world, new QuicNetWork(octets), server: c =>
        {
            c->Cc = config.Cc;
            c->SlowStart = config.SlowStart;
        }, flight: Flight);
        QuicNetFlow? other = cell.Competition switch
        {
            "pair" => net.Add(world, new QuicNetWork(octets, Start: from / 4), server: c =>
            {
                c->Cc = config.Cc;
                c->SlowStart = config.SlowStart;
            }, flight: Flight),
            "vs NewReno" => net.Add(world, new QuicNetWork(octets, Start: from / 4), server: c => c->Cc = QuicCc.NewReno,
                flight: Flight),
            "vs CUBIC" => net.Add(world, new QuicNetWork(octets, Start: from / 4), server: c => c->Cc = QuicCc.Cubic,
                flight: Flight),
            _ => null,
        };
        net.Run(() => net.Now >= QuicNet.Start + from, from + 1);
        ulong mainFrom = main.Received;
        ulong otherFrom = other?.Received ?? 0;
        long wakeupsFrom = main.SenderWakeups;
        net.Run(() => net.Now >= QuicNet.Start + to, to - from + 1);
        double seconds = (to - from) / 1e6;
        string? failure = main.Failure ?? other?.Failure;
        return new Run((main.Received - mainFrom) * 8 / seconds, other is null ? 0 : (other.Received - otherFrom) * 8 / seconds,
            net.Down.MeanWait, net.Down.MaxWait, net.Down.QueueDrops + net.Down.WireDrops,
            main.Received == 0 ? 0 : (double)main.SenderOctets / main.Received, 0, failure,
            (main.SenderWakeups - wakeupsFrom) / seconds);
    }

    /// <summary>The startup run: one 1 MiB download on the cell's idle network; the time from the client's start to the
    /// last octet (0 when it did not finish in a minute).</summary>
    /// <param name="world">The certificates.</param>
    /// <param name="cell">The cell.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>Microseconds.</returns>
    private static double Startup(QuicWorld world, Cell cell, Config config, int seed)
    {
        using QuicNet net = Network(cell, seed);
        QuicNetFlow f = net.Add(world, new QuicNetWork(1 << 20), server: c =>
        {
            c->Cc = config.Cc;
            c->SlowStart = config.SlowStart;
        }, flight: Flight);
        return net.Run(horizon: 60_000_000) && f.Done ? f.DoneAt - f.StartedAt : 0;
    }

    /// <summary>
    /// The summary: per configuration, the geometric mean across cells of its steady goodput over the best configuration's
    /// in the cell (the score), the mean queueing delay, the overhead, the 1 MiB startup's geometric mean over the best's,
    /// and the competition's shares; then every cell's numbers.
    /// </summary>
    /// <param name="set">The grid's set.</param>
    /// <param name="results">Every run.</param>
    /// <param name="configs">The configurations the set measured (<see cref="Grid"/>): the cell's best is the best of
    /// these, so under a set of one the score is 1 by definition and the cells' own numbers are the evidence.</param>
    /// <returns>Markdown.</returns>
    private static string Summarize(string set, List<(Cell Cell, Config Config, int Seed, Run Run)> results, Config[] configs)
    {
        CultureInfo inv = CultureInfo.InvariantCulture;
        var sb = new StringBuilder();
        sb.AppendLine(inv, $"# The controllers on the simulator ({set} grid, {results.Count} runs)");
        sb.AppendLine();
        var byCell = results.GroupBy(r => r.Cell).ToList();
        var mean = new Dictionary<(Cell, string), Run>();
        foreach (var g in byCell)
        {
            foreach (var c in g.GroupBy(r => r.Config.Label))
            {
                var runs = c.Select(x => x.Run).ToList();
                mean[(g.Key, c.Key)] = new Run(runs.Average(r => r.Goodput), runs.Average(r => r.Other), runs.Average(r => r.QueueMean),
                    runs.Max(r => r.QueueMax), (long)runs.Average(r => r.Drops), runs.Average(r => r.Overhead),
                    runs.Average(r => r.Startup), runs.Select(r => r.Failure).FirstOrDefault(f => f is not null),
                    runs.Average(r => r.Wakeups));
            }
        }

        // A cell's value for the score: the configuration's goodput - in a pair, both its flows' (the link's use by the
        // configuration); alone or against another controller, its own flow's.
        double Value(Cell cell, Run run) => cell.Competition == "pair" ? run.Goodput + run.Other : run.Goodput;
        sb.AppendLine("| configuration | score (goodput vs the cell's best, geometric mean) | startup vs best (geo. mean) | fairness in a pair (Jain) | share vs NewReno | share vs CUBIC | mean queue delay (ms) | overhead | failures |");
        sb.AppendLine("|---|---|---|---|---|---|---|---|---|");
        foreach (Config config in configs)
        {
            double logScore = 0, logStart = 0, queue = 0, overhead = 0, jain = 0, vsReno = 0, vsCubic = 0;
            int n = 0, starts = 0, failures = 0, pairs = 0, renos = 0, cubics = 0;
            foreach (var g in byCell)
            {
                Run me = mean[(g.Key, config.Label)];
                double best = configs.Max(c => Value(g.Key, mean[(g.Key, c.Label)]));
                logScore += Math.Log(Math.Max(Value(g.Key, me), 1) / Math.Max(best, 1));
                queue += me.QueueMean;
                overhead += me.Overhead;
                n++;
                failures += me.Failure is null ? 0 : 1;
                if (me.Startup > 0)
                {
                    double fastest = configs.Select(c => mean[(g.Key, c.Label)].Startup).Where(s => s > 0).Min();
                    logStart += Math.Log(fastest / me.Startup);
                    starts++;
                }

                double total = me.Goodput + me.Other;
                switch (g.Key.Competition)
                {
                    case "pair" when total > 0:
                        jain += total * total / (2 * ((me.Goodput * me.Goodput) + (me.Other * me.Other)));
                        pairs++;
                        break;
                    case "vs NewReno" when total > 0:
                        vsReno += me.Goodput / total;
                        renos++;
                        break;
                    case "vs CUBIC" when total > 0:
                        vsCubic += me.Goodput / total;
                        cubics++;
                        break;
                }
            }

            static string Mean(double sum, int count, CultureInfo inv) => count == 0 ? "-" : (sum / count).ToString("F3", inv);
            sb.AppendLine(inv, $"| {config.Label} | {Math.Exp(logScore / n):F4} | {(starts == 0 ? "-" : Math.Exp(logStart / starts).ToString("F4", inv))} | {Mean(jain, pairs, inv)} | {Mean(vsReno, renos, inv)} | {Mean(vsCubic, cubics, inv)} | {queue / n / 1000:F2} | {overhead / n:F4} | {failures} |");
        }

        sb.AppendLine();
        sb.AppendLine("| rate (Mbit/s) | RTT (ms) | loss | buffer (BDP) | competition | configuration | goodput (Mbit/s) | other's | queue mean / max (ms) | drops | overhead | 1 MiB (ms) | wakeups/s |");
        sb.AppendLine("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
        foreach (var g in byCell)
        {
            foreach (Config config in configs)
            {
                Run m = mean[(g.Key, config.Label)];
                sb.AppendLine(inv, $"| {g.Key.Rate / Mbps} | {g.Key.Rtt / 1000} | {g.Key.Loss} | {g.Key.Buffer} | {g.Key.Competition} | {config.Label} | {m.Goodput / 1e6:F2} | {m.Other / 1e6:F2} | {m.QueueMean / 1000:F1} / {m.QueueMax / 1000:F1} | {m.Drops} | {m.Overhead:F3} | {m.Startup / 1000:F0} | {m.Wakeups:F0} |{(m.Failure is null ? "" : " FAILED: " + m.Failure)}");
            }
        }

        return sb.ToString();
    }
}
