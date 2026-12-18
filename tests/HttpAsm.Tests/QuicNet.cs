// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// The deterministic network simulator (M4 step 5e; DESIGN.md's architecture: "a virtual clock, a seed: loss, reordering,
/// duplication, corruption, bandwidth, NAT rebinding, MTU black holes"): flows of the library's clients and servers on a
/// dumbbell - one link each way (<see cref="Down"/> carries every flow's server-to-client datagrams, <see cref="Up"/> the
/// rest) - driven by one event queue on a microsecond clock. Every draw comes from the seed: the network's from
/// <see cref="Random"/>, each side's library draws (keys, IDs, randoms) from a seeded <see cref="RandomScript"/> of its
/// own, so a run is the same in every process - a test's case is a fixed point, and the controllers are compared on
/// identical networks.
/// </summary>
/// <remarks>
/// Each endpoint runs as an event loop would run it: when a datagram arrives or its deadline passes, its timers expire,
/// then it sends every burst it has (each datagram onto its link at once - the link's queue serializes them); its next
/// deadline becomes an event of its own (an earlier one, made stale by the activity, is dropped when it comes). Nothing
/// here is wall-clock time: a run of minutes of network time takes what its packets' sealing and opening take.
/// </remarks>
internal sealed class QuicNet : IDisposable
{
    /// <summary>The clock's start, microseconds: far from zero, as <see cref="QuicLink"/>'s, so no deadline reads as none.</summary>
    public const ulong Start = 1_000_000_000;

    /// <summary>The events, by time and then by the order they were made in (one time's events run first come, first
    /// served - the order is part of the determinism).</summary>
    private readonly PriorityQueue<Action, (ulong At, long Seq)> events = new();

    /// <summary>The next event's tiebreaker.</summary>
    private long sequence;

    /// <summary>A network of two links and no flows yet.</summary>
    /// <param name="seed">The seed: the network's draws and every flow's sides' library draws come from it.</param>
    /// <param name="down">The link from the servers to the clients (the downloads' bottleneck).</param>
    /// <param name="up">The link from the clients to the servers.</param>
    public QuicNet(int seed, QuicNetLink down, QuicNetLink up)
    {
        Seed = seed;
        Random = new Random(seed);
        Down = down;
        Up = up;
    }

    /// <summary>The seed.</summary>
    public int Seed { get; }

    /// <summary>The network's draws (losses, reordering, duplication, corruption), in event order.</summary>
    public Random Random { get; }

    /// <summary>The clock, microseconds.</summary>
    public ulong Now { get; private set; } = Start;

    /// <summary>The servers-to-clients link.</summary>
    public QuicNetLink Down { get; }

    /// <summary>The clients-to-servers link.</summary>
    public QuicNetLink Up { get; }

    /// <summary>The flows, in the order they were added (their index their position).</summary>
    public List<QuicNetFlow> Flows { get; } = [];

    /// <summary>The events run so far (stale timers included).</summary>
    public long Ran { get; private set; }

    /// <summary>Whether every flow finished its work or failed.</summary>
    public bool Settled => Flows.All(f => f.Done || f.Failure is not null);

    /// <summary>Schedules an action; a time already past runs it now (after the events of now made before it).</summary>
    /// <param name="at">When, microseconds.</param>
    /// <param name="action">What.</param>
    public void At(ulong at, Action action) => events.Enqueue(action, (Math.Max(at, Now), sequence++));

    /// <summary>
    /// Adds a flow: a client and a server of the library, each on a configuration of its own (a seeded random source, the
    /// roomy flow-control limits a transfer of any size needs - neither side's credit holds the other back -, a reassembly
    /// pool of 16 MiB - out-of-order octets past a loss wait there for the gap, and the default 32 KiB would drop what a
    /// window of any size sends past it -, the changes given), its client on 192.0.2.(10 + index), port 50000 + index, to
    /// the server at 198.51.100.7:443; it starts at <paramref name="work"/>'s start.
    /// </summary>
    /// <param name="world">The certificates.</param>
    /// <param name="work">What its applications do.</param>
    /// <param name="server">Changes to the server's configuration after the flow's own (null: none): its controller.</param>
    /// <param name="client">Changes to the client's (null: none).</param>
    /// <param name="serverFlags">More HTTPASM_QUIC_CF_* flags for the server.</param>
    /// <param name="mtu">Both sides' config.mtu (the link MTU they may search up to; 1,228: no search on IPv4).</param>
    /// <param name="flight">Both sides' config.flight (0: the library's 256 - the window's ceiling in packets: a run
    /// measuring the controllers sizes it past any window the path allows, so the ring is never what holds them).</param>
    /// <param name="serverSide">One server's configuration that several flows share (null: the flow makes its own, from
    /// <paramref name="server"/>, <paramref name="serverFlags"/> and the rest) - a returning client's token is sealed under
    /// that server's key. The caller keeps and disposes it.</param>
    /// <param name="host">The client's host on 192.0.2.0/24 (0: 10 + the flow's index) - a returning client comes from the
    /// same address (a NEW_TOKEN token is bound to it, its port aside; each flow's port is its own).</param>
    /// <returns>The flow (disposed with the network).</returns>
    public unsafe QuicNetFlow Add(QuicWorld world, QuicNetWork work, QuicConfigSetter? server = null,
        QuicConfigSetter? client = null, uint serverFlags = 0, uint mtu = QuicApi.MtuMin, uint flight = 0,
        QuicSide? serverSide = null, byte host = 0)
    {
        int index = Flows.Count;
        QuicSide Make(bool isServer, QuicConfigSetter? more) =>
            QuicPaths.Side(world, isServer, mtu: mtu, flags: isServer ? serverFlags : 0,
                random: new RandomScript { Seeded = new Random(unchecked((Seed * 7919) + (index * 2) + (isServer ? 1 : 0))) },
                more: c =>
                {
                    c->Params.InitialMaxData = 1UL << 30;
                    c->Params.InitialMaxStreamDataUni = 1UL << 29;
                    c->Params.InitialMaxStreamDataBidiLocal = 1UL << 29;
                    c->Params.InitialMaxStreamDataBidiRemote = 1UL << 29;
                    c->Reassembly = 1U << 24;
                    c->Flight = flight;
                    more?.Invoke(c);
                });
        var flow = new QuicNetFlow(this, index, Make(false, client), serverSide ?? Make(true, server), work,
            ownsServerSide: serverSide is null, host: host == 0 ? (byte)(10 + index) : host);
        Flows.Add(flow);
        At(Start + work.Start, flow.Begin);
        return flow;
    }

    /// <summary>
    /// Runs events until <paramref name="done"/> holds (checked before each), the queue empties, or the next event lies
    /// past <paramref name="horizon"/> from now.
    /// </summary>
    /// <param name="done">The end (null: <see cref="Settled"/>).</param>
    /// <param name="horizon">How much network time the run may take, microseconds.</param>
    /// <returns>Whether it ended at <paramref name="done"/> (false: nothing left to happen, or out of time).</returns>
    public bool Run(Func<bool>? done = null, ulong horizon = 600_000_000)
    {
        done ??= () => Settled;
        ulong end = Now + horizon;
        while (!done())
        {
            if (!events.TryPeek(out Action? action, out (ulong At, long Seq) next) || next.At > end)
            {
                return false;
            }

            events.Dequeue();
            Now = next.At;
            Ran++;
            action();
        }

        return true;
    }

    /// <summary>A line per flow and link: what a failed case's message shows.</summary>
    /// <returns>The description.</returns>
    public string Describe() =>
        $"seed {Seed}, now +{Now - Start} us, {Ran} events\n  down {Down.Describe()}\n  up {Up.Describe()}\n"
        + string.Join("\n", Flows.Select(f => "  " + f.Describe()));

    /// <summary>Disposes every flow's endpoints and sides.</summary>
    public void Dispose()
    {
        foreach (QuicNetFlow f in Flows)
        {
            f.Dispose();
        }
    }
}

/// <summary>
/// What a flow's applications do (5e): one stream's octets from one side to the other, the receiver checking each octet
/// against the pattern it was written from (<see cref="QuicNetPattern"/>) without keeping it.
/// </summary>
/// <param name="Octets">The octets the sender writes, then its FIN (on its first unidirectional stream, opened when its
/// side is connected).</param>
/// <param name="Upload">The client sends (else the server: a download).</param>
/// <param name="Start">When the client starts, microseconds after the network's start.</param>
/// <param name="Token">A NEW_TOKEN token the client brings in its first Initial (null: none) - a returning client's.</param>
/// <param name="Pause">How long the sender waits once its side is connected before it opens its stream and writes,
/// microseconds (0: at once) - idle time, which DPLPMTUD's search needs: its probes go only in a call with nothing else to
/// send.</param>
internal sealed record QuicNetWork(ulong Octets, bool Upload = false, ulong Start = 0, byte[]? Token = null, ulong Pause = 0);

/// <summary>
/// The octets every simulated sender writes (5e): one native buffer of a prime length, written again and again from its
/// start, so a stream's octet at offset o is the buffer's at o mod <see cref="Period"/> - the receiver checks every octet
/// in place, and an octet delivered at another offset shows unless it moved by a multiple of the period.
/// </summary>
/// <remarks>Allocated once for the process and never freed: senders in any number of networks read it until their
/// endpoints are disposed, and it never changes.</remarks>
internal static unsafe class QuicNetPattern
{
    /// <summary>The pattern's length: the largest prime under 2^20.</summary>
    public const int Period = 1_048_573;

    /// <summary>The octets: the top octet of i x 0x9E3779B1 (Knuth's multiplicative hash: no short cycle).</summary>
    public static readonly byte* Octets = Make();

    /// <summary>The octets as a span.</summary>
    public static ReadOnlySpan<byte> Span => new(Octets, Period);

    /// <summary>Allocates and fills the pattern.</summary>
    /// <returns>The octets.</returns>
    private static byte* Make()
    {
        byte* p = (byte*)NativeMemory.Alloc(Period);
        for (uint i = 0; i < Period; i++)
        {
            p[i] = (byte)((i * 0x9E3779B1u) >> 24);
        }

        return p;
    }

    /// <summary>Whether octets delivered at a stream offset are the pattern's there.</summary>
    /// <param name="offset">The first octet's stream offset.</param>
    /// <param name="data">The octets.</param>
    /// <returns>True when every one matches.</returns>
    public static bool Matches(ulong offset, ReadOnlySpan<byte> data)
    {
        int at = (int)(offset % Period);
        while (!data.IsEmpty)
        {
            int n = Math.Min(data.Length, Period - at);
            if (!data[..n].SequenceEqual(Span.Slice(at, n)))
            {
                return false;
            }

            data = data[n..];
            at = 0;
        }

        return true;
    }
}

/// <summary>
/// One direction of the simulated network (5e): what a datagram meets on its way, in order - the link's MTU (a larger one
/// is lost: a black hole when the MTU drops mid-run), the bottleneck's queue (served at <see cref="Rate"/>, holding at most
/// <see cref="Buffer"/> octets: drop-tail; CE marks on ECN-capable datagrams while it holds more than
/// <see cref="MarkAbove"/>), the wire's losses (independent ones at <see cref="Loss"/>, bursts from a Gilbert-Elliott
/// chain), the propagation delay, and what a path can do to the datagrams it carries: hold one back
/// (<see cref="Reorder"/>), deliver one twice (<see cref="Duplicate"/>), flip one bit of one (<see cref="Corrupt"/>).
/// </summary>
internal sealed class QuicNetLink
{
    /// <summary>The datagrams queued and in service: when each finishes leaving, and its octets.</summary>
    private readonly Queue<(ulong Departs, int Size)> queue = new();

    /// <summary>The octets queued or in service.</summary>
    private ulong queued;

    /// <summary>When the last datagram queued finishes leaving.</summary>
    private ulong busyUntil;

    /// <summary>The Gilbert-Elliott chain's state: true in the bad state.</summary>
    private bool bad;

    /// <summary>The bottleneck's rate, bits per second (0: none - every datagram leaves at once, nothing queues).</summary>
    public ulong Rate { get; init; }

    /// <summary>The queue's room, octets, the datagram in service included (0: unbounded); a datagram that does not fit
    /// is lost (drop-tail).</summary>
    public ulong Buffer { get; init; }

    /// <summary>The one-way propagation delay, microseconds.</summary>
    public ulong Delay { get; init; }

    /// <summary>The probability the wire loses a datagram (each on its own).</summary>
    public double Loss { get; init; }

    /// <summary>Burst losses: the chance per datagram the chain enters its bad state (0: no chain).</summary>
    public double BurstEnter { get; init; }

    /// <summary>The chance per datagram the chain leaves its bad state.</summary>
    public double BurstLeave { get; init; } = 1;

    /// <summary>The probability a datagram is lost while the chain is in its bad state.</summary>
    public double BurstLoss { get; init; }

    /// <summary>The probability a datagram is held back <see cref="ReorderDelay"/> past its time (later ones overtake it).</summary>
    public double Reorder { get; init; }

    /// <summary>How long a reordered datagram is held back, microseconds.</summary>
    public ulong ReorderDelay { get; init; }

    /// <summary>The probability a datagram arrives twice (the copy a microsecond after it).</summary>
    public double Duplicate { get; init; }

    /// <summary>The probability one bit of a datagram is flipped on the way.</summary>
    public double Corrupt { get; init; }

    /// <summary>The largest datagram the link carries, octets (0: any) - settable mid-run: a path whose MTU drops is a black
    /// hole for what was sized to the old one.</summary>
    public int Mtu { get; set; }

    /// <summary>ECN: a datagram sent ECN-capable (ECT(0) or ECT(1)) is marked CE when the queue holds more than this many
    /// octets as it joins (0: never).</summary>
    public ulong MarkAbove { get; init; }

    /// <summary>Datagrams offered.</summary>
    public long Offered { get; private set; }

    /// <summary>Copies delivered (duplicates included).</summary>
    public long Delivered { get; private set; }

    /// <summary>Datagrams the full queue dropped.</summary>
    public long QueueDrops { get; private set; }

    /// <summary>Datagrams the wire lost (independently or in a burst).</summary>
    public long WireDrops { get; private set; }

    /// <summary>Datagrams larger than the MTU, lost.</summary>
    public long MtuDrops { get; private set; }

    /// <summary>Datagrams marked CE.</summary>
    public long Marked { get; private set; }

    /// <summary>Datagrams held back past later ones.</summary>
    public long Reordered { get; private set; }

    /// <summary>Datagrams delivered twice.</summary>
    public long Duplicated { get; private set; }

    /// <summary>Datagrams with a bit flipped.</summary>
    public long Corrupted { get; private set; }

    /// <summary>The most octets the queue held.</summary>
    public ulong MaxQueued { get; private set; }

    /// <summary>The longest a datagram waited in the queue before its service began, microseconds.</summary>
    public ulong MaxWait { get; private set; }

    /// <summary>The waits' sum, microseconds (with <see cref="Offered"/> past the MTU and the queue: their mean).</summary>
    public double WaitSum { get; private set; }

    /// <summary>The datagrams that joined the queue.</summary>
    public long Queued { get; private set; }

    /// <summary>The mean wait in the queue, microseconds.</summary>
    public double MeanWait => Queued == 0 ? 0 : WaitSum / Queued;

    /// <summary>
    /// Takes a datagram at the network's clock and schedules its arrival (none when it is lost, two when it is duplicated):
    /// the MTU first, then the queue, the wire's losses, the delay, reordering, corruption and duplication.
    /// </summary>
    /// <param name="net">The network (its clock and draws).</param>
    /// <param name="datagram">The datagram (not changed: a corrupted copy is made).</param>
    /// <param name="ecn">Its ECN codepoint as its sender's burst asked (HTTPASM_QUIC_ECN_*: 2 ECT(0), 1 ECT(1)).</param>
    /// <param name="arrive">What its arrival does, with the octets and the codepoint that arrive.</param>
    public void Carry(QuicNet net, byte[] datagram, uint ecn, Action<byte[], uint> arrive)
    {
        Offered++;
        ulong now = net.Now;
        if (Mtu != 0 && datagram.Length > Mtu)
        {
            MtuDrops++;
            return;
        }

        ulong departs = now;
        if (Rate != 0)
        {
            // What left by now is gone; a datagram that does not fit is dropped at the tail.
            while (queue.Count > 0 && queue.Peek().Departs <= now)
            {
                queued -= (ulong)queue.Dequeue().Size;
            }

            if (Buffer != 0 && queued + (ulong)datagram.Length > Buffer)
            {
                QueueDrops++;
                return;
            }

            if (MarkAbove != 0 && queued > MarkAbove && ecn is 1 or 2)
            {
                ecn = 3;
                Marked++;
            }

            ulong begins = Math.Max(now, busyUntil);
            departs = begins + ((((ulong)datagram.Length * 8_000_000) + Rate - 1) / Rate);
            busyUntil = departs;
            queue.Enqueue((departs, datagram.Length));
            queued += (ulong)datagram.Length;
            MaxQueued = Math.Max(MaxQueued, queued);
            MaxWait = Math.Max(MaxWait, begins - now);
            WaitSum += begins - now;
            Queued++;
        }

        // The wire: the burst chain moves once per datagram (only when there is one, so links without it draw nothing).
        if (BurstEnter > 0)
        {
            bad = bad ? net.Random.NextDouble() >= BurstLeave : net.Random.NextDouble() < BurstEnter;
            if (bad && net.Random.NextDouble() < BurstLoss)
            {
                WireDrops++;
                return;
            }
        }

        if (Loss > 0 && net.Random.NextDouble() < Loss)
        {
            WireDrops++;
            return;
        }

        ulong at = departs + Delay;
        if (Reorder > 0 && net.Random.NextDouble() < Reorder)
        {
            at += ReorderDelay;
            Reordered++;
        }

        byte[] octets = datagram;
        if (Corrupt > 0 && net.Random.NextDouble() < Corrupt)
        {
            octets = (byte[])datagram.Clone();
            int bit = net.Random.Next(octets.Length * 8);
            octets[bit >> 3] ^= (byte)(1 << (bit & 7));
            Corrupted++;
        }

        uint mark = ecn;
        net.At(at, () =>
        {
            Delivered++;
            arrive(octets, mark);
        });
        if (Duplicate > 0 && net.Random.NextDouble() < Duplicate)
        {
            Duplicated++;
            byte[] twin = (byte[])octets.Clone();
            net.At(at + 1, () =>
            {
                Delivered++;
                arrive(twin, mark);
            });
        }
    }

    /// <summary>The link's counts in one line.</summary>
    /// <returns>The description.</returns>
    public string Describe() =>
        $"{Offered} offered, {Delivered} delivered; drops queue {QueueDrops} wire {WireDrops} mtu {MtuDrops}; marked "
        + $"{Marked}, reordered {Reordered}, duplicated {Duplicated}, corrupted {Corrupted}; queue max {MaxQueued} octets, "
        + $"wait mean {MeanWait:F0} max {MaxWait} us";
}

/// <summary>
/// One client and one server of the library on the simulated network (5e), and their applications: the sender writes the
/// work's octets from <see cref="QuicNetPattern"/> on its first unidirectional stream once its side is connected (a few
/// writes outstanding at a time, more as the library reports octets acknowledged), the receiver checks every octet in
/// place and the order they come in. The client's address is its own; <see cref="SeenAs"/> is what the server sees (a NAT:
/// change it mid-run and the client is rebound).
/// </summary>
internal sealed unsafe class QuicNetFlow : IDisposable
{
    /// <summary>The writes a sender keeps outstanding (config.segments' default is 8: room to spare).</summary>
    private const int Outstanding = 4;

    /// <summary>The server's address and port.</summary>
    private static readonly HttpAsmAddress ServerAddress = QuicPaths.V4(198, 51, 100, 7, 443);

    /// <summary>Each side's timer generation: a timer event made before the side's latest activity is stale.</summary>
    private long clientTimer;

    /// <summary>The server's.</summary>
    private long serverTimer;

    /// <summary>The sender's stream (ulong.MaxValue until opened).</summary>
    private ulong stream = ulong.MaxValue;

    /// <summary>The octets the sender wrote so far.</summary>
    private ulong written;

    /// <summary>The octets the sender's side has seen acknowledged.</summary>
    private ulong acknowledged;

    /// <summary>The server connections a refused first datagram left (disposed with the flow).</summary>
    private readonly List<QuicEndpoint> refused = [];

    /// <summary>Makes a flow (<see cref="QuicNet.Add"/> does, and schedules its start).</summary>
    /// <param name="net">The network.</param>
    /// <param name="index">Its place among the network's flows.</param>
    /// <param name="clientSide">The client's configuration (the flow disposes it).</param>
    /// <param name="serverSide">The server's (likewise).</param>
    /// <param name="work">What its applications do.</param>
    /// <param name="ownsServerSide">The flow disposes the server's configuration (false: one the caller shares).</param>
    /// <param name="host">The client's host on 192.0.2.0/24.</param>
    public QuicNetFlow(QuicNet net, int index, QuicSide clientSide, QuicSide serverSide, QuicNetWork work,
        bool ownsServerSide = true, byte host = 10)
    {
        Net = net;
        Index = index;
        ClientSide = clientSide;
        ServerSide = serverSide;
        Work = work;
        this.ownsServerSide = ownsServerSide;
        ClientAddress = QuicPaths.V4(192, 0, 2, host, (ushort)(50000 + index));
        SeenAs = ClientAddress;
    }

    /// <summary>Whether the flow disposes the server's configuration (false: shared, the caller's).</summary>
    private readonly bool ownsServerSide;

    /// <summary>The network.</summary>
    public QuicNet Net { get; }

    /// <summary>Its place among the network's flows.</summary>
    public int Index { get; }

    /// <summary>The client's configuration.</summary>
    public QuicSide ClientSide { get; }

    /// <summary>The server's configuration.</summary>
    public QuicSide ServerSide { get; }

    /// <summary>What its applications do.</summary>
    public QuicNetWork Work { get; }

    /// <summary>The client's connection (null until it starts).</summary>
    public QuicEndpoint? Client { get; private set; }

    /// <summary>The server's connection (null until a first datagram is accepted).</summary>
    public QuicEndpoint? Server { get; private set; }

    /// <summary>The client's own address.</summary>
    public HttpAsmAddress ClientAddress { get; }

    /// <summary>The client's address as the server sees it (a NAT in front of the client: change it to rebind).</summary>
    public HttpAsmAddress SeenAs { get; set; }

    /// <summary>When the client started, microseconds.</summary>
    public ulong StartedAt { get; private set; }

    /// <summary>When the client saw the handshake done (0: not yet).</summary>
    public ulong ConnectedAt { get; private set; }

    /// <summary>When the receiver had every octet and the FIN (0: not yet).</summary>
    public ulong DoneAt { get; private set; }

    /// <summary>The octets the receiver has, checked.</summary>
    public ulong Received { get; private set; }

    /// <summary>The datagrams the sender's side sent.</summary>
    public long SenderDatagrams { get; private set; }

    /// <summary>The octets the sender's side sent.</summary>
    public ulong SenderOctets { get; private set; }

    /// <summary>The sender's timer wakeups: its deadline events that came while still its latest (a pacer's release, a
    /// loss or probe timeout) - each one an event loop's wakeup with nothing arrived, the CPU side of the pacer's quantum.</summary>
    public long SenderWakeups { get; private set; }

    /// <summary>The newest NEW_TOKEN token the client was given (null: none).</summary>
    public byte[]? NewestToken { get; private set; }

    /// <summary>The first fault (a close before the end, an octet out of place, a refused write; null: none).</summary>
    public string? Failure { get; private set; }

    /// <summary>Whether the receiver has everything.</summary>
    public bool Done => DoneAt != 0;

    /// <summary>The sending side's connection (the server's on a download).</summary>
    public QuicEndpoint? Sender => Work.Upload ? Client : Server;

    /// <summary>The receiving side's.</summary>
    public QuicEndpoint? Receiver => Work.Upload ? Server : Client;

    /// <summary>The work's octets over the time from the client's start to the end, bits per second (0: not done).</summary>
    public double Goodput => Done ? Work.Octets * 8e6 / (DoneAt - StartedAt) : 0;

    /// <summary>Starts the client (the network's event at the work's start).</summary>
    public void Begin()
    {
        StartedAt = Net.Now;
        QuicPath at = new() { Local = ClientAddress, Remote = ServerAddress };
        Client = QuicEndpoint.Connect(ClientSide, Net.Now, at: at);
        if (Client.StartAnswer != 0)
        {
            Failure = $"the client did not start ({Client.StartAnswer})";
            return;
        }

        Lean(Client, client: true);
        if (Work.Token is { } token && Client.SetToken(token) != 0)
        {
            Failure = "the client refused the token";
            return;
        }

        Pump(client: true);
    }

    /// <summary>Puts an endpoint in lean mode with this flow's application on it.</summary>
    /// <param name="e">The endpoint.</param>
    /// <param name="client">It is the client.</param>
    private void Lean(QuicEndpoint e, bool client)
    {
        e.KeepEvents = false;
        e.AutoConsume = true;
        e.Observe = x => Application(x, client);
    }

    /// <summary>
    /// One side's application at one event: connected - the sender opens its stream and writes; octets acknowledged - it
    /// writes more; stream data - the receiver checks it and its place, and the FIN with every octet ends the work; a new
    /// token - the client keeps the newest; a close before the end is a failure.
    /// </summary>
    /// <param name="e">The event (its octets valid during this call alone).</param>
    /// <param name="client">The client's side.</param>
    private void Application(QuicEvent e, bool client)
    {
        bool sender = client == Work.Upload;
        switch (e.Kind)
        {
            case QuicApi.EventConnected:
                if (client)
                {
                    ConnectedAt = Net.Now;
                }

                if (sender && Work.Pause == 0)
                {
                    Open(client);
                }
                else if (sender)
                {
                    // the pause: the stream opens later, outside any call of the connection's, and the side's turn follows
                    Net.At(Net.Now + Work.Pause, () =>
                    {
                        Open(client);
                        Pump(client);
                    });
                }

                break;
            case QuicApi.EventAcked when sender && e.A == stream:
                acknowledged = Math.Max(acknowledged, e.B);
                WriteMore(client ? Client! : Server!);
                break;
            case QuicApi.EventStream when !sender:
                if (e.B != Received)
                {
                    Failure ??= $"stream {e.A}: octets at {e.B} after {Received}";
                    return;
                }

                if (e.Length > 0 && !QuicNetPattern.Matches(e.B, new ReadOnlySpan<byte>(e.Data, (int)e.Length)))
                {
                    Failure ??= $"stream {e.A}: octets at {e.B} are not the pattern's";
                    return;
                }

                Received += e.Length;
                if ((e.Flags & QuicApi.EfFin) != 0)
                {
                    if (Received == Work.Octets)
                    {
                        DoneAt = Net.Now;
                    }
                    else
                    {
                        Failure ??= $"stream {e.A}: the FIN after {Received} of {Work.Octets} octets";
                    }
                }

                break;
            case QuicApi.EventNewToken when client:
                NewestToken = new ReadOnlySpan<byte>(e.Data, (int)e.Length).ToArray();
                break;
            case QuicApi.EventClosed when !Done:
                Failure ??= $"the {(client ? "client" : "server")} closed: error 0x{e.A:x}, frame 0x{e.B:x}";
                break;
        }
    }

    /// <summary>The sender opens its stream and writes the first periods of the pattern.</summary>
    /// <param name="client">The sender is the client.</param>
    private void Open(bool client)
    {
        QuicEndpoint me = client ? Client! : Server!;
        long id = me.OpenStream(unidirectional: true);
        if (id < 0)
        {
            Failure ??= $"the sender could not open its stream ({id})";
            return;
        }

        stream = (ulong)id;
        WriteMore(me);
    }

    /// <summary>The sender writes whole periods of the pattern - the last one cut to the work's octets, with the FIN -
    /// while fewer than <see cref="Outstanding"/> periods are unacknowledged; a refused write waits for the next
    /// acknowledgment (the segment ring full), unless nothing is outstanding to free one: then it is a failure.</summary>
    /// <param name="me">The sender's connection.</param>
    private void WriteMore(QuicEndpoint me)
    {
        while (written < Work.Octets && written - acknowledged < (ulong)Outstanding * QuicNetPattern.Period)
        {
            ulong n = Math.Min((ulong)QuicNetPattern.Period, Work.Octets - written);
            bool fin = written + n == Work.Octets;
            int answer = me.WriteNative(stream, QuicNetPattern.Octets, (nuint)n, fin);
            if (answer != 0)
            {
                if (written == acknowledged)
                {
                    Failure ??= $"stream {stream}: a write of {n} octets at {written} refused ({answer})";
                }

                return;
            }

            written += n;
        }
    }

    /// <summary>
    /// One side's turn: its timers expired when due, then every burst it has sent - each datagram onto its link -, and its
    /// next deadline scheduled (any earlier timer event of this side now stale).
    /// </summary>
    /// <param name="client">The client's side.</param>
    private void Pump(bool client)
    {
        QuicEndpoint? e = client ? Client : Server;
        if (e is null)
        {
            return;
        }

        if (e.Deadline() <= Net.Now)
        {
            e.Expire(Net.Now);
        }

        bool counts = client == Work.Upload;
        for (int i = 0; i < 65_536; i++)
        {
            List<byte[]> burst = e.Send(Net.Now);
            if (burst.Count == 0)
            {
                break;
            }

            QuicPath path = e.LastPath;
            uint ecn = e.LastBurst.Ecn;
            foreach (byte[] d in burst)
            {
                if (counts)
                {
                    SenderDatagrams++;
                    SenderOctets += (ulong)d.Length;
                }

                if (client)
                {
                    Net.Up.Carry(Net, d, ecn, (x, mark) => ToServer(x, path, mark));
                }
                else
                {
                    Net.Down.Carry(Net, d, ecn, (x, mark) => ToClient(x, path, mark));
                }
            }
        }

        long generation = client ? ++clientTimer : ++serverTimer;
        ulong deadline = e.TimerDeadline();
        if (deadline != ulong.MaxValue)
        {
            Net.At(deadline, () =>
            {
                if ((client ? clientTimer : serverTimer) == generation)
                {
                    if (client == Work.Upload)
                    {
                        SenderWakeups++;
                    }

                    Pump(client);
                }
            });
        }
    }

    /// <summary>A datagram from the client arrives: through the NAT (the server sees <see cref="SeenAs"/>), to the server's
    /// connection - or, before there is one, to its accept (a refused one leaves the next datagram to try) - and the server's
    /// turn follows.</summary>
    /// <param name="datagram">The octets.</param>
    /// <param name="sent">The path the client's burst named.</param>
    /// <param name="ecn">The codepoint it arrives with.</param>
    private void ToServer(byte[] datagram, QuicPath sent, uint ecn)
    {
        QuicPath at = new() { Local = sent.Remote, Remote = SeenAs };
        if (Server is null)
        {
            QuicEndpoint accepted = QuicEndpoint.Accept(ServerSide, datagram, Net.Now, at, ecn: ecn);
            if (accepted.StartAnswer == -1)
            {
                refused.Add(accepted);
                return;
            }

            Server = accepted;
            Lean(Server, client: false);
        }
        else
        {
            Server.Receive(datagram, Net.Now, at, ecn: ecn);
        }

        Pump(client: false);
    }

    /// <summary>A datagram from the server arrives at the client (at its own address, whatever the server sent to), and
    /// the client's turn follows.</summary>
    /// <param name="datagram">The octets.</param>
    /// <param name="sent">The path the server's burst named.</param>
    /// <param name="ecn">The codepoint it arrives with.</param>
    private void ToClient(byte[] datagram, QuicPath sent, uint ecn)
    {
        if (Client is null)
        {
            return;
        }

        QuicPath at = new() { Local = ClientAddress, Remote = sent.Local };
        Client.Receive(datagram, Net.Now, at, ecn: ecn);
        Pump(client: true);
    }

    /// <summary>The flow's state in one line.</summary>
    /// <returns>The description.</returns>
    public string Describe() =>
        $"flow {Index}: {(Work.Upload ? "upload" : "download")} {Work.Octets} octets, received {Received}, "
        + $"{(Done ? $"done in {DoneAt - StartedAt} us ({Goodput / 1e6:F2} Mbit/s)" : "not done")}, sender "
        + $"{SenderDatagrams} datagrams / {SenderOctets} octets{(Failure is null ? "" : ", FAILED: " + Failure)}";

    /// <summary>Disposes the connections (the library's references to the pattern end with them) and the sides.</summary>
    public void Dispose()
    {
        Client?.Dispose();
        Server?.Dispose();
        foreach (QuicEndpoint e in refused)
        {
            e.Dispose();
        }

        ClientSide.Dispose();
        if (ownsServerSide)
        {
            ServerSide.Dispose();
        }
    }
}
