using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// A clock the engine's configurations read (httpasm_tls_time_fn, 4e): a native cell of
/// milliseconds the test sets and moves, so ticket ages, lifetimes and the replay filter's windows
/// are the test's to place exactly. One per party: a client's and a server's clocks may disagree
/// as two machines' do.
/// </summary>
internal sealed unsafe class TlsClock : IDisposable
{
    /// <summary>The cell (the callback's context): native, so it never moves under the engine.</summary>
    public ulong* Cell { get; }

    /// <summary>Starts the clock.</summary>
    /// <param name="start">Its first reading (ms); 0 makes the clock "unreadable" to the engine.</param>
    public TlsClock(ulong start)
    {
        Cell = (ulong*)NativeMemory.Alloc(8);
        *Cell = start;
    }

    /// <summary>The reading the engine gets next.</summary>
    public ulong Now
    {
        get => *Cell;
        set => *Cell = value;
    }

    /// <summary>The engine's callback: the cell's value.</summary>
    /// <param name="context">The cell.</param>
    /// <returns>Its milliseconds.</returns>
    [UnmanagedCallersOnly]
    public static ulong Read(void* context) => *(ulong*)context;

    /// <summary>Frees the cell. Footgun: a configuration still pointing at it must not be used
    /// after this.</summary>
    public void Dispose() => NativeMemory.Free(Cell);
}

/// <summary>
/// What a server and a client need to resume (4e), shared by every connection of a test as a
/// process's would be: the server's ticket keys (one random key added at the start), a replay
/// filter already past its first generation (so 0-RTT is not refused for being fresh from a
/// restart unless a test wants that), and both parties' clocks, at 2027-01-01T00:00:00Z. The
/// configuration setters it makes point the configurations at all of these.
/// </summary>
internal sealed unsafe class TlsTickets : IDisposable
{
    /// <summary>The replay filter's tolerance: RFC 9846 8.3's ten seconds.</summary>
    public const ulong Tolerance = 10_000;

    /// <summary>The replay filter's slots.</summary>
    private const int Slots = 4096;

    /// <summary>The server's clock.</summary>
    public TlsClock Server { get; } = new(1_798_761_600_000);

    /// <summary>The client's clock (the server's at the start: tests skew it).</summary>
    public TlsClock Client { get; } = new(1_798_761_600_000);

    /// <summary>The ticket keys (native: configurations keep a pointer).</summary>
    public TicketKeys* Keys { get; }

    /// <summary>The replay filter's block (header and slots).</summary>
    public Replay* Filter { get; }

    /// <summary>The keys added, in order: each name and secret (the last is current).</summary>
    public List<(byte[] Name, byte[] Secret)> Added { get; } = [];

    /// <summary>Whether the configurations read the real clock (<see cref="UseRealTime"/>) instead
    /// of the test clocks.</summary>
    public bool RealTime { get; private set; }

    /// <summary>
    /// Moves this world onto the real clock: the configurations it sets read the library's own
    /// httpasm_tls_time (CLOCK_REALTIME, milliseconds), and the replay filter starts over two
    /// tolerances before the real time (past its first generation, as it is at construction).
    /// For interop with a peer that ages tickets on the real clock (OpenSSL): two clocks that
    /// both run agree on a ticket's age however long a step takes, where a test clock that stands
    /// still between its settings does not. Call it before any configuration is set.
    /// </summary>
    /// <exception cref="InvalidOperationException">The library refused the filter.</exception>
    public void UseRealTime()
    {
        RealTime = true;
        if (Native.Tls13ReplayInit(Filter, (nuint)(64 + (8 * Slots)), Tolerance, Native.TlsTime(null) - (2 * Tolerance)) != 0)
        {
            throw new InvalidOperationException("the replay filter was refused");
        }
    }

    /// <summary>The library's real clock, httpasm_tls_time: the export the C header documents for
    /// a configuration's time field (its context unused); the library is the one the bindings
    /// already loaded, so Load only finds it.</summary>
    /// <returns>The function.</returns>
    private static delegate* unmanaged<void*, ulong> LibraryClock()
    {
        nint library = NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);
        return (delegate* unmanaged<void*, ulong>)NativeLibrary.GetExport(library, "httpasm_tls_time");
    }

    /// <summary>Sets a server configuration's clock: the library's real one (<see cref="RealTime"/>),
    /// or a test clock's cell.</summary>
    /// <param name="c">The configuration.</param>
    /// <param name="clock">The test clock.</param>
    private void SetClock(TlsServerConfig* c, TlsClock clock)
    {
        c->Time = RealTime ? LibraryClock() : &TlsClock.Read;
        c->TimeContext = RealTime ? null : clock.Cell;
    }

    /// <summary>Sets a client configuration's clock, as <see cref="SetClock(TlsServerConfig*, TlsClock)"/>.</summary>
    /// <param name="c">The configuration.</param>
    /// <param name="clock">The test clock.</param>
    private void SetClock(TlsClientConfig* c, TlsClock clock)
    {
        c->Time = RealTime ? LibraryClock() : &TlsClock.Read;
        c->TimeContext = RealTime ? null : clock.Cell;
        if (!RealTime)
        {
            // the test clock reads exact milliseconds (held, moved by the tests alone): a ticket's
            // age goes as the readings' difference; the library's floored clock would take 1 ms off
            c->Flags |= TlsEngine.ClientExactClock;
        }
    }

    /// <summary>Allocates the keys (one added) and the filter (initialized a generation
    /// before the server's clock).</summary>
    /// <exception cref="InvalidOperationException">The library refused the key or the filter.</exception>
    public TlsTickets()
    {
        Keys = (TicketKeys*)NativeMemory.AllocZeroed((nuint)sizeof(TicketKeys));
        Filter = (Replay*)NativeMemory.AllocZeroed((nuint)(64 + (8 * Slots)));
        Rotate();
        if (Native.Tls13ReplayInit(Filter, (nuint)(64 + (8 * Slots)), Tolerance, Server.Now - (2 * Tolerance)) != 0)
        {
            throw new InvalidOperationException("the replay filter was refused");
        }
    }

    /// <summary>Adds a fresh random key (current from now on; the one before it kept for opening).</summary>
    /// <returns>Its name.</returns>
    /// <exception cref="InvalidOperationException">The library refused it.</exception>
    public byte[] Rotate()
    {
        byte[] name = RandomNumberGenerator.GetBytes(16), secret = RandomNumberGenerator.GetBytes(32);
        if (TlsTicketTests.AddKey(Keys, name, secret) != 0)
        {
            throw new InvalidOperationException("the ticket key was refused");
        }

        Added.Add((name, secret));
        return name;
    }

    /// <summary>A server configuration's 4e fields: this world's clock, keys and filter.</summary>
    /// <param name="maxEarlyData">0-RTT octets a ticket allows (0: none).</param>
    /// <param name="replay">Whether the filter is given (0-RTT needs it, or a store).</param>
    /// <param name="lifetime">Tickets' lifetime (s; 0: the default).</param>
    /// <param name="tickets">Tickets after a full handshake (0: the default).</param>
    /// <param name="resumed">After a resumed one (0: the default).</param>
    /// <param name="keys">Whether the ticket keys are given (false: a store's test, or none).</param>
    /// <param name="also">More to set after these (a store's callbacks), or null.</param>
    /// <returns>The setter.</returns>
    public ConfigSetter ServerSettings(uint maxEarlyData = 0, bool replay = true, uint lifetime = 0, byte tickets = 0,
        byte resumed = 0, bool keys = true, ConfigSetter? also = null) => c =>
    {
        SetClock(c, Server);
        c->TicketKeys = keys ? Keys : null;
        c->Replay = replay ? Filter : null;
        c->MaxEarlyData = maxEarlyData;
        c->TicketLifetime = lifetime;
        c->Tickets = tickets;
        c->TicketsResumed = resumed;
        also?.Invoke(c);
    };

    /// <summary>A client configuration's 4e fields: this world's client clock, and ticket_request
    /// when asked.</summary>
    /// <param name="request">Whether ticket_request goes (the flag is the caller's to set: this
    /// sets the counts).</param>
    /// <param name="fresh">new_session_count.</param>
    /// <param name="resumed">resumption_count.</param>
    /// <returns>The setter.</returns>
    public ClientConfigSetter ClientSettings(bool request = false, byte fresh = 0, byte resumed = 0) => c =>
    {
        SetClock(c, Client);
        if (request)
        {
            c->TicketsNew = fresh;
            c->TicketsResumed = resumed;
        }
    };

    /// <summary>Frees the keys (wiped first: they are secrets), the filter and the clocks.</summary>
    public void Dispose()
    {
        new Span<byte>(Keys, sizeof(TicketKeys)).Clear();
        NativeMemory.Free(Keys);
        NativeMemory.Free(Filter);
        Server.Dispose();
        Client.Dispose();
    }
}

/// <summary>Changes a ticket state in place (a pointer type cannot be a generic argument, so not
/// an Action).</summary>
/// <param name="state">The state.</param>
internal unsafe delegate void StateEdit(TicketState* state);

/// <summary>
/// A server's own ticket store (4e's alternative to sealed tickets: httpasm_tls_ticket_store_fn
/// and _take_fn), in managed memory behind a GCHandle: identities the test chooses, single use by
/// default (take deletes: RFC 9846 8.1's defense, which lets 0-RTT go without a replay filter),
/// every call recorded. Its callbacks never throw into the engine: a failure inside is kept in
/// <see cref="Failures"/> and answered as a decline.
/// </summary>
internal sealed unsafe class TicketStore : IDisposable
{
    /// <summary>The states kept, by identity (hex).</summary>
    private readonly Dictionary<string, TicketState> states = [];

    /// <summary>This store's handle: the callbacks' context.</summary>
    private GCHandle handle;

    /// <summary>Whether take deletes what it returns (single use).</summary>
    public bool SingleUse { get; init; } = true;

    /// <summary>Makes the identity for a state stored (its index given), or null to decline;
    /// null: "ticket-N".</summary>
    public Func<int, byte[]?>? Naming { get; set; }

    /// <summary>When set, store answers this length instead of the identity's (a store that
    /// lies about what it wrote: past the room, or negative).</summary>
    public long? Lie { get; set; }

    /// <summary>When set, take's state is edited before it is returned (a store that hands back
    /// what the engine must pass over: another version, another suite).</summary>
    public StateEdit? Tamper { get; set; }

    /// <summary>The states the engine stored, in order.</summary>
    public List<TicketState> Stored { get; } = [];

    /// <summary>The identities the engine asked take for, in order.</summary>
    public List<byte[]> Asked { get; } = [];

    /// <summary>What went wrong inside a callback.</summary>
    public List<string> Failures { get; } = [];

    /// <summary>Pins the store for its callbacks.</summary>
    public TicketStore() => handle = GCHandle.Alloc(this);

    /// <summary>Adds a state under an identity, as if stored earlier (RFC 8448's ticket, a
    /// forged state).</summary>
    /// <param name="identity">The identity.</param>
    /// <param name="state">The state.</param>
    public void Put(byte[] identity, TicketState state) => states[Convert.ToHexString(identity)] = state;

    /// <summary>Whether an identity is still held.</summary>
    /// <param name="identity">The identity.</param>
    /// <returns>True when take would find it.</returns>
    public bool Holds(byte[] identity) => states.ContainsKey(Convert.ToHexString(identity));

    /// <summary>The configuration's callbacks and context, set into a server configuration.</summary>
    public ConfigSetter Settings => c =>
    {
        c->TicketStore = &Store;
        c->TicketTake = &Take;
        c->TicketContext = (void*)GCHandle.ToIntPtr(handle);
    };

    /// <summary>The engine's store callback: the state kept under a new identity.</summary>
    /// <param name="context">The store's handle.</param>
    /// <param name="state">The state (its PSK a secret: kept in the test's memory only).</param>
    /// <param name="identity">Where the identity goes.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The identity's octets, 0 to decline (or <see cref="Lie"/>).</returns>
    [UnmanagedCallersOnly]
    private static long Store(void* context, TicketState* state, byte* identity, nuint capacity)
    {
        var store = (TicketStore)GCHandle.FromIntPtr((nint)context).Target!;
        try
        {
            store.Stored.Add(*state);
            byte[]? name = store.Naming is { } naming ? naming(store.Stored.Count - 1) : System.Text.Encoding.ASCII.GetBytes($"ticket-{store.Stored.Count}");
            if (name is null)
            {
                return 0;
            }

            if ((nuint)name.Length > capacity)
            {
                store.Failures.Add($"an identity of {name.Length} octets for a room of {capacity}");
                return 0;
            }

            name.CopyTo(new Span<byte>(identity, name.Length));
            store.states[Convert.ToHexString(name)] = *state;
            return store.Lie ?? name.Length;
        }
        catch (Exception e)
        {
            store.Failures.Add(e.ToString());
            return 0;
        }
    }

    /// <summary>The engine's take callback: the state an identity stands for.</summary>
    /// <param name="context">The store's handle.</param>
    /// <param name="identity">The identity.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="state">Where the state goes.</param>
    /// <returns>0 found (deleted when single use), -1 not.</returns>
    [UnmanagedCallersOnly]
    private static int Take(void* context, byte* identity, nuint length, TicketState* state)
    {
        var store = (TicketStore)GCHandle.FromIntPtr((nint)context).Target!;
        try
        {
            byte[] name = new ReadOnlySpan<byte>(identity, (int)length).ToArray();
            store.Asked.Add(name);
            string key = Convert.ToHexString(name);
            if (!store.states.TryGetValue(key, out TicketState found))
            {
                return -1;
            }

            if (store.SingleUse)
            {
                store.states.Remove(key);
            }

            *state = found;
            store.Tamper?.Invoke(state);
            return 0;
        }
        catch (Exception e)
        {
            store.Failures.Add(e.ToString());
            return -1;
        }
    }

    /// <summary>Releases the handle and forgets the states (their PSKs).</summary>
    public void Dispose()
    {
        states.Clear();
        Stored.Clear();
        if (handle.IsAllocated)
        {
            handle.Free();
        }
    }
}

/// <summary>
/// A client session's fields (httpasm_tls13_session_save's layout: tls/engine.inc's CS_* offsets -
/// tls/client.asm's until M3 step 9 shared them with tls/client12.asm - native order) read and
/// written by tests: white-box, so a test can check what was saved and forge what client_init must
/// refuse.
/// </summary>
internal static class TlsSession
{
    /// <summary>The session's version octet's offset.</summary>
    public const int Version = 0;

    /// <summary>Its flags octet.</summary>
    public const int Flags = 1;

    /// <summary>Its suite (uint16).</summary>
    public const int Suite = 2;

    /// <summary>The ticket's lifetime (uint32, s).</summary>
    public const int Lifetime = 4;

    /// <summary>ticket_age_add (uint32).</summary>
    public const int AgeAdd = 8;

    /// <summary>max_early_data_size (uint32).</summary>
    public const int Early = 12;

    /// <summary>When the ticket came (uint64, the client's clock).</summary>
    public const int Received = 16;

    /// <summary>The PSK's octets (one octet).</summary>
    public const int PskLength = 24;

    /// <summary>(4f) The server's record_size_limit on the connection that got the ticket
    /// (uint16; 0: none): its 0-RTT records' bound.</summary>
    public const int Limit = 26;

    /// <summary>The PSK (48 octets of room).</summary>
    public const int Psk = 32;

    /// <summary>The server leaf's SHA-256.</summary>
    public const int Leaf = 80;

    /// <summary>When the full handshake behind it authenticated the server (uint64, the client's
    /// clock: 4.7.1-15's bound).</summary>
    public const int Authenticated = 112;

    /// <summary>(4f) SHA-256 of the server_name it was got under, letters lowered (zeros: none).</summary>
    public const int ServerName = 120;

    /// <summary>(4f) SHA-256 of the protocol negotiated (zeros: none).</summary>
    public const int Alpn = 152;

    /// <summary>(6f) SHA-256 of the reference identity the engine validated the server's chain
    /// for - its kind octet (1 a name, 4 or 16 an address) then its canonical octets (a name's
    /// letters lowered, no trailing dot; an address's octets) - or zeros (no validation; the
    /// flags' HTTPASM_TLS_TICKET_VERIFIED clear).</summary>
    public const int Identity = 184;

    /// <summary>The ticket's octets (uint16).</summary>
    public const int TicketLength = 216;

    /// <summary>The ticket.</summary>
    public const int Ticket = 218;

    /// <summary>The PSK a session holds.</summary>
    /// <param name="session">The session.</param>
    /// <returns>Its PSK.</returns>
    public static byte[] PskOf(byte[] session) => session[Psk..(Psk + session[PskLength])];

    /// <summary>The ticket a session holds.</summary>
    /// <param name="session">The session.</param>
    /// <returns>Its ticket.</returns>
    public static byte[] TicketOf(byte[] session) => session[Ticket..(Ticket + BitConverter.ToUInt16(session, TicketLength))];
}
