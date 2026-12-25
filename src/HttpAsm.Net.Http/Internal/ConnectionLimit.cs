namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) A program's limit on its HTTP/1.1 connections to an origin (<see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/>), kept by counting requests: each has a slot from before it is posted until its answer has ended, and there are as many slots as
/// connections allowed. Who comes when none is free waits, and they go in the order they came, as with .NET's handler.
/// </summary>
/// <param name="most">The limit.</param>
/// <remarks>
/// <para>
/// Why here, and not in the library, whose workers count connections too: a request stays with the worker that it was posted to. One that waited there would wait for a connection of that worker's, though another's idled: as long as an event stream lasts, where such streams
/// hold all that this worker may have. And one worker that has the whole limit, which is exact as well, is one thread for all of the origin's requests: a program that allowed sixteen connections had three tenths of the answers that .NET's handler gives it (2026-12-25, benchmarks/results).
/// So nothing is posted here that would wait, and every worker may open as many as the limit is.
/// </para>
/// <para>
/// Requests within the limit are connections within the limit: a post goes where a connection idles (idle.asm), and the library tells of an idle one before it tells of its answer's end. One more may be open for a moment where a connection closes behind its answer (the server asked for
/// that, or it is past its lifetime): it closes while the next one is dialled, as with .NET's handler, which counts one out before it closes it. And posts hear of 127 connections that idle on one worker, and of no more: a program that allows thousands may see some more than those.
/// </para>
/// <para>
/// Whoever leaves a slot sends the request that has waited longest, by itself and at once (<see cref="Waiter.Go"/>). That is mostly the worker whose answer has just ended: it finds its own connection idle, and sends at the end of its turn, where .NET's handler wakes a thread of
/// its pool for each. Under the gate nothing is called, and it is held for a few instructions: a worker may wait for it.
/// </para>
/// </remarks>
internal sealed class ConnectionLimit(int most)
{
    /// <summary>Held to count, to come and to go.</summary>
    private readonly Lock _gate = new();

    /// <summary>The slots nobody has. While one is free nobody waits.</summary>
    private int _free = most;

    /// <summary>The one that has waited longest; null: nobody waits.</summary>
    private Waiter? _first;

    /// <summary>The one that came last.</summary>
    private Waiter? _last;

    /// <summary>How many slots are free just now. For the tests.</summary>
    internal int Free
    {
        get
        {
            lock (_gate)
                return _free;
        }
    }

    /// <summary>Takes a slot where one is free.</summary>
    /// <returns>False: none is, and the one who asked waits (<see cref="Wait"/>) or gives up. Footgun: true makes the slot the caller's, who leaves it (<see cref="Leave"/>), once, whatever becomes of its request: one that nobody leaves is a connection less for good.</returns>
    internal bool TryEnter()
    {
        lock (_gate)
        {
            if (_free == 0)
                return false;
            _free--;
            return true;
        }
    }

    /// <summary>Puts a request at the end of those that wait: <see cref="Waiter.Go"/> is called when its slot comes.</summary>
    /// <param name="waiter">The request, which waits nowhere yet.</param>
    /// <returns>False: a slot came free since <see cref="TryEnter"/> found none. It is the caller's, as from there, and nothing waits.</returns>
    internal bool Wait(Waiter waiter)
    {
        lock (_gate)
        {
            if (_free != 0)
            {
                _free--;
                return false;
            }
            waiter.Waits = true;
            waiter.Previous = _last;
            if (_last is null)
                _first = waiter;
            else
                _last.Next = waiter;
            _last = waiter;
            return true;
        }
    }

    /// <summary>Takes a request away that nobody waits for any more.</summary>
    /// <param name="waiter">The request, as <see cref="Wait"/> took it.</param>
    /// <returns>False: its slot has come, and it goes, or went: it has to be ended where it is.</returns>
    internal bool Withdraw(Waiter waiter)
    {
        lock (_gate)
        {
            if (!waiter.Waits)
                return false;
            Unlink(waiter);
            return true;
        }
    }

    /// <summary>Leaves a slot: to the request that has waited longest, which goes here and now, on this thread, or free.</summary>
    /// <remarks>A request that cannot go after all (it breaks a rule of HTTP's, say) leaves it to the next one: in a loop, for a call in a call for each of ten thousand such would take the thread's stack.</remarks>
    internal void Leave()
    {
        Waiter? next;
        do
        {
            lock (_gate)
            {
                next = _first;
                if (next is null)
                {
                    _free++;
                    return;
                }
                Unlink(next);
            }
        }
        while (!next.Go());
    }

    /// <summary>A slot for whoever does its own sending.</summary>
    /// <param name="token">Ends the wait.</param>
    /// <returns>The wait: over at once where a slot is free. The slot is the caller's then, as from <see cref="TryEnter"/>; one that failed has none.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="token"/> was cancelled before the slot came.</exception>
    internal Task EnterAsync(CancellationToken token)
    {
        if (TryEnter())
            return Task.CompletedTask;
        var turn = new Turn(this);
        return Wait(turn) ? turn.ComesAsync(token) : Task.CompletedTask;
    }

    /// <summary>Takes a request out of the row. Under the gate.</summary>
    /// <param name="waiter">One that waits.</param>
    private void Unlink(Waiter waiter)
    {
        if (waiter.Previous is null)
            _first = waiter.Next;
        else
            waiter.Previous.Next = waiter.Next;
        if (waiter.Next is null)
            _last = waiter.Previous;
        else
            waiter.Next.Previous = waiter.Previous;
        // (one that went may be reachable for as long as its answer is read, and would keep those that waited beside it)
        waiter.Previous = waiter.Next = null;
        waiter.Waits = false;
    }

    /// <summary>One that waits for a slot. It waits once.</summary>
    internal abstract class Waiter
    {
        /// <summary>The one that came before it; the limit's, under its gate.</summary>
        internal Waiter? Previous;

        /// <summary>The one that came after it; the limit's, under its gate.</summary>
        internal Waiter? Next;

        /// <summary>Whether it is in the row; the limit's, under its gate.</summary>
        internal bool Waits;

        /// <summary>Its slot has come. Called once, on the thread of whoever left the slot - a worker's mostly, so nothing here may wait for anything.</summary>
        /// <returns>True: the slot is its own, to be left when its answer has ended. False: it needs none, for it did not go after all.</returns>
        internal abstract bool Go();
    }

    /// <summary>A waiter who is told, and goes on by itself on .NET's pool.</summary>
    /// <param name="limit">The limit.</param>
    private sealed class Turn(ConnectionLimit limit) : Waiter
    {
        /// <summary>Set when the slot comes. What waits for it never runs on the worker that left it.</summary>
        private readonly TaskCompletionSource _comes = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <inheritdoc/>
        internal override bool Go()
        {
            _comes.SetResult();
            return true;
        }

        /// <summary>Waits for the slot.</summary>
        /// <param name="token">Ends the wait.</param>
        /// <returns>The wait.</returns>
        /// <exception cref="OperationCanceledException"><paramref name="token"/> was cancelled before the slot came: this one has none, and is out of the row.</exception>
        internal async Task ComesAsync(CancellationToken token)
        {
            using (token.UnsafeRegister(static (turn, cancelled) =>
                   {
                       var waiter = (Turn)turn!;
                       // (else the slot has come, and the one who waited has it: it hears of the cancel behind that)
                       if (waiter.Limit.Withdraw(waiter))
                           waiter._comes.SetCanceled(cancelled);
                   }, this))
                await _comes.Task.ConfigureAwait(false);
        }

        /// <summary>The limit, for the token's callback.</summary>
        private ConnectionLimit Limit { get; } = limit;
    }
}
