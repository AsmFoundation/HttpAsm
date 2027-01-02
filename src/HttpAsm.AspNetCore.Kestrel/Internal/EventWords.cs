namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// The words by which the library names requests as it tells that something has happened to them (httpasm_exchange_watch): numbers, and no addresses, for a word may come when its request is over and its object another one's. Each word is given once. So one
/// that comes late finds nobody.
/// </summary>
/// <remarks>Each lane has a table of its own (<see cref="Lane.Words"/>), for an event comes on the thread that its request began on. Only a request has a word that waits for its client, or for longer than a moment and would know when that leaves: so the lock is nearly always free.</remarks>
/// <typeparam name="T">What is named.</typeparam>
internal sealed class EventWords<T> where T : class
{
    /// <summary>A place in the table, which a word's lower half names, counted from 1: no word is 0.</summary>
    private struct Place
    {
        /// <summary>Who has it; null: nobody.</summary>
        public T? Whose;
        /// <summary>How often it was given back: a word's upper half. (It starts over behind four thousand million times, and one word of all those could be met again that is as old.)</summary>
        public uint Round;
        /// <summary>The next free place behind a free one; -1: none.</summary>
        public int NextFree;
    }

    /// <summary>Held over every call.</summary>
    private readonly Lock _lock = new();
    /// <summary>The places. It never gets smaller: as many as waited at once.</summary>
    private Place[] _places = new Place[16];
    /// <summary>How many were ever given.</summary>
    private int _used;
    /// <summary>The first free one of those; -1: none.</summary>
    private int _free = -1;
    /// <summary>How many words are given and not taken back: for tests, which find one that is forgotten by it.</summary>
    internal int Out { get; private set; }

    /// <summary>Gives a word.</summary>
    /// <param name="whose">Whom it is to name, until <see cref="TakeBack"/>.</param>
    /// <returns>The word, never 0.</returns>
    /// <exception cref="OutOfMemoryException">There is no memory for more places.</exception>
    internal nint Give(T whose)
    {
        lock (_lock)
        {
            int at = _free;
            if (at >= 0)
                _free = _places[at].NextFree;
            else
            {
                if (_used == _places.Length)
                    Array.Resize(ref _places, _used * 2);
                at = _used++;
            }
            _places[at].Whose = whose;
            Out++;
            return (nint)(((long)_places[at].Round << 32) | (uint)(at + 1));
        }
    }

    /// <summary>Whom a word names.</summary>
    /// <param name="word">The word, as the library brought it back.</param>
    /// <returns>Who it is; null: it was taken back.</returns>
    /// <remarks>Footgun: it may be taken back, and given to somebody else, the moment this returns. So who is found looks at the word again under a lock of its own.</remarks>
    internal T? Find(nint word)
    {
        int at = (int)(uint)(long)word - 1;
        uint round = (uint)((long)word >> 32);
        lock (_lock)
            return (uint)at < (uint)_used && _places[at].Round == round ? _places[at].Whose : null;
    }

    /// <summary>Takes a word back: nobody is found by it any more.</summary>
    /// <param name="word">The word, given and not yet taken back.</param>
    internal void TakeBack(nint word)
    {
        int at = (int)(uint)(long)word - 1;
        lock (_lock)
        {
            ref Place place = ref _places[at];
            place.Whose = null;
            place.Round++;
            place.NextFree = _free;
            _free = at;
            Out--;
        }
    }
}
