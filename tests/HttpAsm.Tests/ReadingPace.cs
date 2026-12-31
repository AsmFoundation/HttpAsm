using System.Diagnostics;

namespace HttpAsm.Tests;

/// <summary>
/// How fast a test's own thread read, for one that asks something of a server on the condition that its client reads: a busy machine may hold that thread up, and then the server is right to cut it. Ask <see cref="Slowest"/> before blaming the
/// server, with as many octets as the client's kernel may keep to itself before it tells the server's that there is room again (twice its receive buffer).
/// </summary>
internal sealed class ReadingPace
{
    /// <summary>When how many octets had come, in order, the beginning first.</summary>
    private readonly List<(long At, long Octets)> _marks = [(0, 0)];

    /// <summary>The reader's time, from this object's making on.</summary>
    private readonly Stopwatch _clock = Stopwatch.StartNew();

    /// <summary>How long it has been reading, ms.</summary>
    public long ElapsedMs => _clock.ElapsedMilliseconds;

    /// <summary>How long ago the last octets came, ms: a connection that is reset takes what lies unread with it, so a reader that was held up behind them sees none that would show it (<see cref="Slowest"/>).</summary>
    public long SinceLast => _clock.ElapsedMilliseconds - _marks[^1].At;

    /// <summary>How long the last so many octets took, up to now, ms: ask it as well where the connection was cut. What the reader was held up over then never came, and <see cref="Slowest"/> knows only of what did.</summary>
    /// <param name="octets">How many; all that came, from this object's making on, where that is fewer.</param>
    /// <returns>The time, ms.</returns>
    public long Latest(long octets)
    {
        int from = _marks.Count - 1;
        while (from > 0 && _marks[^1].Octets - _marks[from].Octets < octets)
        {
            from--;
        }

        return _clock.ElapsedMilliseconds - _marks[from].At;
    }

    /// <summary>So many octets have come by now. Call it behind each read, on the reader's own thread.</summary>
    /// <param name="octets">How many in all.</param>
    public void Came(long octets) => _marks.Add((_clock.ElapsedMilliseconds, octets));

    /// <summary>The longest time that the reader needed for so many octets, wherever in its reading.</summary>
    /// <param name="octets">How many.</param>
    /// <returns>The time, ms; 0 when it never had so many.</returns>
    public long Slowest(long octets)
    {
        long slowest = 0;
        for (int from = 0, to = 0; to < _marks.Count; to++)
        {
            for (; _marks[to].Octets - _marks[from].Octets >= octets; from++)
            {
                slowest = Math.Max(slowest, _marks[to].At - _marks[from].At);
            }
        }

        return slowest;
    }
}
