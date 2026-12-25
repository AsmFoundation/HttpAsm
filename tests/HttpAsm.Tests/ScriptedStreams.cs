using System.Buffers.Binary;
using System.Globalization;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>How far an answer of a <see cref="StreamScript"/> goes.</summary>
internal enum StreamEnd
{
    /// <summary>To its end.</summary>
    Whole,

    /// <summary>To <see cref="StreamPlan.At"/> octets of its content; then, once the client has them, the server breaks the stream off, as one does whose program failed in the middle (INTERNAL_ERROR).</summary>
    Broken,

    /// <summary>To <see cref="StreamPlan.At"/> octets of its content; then nothing comes any more, and only the client can end it. (<see cref="StreamPlan.Told"/> is called once the client has them.)</summary>
    Held,

    /// <summary>Nowhere: not even its head comes, and only the client can end it.</summary>
    Silent,

    /// <summary>To its end as well, but for a pause at <see cref="StreamPlan.At"/> octets of its content, which lasts until <see cref="StreamPlan.Until"/> is over.</summary>
    Paused,

    /// <summary>Nowhere: once it may begin, the request is turned away as one that the server did not look at (as those of <see cref="StreamPlan.Refusals"/> are, at once).</summary>
    TurnedAway,
}

/// <summary>What a scripted server does with one request over HTTP/2 or HTTP/3.</summary>
/// <param name="Status">The answer's status.</param>
internal sealed record StreamPlan(int Status)
{
    /// <summary>The answer's fields, in small letters, as both protocols have them.</summary>
    public (string Name, string Value)[] Fields { get; init; } = [];

    /// <summary>A 100 (Continue) goes as soon as the request's head is there, for a client that waits for one before it sends its content.</summary>
    public bool Continues { get; init; }

    /// <summary>Interim answers (1xx) before it.</summary>
    public (int Status, (string Name, string Value)[] Fields)[] Interim { get; init; } = [];

    /// <summary>Its content.</summary>
    public byte[] Content { get; init; } = [];

    /// <summary>The fields behind its content.</summary>
    public (string Name, string Value)[] Trailers { get; init; } = [];

    /// <summary>The answer begins once so many octets of the request's content came, or its end: 0 is at its head, the largest number only behind all of it.</summary>
    public int After { get; init; } = int.MaxValue;

    /// <summary>What the client still has to send when the answer is over is not read any more, and the client is told so: with HTTP/2 by RST_STREAM (NO_ERROR), with HTTP/3 by STOP_SENDING (H3_NO_ERROR) (RFC 9113 8.1, RFC 9114 4.1:
    /// "Clients MUST NOT discard responses as a result"). Else it is read to its end.</summary>
    public bool Stops { get; init; }

    /// <summary>How far the answer goes.</summary>
    public StreamEnd End { get; init; }

    /// <summary>Where a <see cref="StreamEnd.Broken"/> or <see cref="StreamEnd.Held"/> one ends, and a <see cref="StreamEnd.Paused"/> one pauses, in octets of its content.</summary>
    public int At { get; init; }

    /// <summary>How often the request is turned away before it is answered, as one that the server did not look at (REFUSED_STREAM, H3_REQUEST_REJECTED): the client may send it again whatever its method is.</summary>
    public int Refusals { get; init; }

    /// <summary>What a <see cref="StreamEnd.Broken"/> answer waits for before it breaks off, and a <see cref="StreamEnd.Paused"/> one before it goes on; null: nothing. (A break that comes right behind the head is told by the request or by the read,
    /// as it happens; a test that knows which waits here until the program has the head.)</summary>
    public Task? Until { get; init; }

    /// <summary>Called once a <see cref="StreamEnd.Held"/> or <see cref="StreamEnd.Silent"/> answer goes no further. On the server's thread, so it must not wait for anything.</summary>
    public Action? Told { get; init; }
}

/// <summary>What a scripted server allows its clients, and how it behaves whatever a request says.</summary>
internal sealed record StreamSettings
{
    /// <summary>The streams it allows at once (SETTINGS_MAX_CONCURRENT_STREAMS; HTTP/3: the first MAX_STREAMS, and as many more as end). A client that sent more before it could know is answered all the same.</summary>
    public int MaxStreams { get; init; } = 100;

    /// <summary>The window it gives each request's content.</summary>
    public int Window { get; init; } = 65_535;

    /// <summary>The window opens again only once it is used up, so that an upload stands still each time; else with every frame. (HTTP/2; QUIC's opens by its own rule.)</summary>
    public bool GrantsLate { get; init; }

    /// <summary>Between its frames others stand that a client has to pass over or to answer: PING, PRIORITY, frames of types that do not exist.</summary>
    public bool Noisy { get; init; }

    /// <summary>So many requests its first connection takes; then it says GOAWAY, and does not look at any later one: the client has to send those again over another. 0: it never does.</summary>
    public int LeavesAfter { get; init; }
}

/// <summary>A request as a scripted server saw it: what came, and what became of its stream.</summary>
/// <param name="connection">The connection's number, from 1.</param>
/// <param name="stream">The stream.</param>
/// <param name="fields">Its fields, pseudo-fields first.</param>
internal sealed class StreamRequest(int connection, long stream, IReadOnlyList<HpackField> fields)
{
    /// <summary>The connection's number, from 1 in the order they came.</summary>
    public int Connection => connection;

    /// <summary>The stream.</summary>
    public long Stream => stream;

    /// <summary>Its fields, pseudo-fields first, as sent.</summary>
    public IReadOnlyList<HpackField> Fields => fields;

    /// <summary>Its method.</summary>
    public string Method => Field(":method") ?? "";

    /// <summary>Its target, path and query.</summary>
    public string Target => Field(":path") ?? "";

    /// <summary>How many requests for the same target came before it.</summary>
    public int Time { get; set; }

    /// <summary>What is done with it.</summary>
    public StreamPlan Plan { get; set; } = new(200);

    /// <summary>The octets of its content so far.</summary>
    public List<byte> Content { get; } = [];

    /// <summary>Its content came to its end.</summary>
    public bool Ended { get; set; }

    /// <summary>The client broke its content off, by the error's name (HTTP/3's RESET_STREAM; with HTTP/2 that gives the answer up as well).</summary>
    public string? Cut { get; set; }

    /// <summary>The client does not want the answer any more, by the error's name.</summary>
    public string? GivenUp { get; set; }

    /// <summary>The server does not read what is left of its content.</summary>
    public bool Stopped { get; set; }

    /// <summary>The answer is over: to its end, or broken off.</summary>
    public bool Answered { get; set; }

    /// <summary>Both directions of the stream are over, so that neither side holds anything for it.</summary>
    public bool IsOver => (Answered || GivenUp is not null) && (Ended || Stopped || Cut is not null);

    /// <summary>The first field of a name.</summary>
    /// <param name="name">The name, in small letters.</param>
    /// <returns>Its value, or null.</returns>
    public string? Field(string name) => fields.FirstOrDefault(field => field.Name == name)?.Value;
}

/// <summary>What a <see cref="StreamScript"/> can do on a connection, in the words that HTTP/2 and HTTP/3 have in common.</summary>
internal abstract class StreamWire
{
    /// <summary>How many octets of content may go to a stream now.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The octets; 0 or less: none before the client's window opens.</returns>
    public abstract long Room(long stream);

    /// <summary>A head, an interim one's, an answer's, or the fields behind a content.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="end">Nothing follows.</param>
    public abstract void Head(long stream, (string Name, string Value)[] fields, bool end);

    /// <summary>Octets of a content in one frame.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="octets">The octets, no more than <see cref="Room"/> says; none: an empty frame, or with HTTP/3 the end alone.</param>
    /// <param name="end">Nothing follows.</param>
    public abstract void Data(long stream, ReadOnlySpan<byte> octets, bool end);

    /// <summary>
    /// Whether the client has all that went to a stream so far. An answer that breaks off right behind its head is seen or not, as it happens: QUIC gives up with a broken stream what is still on its way (RFC 9000 3.2), and .NET's handler drops over
    /// HTTP/2 a head that its caller had not taken yet when the reset came.
    /// </summary>
    /// <param name="stream">The stream.</param>
    /// <returns>Whether it has. Asked again and again until it is so.</returns>
    public abstract bool HasArrived(long stream);

    /// <summary>Breaks a stream off, both ways, because of the server's own failure.</summary>
    /// <param name="request">The request.</param>
    public abstract void Break(StreamRequest request);

    /// <summary>Turns a request away that the server did not look at.</summary>
    /// <param name="stream">Its stream.</param>
    public abstract void Refuse(long stream);

    /// <summary>Says that the rest of a request's content is not wanted, though nothing is wrong. The answer is over.</summary>
    /// <param name="stream">The stream.</param>
    public abstract void StopReading(long stream);

    /// <summary>Says that no request is looked at behind this one, and that the connection ends with those before it.</summary>
    /// <param name="last">The last stream that is.</param>
    public abstract void Leave(long last);

    /// <summary>A request that came behind <see cref="Leave"/>.</summary>
    /// <param name="stream">Its stream.</param>
    public abstract void PassOver(long stream);

    /// <summary>A frame that changes nothing.</summary>
    /// <param name="stream">A stream that is open.</param>
    /// <param name="random">Who chooses which.</param>
    public abstract void Noise(long stream, Random random);
}

/// <summary>
/// (M5's client, C5) A server's side of requests that go at the same time, over HTTP/2 or HTTP/3: each request gets a plan as its head comes, and all of the plans are carried out at once, a frame of one and then a frame of another, in
/// an order drawn by lot. An answer may begin while its request still comes, stop short, never come, or be turned away. What a client then does is for the test to judge: this only keeps what came, and what became of each stream.
/// </summary>
/// <remarks>All of a script's connections share its state, under <see cref="Gate"/>. The protocols are <see cref="ScriptedStreamOrigin"/>'s.</remarks>
/// <param name="seed">What the order is drawn from. It is not the same in two runs: it goes by what has come so far as well.</param>
/// <param name="settings">What the server allows.</param>
/// <param name="plan">The plan of a request that is looked at, its <see cref="StreamRequest.Time"/> set and its content still to come. Called under <see cref="Gate"/>.</param>
/// <param name="mayBegin">Whether an answer may begin now, its request having come as far as its plan asks: a script holds the answers of several requests back so until all of them are there. Asked again and again, under
/// <see cref="Gate"/>. Null: always.</param>
internal sealed class StreamScript(int seed, StreamSettings settings, Func<StreamRequest, StreamPlan> plan, Func<StreamRequest, bool>? mayBegin = null)
{
    /// <summary>The requests that were looked at, in the order they came.</summary>
    private readonly List<StreamRequest> requests = [];

    /// <summary>How many came for each target.</summary>
    private readonly Dictionary<string, int> times = [];

    /// <summary>How often the next request for each target was turned away so far.</summary>
    private readonly Dictionary<string, int> refused = [];

    /// <summary>The numbers of the connections that are over.</summary>
    private readonly HashSet<int> over = [];

    /// <summary>Held by whoever looks at the script's state: each connection's thread for a frame, and the test for a moment.</summary>
    internal Lock Gate { get; } = new();

    /// <summary>What the server allows.</summary>
    internal StreamSettings Settings => settings;

    /// <summary>The requests so far that were looked at, in the order they came: not those turned away, nor those behind a GOAWAY.</summary>
    /// <returns>A list of its own; the requests in it go on changing until each is over.</returns>
    public List<StreamRequest> Requests()
    {
        lock (Gate)
        {
            return [.. requests];
        }
    }

    /// <summary>Whether a connection is over, whichever side ended it.</summary>
    /// <param name="connection">Its number, from 1.</param>
    /// <returns>True when it is.</returns>
    public bool IsOver(int connection)
    {
        lock (Gate)
        {
            return over.Contains(connection);
        }
    }

    /// <summary>A connection is over. Under <see cref="Gate"/>.</summary>
    /// <param name="connection">Its number.</param>
    internal void End(int connection) => over.Add(connection);

    /// <summary>Waits until every request's stream is over, both ways: what a client keeps open once its program is done with it, it has forgotten.</summary>
    /// <param name="ms">For how long.</param>
    /// <returns>True once they are.</returns>
    public async Task<bool> SettleAsync(int ms)
    {
        long until = Environment.TickCount64 + ms;
        while (true)
        {
            lock (Gate)
            {
                if (requests.All(request => request.IsOver))
                {
                    return true;
                }
            }

            if (Environment.TickCount64 > until)
            {
                return false;
            }

            await Task.Delay(2);
        }
    }

    /// <summary>A connection's part of the script.</summary>
    /// <param name="number">The connection's number, from 1.</param>
    /// <param name="wire">What carries it.</param>
    /// <returns>It; its caller tells it what comes, and has it do one thing after the other (<see cref="StreamSide.Step"/>), all under <see cref="Gate"/>.</returns>
    public StreamSide Open(int number, StreamWire wire) => new(this, number, wire, new Random(unchecked(seed * 31 + number)));

    /// <summary>Takes a request in, unless it is one that its plan turns away.</summary>
    /// <param name="request">The request, its head there.</param>
    /// <returns>False: it is turned away this time.</returns>
    internal bool Take(StreamRequest request)
    {
        request.Time = times.GetValueOrDefault(request.Target);
        request.Plan = plan(request);
        int before = refused.GetValueOrDefault(request.Target);
        if (before < request.Plan.Refusals)
        {
            refused[request.Target] = before + 1;
            return false;
        }

        refused.Remove(request.Target);
        times[request.Target] = request.Time + 1;
        requests.Add(request);
        return true;
    }

    /// <summary>Whether an answer may begin, its request having come far enough.</summary>
    /// <param name="request">The request.</param>
    /// <returns>What the test says.</returns>
    internal bool MayBegin(StreamRequest request) => mayBegin?.Invoke(request) ?? true;
}

/// <summary>One connection of a <see cref="StreamScript"/>. Every call under the script's gate, and from the connection's own thread.</summary>
/// <param name="script">The script.</param>
/// <param name="number">The connection's number.</param>
/// <param name="wire">What carries it.</param>
/// <param name="random">Who chooses what is next.</param>
internal sealed class StreamSide(StreamScript script, int number, StreamWire wire, Random random)
{
    /// <summary>How far an answer is.</summary>
    /// <param name="Request">Its request.</param>
    private sealed record Answer(StreamRequest Request)
    {
        /// <summary>The interim answers that went.</summary>
        public int Interim { get; set; }

        /// <summary>It has begun.</summary>
        public bool Begun { get; set; }

        /// <summary>Its head went.</summary>
        public bool Headed { get; set; }

        /// <summary>The octets of its content that went.</summary>
        public int Sent { get; set; }

        /// <summary>It goes no further (<see cref="StreamEnd.Held"/>, <see cref="StreamEnd.Silent"/>).</summary>
        public bool Holds { get; set; }

        /// <summary>It goes to its end from here on.</summary>
        public bool GoesOn => Request.Plan.End == StreamEnd.Whole || (Request.Plan.End == StreamEnd.Paused && Request.Plan.Until is not { IsCompleted: false });

        /// <summary>The octets of its content that are to go.</summary>
        public int Limit => GoesOn ? Request.Plan.Content.Length : Math.Min(Request.Plan.At, Request.Plan.Content.Length);

        /// <summary>The next thing is a piece of its content.</summary>
        public bool IsAtItsContent => Headed && Sent < Limit;
    }

    /// <summary><see cref="StreamRequest.GivenUp"/> and <see cref="StreamRequest.Cut"/> of a stream that was still open when its connection ended, in the place of an error's name.</summary>
    public const string WithTheConnection = "with the connection";

    /// <summary>The connection's streams, over or not.</summary>
    private readonly Dictionary<long, Answer> answers = [];

    /// <summary>The newest stream that was looked at; -1: none yet.</summary>
    private long newest = -1;

    /// <summary>GOAWAY went: no later stream is looked at.</summary>
    private bool left;

    /// <summary>Whether a stream's content is still read: false for one turned away, passed over, stopped or broken off, and for one that is not known.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>Whether it is.</returns>
    public bool Reads(long stream) => answers.TryGetValue(stream, out Answer? answer) && !answer.Request.Ended && !answer.Request.Stopped && answer.Request.Cut is null && answer.Request.GivenUp is null;

    /// <summary>A request's head came.</summary>
    /// <param name="stream">Its stream.</param>
    /// <param name="fields">Its fields.</param>
    /// <param name="end">It has no content.</param>
    public void OnHead(long stream, IReadOnlyList<HpackField> fields, bool end)
    {
        if (left && stream > newest)
        {
            wire.PassOver(stream);
            return;
        }

        var request = new StreamRequest(number, stream, fields) { Ended = end };
        if (!script.Take(request))
        {
            wire.Refuse(stream);
            return;
        }

        answers.Add(stream, new Answer(request));
        newest = Math.Max(newest, stream);
        if (request.Plan.Continues && !end)
        {
            wire.Head(stream, [(":status", "100")], end: false);
        }

        if (number == 1 && !left && answers.Count == script.Settings.LeavesAfter)
        {
            left = true;
            wire.Leave(newest);
        }
    }

    /// <summary>Octets of a request's content came.</summary>
    /// <param name="stream">Its stream.</param>
    /// <param name="octets">The octets.</param>
    /// <param name="end">They are the last.</param>
    public void OnContent(long stream, ReadOnlySpan<byte> octets, bool end)
    {
        if (Reads(stream))
        {
            StreamRequest request = answers[stream].Request;
            request.Content.AddRange(octets);
            request.Ended = end;
        }
    }

    /// <summary>The client ended a stream by an error.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="error">The error's name.</param>
    /// <param name="content">Its content ends so.</param>
    /// <param name="answer">It does not want the answer any more.</param>
    public void OnGivenUp(long stream, string error, bool content, bool answer)
    {
        if (answers.TryGetValue(stream, out Answer? given))
        {
            if (content && !given.Request.Ended)
            {
                given.Request.Cut ??= error;
            }

            if (answer)
            {
                given.Request.GivenUp ??= error;
            }
        }
    }

    /// <summary>The connection is over, and with it every stream that was still open: a client that closes a connection gives up what goes on over it.</summary>
    public void OnEnd()
    {
        script.End(number);
        foreach (long stream in answers.Keys)
        {
            OnGivenUp(stream, WithTheConnection, content: true, answer: !answers[stream].Request.Answered);
        }
    }

    /// <summary>Does one thing for one of the answers that can go on, chosen by lot.</summary>
    /// <returns>False: there is nothing to do until something comes.</returns>
    public bool Step()
    {
        Answer[] ready = [.. answers.Values.Where(CanGoOn)];
        if (ready.Length == 0)
        {
            return false;
        }

        Answer one = ready[random.Next(ready.Length)];
        one.Begun = true;
        if (script.Settings.Noisy && random.Next(4) == 0)
        {
            wire.Noise(one.Request.Stream, random);
        }

        GoOn(one);
        return true;
    }

    /// <summary>Whether an answer has something to do now.</summary>
    /// <param name="answer">The answer.</param>
    /// <returns>Whether it has.</returns>
    private bool CanGoOn(Answer answer)
    {
        StreamRequest request = answer.Request;
        if (request.Answered || answer.Holds || request.GivenUp is not null)
        {
            return false;
        }

        if (!answer.Begun && !((request.Ended || request.Content.Count >= request.Plan.After) && script.MayBegin(request)))
        {
            return false;
        }

        if (answer.IsAtItsContent)
        {
            return wire.Room(request.Stream) > 0;
        }

        return !answer.Headed || answer.GoesOn
               || (request.Plan.End != StreamEnd.Paused && wire.HasArrived(request.Stream) && (request.Plan.End == StreamEnd.Held || request.Plan.Until is not { IsCompleted: false }));
    }

    /// <summary>An answer's next frame.</summary>
    /// <param name="answer">The answer.</param>
    private void GoOn(Answer answer)
    {
        StreamRequest request = answer.Request;
        StreamPlan plan = request.Plan;
        if (plan.End == StreamEnd.Silent)
        {
            answer.Holds = true;
            plan.Told?.Invoke();
            return;
        }

        if (plan.End == StreamEnd.TurnedAway)
        {
            wire.Refuse(request.Stream);
            request.Answered = request.Stopped = true;
            return;
        }

        if (answer.Interim < plan.Interim.Length)
        {
            (int status, (string, string)[] fields) = plan.Interim[answer.Interim++];
            wire.Head(request.Stream, [(":status", status.ToString(CultureInfo.InvariantCulture)), .. fields], end: false);
            return;
        }

        bool isLast = answer.GoesOn && plan.Trailers.Length == 0;
        if (!answer.Headed)
        {
            // (an answer without content ends with its head, or behind it: servers do both)
            bool ends = isLast && plan.Content.Length == 0 && random.Next(3) > 0;
            wire.Head(request.Stream, [(":status", plan.Status.ToString(CultureInfo.InvariantCulture)), .. plan.Fields], ends);
            answer.Headed = true;
            End(request, ends);
            return;
        }

        if (answer.IsAtItsContent)
        {
            // Pieces of an octet, of some dozens, of thousands: few of the small ones where there is much to send.
            int left = answer.Limit - answer.Sent, size = random.Next(4) switch { 0 when left < 3_000 => 1, 1 when left < 3_000 => random.Next(1, 100), 2 => random.Next(1, 5_000), _ => 16_384 };
            size = (int)Math.Min(Math.Min(size, left), wire.Room(request.Stream));
            bool ends = isLast && size == left && random.Next(3) > 0;
            wire.Data(request.Stream, plan.Content.AsSpan(answer.Sent, size), ends);
            answer.Sent += size;
            End(request, ends);
            return;
        }

        switch (plan.End)
        {
            case StreamEnd.Held:
                answer.Holds = true;
                plan.Told?.Invoke();
                break;
            case StreamEnd.Broken:
                wire.Break(request);
                request.Answered = request.Stopped = true;
                break;
            default:
                if (plan.Trailers.Length > 0)
                {
                    wire.Head(request.Stream, plan.Trailers, end: true);
                }
                else
                {
                    wire.Data(request.Stream, [], end: true);
                }

                End(request, true);
                break;
        }
    }

    /// <summary>What is left to do as an answer ends.</summary>
    /// <param name="request">Its request.</param>
    /// <param name="ends">It does.</param>
    private void End(StreamRequest request, bool ends)
    {
        if (!ends)
        {
            return;
        }

        request.Answered = true;
        if (request.Plan.Stops && Reads(request.Stream))
        {
            request.Stopped = true;
            wire.StopReading(request.Stream);
        }
    }
}

/// <summary>
/// (M5's client, C5) A server on 127.0.0.1 that carries a <see cref="StreamScript"/> out over HTTP/2 in the clear (<see cref="RawH2Origin"/>) or over HTTP/3 (<see cref="RawH3Origin"/>). Its frames are written by the tests' own code; what HTTP/3's
/// stand on is the library's QUIC.
/// </summary>
internal sealed class ScriptedStreamOrigin : IDisposable
{
    /// <summary>The server of HTTP/2, or null.</summary>
    private readonly RawH2Origin? http2;

    /// <summary>The server of HTTP/3, or null.</summary>
    private readonly RawH3Origin? http3;

    /// <summary>HTTP/3's connections, by their numbers. The origin's thread's own.</summary>
    private readonly Dictionary<int, (StreamSide Side, Http3Wire Wire, Dictionary<ulong, Http3Frames> Came)> sides = [];

    /// <summary>Starts one.</summary>
    /// <param name="script">The script.</param>
    /// <param name="credential">What it shows over HTTP/3, for a client that knows its root; null: HTTP/2 in the clear.</param>
    public ScriptedStreamOrigin(StreamScript script, TlsInteropTests.Credential? credential = null)
    {
        StreamSettings settings = script.Settings;
        if (credential is null)
        {
            http2 = new RawH2Origin((peer, number) => ServeHttp2(script, peer, number));
        }
        else
        {
            http3 = new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, parameters => parameters with
            {
                InitialMaxStreamsBidi = (ulong)settings.MaxStreams,
                InitialMaxStreamDataBidiRemote = (ulong)settings.Window,
            }, early: true, credential: credential)
            {
                Turn = (peer, events) => ServeHttp3(script, peer, events),
            };
        }
    }

    /// <summary>Its port.</summary>
    public int Port => http2?.Port ?? http3!.Port;

    /// <summary>What its threads met: a client that broke the protocol, or a fault of the script's own.</summary>
    /// <exception cref="Xunit.Sdk.XunitException">There was something.</exception>
    public void AssertNoFailures()
    {
        http2?.AssertNoFailures();
        http3?.AssertNoFailure();
    }

    /// <summary>Stops it.</summary>
    public void Dispose()
    {
        http2?.Dispose();
        http3?.Dispose();
    }

    // ------------------------------------------------------------------------------------------------- HTTP/2

    /// <summary>Serves one connection of HTTP/2 until its client closes it: between two frames, or in the middle of what it is sent.</summary>
    /// <param name="script">The script.</param>
    /// <param name="peer">The connection.</param>
    /// <param name="number">Its number.</param>
    /// <exception cref="IOException">The client gave the connection up for an error of ours, or sent what is no HTTP/2 (<see cref="AssertNoFailures"/> tells it).</exception>
    private static void ServeHttp2(StreamScript script, H2Peer peer, int number)
    {
        var wire = new Http2Wire(peer);
        StreamSide side = script.Open(number, wire);
        try
        {
            CarryOn(script, side, wire, peer);
        }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.Shutdown or SocketError.ConnectionReset or SocketError.ConnectionAborted)
        {
            // (whoever still waited for something on the connection says so on the other side)
        }
        finally
        {
            lock (script.Gate)
            {
                side.OnEnd();
            }
        }
    }

    /// <summary>Serves one connection of HTTP/2 until its client closes it.</summary>
    /// <param name="script">The script.</param>
    /// <param name="side">The connection's part of it.</param>
    /// <param name="wire">What carries that.</param>
    /// <param name="peer">The connection.</param>
    /// <exception cref="IOException">As <see cref="ServeHttp2"/>'s.</exception>
    /// <exception cref="SocketException">The client closed the connection in the middle of what it was sent.</exception>
    private static void CarryOn(StreamScript script, StreamSide side, Http2Wire wire, H2Peer peer)
    {
        StreamSettings settings = script.Settings;
        var owed = new Dictionary<int, int>();
        peer.Handshake((3, (uint)settings.MaxStreams), (4, (uint)settings.Window));
        while (true)
        {
            // One thing done, then one thing read, if there is one: so what comes and what goes meet in every order.
            bool goesOn;
            lock (script.Gate)
            {
                goesOn = side.Step();
            }

            if (!peer.Comes(goesOn ? 0 : 5))
            {
                continue;
            }

            if (peer.ReadFrame() is not { } frame)
            {
                return;
            }

            lock (script.Gate)
            {
                switch (frame.Type)
                {
                    case H2Peer.Settings when (frame.Flags & H2Peer.Ack) == 0:
                        peer.SendFrame(H2Peer.Settings, H2Peer.Ack, 0, []);
                        break;
                    case H2Peer.Ping when (frame.Flags & H2Peer.Ack) == 0:
                        peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, frame.Payload);
                        break;
                    case H2Peer.Ping:
                        wire.OnPong(frame.Payload);
                        break;
                    case H2Peer.Headers when (frame.Flags & H2Peer.EndHeaders) != 0:
                        side.OnHead(frame.Stream, peer.FieldsOf(frame.Stream), (frame.Flags & H2Peer.EndStream) != 0);
                        break;
                    case H2Peer.Data:
                        side.OnContent(frame.Stream, frame.Payload, (frame.Flags & H2Peer.EndStream) != 0);
                        Grant(peer, side, frame, settings, owed);
                        break;
                    case H2Peer.RstStream:
                        side.OnGivenUp(frame.Stream, Http2Wire.Name(BinaryPrimitives.ReadUInt32BigEndian(frame.Payload)), content: true, answer: true);
                        break;
                    case H2Peer.GoAway when BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(4)) is not H2Peer.NoError and var error:
                        throw new IOException($"The client gave the connection up: {Http2Wire.Name(error)}");
                    default:
                        break;
                }
            }
        }
    }

    /// <summary>Gives back what a DATA frame took of the windows: the connection's at once, whatever became of its stream, since all of the others live by it; the stream's by the script's rule.</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="side">Its part of the script.</param>
    /// <param name="frame">The frame.</param>
    /// <param name="settings">The rule.</param>
    /// <param name="owed">What each stream has not been given back yet.</param>
    private static void Grant(H2Peer peer, StreamSide side, H2Frame frame, StreamSettings settings, Dictionary<int, int> owed)
    {
        if (frame.Payload.Length == 0)
        {
            return;
        }

        peer.SendU32(H2Peer.WindowUpdate, 0, (uint)frame.Payload.Length);
        int octets = owed[frame.Stream] = owed.GetValueOrDefault(frame.Stream) + frame.Payload.Length;
        if (side.Reads(frame.Stream) && (!settings.GrantsLate || octets >= settings.Window))
        {
            peer.SendU32(H2Peer.WindowUpdate, frame.Stream, (uint)octets);
            owed[frame.Stream] = 0;
        }
    }

    /// <summary>HTTP/2's frames.</summary>
    /// <param name="peer">The connection.</param>
    private sealed class Http2Wire(H2Peer peer) : StreamWire
    {
        /// <summary>How long after the client's word that it has what went before a PING its caller is given to take it, ms: its connection's own code answers a PING, and only wakes the request's.</summary>
        private const int AMoment = 5;

        /// <summary>For each stream the frames that went to it, how many of them had gone when the last PING did, how many when the last answered one did, and when that answer came.</summary>
        private readonly Dictionary<long, (int Frames, int Asked, int Arrived, long At)> frames = [];

        /// <summary>An error's name (RFC 9113 7), the one that both protocols have for the same.</summary>
        /// <param name="error">The error.</param>
        /// <returns>The name; the number where there is none here.</returns>
        public static string Name(uint error) => error switch
        {
            H2Peer.NoError => "NO_ERROR",
            H2Peer.Cancel => "CANCEL",
            H2Peer.InternalError => "INTERNAL_ERROR",
            _ => error.ToString(CultureInfo.InvariantCulture),
        };

        /// <inheritdoc/>
        public override long Room(long stream) => peer.Room((int)stream);

        /// <inheritdoc/>
        public override void Head(long stream, (string Name, string Value)[] fields, bool end)
        {
            Count(stream);
            peer.SendHeaders((int)stream, end, fields);
        }

        /// <inheritdoc/>
        public override void Data(long stream, ReadOnlySpan<byte> octets, bool end)
        {
            Count(stream);
            peer.SendData((int)stream, octets, end);
        }

        /// <summary>A frame goes to a stream.</summary>
        /// <param name="stream">The stream.</param>
        private void Count(long stream)
        {
            (int Frames, int Asked, int Arrived, long At) of = frames.GetValueOrDefault(stream);
            frames[stream] = of with { Frames = of.Frames + 1 };
        }

        /// <summary>Asks the client by a PING that names the stream and its frames, once for each number of them: it answers in the order in which it reads.</summary>
        /// <param name="stream">The stream.</param>
        /// <returns>Whether it has answered, and had a moment since.</returns>
        public override bool HasArrived(long stream)
        {
            (int sent, int asked, int arrived, long at) = frames.GetValueOrDefault(stream);
            if (asked < sent)
            {
                byte[] question = new byte[8];
                BinaryPrimitives.WriteInt32BigEndian(question, (int)stream);
                BinaryPrimitives.WriteInt32BigEndian(question.AsSpan(4), sent);
                peer.SendFrame(H2Peer.Ping, 0, 0, question);
                frames[stream] = (sent, sent, arrived, at);
            }

            return arrived == sent && Environment.TickCount64 - at >= AMoment;
        }

        /// <summary>The client answered a PING.</summary>
        /// <param name="question">What the PING said; one that <see cref="Noise"/> sent names no stream that there is.</param>
        public void OnPong(ReadOnlySpan<byte> question)
        {
            long stream = BinaryPrimitives.ReadInt32BigEndian(question);
            if (frames.TryGetValue(stream, out (int Frames, int Asked, int Arrived, long At) of))
            {
                frames[stream] = of with { Arrived = BinaryPrimitives.ReadInt32BigEndian(question[4..]), At = Environment.TickCount64 };
            }
        }

        /// <inheritdoc/>
        public override void Break(StreamRequest request) => peer.SendU32(H2Peer.RstStream, (int)request.Stream, H2Peer.InternalError);

        /// <inheritdoc/>
        public override void Refuse(long stream) => peer.SendU32(H2Peer.RstStream, (int)stream, H2Peer.RefusedStream);

        /// <inheritdoc/>
        public override void StopReading(long stream) => peer.SendU32(H2Peer.RstStream, (int)stream, H2Peer.NoError);

        /// <inheritdoc/>
        public override void Leave(long last) => peer.SendGoAway((int)last, H2Peer.NoError);

        /// <inheritdoc/>
        public override void PassOver(long stream)
        {
            // (RFC 9113 6.8: what comes on it is ignored, and the client knows that by the GOAWAY)
        }

        /// <inheritdoc/>
        public override void Noise(long stream, Random random)
        {
            byte[] octets = new byte[random.Next(3) == 0 ? 0 : random.Next(60)];
            random.NextBytes(octets);
            switch (random.Next(4))
            {
                case 0:
                    peer.SendFrame(H2Peer.Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);
                    break;
                case 1:
                    peer.SendFrame(H2Peer.Priority, 0, (int)stream, [0, 0, 0, 0, 16]);
                    break;
                case 2:
                    peer.SendFrame(0x2A, random.Next(256), 0, octets);
                    break;
                default:
                    peer.SendFrame(0xEE, random.Next(256), (int)stream, octets);
                    break;
            }
        }
    }

    // ------------------------------------------------------------------------------------------------- HTTP/3

    /// <summary>One turn of a connection of HTTP/3: what came, then what can be done.</summary>
    /// <param name="script">The script.</param>
    /// <param name="peer">The connection.</param>
    /// <param name="events">What happened to it since the turn before.</param>
    /// <exception cref="IOException">The client ended the connection with an error (<see cref="AssertNoFailures"/> tells it).</exception>
    private void ServeHttp3(StreamScript script, H3Peer peer, IReadOnlyList<QuicSeen> events)
    {
        if (!sides.TryGetValue(peer.Number, out (StreamSide Side, Http3Wire Wire, Dictionary<ulong, Http3Frames> Came) of))
        {
            var wire = new Http3Wire(peer);
            sides.Add(peer.Number, of = (script.Open(peer.Number, wire), wire, []));
        }

        lock (script.Gate)
        {
            foreach (QuicSeen e in events)
            {
                switch (e.Kind)
                {
                    case QuicApi.EventStream when e.A % 4 == 0:
                        OnOctets(of.Side, of.Came, peer, e);
                        break;
                    case QuicApi.EventStreamReset:
                        of.Side.OnGivenUp((long)e.A, Http3Wire.Name(e.B), content: true, answer: false);
                        break;
                    case QuicApi.EventStopSending:
                        of.Side.OnGivenUp((long)e.A, Http3Wire.Name(e.B), content: false, answer: true);
                        break;
                    case QuicApi.EventAcked:
                        of.Wire.OnArrived((long)e.A, (long)e.B);
                        break;
                    case QuicApi.EventClosed:
                        of.Side.OnEnd();
                        if (e.A is not (0 or 0x100))
                        {
                            throw new IOException($"The connection ended with {e.A:x}.");
                        }

                        break;
                    default:
                        break;
                }
            }

            // As much as can be done, but for a pause now and then, in which the client's next datagrams are read.
            while (peer.Connection.State == QuicApi.StateConnected && of.Side.Step() && Random.Shared.Next(16) > 0)
            {
            }
        }
    }

    /// <summary>Octets came on a request's stream: its head once that is whole, and what is new of its content.</summary>
    /// <param name="side">The connection's part of the script.</param>
    /// <param name="came">What came of each request's stream so far.</param>
    /// <param name="peer">The connection.</param>
    /// <param name="e">The event: the stream, its next octets, and whether they are the last.</param>
    private static void OnOctets(StreamSide side, Dictionary<ulong, Http3Frames> came, H3Peer peer, QuicSeen e)
    {
        if (!came.TryGetValue(e.A, out Http3Frames? frames))
        {
            came.Add(e.A, frames = new Http3Frames());
        }

        byte[] content = frames.Take(e.Data ?? []);
        bool ended = (e.Flags & QuicApi.EfFin) != 0;
        if (!frames.IsTold)
        {
            // (the connection has read the head already, all of the turn's events before the script's first)
            if (!frames.HasHead || peer.Requests.LastOrDefault(request => request.Stream == e.A) is not { } head)
            {
                return;
            }

            frames.IsTold = true;
            side.OnHead((long)e.A, head.Fields, ended && content.Length == 0);
        }

        side.OnContent((long)e.A, content, ended);
    }

    /// <summary>
    /// The frames of a request's stream, taken apart as they come: a frame ends anywhere in a datagram, and the next begins there (RFC 9114 7.1). (Until 2026-12-25 all that had come was parsed again with every datagram. An upload of 300 KB took
    /// some 150 MB of copies so, and twenty at a time next to a busy machine so long that their client seemed to hang.)
    /// </summary>
    private sealed class Http3Frames
    {
        /// <summary>The first octets of a frame whose type and length are not whole yet.</summary>
        private readonly List<byte> begun = [];

        /// <summary>The octets of the present frame's payload that are still to come.</summary>
        private ulong left;

        /// <summary>The present frame's type; meaningless while <see cref="left"/> is 0.</summary>
        private ulong type;

        /// <summary>The request's HEADERS came whole.</summary>
        public bool HasHead { get; private set; }

        /// <summary>The script has the request.</summary>
        public bool IsTold { get; set; }

        /// <summary>Takes the stream's next octets.</summary>
        /// <param name="octets">They, in order.</param>
        /// <returns>Those of them that are content.</returns>
        public byte[] Take(ReadOnlySpan<byte> octets)
        {
            var content = new List<byte>();
            while (true)
            {
                if (left > 0)
                {
                    int n = (int)Math.Min(left, (ulong)octets.Length);
                    if (type == H3.Data)
                    {
                        content.AddRange(octets[..n]);
                    }

                    octets = octets[n..];
                    left -= (ulong)n;
                    HasHead |= left == 0 && type == H3.Headers;
                    if (left > 0)
                    {
                        break;
                    }
                }

                if (octets.IsEmpty)
                {
                    break;
                }

                begun.Add(octets[0]);
                octets = octets[1..];
                if (Header(out type, out left))
                {
                    begun.Clear();
                    HasHead |= left == 0 && type == H3.Headers;
                }
            }

            return [.. content];
        }

        /// <summary>Reads a frame's type and length out of <see cref="begun"/>.</summary>
        /// <param name="kind">The type.</param>
        /// <param name="length">The payload's octets.</param>
        /// <returns>False: they are not whole yet.</returns>
        private bool Header(out ulong kind, out ulong length)
        {
            int at = 0;
            length = 0;
            return Number(ref at, out kind) && Number(ref at, out length);
        }

        /// <summary>Reads a variable-length integer (RFC 9000 16).</summary>
        /// <param name="at">Where it begins; behind it, afterwards.</param>
        /// <param name="value">It.</param>
        /// <returns>False: it is not whole yet.</returns>
        private bool Number(ref int at, out ulong value)
        {
            value = 0;
            if (at >= begun.Count || begun.Count - at < 1 << (begun[at] >> 6))
            {
                return false;
            }

            int length = 1 << (begun[at] >> 6);
            value = (ulong)(begun[at] & 0x3F);
            for (int i = 1; i < length; i++)
            {
                value = (value << 8) | begun[at + i];
            }

            at += length;
            return true;
        }
    }

    /// <summary>HTTP/3's frames on QUIC's streams.</summary>
    /// <param name="peer">The connection.</param>
    private sealed class Http3Wire(H3Peer peer) : StreamWire
    {
        /// <summary>Errors (RFC 9114 8.1).</summary>
        private const ulong NoError = 0x100, InternalError = 0x102, RequestRejected = 0x10b, RequestCancelled = 0x10c;

        /// <summary>For each stream the octets that went to it, and how many of them the client has acknowledged.</summary>
        private readonly Dictionary<long, (long Sent, long Arrived)> octets = [];

        /// <summary>An error's name, HTTP/2's for the same.</summary>
        /// <param name="error">The error.</param>
        /// <returns>The name; the number where there is none here.</returns>
        public static string Name(ulong error) => error switch
        {
            NoError => "NO_ERROR",
            RequestCancelled => "CANCEL",
            InternalError => "INTERNAL_ERROR",
            _ => $"0x{error:x}",
        };

        /// <summary>Any number: the connection keeps what the client's window has no room for.</summary>
        /// <param name="stream">The stream.</param>
        /// <returns>The largest number.</returns>
        public override long Room(long stream) => long.MaxValue;

        /// <inheritdoc/>
        public override void Head(long stream, (string Name, string Value)[] fields, bool end) => Write(stream, peer.Head((ulong)stream, fields), end);

        /// <inheritdoc/>
        public override void Data(long stream, ReadOnlySpan<byte> octets, bool end) => Write(stream, octets.IsEmpty ? [] : H3Peer.Data(octets.ToArray()), end);

        /// <summary>Writes frames to a request's stream, and counts them; nothing where its client gave the answer up.</summary>
        /// <remarks>The connection knows of a STOP_SENDING, and resets the stream, as the datagram comes; the script hears of it when it takes that event, behind the request's head, say, that came in the same datagram and that it answers with a
        /// 100 at once. (Until 2026-12-25 such a refusal ended the origin's thread, and every request over it waited for good: <see cref="HttpClientStormTests"/>.)</remarks>
        /// <param name="stream">The stream.</param>
        /// <param name="frames">The frames; none: the end alone.</param>
        /// <param name="end">Nothing follows.</param>
        /// <exception cref="Xunit.Sdk.XunitException">The connection refused the write, and not for the client's word.</exception>
        private void Write(long stream, byte[] frames, bool end)
        {
            int answered = peer.Connection.Write((ulong)stream, frames, end);
            if (answered != 0)
            {
                Assert.True(peer.Connection.Events.Any(e => e.Kind == QuicApi.EventStopSending && e.A == (ulong)stream), $"httpasm_quic_stream_write({stream}): {answered}, and its client did not stop it");
                return;
            }

            (long sent, long arrived) = octets.GetValueOrDefault(stream);
            octets[stream] = (sent + frames.Length, arrived);
        }

        /// <summary>The client acknowledged octets of a stream.</summary>
        /// <param name="stream">The stream.</param>
        /// <param name="arrived">How many from its beginning on.</param>
        public void OnArrived(long stream, long arrived) => octets[stream] = octets.GetValueOrDefault(stream) with { Arrived = arrived };

        /// <inheritdoc/>
        public override bool HasArrived(long stream) => octets.GetValueOrDefault(stream) is var (sent, arrived) && arrived >= sent;

        /// <inheritdoc/>
        public override void Break(StreamRequest request)
        {
            Assert.Equal(0, peer.Connection.ResetStream((ulong)request.Stream, InternalError));
            if (!request.Ended && request.Cut is null)
            {
                Assert.Equal(0, peer.Connection.StopStream((ulong)request.Stream, InternalError));
            }
        }

        /// <inheritdoc/>
        public override void Refuse(long stream)
        {
            _ = peer.Connection.ResetStream((ulong)stream, RequestRejected);
            _ = peer.Connection.StopStream((ulong)stream, RequestRejected);     // (there is nothing to stop where the request came whole)
        }

        /// <inheritdoc/>
        public override void StopReading(long stream) => _ = peer.Connection.StopStream((ulong)stream, NoError);

        /// <summary>GOAWAY on the control stream: the first stream that is not looked at (RFC 9114 5.2).</summary>
        /// <param name="last">The last one that is.</param>
        public override void Leave(long last) => peer.Write(peer.Control!.Value, H3Wire.Frame(H3.Goaway, H3Wire.Varint((ulong)last + 4)), fin: false);

        /// <inheritdoc/>
        public override void PassOver(long stream) => Refuse(stream);

        /// <summary>A frame of a type that is reserved for this (RFC 9114 7.2.8).</summary>
        /// <param name="stream">The stream.</param>
        /// <param name="random">Who chooses which.</param>
        public override void Noise(long stream, Random random)
        {
            byte[] payload = new byte[random.Next(3) == 0 ? 0 : random.Next(60)];
            random.NextBytes(payload);
            Write(stream, H3Wire.Frame(0x21 + (0x1fUL * (ulong)random.Next(1000)), payload), end: false);
        }
    }
}
