using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// A server's judge of its clients' certificates, for the tests (httpasm_tls_judge_fn): every question is written down as it came, and the test decides what is said of it, at once or later. And who gets back what was kept with a
/// connection (httpasm_connection_end_fn).
/// </summary>
/// <remarks>Footgun: it has to outlive the server that it is given to, and a question that is left open has to be answered before that server goes, as httpasm.h asks of any program. Declare it before the server.</remarks>
internal sealed unsafe class TlsJudge : IDisposable
{
    /// <summary>Leads from the native context to this object.</summary>
    private GCHandle handle;

    /// <summary>The questions that nobody has taken with <see cref="Next"/> yet.</summary>
    private readonly BlockingCollection<Question> untaken = [];

    /// <summary>Makes a judge that lets everybody in at once.</summary>
    public TlsJudge() => handle = GCHandle.Alloc(this);

    /// <summary>What is said of a question at once: 0, an alert, or <see cref="Native.TlsLater"/>. Runs on the server's worker.</summary>
    public Func<Question, int> Verdict { get; set; } = _ => 0;

    /// <summary>Every question so far, in the order in which they came.</summary>
    public ConcurrentQueue<Question> Questions { get; } = new();

    /// <summary>What came back as connections went, each with the thread that said so.</summary>
    public ConcurrentQueue<(nint State, int Thread)> Ended { get; } = new();

    /// <summary>What went wrong in the callbacks themselves: an exception must not reach the worker's assembly.</summary>
    public ConcurrentQueue<Exception> Failures { get; } = new();

    /// <summary>Sets a server's judge and its connections' end.</summary>
    /// <param name="options">The options, before the create.</param>
    public void Install(ref ServerOptions options)
    {
        options.TlsJudge = (nint)(delegate* unmanaged[Cdecl]<nint, nint, nint, nint, int>)&OnQuestion;
        options.TlsJudgeContext = GCHandle.ToIntPtr(handle);
        InstallEnd(ref options);
    }

    /// <summary>Sets who gets back what was kept with a connection, and no judge.</summary>
    /// <param name="options">The options, before the create.</param>
    public void InstallEnd(ref ServerOptions options)
    {
        options.ConnectionEnd = (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnEnd;
        options.ConnectionEndContext = GCHandle.ToIntPtr(handle);
    }

    /// <summary>Waits for a question that no call of this one has had yet.</summary>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>The question.</returns>
    /// <exception cref="TimeoutException">None came.</exception>
    public Question Next(int timeoutMs = 20_000) => untaken.TryTake(out Question? question, timeoutMs) ? question : throw new TimeoutException($"no question came; {Questions.Count} before");

    /// <summary>Waits until so many states came back.</summary>
    /// <param name="count">How many.</param>
    /// <param name="timeoutMs">The most it waits.</param>
    /// <returns>Those that came by then, sorted: a test compares them with what it gave.</returns>
    public nint[] EndedStates(int count, int timeoutMs = 20_000)
    {
        var clock = Stopwatch.StartNew();
        while (Ended.Count < count && clock.ElapsedMilliseconds < timeoutMs)
        {
            Thread.Sleep(5);
        }

        return [.. Ended.Select(e => e.State).Order()];
    }

    /// <summary>The server's question (httpasm_tls_judge_fn).</summary>
    /// <param name="context">This judge's handle.</param>
    /// <param name="question">The question.</param>
    /// <param name="tls">The client's connection.</param>
    /// <param name="config">The configuration that serves it.</param>
    /// <returns><see cref="Verdict"/>'s answer; internal_error where it threw.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnQuestion(nint context, nint question, nint tls, nint config)
    {
        var judge = (TlsJudge)GCHandle.FromIntPtr(context).Target!;
        try
        {
            var asked = new Question(question, tls, config);
            judge.Questions.Enqueue(asked);
            int verdict = judge.Verdict(asked);
            judge.untaken.Add(asked);                                   // (behind the verdict: one that is answered inside it is over by now)
            return verdict;
        }
        catch (Exception e)
        {
            judge.Failures.Enqueue(e);
            return 80;
        }
    }

    /// <summary>A connection that something was kept with is gone (httpasm_connection_end_fn).</summary>
    /// <param name="context">This judge's handle.</param>
    /// <param name="state">What was kept.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnEnd(nint context, nint state) => ((TlsJudge)GCHandle.FromIntPtr(context).Target!).Ended.Enqueue((state, Environment.CurrentManagedThreadId));

    /// <summary>Lets go of the native handle.</summary>
    /// <exception cref="AggregateException">A callback threw: what the test saw then is not what it looked for.</exception>
    public void Dispose()
    {
        handle.Free();
        untaken.Dispose();
        if (!Failures.IsEmpty)
        {
            throw new AggregateException("a judge's callback failed", Failures);
        }
    }

    /// <summary>A question about a client's certificate, with what could be read as it came.</summary>
    internal sealed class Question
    {
        /// <summary>Reads what the question is about. On the server's worker, inside the callback.</summary>
        /// <param name="pointer">The question.</param>
        /// <param name="tls">The client's connection.</param>
        /// <param name="config">The configuration that serves it.</param>
        public Question(nint pointer, nint tls, nint config)
        {
            (Pointer, Tls, Config, Thread) = (pointer, tls, config, Environment.CurrentManagedThreadId);
            Version = Native.Tls13Version((TlsConnection*)tls);
            Name = TlsServerHarness.NameOf((TlsConnection*)tls, &Native.Tls13ServerName);
            Chain = TlsServerHarness.ChainOf((TlsConnection*)tls);
            Progress = Native.Tls13Negotiated((TlsConnection*)tls, null, null, null);
        }

        /// <summary>The question itself.</summary>
        public nint Pointer { get; }

        /// <summary>The client's connection: to be read until the answer, and not a moment longer.</summary>
        public nint Tls { get; }

        /// <summary>The configuration that serves the client.</summary>
        public nint Config { get; }

        /// <summary>The thread that asked: the connection's worker.</summary>
        public int Thread { get; }

        /// <summary>The version of TLS, 0x0304 or 0x0303.</summary>
        public int Version { get; }

        /// <summary>The name that the client asked for, or null.</summary>
        public string? Name { get; }

        /// <summary>The certificates that the client showed, its own first.</summary>
        public IReadOnlyList<byte[]> Chain { get; }

        /// <summary>How far the handshake was: 1 inside it, 2 behind its end (httpasm_tls13_negotiated).</summary>
        public int Progress { get; }

        /// <summary>Answers it (httpasm_tls_answer), from whichever thread.</summary>
        /// <param name="alert">0: the client may go on; else it is refused with this.</param>
        /// <param name="flags"><see cref="Native.TlsForget"/>, <see cref="Native.TlsTicketsToo"/>, or 0.</param>
        /// <param name="state">What to keep with the connection, or 0.</param>
        /// <returns>The library's answer.</returns>
        public int Answer(uint alert = 0, uint flags = 0, nint state = 0) => Native.TlsAnswer(Pointer, alert, flags, state);

        /// <summary>The certificates read once more, as a program does on a thread of its own while the question is open.</summary>
        /// <returns>The chain.</returns>
        public List<byte[]> ReadAgain() => TlsServerHarness.ChainOf((TlsConnection*)Tls);
    }
}
