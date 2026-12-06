using System.Collections.Concurrent;
using System.Threading.Channels;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// SinglethreadDecoupled's hand-off: how a request, deferred on its worker, reaches .NET's threads.
/// P0 builds the owner's rivals behind this one interface and keeps the fastest by measurement
/// (docs/DESIGN.md, section 7); the losers are deleted then.
/// </summary>
internal abstract class HandOff
{
    /// <summary>
    /// Carries a request to .NET's threads. Called on the worker, after the exchange was deferred.
    /// </summary>
    /// <param name="work">The request.</param>
    /// <returns>False when this hand-off is full: the caller refuses the request.</returns>
    public abstract bool TryHandOff(IRequestWork work);

    /// <summary>The rival the options name.</summary>
    /// <param name="options">The server's settings.</param>
    /// <returns>The hand-off.</returns>
    public static HandOff Create(HttpAsmServerOptions options)
    {
        int consumers = options.Consumers > 0 ? options.Consumers : Environment.ProcessorCount;
        return options.HandOff switch
        {
            HandOffKind.Pumps => new PumpHandOff(),
            HandOffKind.Channel => new ChannelHandOff(consumers),
            HandOffKind.Semaphore => new SemaphoreHandOff(consumers),
            _ => new ThreadPoolHandOff(),
        };
    }
}

/// <summary>
/// The thread pool directly: the request object is the work item, queued to the pool's own queue
/// (a <see cref="ConcurrentQueue{T}"/> of objects in .NET 11's ThreadPoolWorkQueue). One queue, no
/// allocation; Kestrel queues each HTTP/2 stream the same way.
/// </summary>
internal sealed class ThreadPoolHandOff : HandOff
{
    /// <inheritdoc/>
    public override bool TryHandOff(IRequestWork work)
    {
        ThreadPool.UnsafeQueueUserWorkItem(work, preferLocal: false);
        return true;
    }
}

/// <summary>
/// The owner's design in Kestrel's IOQueue shape: a <see cref="ConcurrentQueue{T}"/> per worker
/// thread and a pump work item, queued to the pool when the queue goes from empty to busy, that
/// drains it. Each request is passed on to the pool (it may await or block, so it cannot run
/// inside the pump), so a request goes through two queues: the worker's, then the pool's.
/// </summary>
internal sealed class PumpHandOff : HandOff
{
    /// <summary>The calling worker's queue, made on its first request.</summary>
    [ThreadStatic]
    private static WorkerQueue? t_queue;

    /// <inheritdoc/>
    public override bool TryHandOff(IRequestWork work)
    {
        (t_queue ??= new WorkerQueue()).Enqueue(work);
        return true;
    }

    /// <summary>One worker's queue and its pump.</summary>
    private sealed class WorkerQueue : IThreadPoolWorkItem
    {
        /// <summary>Requests waiting for the pump.</summary>
        private readonly ConcurrentQueue<IRequestWork> _requests = new();
        /// <summary>1 while a pump is queued or running (Kestrel's _doingWork).</summary>
        private int _pumping;

        /// <summary>Queues a request, and the pump when none runs.</summary>
        /// <param name="work">The request.</param>
        public void Enqueue(IRequestWork work)
        {
            _requests.Enqueue(work);
            if (Interlocked.CompareExchange(ref _pumping, 1, 0) == 0)
                ThreadPool.UnsafeQueueUserWorkItem(this, preferLocal: false);
        }

        /// <summary>
        /// The pump: passes every waiting request on to the pool, then stops, unless a request
        /// arrived between the last dequeue and the flag's release (the check after it).
        /// </summary>
        public void Execute()
        {
            while (true)
            {
                while (_requests.TryDequeue(out IRequestWork? work))
                    ThreadPool.UnsafeQueueUserWorkItem(work, preferLocal: false);
                Volatile.Write(ref _pumping, 0);
                if (_requests.IsEmpty || Interlocked.CompareExchange(ref _pumping, 1, 0) != 0)
                    return;
            }
        }
    }
}

/// <summary>
/// A bounded <see cref="Channel{T}"/>: when it is full the worker refuses the request. A fixed set of
/// consumers each take a request and run it to its end before taking the next, so the consumer
/// count is how many requests run at once and the capacity how many may wait.
/// </summary>
internal sealed class ChannelHandOff : HandOff
{
    /// <summary>The channel; its capacity bounds the waiting requests.</summary>
    private readonly Channel<IRequestWork> _channel;

    /// <summary>A channel and its consumers, started at once.</summary>
    /// <param name="consumers">How many consumers (requests running at once).</param>
    public ChannelHandOff(int consumers)
    {
        _channel = Channel.CreateBounded<IRequestWork>(new BoundedChannelOptions(65536)
        {
            SingleReader = false,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        for (int i = 0; i < consumers; i++)
            _ = Task.Run(Consume);
    }

    /// <inheritdoc/>
    public override bool TryHandOff(IRequestWork work) => _channel.Writer.TryWrite(work);

    /// <summary>One consumer: requests one after another, for the server's life.</summary>
    /// <returns>Never completes while the server runs.</returns>
    private async Task Consume()
    {
        await foreach (IRequestWork work in _channel.Reader.ReadAllAsync().ConfigureAwait(false))
            await work.RunAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// The owner's "coupled SemaphoreSlim (Interlocked.Increment plus ConcurrentQueue with large
/// prefill)": the queue is pre-sized at start (a <see cref="ConcurrentQueue{T}"/> built from a large
/// collection gets a first segment of that size, which it then reuses as a ring, so a burst never
/// allocates a new segment), an Interlocked count bounds it, and a <see cref="SemaphoreSlim"/> wakes
/// the consumers, which run requests one at a time each, as the Channel's do.
/// </summary>
internal sealed class SemaphoreHandOff : HandOff
{
    /// <summary>How many requests may wait; also the size the queue is pre-sized to.</summary>
    private const int Capacity = 65536;
    /// <summary>The waiting requests.</summary>
    private readonly ConcurrentQueue<IRequestWork> _queue;
    /// <summary>One count per waiting request: consumers wait on it.</summary>
    private readonly SemaphoreSlim _signal = new(0);
    /// <summary>Requests waiting (the owner's Interlocked count, apart from the queue's Count).</summary>
    private int _waiting;

    /// <summary>The pre-sized queue and its consumers, started at once.</summary>
    /// <param name="consumers">How many consumers (requests running at once).</param>
    public SemaphoreHandOff(int consumers)
    {
        // The "large prefill": built from Capacity placeholders, then emptied, it keeps a segment of
        // Capacity slots.
        _queue = new ConcurrentQueue<IRequestWork>(Enumerable.Repeat<IRequestWork>(Placeholder.Instance, Capacity));
        while (_queue.TryDequeue(out _))
        {
        }
        for (int i = 0; i < consumers; i++)
            _ = Task.Run(Consume);
    }

    /// <inheritdoc/>
    public override bool TryHandOff(IRequestWork work)
    {
        if (Interlocked.Increment(ref _waiting) > Capacity)
        {
            Interlocked.Decrement(ref _waiting);
            return false;
        }
        _queue.Enqueue(work);
        _signal.Release();
        return true;
    }

    /// <summary>One consumer: waits for a signal, takes a request, runs it to its end.</summary>
    /// <returns>Never completes while the server runs.</returns>
    private async Task Consume()
    {
        while (true)
        {
            await _signal.WaitAsync().ConfigureAwait(false);
            if (!_queue.TryDequeue(out IRequestWork? work))
                continue;
            Interlocked.Decrement(ref _waiting);
            await work.RunAsync().ConfigureAwait(false);
        }
    }

    /// <summary>The queue's prefill item: never run.</summary>
    private sealed class Placeholder : IRequestWork
    {
        /// <summary>The one instance.</summary>
        public static readonly Placeholder Instance = new();

        /// <summary>Never called: placeholders are dequeued at start.</summary>
        /// <returns>A completed task.</returns>
        public Task RunAsync() => Task.CompletedTask;

        /// <summary>Never called.</summary>
        public void Refuse() { }

        /// <summary>Never called.</summary>
        public void Execute() { }
    }
}
