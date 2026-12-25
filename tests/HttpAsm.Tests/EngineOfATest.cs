using System.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>
/// An engine that a test answers for itself, under the handler's own stages: what every engine has beside its connections - the pools that its requests hold, and its end - is the handler's own here too (<see cref="OriginPools"/>). The pools have
/// no connections.
/// </summary>
internal abstract class EngineOfATest : IClientEngine
{
    /// <summary>An engine that nothing went over yet.</summary>
    protected EngineOfATest() =>
        Pools = new OriginPools((origin, _) => new NoConnections(origin, Pools!), () =>
        {
            HasEnded = true;
            Ended?.Invoke();
        }, OriginPools.Period(uint.MaxValue), names: null);

    /// <inheritdoc/>
    public OriginPools Pools { get; }

    /// <inheritdoc/>
    public Action? Ended { get; set; }

    /// <summary>Whether it was disposed and everybody has let go of it.</summary>
    public bool HasEnded { get; private set; }

    /// <summary>Yes, unless a test says otherwise.</summary>
    public virtual bool SpeaksHttp2 => true;

    /// <summary>Yes, unless a test says otherwise.</summary>
    public virtual bool GoesThroughProxies => true;

    /// <inheritdoc/>
    public OriginPool Hold(Origin origin, HttpRequestMessage request) => Pools.Hold(origin, request);

    /// <summary>No, unless a test says otherwise.</summary>
    /// <param name="origin">The origin.</param>
    /// <returns>Whether connections are open there.</returns>
    public virtual bool IsOpen(Origin origin) => Pools.IsOpen(origin);

    /// <summary>Answers.</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Where it goes.</param>
    /// <param name="pool">Its pool, which has no connections.</param>
    /// <param name="hop">What answers a challenge, or null.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The answer.</returns>
    public abstract Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken);

    /// <summary>Ends it, as an engine is ended: once nobody holds it.</summary>
    public void Dispose() => Pools.Dispose();

    /// <summary>A pool without connections.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="pools">The engine's pools.</param>
    private sealed class NoConnections(Origin origin, OriginPools pools) : OriginPool(origin, pools)
    {
        /// <inheritdoc/>
        protected override bool IsUnused => true;

        /// <inheritdoc/>
        internal override void Retire(bool last)
        {
        }

        /// <inheritdoc/>
        protected override void Close()
        {
        }
    }
}

/// <summary>An engine asked by a test itself, without the stages above it.</summary>
internal static class EngineCalls
{
    /// <summary>Sends a request as the connection's stage does: its origin's pool held from before it until its answer.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="request">The request.</param>
    /// <param name="origin">Where it goes.</param>
    /// <param name="hop">What answers a challenge, or null.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The answer.</returns>
    internal static async Task<HttpResponseMessage> SendAsync(this IClientEngine engine, HttpRequestMessage request, Origin origin, RequestHop? hop, CancellationToken cancellationToken)
    {
        OriginPool pool = engine.Hold(origin, request);
        try
        {
            return await engine.SendAsync(request, origin, pool, hop, cancellationToken);
        }
        finally
        {
            pool.LetGo();
        }
    }
}
