using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

// (C5) What the engine keeps for each origin that requests go to, and how that goes again: when nobody asks for it any more, or with the last request of a handler that was disposed. The rule is every engine's (OriginPools), what it is made of
// is this one's. Until 2026-12-25 each origin stayed until the handler's end: 0.5 to 1.7 KB of the C library's memory and 250 octets of .NET's.
internal sealed partial class WorkersEngine
{
    /// <summary>The pools whose upstream calls back, by the upstream's address: which one an on_alternative or an on_tunnel means. An entry is made before the upstream's first request, and where a worker still had something of the upstream when its
    /// pool went, it stays beyond that: a dial that is over then has to be told to whoever answered its proxy.</summary>
    private readonly ConcurrentDictionary<nint, KeptUpstream> _calling = new();

    /// <summary>What upstreams read by pointer that a worker still had something of when their pools went: freed behind the workers' end (<see cref="FreeParked"/>).</summary>
    private readonly ConcurrentQueue<nint> _parked = new();

    /// <summary>What the engine keeps for one origin, and frees together: the library's upstream, whose workers have the connections, and TLS's options for the hosts whose names it asks for, which the upstream reads by pointer as long as it lives.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="origin">The origin, or one of those that a proxy's pool is for.</param>
    internal sealed unsafe class KeptUpstream(WorkersEngine engine, Origin origin) : OriginPool(origin, engine._pools)
    {
        /// <summary>The engine.</summary>
        internal WorkersEngine Engine => engine;

        /// <summary>The library's upstream; 0 until it is made. Footgun: only for as long as one holds the pool.</summary>
        internal nint Upstream { get; set; }

        /// <summary>The program's limit on its connections, which the engine keeps for HTTP/1.1; null: there is none, or the library counts, for streams.</summary>
        internal ConnectionLimit? Limit { get; set; }

        /// <summary>TLS's options for the origin's host (<see cref="TlsClient.HostOptions"/>); 0 in the clear.</summary>
        internal nint HostOptions { get; set; }

        /// <summary>The same for an https proxy's host; 0 without one.</summary>
        internal nint ProxyOptions { get; set; }

        /// <inheritdoc/>
        protected override bool IsUnused => Native.UpstreamInUse(Upstream) == 0;

        /// <inheritdoc/>
        /// <remarks>The workers are woken once for all: a worker that wakes looks at every upstream it has.</remarks>
        internal override void Retire(bool last) => _ = Native.UpstreamRetire(last ? engine._server : 0, Upstream);

        /// <inheritdoc/>
        /// <remarks>
        /// Nobody can post to the upstream any more, so where no worker has anything of it now, none will, and it goes at once with what it read. Else a worker closes what it has - a connection whose request ended a moment ago, a dial that nobody waits
        /// for -, and the upstream goes with that, whenever it is: then what it reads has to stay.
        /// </remarks>
        protected override void Close()
        {
            engine.ForgetChoice(Origin);
            if (Native.UpstreamInUse(Upstream) == 0)
            {
                // First, for the library may give the next upstream the same address, and that one is another's.
                engine._calling.TryRemove(Upstream, out _);
                Native.UpstreamDestroy(Upstream);
                Free();
                return;
            }
            Native.UpstreamDestroy(Upstream);
            if (HostOptions != 0)
                engine._parked.Enqueue(HostOptions);
            if (ProxyOptions != 0)
                engine._parked.Enqueue(ProxyOptions);
        }

        /// <summary>Frees what the upstream read by pointer, once there is no upstream any more, or none was made.</summary>
        internal void Free()
        {
            NativeMemory.Free((void*)HostOptions);
            NativeMemory.Free((void*)ProxyOptions);
            (HostOptions, ProxyOptions) = (0, 0);
        }
    }

    /// <summary>Forgets that an origin's server chose HTTP/1.1 over h2 (<see cref="_http11Chosen"/>), once neither the upstream that asked it nor the one that its requests went to since is there: as with .NET's handler, whose pool knows it. (Two that
    /// go at the same time both ask here behind their own end, so one of them finds neither.)</summary>
    /// <param name="pool">An origin whose pool has ended.</param>
    private void ForgetChoice(Origin pool)
    {
        if (!pool.Tls || pool.Kind is not (ProtocolKind.Either or ProtocolKind.Http11))
            return;
        var either = pool with { Kind = ProtocolKind.Either };
        if (!_pools.Has(either) && !_pools.Has(pool with { Kind = ProtocolKind.Http11 }))
            _http11Chosen.TryRemove(either, out _);
    }

    /// <summary>Frees what upstreams read by pointer that had outlived their pools, once no worker runs any more.</summary>
    private unsafe void FreeParked()
    {
        while (_parked.TryDequeue(out var block))
            NativeMemory.Free((void*)block);
    }
}
