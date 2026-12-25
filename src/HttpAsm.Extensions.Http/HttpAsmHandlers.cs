using HttpAsm.Net.Http;

namespace HttpAsm.Extensions.Http;

/// <summary>
/// The <see cref="HttpAsmHandler"/>s that <c>UseHttpAsm</c> built for one service provider, disposed with it: a
/// singleton of that provider, which the provider disposes when it is disposed.
/// </summary>
/// <remarks>
/// <para>
/// IHttpClientFactory never disposes a handler it holds active - not even when its service provider is disposed (.NET
/// 10's factory; HttpClientFactoryTests.TheFactoryAloneDisposesNoActiveHandler checks it) - and with the infinite
/// handler lifetime <c>UseHttpAsm</c> sets, every handler stays active. Left so, each handler's worker threads (one per
/// CPU by default) and connections would outlive the provider until the process exits: harmless for a host whose
/// provider lives as long as the process, but a leak wherever providers are built and disposed again (test fixtures,
/// in-process restarts). This ends each handler with the provider it was built for.
/// </para>
/// <para>
/// Footgun: an <see cref="HttpClient"/> kept past its provider's disposal then fails every request with
/// <see cref="ObjectDisposedException"/> (requests in flight at the disposal finish), where a factory client on .NET's
/// own handler would go on working.
/// </para>
/// <para>
/// The handlers are held by weak references: one the factory expired and disposed itself (after a later
/// <c>SetHandlerLifetime</c> gave the name a finite lifetime) is collected as soon as nothing else holds it, and its
/// reference is dropped at the next <see cref="Add"/>.
/// </para>
/// </remarks>
internal sealed class HttpAsmHandlers : IDisposable
{
    /// <summary>Guards <see cref="_handlers"/> and <see cref="_disposed"/>.</summary>
    private readonly Lock _gate = new();

    /// <summary>Every handler built for the provider and not yet collected.</summary>
    private readonly List<WeakReference<HttpAsmHandler>> _handlers = [];

    /// <summary>Whether the provider disposed this (and with it every handler).</summary>
    private bool _disposed;

    /// <summary>Records a handler the factory is about to use, to be disposed with the provider.</summary>
    /// <param name="handler">The handler, just built.</param>
    /// <exception cref="ObjectDisposedException">The provider was disposed meanwhile: the handler is disposed at once
    /// rather than left running for a provider that is gone (the factory's own resolution would refuse it too).</exception>
    public void Add(HttpAsmHandler handler)
    {
        lock (_gate)
        {
            if (!_disposed)
            {
                // Drop the references of handlers already collected (expired by a finite lifetime and disposed by the
                // factory), so a rotating name does not grow the list for the provider's whole life.
                _handlers.RemoveAll(reference => !reference.TryGetTarget(out _));
                _handlers.Add(new WeakReference<HttpAsmHandler>(handler));
                return;
            }
        }

        // Disposed outside the gate (a handler's Dispose waits for nothing of ours, but takes its own lock).
        handler.Dispose();
        throw new ObjectDisposedException(nameof(HttpAsmHandlers),
            "the service provider was disposed while IHttpClientFactory built an HttpAsmHandler for it");
    }

    /// <summary>Disposes every live handler, once: called by the provider when it is disposed.</summary>
    public void Dispose()
    {
        List<HttpAsmHandler> live = [];
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            foreach (var reference in _handlers)
            {
                if (reference.TryGetTarget(out var handler))
                    live.Add(handler);
            }
            _handlers.Clear();
        }

        // Outside the gate: each Dispose closes its idle connections and returns at once; (C5) requests in flight finish, and the engine ends behind the last of them.
        foreach (var handler in live)
            handler.Dispose();
    }
}
