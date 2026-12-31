using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.AspNetCore.Kestrel.Interop;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What the server knows of a client beyond one request: the certificate that it showed. The library keeps it with the client's connection, whose requests all find it there (<see cref="Of"/>).
/// </summary>
/// <remarks>
/// Its life: made as the client is let in, handed to the library (<see cref="Keep"/>), and given back by it once the connection is gone and no request of it is open (<see cref="End"/>). A request holds on to
/// it by itself until it is over. The certificate is never disposed of here, for an app may have kept it, as it may on Kestrel: it goes with whoever lets go of it last.
/// </remarks>
/// <param name="certificate">The client's certificate, judged.</param>
internal sealed class ClientConnection(X509Certificate2 certificate)
{
    /// <summary>The client's certificate: one object for every request of the connection, and the one that the app's callback judged.</summary>
    internal X509Certificate2 Certificate => certificate;

    /// <summary>This as the library keeps it. Footgun: once for each object, and only for the library, which gives it back; anybody else would keep the memory for good.</summary>
    /// <returns>A number that stands for it.</returns>
    internal nint Keep() => GCHandle.ToIntPtr(GCHandle.Alloc(this));

    /// <summary>What the library keeps with a request's connection.</summary>
    /// <param name="exchange">The request's exchange, unanswered.</param>
    /// <returns>It; null: nothing, for the client showed no certificate.</returns>
    internal static ClientConnection? Of(nint exchange)
    {
        nint kept = Native.ExchangeConnectionState(exchange, 0);
        return kept == 0 ? null : Unsafe.As<ClientConnection>(GCHandle.FromIntPtr(kept).Target);
    }

    /// <summary>The library's word that a connection is gone (<see cref="NativeServerOptions.ConnectionEnd"/>): on its worker, or on the thread that frees the server. Short, for a worker's other connections wait.</summary>
    /// <param name="context">Nothing.</param>
    /// <param name="kept">What <see cref="Keep"/> returned.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    internal static unsafe void End(void* context, nint kept) => GCHandle.FromIntPtr(kept).Free();
}
