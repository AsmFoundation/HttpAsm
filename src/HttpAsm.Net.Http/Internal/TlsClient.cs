using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C1) The native TLS setup one engine's https connections share: the client configuration
/// (httpasm_tls13_client_config, initialized once) with the library's own random source and clock, "http/1.1" offered
/// over ALPN, and the trust store every server's chain is validated against - the system's, or the options' roots -
/// plus, per host, the connection options naming it (server_name, or the identity of an address). Everything lives in
/// native memory that never moves: the library keeps pointers to the configuration, the store and each host's options
/// for as long as connections use them.
/// </summary>
/// <remarks>
/// <para>
/// Lifetime, the footgun this class exists to hold: the engine that made it frees it with <see cref="Dispose"/> only
/// once no connection can use it any more - the workers engine after its server and upstreams are destroyed, the
/// blocking engine after its last exchange returned and every client it kept is closed. Disposing it sooner frees
/// memory a TLS connection reads.
/// </para>
/// <para>
/// Each connection's own memory comes on top: the configuration's <see cref="HttpAsmTlsClientConfig.Memory"/> (the
/// handshake's spans and the chain validation's room) plus the TLS input, allocated by the library per connection.
/// </para>
/// </remarks>
internal sealed unsafe class TlsClient : IDisposable
{
    /// <summary>"http/1.1" as a ProtocolNameList's contents: its length octet, then the name (RFC 7301 3.1). The only
    /// protocol C1 speaks over TLS; a server that chooses another fails the request (-EPROTO).</summary>
    private static ReadOnlySpan<byte> Alpn => [8, (byte)'h', (byte)'t', (byte)'t', (byte)'p', (byte)'/', (byte)'1', (byte)'.', (byte)'1'];

    /// <summary>The octets httpasm_tls13_client_config_init gets for our Certificate message, unused without a key (the
    /// size a caller without a chain passes in the library's own tests).</summary>
    private const int CertificateRoom = 8;

    /// <summary>The library's handle, for its random source's and clock's addresses (dlopen's reference, given back
    /// by <see cref="Dispose"/>).</summary>
    private nint _library;

    /// <summary>The configuration; null until <see cref="Build"/> made it.</summary>
    private HttpAsmTlsClientConfig* _config;

    /// <summary>The ALPN octets the configuration points at.</summary>
    private byte* _alpn;

    /// <summary>init's Certificate room.</summary>
    private byte* _certificate;

    /// <summary>The system's store (httpasm_trust_store_load_system's, freed by the library), or 0.</summary>
    private nint _systemStore;

    /// <summary>The options' store: its structure (httpasm_struct_size(59) octets) over <see cref="_room"/>, or 0.</summary>
    private nint _ownStore;

    /// <summary>The options' store's room, or null.</summary>
    private byte* _room;

    /// <summary>Each host's connection options (one block: the structure, then the name's octets), made at the host's
    /// first connection and kept until <see cref="Dispose"/>: an upstream holds its pointer for its life.</summary>
    private readonly Dictionary<string, nint> _hosts = new(StringComparer.Ordinal);

    /// <summary>Guards <see cref="_hosts"/> (engines ask from any thread).</summary>
    private readonly Lock _gate = new();

    /// <summary>Only <see cref="Create"/> makes one.</summary>
    private TlsClient()
    {
    }

    /// <summary>The configuration, initialized; valid until <see cref="Dispose"/>.</summary>
    internal HttpAsmTlsClientConfig* Config => _config;

    /// <summary>Builds the setup: the trust store, then the configuration.</summary>
    /// <param name="options">The handler's TLS options (its copy).</param>
    /// <returns>The setup.</returns>
    /// <exception cref="HttpRequestException">The system's trust anchors did not load (no bundle, a malformed one).</exception>
    /// <exception cref="InvalidOperationException">A trusted root is no anchor the library can use, or the library
    /// refused the configuration.</exception>
    internal static TlsClient Create(HttpAsmTlsOptions options)
    {
        var tls = new TlsClient();
        try
        {
            tls.Build(options);
            return tls;
        }
        catch
        {
            // Whatever was made before the failure goes now: the caller gets nothing to dispose.
            tls.Dispose();
            throw;
        }
    }

    /// <summary>Makes the store and the configuration; on an exception, what it made stays for the caller's
    /// <see cref="Dispose"/>.</summary>
    /// <param name="options">The TLS options.</param>
    /// <exception cref="HttpRequestException">The system's anchors did not load.</exception>
    /// <exception cref="InvalidOperationException">A root is no usable anchor, or init refused.</exception>
    private void Build(HttpAsmTlsOptions options)
    {
        nint store;
        if (options.TrustedRootsDer is { } roots)
            store = OwnStore(roots);
        else
        {
            int error;
            _systemStore = Native.TrustStoreLoadSystem(&error);
            if (_systemStore == 0)
                throw new HttpRequestException(
                    $"HttpAsm's TLS client found no system trust anchors (httpasm_trust_store_load_system: {error}): install the distribution's CA bundle (ca-certificates), point SSL_CERT_FILE at one, or set HttpAsmTlsOptions.TrustedRoots.");
            store = _systemStore;
        }

        // The library's own random source and clock (getrandom; CLOCK_REALTIME): nothing managed runs on a worker
        // thread during a handshake, and the clock judges each certificate's validity dates.
        _library = NativeLibrary.Load("httpasm", typeof(Native).Assembly, null);
        _alpn = (byte*)NativeMemory.Alloc((nuint)Alpn.Length);
        Alpn.CopyTo(new Span<byte>(_alpn, Alpn.Length));
        _certificate = (byte*)NativeMemory.AllocZeroed(CertificateRoom);
        _config = (HttpAsmTlsClientConfig*)NativeMemory.AllocZeroed((nuint)sizeof(HttpAsmTlsClientConfig));
        _config->Random = NativeLibrary.GetExport(_library, "httpasm_tls_random");
        _config->Time = NativeLibrary.GetExport(_library, "httpasm_tls_time");
        _config->Alpn = _alpn;
        _config->AlpnLength = (uint)Alpn.Length;
        _config->Trust = store;
        var answer = Native.TlsClientConfigInit(_config, null, null, 0, _certificate, CertificateRoom);
        if (answer != 0)
            throw new InvalidOperationException($"httpasm_tls13_client_config_init refused the handler's TLS configuration ({answer}): use the library this package ships.");
    }

    /// <summary>A store of the options' roots alone, over room of its exact size.</summary>
    /// <param name="roots">Each root's DER.</param>
    /// <returns>The store.</returns>
    /// <exception cref="InvalidOperationException">A root does not read as a certificate the library can anchor a chain
    /// to (its key of a kind it does not verify with, say), or the store's room could not be laid out.</exception>
    private nint OwnStore(IReadOnlyList<byte[]> roots)
    {
        nuint octets = 0;
        foreach (var root in roots)
            octets += (nuint)root.Length;
        var capacity = Native.TrustStoreRoom((nuint)roots.Count, octets);
        if (capacity == nuint.MaxValue)
            throw new InvalidOperationException("HttpAsmTlsOptions.TrustedRoots are too large for a trust store.");
        _room = (byte*)NativeMemory.Alloc(capacity);
        _ownStore = (nint)NativeMemory.AllocZeroed(Native.StructSize(Native.StructTrustStore));
        if (Native.TrustStoreInit(_ownStore, _room, capacity) != 0)
            throw new InvalidOperationException("httpasm_trust_store_init refused the room httpasm_trust_store_room sized: use the library this package ships.");
        for (var i = 0; i < roots.Count; i++)
        {
            int added;
            fixed (byte* der = roots[i])
                added = Native.TrustStoreAdd(_ownStore, der, (nuint)roots[i].Length);
            // 0: the same certificate twice, kept once - harmless. -2 cannot happen: the room was sized for all.
            if (added < 0)
                throw new InvalidOperationException(
                    $"HttpAsmTlsOptions.TrustedRoots[{i}] is no trust anchor HttpAsm can use (httpasm_trust_store_add: {added}): it does not read as a certificate, or its key is of a kind HttpAsm does not verify with.");
        }
        return _ownStore;
    }

    /// <summary>
    /// The connection options for an origin's host, made at its first use and kept until <see cref="Dispose"/>: a DNS
    /// name is sent as server_name (without a trailing dot, RFC 6066 3) and is the identity the certificate must name;
    /// an address is never sent (RFC 6066 3 allows no address there) and is itself the identity.
    /// </summary>
    /// <param name="origin">An https origin.</param>
    /// <returns>The options; valid until <see cref="Dispose"/>.</returns>
    internal HttpAsmTlsClientOptions* OptionsFor(in Origin origin)
    {
        lock (_gate)
        {
            if (_hosts.TryGetValue(origin.Host, out var known))
                return (HttpAsmTlsClientOptions*)known;
            var name = origin.HostIsAddress ? origin.Host : origin.Host.TrimEnd('.');
            var octets = Encoding.ASCII.GetByteCount(name);   // IdnHost: ASCII by construction
            var block = (byte*)NativeMemory.AllocZeroed((nuint)(sizeof(HttpAsmTlsClientOptions) + octets));
            var options = (HttpAsmTlsClientOptions*)block;
            var text = block + sizeof(HttpAsmTlsClientOptions);
            Encoding.ASCII.GetBytes(name, new Span<byte>(text, octets));
            if (origin.HostIsAddress)
            {
                options->Identity = text;
                options->IdentityLength = (nuint)octets;
            }
            else
            {
                options->ServerName = text;
                options->ServerNameLength = (nuint)octets;
            }
            _hosts.Add(origin.Host, (nint)block);
            return options;
        }
    }

    /// <summary>
    /// Frees the configuration, the store, every host's options and the library reference. Only once no connection
    /// can use them (the class's remarks); a second call does nothing.
    /// </summary>
    public void Dispose()
    {
        lock (_gate)
        {
            foreach (var block in _hosts.Values)
                NativeMemory.Free((void*)block);
            _hosts.Clear();
        }
        NativeMemory.Free(_config);
        _config = null;
        NativeMemory.Free(_alpn);
        _alpn = null;
        NativeMemory.Free(_certificate);
        _certificate = null;
        // The system's store is the library's malloc; the options' store is a structure over our room.
        Native.TrustStoreFree(_systemStore);
        _systemStore = 0;
        NativeMemory.Free((void*)_ownStore);
        _ownStore = 0;
        NativeMemory.Free(_room);
        _room = null;
        if (_library != 0)
        {
            NativeLibrary.Free(_library);
            _library = 0;
        }
    }
}
