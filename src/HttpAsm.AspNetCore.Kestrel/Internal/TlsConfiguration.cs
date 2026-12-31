using System.Buffers;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// One certificate as the library's TLS shows it, with its chain and its key, and the protocols and the versions that go with it. All of it is copied into memory of its own: the certificate may be disposed of behind this.
/// </summary>
/// <remarks>
/// <para>For one transport: TCP, with HTTP/1.1 and HTTP/2, or QUIC, with HTTP/3. An endpoint that speaks over both has two for each certificate.</para>
/// <para>Workers read it with every handshake, and a connection for as long as it lives. Footgun: free it only behind the server.</para>
/// </remarks>
internal sealed unsafe class TlsConfiguration : IDisposable
{
    /// <summary>The octets behind the configuration that its protocols lie in: "h2" and "http/1.1", each behind its length, or "h3".</summary>
    private const int AlpnRoom = 16;

    /// <summary>The configuration, and behind it, in one block, its protocols, the keys of its tickets and its private key.</summary>
    private HttpAsmTlsServerConfig* _config;
    /// <summary>The Certificate message.</summary>
    private byte* _message;
    /// <summary>The keys of its tickets, in the block; null: it gives none.</summary>
    private readonly byte* _ticketKeys;
    /// <summary>A connection's memory as the library asked for it, before anybody made room.</summary>
    private readonly nuint _memory;

    /// <summary>Makes a configuration.</summary>
    /// <param name="certificate">The server's certificate, with its private key.</param>
    /// <param name="chain">Certificates that its chain may be made of, beside those that the machine has; null: none.</param>
    /// <param name="protocols">The versions of HTTP that are spoken to whom it serves, over either transport: one that the transport carries is among them. A client over TCP is told of HTTP/3 (Alt-Svc) only where that is among
    /// them too.</param>
    /// <param name="isQuic">Whether it is for QUIC, which carries HTTP/3; else for TCP, which carries HTTP/1.1 and HTTP/2.</param>
    /// <param name="versions">The versions of TLS, 1.2 and 1.3 or one of them; none: both. (Not looked at for QUIC, which has TLS 1.3 by its nature. Kestrel does not look at them there either.)</param>
    /// <param name="clients">Whether clients are asked for a certificate.</param>
    /// <param name="sni">Called with each client's name (<see cref="HttpAsmTlsServerConfig.Sni"/>); null: this configuration is for every name.</param>
    /// <param name="context">Its first argument.</param>
    /// <exception cref="InvalidOperationException">The certificate is not for servers: its extended key usage says what it is for, and that is not among it.</exception>
    /// <exception cref="NotSupportedException">The library does not sign with the certificate's key, or the key does not leave the place that it is kept in.</exception>
    /// <exception cref="CryptographicException">The certificate cannot be read.</exception>
    internal TlsConfiguration(X509Certificate2 certificate, X509Certificate2Collection? chain, HttpProtocols protocols, bool isQuic, SslProtocols versions, ClientCertificateMode clients,
        delegate* unmanaged<void*, byte*, nuint, HttpAsmTlsServerConfig**, int> sni = null, void* context = null)
    {
        certificate = WithPrivateKey(certificate);
        ThrowIfNotForServers(certificate);
        int ticketKeys = (int)Native.StructSize(Native.StructTicketKeys), alpnAt = sizeof(HttpAsmTlsServerConfig), ticketsAt = alpnAt + AlpnRoom, keyAt = ticketsAt + ticketKeys;
        byte* block = (byte*)NativeMemory.AllocZeroed((nuint)keyAt + Native.StructSize(Native.StructPrivateKey));
        _config = (HttpAsmTlsServerConfig*)block;
        try
        {
            LoadKey(certificate, block + keyAt);
            _config->Key = block + keyAt;
            _config->Random = Native.FunctionOf("httpasm_tls_random");
            _config->Time = Native.FunctionOf("httpasm_tls_time");
            _config->Flags = isQuic ? Native.TlsQuic : (protocols & HttpProtocols.Http3) == 0 ? Native.TlsNoAltSvc : 0;
            if (!isQuic)
                _config->Flags |= versions switch
                {
                    SslProtocols.Tls12 => Native.TlsOnly12,
                    SslProtocols.Tls13 => Native.TlsOnly13,
                    _ => 0,
                };
            _config->Flags |= clients switch
            {
                ClientCertificateMode.AllowCertificate => Native.TlsClientAuthRequest,
                ClientCertificateMode.RequireCertificate => Native.TlsClientAuthRequire,
                _ => 0,
            };
            _config->Sni = sni;
            _config->SniContext = context;
            _config->Alpn = block + alpnAt;
            _config->AlpnLength = WriteProtocols(isQuic ? HttpProtocols.Http3 : protocols & HttpProtocols.Http1AndHttp2, new Span<byte>(block + alpnAt, AlpnRoom));
            // (A client that shows a certificate shows it again with each connection, for it is judged with each: it gets no ticket (ClientCertificates). One that shows none, and may, goes on with its session, as on Kestrel.)
            if (clients is not ClientCertificateMode.RequireCertificate)
            {
                _config->TicketKeys = _ticketKeys = block + ticketsAt;
                RenewTickets();
            }
            Initialize(certificate, chain);
            _memory = _config->Memory;
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    /// <summary>The configuration as the library takes it.</summary>
    internal HttpAsmTlsServerConfig* Pointer => _config;

    /// <summary>The room that a handshake under it needs for what the server says: its certificates, above all.</summary>
    internal nuint OutputMin => _config->OutputMin;

    /// <summary>The room that a connection has which starts with it.</summary>
    internal nuint Room => _config->OutputMin + (_config->Memory - _memory);

    /// <summary>Gives the connections that start with it the room for another one, with which their client's name may have them go on. Footgun: only before the first of them, for the library reads this while it makes one.</summary>
    /// <param name="outputMin">The other's <see cref="OutputMin"/>, the largest there is.</param>
    internal void MakeRoom(nuint outputMin)
    {
        if (outputMin > _config->OutputMin)
            _config->Memory = _memory + (outputMin - _config->OutputMin);
    }

    /// <summary>Seals new tickets with a new key: whoever learns one opens the sessions of its own time alone, and those of the time before. Called every few hours, by one thread at a time; workers may read meanwhile.</summary>
    internal void RenewTickets()
    {
        if (_ticketKeys == null)
            return;
        Span<byte> fresh = stackalloc byte[48];
        RandomNumberGenerator.Fill(fresh);
        fixed (byte* octets = fresh)
            Native.TicketKeysAdd(_ticketKeys, octets, octets + 16);
        CryptographicOperations.ZeroMemory(fresh);
    }

    /// <summary>The certificate itself, or the same with its private key from the machine's stores, where it has none: as Kestrel looks for it.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>One with a private key, where there is any.</returns>
    private static X509Certificate2 WithPrivateKey(X509Certificate2 certificate)
    {
        if (certificate.HasPrivateKey)
            return certificate;
        foreach (StoreLocation location in (ReadOnlySpan<StoreLocation>)[StoreLocation.LocalMachine, StoreLocation.CurrentUser])
        {
            try
            {
                using var store = new X509Store(StoreName.My, location);
                store.Open(OpenFlags.ReadOnly);
                if (store.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, validOnly: false) is [{ HasPrivateKey: true } found, ..])
                    return found;
            }
            catch (CryptographicException)
            {
                // (no such store on this machine)
            }
        }
        return certificate;
    }

    /// <summary>Refuses a certificate whose extended key usage leaves servers out: clients would.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <exception cref="InvalidOperationException">It is not for servers.</exception>
    private static void ThrowIfNotForServers(X509Certificate2 certificate)
    {
        // (None of these extensions: it is for whatever. The words are Kestrel's.)
        X509EnhancedKeyUsageExtension[] usages = [.. certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()];
        if (usages.Length != 0 && !usages.SelectMany(static usage => usage.EnhancedKeyUsages.Cast<Oid>()).Any(static usage => usage.Value == "1.3.6.1.5.5.7.3.1"))
            throw new InvalidOperationException($"Certificate {certificate.Thumbprint} cannot be used as an SSL server certificate. It has an Extended Key Usage extension but the usages do not include Server Authentication (OID 1.3.6.1.5.5.7.3.1).");
    }

    /// <summary>Hands the certificate's private key to the library.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="key">Where the prepared key goes.</param>
    /// <exception cref="NotSupportedException">There is none, it does not leave its place, or the library does not sign with it.</exception>
    private static void LoadKey(X509Certificate2 certificate, byte* key)
    {
        string name = $"The certificate {certificate.Subject} ({certificate.Thumbprint})";
        byte[] octets;
        try
        {
            using AsymmetricAlgorithm pair = (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey()
                ?? throw new NotSupportedException($"{name} has no private key that signs TLS handshakes here. RSA and ECDSA (P-256, P-384, P-521) are served.");
            octets = pair.ExportPkcs8PrivateKey();
        }
        catch (CryptographicException e)
        {
            throw new NotSupportedException($"{name} keeps its private key where it is (a hardware module, a store that does not give it out), and HttpAsm's workers sign with one in memory. Serve this endpoint with Kestrel, or with a certificate whose key can be exported.", e);
        }
        try
        {
            fixed (byte* data = octets)
                if (Native.PrivateKeyLoad(key, data, (nuint)octets.Length) <= 0)
                    throw new NotSupportedException($"{name} has a private key that HttpAsm does not sign with. RSA of 1,024 to 8,192 bits and ECDSA on P-256, P-384 and P-521 are served.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(octets);
        }
    }

    /// <summary>Writes the protocols down that a client may choose among: HTTP/2 before HTTP/1.1, as Kestrel has it.</summary>
    /// <param name="protocols">The versions of HTTP: HTTP/3 alone, or the others.</param>
    /// <param name="alpn">Where they go.</param>
    /// <returns>Their octets.</returns>
    private static uint WriteProtocols(HttpProtocols protocols, Span<byte> alpn)
    {
        if (protocols == HttpProtocols.Http3)
        {
            "\u0002h3"u8.CopyTo(alpn);
            return 3;
        }
        int length = 0;
        if ((protocols & HttpProtocols.Http2) != 0)
        {
            "\u0002h2"u8.CopyTo(alpn);
            length = 3;
        }
        if ((protocols & HttpProtocols.Http1) != 0)
        {
            "\u0008http/1.1"u8.CopyTo(alpn[length..]);
            length += 9;
        }
        return (uint)length;
    }

    /// <summary>Puts the Certificate message together: the certificate, and those between it and its root, as SslStream sends them.</summary>
    /// <param name="certificate">The certificate, with its private key.</param>
    /// <param name="additional">Certificates that the chain may be made of; null: none.</param>
    /// <exception cref="NotSupportedException">The library refuses them.</exception>
    private void Initialize(X509Certificate2 certificate, X509Certificate2Collection? additional)
    {
        // (.NET builds it: from these, from the machine's stores, and where one is missing from the address that the certificate names. Kestrel does the same with every start.)
        X509Certificate2[] chain = [certificate, .. SslStreamCertificateContext.Create(certificate, additional).IntermediateCertificates];
        var pins = new MemoryHandle[chain.Length];
        var pointers = new nint[chain.Length];
        var lengths = new nuint[chain.Length];
        try
        {
            for (int i = 0; i < chain.Length; i++)
            {
                pins[i] = chain[i].RawDataMemory.Pin();
                pointers[i] = (nint)pins[i].Pointer;
                lengths[i] = (nuint)chain[i].RawDataMemory.Length;
            }
            fixed (nint* first = pointers)
            fixed (nuint* octets = lengths)
            {
                int answer = Native.TlsServerConfigInit(_config, (byte**)first, octets, (nuint)chain.Length, null, 0);
                if (answer == -3)
                {
                    nuint room = _config->CertificateLength;
                    _message = (byte*)NativeMemory.Alloc(room);
                    answer = Native.TlsServerConfigInit(_config, (byte**)first, octets, (nuint)chain.Length, _message, room);
                }
                if (answer != 0)
                    throw new NotSupportedException($"HttpAsm's TLS refuses the certificate {certificate.Subject} ({certificate.Thumbprint}), or one of the {chain.Length - 1} between it and its root ({answer}).");
            }
        }
        finally
        {
            foreach (MemoryHandle pin in pins)
                pin.Dispose();
        }
    }

    /// <summary>Wipes the keys, and frees all of it. Footgun: only once no connection can read it any more.</summary>
    public void Dispose()
    {
        if (_config == null)
            return;
        CryptographicOperations.ZeroMemory(new Span<byte>((byte*)_config + sizeof(HttpAsmTlsServerConfig), AlpnRoom + (int)Native.StructSize(Native.StructTicketKeys) + (int)Native.StructSize(Native.StructPrivateKey)));
        NativeMemory.Free(_config);
        NativeMemory.Free(_message);
        _config = null;
        _message = null;
    }
}
