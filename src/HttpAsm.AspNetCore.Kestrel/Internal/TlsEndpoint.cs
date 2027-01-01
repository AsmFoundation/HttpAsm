using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Quic;
using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// An HTTPS endpoint's TLS, over TCP and over QUIC: one certificate for everybody, one for each name that clients ask for ("Sni" in the configuration), or whichever the app's callback names (<see
/// cref="HttpsConnectionAdapterOptions.ServerCertificateSelector"/>).
/// </summary>
/// <remarks>
/// <para>With one certificate no .NET code has a part in a handshake. With names or a callback the worker asks here, with each client's name, before it answers: a look into a table, or the app's own code. Footgun: that
/// callback runs on a worker's thread, whichever execution model the app chose, and all of that worker's connections wait for it. On Kestrel it holds up a thread of the pool.</para>
/// <para>What a callback names is kept, by the certificate: the library's own form of it is made once, and stays until the server is gone, for connections go on reading it. An app whose callback makes a new
/// certificate for every client would fill the memory so.</para>
/// <para>HTTP/3 goes by the same names, the same callback and the same clients' certificates. (On Kestrel it goes by the endpoint's one certificate or its callback, and a client whose endpoint has names gets no HTTP/3 at all.)</para>
/// </remarks>
internal sealed unsafe class TlsEndpoint : IDisposable
{
    /// <summary>UTF-8, and nothing else: octets that are none throw.</summary>
    private static readonly UTF8Encoding s_utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    /// <summary>What turns a name of ASCII's letters ("xn--...") into its own, set up as SslStream's. (ICU, which .NET asks on Linux, does not look at the flag.)</summary>
    private static readonly IdnMapping s_names = new() { AllowUnassigned = true };

    /// <summary>How often new tickets get a new key. (A ticket lives for two hours, and the key before still opens its own.)</summary>
    private static readonly TimeSpan s_renewal = TimeSpan.FromHours(12);

    /// <summary>The room that a handshake has for a certificate which only the callback knows, with those between it and its root: 16 KiB, four or five times what is usual.</summary>
    private const int SelectedRoom = 16384;

    /// <summary>What clients get that ask for one name, or for any, over one of the transports.</summary>
    /// <param name="Certificate">The certificate; null: the callback says it.</param>
    /// <param name="Protocols">The versions of HTTP, over either transport.</param>
    /// <param name="Versions">The versions of TLS.</param>
    /// <param name="Clients">Whether clients are asked for a certificate.</param>
    /// <param name="Selected">What the callback has named so far, by its SHA-256.</param>
    private sealed record Served(TlsConfiguration? Certificate, HttpProtocols Protocols, SslProtocols Versions, ClientCertificateMode Clients, ConcurrentDictionary<string, Lazy<TlsConfiguration>> Selected);

    /// <summary>Stands for a name that is served, and not over this transport: one with HTTP/1.1 and HTTP/2 alone has no HTTP/3, and the other way round.</summary>
    private static readonly Served s_elsewhere = new(null, HttpProtocols.None, SslProtocols.None, ClientCertificateMode.NoCertificate, []);

    /// <summary>Where the server logs.</summary>
    private readonly ILogger _logger;
    /// <summary>The endpoint's name, for the log.</summary>
    private readonly string _name;
    /// <summary>The app's callback; null: there is none.</summary>
    private readonly Func<ConnectionContext?, string?, X509Certificate2?>? _selector;
    /// <summary>What clients over TCP get; null: the endpoint has HTTP/3 alone.</summary>
    private readonly Side? _overTcp;
    /// <summary>What clients over QUIC get; null: the endpoint has no HTTP/3.</summary>
    private readonly Side? _overQuic;
    /// <summary>What QUIC goes by beside TLS; null: as above.</summary>
    private readonly QuicConfiguration? _quic;

    /// <summary>The settings of its QUIC, with its keys, which are wiped as the endpoint ends; null: it has no HTTP/3.</summary>
    internal QuicConfiguration? Quic => _quic;

    /// <summary>Whether clients over TCP are not told that there is HTTP/3.</summary>
    private readonly bool _hidesHttp3;
    /// <summary>How long a client has for its handshake, over QUIC as over TCP. (On Kestrel over TCP alone: its QUIC is .NET's, which has ten seconds whatever the app says.) One time for the endpoint, whatever name a client asks for, as on Kestrel.</summary>
    private readonly TimeSpan _handshakeTimeout;
    /// <summary>All configurations that were made, to be freed. Under its own lock: workers add what the callback names.</summary>
    private readonly List<TlsConfiguration> _all = [];
    /// <summary>Has the tickets' keys renewed.</summary>
    private readonly Timer _renewal;
    /// <summary>Who judges the certificates that clients show; null: none of them is asked for one.</summary>
    private readonly ClientCertificates? _clients;

    /// <summary>Makes an endpoint's TLS, before its server is made.</summary>
    /// <param name="name">The endpoint's name.</param>
    /// <param name="https">What the endpoint goes by, all of which the server can do.</param>
    /// <param name="protocols">The versions of HTTP that it speaks.</param>
    /// <param name="hidesHttp3">Whether clients over TCP are not told of HTTP/3 (<see cref="ListenOptions.DisableAltSvcHeader"/>). Nothing without both.</param>
    /// <param name="quic">The app's settings for QUIC, all of which the server can do.</param>
    /// <param name="logger">Where the server logs.</param>
    /// <exception cref="InvalidOperationException">A certificate is not for servers.</exception>
    /// <exception cref="NotSupportedException">The library does not sign with a certificate's key, or the key does not leave its place.</exception>
    /// <exception cref="CryptographicException">A certificate cannot be read.</exception>
    internal TlsEndpoint(string name, HttpsChoice https, HttpProtocols protocols, bool hidesHttp3, QuicTransportOptions quic, ILogger logger)
    {
        _name = name;
        _logger = logger;
        _selector = https.Settings.ServerCertificateSelector;
        _hidesHttp3 = hidesHttp3;
        _handshakeTimeout = https.Settings.HandshakeTimeout;
        try
        {
            if ((protocols & HttpProtocols.Http1AndHttp2) != 0)
                _overTcp = new Side(this, https, protocols, isQuic: false);
            if ((protocols & HttpProtocols.Http3) != 0)
            {
                _overQuic = new Side(this, https, protocols, isQuic: true);
#pragma warning disable CA2252 // (These two are marked as a preview since .NET 6, as all of QUIC was then. They are what Kestrel goes by, preview or not.)
                _quic = new QuicConfiguration(_overQuic.First, quic.MaxBidirectionalStreamCount, quic.MaxUnidirectionalStreamCount);
#pragma warning restore CA2252
            }
        }
        catch
        {
            Free();
            throw;
        }
        if (https.Names?.Any(static name => Asks(name.Settings)) ?? Asks(https.Settings))
            _clients = new ClientCertificates(name, https.Settings, logger);
        _renewal = new Timer(static state => ((TlsEndpoint)state!).RenewTickets(), this, s_renewal, s_renewal);
    }

    /// <summary>Whether clients are asked for a certificate, each or those that ask for one of the configuration's names. Requests look for what is kept with their connection then (<see cref="ClientConnection"/>).</summary>
    internal bool AsksClients => _clients is not null;

    /// <summary>How many clients' certificates are being judged now (<see cref="ClientCertificates.Open"/>).</summary>
    internal int Judging => _clients?.Open ?? 0;

    /// <summary>Has a server serve with it, over the transports that the endpoint has.</summary>
    /// <param name="settings">The server's settings, before it is made.</param>
    internal void Install(ref NativeServerOptions settings)
    {
        if (_overTcp is not null)
            settings.Tls = _overTcp.First.Pointer;
        settings.Times.HandshakeMs = NativeServer.Milliseconds(_handshakeTimeout);
        if (_quic is not null)
        {
            settings.Quic = _quic.Pointer;
            settings.QuicConnections = QuicConfiguration.Connections;
            settings.QuicRetryAbove = QuicConfiguration.RetryAbove;
            // (Each of the two flags says something about the other transport, and the library refuses it where that is not as it says.)
            if (_overTcp is null)
                settings.Flags |= Native.ServerHttp3Only;
            else if (_hidesHttp3)
                settings.Flags |= Native.ServerNoAltSvc;
        }
        _clients?.Install(ref settings);
    }

    /// <summary>Whether settings have clients asked for a certificate.</summary>
    /// <param name="settings">The settings, all of which the server can do.</param>
    /// <returns>Whether they do.</returns>
    private static bool Asks(HttpsConnectionAdapterOptions settings) => settings.ClientCertificateMode is ClientCertificateMode.AllowCertificate or ClientCertificateMode.RequireCertificate;

    /// <summary>How many configurations there are, over both transports: the one that connections start with, one for each of the configuration's names, and one for each certificate that a callback has named. For tests.</summary>
    internal int Configurations
    {
        get
        {
            lock (_all)
                return _all.Count;
        }
    }

    /// <summary>Makes a configuration that is freed with this.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="chain">Certificates that its chain may be made of; null: none.</param>
    /// <param name="protocols">The versions of HTTP, over either transport.</param>
    /// <param name="isQuic">Whether it is for QUIC.</param>
    /// <param name="versions">The versions of TLS.</param>
    /// <param name="clients">Whether clients are asked for a certificate.</param>
    /// <param name="sni">As <see cref="TlsConfiguration"/> has it.</param>
    /// <param name="context">Likewise.</param>
    /// <returns>The configuration.</returns>
    /// <exception cref="Exception">As <see cref="TlsConfiguration"/>'s constructor.</exception>
    private TlsConfiguration Make(X509Certificate2 certificate, X509Certificate2Collection? chain, HttpProtocols protocols, bool isQuic, SslProtocols versions, ClientCertificateMode clients,
        delegate* unmanaged<void*, byte*, nuint, HttpAsmTlsServerConfig**, int> sni = null, void* context = null)
    {
        var made = new TlsConfiguration(certificate, chain, protocols, isQuic, versions, clients, sni, context);
        lock (_all)
            _all.Add(made);
        return made;
    }

    /// <summary>A certificate that no client is ever shown: the library starts a connection with one, before it knows the client's name.</summary>
    /// <returns>It, new, signed by itself.</returns>
    private static X509Certificate2 Nobodys()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=HttpAsm", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
    }

    /// <summary>
    /// The endpoint over one transport. Each has configurations of its own, for the library's are for one of the two: they say other protocols, seal other tickets, and over TCP know TLS 1.2.
    /// </summary>
    private sealed class Side
    {
        /// <summary>The endpoint.</summary>
        private readonly TlsEndpoint _endpoint;
        /// <summary>Whether this is QUIC's side.</summary>
        private readonly bool _isQuic;
        /// <summary>What each name gets that the configuration has in full.</summary>
        private readonly Dictionary<string, Served> _names = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>What the names get that end in one of the configuration's: ".example.org" for "*.example.org". The longest first.</summary>
        private readonly List<(string End, Served Served)> _ends = [];
        /// <summary>What every other name gets, and a client that asks for none; null: nothing, and its handshake ends.</summary>
        private readonly Served? _any;
        /// <summary>This, where the library finds it; not allocated where nobody is asked.</summary>
        private GCHandle _handle;

        /// <summary>Makes one side of an endpoint.</summary>
        /// <param name="endpoint">The endpoint, which knows its name, its log and its callback already, and frees what is made here, this side being made or not.</param>
        /// <param name="https">What the endpoint goes by.</param>
        /// <param name="protocols">The versions of HTTP that it speaks, over either transport.</param>
        /// <param name="isQuic">Whether this is QUIC's side.</param>
        /// <exception cref="Exception">As <see cref="TlsConfiguration"/>'s constructor.</exception>
        internal Side(TlsEndpoint endpoint, HttpsChoice https, HttpProtocols protocols, bool isQuic)
        {
            _endpoint = endpoint;
            _isQuic = isQuic;
            if (https.Names is null && endpoint._selector is null)
            {
                First = endpoint.Make(https.Settings.ServerCertificate!, https.Settings.ServerCertificateChain, protocols, isQuic, https.Settings.SslProtocols, https.Settings.ClientCertificateMode);
                return;
            }
            // (Room for the largest that a client's name may lead to: the library gives a connection its memory before it knows the name.)
            nuint room = endpoint._selector is null ? 0 : (nuint)SelectedRoom;
            nuint largest = 0;
            if (https.Names is null)
                _any = new Served(null, protocols, https.Settings.SslProtocols, https.Settings.ClientCertificateMode, []);
            foreach ((string host, HttpProtocols spoken, HttpsConnectionAdapterOptions settings) in https.Names ?? [])
            {
                Served served = s_elsewhere;
                if ((spoken & (isQuic ? HttpProtocols.Http3 : HttpProtocols.Http1AndHttp2)) != 0)
                {
                    // (As on Kestrel: a name's own certificate, or the endpoint's callback, or the endpoint's certificate.)
                    TlsConfiguration? certificate = settings.ServerCertificate is { } own ? endpoint.Make(own, settings.ServerCertificateChain, spoken, isQuic, settings.SslProtocols, settings.ClientCertificateMode)
                        : endpoint._selector is null ? endpoint.Make(https.Settings.ServerCertificate!, null, spoken, isQuic, settings.SslProtocols, settings.ClientCertificateMode) : null;
                    largest = nuint.Max(largest, certificate?.OutputMin ?? 0);
                    served = new Served(certificate, spoken, settings.SslProtocols, settings.ClientCertificateMode, []);
                }
                if (host == "*")
                    _any = served;
                else if (host.StartsWith("*.", StringComparison.Ordinal))
                    _ends.Add((host[1..], served));
                else
                    _names.Add(host, served);
            }
            _ends.Sort(static (one, other) => other.End.Length.CompareTo(one.End.Length));
            _handle = GCHandle.Alloc(this);
            try
            {
                using X509Certificate2 nobodys = Nobodys();
                First = endpoint.Make(nobodys, null, protocols, isQuic, SslProtocols.None, ClientCertificateMode.NoCertificate, &OnName, (void*)GCHandle.ToIntPtr(_handle));
            }
            catch
            {
                Free();                         // (the endpoint does not have this side yet)
                throw;
            }
            First.MakeRoom(nuint.Max(largest, First.OutputMin) + room);
        }

        /// <summary>The configuration that connections start with.</summary>
        internal TlsConfiguration First { get; }

        /// <summary>The library's question with each client's name, on a worker's thread.</summary>
        /// <param name="context">This side's <see cref="GCHandle"/>.</param>
        /// <param name="name">The name as it came; null: the client gave none.</param>
        /// <param name="length">Its octets.</param>
        /// <param name="config">The configuration that serves the client: set here.</param>
        /// <returns>0: the handshake goes on; else the alert that ends it.</returns>
        [UnmanagedCallersOnly]
        private static int OnName(void* context, byte* name, nuint length, HttpAsmTlsServerConfig** config)
        {
            try
            {
                int alert = Unsafe.As<Side>(GCHandle.FromIntPtr((nint)context).Target!).Choose(new ReadOnlySpan<byte>(name, (int)length), out TlsConfiguration? chosen);
                if (alert == 0)
                    *config = chosen!.Pointer;
                return alert;
            }
            catch
            {
                return Native.AlertInternalError;       // (nothing of .NET's may go on into assembly; what it was is logged)
            }
        }

        /// <summary>What serves a client.</summary>
        /// <param name="name">The name that it asks for; empty: none.</param>
        /// <param name="chosen">The configuration; null: there is none, and the client is told why.</param>
        /// <returns>0; or the alert that says why: nobody serves that name, or it is not served over this transport.</returns>
        /// <exception cref="Exception">The app's callback failed, or what it named cannot be served: it is logged.</exception>
        private int Choose(ReadOnlySpan<byte> name, out TlsConfiguration? chosen)
        {
            chosen = null;
            string host = HostName(name);
            if (Find(host) is not { } served)
            {
                _endpoint._logger.LogDebug("{Endpoint}: a client asked for the name '{Name}', which the endpoint's \"Sni\" does not have.", _endpoint._name, host);
                return Native.AlertUnrecognizedName;
            }
            if (ReferenceEquals(served, s_elsewhere))
            {
                // (Kestrel answers it in HTTP/1.1, which its configuration leaves out, where it has HTTP/3 alone, and has no HTTP/3 for any of these names.)
                _endpoint._logger.LogDebug("{Endpoint}: a client asked for the name '{Name}' over {Transport}, over which none of its protocols goes.", _endpoint._name, host, _isQuic ? "QUIC" : "TCP");
                return Native.AlertNoApplicationProtocol;
            }
            if (served.Certificate is { } certificate)
            {
                chosen = certificate;
                return 0;
            }
            try
            {
                if (_endpoint._selector!(null, host) is not { } selected)
                    return Native.AlertUnrecognizedName;
                chosen = Prepared(served, selected);
                return 0;
            }
            catch (Exception e)
            {
                _endpoint._logger.LogError(e, "{Endpoint}: the ServerCertificateSelector failed for the name '{Name}', or named a certificate that cannot be served.", _endpoint._name, host);
                throw;
            }
        }

        /// <summary>What the endpoint has for a name.</summary>
        /// <param name="host">The name; empty: none.</param>
        /// <returns>It; null: nothing.</returns>
        private Served? Find(string host)
        {
            if (host.Length != 0)
            {
                if (_names.TryGetValue(host, out Served? served))
                    return served;
                foreach ((string end, Served ending) in _ends)
                    if (host.EndsWith(end, StringComparison.OrdinalIgnoreCase))
                        return ending;
            }
            return _any;
        }

        /// <summary>The library's form of a certificate that the callback has named: made with the first client that gets it, whom the others wait for.</summary>
        /// <param name="served">What goes with it.</param>
        /// <param name="certificate">The certificate.</param>
        /// <returns>The configuration.</returns>
        /// <exception cref="NotSupportedException">It and those between it and its root take more room than there is, or the library does not sign with its key. The next client has it tried again.</exception>
        /// <exception cref="Exception">It cannot be served otherwise, as <see cref="TlsConfiguration"/>'s constructor has it.</exception>
        private TlsConfiguration Prepared(Served served, X509Certificate2 certificate)
        {
            string print = certificate.GetCertHashString(HashAlgorithmName.SHA256);
            Lazy<TlsConfiguration> made = served.Selected.GetOrAdd(print, static (_, from) => new Lazy<TlsConfiguration>(() =>
            {
                TlsEndpoint endpoint = from.Side._endpoint;
                TlsConfiguration made = endpoint.Make(from.Certificate, null, from.Served.Protocols, from.Side._isQuic, from.Served.Versions, from.Served.Clients);
                if (made.OutputMin <= from.Side.First.Room)
                    return made;
                // (No connection has it yet, and each client that comes for it would leave another one behind.)
                lock (endpoint._all)
                    endpoint._all.Remove(made);
                made.Dispose();
                throw new NotSupportedException($"The certificate {from.Certificate.Subject} ({from.Certificate.Thumbprint}) and those between it and its root take more than the {SelectedRoom} octets that there are for one of a callback's.");
            }), (Side: this, Served: served, Certificate: certificate));
            try
            {
                return made.Value;
            }
            catch
            {
                served.Selected.TryRemove(KeyValuePair.Create(print, made));
                throw;
            }
        }

        /// <summary>Lets go of the handle. Footgun: only behind the server, whose workers ask by it.</summary>
        internal void Free()
        {
            if (_handle.IsAllocated)
                _handle.Free();
        }
    }

    /// <summary>A client's name as SslStream says it, which Kestrel has it from: one in another script than Latin comes in letters of ASCII ("xn--..."), and is said in its own; what is no host name is said as it came.</summary>
    /// <param name="name">The name as it came; empty: the client gave none.</param>
    /// <returns>It; empty where there is none, or where its octets are no UTF-8.</returns>
    internal static string HostName(ReadOnlySpan<byte> name)
    {
        if (name.IsEmpty)
            return "";
        string host;
        try
        {
            host = s_utf8.GetString(name);
        }
        catch (DecoderFallbackException)
        {
            return "";
        }
        try
        {
            return s_names.GetUnicode(host);
        }
        catch (ArgumentException)
        {
            return host;
        }
    }

    /// <summary>Renews the keys that tickets are sealed with, in every configuration. (Its timer's to call, and a test's.)</summary>
    internal void RenewTickets()
    {
        lock (_all)
            foreach (TlsConfiguration made in _all)
                made.RenewTickets();
    }

    /// <summary>Frees it all. Footgun: only behind the server, whose connections read it.</summary>
    public void Dispose()
    {
        _renewal.Dispose();
        _clients?.Dispose();
        Free();
    }

    /// <summary>Frees the configurations and the handles. (Under the lock, for the timer may still be at them.)</summary>
    private void Free()
    {
        _quic?.Dispose();                       // (which reads one of those)
        lock (_all)
        {
            foreach (TlsConfiguration made in _all)
                made.Dispose();
            _all.Clear();
        }
        _overTcp?.Free();
        _overQuic?.Free();
    }
}
