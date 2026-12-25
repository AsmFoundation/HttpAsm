// =============================================================================
// Shims.cs - what lets .NET's own tests of its HttpClient handlers run against HttpAsmHandler, without a change to one of their lines (run.sh says where they come from and how they are run).
//
// The tests stand in the namespace System.Net.Http.Functional.Tests and name the handlers without a namespace. C# looks for such a name in the innermost namespace first: the two classes of this file, which bear .NET's names
// there, are found before .NET's own in System.Net.Http. Each is a set of settings under .NET's names over one HttpAsmHandler.
//
// What a shim may do is bounded, for a shim that is clever hides what the tests are run to find:
//   - every setting that HttpAsm has goes to SocketsHttpHandlerOptions, HttpAsm's class with .NET's names, whose ranges and defaults are so tested too;
//   - a setting that HttpAsm has not is taken, remembered, and named by the request that would have needed it (NotThereYet): such a test fails by that name and is told apart from a defect;
//   - .NET's CookieContainer, which HttpAsm does not take ("Ours alone", the owner's pick of 2026-12-24), is carried into HttpAsm's store before each request and out of it behind each answer;
//   - a callback that judges certificates becomes trust in the root that this suite's servers show (Certificates.cs). HttpAsm has none that accepts everything, and what the callback itself would have said is not asked: the
//     tests that count its calls fail, by the name of what is missing;
//   - a callback that makes the connection is asked by a proxy of the suite's own, which the handler goes through (Relay.cs).
// The control, HANDLER=dotnet, leaves this file out: the same tests with .NET's own handler, on the same machine.
// =============================================================================
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.IO;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using HttpAsm.Net.Http;

namespace System.Net.Http.Functional.Tests
{
    /// <summary>
    /// <see cref="HttpAsmHandler"/> under the name and with the members of .NET's SocketsHttpHandler, for .NET's tests: the settings are collected, and the first request makes the handler of them.
    /// </summary>
    /// <remarks>Public and unsealed as little as .NET's is: the tests make it, ask it for its settings, and give it to an HttpClient. Settings changed after the first request change nothing, where .NET's class throws: the tests of that
    /// are tests of a class that HttpAsm does not have.</remarks>
    public sealed class SocketsHttpHandler : HttpMessageHandler
    {
        /// <summary>How many workers each handler runs; HTTPASM_SUITE_WORKERS sets it. One by default: the tests make hundreds of handlers, and most talk to a server that takes one connection.</summary>
        private static readonly int s_workers = int.Parse(Environment.GetEnvironmentVariable("HTTPASM_SUITE_WORKERS") ?? "1", Globalization.CultureInfo.InvariantCulture);

        /// <summary>HTTPASM_SUITE_ENGINE=blocking runs everything over the blocking engine, which speaks HTTP/1.1 alone.</summary>
        private static readonly HttpAsmClientEngine s_engine = Environment.GetEnvironmentVariable("HTTPASM_SUITE_ENGINE") == "blocking" ? HttpAsmClientEngine.Blocking : HttpAsmClientEngine.Workers;

        /// <summary>HTTPASM_SUITE_IO=uring has the workers wait on io_uring, as a program may ask for it; epoll, the default, where the kernel has none.</summary>
        private static readonly HttpAsmIoBackend s_backend = Environment.GetEnvironmentVariable("HTTPASM_SUITE_IO") == "uring" ? HttpAsmIoBackend.IoUring : HttpAsmIoBackend.Epoll;

        /// <summary>HTTPASM_SUITE_ENGINE=broken puts <see cref="Broken"/> in HttpAsm's place.</summary>
        private static readonly bool s_broken = Environment.GetEnvironmentVariable("HTTPASM_SUITE_ENGINE") == "broken";

        /// <summary>HttpAsm's settings, under .NET's names and with .NET's defaults.</summary>
        private readonly SocketsHttpHandlerOptions _options = new();

        /// <summary>The settings that a test gave a value of its own and HttpAsm does not have, by name.</summary>
        private readonly SortedSet<string> _missing = new(StringComparer.Ordinal);

        /// <summary>Guards what is made late: the handler, and .NET's container.</summary>
        private readonly Lock _gate = new();

        /// <summary>.NET's container, made when a test asks for it; what <see cref="CarryIn"/> and <see cref="CarryOut"/> carry.</summary>
        private CookieContainer _container;

        /// <summary>The handler with what calls it, made by the first request.</summary>
        private HttpMessageInvoker _invoker;

        /// <summary>What stands for <see cref="ConnectCallback"/>, made with the handler; null without one.</summary>
        private Relay _relay;

        /// <summary>The request that was sent last, for <see cref="_relay"/>; none where there is no relay, for a test may look whether anybody holds its requests still (grpc-dotnet's do).</summary>
        private volatile HttpRequestMessage _last;

        /// <summary>Whether the test disposed this handler.</summary>
        private bool _disposed;

        /// <summary>.NET's own word for the platforms its handler runs on.</summary>
        public static bool IsSupported => HttpAsmHandler.IsSupported;

        /// <summary>Whether cookies are kept and sent.</summary>
        public bool UseCookies { get => _options.UseCookies; set => _options.UseCookies = value; }

        /// <summary>.NET's container: carried into HttpAsm's store and out of it, for HttpAsm reads and writes none.</summary>
        public CookieContainer CookieContainer
        {
            get
            {
                lock (_gate)
                    return _container ??= new CookieContainer();
            }
            set
            {
                lock (_gate)
                    _container = value;
            }
        }

        /// <summary>The content codings that are undone.</summary>
        public DecompressionMethods AutomaticDecompression { get => _options.AutomaticDecompression; set => _options.AutomaticDecompression = value; }

        /// <summary>Whether a proxy is used.</summary>
        public bool UseProxy { get => _options.UseProxy; set => _options.UseProxy = value; }

        /// <summary>The proxy; null: the system's.</summary>
        public IWebProxy Proxy { get => _options.Proxy; set => _options.Proxy = value; }

        /// <summary>What answers a proxy without credentials of its own.</summary>
        public ICredentials DefaultProxyCredentials { get => _options.DefaultProxyCredentials; set => _options.DefaultProxyCredentials = value; }

        /// <summary>Whether credentials go unasked where they were taken before.</summary>
        public bool PreAuthenticate { get => _options.PreAuthenticate; set => _options.PreAuthenticate = value; }

        /// <summary>What answers a server that asks who is there.</summary>
        public ICredentials Credentials { get => _options.Credentials; set => _options.Credentials = value; }

        /// <summary>Whether redirects are followed.</summary>
        public bool AllowAutoRedirect { get => _options.AllowAutoRedirect; set => _options.AllowAutoRedirect = value; }

        /// <summary>How many of them.</summary>
        public int MaxAutomaticRedirections { get => _options.MaxAutomaticRedirections; set => _options.MaxAutomaticRedirections = value; }

        /// <summary>The connections to one origin.</summary>
        public int MaxConnectionsPerServer { get => _options.MaxConnectionsPerServer; set => _options.MaxConnectionsPerServer = value; }

        /// <summary>What is read of an answer that nobody wants, to keep its connection.</summary>
        public int MaxResponseDrainSize { get => _options.MaxResponseDrainSize; set => _options.MaxResponseDrainSize = value; }

        /// <summary>How long.</summary>
        public TimeSpan ResponseDrainTimeout { get => _options.ResponseDrainTimeout; set => _options.ResponseDrainTimeout = value; }

        /// <summary>How long a connection may be used.</summary>
        public TimeSpan PooledConnectionLifetime { get => _options.PooledConnectionLifetime; set => _options.PooledConnectionLifetime = value; }

        /// <summary>How long it may wait unused.</summary>
        public TimeSpan PooledConnectionIdleTimeout { get => _options.PooledConnectionIdleTimeout; set => _options.PooledConnectionIdleTimeout = value; }

        /// <summary>How long a connect may take.</summary>
        public TimeSpan ConnectTimeout { get => _options.ConnectTimeout; set => _options.ConnectTimeout = value; }

        /// <summary>How long a content waits for its 100 (Continue).</summary>
        public TimeSpan Expect100ContinueTimeout { get => _options.Expect100ContinueTimeout; set => _options.Expect100ContinueTimeout = value; }

        /// <summary>After how much silence a connection of many requests is asked whether it lives.</summary>
        public TimeSpan KeepAlivePingDelay { get => _options.KeepAlivePingDelay; set => _options.KeepAlivePingDelay = value; }

        /// <summary>How long its answer may take.</summary>
        public TimeSpan KeepAlivePingTimeout { get => _options.KeepAlivePingTimeout; set => _options.KeepAlivePingTimeout = value; }

        /// <summary>Whether it is asked while no request is under way.</summary>
        public HttpKeepAlivePingPolicy KeepAlivePingPolicy { get => _options.KeepAlivePingPolicy; set => _options.KeepAlivePingPolicy = value; }

        /// <summary>Whether a second HTTP/2 connection opens where the first has no stream left.</summary>
        public bool EnableMultipleHttp2Connections { get => _options.EnableMultipleHttp2Connections; set => _options.EnableMultipleHttp2Connections = value; }

        /// <summary>The same over HTTP/3.</summary>
        public bool EnableMultipleHttp3Connections { get => _options.EnableMultipleHttp3Connections; set => _options.EnableMultipleHttp3Connections = value; }

        /// <summary>Anything a program keeps beside its handler; no handler reads it.</summary>
        public IDictionary<string, object> Properties => field ??= new Dictionary<string, object>();

        // ---- what HttpAsm has not (yet): each keeps its value and .NET's own range, and is named by the first request

        /// <summary>The size of an answer's head in KiB: HttpAsm's is fixed at .NET's default.</summary>
        /// <exception cref="ArgumentOutOfRangeException">Zero or less, as .NET's handler has it.</exception>
        public int MaxResponseHeadersLength
        {
            get;
            set
            {
                ArgumentOutOfRangeException.ThrowIfNegativeOrZero(value);
                field = Note(value, value == 64);
            }
        } = 64;

        /// <summary>HTTP/2's first receive window.</summary>
        /// <exception cref="ArgumentOutOfRangeException">Outside of 65,535 to 16 MiB, as .NET's handler has it.</exception>
        public int InitialHttp2StreamWindowSize
        {
            get;
            set
            {
                if (value is < 65535 or > 16 * 1024 * 1024)
                    throw new ArgumentOutOfRangeException(nameof(InitialHttp2StreamWindowSize));
                field = Note(value, value == 65535);
            }
        } = 65535;

        /// <summary>(.NET's own secret, which its tests reach by name) How many streams a new HTTP/2 connection counts on before the server's SETTINGS.</summary>
        internal int InitialHttp2MaxConcurrentStreams { get; set => field = Note(value, value == 100); } = 100;

        /// <summary>A program's own way to connect. HttpAsm has none: <see cref="Relay"/> stands for it.</summary>
        public Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> ConnectCallback { get; set; }

        /// <summary>A program's own stream between HTTP and TLS.</summary>
        public Func<SocketsHttpPlaintextStreamFilterContext, CancellationToken, ValueTask<Stream>> PlaintextStreamFilter { get; set => field = Note(value, value is null); }

        /// <summary>The octets of a request's fields beyond ASCII.</summary>
        public HeaderEncodingSelector<HttpRequestMessage> RequestHeaderEncodingSelector { get; set => field = Note(value, value is null); }

        /// <summary>The characters of an answer's.</summary>
        public HeaderEncodingSelector<HttpRequestMessage> ResponseHeaderEncodingSelector { get; set => field = Note(value, value is null); }

        /// <summary>What puts a trace's fields into a request.</summary>
        public DistributedContextPropagator ActivityHeadersPropagator { get; set => field = Note(value, false); } = DistributedContextPropagator.Current;

        /// <summary>Where the meters come from.</summary>
        public IMeterFactory MeterFactory { get; set => field = Note(value, value is null); }

        /// <summary>.NET's TLS settings. Of them HttpAsm has whether sessions are resumed, and which roots are trusted: <see cref="TlsOf"/> reads the rest.</summary>
        public SslClientAuthenticationOptions SslOptions
        {
            get => field ??= new SslClientAuthenticationOptions();
            set;
        }

        /// <summary>Remembers a setting that HttpAsm does not have, for the first request to name.</summary>
        /// <typeparam name="T">Its type.</typeparam>
        /// <param name="value">What it was set to.</param>
        /// <param name="harmless">That is what HttpAsm does anyway.</param>
        /// <param name="name">Its name, the caller's own.</param>
        /// <returns><paramref name="value"/>.</returns>
        private T Note<T>(T value, bool harmless, [Runtime.CompilerServices.CallerMemberName] string name = null)
        {
            if (harmless)
                _missing.Remove(name);
            else
                _missing.Add(name);
            return value;
        }

        /// <summary>HttpAsm's TLS settings out of .NET's, and a word for each one that has no counterpart.</summary>
        /// <returns>The settings: trust in this suite's root where the test judges certificates by a callback, else in the system's roots, as .NET's handler has it.</returns>
        private HttpAsmTlsOptions TlsOf()
        {
            var tls = new HttpAsmTlsOptions();
            var ssl = SslOptions;
            tls.AllowTlsResume = ssl.AllowTlsResume;
            if (ssl.RemoteCertificateValidationCallback is not null)
                tls.TrustedRoots = [Net.Test.Common.Configuration.Certificates.Root];
            if (ssl.ClientCertificates is { Count: > 0 } || ssl.LocalCertificateSelectionCallback is not null || ssl.ClientCertificateContext is not null)
                _missing.Add("ClientCertificates");
            if (ssl.EnabledSslProtocols != SslProtocols.None)
                _missing.Add("EnabledSslProtocols");
            if (ssl.CipherSuitesPolicy is not null)
                _missing.Add("CipherSuitesPolicy");
            if (ssl.CertificateRevocationCheckMode != X509RevocationMode.NoCheck)
                _missing.Add("CertificateRevocationCheckMode");
            if (ssl.CertificateChainPolicy is not null)
                _missing.Add("CertificateChainPolicy");
            if (ssl.TargetHost is { Length: > 0 })
                _missing.Add("TargetHost");
            if (ssl.ApplicationProtocols is { Count: > 0 })
                _missing.Add("ApplicationProtocols");
            return tls;
        }

        /// <summary>The handler, made of the settings as they are at the first request.</summary>
        /// <param name="first">That request, where the handler is not there yet: one that has to go over HTTP/3 goes without the test's own way to connect, which .NET's handler asks for TCP's connections alone and no proxy could stand for.</param>
        /// <returns>What calls it.</returns>
        /// <exception cref="ObjectDisposedException">The test disposed the handler.</exception>
        /// <exception cref="NotThereYet">The test set what HttpAsm does not have.</exception>
        private HttpMessageInvoker Invoker(HttpRequestMessage first)
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (_invoker is null)
                {
                    HttpAsmClientOptions options = _options;
                    options.Tls = TlsOf();
                    options.Workers = s_workers;
                    options.Engine = s_engine;
                    options.IoBackend = s_backend;
                    if (ConnectCallback is not null && _options.Proxy is not null)
                        _missing.Add("ConnectCallback on the way to a proxy");
                    if (_missing.Count > 0)
                        throw new NotThereYet(string.Join(", ", _missing));
                    if (ConnectCallback is not null && !(first.Version == HttpVersion.Version30 && first.VersionPolicy != HttpVersionPolicy.RequestVersionOrLower))
                    {
                        _relay = new Relay(ConnectCallback, () => _last);
                        options.Proxy = new WebProxy(_relay.Address);
                    }
                    _invoker = new HttpMessageInvoker(s_broken ? new Broken() : new HttpAsmHandler(options), disposeHandler: true);
                }
                return _invoker;
            }
        }

        /// <summary>What the test put into .NET's container since the last request goes into HttpAsm's store.</summary>
        /// <remarks>A cookie that the store has already, with the same value, is left alone: put again it would be the youngest, and a request's Cookie field begins with the oldest.</remarks>
        private void CarryIn()
        {
            CookieContainer container;
            lock (_gate)
                container = _container;
            if (container is null || !UseCookies)
                return;
            var known = new HashSet<(string, string, string, string)>();
            foreach (var cookie in _options.CookieContainer)
                known.Add((cookie.Name, cookie.Value, cookie.Domain, cookie.Path));
            foreach (Cookie cookie in container.GetAllCookies())
            {
                var domain = cookie.Domain.TrimStart('.');
                if (known.Contains((cookie.Name, cookie.Value, domain, cookie.Path)))
                    continue;
                _options.CookieContainer.Add(new HttpAsmCookie(cookie.Name, cookie.Value, domain)
                {
                    Path = cookie.Path.Length > 0 ? cookie.Path : "/",
                    HostOnly = !cookie.Domain.StartsWith('.'),
                    Secure = cookie.Secure,
                    HttpOnly = cookie.HttpOnly,
                    Expires = cookie.Expires == DateTime.MinValue ? null : cookie.Expires.ToUniversalTime(),
                });
            }
        }

        /// <summary>What the servers' answers changed in HttpAsm's store goes into .NET's container, for the test to look at.</summary>
        private void CarryOut()
        {
            if (!UseCookies)
                return;
            var container = CookieContainer;
            var kept = new HashSet<(string, string, string)>();
            foreach (var cookie in _options.CookieContainer)
            {
                var domain = cookie.HostOnly ? cookie.Domain : "." + cookie.Domain;
                kept.Add((cookie.Name, domain, cookie.Path));
                var copy = new Cookie(cookie.Name, cookie.Value, cookie.Path, domain) { Secure = cookie.Secure, HttpOnly = cookie.HttpOnly };
                if (cookie.Expires is { } expires)
                    copy.Expires = expires.LocalDateTime;
                container.Add(copy);
            }
            foreach (Cookie cookie in container.GetAllCookies())
            {
                if (!kept.Contains((cookie.Name, cookie.Domain, cookie.Path)))
                    cookie.Expired = true;                                  // (a server took it back)
            }
        }

        /// <inheritdoc/>
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) => Forward(request, cancellationToken);

        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => ForwardAsync(request, cancellationToken);

        /// <summary>A request through the handler, on the caller's own thread.</summary>
        /// <param name="request">It.</param>
        /// <param name="cancellationToken">Its token.</param>
        /// <returns>The answer.</returns>
        internal HttpResponseMessage Forward(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var invoker = Invoker(request);
            if (_relay is not null)
                _last = request;
            CarryIn();
            try
            {
                return invoker.Send(request, cancellationToken);
            }
            finally
            {
                CarryOut();
            }
        }

        /// <summary>The same for a caller that awaits it.</summary>
        /// <param name="request">The request.</param>
        /// <param name="cancellationToken">Its token.</param>
        /// <returns>The answer.</returns>
        internal async Task<HttpResponseMessage> ForwardAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var invoker = Invoker(request);
            if (_relay is not null)
                _last = request;
            CarryIn();
            try
            {
                return await invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CarryOut();
            }
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            HttpMessageInvoker invoker = null;
            lock (_gate)
            {
                if (disposing && !_disposed)
                {
                    _disposed = true;
                    invoker = _invoker;
                }
            }
            invoker?.Dispose();
            _relay?.Dispose();
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// A handler that sends nothing: a request waits until its token is cancelled, and fails after three seconds otherwise. A test that passes over it says nothing about any handler but which exception came, and compare.py (vacuous) looks at that:
    /// a run over it is the suite's own negative control.
    /// </summary>
    internal sealed class Broken : HttpMessageHandler
    {
        /// <summary>How long a request waits for its token: longer than the tests take that cancel one, and short, since three thousand others wait for nothing.</summary>
        private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(3);

        /// <summary>Fails.</summary>
        /// <param name="request">Nobody looks at it.</param>
        /// <param name="cancellationToken">Ends the wait.</param>
        /// <returns>Never anything.</returns>
        /// <exception cref="OperationCanceledException">The token was cancelled in time.</exception>
        /// <exception cref="HttpRequestException">It was not.</exception>
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) => SendAsync(request, cancellationToken).GetAwaiter().GetResult();

        /// <summary>The same for a caller that awaits it.</summary>
        /// <param name="request">Nobody looks at it.</param>
        /// <param name="cancellationToken">Ends the wait.</param>
        /// <returns>Never anything.</returns>
        /// <exception cref="OperationCanceledException">The token was cancelled in time.</exception>
        /// <exception cref="HttpRequestException">It was not.</exception>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(s_patience, cancellationToken).ConfigureAwait(false);
            throw new HttpRequestException(HttpRequestError.Unknown, "The suite's broken handler: nothing was sent.");
        }
    }

    /// <summary>
    /// The same under the name and with the members of .NET's HttpClientHandler, which is a <see cref="SocketsHttpHandler"/> with other settings before it.
    /// </summary>
    /// <remarks>The tests find what is under it by reflection, by its field's name in .NET: <see cref="_underlyingHandler"/>.</remarks>
    public class HttpClientHandler : HttpMessageHandler
    {
        /// <summary>What does the work.</summary>
        private readonly SocketsHttpHandler _underlyingHandler = new();

        /// <summary>The callback of a test that judges certificates itself, as it was set.</summary>
        private Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> _validation;

        /// <summary>.NET's callback that takes every certificate. Here it stands for trust in this suite's root.</summary>
        public static Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> DangerousAcceptAnyServerCertificateValidator { get; } = delegate { return true; };

        /// <summary>True, as .NET's.</summary>
        public virtual bool SupportsAutomaticDecompression => true;

        /// <summary>True, as .NET's.</summary>
        public virtual bool SupportsProxy => true;

        /// <summary>True, as .NET's.</summary>
        public virtual bool SupportsRedirectConfiguration => true;

        /// <inheritdoc cref="SocketsHttpHandler.UseCookies"/>
        public bool UseCookies { get => _underlyingHandler.UseCookies; set => _underlyingHandler.UseCookies = value; }

        /// <inheritdoc cref="SocketsHttpHandler.CookieContainer"/>
        /// <exception cref="ArgumentNullException">Set to null.</exception>
        public CookieContainer CookieContainer
        {
            get => _underlyingHandler.CookieContainer;
            set
            {
                ArgumentNullException.ThrowIfNull(value);
                _underlyingHandler.CookieContainer = value;
            }
        }

        /// <inheritdoc cref="SocketsHttpHandler.AutomaticDecompression"/>
        public DecompressionMethods AutomaticDecompression { get => _underlyingHandler.AutomaticDecompression; set => _underlyingHandler.AutomaticDecompression = value; }

        /// <inheritdoc cref="SocketsHttpHandler.UseProxy"/>
        public bool UseProxy { get => _underlyingHandler.UseProxy; set => _underlyingHandler.UseProxy = value; }

        /// <inheritdoc cref="SocketsHttpHandler.Proxy"/>
        public IWebProxy Proxy { get => _underlyingHandler.Proxy; set => _underlyingHandler.Proxy = value; }

        /// <inheritdoc cref="SocketsHttpHandler.DefaultProxyCredentials"/>
        public ICredentials DefaultProxyCredentials { get => _underlyingHandler.DefaultProxyCredentials; set => _underlyingHandler.DefaultProxyCredentials = value; }

        /// <inheritdoc cref="SocketsHttpHandler.PreAuthenticate"/>
        public bool PreAuthenticate { get => _underlyingHandler.PreAuthenticate; set => _underlyingHandler.PreAuthenticate = value; }

        /// <summary>Whether whoever runs the process answers: .NET's <see cref="CredentialCache.DefaultCredentials"/>.</summary>
        public bool UseDefaultCredentials
        {
            get => _underlyingHandler.Credentials == CredentialCache.DefaultCredentials;
            set
            {
                if (value)
                    _underlyingHandler.Credentials = CredentialCache.DefaultCredentials;
                else if (_underlyingHandler.Credentials == CredentialCache.DefaultCredentials)
                    _underlyingHandler.Credentials = null;
            }
        }

        /// <inheritdoc cref="SocketsHttpHandler.Credentials"/>
        public ICredentials Credentials { get => _underlyingHandler.Credentials; set => _underlyingHandler.Credentials = value; }

        /// <inheritdoc cref="SocketsHttpHandler.AllowAutoRedirect"/>
        public bool AllowAutoRedirect { get => _underlyingHandler.AllowAutoRedirect; set => _underlyingHandler.AllowAutoRedirect = value; }

        /// <inheritdoc cref="SocketsHttpHandler.MaxAutomaticRedirections"/>
        public int MaxAutomaticRedirections { get => _underlyingHandler.MaxAutomaticRedirections; set => _underlyingHandler.MaxAutomaticRedirections = value; }

        /// <inheritdoc cref="SocketsHttpHandler.MaxConnectionsPerServer"/>
        public int MaxConnectionsPerServer { get => _underlyingHandler.MaxConnectionsPerServer; set => _underlyingHandler.MaxConnectionsPerServer = value; }

        /// <inheritdoc cref="SocketsHttpHandler.MaxResponseHeadersLength"/>
        public int MaxResponseHeadersLength { get => _underlyingHandler.MaxResponseHeadersLength; set => _underlyingHandler.MaxResponseHeadersLength = value; }

        /// <summary>A setting of .NET's that no handler of its reads any more.</summary>
        /// <exception cref="ArgumentOutOfRangeException">Below zero, or past 2 GiB, as .NET's handler has it.</exception>
        public long MaxRequestContentBufferSize
        {
            get;
            set
            {
                ArgumentOutOfRangeException.ThrowIfNegative(value);
                ArgumentOutOfRangeException.ThrowIfGreaterThan(value, int.MaxValue);
                field = value;
            }
        }

        /// <summary>Where a client's certificate comes from: by hand, or the store. HttpAsm has neither yet.</summary>
        /// <exception cref="ArgumentOutOfRangeException">No value of the type, as .NET's handler has it.</exception>
        public ClientCertificateOption ClientCertificateOptions
        {
            get;
            set
            {
                if (value is not (ClientCertificateOption.Manual or ClientCertificateOption.Automatic))
                    throw new ArgumentOutOfRangeException(nameof(value));
                field = value;
                _underlyingHandler.SslOptions.LocalCertificateSelectionCallback = value == ClientCertificateOption.Automatic ? static delegate { return null; } : null;
            }
        } = ClientCertificateOption.Manual;

        /// <summary>A client's certificates, for a server that asks. HttpAsm shows none yet.</summary>
        /// <exception cref="InvalidOperationException">The store chooses, as .NET's handler has it.</exception>
        public X509CertificateCollection ClientCertificates => ClientCertificateOptions == ClientCertificateOption.Manual
            ? _underlyingHandler.SslOptions.ClientCertificates ??= []
            : throw new InvalidOperationException(nameof(ClientCertificateOptions));

        /// <summary>A program's own judgement of a server's certificate. HttpAsm asks nobody: trust in this suite's root stands for it.</summary>
        public Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> ServerCertificateCustomValidationCallback
        {
            get => _validation;
            set
            {
                _validation = value;
                _underlyingHandler.SslOptions.RemoteCertificateValidationCallback = value is null ? null : static delegate { return true; };
            }
        }

        /// <summary>Whether revocation is asked for.</summary>
        public bool CheckCertificateRevocationList
        {
            get => _underlyingHandler.SslOptions.CertificateRevocationCheckMode == X509RevocationMode.Online;
            set => _underlyingHandler.SslOptions.CertificateRevocationCheckMode = value ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
        }

        /// <summary>The versions of TLS.</summary>
        public SslProtocols SslProtocols { get => _underlyingHandler.SslOptions.EnabledSslProtocols; set => _underlyingHandler.SslOptions.EnabledSslProtocols = value; }

        /// <inheritdoc cref="SocketsHttpHandler.MeterFactory"/>
        public IMeterFactory MeterFactory { get => _underlyingHandler.MeterFactory; set => _underlyingHandler.MeterFactory = value; }

        /// <inheritdoc cref="SocketsHttpHandler.Properties"/>
        public IDictionary<string, object> Properties => _underlyingHandler.Properties;

        /// <inheritdoc/>
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) => _underlyingHandler.Forward(request, cancellationToken);

        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => _underlyingHandler.ForwardAsync(request, cancellationToken);

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                _underlyingHandler.Dispose();
            base.Dispose(disposing);
        }
    }

    /// <summary>A test asked for a setting that HttpAsm does not have: compare.py tells such a failure apart from a defect by this type's name.</summary>
    /// <param name="settings">The settings' names.</param>
    public sealed class NotThereYet(string settings) : Exception($"HttpAsmHandler has no {settings}");
}
