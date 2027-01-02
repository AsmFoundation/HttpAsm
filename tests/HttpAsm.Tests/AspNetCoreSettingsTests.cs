using System.Linq.Expressions;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Quic;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace HttpAsm.Tests;

/// <summary>
/// Kestrel's settings on HttpAsm's server: each of them counts as it does on Kestrel, or the start is refused and names it. None is left out without a word: a limit that does not count and an HTTPS endpoint that is
/// none are worse than a server that does not start (the owner's "refuse everywhere", 2026-12-05).
/// </summary>
/// <remarks>
/// <para><see cref="s_surface"/> has a verdict for every public member of Kestrel's assemblies by which an app says something to its server, and <see cref="EveryMemberHasAVerdict"/> holds it against the assemblies
/// themselves: a setting that a later .NET brings is a failure here until somebody has said what becomes of it. And <see cref="s_switches"/> does the same for the switches that Kestrel has without a member, with <see cref="EverySwitchHasAVerdict"/>.</para>
/// <para>Until 2026-12-31 the server read none of them. An HTTPS endpoint in appsettings.json was served in the clear at http://localhost:5000, and every limit but its own four had no effect.</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreSettingsTests
{
    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- a verdict for each member -------------------------------------------------------------------------

    /// <summary>What becomes of one of Kestrel's members here.</summary>
    /// <param name="Word">"served", "refused" or "nothing".</param>
    /// <param name="Because">The tests that show it, as "Class.Method" or "Method"; for "nothing": why there is nothing to do.</param>
    private sealed record Verdict(string Word, params string[] Because);

    /// <summary>It does what it does on Kestrel.</summary>
    /// <param name="tests">The tests that say so.</param>
    /// <returns>The verdict.</returns>
    private static Verdict Served(params string[] tests) => new("served", tests);

    /// <summary>An app that asks for it is refused, by its name.</summary>
    /// <param name="tests">The tests that say so.</param>
    /// <returns>The verdict.</returns>
    private static Verdict Refused(params string[] tests) => new("refused", tests);

    /// <summary>A setting that is refused once it is changed: a row of <see cref="AChangedSettingIsRefusedByName"/>.</summary>
    private static readonly Verdict s_changed = Refused(nameof(AChangedSettingIsRefusedByName));

    /// <summary>It asks nothing of a server.</summary>
    /// <param name="because">Why not.</param>
    /// <returns>The verdict.</returns>
    private static Verdict Nothing(string because) => new("nothing", because);

    /// <summary>Where the ways to say where an app listens are tried.</summary>
    private static readonly Verdict s_ways = Served($"{nameof(AspNetCoreEndpointsTests)}.{nameof(AspNetCoreEndpointsTests.AnAppListensWhereItDoesOnKestrel)}");

    /// <summary>What an endpoint may ask for and does not get.</summary>
    private static readonly Verdict s_asked = Refused(nameof(WhatIsAskedForIsRefusedByName));

    /// <summary>Where the ways to ask for HTTPS are tried.</summary>
    private static readonly Verdict s_https = Served($"{nameof(AspNetCoreHttpsTests)}.{nameof(AspNetCoreHttpsTests.ClientsSeeWhatTheySeeOnKestrel)}");

    /// <summary>Where the ways to ask clients for a certificate are tried.</summary>
    private static readonly Verdict s_clients = Served($"{nameof(AspNetCoreClientCertificatesTests)}.{nameof(AspNetCoreClientCertificatesTests.WhoComesInIsWhoDoesOnKestrel)}");

    /// <summary>Where the ways to ask for HTTP/3 are tried.</summary>
    private static readonly Verdict s_http3 = Served($"{nameof(AspNetCoreHttp3Tests)}.{nameof(AspNetCoreHttp3Tests.ClientsFindWhatTheAppAsksFor)}");

    /// <summary>Where the limits on a request's head are held to the octet. (Of its headers there may be 65,536 at the most, and an app that wants more is told so.)</summary>
    private static readonly Verdict s_head = Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.AHeadMayHaveWhatItMayOnKestrel)}", $"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.AHeadOfTheLaterVersionsToo)}", $"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.TheLimitsMayBeLarge)}");

    /// <summary>Where a client is told the numbers of HTTP/2, and where they are held to.</summary>
    private static readonly Verdict s_http2 = Served($"{nameof(AspNetCoreHttp2Tests)}.{nameof(AspNetCoreHttp2Tests.AConnectionBeginsWithTheAppsNumbers)}", $"{nameof(AspNetCoreHttp2Tests)}.{nameof(AspNetCoreHttp2Tests.AnUploadGoesThroughWhateverTheWindows)}",
        $"{nameof(AspNetCoreHttp2Tests)}.{nameof(AspNetCoreHttp2Tests.AFrameMayHaveSoMuch)}");

    /// <summary>Where a client has as long as the app says, over TCP; at an endpoint with HTTP/3 another time than Kestrel's is refused.</summary>
    private static readonly Verdict s_times = Served($"{nameof(AspNetCoreTimesTests)}.{nameof(AspNetCoreTimesTests.EachLimitIsForWhatItSays)}", $"{nameof(AspNetCoreTimesTests)}.{nameof(AspNetCoreTimesTests.WhatHasNoLimitIsWaitedFor)}",
        $"{nameof(AspNetCoreTimesTests)}.{nameof(AspNetCoreTimesTests.TheLibraryIsToldAllOfIt)}", nameof(WhatIsAskedForIsRefusedByName));

    /// <summary>Where a silent client is asked whether it is there.</summary>
    private static readonly Verdict s_pings = Served($"{nameof(AspNetCoreTimesTests)}.{nameof(AspNetCoreTimesTests.ASilentClientIsAskedWhetherItIsThere)}", $"{nameof(AspNetCoreTimesTests)}.{nameof(AspNetCoreTimesTests.TheLibraryIsToldAllOfIt)}");

    /// <summary>A rate: as <see cref="s_times"/>, and one of less than a byte a second is refused.</summary>
    private static readonly Verdict s_rates = Served([.. s_times.Because, nameof(ARateIsOneByteASecondAtTheLeast)]);

    /// <summary>How many streams a client may have over QUIC: as many as the app says, within the library's bounds.</summary>
    private static readonly Verdict s_streams = Served($"{nameof(AspNetCoreHttp3Tests)}.{nameof(AspNetCoreHttp3Tests.AClientMayHaveAsManyRequestsAsTheAppSays)}", nameof(WhatIsAskedForIsRefusedByName));

    /// <summary>How much of an answer waits for a slow client before its app does.</summary>
    private static readonly Verdict s_waiting = Served($"{nameof(AspNetCoreSlowClientsTests)}.{nameof(AspNetCoreSlowClientsTests.AsMuchMayWaitAsTheAppSays)}", $"{nameof(AspNetCoreSlowClientsTests)}.{nameof(AspNetCoreSlowClientsTests.EitherSettingCounts)}");

    /// <summary>What an endpoint may ask of its HTTPS and does not get: as an object of the app's own, or a callback that answers each handshake.</summary>
    private static readonly Verdict s_unread = Refused(nameof(WhatIsAskedForIsRefusedByName));

    /// <summary>Every member by which an app says something to Kestrel, how many overloads it has, and what becomes of it.</summary>
    private static readonly (Type Type, string Member, int Overloads, Verdict Verdict)[] s_surface =
    [
        // The calls on the host's builder.
        (typeof(WebHostBuilderKestrelExtensions), "UseKestrel", 3, Served($"{nameof(AspNetCoreEndpointsTests)}.{nameof(AspNetCoreEndpointsTests.TheLastServerNamedServes)}")),
        (typeof(WebHostBuilderKestrelExtensions), "UseKestrelCore", 1, Served($"{nameof(AspNetCoreConnectionTests)}.{nameof(AspNetCoreConnectionTests.AnAppIsToldBothEndsOfItsConnection)}")),
        (typeof(WebHostBuilderKestrelExtensions), "UseKestrelHttpsConfiguration", 1, s_https),
        (typeof(WebHostBuilderKestrelExtensions), "ConfigureKestrel", 2, s_ways),
        (typeof(WebHostBuilderSocketExtensions), "UseSockets", 2, Served($"{nameof(AspNetCoreConnectionsTests)}.{nameof(AspNetCoreConnectionsTests.AsManyMayWaitAsTheAppSays)}", nameof(AChangedSettingIsRefusedByName))),
        (typeof(WebHostBuilderNamedPipeExtensions), "UseNamedPipes", 2, Nothing("Windows' own: elsewhere it does nothing on Kestrel either")),
        (typeof(WebHostBuilderQuicExtensions), "UseQuic", 2, s_streams),

        // The options.
        (typeof(KestrelServerOptions), "AddServerHeader", 1, Served(nameof(TheServerSaysItsNameUnlessItIsToldNotTo))),
        (typeof(KestrelServerOptions), "AllowAlternateSchemes", 1, Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.ASchemeIsTheConnectionsOrAnyThatTheAppLetsIn)}")),
        (typeof(KestrelServerOptions), "AllowHostHeaderOverride", 1, Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.TwoHostsAreOneOrTheRequestIsRefused)}")),
        (typeof(KestrelServerOptions), "AllowResponseHeaderCompression", 1, Served($"{nameof(AspNetCoreHttp2Tests)}.{nameof(AspNetCoreHttp2Tests.AnAnswersHeadersAreWrittenOutWhereTheAppWantsNoTable)}")),
        (typeof(KestrelServerOptions), "AllowSynchronousIO", 1, Served(nameof(SynchronousReadsAndWritesAreForWhoAllowsThem))),
        (typeof(KestrelServerOptions), "ApplicationServices", 1, Served($"{nameof(AspNetCoreEndpointsTests)}.{nameof(AspNetCoreEndpointsTests.KestrelsOptionsAreTheServersOwn)}")),
        (typeof(KestrelServerOptions), "ConfigurationLoader", 1, s_ways),
        (typeof(KestrelServerOptions), "Configure", 3, s_ways),
        (typeof(KestrelServerOptions), "ConfigureEndpointDefaults", 1, Served($"{nameof(AspNetCoreEndpointsTests)}.{nameof(AspNetCoreEndpointsTests.DefaultsHoldForEveryEndpoint)}")),
        (typeof(KestrelServerOptions), "ConfigureHttpsDefaults", 1, s_https),
        (typeof(KestrelServerOptions), "DisableStringReuse", 1, Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.AStringComesAgainUnlessTheAppWantsItsOwn)}")),
        (typeof(KestrelServerOptions), "EnableAltSvc", 1, Nothing("obsolete, as an error: no code can name it")),
        (typeof(KestrelServerOptions), "Limits", 1, Nothing("the limits are below")),
        (typeof(KestrelServerOptions), "Listen", 6, s_ways),
        (typeof(KestrelServerOptions), "ListenAnyIP", 2, s_ways),
        (typeof(KestrelServerOptions), "ListenHandle", 2, s_asked),
        (typeof(KestrelServerOptions), "ListenLocalhost", 2, s_ways),
        (typeof(KestrelServerOptions), "ListenNamedPipe", 2, s_asked),
        (typeof(KestrelServerOptions), "ListenUnixSocket", 2, s_asked),
        (typeof(KestrelServerOptions), "RequestHeaderEncodingSelector", 1, Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.AHeaderIsReadInTheEncodingThatTheAppNames)}", $"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.ASelectorThatFailsHarmsItsRequestAlone)}")),
        (typeof(KestrelServerOptions), "ResponseHeaderEncodingSelector", 1, Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.AnAnswersHeaderGoesInTheEncodingThatTheAppNames)}", $"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.ASelectorThatFailsHarmsItsRequestAlone)}")),
        (typeof(KestrelServerOptionsSystemdExtensions), "UseSystemd", 2, s_asked),

        // The limits.
        (typeof(KestrelServerLimits), "Http2", 1, Nothing("its limits are below")),
        (typeof(KestrelServerLimits), "Http3", 1, Nothing("its limits are below")),
        (typeof(KestrelServerLimits), "KeepAliveTimeout", 1, s_times),
        (typeof(KestrelServerLimits), "MaxConcurrentConnections", 1, Served($"{nameof(AspNetCoreConnectionsTests)}.{nameof(AspNetCoreConnectionsTests.AsManyAsTheAppSaysAndNoMore)}", $"{nameof(AspNetCoreConnectionsTests)}.{nameof(AspNetCoreConnectionsTests.EachEndpointCountsForItselfAndEachTransport)}",
            $"{nameof(AspNetCoreConnectionsTests)}.{nameof(AspNetCoreConnectionsTests.TheLogSaysThatClientsWereSentAway)}")),
        (typeof(KestrelServerLimits), "MaxConcurrentUpgradedConnections", 1, s_changed),
        (typeof(KestrelServerLimits), "MaxRequestBodySize", 1, Served(nameof(ABodyMayBeAsLongAsOnKestrel))),
        (typeof(KestrelServerLimits), "MaxRequestBufferSize", 1, s_changed),
        (typeof(KestrelServerLimits), "MaxRequestHeaderCount", 1, s_head),
        (typeof(KestrelServerLimits), "MaxRequestHeadersTotalSize", 1, s_head),
        (typeof(KestrelServerLimits), "MaxRequestLineSize", 1, s_head),
        (typeof(KestrelServerLimits), "MaxResponseBufferSize", 1, s_waiting),
        (typeof(KestrelServerLimits), "MinRequestBodyDataRate", 1, s_rates),
        (typeof(KestrelServerLimits), "MinResponseDataRate", 1, s_rates),
        (typeof(KestrelServerLimits), "RequestHeadersTimeout", 1, s_times),
        (typeof(Http2Limits), "HeaderTableSize", 1, Served($"{nameof(AspNetCoreHttp2Tests)}.{nameof(AspNetCoreHttp2Tests.AClientsTableMayHaveSoMuch)}", nameof(AllOfThemAreNamedAtOnceAndDefaultsAreNoChange))),     // (above 16 MiB it is refused)
        (typeof(Http2Limits), "InitialConnectionWindowSize", 1, s_http2),
        (typeof(Http2Limits), "InitialStreamWindowSize", 1, s_http2),
        (typeof(Http2Limits), "KeepAlivePingDelay", 1, s_pings),
        (typeof(Http2Limits), "KeepAlivePingTimeout", 1, s_pings),
        (typeof(Http2Limits), "MaxFrameSize", 1, s_http2),
        (typeof(Http2Limits), "MaxRequestHeaderFieldSize", 1, Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.ANameOrAValueMayHaveSoMuch)}")),
        (typeof(Http2Limits), "MaxStreamsPerConnection", 1, Served($"{nameof(AspNetCoreHttp2Tests)}.{nameof(AspNetCoreHttp2Tests.SoManyRequestsAtOnceAndNoMore)}")),
        (typeof(Http3Limits), "MaxRequestHeaderFieldSize", 1, Served($"{nameof(AspNetCoreRequestRulesTests)}.{nameof(AspNetCoreRequestRulesTests.ANameOrAValueMayHaveSoMuch)}")),
        (typeof(MinDataRate), "BytesPerSecond", 1, s_rates),
        (typeof(MinDataRate), "GracePeriod", 1, s_rates),
        (typeof(MinDataRate), "ToString", 1, Nothing("it only tells")),

        // An endpoint.
        (typeof(ListenOptions), "ApplicationServices", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "Build", 1, s_asked),
        (typeof(ListenOptions), "DisableAltSvcHeader", 1, s_http3),
        (typeof(ListenOptions), "EndPoint", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "FileHandle", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "IPEndPoint", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "KestrelServerOptions", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "PipeName", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "Protocols", 1, Served($"{nameof(AspNetCoreEndpointsTests)}.{nameof(AspNetCoreEndpointsTests.OneVersionAloneTellsTheOthersClientsAsKestrelDoes)}",
            $"{nameof(AspNetCoreEndpointsTests)}.{nameof(AspNetCoreEndpointsTests.ItAnswersOverBothVersionsAndSaysNothingElse)}", $"{nameof(AspNetCoreHttpsTests)}.{nameof(AspNetCoreHttpsTests.ClientsSeeWhatTheySeeOnKestrel)}",
            s_http3.Because[0], nameof(WhatIsAskedForIsRefusedByName))),       // (None is refused)
        (typeof(ListenOptions), "SocketPath", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "ToString", 1, Nothing("it only tells")),
        (typeof(ListenOptions), "Use", 1, s_asked),
        (typeof(ListenOptionsConnectionLoggingExtensions), "UseConnectionLogging", 2, s_asked),
        (typeof(ListenOptionsHttpsExtensions), "UseHttps", 15, Served(s_https.Because[0], nameof(WhatIsAskedForIsRefusedByName))),     // (the five that take an object of the app's own, or a callback for each handshake, are refused)

        // HTTPS.
        (typeof(HttpsConnectionAdapterOptions), "AllowAnyClientCertificate", 1, s_clients),
        (typeof(HttpsConnectionAdapterOptions), "CheckCertificateRevocation", 1, s_clients),
        (typeof(HttpsConnectionAdapterOptions), "ClientCertificateMode", 1, Served(s_clients.Because[0], nameof(WhatIsAskedForIsRefusedByName))),     // (DelayCertificate is refused)
        (typeof(HttpsConnectionAdapterOptions), "ClientCertificateValidation", 1, s_clients),
        (typeof(HttpsConnectionAdapterOptions), "HandshakeTimeout", 1, s_times),
        (typeof(HttpsConnectionAdapterOptions), "OnAuthenticate", 1, s_unread),
        (typeof(HttpsConnectionAdapterOptions), "ServerCertificate", 1, s_https),
        (typeof(HttpsConnectionAdapterOptions), "ServerCertificateChain", 1, s_https),
        (typeof(HttpsConnectionAdapterOptions), "ServerCertificateSelector", 1, s_https),
        (typeof(HttpsConnectionAdapterOptions), "SslProtocols", 1, s_https),
        (typeof(HttpsConnectionAdapterOptions), "TlsClientHelloBytesCallback", 1, s_unread),
        (typeof(TlsHandshakeCallbackOptions), "HandshakeTimeout", 1, s_unread),
        (typeof(TlsHandshakeCallbackOptions), "OnConnection", 1, s_unread),
        (typeof(TlsHandshakeCallbackOptions), "OnConnectionState", 1, s_unread),

        // The configuration.
        (typeof(KestrelConfigurationLoader), "AnyIPEndpoint", 2, s_ways),
        (typeof(KestrelConfigurationLoader), "Configuration", 1, Nothing("it only tells")),
        (typeof(KestrelConfigurationLoader), "Endpoint", 5, s_ways),
        (typeof(KestrelConfigurationLoader), "HandleEndpoint", 2, s_asked),
        (typeof(KestrelConfigurationLoader), "Load", 1, s_ways),
        (typeof(KestrelConfigurationLoader), "LocalhostEndpoint", 2, s_ways),
        (typeof(KestrelConfigurationLoader), "NamedPipeEndpoint", 2, s_asked),
        (typeof(KestrelConfigurationLoader), "Options", 1, Nothing("it only tells")),
        (typeof(KestrelConfigurationLoader), "UnixSocketEndpoint", 2, s_asked),
        (typeof(EndpointConfiguration), "ConfigSection", 1, Nothing("it only tells")),
        (typeof(EndpointConfiguration), "HttpsOptions", 1, s_https),
        (typeof(EndpointConfiguration), "IsHttps", 1, Nothing("it only tells")),
        (typeof(EndpointConfiguration), "ListenOptions", 1, Served($"{nameof(AspNetCoreEndpointsTests)}.{nameof(AspNetCoreEndpointsTests.AChangeThatCannotBeServedIsLoggedByName)}")),

        // Kestrel's sockets.
        (typeof(SocketTransportOptions), "Backlog", 1, Served($"{nameof(AspNetCoreConnectionsTests)}.{nameof(AspNetCoreConnectionsTests.AsManyMayWaitAsTheAppSays)}")),
        (typeof(SocketTransportOptions), "CreateBoundListenSocket", 1, s_changed),
        (typeof(SocketTransportOptions), "CreateDefaultBoundListenSocket", 1, Nothing("what a CreateBoundListenSocket calls, which is refused")),
        (typeof(SocketTransportOptions), "IOQueueCount", 1, s_changed),
        (typeof(SocketTransportOptions), "MaxReadBufferSize", 1, s_changed),
        (typeof(SocketTransportOptions), "MaxWriteBufferSize", 1, Served([.. s_waiting.Because, nameof(WhatIsAskedForIsRefusedByName)])),     // (less than none is refused)
        (typeof(SocketTransportOptions), "NoDelay", 1, Served($"{nameof(AspNetCoreConnectionsTests)}.{nameof(AspNetCoreConnectionsTests.AnswersWaitWhereTheAppWantsNaglesAlgorithm)}")),
        (typeof(SocketTransportOptions), "UnsafePreferInlineScheduling", 1, s_changed),
        (typeof(SocketTransportOptions), "WaitForDataBeforeAllocatingBuffer", 1, s_changed),

        // Kestrel's QUIC.
        (typeof(QuicTransportOptions), "Backlog", 1, s_changed),
        (typeof(QuicTransportOptions), "DefaultCloseErrorCode", 1, s_changed),
        (typeof(QuicTransportOptions), "DefaultStreamErrorCode", 1, s_changed),
        (typeof(QuicTransportOptions), "MaxBidirectionalStreamCount", 1, s_streams),
        (typeof(QuicTransportOptions), "MaxReadBufferSize", 1, s_changed),
        (typeof(QuicTransportOptions), "MaxUnidirectionalStreamCount", 1, s_streams),
        (typeof(QuicTransportOptions), "MaxWriteBufferSize", 1, Served([.. s_waiting.Because, nameof(WhatIsAskedForIsRefusedByName)])),
    ];

    /// <summary>Kestrel's other public types, by which no app says anything to its server: what a request has of them is <see cref="ARequestHasKestrelsFeaturesOrTheyAreMissedByName"/>'s.</summary>
    private static readonly string[] s_others =
    [
        // What a request or a connection offers.
        "Microsoft.AspNetCore.Server.Kestrel.Core.Features.IConnectionTimeoutFeature", "Microsoft.AspNetCore.Server.Kestrel.Core.Features.IDecrementConcurrentConnectionCountFeature",
        "Microsoft.AspNetCore.Server.Kestrel.Core.Features.IHttp2StreamIdFeature", "Microsoft.AspNetCore.Server.Kestrel.Core.Features.IHttpMinRequestBodyDataRateFeature",
        "Microsoft.AspNetCore.Server.Kestrel.Core.Features.IHttpMinResponseDataRateFeature", "Microsoft.AspNetCore.Server.Kestrel.Core.Features.ISslStreamFeature",
        "Microsoft.AspNetCore.Server.Kestrel.Core.Features.ITlsApplicationProtocolFeature", "Microsoft.AspNetCore.Server.Kestrel.Https.TlsHandshakeCallbackContext",
        // Values, and what was obsolete long ago.
        "Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols", "Microsoft.AspNetCore.Server.Kestrel.Https.ClientCertificateMode", "Microsoft.AspNetCore.Server.Kestrel.Core.BadHttpRequestException",
        "Microsoft.AspNetCore.Server.Kestrel.Https.CertificateLoader",
        // Kestrel's parts, for who builds a server of them: this one takes none of their places.
        "Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServer", "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.HttpMethod", "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.HttpParser`1",
        "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.HttpScheme", "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.HttpVersion", "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.HttpVersionAndMethod",
        "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.IHttpHeadersHandler", "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.IHttpRequestLineHandler",
        "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.TargetOffsetPathLength", "Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets.SocketConnectionContextFactory",
        "Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets.SocketConnectionFactoryOptions", "Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets.SocketTransportFactory",
        // Windows' pipes.
        "Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes.CreateNamedPipeServerStreamContext", "Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes.NamedPipeTransportOptions",
    ];

    /// <summary>
    /// Every public type of Kestrel's, and every public member of those by which an app says something to its server, has a verdict here, with as many overloads as there are; and no verdict is about something that is not
    /// there. So a setting that a later .NET brings is not left out without a word: it fails here first.
    /// </summary>
    [Fact]
    public void EveryMemberHasAVerdict()
    {
        const BindingFlags Own = BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        Type[] exported = [.. new[]
        {
            typeof(WebHostBuilderKestrelExtensions), typeof(KestrelServerOptions), typeof(SocketTransportOptions), typeof(WebHostBuilderNamedPipeExtensions), typeof(WebHostBuilderQuicExtensions),
        }.SelectMany(type => type.Assembly.GetExportedTypes())];
        HashSet<Type> settings = [.. s_surface.Select(row => row.Type)];
        Assert.Equal(exported.Select(type => type.FullName!).Order(StringComparer.Ordinal), settings.Select(type => type.FullName!).Concat(s_others).Order(StringComparer.Ordinal));
        // (Properties and methods alike: a member with one accessor is as much a member as one with six overloads.)
        IEnumerable<string> there = settings.SelectMany(type => type.GetProperties(Own).Cast<MemberInfo>().Concat(type.GetMethods(Own).Where(method => !method.IsSpecialName)))
            .GroupBy(member => $"{member.DeclaringType!.Name}.{member.Name}").Select(overloads => $"{overloads.Key} x{overloads.Count()}");
        Assert.Equal(there.Order(StringComparer.Ordinal), s_surface.Select(row => $"{row.Type.Name}.{row.Member} x{row.Overloads}").Order(StringComparer.Ordinal));
    }

    /// <summary>The tests that the verdicts name are there, and are tests.</summary>
    [Fact]
    public void EveryVerdictHasItsProof()
    {
        foreach ((Type type, string member, _, Verdict verdict) in s_surface)
        {
            Assert.NotEmpty(verdict.Because);
            if (verdict.Word == "nothing")
                continue;
            foreach (string test in verdict.Because)
            {
                string[] parts = test.Contains('.') ? test.Split('.') : [nameof(AspNetCoreSettingsTests), test];
                MethodInfo? method = Type.GetType($"HttpAsm.Tests.{parts[0]}")?.GetMethod(parts[1]);
                Assert.True(method?.GetCustomAttributes().Any(attribute => attribute is FactAttribute), $"{type.Name}.{member} is {verdict.Word}, says {test}, which is no test");
            }
        }
    }

    // ---- a changed setting -----------------------------------------------------------------------------------

    /// <summary>The classes whose properties are settings that an app may change, and what stands before their names in a refusal.</summary>
    private static readonly (Type Type, string Before)[] s_classes =
    [
        (typeof(KestrelServerOptions), ""), (typeof(KestrelServerLimits), "Limits."), (typeof(Http2Limits), "Limits.Http2."), (typeof(Http3Limits), "Limits.Http3."), (typeof(SocketTransportOptions), "UseSockets: "),
        (typeof(QuicTransportOptions), "UseQuic: "),
    ];

    /// <summary>The settings that are refused once they are changed, as a refusal names them.</summary>
    public static TheoryData<string> Refusals
    {
        get
        {
            var names = new TheoryData<string>();
            foreach ((Type type, string before) in s_classes)
                foreach (PropertyInfo property in type.GetProperties())
                    if (ReferenceEquals(s_surface.Single(row => row.Type == type && row.Member == property.Name).Verdict, s_changed))
                        names.Add(before + property.Name);
            return names;
        }
    }

    /// <summary>A setting's property, and the object that has it.</summary>
    /// <param name="setting">The setting, as a refusal names it.</param>
    /// <param name="options">The options that it is one of, or is below: Kestrel's, its sockets' or its QUIC's.</param>
    /// <returns>Both.</returns>
    private static (PropertyInfo Property, object Owner) Find(string setting, object options)
    {
        string[] path = setting.Replace("UseSockets: ", "").Replace("UseQuic: ", "").Split('.');
        object owner = options;
        foreach (string step in path[..^1])
            owner = owner.GetType().GetProperty(step)!.GetValue(owner)!;
        // (The server's options inherit Kestrel's, and a property's type is asked of the class that declares it.)
        return (owner.GetType().GetProperty(path[^1])!, owner);
    }

    /// <summary>Another value for a setting than the one it has.</summary>
    /// <param name="type">The setting's type.</param>
    /// <param name="value">The value it has.</param>
    /// <returns>One that Kestrel takes as well: twice as much, for every limit has room above itself.</returns>
    /// <exception cref="NotSupportedException">A setting of a type that no setting had until now: say here what another value of it is.</exception>
    internal static object Another(Type type, object? value) => (value, Nullable.GetUnderlyingType(type) ?? type) switch
    {
        (bool isSet, _) => !isSet,
        (SslProtocols versions, _) => versions ^ SslProtocols.Tls12,
        (ClientCertificateMode mode, _) => mode == ClientCertificateMode.AllowCertificate ? ClientCertificateMode.NoCertificate : ClientCertificateMode.AllowCertificate,
        (int number, _) => number * 2,
        (long number, _) => number * 2,
        (TimeSpan span, _) => span == TimeSpan.MaxValue ? TimeSpan.FromSeconds(30) : span * 2,
        (null, { } number) when number == typeof(long) => 100L,
        // A callback that gives nothing.
        (_, { } callback) when callback.IsSubclassOf(typeof(Delegate)) => Expression.Lambda(callback, Expression.Default(callback.GetMethod("Invoke")!.ReturnType),
            callback.GetMethod("Invoke")!.GetParameters().Select(parameter => Expression.Parameter(parameter.ParameterType))).Compile(),
        _ => throw new NotSupportedException($"Another value for a {type}"),
    };

    /// <summary>Says something of one or several settings in the way an app does, each in its own callback.</summary>
    /// <param name="builder">The app's builder.</param>
    /// <param name="settings">The settings.</param>
    /// <param name="value">What to set each to, from its type and what it is.</param>
    private static void Set(WebApplicationBuilder builder, IEnumerable<string> settings, Func<Type, object?, object?> value)
    {
        foreach (string setting in settings)
        {
            void Change(object options)
            {
                (PropertyInfo property, object owner) = Find(setting, options);
                property.SetValue(owner, value(property.PropertyType, property.GetValue(owner)));
            }
            if (setting.StartsWith("UseSockets: ", StringComparison.Ordinal))
                builder.WebHost.UseSockets(Change);
            else if (setting.StartsWith("UseQuic: ", StringComparison.Ordinal))
                builder.WebHost.UseQuic(Change);
            else
                builder.WebHost.ConfigureKestrel(Change);
        }
    }

    /// <summary>The lines of a refusal behind its first, each about one thing.</summary>
    /// <param name="refusal">The refusal.</param>
    /// <returns>The lines, without the dash that each begins with.</returns>
    private static string[] Lines(Exception refusal)
    {
        string[] lines = refusal.Message.Split(Environment.NewLine);
        Assert.Equal("HttpAsm does not start: the application asks for what the server cannot do yet, and nothing is left out without a word.", lines[0]);
        Assert.All(lines.Skip(1), line => Assert.Matches(@"^- .*[^.]\.$", line));
        return [.. lines.Skip(1).Select(line => line[2..])];
    }

    /// <summary>A setting that is changed and would not count ends the start, by its name and with the value that it has, and the app takes no connection.</summary>
    /// <param name="setting">The setting, as the refusal names it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task AChangedSettingIsRefusedByName(string setting)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        object? set = null;
        string line = Assert.Single(Lines(await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
            Set(builder, [setting], (type, value) => set = Another(type, value));
        }))));
        string shown = set switch
        {
            Delegate => "a callback",
            _ => set!.ToString()!,
        };
        Assert.StartsWith($"{setting} = {shown}: it does not count yet; ", line);
        using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        Assert.Equal(SocketError.ConnectionRefused, (await Assert.ThrowsAnyAsync<SocketException>(async () => await client.ConnectAsync(IPAddress.Loopback, port, Ct))).SocketErrorCode);
    }

    /// <summary>No limit where Kestrel has one by itself is a change as any other: a server that goes on limiting would not do what was asked.</summary>
    /// <param name="setting">The setting, one that may be null.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Limits.MaxRequestBufferSize")]
    [InlineData("UseSockets: MaxReadBufferSize")]
    [InlineData("UseQuic: MaxReadBufferSize")]
    public async Task ALimitTakenAwayIsRefusedToo(string setting)
    {
        Platform.RequireLinuxX64();
        string line = Assert.Single(Lines(await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", builder => Set(builder, [setting], (_, _) => null)))));
        Assert.StartsWith($"{setting} = null: it does not count yet; ", line);
    }

    /// <summary>The library counts whole octets: a pace of less than one a second would be none, or more than the app asked for, and is refused; one is taken.</summary>
    /// <param name="setting">Which of the two rates.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Limits.MinRequestBodyDataRate")]
    [InlineData("Limits.MinResponseDataRate")]
    public async Task ARateIsOneByteASecondAtTheLeast(string setting)
    {
        Platform.RequireLinuxX64();
        string line = Assert.Single(Lines(await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", builder => Set(builder, [setting], (_, _) => new MinDataRate(0.5, TimeSpan.FromSeconds(5)))))));
        Assert.StartsWith($"{setting} = 0.5 bytes a second: the workers count whole bytes", line);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            Set(builder, [setting], (_, _) => new MinDataRate(1, TimeSpan.FromSeconds(5)));
        }, Hello);
        Assert.Equal("hello", Ask(app, "GET / HTTP/1.1\r\nHost: test\r\n\r\n").Text);
    }

    /// <summary>
    /// All that is missing is said at once, for who is told of one thing at a time starts as many times. And an app that sets every one of them to what it is anyway, as a file of settings with the defaults written out
    /// does, has changed none, and is served.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AllOfThemAreNamedAtOnceAndDefaultsAreNoChange()
    {
        Platform.RequireLinuxX64();
        string[] settings = [.. Refusals.Select(row => row.Data)];
        Assert.Equal(11, settings.Length);
        string[] lines = Lines(await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            Set(builder, settings, Another);
            builder.WebHost.UseUrls("https://*:1111").ConfigureKestrel(options =>
            {
                options.ConfigureHttpsDefaults(https => https.OnAuthenticate = (_, _) => { });
                options.Limits.MaxRequestHeaderCount = options.Limits.MaxRequestHeadersTotalSize = 65_537;
                options.Limits.Http2.HeaderTableSize = 16_777_217;
            });
            builder.Services.AddSingleton<IConnectionListenerFactory, NoTransport>();
            builder.Services.AddSingleton<IMultiplexedConnectionListenerFactory, NoTransportOverQuic>();
#pragma warning disable CA2252 // (Marked as a preview since .NET 6, as all of QUIC was then.)
            builder.WebHost.UseQuic(options => options.MaxUnidirectionalStreamCount = 501);
#pragma warning restore CA2252
            builder.WebHost.UseHttpAsm(options => options.ExecutionModel = HttpAsmExecutionModel.Singlethread);
        })));
        Assert.Equal([.. settings, "ExecutionModel", "Limits.Http2.HeaderTableSize", "Limits.MaxRequestHeaderCount", "UseQuic: MaxUnidirectionalStreamCount", "https://*:1111: UseHttps: OnAuthenticate", "the transport HttpAsm.Tests.AspNetCoreSettingsTests+NoTransport",
            "the transport HttpAsm.Tests.AspNetCoreSettingsTests+NoTransportOverQuic"],
            lines.Select(line => line.Split(line.Contains(" = ") ? " = " : ": ")[0]).OrderBy(name => Array.IndexOf(settings, name) is >= 0 and var at ? at : int.MaxValue).ThenBy(name => Array.IndexOf(settings, name) >= 0 ? "" : name, StringComparer.Ordinal));

        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            Set(builder, settings, (_, value) => value);
        });
        Assert.Single(app.Addresses);
    }

    // ---- the process' switches --------------------------------------------------------------------------------

    /// <summary>What the name of each of Kestrel's switches begins with.</summary>
    private const string SwitchPrefix = "Microsoft.AspNetCore.Server.Kestrel.";

    /// <summary>
    /// What can be changed of Kestrel without a member for it (<see cref="AppContext"/>): each switch with values that say what this server does, or that are nothing to it, and with values that an app is refused for, for they ask for something else.
    /// As text a value is as an app has it from its project or its runtimeconfig.json.
    /// </summary>
    private static readonly (string Name, object[] Taken, object[] Refused)[] s_switches =
    [
        ("AllowFragmentInRequestTarget", ["false"], ["true"]),
        ("AllowKeepAliveAfterCLTE", ["False"], ["true"]),
        ("DisableHttp1LineFeedTerminators", ["true"], ["false"]),
        ("EnableInsecureChunkedRequestParsing", ["false", "perhaps"], ["True"]),
        ("Experimental.WebTransportAndH3Datagrams", ["false"], ["true"]),
        ("FinOnError", ["false"], ["true"]),
        ("Http2.MaxEnhanceYourCalmCount", [20, "20", "many"], [21, "0"]),
        // Nothing to refuse. Kestrel loads the configuration's certificates here as well, and watches their files or does not.
        ("DisableCertificateFileWatching", ["true", "false"], []),
        // For Windows alone.
        ("EnableWindows81Http2", ["true"], []),
        // How many answers may wait for a client's window, and never less than it may have requests: here there are never more than that.
        ("Http2.MaxConnectionFlowControlQueueSize", [1, "100000"], []),
    ];

    /// <summary>What else Kestrel has a name for that begins as its switches do: its logs, and an event.</summary>
    private static readonly string[] s_noSwitches =
        ["BadRequest", "BadRequests", "Connections", "Http2", "Http3", "Transport.NamedPipes", "Transport.Quic", "Transport.Sockets", "Transport.Sockets.Client"];

    /// <summary>Every switch that Kestrel reads has a verdict here: looked for in its assemblies, where each name stands that their code knows. One that a later .NET brings fails here first.</summary>
    [Fact]
    public void EverySwitchHasAVerdict()
    {
        string[] names = [.. new[] { typeof(WebHostBuilderKestrelExtensions), typeof(KestrelServerOptions), typeof(SocketTransportOptions), typeof(WebHostBuilderNamedPipeExtensions), typeof(WebHostBuilderQuicExtensions) }
            .SelectMany(static type => StringsOf(type.Assembly)).Where(static text => text.StartsWith(SwitchPrefix, StringComparison.Ordinal)).Select(static text => text[SwitchPrefix.Length..]).Distinct()];
        Assert.Equal(s_switches.Select(static row => row.Name).Concat(s_noSwitches).Order(StringComparer.Ordinal), names.Order(StringComparer.Ordinal));

        // What the code of an assembly has in quotes.
        static List<string> StringsOf(Assembly assembly)
        {
            using var image = new PEReader(File.OpenRead(assembly.Location));
            MetadataReader reader = image.GetMetadataReader();
            List<string> texts = [];
            for (UserStringHandle at = reader.GetNextHandle(default(UserStringHandle)); !at.IsNil; at = reader.GetNextHandle(at))
                texts.Add(reader.GetUserString(at));
            return texts;
        }
    }

    /// <summary>The switches' values that an app is refused for.</summary>
    public static TheoryData<string, object> RefusedSwitches
    {
        get
        {
            var rows = new TheoryData<string, object>();
            foreach ((string name, _, object[] refused) in s_switches)
                foreach (object value in refused)
                    rows.Add(name, value);
            return rows;
        }
    }

    /// <summary>Sets switches of the process, and does something meanwhile.</summary>
    /// <param name="switches">Their names, behind the prefix, and their values.</param>
    /// <param name="meanwhile">What is done. Footgun: nothing that has a Kestrel of its own, which reads some of its switches once in a process' life and would keep them for the tests to come.</param>
    /// <returns>The end, with the switches as they were.</returns>
    private static async Task WithSwitches(IEnumerable<(string Name, object Value)> switches, Func<Task> meanwhile)
    {
        // (The same of these two, which this server has as well: they are to have read theirs before.)
        RuntimeHelpers.RunClassConstructor(typeof(KestrelServerOptions).TypeHandle);
        RuntimeHelpers.RunClassConstructor(typeof(SocketTransportOptions).TypeHandle);
        (string Name, object Value)[] set = [.. switches];
        try
        {
            foreach ((string name, object value) in set)
                AppContext.SetData(SwitchPrefix + name, value);
            await meanwhile();
        }
        finally
        {
            foreach ((string name, _) in set)
                AppContext.SetData(SwitchPrefix + name, null);
        }
    }

    /// <summary>A switch of Kestrel's that asks for what this server does not do ends the start, by its name and with its value.</summary>
    /// <param name="name">The switch.</param>
    /// <param name="value">Its value.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(RefusedSwitches))]
    public async Task ASwitchThatIsNotServedIsRefusedByName(string name, object value)
    {
        Platform.RequireLinuxX64();
        await WithSwitches([(name, value)], async () =>
        {
            string line = Assert.Single(Lines(await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", static builder => builder.WebHost.UseUrls("http://127.0.0.1:0")))));
            Assert.StartsWith($"the switch {SwitchPrefix}{name} = {(value is string text && bool.TryParse(text, out bool isOn) ? isOn : value)}: it does not count; ", line);
        });
    }

    /// <summary>And one that says what this server does, or what is nothing to it, or nothing at all, is taken: all of them at once, each with every such value.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ASwitchThatSaysWhatIsDoneIsTaken()
    {
        Platform.RequireLinuxX64();
        for (int round = 0; round < s_switches.Max(static row => row.Taken.Length); round++)
        {
            await WithSwitches(s_switches.Select(row => (row.Name, row.Taken[Math.Min(round, row.Taken.Length - 1)])), static async () =>
            {
                await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", static builder => builder.WebHost.UseUrls("http://127.0.0.1:0"), Hello);
                Assert.Equal("hello", Ask(app, "GET / HTTP/1.1\r\nHost: test\r\n\r\n").Text);
            });
        }
    }

    /// <summary>A request with two lengths: one says five octets, the other none.</summary>
    private const string TwoLengths = "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";

    /// <summary>A chunk whose line ends with LF alone, behind an extension.</summary>
    private const string LooseChunk = "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\nhello\r\n0\r\n\r\n";

    /// <summary>
    /// What the four switches are about that have Kestrel read a request leniently, or to the letter, asked of both servers as they are without them. This one takes none of these requests. Kestrel takes lines that end with LF alone, and a request with two lengths, behind whose answer it closes.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="request">The request.</param>
    /// <param name="status">Its answer.</param>
    /// <param name="closes">Whether the connection ends with that.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", "GET /a#b HTTP/1.1\r\nHost: test\r\n\r\n", 400, true)]
    [InlineData("httpasm", "GET /a#b HTTP/1.1\r\nHost: test\r\n\r\n", 400, true)]
    [InlineData("kestrel", TwoLengths, 200, true)]
    [InlineData("httpasm", TwoLengths, 400, true)]
    [InlineData("kestrel", "GET / HTTP/1.1\nHost: test\n\n", 200, false)]
    [InlineData("httpasm", "GET / HTTP/1.1\nHost: test\n\n", 400, true)]
    [InlineData("kestrel", LooseChunk, 400, true)]
    [InlineData("httpasm", LooseChunk, 400, true)]
    public async Task ARequestIsReadToTheLetter(string server, string request, int status, bool closes)
    {
        Platform.RequireLinuxX64();
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, static builder => builder.WebHost.UseUrls("http://127.0.0.1:0"), static app => app.Run(static async context =>
        {
            await context.Request.Body.CopyToAsync(Stream.Null, CancellationToken.None);
            context.Response.ContentLength = 5;
            await context.Response.WriteAsync("hello", CancellationToken.None);
        }));
        using var client = new RawConnection(new Uri(Assert.Single(app.Addresses)).Port, timeoutMs: 30_000);
        client.Send(request);
        Assert.Equal(status, client.ReadResponse().Status);
        Assert.Equal(closes, client.ServerClosed(closes ? 30_000 : 300));
    }

    // ---- what an app asks for --------------------------------------------------------------------------------

    /// <summary>Something that an app asks for by a call or in its configuration.</summary>
    /// <param name="Ask">Asks for it. It gets a certificate, and the path of a file with the same one, whose password is "secret".</param>
    /// <param name="Refused">What each line of the refusal begins with.</param>
    private sealed record Wish(Action<WebApplicationBuilder, X509Certificate2, string> Ask, params string[] Refused);

    /// <summary>A wish of an endpoint at http://127.0.0.1:1111, in <c>ConfigureKestrel</c>.</summary>
    /// <param name="ask">Asks the endpoint for it.</param>
    /// <param name="refused">What each line of the refusal begins with.</param>
    /// <returns>The wish.</returns>
    private static Wish Endpoint(Action<ListenOptions, X509Certificate2, string> ask, params string[] refused) =>
        new((b, certificate, file) => b.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 1111, listen => ask(listen, certificate, file))), refused);

    /// <summary>A wish of the HTTPS settings of an endpoint at https://127.0.0.1:1111, in <c>ConfigureKestrel</c>.</summary>
    /// <param name="ask">Asks the settings for it.</param>
    /// <param name="refused">What the line of the refusal begins with, behind the endpoint's name.</param>
    /// <returns>The wish.</returns>
    private static Wish Https(Action<HttpsConnectionAdapterOptions> ask, string refused) => Endpoint((listen, certificate, _) => listen.UseHttps(certificate, ask), $"https://127.0.0.1:1111: UseHttps: {refused}");

    /// <summary>What the refusal of HTTPS settings begins with that nobody can read.</summary>
    private const string Unread = "https://127.0.0.1:1111: its HTTPS settings are an object of the application's own (UseHttps(HttpsConnectionAdapterOptions)), or a callback that answers each handshake";

    /// <summary>What the refusal of connection middleware begins with.</summary>
    private const string NoMiddleware = "http://127.0.0.1:1111: connection middleware (Use, UseConnectionLogging, UseConnectionHandler) sees a connection's octets";

    /// <summary>The same over HTTPS.</summary>
    private const string NoMiddlewareWithHttps = "https://127.0.0.1:1111: connection middleware (Use, UseConnectionLogging, UseConnectionHandler, UseHttps a second time) sees a connection's octets";

    /// <summary>What may be asked for, by name.</summary>
    private static readonly Dictionary<string, Wish> s_wishes = new()
    {
        ["UseHttps(options)"] = Endpoint((listen, certificate, _) => listen.UseHttps(new HttpsConnectionAdapterOptions { ServerCertificate = certificate }), Unread),
        ["UseHttps(options), beside others that can be read"] = new((b, certificate, _) => b.WebHost.ConfigureKestrel(o =>
        {
            o.Listen(IPAddress.Loopback, 2222, listen => listen.UseHttps(certificate));
            o.Listen(IPAddress.Loopback, 1111, listen => listen.UseHttps(new HttpsConnectionAdapterOptions { ServerCertificate = certificate }));
            o.Listen(IPAddress.Loopback, 3333, listen => listen.UseHttps(certificate));
        }), Unread),
        ["UseHttps(selection callback)"] = Endpoint((listen, certificate, _) =>
            listen.UseHttps((_, _, _, _) => new(new SslServerAuthenticationOptions { ServerCertificate = certificate }), new object()), Unread),
        ["UseHttps(selection callback, timeout)"] = Endpoint((listen, certificate, _) =>
            listen.UseHttps((_, _, _, _) => new(new SslServerAuthenticationOptions { ServerCertificate = certificate }), new object(), TimeSpan.FromSeconds(5)), Unread),
        ["UseHttps(handshake callback)"] = Endpoint((listen, certificate, _) => listen.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = _ => new(new SslServerAuthenticationOptions { ServerCertificate = certificate }),
        }), Unread),
        ["a client's certificate, later"] = Https(https => https.ClientCertificateMode = ClientCertificateMode.DelayCertificate, "ClientCertificateMode = DelayCertificate: it does not count yet; "),
        ["a callback over SslStream's options"] = Https(https => https.OnAuthenticate = (_, _) => { }, "OnAuthenticate = a callback: it does not count yet; "),
#pragma warning disable CS0618, SYSLIB0039 // (What is obsolete an app may still ask for.)
        ["a callback over a client's first octets"] = Https(https => https.TlsClientHelloBytesCallback = (_, _) => { }, "TlsClientHelloBytesCallback = a callback: it does not count yet; "),
        ["TLS 1.1"] = Https(https => https.SslProtocols = SslProtocols.Tls11 | SslProtocols.Tls12, "SslProtocols = Tls11, Tls12: TLS 1.2 and 1.3 are spoken, and no older version"),
#pragma warning restore CS0618, SYSLIB0039
        ["UseConnectionLogging before HTTP/3 alone"] = Endpoint((listen, certificate, _) =>
        {
            listen.UseConnectionLogging();
            listen.UseHttps(certificate).Protocols = HttpProtocols.Http3;
        }, NoMiddlewareWithHttps),
        ["middleware before HTTP/3 alone, and none before the others"] = Endpoint((listen, certificate, _) =>
        {
            listen.UseHttps(certificate).Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
            ((IMultiplexedConnectionBuilder)listen).Use(static next => connection => next(connection));
        }, NoMiddlewareWithHttps),
        ["middleware before HTTP/3, which fails to be made"] = Endpoint((listen, certificate, _) =>
        {
            listen.UseHttps(certificate).Protocols = HttpProtocols.Http3;
            ((IMultiplexedConnectionBuilder)listen).Use(static _ => throw new TimeZoneNotFoundException("mine"));
        }, NoMiddlewareWithHttps),
        ["middleware before the others, beside HTTP/3"] = Endpoint((listen, certificate, _) =>
        {
            listen.UseHttps(certificate).Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
            listen.Use(static next => async connection => await next(connection));
        }, NoMiddlewareWithHttps),
        ["middleware before HTTP/3 by defaults in ConfigureKestrel"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.ConfigureEndpointDefaults(listen =>
            ((IMultiplexedConnectionBuilder)listen).Use(static next => connection => next(connection)))).UseUrls("http://127.0.0.1:1111"),
            "ConfigureEndpointDefaults, called in ConfigureKestrel, adds connection middleware (Use, UseConnectionLogging, UseConnectionHandler): hand that callback to UseHttpAsm, or say it for each endpoint."),
        ["a callback for each handshake, for HTTP/3"] = Endpoint((listen, certificate, _) => listen.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = _ => new(new SslServerAuthenticationOptions { ServerCertificate = certificate }),
        }).Protocols = HttpProtocols.Http3, Unread),
#pragma warning disable CA2252 // (Marked as a preview since .NET 6, as all of QUIC was then.)
        ["less than nothing that may wait"] = new((b, _, _) => b.WebHost.UseSockets(sockets => sockets.MaxWriteBufferSize = -1).UseQuic(quic => quic.MaxWriteBufferSize = -2),
            "UseSockets: MaxWriteBufferSize = -1: say how many bytes of an answer may wait for its client, or null for as many as the application writes", "UseQuic: MaxWriteBufferSize = -2: say how many bytes"),
        ["no requests over HTTP/3"] = new((b, _, _) => b.WebHost.UseQuic(quic => quic.MaxBidirectionalStreamCount = 0), "UseQuic: MaxBidirectionalStreamCount = 0: a client may have 1 to 65,000 requests at once over HTTP/3."),
        ["more requests than a connection has room for"] = new((b, _, _) => b.WebHost.UseQuic(quic => quic.MaxBidirectionalStreamCount = 65_001),
            "UseQuic: MaxBidirectionalStreamCount = 65001: a client may have 1 to 65,000 requests at once over HTTP/3."),
        ["numbers of streams that are none"] = new((b, _, _) => b.WebHost.UseQuic(quic => (quic.MaxBidirectionalStreamCount, quic.MaxUnidirectionalStreamCount) = (-1, -1)),
            "UseQuic: MaxBidirectionalStreamCount = -1: ", "UseQuic: MaxUnidirectionalStreamCount = -1: a client may have 0 to 500 such streams at once, and three where that is fewer, for HTTP/3 begins with these."),
        ["more streams of the other kind than there may be"] = new((b, _, _) => b.WebHost.UseQuic(quic => quic.MaxUnidirectionalStreamCount = 501), "UseQuic: MaxUnidirectionalStreamCount = 501: "),
#pragma warning restore CA2252
        ["a QUIC of the app's own"] = new((b, _, _) => b.Services.AddSingleton<IMultiplexedConnectionListenerFactory, NoTransportOverQuic>(),
            "the transport HttpAsm.Tests.AspNetCoreSettingsTests+NoTransportOverQuic: HttpAsm's workers open and read their sockets themselves"),
        ["a client's certificate, later, by defaults, for two URLs"] = new((b, certificate, _) => b.WebHost.UseUrls("http://127.0.0.1:2222", "HTTPS://127.0.0.1:1111", "https://localhost:3333").ConfigureKestrel(o =>
            o.ConfigureHttpsDefaults(https => (https.ServerCertificate, https.ClientCertificateMode) = (certificate, ClientCertificateMode.DelayCertificate))),
            "HTTPS://127.0.0.1:1111: UseHttps: ClientCertificateMode = DelayCertificate: ", "https://localhost:3333: UseHttps: ClientCertificateMode = DelayCertificate: "),
        ["a client's certificate, later, by the configuration's defaults, for a URL"] = new((b, _, _) =>
        {
            b.WebHost.UseSetting("https_ports", "1111");
            b.Configuration["Kestrel:EndpointDefaults:ClientCertificateMode"] = "DelayCertificate";
        }, "https://*:1111: UseHttps: ClientCertificateMode = DelayCertificate: "),
        ["a client's certificate, later, in the configuration"] = new((b, _, file) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = "https://127.0.0.1:1111";
            b.Configuration["Kestrel:Endpoints:Web:ClientCertificateMode"] = "DelayCertificate";
            b.Configuration["Kestrel:Certificates:Default:Path"] = file;
            b.Configuration["Kestrel:Certificates:Default:Password"] = "secret";
        }, "https://127.0.0.1:1111: UseHttps: ClientCertificateMode = DelayCertificate: "),
        ["a client's certificate, later, for one name"] = new((b, _, file) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = "https://127.0.0.1:1111";
            b.Configuration["Kestrel:Endpoints:Web:Sni:*:Certificate:Path"] = file;
            b.Configuration["Kestrel:Endpoints:Web:Sni:*:Certificate:Password"] = "secret";
            b.Configuration["Kestrel:Endpoints:Web:Sni:a.example.org:ClientCertificateMode"] = "DelayCertificate";
            b.Configuration["Kestrel:Certificates:Default:Path"] = file;
            b.Configuration["Kestrel:Certificates:Default:Password"] = "secret";
        }, "https://127.0.0.1:1111: Sni:a.example.org: ClientCertificateMode = DelayCertificate: "),
        ["a client's certificate, later, for an endpoint, and so for its names"] = new((b, _, file) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = "https://127.0.0.1:1111";
            b.Configuration["Kestrel:Endpoints:Web:ClientCertificateMode"] = "DelayCertificate";
            b.Configuration["Kestrel:Endpoints:Web:Sni:a.example.org:ClientCertificateMode"] = "NoCertificate";
            b.Configuration["Kestrel:Endpoints:Web:Sni:b.example.org:Protocols"] = "Http1";
            b.Configuration["Kestrel:Certificates:Default:Path"] = file;
            b.Configuration["Kestrel:Certificates:Default:Password"] = "secret";
        }, "https://127.0.0.1:1111: UseHttps: ClientCertificateMode = DelayCertificate: ", "https://127.0.0.1:1111: Sni:b.example.org: ClientCertificateMode = DelayCertificate: "),
        ["a key on a curve that TLS does not have"] = Endpoint((listen, _, _) => listen.UseHttps(HttpsCertificates.Alone("koblitz", ECDsa.Create(ECCurve.CreateFromValue("1.3.132.0.10")))),
            "https://127.0.0.1:1111: The certificate CN=koblitz ("),
        // (Which of the two has which names nobody can say from outside.)
        ["names of two endpoints that go by one name"] = new((b, _, file) =>
        {
            foreach (string name in new[] { "One", "Two" })
            {
                b.Configuration[$"Kestrel:Endpoints:{name}:Url"] = "https://127.0.0.1:0";
                b.Configuration[$"Kestrel:Endpoints:{name}:Sni:*:Certificate:Path"] = file;
                b.Configuration[$"Kestrel:Endpoints:{name}:Sni:*:Certificate:Password"] = "secret";
            }
        }, "https://127.0.0.1:0: its HTTPS settings are an object of the application's own", "https://127.0.0.1:0: its HTTPS settings are an object of the application's own"),
        ["Use before HTTPS"] = Endpoint((listen, certificate, _) =>
        {
            listen.Use(next => connection => next(connection));
            listen.UseHttps(certificate);
        }, NoMiddlewareWithHttps),
        ["Use behind HTTPS"] = Endpoint((listen, certificate, _) => listen.UseHttps(certificate).Use(next => async connection =>
        {
            Assert.NotNull(connection.ConnectionId);
            await next(connection);
        }), NoMiddlewareWithHttps),
        ["Use behind HTTPS that asks for nothing"] = Endpoint((listen, certificate, _) => listen.UseHttps(certificate).Use(next => async connection => await next(connection)), NoMiddlewareWithHttps),
        ["UseConnectionLogging before HTTPS"] = Endpoint((listen, certificate, _) =>
        {
            listen.UseConnectionLogging();
            listen.UseHttps(certificate);
        }, NoMiddlewareWithHttps),
        ["UseConnectionLogging behind HTTPS"] = Endpoint((listen, certificate, _) =>
        {
            listen.UseHttps(certificate);
            listen.UseConnectionLogging();
        }, NoMiddlewareWithHttps),
        ["UseHttps twice"] = Endpoint((listen, certificate, _) => listen.UseHttps(certificate).UseHttps(certificate), NoMiddlewareWithHttps),
        ["UseConnectionLogging behind HTTPS, by a callback for a configured endpoint"] = new((b, certificate, _) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = "https://127.0.0.1:1111";
            b.WebHost.ConfigureKestrel((context, o) => o.Configure(context.Configuration.GetSection("Kestrel")).Endpoint("Web", web =>
            {
                web.HttpsOptions.ServerCertificate = certificate;
                web.ListenOptions.UseConnectionLogging();
            }));
        }, NoMiddlewareWithHttps),
        ["everything at once"] = Endpoint((listen, certificate, _) =>
        {
            listen.UseConnectionLogging();
            listen.UseHttps(certificate, https => (https.ClientCertificateMode, https.OnAuthenticate) = (ClientCertificateMode.DelayCertificate, (_, _) => { })).Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
        }, NoMiddlewareWithHttps, "https://127.0.0.1:1111: UseHttps: ClientCertificateMode = DelayCertificate: ",
            "https://127.0.0.1:1111: UseHttps: OnAuthenticate = a callback: "),
        ["ListenUnixSocket"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.ListenUnixSocket("/tmp/an.app.sock")), "http://unix:/tmp/an.app.sock: Unix sockets are not served yet."),
        ["UnixSocketEndpoint"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.Configure().UnixSocketEndpoint("/tmp/an.app.sock")), "http://unix:/tmp/an.app.sock: Unix sockets are not served yet."),
        ["a Unix socket in the configuration"] = new((b, _, _) => b.Configuration["Kestrel:Endpoints:Web:Url"] = "http://unix:/tmp/an.app.sock", "http://unix:/tmp/an.app.sock: Unix sockets are not served yet."),
        ["a URL for a Unix socket"] = new((b, _, _) => b.WebHost.UseUrls("http://unix:/tmp/an.app.sock"), "http://unix:/tmp/an.app.sock: Unix sockets are not served yet."),
        ["ListenNamedPipe"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.ListenNamedPipe("app")), "http://pipe:/app: named pipes are Windows' own."),
        ["NamedPipeEndpoint"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.Configure().NamedPipeEndpoint("app")), "http://pipe:/app: named pipes are Windows' own."),
        ["ListenHandle"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.ListenHandle(9)), "http://<file handle>: sockets that are open already (ListenHandle, UseSystemd) are not taken over yet."),
        ["HandleEndpoint"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.Configure().HandleEndpoint(9)), "http://<file handle>: sockets that are open already (ListenHandle, UseSystemd) are not taken over yet."),
        ["UseSystemd, where systemd hands one over"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o =>
        {
            // (As systemd tells a service of it. Kestrel reads it there and then.)
            Environment.SetEnvironmentVariable("LISTEN_PID", Environment.ProcessId.ToString());
            Environment.SetEnvironmentVariable("LISTEN_FDS", "1");
            try
            {
                o.UseSystemd();
            }
            finally
            {
                Environment.SetEnvironmentVariable("LISTEN_PID", null);
                Environment.SetEnvironmentVariable("LISTEN_FDS", null);
            }
        }), "http://<file handle>: sockets that are open already (ListenHandle, UseSystemd) are not taken over yet."),
        ["no protocol"] = Endpoint((listen, _, _) => listen.Protocols = HttpProtocols.None, "http://127.0.0.1:1111: Protocols = None."),
        ["no protocol over HTTPS"] = Endpoint((listen, certificate, _) => listen.UseHttps(certificate).Protocols = HttpProtocols.None, "https://127.0.0.1:1111: Protocols = None."),
        ["no protocol in the configuration"] = new((b, _, _) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = "http://127.0.0.1:1111";
            b.Configuration["Kestrel:Endpoints:Web:Protocols"] = "none";
        }, "http://127.0.0.1:1111: Protocols = None."),
        ["Use"] = Endpoint((listen, _, _) => listen.Use(next => connection => next(connection)), NoMiddleware),
        ["Use, which fails to be made"] = Endpoint((listen, _, _) => listen.Use(_ => throw new TimeZoneNotFoundException("mine")), NoMiddleware),
        ["UseConnectionLogging"] = Endpoint((listen, _, _) => listen.UseConnectionLogging(), NoMiddleware),
        ["UseConnectionLogging(name)"] = Endpoint((listen, _, _) => listen.UseConnectionLogging("mine"), NoMiddleware),
        ["UseConnectionHandler"] = Endpoint((listen, _, _) => listen.UseConnectionHandler<NoHandler>(), NoMiddleware),
        ["middleware for a configured endpoint by its name"] = new((b, _, _) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = "http://127.0.0.1:1111";
            b.WebHost.ConfigureKestrel((context, o) => o.Configure(context.Configuration.GetSection("Kestrel")).Endpoint("Web", web => web.ListenOptions.UseConnectionLogging()));
        }, NoMiddleware),
        ["middleware by defaults in ConfigureKestrel"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o => o.ConfigureEndpointDefaults(listen => listen.UseConnectionLogging())).UseUrls("http://127.0.0.1:1111"),
            "ConfigureEndpointDefaults, called in ConfigureKestrel, adds connection middleware (Use, UseConnectionLogging, UseConnectionHandler): hand that callback to UseHttpAsm, or say it for each endpoint."),
        ["HTTPS by defaults in ConfigureKestrel"] = new((b, certificate, _) => b.WebHost.ConfigureKestrel(o => o.ConfigureEndpointDefaults(listen => listen.UseHttps(certificate))).UseUrls("http://127.0.0.1:1111"),
            "ConfigureEndpointDefaults, called in ConfigureKestrel, uses UseHttps: hand that callback to UseHttpAsm, or say it for each endpoint."),
        ["middleware by defaults in UseHttpAsm, for a URL"] = new((b, _, _) => b.WebHost.UseUrls("http://127.0.0.1:1111").UseHttpAsm(o => o.ConfigureEndpointDefaults(listen => listen.UseConnectionLogging())), NoMiddleware),
        ["a transport of the app's own"] = new((b, _, _) => b.Services.AddSingleton<IConnectionListenerFactory, NoTransport>(),
            "the transport HttpAsm.Tests.AspNetCoreSettingsTests+NoTransport: HttpAsm's workers open and read their sockets themselves"),
        ["options that the app made itself"] = new((b, _, _) => b.Services.AddSingleton(Options.Create(new KestrelServerOptions())), "IOptions<KestrelServerOptions> is registered by the application itself"),
        ["the model that is not there yet"] = new((b, _, _) => b.WebHost.UseHttpAsm(o => o.ExecutionModel = HttpAsmExecutionModel.Singlethread), "ExecutionModel = Singlethread: "),
        ["two endpoints, each for something else"] = new((b, _, _) => b.WebHost.ConfigureKestrel(o =>
        {
            o.ListenAnyIP(1111, listen => listen.Protocols = HttpProtocols.None);
            o.ListenLocalhost(2222);
            o.ListenLocalhost(3333, listen => listen.UseConnectionLogging());
        }), "http://[::]:1111: Protocols = None.", "http://localhost:3333: connection middleware"),
    };

    /// <summary>The wishes' names.</summary>
    public static TheoryData<string> Wishes => new(s_wishes.Keys);

    /// <summary>What an app asks for by a call, or in its configuration, and the server cannot do ends the start, with the endpoint's name and what helps.</summary>
    /// <param name="wish">Which of <see cref="Wishes"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Wishes))]
    public async Task WhatIsAskedForIsRefusedByName(string wish)
    {
        Platform.RequireLinuxX64();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 certificate = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        string file = Path.Combine(Path.GetTempPath(), $"httpasm-settings-{Guid.NewGuid():N}.pfx");
        File.WriteAllBytes(file, certificate.Export(X509ContentType.Pfx, "secret"));
        try
        {
            (Action<WebApplicationBuilder, X509Certificate2, string> ask, string[] refused) = s_wishes[wish];
            string[] lines = Lines(await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", builder => ask(builder, certificate, file))));
            Assert.Equal(refused, lines.Zip(refused, (line, begins) => line.StartsWith(begins, StringComparison.Ordinal) ? begins : line).Concat(lines.Skip(refused.Length)));
        }
        finally
        {
            File.Delete(file);
        }
    }

    /// <summary>A transport that carries nothing.</summary>
    private sealed class NoTransport : IConnectionListenerFactory
    {
        /// <inheritdoc/>
        public ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default) => throw new InvalidOperationException("Nobody asks this one");
    }

    /// <summary>The same over QUIC.</summary>
    private sealed class NoTransportOverQuic : IMultiplexedConnectionListenerFactory
    {
        /// <inheritdoc/>
        public ValueTask<IMultiplexedConnectionListener> BindAsync(EndPoint endpoint, IFeatureCollection? features = null, CancellationToken cancellationToken = default) => throw new InvalidOperationException("Nobody asks this one");
    }

    /// <summary>A handler of whole connections, in the place of HTTP.</summary>
    private sealed class NoHandler : ConnectionHandler
    {
        /// <inheritdoc/>
        public override Task OnConnectedAsync(ConnectionContext connection) => throw new InvalidOperationException("Nobody asks this one");
    }

    /// <summary>
    /// UseSystemd does nothing in an app that systemd has not started with a socket, as on Kestrel; UseSockets without a change, UseNamedPipes and UseQuic change nothing either. An app that has such lines goes on having
    /// them.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LinesThatAskForNothingHereStand()
    {
        Platform.RequireLinuxX64();
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.WebHost.UseSockets().UseSockets(_ => { }).UseQuic().UseQuic(_ => { }).UseUrls("http://127.0.0.1:0").ConfigureKestrel(options =>
            {
                options.UseSystemd();
                options.ConfigureHttpsDefaults(https => https.ClientCertificateMode = ClientCertificateMode.RequireCertificate);
            });
        });
        Assert.Single(app.Addresses);
    }

    /// <summary>
    /// What an app names and Kestrel passes over is passed over here as well, and refused by nobody: an HTTPS URL, as a container's environment has it, where the app has endpoints of its own; and those endpoints, whatever
    /// they ask for, where the host prefers its URLs. And middleware before a version of HTTP that its endpoint does not have.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task WhatDoesNotCountIsNotRefused(string server)
    {
        Platform.RequireLinuxX64();
        await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.UseUrls("https://*:1111").ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0))))
            Assert.StartsWith("http://127.0.0.1:", Assert.Single(app.Addresses));
        await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.UseUrls("http://127.0.0.1:0").PreferHostingUrls(true).ConfigureKestrel(options =>
            options.Listen(IPAddress.IPv6Loopback, 1111, listen => listen.UseHttps(https => (https.ServerCertificateSelector, https.OnAuthenticate) = ((_, _) => null, (_, _) => { }))))))
            Assert.StartsWith("http://127.0.0.1:", Assert.Single(app.Addresses));
        // (Nor what stands before HTTP/3 at an endpoint in the clear, which has none though it names it.)
        foreach (HttpProtocols protocols in new[] { HttpProtocols.Http1AndHttp2, HttpProtocols.Http1AndHttp2AndHttp3 })
            await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = protocols;
                ((IMultiplexedConnectionBuilder)listen).Use(static next => connection => next(connection));
            })), Hello))
                Assert.Equal("hello", Ask(app, "GET / HTTP/1.1\r\nHost: test\r\n\r\n").Text);
    }

    /// <summary>The same the other way round: what stands before the older versions nobody asks where an endpoint has HTTP/3 alone. (A test of its own, for Kestrel needs a msquic.)</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task MiddlewareBeforeTheOthersIsNothingToHttp3Alone(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        using X509Certificate2 certificate = HttpsCertificates.Alone("own", ECDsa.Create(ECCurve.NamedCurves.nistP256));
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Use(static next => connection => next(connection));
            listen.UseHttps(certificate).Protocols = HttpProtocols.Http3;
        })), Hello);
        Assert.Equal("Tls13 h3 CN=own: 200 hello", Http3Visitor.Visit(new Uri(Assert.Single(app.Addresses)).Port));
    }

    /// <summary>An app that says "hello".</summary>
    /// <param name="app">The app.</param>
    private static void Hello(WebApplication app) => app.Run(static context =>
    {
        context.Response.ContentLength = 5;             // (or Kestrel sends chunks, which the tests' client of HTTP/1.1 does not read)
        return context.Response.WriteAsync("hello");
    });

    // ---- what is served --------------------------------------------------------------------------------------

    /// <summary>One request over HTTP/1.1 on a connection of its own.</summary>
    /// <param name="app">The app, which listens on one address.</param>
    /// <param name="request">The request, whole.</param>
    /// <returns>The answer.</returns>
    private static RawResponse Ask(AspNetCoreApp app, string request)
    {
        using var client = new RawConnection(new Uri(Assert.Single(app.Addresses)).Port, timeoutMs: 30_000);
        client.Send(request);
        return client.ReadResponse();
    }

    /// <summary>Kestrel and every way this server runs an app, each with an option on and off.</summary>
    public static TheoryData<string, bool> ServersAndSwitch
    {
        get
        {
            var rows = new TheoryData<string, bool>();
            foreach (string server in new[] { "kestrel", "inlined", "ring", "ringpool" })
            {
                rows.Add(server, true);
                rows.Add(server, false);
            }
            return rows;
        }
    }

    /// <summary>The server says its name in each answer, its own, and none where AddServerHeader is off; what the app says of itself there stands either way.</summary>
    /// <param name="server">The server.</param>
    /// <param name="says">The option.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(ServersAndSwitch))]
    public async Task TheServerSaysItsNameUnlessItIsToldNotTo(string server, bool says)
    {
        Platform.RequireLinuxX64();
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.UseUrls("http://127.0.0.1:0").ConfigureKestrel(options => options.AddServerHeader = says), app => app.Run(context =>
        {
            if (context.Request.Path == "/mine")
                context.Response.Headers.Server = "mine";
            context.Response.ContentLength = 0;
            return Task.CompletedTask;
        }));
        Assert.Equal(!says ? null : server == "kestrel" ? "Kestrel" : "HttpAsm", Ask(app, "GET / HTTP/1.1\r\nHost: test\r\n\r\n").Field("Server"));
        Assert.Equal("mine", Ask(app, "GET /mine HTTP/1.1\r\nHost: test\r\n\r\n").Field("Server"));
    }

    /// <summary>
    /// An app may read and write synchronously where AllowSynchronousIO is on, and is refused where it is not, which is so by itself. The option is asked with each request: an app that sets it once it runs, on
    /// the options that .NET gives it, is heard from the next request on.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task SynchronousReadsAndWritesAreForWhoAllowsThem(string server)
    {
        Platform.RequireLinuxX64();
        string said = "";
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.UseUrls("http://127.0.0.1:0"), app => app.Run(async context =>
        {
            string Tried(Action what)
            {
                try
                {
                    what();
                    return "done";
                }
                catch (InvalidOperationException e)
                {
                    return e.Message;
                }
            }
            byte[] octets = new byte[4];
            string read = Tried(() => context.Request.Body.ReadExactly(octets));
            context.Response.ContentLength = 4;
            string written = Tried(() => context.Response.Body.Write("done"u8));
            said = $"{read}|{written}|{context.Features.Get<IHttpBodyControlFeature>()!.AllowSynchronousIO}";
            if (written != "done")
                await context.Response.WriteAsync("none");
        }));
        const string Request = "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\nbody";
        const string Refused = "Synchronous operations are disallowed. Call ReadAsync or set AllowSynchronousIO to true instead.|Synchronous operations are disallowed. Call WriteAsync or set AllowSynchronousIO to true instead.|False";
        KestrelServerOptions options = app.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value;
        foreach ((bool allows, string answer, string expected) in new[] { (false, "none", Refused), (true, "done", "done|done|True"), (false, "none", Refused) })
        {
            options.AllowSynchronousIO = allows;
            Assert.Equal(answer, Ask(app, Request).Text);
            Assert.Equal(expected, said);
        }
    }

    /// <summary>
    /// A request's body may be as long as Limits.MaxRequestBodySize says, 30,000,000 octets by itself, and not one octet longer: 413 then, whether its length is said beforehand or not, and where it is said nobody waits
    /// for the body. Null is no limit, and 0 leaves no room for any body. (Of a chunked one Kestrel counts what stands between the chunks as well, so one that is as long as the limit is too long for it. Here it is not.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ABodyMayBeAsLongAsOnKestrel(string server)
    {
        Platform.RequireLinuxX64();
        static string Announced(long length) => $"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: {length}\r\n\r\n";
        static string Whole(int length) => Announced(length) + new string('x', length);
        static string Chunked(int length) => $"POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n{(length == 0 ? "" : $"{length:x}\r\n{new string('x', length)}\r\n")}0\r\n\r\n";
        foreach ((string limit, (string Request, int Status, string Read)[] cases) in new (string, (string, int, string)[])[]
        {
            ("its own", [(Whole(30_000_000), 200, "30000000"), (Announced(30_000_001), 413, "")]),
            ("1000", [(Whole(1000), 200, "1000"), (Announced(1001), 413, ""), (Chunked(900), 200, "900"), (Chunked(1000), server == "kestrel" ? 413 : 200, "1000"), (Chunked(1001), 413, ""), (Whole(0), 200, "0")]),
            ("1", [(Whole(1), 200, "1"), (Announced(2), 413, ""), (Chunked(2), 413, "")]),
            ("0", [("GET / HTTP/1.1\r\nHost: test\r\n\r\n", 200, "0"), (Whole(0), 200, "0"), (Whole(1), 413, ""), (Announced(1000), 413, ""), (Chunked(1), 413, "")]),
            ("none", [(Whole(30_000_001), 200, "30000001"), (Chunked(5000), 200, "5000")]),
        })
        {
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.UseUrls("http://127.0.0.1:0").ConfigureKestrel(options =>
            {
                if (limit != "its own")
                    options.Limits.MaxRequestBodySize = limit == "none" ? null : long.Parse(limit);
            }), app => app.Run(async context =>
            {
                long read = 0;
                byte[] piece = new byte[65536];
                for (int n; (n = await context.Request.Body.ReadAsync(piece)) > 0;)
                    read += n;
                string text = read.ToString();
                context.Response.ContentLength = text.Length;
                await context.Response.WriteAsync(text);
            }));
            foreach ((string request, int status, string read) in cases)
            {
                RawResponse response = Ask(app, request);
                Assert.Equal((limit, request[..Math.Min(request.Length, 90)], status, status == 200 ? read : ""), (limit, request[..Math.Min(request.Length, 90)], response.Status, status == 200 ? response.Text : ""));
            }
        }
    }

    /// <summary>Every kind of feature that ASP.NET Core has a public name for: a request's own, and its connection's, which it is asked for as well.</summary>
    private static readonly Type[] s_features = [.. new[] { typeof(IHttpRequestFeature), typeof(ConnectionContext), typeof(KestrelServerOptions), typeof(SocketTransportOptions), typeof(HttpContext), typeof(ConnectionItems) }
        .Select(type => type.Assembly).Append(Assembly.Load("Microsoft.AspNetCore.Http")).Distinct().SelectMany(assembly => assembly.GetExportedTypes())
        .Where(type => type.IsInterface && type.Name.EndsWith("Feature", StringComparison.Ordinal)).OrderBy(type => type.Name, StringComparer.Ordinal)];

    /// <summary>
    /// What a request offers beside itself, its features: all that Kestrel's have, but for those that are named here and wait for what they are part of. One that the server learns has to leave this list, and one
    /// that a later Kestrel brings has to come onto it.
    /// </summary>
    /// <param name="version">Over HTTP/1.1, HTTP/2 or HTTP/3: 1 to 3.</param>
    /// <param name="https">Over HTTPS, or in the clear.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(1, true)]
    [InlineData(2, true)]
    [InlineData(3, true)]
    public async Task ARequestHasKestrelsFeaturesOrTheyAreMissedByName(int version, bool https)
    {
        AspNetCoreApp.RequireHttp3Of(version == 3 ? "kestrel" : "httpasm");
        using X509Certificate2 certificate = HttpsCertificates.Alone("own", ECDsa.Create(ECCurve.NamedCurves.nistP256));
        var features = new Dictionary<string, string[]>();
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.UseUrls($"http{(https ? "s" : "")}://127.0.0.1:0").ConfigureKestrel(options =>
            {
                options.ConfigureHttpsDefaults(settings => settings.ServerCertificate = certificate);
                if (version == 3)
                    options.ConfigureEndpointDefaults(listen => listen.Protocols = HttpProtocols.Http3);
                else if (server == "kestrel" && version == 2)
                    options.ConfigureEndpointDefaults(listen => listen.Protocols = HttpProtocols.Http2);
            }), app => app.Run(context =>
            {
                features[server] = [.. s_features.Where(feature => context.Features[feature] is not null).Select(feature => feature.Name)];
                context.Response.ContentLength = 0;
                return Task.CompletedTask;
            }));
            if (version == 3)
                Assert.StartsWith("Tls13 h3 CN=own: 200 ", Http3Visitor.Visit(new Uri(app.Addresses.Single()).Port));
            else if (https)
                Assert.StartsWith($"Tls13 {(version == 2 ? "h2" : "http/1.1")} CN=own: 200 ", TlsVisitor.Visit(new Uri(app.Addresses.Single()).Port, protocols: version == 2 ? "h2" : "http/1.1"));
            else if (version == 2)
            {
                using var client = new H2Connection(new Uri(app.Addresses.Single()).Port);
                client.SendRequest(1);
                Assert.Equal(200, client.ReadResponse(1).Status);
            }
            else
                Assert.Equal(200, Ask(app, "GET / HTTP/1.1\r\nHost: test\r\n\r\n").Status);
        }
        // (Over HTTPS there is one more: .NET's own stream, for who looks further than the features do. The library's TLS has none, and QUIC's has none either.)
        Assert.Equal(string.Join(", ", s_missed.Where(missed => missed.Over.Contains(version)).Select(missed => missed.Feature).Concat(https && version != 3 ? ["ISslStreamFeature"] : []).Order(StringComparer.Ordinal)),
            string.Join(", ", features["kestrel"].Except(features["httpasm"])));
        Assert.Equal(https, features["httpasm"].Contains(nameof(ITlsConnectionFeature)) && features["httpasm"].Contains("ITlsHandshakeFeature") && features["httpasm"].Contains("ITlsApplicationProtocolFeature"));
        // (Over HTTP/3 Kestrel tells nothing of TLS but the client's certificate.)
        Assert.Equal(version == 3 ? "ITlsApplicationProtocolFeature, ITlsHandshakeFeature" : "", string.Join(", ", features["httpasm"].Except(features["kestrel"])));
    }

    /// <summary>The features of a request on Kestrel that are not there yet, by name, and what each waits for.</summary>
    private static readonly (string Feature, int[] Over, string Waits)[] s_missed =
    [
        ("IBadRequestExceptionFeature", [1, 2, 3], "bodies that come while the app runs: what is wrong with one is told behind its first octets"),
        ("IConnectionCompleteFeature", [1, 2, 3], "a connection that the app can hold on to"),
        ("IConnectionHeartbeatFeature", [1, 2, 3], "a connection that the app can hold on to"),
        ("IConnectionIdFeature", [1, 2, 3], "a connection that the app can hold on to"),
        ("IConnectionItemsFeature", [1, 2, 3], "a connection that the app can hold on to"),
        ("IConnectionLifetimeFeature", [1, 2, 3], "the end of a connection being told, as RequestAborted"),
        ("IConnectionLifetimeNotificationFeature", [1, 2, 3], "the end of a connection being told, as RequestAborted"),
        ("IConnectionSocketFeature", [1, 2], "nothing: the socket is the library's, and an app that read from it would take a request's octets"),
        ("IConnectionTransportFeature", [1, 2, 3], "nothing: the connection's octets are the library's to read and write"),
        ("IHttp2StreamIdFeature", [2], "a request that the app can reset"),
        ("IHttpExtendedConnectFeature", [1, 2, 3], "WebSockets"),
        ("IHttpMaxRequestBodySizeFeature", [1, 2, 3], "bodies that come while the app runs: until then the limit is the server's"),
        ("IHttpMinRequestBodyDataRateFeature", [1, 2, 3], "a time limit for each thing"),
        ("IHttpMinResponseDataRateFeature", [1], "a time limit for each thing"),
        ("IHttpRequestTrailersFeature", [1, 2, 3], "trailers, which gRPC needs"),
        ("IHttpUpgradeFeature", [1, 2, 3], "WebSockets"),
        ("IHttpWebTransportFeature", [1, 2, 3], "nothing yet: it is an experiment of Kestrel's over HTTP/3"),
        ("IMemoryPoolFeature", [1, 2, 3], "nothing: the pool is that of Kestrel's connections"),
        ("IPersistentStateFeature", [1, 2, 3], "a connection that the app can hold on to"),
        ("IProtocolErrorCodeFeature", [3], "a request that the app can reset"),
        ("IRequestBodyPipeFeature", [1, 2, 3], "bodies that come while the app runs; HttpRequest.BodyReader is there all the same, over the body that is"),
        ("IStreamAbortFeature", [3], "a request that the app can reset"),
        ("IStreamClosedFeature", [3], "the end of a connection being told, as RequestAborted"),
        ("IStreamDirectionFeature", [3], "nothing: a request's stream goes both ways"),
        ("IStreamIdFeature", [3], "a request that the app can reset"),
    ];

    // ---- HttpAsm's own options -------------------------------------------------------------------------------

    /// <summary>A value that one of HttpAsm's own options cannot have is refused where it is set, as Kestrel's limits do it; the ends of what it can have are taken.</summary>
    [Fact]
    public void AWrongValueIsRefusedWhereItIsSet()
    {
        var options = new HttpAsmServerOptions();
        foreach ((Action<int> set, int[] good, int[] bad) in new (Action<int>, int[], int[])[]
        {
            (value => options.Workers = value, [0, 1, 1000], [-1, int.MinValue]),
            (value => options.RingSlots = value, [16, 4096, 65536], [0, 8, 17, 131072, -16]),
            (value => options.Admission.MaxRequestsInFlight = value, [1, int.MaxValue], [0, -1]),
            (value => options.Admission.RejectionStatusCode = value, [400, 429, 503, 599], [0, 200, 399, 600]),
            (value => options.Admission.RetryAfter = TimeSpan.FromSeconds(value), [0, 1, 65535], [-1, 65536]),
        })
        {
            foreach (int value in good)
                set(value);
            foreach (int value in bad)
                Assert.Throws<ArgumentOutOfRangeException>(() => set(value));
        }
        // (The last good value stands, and null is one where there may be none.)
        Assert.Equal((1000, 65536, int.MaxValue, 599, TimeSpan.FromSeconds(65535)),
            (options.Workers, options.RingSlots, options.Admission.MaxRequestsInFlight, options.Admission.RejectionStatusCode, options.Admission.RetryAfter));
        (options.Admission.MaxRequestsInFlight, options.Admission.RetryAfter) = (null, null);
        Assert.Throws<ArgumentNullException>(() => options.ConfigureEndpointDefaults(null!));
        Assert.Throws<ArgumentNullException>(() => WebApplication.CreateSlimBuilder().WebHost.UseHttpAsm(null!));
        Assert.Throws<ArgumentNullException>(() => WebHostBuilderHttpAsmExtensions.UseHttpAsm(null!));
    }
}
