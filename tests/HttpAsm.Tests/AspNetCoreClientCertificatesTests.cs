using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// Clients' certificates as an ASP.NET Core app asks for them: who comes in and who does not, what the app's callback is asked, what a request is told of its client and of its connection's TLS. Each setting runs on Kestrel as
/// well, with the same clients at the same port, and .NET's own client has to meet the same.
/// </summary>
/// <remarks>
/// <para>Until 2026-12-31 the server refused to start where an app asks for a client's certificate.</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificates of both ends.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreClientCertificatesTests(AspNetCoreClientCertificatesTests.Certificates certificates) : IClassFixture<AspNetCoreClientCertificatesTests.Certificates>
{
    /// <summary>The certificates of this class' tests, made once.</summary>
    public sealed class Certificates : IDisposable
    {
        /// <summary>The servers', with their files.</summary>
        internal HttpsCertificates Servers { get; } = new();

        /// <summary>The clients'.</summary>
        internal ClientsCertificates Clients { get; } = new();

        /// <inheritdoc/>
        public void Dispose()
        {
            Servers.Dispose();
            Clients.Dispose();
        }
    }

    /// <summary>The certificate that most apps have.</summary>
    private X509Certificate2 Own => certificates.Servers.Own;

    /// <summary>What most clients show.</summary>
    private SslStreamCertificateContext Friend => certificates.Clients.All["friend"]!;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- who comes in ----------------------------------------------------------------------------------------

    /// <summary>One client that comes to an app.</summary>
    /// <param name="Who">Which of <see cref="ClientsCertificates.All"/> it shows.</param>
    /// <param name="Versions">Its versions of TLS; none: 1.2 and 1.3.</param>
    /// <param name="Protocols">The protocols that it offers.</param>
    /// <param name="Name">The name that it asks for.</param>
    private sealed record Client(string Who, SslProtocols Versions = SslProtocols.None, string Protocols = "h2 http/1.1", string Name = "localhost");

    /// <summary>Who comes where nothing else is said: everybody, over both versions of TLS, and some in HTTP/1.1.</summary>
    private static readonly Client[] s_clients =
    [
        .. ClientsCertificates.Names.SelectMany(static who => new[] { new Client(who), new Client(who, SslProtocols.Tls12) }),
        new("friend", Protocols: "http/1.1"), new("nobody", Protocols: "http/1.1"), new("self", Protocols: "http/1.1"), new("friend", SslProtocols.Tls12, "http/1.1"), new("friend", Protocols: ""),
    ];

    /// <summary>What an app says of its clients, and what its callback was asked.</summary>
    /// <param name="own">The certificates.</param>
    private sealed class Asked(Certificates own)
    {
        /// <summary>The questions that nobody has read yet, each in words.</summary>
        private readonly ConcurrentQueue<string> _questions = new();

        /// <summary>The certificates.</summary>
        public Certificates Own => own;

        /// <summary>A callback that writes down what it is asked, all that there is to see of it, and answers as it is told.</summary>
        /// <param name="verdict">The answer.</param>
        /// <returns>The callback.</returns>
        public Func<X509Certificate2, X509Chain?, SslPolicyErrors, bool> Judge(Func<X509Certificate2, X509Chain, SslPolicyErrors, bool> verdict) => (certificate, chain, errors) =>
        {
            X509ChainPolicy policy = chain!.ChainPolicy;
            _questions.Enqueue($"{certificate.Subject} {(certificate.HasPrivateKey ? "with" : "without")} its key: {errors} [{string.Join(' ', chain.ChainStatus.Select(static status => status.Status))}], "
                + $"chain {string.Join(" < ", chain.ChainElements.Select(static element => $"{element.Certificate.Subject} [{string.Join(' ', element.ChainElementStatus.Select(static status => status.Status))}]"))}, "
                + $"beside it {string.Join(' ', policy.ExtraStore.Select(static extra => extra.Subject))}, {policy.RevocationMode} {policy.RevocationFlag} {policy.VerificationFlags} {policy.TrustMode} "
                + $"{string.Join(' ', policy.ApplicationPolicy.Cast<Oid>().Select(static usage => $"{usage.Value}={usage.FriendlyName}"))} {policy.CertificatePolicy.Count} {policy.CustomTrustStore.Count} "
                + $"{policy.DisableCertificateDownloads} {policy.VerificationTimeIgnored} {policy.UrlRetrievalTimeout}");
            return verdict(certificate, chain, errors);
        };

        /// <summary>What was asked since somebody read it last.</summary>
        /// <returns>The questions, with "/" between; "nothing".</returns>
        public string Taken()
        {
            var taken = new List<string>();
            while (_questions.TryDequeue(out string? question))
                taken.Add(question);
            return taken.Count == 0 ? "nothing" : string.Join(" / ", taken);
        }
    }

    /// <summary>A way to ask clients for certificates.</summary>
    /// <param name="Say">Says it, for a port.</param>
    /// <param name="In">Who comes in, by <see cref="Client.Who"/>, over either version of TLS: "*" for all.</param>
    /// <param name="Clients">Who comes; none: <see cref="s_clients"/>. <paramref name="In"/> has the names that they ask for then, "friend@a.example.org".</param>
    private sealed record Setting(Action<WebApplicationBuilder, int, Asked> Say, string In, params Client[] Clients)
    {
        /// <summary>The names among those that have protocols of their own without HTTP/3, so that an endpoint which has it has it not for them.</summary>
        public string[] WithoutHttp3 { get; init; } = [];

        /// <summary>Whether the names are the configuration's ("Sni"), for which Kestrel has no HTTP/3 at all.</summary>
        public bool HasSni { get; init; }
    }

    /// <summary>A way that is said of the settings of one endpoint in code.</summary>
    /// <param name="set">Says it.</param>
    /// <param name="who">As <see cref="Setting.In"/>.</param>
    /// <returns>The way.</returns>
    private static Setting Set(Action<HttpsConnectionAdapterOptions, Asked> set, string who) => new((b, port, asked) =>
        b.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(asked.Own.Servers.Own, https => set(https, asked)))), who);

    /// <summary>A way that is said in the "Kestrel" section of the configuration, over a callback for all endpoints that writes down what it is asked and lets everybody in.</summary>
    /// <param name="who">As <see cref="Setting.In"/>.</param>
    /// <param name="clients">Who comes; none: <see cref="s_clients"/>.</param>
    /// <param name="settings">Its settings, below "Kestrel". The endpoint's URL and its certificate come beside them.</param>
    /// <returns>The way.</returns>
    private static Setting Configured(string who, Client[] clients, params (string Key, string Value)[] settings) => new((b, port, asked) =>
    {
        b.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{port}";
        b.Configuration["Kestrel:Certificates:Default:Path"] = asked.Own.Servers.In("own.pfx");
        b.Configuration["Kestrel:Certificates:Default:Password"] = HttpsCertificates.Password;
        foreach ((string key, string value) in settings)
            b.Configuration["Kestrel:" + key] = value;
        b.WebHost.ConfigureKestrel(o => o.ConfigureHttpsDefaults(https => https.ClientCertificateValidation = asked.Judge(static (_, _, _) => true)));
    }, who, clients);

    /// <summary>Whoever shows a certificate.</summary>
    private const string Everybody = "friend, friend alone, anybody, server, late, early, self, rsa, p384, p521";

    /// <summary>Whose certificate is in order for who trusts their root.</summary>
    private const string InOrder = "friend, anybody, rsa, p384, p521";

    /// <summary>A callback's judgement by a root that the machine does not know: what an app does whose clients have certificates of its own making.</summary>
    /// <param name="certificate">The client's certificate.</param>
    /// <param name="chain">The chain that was built of it.</param>
    /// <param name="root">The root.</param>
    /// <returns>Whether the certificate is in order.</returns>
    private static bool IsOf(X509Certificate2 certificate, X509Chain chain, X509Certificate2 root)
    {
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        return chain.Build(certificate);
    }

    /// <summary>What an app's callback does that fails.</summary>
    /// <returns>Nothing.</returns>
    /// <exception cref="TimeZoneNotFoundException">Always.</exception>
    private static bool Fail() => throw new TimeZoneNotFoundException("mine");

    /// <summary>Clients that ask for one of four names, with a certificate and without one.</summary>
    private static readonly Client[] s_names =
    [
        .. new[] { "a.example.org", "b.example.org", "c.example.org", "other.test" }.SelectMany(static name => new[]
        {
            new Client("friend", Name: name), new Client("nobody", Name: name), new Client("friend", SslProtocols.Tls12, Name: name), new Client("nobody", SslProtocols.Tls12, Name: name),
        }),
    ];

    /// <summary>The ways, by name.</summary>
    private static readonly Dictionary<string, Setting> s_settings = new()
    {
        ["NoCertificate"] = Set((https, asked) => https.ClientCertificateValidation = asked.Judge(static (_, _, _) => false), "*"),
        ["AllowCertificate"] = Set((https, _) => https.ClientCertificateMode = ClientCertificateMode.AllowCertificate, "nobody"),
        ["RequireCertificate"] = Set((https, _) => https.ClientCertificateMode = ClientCertificateMode.RequireCertificate, ""),
        ["AllowCertificate, AllowAnyClientCertificate"] = Set((https, _) =>
        {
            https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            https.AllowAnyClientCertificate();
        }, "*"),
        ["RequireCertificate, AllowAnyClientCertificate"] = Set((https, _) =>
        {
            https.AllowAnyClientCertificate();
            https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        }, Everybody),
        ["AllowCertificate, a callback that says yes"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.AllowCertificate, asked.Judge(static (_, _, _) => true)), "*"),
        ["RequireCertificate, a callback that says yes"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.RequireCertificate, asked.Judge(static (_, _, _) => true)), Everybody),
        ["AllowCertificate, a callback that says no"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.AllowCertificate, asked.Judge(static (_, _, _) => false)), "nobody"),
        ["RequireCertificate, a callback that says no"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.RequireCertificate, asked.Judge(static (_, _, _) => false)), ""),
        ["a callback that goes by the errors"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.AllowCertificate, asked.Judge(static (_, _, errors) => errors == SslPolicyErrors.None)), "nobody"),
        ["a callback that goes by a name"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.RequireCertificate, asked.Judge(static (certificate, _, _) => certificate.Subject is "CN=late" or "CN=self")), "late, self"),
        ["a callback with a root of its own"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.RequireCertificate, asked.Judge((certificate, chain, _) => IsOf(certificate, chain, asked.Own.Clients.Root))), InOrder),
        ["a callback that throws"] = Set((https, asked) =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.AllowCertificate, asked.Judge(static (_, _, _) => Fail())), "nobody"),
        ["CheckCertificateRevocation"] = Set((https, asked) => (https.ClientCertificateMode, https.CheckCertificateRevocation, https.ClientCertificateValidation) =
            (ClientCertificateMode.AllowCertificate, true, asked.Judge((certificate, chain, _) => IsOf(certificate, chain, asked.Own.Clients.Root))), "nobody"),
        ["TLS 1.2 alone"] = Set((https, asked) => (https.ClientCertificateMode, https.SslProtocols, https.ClientCertificateValidation) =
            (ClientCertificateMode.RequireCertificate, SslProtocols.Tls12, asked.Judge(static (_, _, _) => true)), Everybody),
        ["a selector"] = new((b, port, asked) => b.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
        {
            https.ServerCertificateSelector = (_, name) => name == "a.example.org" ? asked.Own.Servers.Own : asked.Own.Servers.Other;
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.RequireCertificate, asked.Judge(static (_, _, _) => true));
        }))), "friend@a.example.org, friend@b.example.org, friend@c.example.org, friend@other.test", s_names),
        ["by defaults, for a URL"] = new((b, port, asked) => b.WebHost.UseUrls($"https://127.0.0.1:{port}").ConfigureKestrel(o => o.ConfigureHttpsDefaults(https =>
        {
            https.ServerCertificate = asked.Own.Servers.Own;
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.RequireCertificate, asked.Judge(static (_, _, _) => true));
        })), Everybody),
        ["the configuration"] = Configured(Everybody, [], ("Endpoints:Web:ClientCertificateMode", "RequireCertificate")),
        ["the configuration's defaults"] = Configured(Everybody, [], ("EndpointDefaults:ClientCertificateMode", "RequireCertificate")),
        ["the configuration, which does not ask where its defaults do"] = Configured("*", [], ("EndpointDefaults:ClientCertificateMode", "RequireCertificate"), ("Endpoints:Web:ClientCertificateMode", "NoCertificate")),
        ["names, each with a mode of its own"] = Configured("friend@a.example.org, friend@b.example.org, nobody@b.example.org, friend@c.example.org, nobody@c.example.org", s_names,
            ("Endpoints:Web:Sni:a.example.org:ClientCertificateMode", "RequireCertificate"), ("Endpoints:Web:Sni:b.example.org:ClientCertificateMode", "AllowCertificate"),
            ("Endpoints:Web:Sni:*.example.org:ClientCertificateMode", "NoCertificate"), ("Endpoints:Web:Sni:a.example.org:Certificate:Path", "~/other.pfx"),
            ("Endpoints:Web:Sni:a.example.org:Certificate:Password", HttpsCertificates.Password)) with { HasSni = true },
        // (The names' modes stand in the configuration, and their certificates come from the app's code, once a client has said which name it means: two halves of what the client gets that meet in its handshake.)
        ["names, each with a mode of its own, and a selector"] = new((b, port, asked) =>
        {
            Configured("", s_names, ("Endpoints:Web:Sni:a.example.org:ClientCertificateMode", "RequireCertificate"), ("Endpoints:Web:Sni:b.example.org:ClientCertificateMode", "AllowCertificate"),
                ("Endpoints:Web:Sni:*.example.org:ClientCertificateMode", "NoCertificate")).Say(b, port, asked);
            b.WebHost.ConfigureKestrel(o => o.ConfigureHttpsDefaults(https =>
            {
                https.ServerCertificateSelector = (_, name) => name == "a.example.org" ? asked.Own.Servers.Own : asked.Own.Servers.Other;
                https.ClientCertificateValidation = asked.Judge(static (_, _, _) => true);
            }));
        }, "friend@a.example.org, friend@b.example.org, nobody@b.example.org, friend@c.example.org, nobody@c.example.org", s_names) { HasSni = true },
        ["names that leave it to the endpoint"] = Configured("friend@a.example.org, friend@b.example.org, nobody@b.example.org, friend@c.example.org, friend@other.test", s_names,
            ("Endpoints:Web:ClientCertificateMode", "RequireCertificate"), ("Endpoints:Web:Sni:b.example.org:ClientCertificateMode", "NoCertificate"), ("Endpoints:Web:Sni:a.example.org:Protocols", "Http1"),
            ("Endpoints:Web:Sni:*:Protocols", "Http1AndHttp2")) with { HasSni = true, WithoutHttp3 = ["a.example.org", "c.example.org", "other.test"] },
    };

    /// <summary>The ways' names.</summary>
    public static TheoryData<string> Settings => new(s_settings.Keys);

    /// <summary>
    /// Whoever comes to an app that asks for certificates comes in where it does on Kestrel, and the others do not; the app's callback is asked about the same clients, once for each connection, and finds the same: the certificate, what
    /// is wrong with it, the chain with what the client sent, and the rules that it was built by. A request is told the same of its client and of its TLS.
    /// </summary>
    /// <param name="setting">Which of <see cref="Settings"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Settings))]
    public async Task WhoComesInIsWhoDoesOnKestrel(string setting)
    {
        Platform.RequireLinuxX64();
        Setting asks = s_settings[setting];
        int port = AspNetCoreApp.FreePorts(1);
        (string kestrel, string letIn) = await Seen("kestrel", asks, port);
        Client[] clients = asks.Clients.Length == 0 ? s_clients : asks.Clients;
        // (Said here as well, so that the two cannot agree on something that no app asks for.)
        string[] expected = asks.In == "*" ? ClientsCertificates.Names : asks.In.Split(", ", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(string.Join('\n', clients.Where(client => expected.Contains(asks.Clients.Length == 0 ? client.Who : $"{client.Who}@{client.Name}"))), letIn);
        Assert.Equal(kestrel, (await Seen("httpasm", asks, port)).All);
    }

    /// <summary>What there is to see of an app that asks for certificates in one way.</summary>
    /// <param name="server">The server.</param>
    /// <param name="setting">The way.</param>
    /// <param name="port">Its port.</param>
    /// <returns>What each client saw, and what the callback was asked for it; and the clients that came in, a line for each.</returns>
    private async Task<(string All, string In)> Seen(string server, Setting setting, int port)
    {
        var asked = new Asked(certificates);
        var all = new StringBuilder();
        var came = new List<Client>();
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            setting.Say(builder, port, asked);
            foreach ((string key, string? value) in builder.Configuration.AsEnumerable().ToArray())
                if (value?.StartsWith("~/", StringComparison.Ordinal) == true)
                    builder.Configuration[key] = certificates.Servers.In(value[2..]);
        }, Tell);
        foreach (Client client in setting.Clients.Length == 0 ? s_clients : setting.Clients)
        {
            string saw = TlsVisitor.Visit(port, client.Name, client.Protocols, client.Versions, certificates.Clients.All[client.Who]);
            // (A client that is refused learns of it in its handshake over TLS 1.2, and as it reads over TLS 1.3, for its own part is over before the server has seen its certificate. On Kestrel it is so over both.)
            bool isRefused = saw == "no handshake" || saw.EndsWith(": closed", StringComparison.Ordinal);
            if (!isRefused)
                came.Add(client);
            all.Append($"{client}: {(isRefused ? "refused" : saw)}; asked {asked.Taken()}\n");
        }
        return (all.ToString(), string.Join('\n', came));
    }

    /// <summary>
    /// Over HTTP/3 the same clients come in and the same are refused as over HTTP/2, the callback is asked the same about each, once, and a request is told the same: whichever way an app asks for certificates, it asks for them over every
    /// version of HTTP that its endpoint has.
    /// </summary>
    /// <param name="setting">Which of <see cref="Settings"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Settings))]
    public async Task WhoComesInOverHttp3IsWhoDoesOverHttp2(string setting)
    {
        Platform.RequireLinuxX64();
        Setting asks = s_settings[setting];
        int port = AspNetCoreApp.FreePorts(1);
        var asked = new Asked(certificates);
        await using AspNetCoreApp app = await StartWithHttp3("httpasm", asks, port, asked, Tell);
        foreach (Client client in (asks.Clients.Length == 0 ? s_clients : asks.Clients).Where(static client => client.Versions == SslProtocols.None && client.Protocols == "h2 http/1.1"))
        {
            string two = Met(TlsVisitor.Visit(port, client.Name, mine: certificates.Clients.All[client.Who])), three = Met(Http3Visitor.Visit(port, client.Name, certificates.Clients.All[client.Who]));
            // (An endpoint that has TLS 1.2 alone has it over TCP: QUIC is TLS 1.3.)
            Assert.Equal($"{client}: {(asks.WithoutHttp3.Contains(client.Name) ? "refused; asked nothing" : two.Replace("Tls12", "Tls13"))}", $"{client}: {three.Replace("h3", "h2").Replace("HTTP/3", "HTTP/2")}");
        }

        string Met(string saw) => $"{(saw == "no handshake" || saw.EndsWith(": closed", StringComparison.Ordinal) ? "refused" : saw)}; asked {asked.Taken()}";
    }

    /// <summary>Starts an app that asks for certificates in one way, with HTTP/3 at its endpoint beside the others.</summary>
    /// <param name="server">The server.</param>
    /// <param name="setting">The way.</param>
    /// <param name="port">Its port.</param>
    /// <param name="asked">Writes down what the callback is asked.</param>
    /// <param name="map">Makes the app.</param>
    /// <returns>The app, started.</returns>
    private Task<AspNetCoreApp> StartWithHttp3(string server, Setting setting, int port, Asked asked, Action<WebApplication> map) => AspNetCoreApp.StartAsync(server, builder =>
    {
        builder.WebHost.ConfigureKestrel(static o => o.ConfigureEndpointDefaults(static listen => listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3));
        setting.Say(builder, port, asked);
        foreach ((string key, string? value) in builder.Configuration.AsEnumerable().ToArray())
            if (value?.StartsWith("~/", StringComparison.Ordinal) == true)
                builder.Configuration[key] = certificates.Servers.In(value[2..]);
    }, map);

    /// <summary>
    /// On Kestrel the same clients come in over HTTP/3, by the same judgement of the same chain; but for the names of the configuration's "Sni", with which it has no HTTP/3.
    /// </summary>
    /// <remarks>
    /// Its callback is not asked quite the same there as over TCP, which this server goes by over either: .NET's QUIC puts the client's own certificate among those that came with it, too, and where a callback chooses the server's certificate
    /// it holds the client's against the name that the client asked for, a server's (RemoteCertificateNameMismatch).
    /// </remarks>
    /// <param name="setting">Which of <see cref="Settings"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Settings))]
    public async Task KestrelLetsTheSameInOverHttp3(string setting)
    {
        AspNetCoreApp.RequireHttp3Of("kestrel");
        Setting asks = s_settings[setting];
        var met = new Dictionary<string, List<string>>();
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            var asked = new Asked(certificates);
            int port = AspNetCoreApp.FreePorts(1);
            await using AspNetCoreApp app = await StartWithHttp3(server, asks, port, asked, static app => app.Run(static context => Say(context, $"{context.Connection.ClientCertificate?.Subject ?? "nobody"}")));
            met[server] = [];
            foreach (Client client in (asks.Clients.Length == 0 ? s_clients : asks.Clients).Where(static client => client.Versions == SslProtocols.None && client.Protocols == "h2 http/1.1"))
            {
                string saw = Http3Visitor.Visit(port, client.Name, certificates.Clients.All[client.Who]);
                if (asks.HasSni && server == "kestrel")
                    Assert.Equal("no handshake", saw);
                else if (!asks.HasSni)
                    met[server].Add($"{client}: {(saw == "no handshake" || saw.EndsWith(": closed", StringComparison.Ordinal) ? "refused" : saw)}; asked {asked.Taken().Split(", beside it")[0].Replace("RemoteCertificateNameMismatch, ", "")}");
            }
        }
        Assert.Equal(string.Join('\n', met["kestrel"]), string.Join('\n', met["httpasm"]));
    }

    /// <summary>The app: it tells what a request knows of its client, by each of the ways to ask, and of the connection's TLS.</summary>
    /// <param name="app">The app.</param>
    private static void Tell(WebApplication app) => app.Run(async context =>
    {
        X509Certificate2? certificate = context.Connection.ClientCertificate;
        var feature = context.Features.Get<ITlsConnectionFeature>()!;
        bool isSame = ReferenceEquals(certificate, await context.Connection.GetClientCertificateAsync()) && ReferenceEquals(certificate, feature.ClientCertificate) && ReferenceEquals(certificate, await feature.GetClientCertificateAsync(default));
        await Say(context, $"{certificate?.Subject ?? "nobody"}, {(isSame ? "whoever asks" : "by one way")}, over {context.Features.Get<ITlsHandshakeFeature>()!.Protocol} and "
            + $"'{Encoding.ASCII.GetString(context.Features.Get<ITlsApplicationProtocolFeature>()!.ApplicationProtocol.Span)}' in {context.Request.Protocol}");
    });

    /// <summary>Answers with a text, and says how long it is: Kestrel would send it in chunks else, which this suite's client does not read.</summary>
    /// <param name="context">The request.</param>
    /// <param name="text">The text.</param>
    /// <returns>The answer.</returns>
    private static Task Say(HttpContext context, string text)
    {
        byte[] octets = Encoding.UTF8.GetBytes(text);
        context.Response.ContentLength = octets.Length;
        return context.Response.Body.WriteAsync(octets).AsTask();
    }

    /// <summary>
    /// An issuer that the machine trusts vouches for a client without a callback, as one of a company's own does whose root its administrator has installed: who has a certificate of it comes in, and the others do not; and one whose
    /// certificate is of that issuer and yet not in order is told what is wrong with it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnIssuerThatTheMachineTrustsNeedsNoCallback()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 root = Issue($"httpasm-{Guid.NewGuid():N}", null, null, -20, 20);
        using X509Certificate2 known = Issue("known", root, ClientsCertificates.ForClients, -10, 10), late = Issue("late", root, ClientsCertificates.ForClients, -10, -1), server = Issue("server", root, ClientsCertificates.ForServers, -10, 10);
        X509Certificate2 Issue(string name, X509Certificate2? issuer, string? purpose, int from, int to) =>
            HttpsCertificates.Issue(name, ECDsa.Create(ECCurve.NamedCurves.nistP256), issuer, isIssuer: issuer is null, purpose, now.AddDays(from), now.AddDays(to));
        using X509Certificate2 open = X509CertificateLoader.LoadCertificate(root.RawData);
        using IDisposable stored = HttpsCertificates.Stored(open, StoreName.Root);
        // (.NET looks into the store again after a few seconds.)
        await AspNetCoreEndpointsTests.Until("the root is trusted", () =>
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            return chain.Build(known);
        });
        foreach (string server1 in new[] { "kestrel", "httpasm" })
        {
            int port = AspNetCoreApp.FreePorts(1);
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server1, builder => builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.Servers.Own, https =>
                https.ClientCertificateMode = ClientCertificateMode.RequireCertificate))), Tell);
            foreach (SslProtocols version in new[] { SslProtocols.Tls13, SslProtocols.Tls12 })
            {
                Assert.Equal($"{version} h2 CN=own: 200 CN=known, whoever asks, over {version} and 'h2' in HTTP/2", TlsVisitor.Visit(port, versions: version, mine: ClientsCertificates.Shown(known)));
                foreach ((SslStreamCertificateContext? shown, string why) in new[]
                {
                    (ClientsCertificates.Shown(late), "certificate expired"), (ClientsCertificates.Shown(server), "bad certificate"), (certificates.Clients.All["friend"], "unknown ca"),
                    (null, version == SslProtocols.Tls13 ? "certificate required" : "handshake failure"),
                })
                {
                    // (Kestrel says nothing to whom it refuses: .NET sends no alert of this kind on Linux.)
                    (bool isRefused, string? alert) = Refusal(port, shown, version);
                    Assert.True(isRefused, $"{server1}, {version}, {shown?.TargetCertificate.Subject}: let in");
                    Assert.Equal((server1, version, server1 == "httpasm" ? why : null), (server1, version, alert));
                }
            }
        }
    }

    // ---- who does not -----------------------------------------------------------------------------------------

    /// <summary>Comes to a server that is to refuse it.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="mine">What the client shows.</param>
    /// <param name="version">Its version of TLS.</param>
    /// <returns>Whether it was refused, and the alert that it got; null: none.</returns>
    private static (bool IsRefused, string? Alert) Refusal(int port, SslStreamCertificateContext? mine, SslProtocols version)
    {
        try
        {
            using TlsVisitor visitor = TlsVisitor.Connect(port, versions: version, mine: mine, protocols: "http/1.1");
            return (visitor.Tls.ReadByte() == -1, null);    // (over TLS 1.3 the handshake is over for the client by then; one that is let in hears nothing until it asks, and this one waits ten seconds then)
        }
        catch (Exception e) when (e is IOException { InnerException: not System.Net.Sockets.SocketException { SocketErrorCode: System.Net.Sockets.SocketError.TimedOut or System.Net.Sockets.SocketError.WouldBlock } } or AuthenticationException)
        {
            return (true, TlsVisitor.AlertOf(e));
        }
    }

    /// <summary>
    /// Whoever is refused is told why, by TLS' own alerts, over either version: nobody knows the issuer, the time is over or has not come, the certificate is for something else, the app does not want it, or the app's callback failed.
    /// (Kestrel closes the connection without a word on Linux: .NET sends such alerts on Windows alone.) Who shows no certificate where one is asked for has an alert of its own in TLS 1.3.
    /// </summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task ARefusedClientIsToldWhy(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.Servers.Own, https =>
        {
            https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            https.ClientCertificateValidation = (certificate, chain, _) =>
            {
                bool isInOrder = IsOf(certificate, chain!, certificates.Clients.Root);
                return certificate.Subject switch { "CN=rsa" => Fail(), "CN=anybody" => false, _ => isInOrder };
            };
        }))), Tell);
        foreach (SslProtocols version in new[] { SslProtocols.Tls13, SslProtocols.Tls12 })
        {
            foreach ((string who, string why) in new[]
            {
                ("friend alone", "unknown ca"), ("self", "unknown ca"), ("late", "certificate expired"), ("early", "certificate expired"), ("server", "bad certificate"), ("rsa", "internal error"),
                ("nobody", version == SslProtocols.Tls13 ? "certificate required" : "handshake failure"),
                // (The app says no to one that is in order by its own root, and was not by the machine's: .NET goes by what was wrong first, and finds nothing wrong any more.)
                ("anybody", "bad certificate"),
            })
                Assert.Equal((version, who, true, why), (version, who, Refusal(port, certificates.Clients.All[who], version).IsRefused, Refusal(port, certificates.Clients.All[who], version).Alert));
            Assert.StartsWith($"{version} h2 CN=own: 200 CN=friend,", TlsVisitor.Visit(port, versions: version, mine: certificates.Clients.All["friend"]));
        }
        // What the app is told of it: the callback's failure, as an error; the others for who looks for them.
        Journal.Line[] failures = [.. app.Journal.Lines.Where(static line => line.Level >= LogLevel.Warning)];
        Assert.Equal(4, failures.Length);
        Assert.All(failures, line => Assert.Equal((LogLevel.Error, $"https://127.0.0.1:{port}: a client's certificate could not be judged, or the ClientCertificateValidation failed; the client was refused.", "mine"), (line.Level, line.Text, line.Error?.Message)));
        string[] refused = [.. app.Journal.Lines.Where(static line => line.Level == LogLevel.Debug && line.Text.Contains("a client's certificate was refused")).Select(static line => line.Text)];
        Assert.Contains(refused, line => line == $"https://127.0.0.1:{port}: a client's certificate was refused: CN=self, {certificates.Clients.All["self"]!.TargetCertificate.Thumbprint} (UntrustedRoot).");
        Assert.Contains(refused, static line => line.Contains("CN=late") && line.Contains("(NotTimeValid)"));
        Assert.Equal(4 * 6, refused.Length);
    }

    /// <summary>A client that an app's callback does not want, though its certificate is in order, hears just that; the log names the callback.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AClientThatIsInOrderMayBeRefused()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        // (In order for .NET is what the machine trusts: so the judge is asked directly, over a chain that knows the root.)
        using X509Certificate2 root = HttpsCertificates.Issue($"httpasm-{Guid.NewGuid():N}", ECDsa.Create(ECCurve.NamedCurves.nistP256), null, isIssuer: true, null, DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));
        using X509Certificate2 known = HttpsCertificates.Issue("known", ECDsa.Create(ECCurve.NamedCurves.nistP256), root, isIssuer: false, ClientsCertificates.ForClients, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using X509Certificate2 open = X509CertificateLoader.LoadCertificate(root.RawData);
        using IDisposable stored = HttpsCertificates.Stored(open, StoreName.Root);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.Servers.Own, https =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (ClientCertificateMode.AllowCertificate, (_, _, errors) => errors != SslPolicyErrors.None)))), Tell);
        // (Let in for as long as .NET has not looked into the store again: this callback wants whoever is not in order.)
        await AspNetCoreEndpointsTests.Until("the client is refused", () => Refusal(port, ClientsCertificates.Shown(known), SslProtocols.Tls12).IsRefused);
        Assert.Equal((true, "certificate unknown"), Refusal(port, ClientsCertificates.Shown(known), SslProtocols.Tls13));
        Assert.Equal((true, "certificate unknown"), Refusal(port, ClientsCertificates.Shown(known), SslProtocols.Tls12));
        Assert.Contains(app.Journal.Lines, line => line.Text == $"https://127.0.0.1:{port}: a client's certificate was refused: CN=known, {known.Thumbprint} (the ClientCertificateValidation says no).");
    }

    /// <summary>
    /// A client that sends a certificate behind its own which .NET cannot read is refused before the app is asked: there is no chain that the callback could be handed. This one has an octet string for its subject's name, which the library
    /// lets pass, for it asks of a name only that it is made as names are. On Kestrel OpenSSL refuses it as it reads the message.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task WhatDotNetCannotReadIsNotShownToTheApp(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1), judged = 0;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port, ClientCertificateMode.AllowCertificate, (_, _, _) => Interlocked.Increment(ref judged) > 0), Tell);
        TlsInteropTests.Credential mine = TlsClientTests.Credential("p384");
        byte[] middle = certificates.Clients.Middle.RawData, broken = [.. middle];
        int name = broken.AsSpan().LastIndexOf("their middle"u8);               // (its issuer is "their root": this is the subject's)
        Assert.Equal((byte)0x13, broken[name - 2]);                             // (a PrintableString, and its length)
        broken[name - 2] = 0x04;
        foreach (bool isBroken in new[] { false, true })
        {
            using var client = new HttpsWire(port, ["http/1.1"], credential: mine, behind: [isBroken ? broken : middle]);
            Assert.True(client.Handshake(), $"alert {client.Alert}");           // (over TLS 1.3 it is over for the client before the server has read its certificate)
            client.Write("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            Assert.True(client.Pump(static wire => wire.Alert is not null || wire.Text.Contains("whoever asks")), "neither an answer nor an alert");
            // (OpenSSL's alert says that it could not decode the message.)
            Assert.Equal((server, isBroken, isBroken ? server == "httpasm" ? 42u : 50u : (uint?)null, 1), (server, isBroken, client.Alert, Volatile.Read(ref judged)));
        }
        if (server == "httpasm")
            Assert.Equal([$"Debug https://127.0.0.1:{port}: a client's certificate was refused: .NET cannot read it, or one that came with it. True"],
                app.Journal.Lines.Where(static line => line.Text.Contains("a client's certificate")).Select(static line => $"{line.Level} {line.Text} {line.Error is CryptographicException}"));
    }

    /// <summary>The alert says what is wrong with a chain by the first thing that is, as .NET's TLS chooses it where it sends one.</summary>
    /// <param name="wrong">What is wrong.</param>
    /// <param name="alert">The alert, by its number.</param>
    [Theory]
    [InlineData(X509ChainStatusFlags.UntrustedRoot, 48)]
    [InlineData(X509ChainStatusFlags.PartialChain, 48)]
    [InlineData(X509ChainStatusFlags.Cyclic, 48)]
    [InlineData(X509ChainStatusFlags.Revoked, 44)]
    [InlineData(X509ChainStatusFlags.OfflineRevocation, 44)]
    [InlineData(X509ChainStatusFlags.NotTimeValid, 45)]
    [InlineData(X509ChainStatusFlags.NotTimeNested, 45)]
    [InlineData(X509ChainStatusFlags.CtlNotTimeValid, 45)]
    [InlineData(X509ChainStatusFlags.NotSignatureValid, 42)]
    [InlineData(X509ChainStatusFlags.NotValidForUsage, 42)]
    [InlineData(X509ChainStatusFlags.RevocationStatusUnknown, 42)]
    [InlineData(X509ChainStatusFlags.NoError, 42)]
    public void TheAlertFollowsTheChain(X509ChainStatusFlags wrong, int alert)
    {
        static X509ChainStatus Status(X509ChainStatusFlags status) => new() { Status = status };
        Assert.Equal(alert, ClientCertificates.AlertOf([Status(wrong)]));
        Assert.Equal(alert, ClientCertificates.AlertOf([Status(X509ChainStatusFlags.NoError), Status(wrong)]));
        if (wrong != X509ChainStatusFlags.NoError)
            Assert.Equal(alert, ClientCertificates.AlertOf([Status(wrong), Status(X509ChainStatusFlags.UntrustedRoot), Status(X509ChainStatusFlags.Revoked)]));
        Assert.Equal(42, ClientCertificates.AlertOf([]));
    }

    // ---- what a request is told --------------------------------------------------------------------------------

    /// <summary>An endpoint with HTTPS that asks for certificates, and lets everybody in.</summary>
    /// <param name="builder">The app's builder.</param>
    /// <param name="port">The endpoint's port.</param>
    /// <param name="mode">Whether a client has to have one.</param>
    /// <param name="judge">The app's callback; null: any certificate will do.</param>
    /// <param name="protocols">The endpoint's versions of HTTP.</param>
    private void Ask(WebApplicationBuilder builder, int port, ClientCertificateMode mode = ClientCertificateMode.AllowCertificate, Func<X509Certificate2, X509Chain?, SslPolicyErrors, bool>? judge = null,
        HttpProtocols protocols = HttpProtocols.Http1AndHttp2) =>
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.Servers.Own, https =>
            (https.ClientCertificateMode, https.ClientCertificateValidation) = (mode, judge ?? ((_, _, _) => true))).Protocols = protocols));

    /// <summary>The versions that an endpoint gets which is visited over each that its server can speak here: this one all three, and Kestrel, whose HTTP/3 has tests of its own, those of TCP.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The versions.</returns>
    private static HttpProtocols AllOf(string server) => server == "kestrel" ? HttpProtocols.Http1AndHttp2 : HttpProtocols.Http1AndHttp2AndHttp3;

    /// <summary>
    /// Every request of a connection finds the same object for its client's certificate, those of an HTTP/2 connection that run at once too, and it is the one that the app's callback was asked about: so an app may keep what it has worked
    /// out about it, in a ConditionalWeakTable say. Another connection has another.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task EveryRequestOfAConnectionFindsTheSameCertificate(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        var judged = new ConcurrentQueue<X509Certificate2>();
        var found = new ConcurrentQueue<X509Certificate2?>();
        using var all = new CountdownEvent(20);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port, judge: (certificate, _, _) =>
        {
            judged.Enqueue(certificate);
            return true;
        }), app => app.Run(async context =>
        {
            found.Enqueue(context.Connection.ClientCertificate);
            if (context.Request.Path == "/together")
            {
                // (Each of the twenty waits for all of them, without a thread: so they do run at once.)
                all.Signal();
                while (!all.IsSet)
                    await Task.Delay(1);
                found.Enqueue(await context.Connection.GetClientCertificateAsync());
            }
            context.Response.ContentLength = 0;
        }));
        using (TlsVisitor visitor = TlsVisitor.Connect(port, protocols: "http/1.1", mine: certificates.Clients.All["friend"]))
        {
            using RawConnection one = visitor.Http1();
            for (int i = 0; i < 5; i++)
            {
                one.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
                Assert.Equal(200, one.ReadResponse().Status);
            }
        }
        Assert.Equal(Enumerable.Repeat(Assert.Single(judged), 5), found.ToArray());
        using (TlsVisitor visitor = TlsVisitor.Connect(port, mine: certificates.Clients.All["friend"]))
        {
            using H2Connection two = visitor.Http2();
            for (int i = 0; i < 20; i++)
                two.SendRequest(2 * i + 1, path: "/together");
            for (int i = 0; i < 20; i++)
                Assert.Equal(200, two.ReadResponse(2 * i + 1).Status);
        }
        Assert.Equal(2, judged.Count);
        Assert.Equal(Enumerable.Repeat(judged.Last(), 40), found.Skip(5).ToArray());
        Assert.NotSame(judged.First(), judged.Last());
    }

    /// <summary>An app may keep a client's certificate for as long as it likes: it can be read when the client is long gone, and the server too.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ACertificateMayBeKept(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        var kept = new ConcurrentQueue<X509Certificate2>();
        await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port), app => app.Run(context =>
        {
            kept.Enqueue(context.Connection.ClientCertificate!);
            context.Response.ContentLength = 0;
            return Task.CompletedTask;
        })))
            foreach (string who in new[] { "friend", "rsa" })
                Assert.StartsWith("Tls13 h2 CN=own: 200 ", TlsVisitor.Visit(port, mine: certificates.Clients.All[who]));
        GC.Collect();
        GC.WaitForPendingFinalizers();
        Assert.Equal(["CN=friend", "CN=rsa"], kept.Select(static certificate => certificate.Subject));
        foreach ((X509Certificate2 certificate, string who) in kept.Zip(["friend", "rsa"]))
        {
            X509Certificate2 shown = certificates.Clients.All[who]!.TargetCertificate;
            Assert.Equal(shown.RawData, certificate.RawData);
            Assert.Equal(shown.GetCertHashString(HashAlgorithmName.SHA256), certificate.GetCertHashString(HashAlgorithmName.SHA256));
            Assert.Equal(shown.PublicKey.ExportSubjectPublicKeyInfo(), certificate.PublicKey.ExportSubjectPublicKeyInfo());
            certificate.Dispose();
        }
    }

    /// <summary>The certificate that a callback is asked about is the app's as well, whatever it says of the client: one that writes down whom it turned away reads it whenever it comes to that. (Kestrel's is gone with the connection.)</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task TheCertificateOfARefusedClientMayBeKeptToo(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        var refused = new ConcurrentQueue<X509Certificate2>();
        await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port, judge: (certificate, _, _) =>
        {
            refused.Enqueue(certificate);
            return false;
        }), Tell))
            foreach (SslProtocols version in new[] { SslProtocols.Tls13, SslProtocols.Tls12 })
                Assert.True(Refusal(port, certificates.Clients.All["friend"], version).IsRefused);
        X509Certificate2 shown = certificates.Clients.All["friend"]!.TargetCertificate;
        Assert.Equal(2, refused.Count);
        Assert.All(refused, certificate =>
        {
            if (server == "kestrel")
                Assert.Equal(IntPtr.Zero, certificate.Handle);
            else
                Assert.Equal((shown.Subject, shown.Thumbprint), (certificate.Subject, certificate.Thumbprint));
        });
    }

    /// <summary>
    /// A certificate that the app sets counts for its own request, whichever way that asks, and for no other: the next of the connection finds what the client showed. (On Kestrel it finds what was set last, for there the feature is
    /// the connection's.) Without TLS a request may have one set as well.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ACertificateThatTheAppSetsIsItsRequestsAlone(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(2);
        X509Certificate2 other = certificates.Clients.All["self"]!.TargetCertificate;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            Ask(builder, port);
            builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port + 1));
        }, app => app.Run(async context =>
        {
            string before = context.Connection.ClientCertificate?.Subject ?? "nobody";
            if (context.Request.Path == "/set")
                context.Connection.ClientCertificate = other;
            else if (context.Request.Path == "/feature")
                context.Features.Set<ITlsConnectionFeature>(new TlsConnectionFeature { ClientCertificate = other });
            else if (context.Request.Path == "/nothing")
                context.Connection.ClientCertificate = null;
            await Say(context, $"{before} {context.Connection.ClientCertificate?.Subject ?? "nobody"} {(await context.Connection.GetClientCertificateAsync())?.Subject ?? "nobody"} "
                + $"{context.Features.Get<ITlsConnectionFeature>()?.ClientCertificate?.Subject ?? "nobody"}");
        }));
        using (TlsVisitor visitor = TlsVisitor.Connect(port, protocols: "http/1.1", mine: certificates.Clients.All["friend"]))
        {
            using RawConnection client = visitor.Http1();
            (string Path, string Ours, string Kestrels)[] cases =
            [
                ("/", "friend friend friend friend", "friend friend friend friend"), ("/feature", "friend self self self", "friend self self self"), ("/", "friend friend friend friend", "friend friend friend friend"),
                ("/set", "friend self self self", "friend self self self"), ("/", "friend friend friend friend", "self self self self"), ("/nothing", "friend nobody nobody nobody", "self self nobody self"),
                ("/", "friend friend friend friend", ""),
            ];
            foreach ((string path, string ours, string kestrels) in cases)
            {
                client.Send($"GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
                string text = client.ReadResponse().Text.Replace("CN=", "");
                if (server == "httpasm")
                    Assert.Equal((path, ours), (path, text));
                // (Kestrel's own null is no null: it looks at what the client showed again. Nobody needs that of us, and the test says no more of it than that it is another answer.)
                else if (path != "/nothing" && kestrels.Length != 0)
                    Assert.Equal((path, kestrels), (path, text));
            }
        }
        using (var client = new RawConnection(port + 1))
            foreach ((string path, string expected) in new[] { ("/", "nobody nobody nobody nobody"), ("/set", "nobody self self self"), ("/feature", "nobody self self self"), ("/", "nobody nobody nobody nobody"), ("/nothing", "nobody nobody nobody nobody") })
            {
                client.Send($"GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
                Assert.Equal((path, expected), (path, client.ReadResponse().Text.Replace("CN=", "")));
            }
    }

    /// <summary>
    /// A client's certificate that a proxy passes on in a header is the request's (<c>UseCertificateForwarding</c>): it stands before the proxy's own, which the connection has, for this request alone. Without the header the
    /// proxy's is there.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ACertificateThatAProxyPassesOnIsTheRequests(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(2);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            Ask(builder, port);
            builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port + 1));
            builder.Services.AddCertificateForwarding(options => options.CertificateHeader = "X-Client-Cert");
        }, app =>
        {
            app.UseCertificateForwarding();
            app.Run(async context =>
                await Say(context, $"{context.Connection.ClientCertificate?.Subject ?? "nobody"} {(await context.Connection.GetClientCertificateAsync())?.Subject ?? "nobody"}"));
        });
        string header = $"X-Client-Cert: {Convert.ToBase64String(certificates.Clients.All["self"]!.TargetCertificate.RawData)}\r\n";
        using TlsVisitor visitor = TlsVisitor.Connect(port, protocols: "http/1.1", mine: certificates.Clients.All["friend"]);
        using RawConnection proxy = visitor.Http1(), clear = new(port + 1);
        for (int i = 0; i < 3; i++)
            foreach ((RawConnection client, string more, string expected) in new[] { (proxy, "", "CN=friend CN=friend"), (proxy, header, "CN=self CN=self"), (clear, "", "nobody nobody"), (clear, header, "CN=self CN=self") })
            {
                client.Send($"GET / HTTP/1.1\r\nHost: test\r\n{more}\r\n");
                Assert.Equal(expected, client.ReadResponse().Text);
            }
    }

    /// <summary>
    /// What a connection's TLS agreed on is told as .NET tells it: the version, the suite, the protocol, and what .NET says of each suite's cipher, its hash and its key exchange, which some apps write down. One suite after the other, over
    /// each version of TLS, for either kind of server certificate.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WhatTlsAgreedOnIsToldAsDotNetTellsIt()
    {
        Platform.RequireLinuxX64();
        using X509Certificate2 rsa = HttpsCertificates.Alone("rsa", RSA.Create(2048));
        (TlsCipherSuite Suite, string Expected)[] suites =
        [
            (TlsCipherSuite.TLS_AES_128_GCM_SHA256, "Aes128 128, None 0, None 0"), (TlsCipherSuite.TLS_AES_256_GCM_SHA384, "Aes256 256, None 0, None 0"), (TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, "None 256, None 0, None 0"),
            (TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "Aes128 128, None 0, DiffieHellman 0"), (TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, "Aes256 256, None 0, DiffieHellman 0"),
            (TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, "None 256, None 0, DiffieHellman 0"), (TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "Aes128 128, None 0, DiffieHellman 0"),
            (TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "Aes256 256, None 0, DiffieHellman 0"), (TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, "None 256, None 0, DiffieHellman 0"),
        ];
        int port = AspNetCoreApp.FreePorts(2);
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(o =>
            {
                o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.Servers.Own));
                o.Listen(IPAddress.Loopback, port + 1, listen => listen.UseHttps(rsa));
            }), app => app.Run(context =>
            {
                var handshake = context.Features.Get<ITlsHandshakeFeature>()!;
#pragma warning disable SYSLIB0058 // (Obsolete, and there still.)
                return Say(context, $"{handshake.Protocol} {handshake.NegotiatedCipherSuite} '{Encoding.ASCII.GetString(context.Features.Get<ITlsApplicationProtocolFeature>()!.ApplicationProtocol.Span)}': "
                    + $"{handshake.CipherAlgorithm} {handshake.CipherStrength}, {handshake.HashAlgorithm} {handshake.HashStrength}, {handshake.KeyExchangeAlgorithm} {handshake.KeyExchangeStrength}");
#pragma warning restore SYSLIB0058
            }));
            foreach ((TlsCipherSuite suite, string expected) in suites)
                foreach (string protocol in new[] { "h2", "http/1.1", "" })
                {
                    SslProtocols version = (int)suite < 0x2000 ? SslProtocols.Tls13 : SslProtocols.Tls12;
                    TlsVisitor visitor;
                    try
                    {
                        visitor = TlsVisitor.Connect(suite.ToString().Contains("_RSA_") ? port + 1 : port, protocols: protocol, versions: version, suite: suite);
                    }
                    catch (Exception e) when (e is AuthenticationException or IOException && server == "kestrel" && suite.ToString().Contains("CHACHA20"))
                    {
                        continue;                       // (.NET leaves this one out of what it offers over TLS 1.2 by itself)
                    }
                    using (visitor)
                        Assert.Equal((server, $"200 {version} {suite} '{protocol}': {expected}"), (server, visitor.Get()));
                }
        }
    }

    /// <summary>
    /// The name that a client asked for is told, in its own letters where it comes in ASCII's ("xn--"): as on Kestrel where a callback chooses the certificate, or the configuration has names. Where one certificate serves
    /// every name Kestrel says nothing, and this server says it as well.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task TheNameThatAClientAskedForIsTold(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(3);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{port + 1}";
            builder.Configuration["Kestrel:Endpoints:Web:Sni:*:Certificate:Path"] = certificates.Servers.In("own.pfx");
            builder.Configuration["Kestrel:Endpoints:Web:Sni:*:Certificate:Password"] = HttpsCertificates.Password;
            builder.WebHost.ConfigureKestrel(o =>
            {
                o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https => https.ServerCertificateSelector = (_, _) => certificates.Servers.Own));
                o.Listen(IPAddress.Loopback, port + 2, listen => listen.UseHttps(certificates.Servers.Own));
            });
        }, app => app.Run(context => Say(context, $"'{context.Features.Get<ITlsHandshakeFeature>()!.HostName}'")));
        foreach (SslProtocols version in new[] { SslProtocols.Tls13, SslProtocols.Tls12 })
            foreach ((string? asks, string told) in new[] { ("a.example.org", "a.example.org"), ("A.Example.org", "A.Example.org"), ("b\u00fccher.example", "b\u00fccher.example"), (new string('x', 63) + ".test", new string('x', 63) + ".test"), (null, "") })
                for (int at = 0; at < 3; at++)
                {
                    using TlsVisitor visitor = TlsVisitor.Connect(port + at, asks, versions: version);
                    // (What Kestrel makes of a name's letters, large or small, is .NET's client's doing: it sends them as they are.)
                    Assert.Equal((server, at, $"200 '{(server == "kestrel" && at == 2 ? "" : told)}'"), (server, at, visitor.Get()));
                }
    }

    /// <summary>
    /// Behind the answer it is all there still, for who asks then for the first time: an OnCompleted callback, and what hosting tells its listeners of the finished request. The client may be gone by then, and another one have its
    /// place in the worker's memory.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task BehindTheAnswerItIsAllThereStill(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        var told = new ConcurrentQueue<string>();
        static string Said(HttpContext context)
        {
            var handshake = context.Features.Get<ITlsHandshakeFeature>()!;
            return $"{context.Connection.ClientCertificate?.Subject} {handshake.Protocol} {handshake.HostName} {Encoding.ASCII.GetString(context.Features.Get<ITlsApplicationProtocolFeature>()!.ApplicationProtocol.Span)}";
        }
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
        {
            https.ServerCertificateSelector = (_, _) => certificates.Servers.Own;
            https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            https.AllowAnyClientCertificate();
        }).Protocols = AllOf(server))), app => app.Run(context =>
        {
            context.Response.ContentLength = 0;
            if (context.Request.Path == "/later")
                context.Response.OnCompleted(async () =>
                {
                    await Task.Delay(30);
                    told.Enqueue("completed " + Said(context));
                });
            return Task.CompletedTask;
        }));
        using IDisposable listens = app.Services.GetRequiredService<System.Diagnostics.DiagnosticListener>().Subscribe(new Ends(context => told.Enqueue("ended " + Said(context)))!);
        const int Rounds = 20;
        string[] names = ["a.example.org", "b.example.org"], who = ["friend", "self"];
        for (int i = 0; i < Rounds; i++)
        {
            Assert.StartsWith("Tls13 h2 CN=own: 200 ", TlsVisitor.Visit(port, names[i % 2], mine: certificates.Clients.All[who[i % 2]], path: "/later"));
            Assert.StartsWith("Tls12 http/1.1 CN=own: 200 ", TlsVisitor.Visit(port, names[1 - i % 2], "http/1.1", SslProtocols.Tls12, certificates.Clients.All[who[1 - i % 2]]));
            if (server != "kestrel")
                Assert.StartsWith("Tls13 h3 CN=own: 200 ", Http3Visitor.Visit(port, names[i % 2], certificates.Clients.All[who[1 - i % 2]], path: "/later"));
        }
        await AspNetCoreEndpointsTests.Until("every request has ended", () => told.Count == (server == "kestrel" ? 3 : 5) * Rounds);
        IEnumerable<string> expected = Enumerable.Range(0, Rounds).SelectMany(i => new[]
        {
            $"completed CN={who[i % 2]} Tls13 {names[i % 2]} h2", $"ended CN={who[i % 2]} Tls13 {names[i % 2]} h2", $"ended CN={who[1 - i % 2]} Tls12 {names[1 - i % 2]} http/1.1",
        }.Concat(server == "kestrel" ? [] : [$"completed CN={who[1 - i % 2]} Tls13 {names[i % 2]} h3", $"ended CN={who[1 - i % 2]} Tls13 {names[i % 2]} h3"]));
        Assert.Equal(expected.Order(StringComparer.Ordinal), told.Order(StringComparer.Ordinal));
    }

    /// <summary>Hears of each request's end from hosting, behind its answer.</summary>
    /// <param name="end">Called with its HttpContext.</param>
    private sealed class Ends(Action<HttpContext> end) : IObserver<KeyValuePair<string, object>>
    {
        /// <inheritdoc/>
        public void OnNext(KeyValuePair<string, object> value)
        {
            if (value.Key == "Microsoft.AspNetCore.Hosting.EndRequest")
                end((HttpContext)value.Value.GetType().GetProperty("httpContext")!.GetValue(value.Value)!);
        }

        /// <inheritdoc/>
        public void OnError(Exception error) { }

        /// <inheritdoc/>
        public void OnCompleted() { }
    }

    /// <summary>What an app has kept of a connection's TLS goes on telling it when the connection is gone, though the server serves others with the same memory by then. (On Kestrel it does for who has asked before: what has
    /// not been asked for goes with the connection there.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WhatIsKeptOfItGoesOnTellingIt()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        var kept = new ConcurrentQueue<(ITlsConnectionFeature Client, ITlsHandshakeFeature Handshake)>();
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
        {
            https.ServerCertificateSelector = (_, _) => certificates.Servers.Own;
            https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            https.AllowAnyClientCertificate();
        }).Protocols = HttpProtocols.Http1AndHttp2AndHttp3)), app => app.Run(context =>
        {
            kept.Enqueue((context.Features.Get<ITlsConnectionFeature>()!, context.Features.Get<ITlsHandshakeFeature>()!));
            context.Response.ContentLength = 0;
            return Task.CompletedTask;
        }));
        string[] who = ["friend", "self", "rsa"];
        foreach (string one in who)
            Assert.StartsWith("Tls13 h2 CN=own: 200 ", TlsVisitor.Visit(port, one + ".example", mine: certificates.Clients.All[one]));
        foreach (string one in who)
            Assert.StartsWith("Tls13 h3 CN=own: 200 ", Http3Visitor.Visit(port, one + ".example", certificates.Clients.All[one]));
        Assert.Equal([.. who.Concat(who).Select(static one => $"CN={one} {one}.example")], kept.Select(static of => $"{of.Client.ClientCertificate?.Subject} {of.Handshake.HostName}"));
    }

    // ---- sessions ----------------------------------------------------------------------------------------------

    /// <summary>
    /// A client is judged with every connection, whether TLS knows it from before or not: .NET's client comes back three times over each version, and the callback is asked each time, and each request finds the certificate.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task EachConnectionIsJudged(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1), judged = 0;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port, ClientCertificateMode.RequireCertificate, (certificate, _, _) =>
        {
            Interlocked.Increment(ref judged);
            return certificate.Subject == "CN=friend";
        }), Tell);
        foreach (SslProtocols version in new[] { SslProtocols.Tls13, SslProtocols.Tls12 })
        {
            judged = 0;
            for (int i = 1; i <= 3; i++)
            {
                Assert.StartsWith($"{version} h2 CN=own: 200 CN=friend, whoever asks", TlsVisitor.Visit(port, versions: version, mine: certificates.Clients.All["friend"]));
                Assert.Equal(i, Volatile.Read(ref judged));
            }
        }
    }

    /// <summary>
    /// Who shows a certificate gets no ticket to go on with its session, over either version, for a ticket lets a client in unasked; who shows none, where that is allowed, gets one and goes on with it. Where a certificate is asked for a
    /// ticket from before, of an endpoint that did not ask, opens nothing.
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SslProtocols.Tls13)]
    [InlineData(SslProtocols.Tls12)]
    public async Task OnlyWhoShowsNoCertificateGoesOnWithItsSession(SslProtocols version)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(2);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => builder.WebHost.ConfigureKestrel(o =>
        {
            foreach ((int offset, ClientCertificateMode mode) in new[] { (0, ClientCertificateMode.AllowCertificate), (1, ClientCertificateMode.RequireCertificate) })
                o.Listen(IPAddress.Loopback, port + offset, listen => listen.UseHttps(certificates.Servers.Own, https =>
                {
                    (https.SslProtocols, https.ClientCertificateMode) = (version, mode);
                    https.AllowAnyClientCertificate();
                }));
        }), Tell);
        using var world = new TlsTickets();
        world.UseRealTime();
        TlsInteropTests.Credential mine = TlsClientTests.Credential("p384");
        byte[] session = Came(0, null, null, isResumed: false)!;
        Assert.NotNull(session);
        Assert.NotNull(Came(0, null, session, isResumed: true));
        Assert.Null(Came(0, mine, null, isResumed: false));
        Assert.Null(Came(1, mine, null, isResumed: false));
        // The endpoint that has to have a certificate gives no tickets and takes none.
        using var client = new HttpsWire(port + 1, ["http/1.1"], world, session);
        Assert.True(client.Pump(static wire => wire.Alert is not null), "let in with a ticket of another endpoint's");
        Assert.Equal(version == SslProtocols.Tls13 ? 116u : 40u, client.Alert);

        // One connection: a request and its answer; the session that it leaves behind.
        byte[]? Came(int offset, TlsInteropTests.Credential? shown, byte[]? with, bool isResumed)
        {
            using var client = new HttpsWire(port + offset, ["http/1.1"], world, with, credential: shown);
            Assert.True(client.Pump(static wire => wire.ConnectedFlags is not null), $"no handshake: alert {client.Alert}");
            Assert.Equal(isResumed, (client.ConnectedFlags & TlsEngine.EventResumed) != 0);
            client.Write("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            Assert.True(client.Pump(static wire => wire.Text.Contains("whoever asks")), "no answer");
            Assert.Equal(shown is null, client.Text.Contains("nobody, whoever asks"));
            Assert.Equal(version == SslProtocols.Tls13 ? 0x0304 : 0x0303, client.Tls.Version());
            return client.Tls.Sessions.FirstOrDefault();
        }
    }

    /// <summary>
    /// A client that comes again is judged again, and here by all that it sends, for it does its whole handshake each time: an app whose clients' certificates are of a root of its own lets it in each time. Kestrel lets it go on with
    /// its session, which holds the client's certificate and nothing of what it sent beside it: the callback finds no issuer there, and a chain to the app's root cannot be built any more. (So Kestrel is visited twice alone: a session
    /// is used up by who is refused with it, and the third visit is whatever .NET's client has left.)
    /// </summary>
    /// <param name="version">The version of TLS.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SslProtocols.Tls13)]
    [InlineData(SslProtocols.Tls12)]
    public async Task WhoComesAgainIsJudgedByAllThatItSends(SslProtocols version)
    {
        Platform.RequireLinuxX64();
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            int port = AspNetCoreApp.FreePorts(1);
            var asked = new Asked(certificates);
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port, judge: asked.Judge((certificate, chain, _) => IsOf(certificate, chain!, certificates.Clients.Root))), Tell);
            for (int i = 0; i < (server == "httpasm" ? 4 : 2); i++)
            {
                string saw = TlsVisitor.Visit(port, "again.example.org", versions: version, mine: certificates.Clients.All["friend"], resumes: true), question = asked.Taken();
                bool isWhole = server == "httpasm" || i == 0;
                Assert.Equal((server, i, isWhole), (server, i, saw == $"{version} h2 CN=own: 200 CN=friend, whoever asks, over {version} and 'h2' in HTTP/2"));
                Assert.Contains(isWhole ? "beside it CN=their middle," : "beside it ,", question);
                Assert.DoesNotContain(" / ", question);
            }
        }
    }

    // ---- over HTTP/3 -------------------------------------------------------------------------------------------

    /// <summary>
    /// Whoever is refused over HTTP/3 hears why by the alerts that it would hear over TLS 1.3 on TCP, each as the code that its connection is closed with (RFC 9001 4.8); and the log says the same of it.
    /// </summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task WhoIsRefusedOverHttp3IsToldWhyToo(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => Ask(builder, port, ClientCertificateMode.RequireCertificate, (certificate, chain, _) =>
        {
            bool isInOrder = IsOf(certificate, chain!, certificates.Clients.Root);
            return certificate.Subject switch { "CN=rsa" => Fail(), "CN=anybody" => false, _ => isInOrder };
        }, HttpProtocols.Http3), Tell);
        foreach ((string who, uint why) in new (string, uint)[]
        {
            // (unknown_ca, certificate_expired, bad_certificate, internal_error, certificate_required.)
            ("friend alone", 48), ("self", 48), ("late", 45), ("early", 45), ("server", 42), ("anybody", 42), ("rsa", 80), ("nobody", 116),
        })
        {
            using Http3Visitor visitor = Http3Visitor.Connect(port, mine: certificates.Clients.All[who]);
            Assert.Equal((who, "closed", (uint?)why), (who, visitor.Get(), visitor.Alert));
        }
        Assert.StartsWith("Tls13 h3 CN=own: 200 CN=friend,", Http3Visitor.Visit(port, mine: certificates.Clients.All["friend"]));
        Journal.Line failure = Assert.Single(app.Journal.Lines, static line => line.Level >= LogLevel.Warning);
        Assert.Equal((LogLevel.Error, $"https://127.0.0.1:{port}: a client's certificate could not be judged, or the ClientCertificateValidation failed; the client was refused.", "mine"), (failure.Level, failure.Text, failure.Error?.Message));
        Assert.Equal(6, app.Journal.Lines.Count(static line => line.Level == LogLevel.Debug && line.Text.Contains("a client's certificate was refused")));
    }

    /// <summary>
    /// Every request of an HTTP/3 connection finds the same object for its client's certificate, those that run at once too: the one that the callback was asked about, once. An app's own certificate for one request is that request's alone.
    /// </summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task EveryRequestOfAnHttp3ConnectionFindsTheSameCertificate(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        var judged = new ConcurrentQueue<X509Certificate2>();
        var found = new ConcurrentQueue<X509Certificate2?>();
        using var all = new CountdownEvent(20);
        X509Certificate2 other = certificates.Clients.All["self"]!.TargetCertificate;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => Ask(builder, port, judge: (certificate, _, _) =>
        {
            judged.Enqueue(certificate);
            return true;
        }, protocols: HttpProtocols.Http3), app => app.Run(async context =>
        {
            if (context.Request.Path == "/set")
                context.Connection.ClientCertificate = other;
            found.Enqueue(context.Connection.ClientCertificate);
            if (context.Request.Path == "/together")
            {
                all.Signal();
                while (!all.IsSet)
                    await Task.Delay(1);
                found.Enqueue(await context.Connection.GetClientCertificateAsync());
            }
            context.Response.ContentLength = 0;
        }));
        using Http3Visitor visitor = Http3Visitor.Connect(port, mine: certificates.Clients.All["friend"]);
        ulong[] asked = [.. Enumerable.Range(0, 20).Select(_ => visitor.Wire.Send(H3Client.Request("GET", "/together")))];
        Assert.All(asked, stream => Assert.Equal(200, visitor.Wire.Await(stream, 20_000).Code));
        foreach (string path in new[] { "/set", "/" })
            Assert.Equal("200 ", visitor.Get(path));
        Assert.Equal([.. Enumerable.Repeat(Assert.Single(judged), 40), other, judged.Single()], found.ToArray());
    }

    /// <summary>
    /// Over HTTP/3, too, only who shows no certificate, where that is allowed, gets a ticket and goes on with its session; who shows one is judged with each connection. A ticket of an endpoint that did not ask opens nothing where one is
    /// asked for.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task OnlyWhoShowsNoCertificateGoesOnWithItsSessionOverHttp3()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(2), judged = 0;
        bool Count(X509Certificate2 certificate, X509Chain? chain, SslPolicyErrors errors) => Interlocked.Increment(ref judged) > 0;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            Ask(builder, port, ClientCertificateMode.AllowCertificate, Count, HttpProtocols.Http3);
            Ask(builder, port + 1, ClientCertificateMode.RequireCertificate, Count, HttpProtocols.Http3);
        }, Tell);
        using var world = new QuicWorld();
        world.Tickets.UseRealTime();
        List<byte[]> sessions = Came(0, null, null, isResumed: false);
        Assert.NotEmpty(sessions);
        Came(0, null, sessions[0], isResumed: true);
        for (int i = 1; i <= 3; i++)
        {
            Assert.Empty(Came(i % 2, "friend", null, isResumed: false));
            Assert.Equal(i, Volatile.Read(ref judged));
        }
        using Http3Visitor visitor = Http3Visitor.Connect(port + 1, world: world, session: sessions[0]);
        Assert.Equal((false, "closed", (uint?)116), (visitor.IsResumed, visitor.Get(), visitor.Alert));

        // One connection: two requests and their answers, behind the second of which every ticket has come; the sessions that it leaves behind.
        List<byte[]> Came(int offset, string? who, byte[]? with, bool isResumed)
        {
            using Http3Visitor visitor = Http3Visitor.Connect(port + offset, mine: who is null ? null : certificates.Clients.All[who], world: world, session: with);
            Assert.Equal(isResumed, visitor.IsResumed);
            for (int i = 0; i < 2; i++)
                Assert.StartsWith($"200 {(who is null ? "nobody" : $"CN={who}")}, whoever asks", visitor.Get());
            return [.. visitor.Sessions];
        }
    }

    /// <summary>
    /// While clients over HTTP/3 are being judged the others are served, over either transport and by the same workers. Their connections live on meanwhile, longer than a datagram is waited for, and their requests are answered behind the
    /// callback's word.
    /// </summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task OthersAreServedWhileAClientOverHttp3IsJudged(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        using var goOn = new ManualResetEventSlim();
        using var asked = new SemaphoreSlim(0);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => Ask(builder, port, judge: (_, _, _) =>
        {
            asked.Release();
            return goOn.Wait(TimeSpan.FromSeconds(60));
        }, protocols: HttpProtocols.Http1AndHttp2AndHttp3), Tell);
        Task<string>[] waiting = [.. Enumerable.Range(0, 3).Select(_ => Task.Factory.StartNew(() => Http3Visitor.Visit(port, mine: certificates.Clients.All["friend"]), Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default))];
        try
        {
            foreach (Task _ in waiting)
                Assert.True(await asked.WaitAsync(20_000, Ct), "nobody was asked");
            long began = Environment.TickCount64;
            for (int i = 0; i < 20 || Environment.TickCount64 - began < 1_500; i++)
                Assert.StartsWith($"Tls13 {(i % 2 == 0 ? "h2" : "h3")} CN=own: 200 nobody, whoever asks", i % 2 == 0 ? TlsVisitor.Visit(port) : Http3Visitor.Visit(port));
            Assert.All(waiting, static one => Assert.False(one.IsCompleted));
        }
        finally
        {
            goOn.Set();
        }
        Assert.All(await Task.WhenAll(waiting), static saw => Assert.StartsWith("Tls13 h3 CN=own: 200 CN=friend, whoever asks", saw));
    }

    /// <summary>A client over HTTP/3 may be gone before it is judged, whichever way the judge goes then: the server serves on, and nothing is left of the client. One that goes without a word is gone with the server at the latest.</summary>
    /// <param name="isLetIn">What the callback says.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClientOverHttp3MayGoWhileItIsJudged(bool isLetIn)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        using var goOn = new SemaphoreSlim(0);
        using var asked = new SemaphoreSlim(0);
        var clients = new ConcurrentQueue<WeakReference>();
        await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => Ask(builder, port, judge: (certificate, _, _) =>
        {
            clients.Enqueue(new WeakReference(certificate));
            asked.Release();
            Assert.True(goOn.Wait(TimeSpan.FromSeconds(60)));
            return isLetIn;
        }, protocols: HttpProtocols.Http3), Tell))
        {
            NativeServer server = Assert.Single(((HttpAsmServer)app.Services.GetRequiredService<IServer>()).Servers);
            for (int i = 0; i < 6; i++)
            {
                Http3Visitor visitor = Http3Visitor.Connect(port, mine: certificates.Clients.All["friend"]);
                visitor.Wire.Send(H3Client.Request("GET", "/"));
                visitor.Wire.Quic.Flush();
                Assert.True(await asked.WaitAsync(20_000, Ct), "nobody was asked");
                Assert.Equal(1, server.Tls!.Judging);
                visitor.Wire.LeaveOpen = i == 5;                            // (the last says no goodbye)
                visitor.Dispose();
                goOn.Release();
                await AspNetCoreEndpointsTests.Until("the client is judged", () => server.Tls!.Judging == 0);
                if (i == 4)
                    await Gone(clients, 5);
            }
            goOn.Release();
            Assert.Equal(isLetIn, Http3Visitor.Visit(port, mine: certificates.Clients.All["friend"]).StartsWith("Tls13 h3 CN=own: 200 CN=friend", StringComparison.Ordinal));
        }
        await Gone(clients, 7);
    }

    // ---- judging takes time ------------------------------------------------------------------------------------

    /// <summary>While clients are being judged the others are served, by the same workers: the app's callback may ask a database, and nobody but its client waits for it.</summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task OthersAreServedWhileAClientIsJudged(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        using var goOn = new ManualResetEventSlim();
        using var asked = new SemaphoreSlim(0);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => Ask(builder, port, judge: (_, _, _) =>
        {
            asked.Release();
            return goOn.Wait(TimeSpan.FromSeconds(60));
        }), Tell);
        Task<string>[] waiting = [.. Enumerable.Range(0, 3).Select(i => Task.Factory.StartNew(() => TlsVisitor.Visit(port, versions: i == 0 ? SslProtocols.Tls12 : SslProtocols.Tls13, mine: certificates.Clients.All["friend"]),
            Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default))];
        try
        {
            foreach (Task _ in waiting)
                Assert.True(await asked.WaitAsync(20_000, Ct), "nobody was asked");
            // (Twenty connections over two workers: some of them are on each.)
            for (int i = 0; i < 20; i++)
                Assert.StartsWith("Tls13 h2 CN=own: 200 nobody, whoever asks", TlsVisitor.Visit(port));
            Assert.All(waiting, static one => Assert.False(one.IsCompleted));
        }
        finally
        {
            goOn.Set();
        }
        foreach ((string saw, int i) in (await Task.WhenAll(waiting)).Select(static (saw, i) => (saw, i)))
            Assert.StartsWith($"{(i == 0 ? "Tls12" : "Tls13")} h2 CN=own: 200 CN=friend, whoever asks", saw);
    }

    /// <summary>Clients that come all at once are each judged by themselves: every one gets its own certificate's answer, and who may not come in does not.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ManyClientsAreJudgedAtOnce(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        string[] who = [.. ClientsCertificates.Names];
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port, judge: (certificate, chain, _) =>
        {
            Thread.Sleep(2);
            return IsOf(certificate, chain!, certificates.Clients.Root);
        }, protocols: AllOf(server)), Tell);
        bool IsOverQuic(int i) => server != "kestrel" && i % 4 == 1;
        // (Each on a thread of its own: they wait where they are, and the callback needs the pool's threads.)
        string[] seen = await Task.WhenAll(Enumerable.Range(0, 220).Select(i => Task.Factory.StartNew(() => IsOverQuic(i) ? Http3Visitor.Visit(port, mine: certificates.Clients.All[who[i % who.Length]])
            : TlsVisitor.Visit(port, protocols: i % 3 == 0 ? "http/1.1" : "h2", versions: i % 5 == 0 ? SslProtocols.Tls12 : SslProtocols.None, mine: certificates.Clients.All[who[i % who.Length]]),
            Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default)));
        string[] inOrder = InOrder.Split(", ");
        for (int i = 0; i < seen.Length; i++)
        {
            string one = who[i % who.Length];
            if (one == "nobody" || inOrder.Contains(one))
                Assert.StartsWith($"{(IsOverQuic(i) ? "Tls13 h3" : $"{(i % 5 == 0 ? "Tls12" : "Tls13")} {(i % 3 == 0 ? "http/1.1" : "h2")}")} CN=own: 200 {(one == "nobody" ? one : $"CN={one}")}, whoever asks", seen[i]);
            else
                Assert.True(seen[i] == "no handshake" || seen[i].EndsWith(": closed", StringComparison.Ordinal), $"{one}: {seen[i]}");
        }
    }

    /// <summary>A client may be gone before it is judged, whichever way the judge goes then: the server serves on, and nothing is left of the client.</summary>
    /// <param name="isLetIn">What the callback says.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClientMayGoWhileItIsJudged(bool isLetIn)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        using var goOn = new SemaphoreSlim(0);
        using var asked = new SemaphoreSlim(0);
        var clients = new ConcurrentQueue<WeakReference>();
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => Ask(builder, port, judge: (certificate, _, _) =>
        {
            clients.Enqueue(new WeakReference(certificate));
            asked.Release();
            Assert.True(goOn.Wait(TimeSpan.FromSeconds(60)));
            return isLetIn;
        }), Tell);
        NativeServer server = Assert.Single(((HttpAsmServer)app.Services.GetRequiredService<IServer>()).Servers);
        for (int i = 0; i < 6; i++)
        {
            // (Over TLS 1.3 the handshake is over for the client by then. Over 1.2 it waits in it, so its socket is taken away.)
            if (i % 2 == 0)
            {
                TlsVisitor visitor = TlsVisitor.Connect(port, versions: SslProtocols.Tls13, mine: certificates.Clients.All["friend"]);
                Assert.True(await asked.WaitAsync(20_000, Ct), "nobody was asked");
                Assert.Equal(1, server.Tls!.Judging);
                visitor.Dispose();
            }
            else
            {
                using var socket = new System.Net.Sockets.TcpClient();
                await socket.ConnectAsync(IPAddress.Loopback, port, Ct);
                var tls = new SslStream(socket.GetStream());
                Task handshake = tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost", EnabledSslProtocols = SslProtocols.Tls12, ClientCertificateContext = certificates.Clients.All["friend"], RemoteCertificateValidationCallback = static (_, _, _, _) => true,
                }, Ct);
                Assert.True(await asked.WaitAsync(20_000, Ct), "nobody was asked");
                socket.Client.LingerState = new(true, 0);       // (a reset, not a goodbye)
                socket.Close();
                await Assert.ThrowsAnyAsync<Exception>(() => handshake);
            }
            goOn.Release();
            await AspNetCoreEndpointsTests.Until("the client is judged", () => server.Tls!.Judging == 0);
        }
        goOn.Release();
        string next = TlsVisitor.Visit(port, mine: certificates.Clients.All["friend"]);
        Assert.Equal(isLetIn, next.StartsWith("Tls13 h2 CN=own: 200 CN=friend", StringComparison.Ordinal));
        await Gone(clients, 7);
    }

    /// <summary>Waits until nobody has the clients' certificates any more.</summary>
    /// <param name="clients">The certificates.</param>
    /// <param name="count">How many there have to be.</param>
    /// <returns>The wait.</returns>
    private static async Task Gone(ConcurrentQueue<WeakReference> clients, int count)
    {
        Assert.Equal(count, clients.Count);
        await AspNetCoreEndpointsTests.Until("the clients' certificates are gone", () =>
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            return clients.All(static client => !client.IsAlive);
        });
    }

    /// <summary>What is kept of a client goes with its connection, whoever closes it, and with the server at the latest. (.NET's collector says so: the library holds on to it by a handle, and one that nobody frees is there for good.)</summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task WhatIsKeptOfAClientGoesWithItsConnection(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        var clients = new ConcurrentQueue<WeakReference>();
        AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => Ask(builder, port, judge: (certificate, _, _) =>
        {
            clients.Enqueue(new WeakReference(certificate));
            return certificate.Subject != "CN=self";
        }, protocols: HttpProtocols.Http1AndHttp2AndHttp3), Tell);
        TlsVisitor? open = null;
        Http3Visitor? openOverQuic = null;
        try
        {
            for (int i = 0; i < 30; i++)
                if (i % 4 == 1)
                    Http3Visitor.Visit(port, mine: certificates.Clients.All[i % 5 == 0 ? "self" : "friend"]);
                else
                    TlsVisitor.Visit(port, protocols: i % 2 == 0 ? "h2" : "http/1.1", versions: i % 3 == 0 ? SslProtocols.Tls12 : SslProtocols.Tls13, mine: certificates.Clients.All[i % 5 == 0 ? "self" : "friend"]);
            await Gone(clients, 30);
            // One over each transport that stays: it is there for as long as its connection, and goes with the server.
            open = TlsVisitor.Connect(port, protocols: "http/1.1", mine: certificates.Clients.All["friend"]);
            Assert.StartsWith("200 CN=friend", Got(open));
            openOverQuic = Http3Visitor.Connect(port, mine: certificates.Clients.All["friend"]);
            Assert.StartsWith("200 CN=friend", openOverQuic.Get());
            GC.Collect();
            GC.WaitForPendingFinalizers();
            Assert.Equal([true, true], clients.Skip(30).Select(static client => client.IsAlive));
        }
        finally
        {
            await app.DisposeAsync();
        }
        app = null!;
        await Gone(clients, 32);
        open.Dispose();
        openOverQuic.Dispose();

        // A request on a connection that stays open.
        static string Got(TlsVisitor visitor)
        {
            RawConnection client = visitor.Http1();
            client.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            RawResponse answer = client.ReadResponse();
            return $"{answer.Status} {answer.Text}";
        }
    }

    /// <summary>
    /// A connection whose client showed a certificate holds no more of the library's memory, once it rests, than any other: the server takes the certificate with it into .NET's, and has the library forget what came. (That would be some
    /// 68 KiB a connection.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WhoShowsACertificateHoldsNoMoreOfTheLibrarysMemory()
    {
        Platform.RequireLinuxX64();
        const int connections = 40;
        long asks = await Held(ClientCertificateMode.RequireCertificate), asksNobody = await Held(ClientCertificateMode.NoCertificate);
        Assert.InRange(asks - asksNobody, -1_024, 1_024);

        // What a resting connection holds. (The clients are OpenSSL's, which nobody counts here.)
        async Task<long> Held(ClientCertificateMode mode)
        {
            int port = AspNetCoreApp.FreePorts(1);
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm-inlined", builder => Ask(builder, port, mode), Tell);
            using var heap = new OwnHeap();
            long before = heap.InUse;
            var clients = new List<TlsVisitor>();
            try
            {
                for (int i = 0; i < connections; i++)
                {
                    clients.Add(TlsVisitor.Connect(port, versions: SslProtocols.Tls13, mine: certificates.Clients.All["friend"], protocols: "http/1.1"));
                    RawConnection client = clients[i].Http1();
                    client.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
                    Assert.StartsWith(mode == ClientCertificateMode.NoCertificate ? "nobody" : "CN=friend", client.ReadResponse().Text);
                }
                long last = 0;
                var still = System.Diagnostics.Stopwatch.StartNew();
                await AspNetCoreEndpointsTests.Until("the library's memory is at rest", () =>
                {
                    if (heap.InUse is var now && now != last)
                    {
                        last = now;
                        still.Restart();
                    }
                    return still.ElapsedMilliseconds > 2_000;           // (a worker keeps the buffers that nobody needs for a second)
                });
                return (last - before) / connections;
            }
            finally
            {
                clients.ForEach(static client => client.Dispose());
            }
        }
    }

    // ---- the callback's own ------------------------------------------------------------------------------------

    /// <summary>
    /// Whatever a callback has seen it may keep, and what it adds to a chain stays its own: an app that gives every chain the same certificate, as an issuer that its clients do not send, finds it whole with each of them, and one that writes
    /// down the chains reads them when the clients are gone.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task WhatACallbackHasSeenStaysWhole(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        using X509Certificate2 middle = X509CertificateLoader.LoadCertificate(certificates.Clients.Middle.RawData);
        var seen = new ConcurrentQueue<X509Certificate2>();
        await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => Ask(builder, port, ClientCertificateMode.RequireCertificate, (certificate, chain, _) =>
        {
            chain!.ChainPolicy.ExtraStore.Add(middle);
            bool isInOrder = IsOf(certificate, chain, certificates.Clients.Root);
            foreach (X509Certificate2 one in chain.ChainElements.Select(static element => element.Certificate).Concat(chain.ChainPolicy.ExtraStore))
                seen.Enqueue(one);
            return isInOrder;
        }), Tell))
            for (int i = 0; i < 3; i++)
                Assert.StartsWith("Tls13 h2 CN=own: 200 CN=friend", TlsVisitor.Visit(port, mine: certificates.Clients.All[i == 2 ? "friend" : "friend alone"]));
        // Each time the three of the chain, and beside it the app's own; the last client sent that one as well.
        string[] three = ["CN=friend", "CN=their middle", "CN=their root"], one = [.. three, "CN=their middle"];
        Assert.Equal([.. one, .. one, .. one, "CN=their middle"], seen.Select(static certificate => certificate.Handle == IntPtr.Zero ? "gone" : certificate.Subject));
    }

    /// <summary>What the app's settings say of certificates is asked with each client: an app that gives the callback another meaning while it runs gets it at once, as on Kestrel.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ACallbackMayBeReplacedWhileTheAppRuns(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        HttpsConnectionAdapterOptions? settings = null;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.Servers.Own, https =>
        {
            settings = https;
            https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            https.AllowAnyClientCertificate();
        }))), Tell);
        Assert.Contains(": 200 CN=self", TlsVisitor.Visit(port, mine: certificates.Clients.All["self"]));
        settings!.ClientCertificateValidation = static (certificate, _, _) => certificate.Subject == "CN=friend";
        Assert.DoesNotContain("200", TlsVisitor.Visit(port, mine: certificates.Clients.All["self"]));
        Assert.Contains(": 200 CN=friend", TlsVisitor.Visit(port, mine: certificates.Clients.All["friend"]));
        settings.ClientCertificateValidation = null;
        Assert.DoesNotContain("200", TlsVisitor.Visit(port, mine: certificates.Clients.All["friend"]));
    }

    // ---- the end -----------------------------------------------------------------------------------------------

    /// <summary>An app that has stopped leaves nothing of its endpoint behind: its settings, with the callbacks and all that they hold on to, are gone with it. A process that starts one app after another, as a suite of tests does, would fill up else.</summary>
    /// <param name="selects">Whether a callback chooses the endpoint's certificates, too.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnAppThatStoppedLeavesNothingOfItsEndpoint(bool selects)
    {
        Platform.RequireLinuxX64();
        WeakReference settings = await Settings(this, selects);
        await AspNetCoreEndpointsTests.Until("the endpoint's settings are gone", () =>
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            return !settings.IsAlive;
        });

        // An app from its start to its end, and what is known of its settings behind it. (Of its own, so that nothing here holds on to them.)
        [MethodImpl(MethodImplOptions.NoInlining)]
        static async Task<WeakReference> Settings(AspNetCoreClientCertificatesTests test, bool selects)
        {
            int port = AspNetCoreApp.FreePorts(1);
            WeakReference? seen = null;
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
            {
                https.ServerCertificate = selects ? null : test.Own;
                https.ServerCertificateSelector = selects ? (_, _) => test.Own : null;
                https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                https.AllowAnyClientCertificate();
                seen = new WeakReference(https);
            }))), Tell);
            Assert.Contains(": 200 CN=friend", TlsVisitor.Visit(port, mine: test.Friend));
            Assert.True(seen!.IsAlive);
            return seen;
        }
    }

    /// <summary>
    /// A stop waits for a client that is being judged, as it does for a request: the app's services are there until its callback is through with them. The library itself gives up on it after five seconds, and the server does not.
    /// (The free of the server's memory, which comes behind the stop, waits as well. Here it has no patience, for the stop alone is to hold the app.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AStopWaitsForTheJudge()
    {
        Platform.RequireLinuxX64();
        TimeSpan patience = NativeServer.Patience;
        NativeServer.Patience = TimeSpan.FromMilliseconds(100);
        using var _ = new AspNetCoreFlowTests.Restore(() => NativeServer.Patience = patience);
        int port = AspNetCoreApp.FreePorts(1);
        using var goOn = new ManualResetEventSlim();
        using var asked = new SemaphoreSlim(0);
        var told = new ConcurrentQueue<string>();
        await using WebApplication app = AspNetCoreApp.Build("httpasm", builder => Ask(builder, port, judge: (_, _, _) =>
        {
            asked.Release();
            goOn.Wait(TimeSpan.FromSeconds(60));
            told.Enqueue("judged");
            return true;
        }), Tell, new Journal());
        await app.StartAsync(Ct);
        Task<string> client = Task.Factory.StartNew(() => TlsVisitor.Visit(port, mine: certificates.Clients.All["friend"]), Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        Assert.True(await asked.WaitAsync(20_000, Ct), "nobody was asked");
        Task stop = Stopped();
        await Task.Delay(6_000, Ct);
        Assert.False(stop.IsCompleted);
        goOn.Set();
        await stop.WaitAsync(TimeSpan.FromSeconds(20), Ct);
        Assert.Equal(["judged", "stopped"], told);
        await client.WaitAsync(TimeSpan.FromSeconds(20), Ct);

        async Task Stopped()
        {
            await app.StopAsync(Ct);
            told.Enqueue("stopped");
        }
    }

    /// <summary>
    /// A callback that never ends does not hold up the end of the app: the server's memory stays where it is for its sake, and the log says so. When it ends after all, its answer hurts nobody.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ACallbackThatNeverEndsHoldsTheMemoryAndNotTheApp()
    {
        Platform.RequireLinuxX64();
        TimeSpan patience = NativeServer.Patience;
        NativeServer.Patience = TimeSpan.FromMilliseconds(100);
        int port = AspNetCoreApp.FreePorts(1);
        using var goOn = new ManualResetEventSlim();
        using var asked = new SemaphoreSlim(0);
        var journal = new Journal();
        try
        {
            NativeServer server;
            await using (WebApplication app = AspNetCoreApp.Build("httpasm", builder => Ask(builder, port, judge: (_, _, _) =>
            {
                asked.Release();
                goOn.Wait(TimeSpan.FromSeconds(60));
                return true;
            }), Tell, journal))
            {
                await app.StartAsync(Ct);
                server = Assert.Single(((HttpAsmServer)app.Services.GetRequiredService<IServer>()).Servers);
                Task<string> client = Task.Factory.StartNew(() => TlsVisitor.Visit(port, mine: certificates.Clients.All["friend"]), Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                Assert.True(await asked.WaitAsync(20_000, Ct), "nobody was asked");
                using var limit = new CancellationTokenSource(50);
                await app.StopAsync(limit.Token).WaitAsync(TimeSpan.FromSeconds(20), Ct);
                Assert.EndsWith(": closed", await client);
            }
            Assert.Equal(1, server.Tls!.Judging);
            Assert.Contains(journal.Lines, static line => line.Level == LogLevel.Error && line.Text.StartsWith("0 requests were still running, and 1 clients' certificates were being judged, 0.1 seconds after the stop: the native server is left allocated", StringComparison.Ordinal));
            goOn.Set();
            await AspNetCoreEndpointsTests.Until("the callback has ended", () => server.Tls!.Judging == 0);
        }
        finally
        {
            goOn.Set();
            NativeServer.Patience = patience;
        }
    }
}

/// <summary>
/// The certificates of the clients that come to the tests' apps, and who issued them: a root that no machine trusts, and one between. Each says who it is in its subject.
/// </summary>
internal sealed class ClientsCertificates : IDisposable
{
    /// <summary>What a certificate says that it is for: clients.</summary>
    internal const string ForClients = "1.3.6.1.5.5.7.3.2";

    /// <summary>Likewise: servers.</summary>
    internal const string ForServers = "1.3.6.1.5.5.7.3.1";

    /// <summary>Who comes: <see cref="All"/>'s names, "nobody" with no certificate at all.</summary>
    internal static readonly string[] Names = ["nobody", "friend", "friend alone", "anybody", "server", "late", "early", "self", "rsa", "p384", "p521"];

    /// <summary>Makes them all.</summary>
    public ClientsCertificates()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Root = Issue("their root", null, null, -20, 20);
        Middle = Issue("their middle", Root, null, -19, 19);
        X509Certificate2 friend = Issue("friend");
        All = new()
        {
            ["nobody"] = null,
            ["friend"] = Shown(friend, Middle),
            ["friend alone"] = Shown(friend),
            ["anybody"] = Shown(Issue("anybody", Middle, null), Middle),
            ["server"] = Shown(Issue("server", Middle, ForServers), Middle),
            ["late"] = Shown(Issue("late", from: -10, to: -1), Middle),
            ["early"] = Shown(Issue("early", from: 1, to: 10), Middle),
            ["self"] = Shown(HttpsCertificates.Issue("self", Curve(), null, isIssuer: false, ForClients, now.AddDays(-1), now.AddDays(1))),
            ["rsa"] = Shown(Issue("rsa", key: RSA.Create(2048)), Middle),
            ["p384"] = Shown(Issue("p384", key: ECDsa.Create(ECCurve.NamedCurves.nistP384)), Middle),
            ["p521"] = Shown(Issue("p521", key: ECDsa.Create(ECCurve.NamedCurves.nistP521)), Middle),
        };

        X509Certificate2 Issue(string name, X509Certificate2? issuer = null, string? purpose = ForClients, int from = -10, int to = 10, AsymmetricAlgorithm? key = null)
        {
            // (The first two have no purpose and are issuers; all others are the middle one's.)
            bool isIssuer = name.StartsWith("their", StringComparison.Ordinal);
            return HttpsCertificates.Issue(name, key ?? Curve(), isIssuer ? issuer : Middle, isIssuer, purpose, now.AddDays(from), now.AddDays(to));
        }
        static ECDsa Curve() => ECDsa.Create(ECCurve.NamedCurves.nistP256);
    }

    /// <summary>"CN=their root": no client sends it.</summary>
    public X509Certificate2 Root { get; }

    /// <summary>"CN=their middle", issued by the root: who sends it is in order for who trusts that, and others are not.</summary>
    public X509Certificate2 Middle { get; }

    /// <summary>What each client shows, by its name: its own certificate, and the middle one behind it but for two of them. "server": it says that it is for servers. "late", "early": its time is over, or has not come. "self": it vouches for
    /// itself.</summary>
    public Dictionary<string, SslStreamCertificateContext?> All { get; }

    /// <summary>A certificate as a client shows it.</summary>
    /// <param name="certificate">The client's own, with its key.</param>
    /// <param name="behind">What it sends behind it.</param>
    /// <returns>Both, for .NET's client.</returns>
    internal static SslStreamCertificateContext Shown(X509Certificate2 certificate, params X509Certificate2[] behind) => SslStreamCertificateContext.Create(certificate, new X509Certificate2Collection(behind), offline: true);

    /// <summary>Lets go of them.</summary>
    public void Dispose()
    {
        foreach (SslStreamCertificateContext? shown in All.Values)
            shown?.TargetCertificate.Dispose();
        Middle.Dispose();
        Root.Dispose();
    }
}
