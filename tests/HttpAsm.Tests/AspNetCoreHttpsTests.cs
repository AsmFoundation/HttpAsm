using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// HTTPS as an ASP.NET Core app asks for it: every way to name a certificate, in code, in the configuration, for a URL, by the name that a client asks for, by a callback; which protocols and versions follow; and what
/// happens when any of it is wrong. Each way runs on Kestrel as well, with the same lines at the same port, and .NET's own client has to see the same of both: the certificate and those behind it, the version of TLS, the
/// protocol, the answer, or the same end.
/// </summary>
/// <remarks>
/// <para>Until 2026-12-31 the server had no HTTPS. The published 0.1.0-prerelease1 serves an endpoint that asks for it in the clear.</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificates, and the files of them.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreHttpsTests(AspNetCoreHttpsTests.Certificates certificates) : IClassFixture<AspNetCoreHttpsTests.Certificates>
{
    /// <summary>The certificates of this class' tests, made once.</summary>
    public sealed class Certificates : IDisposable
    {
        /// <summary>They themselves.</summary>
        internal HttpsCertificates All { get; } = new();

        /// <inheritdoc/>
        public void Dispose() => All.Dispose();
    }

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- every way to ask for it ---------------------------------------------------------------------------

    /// <summary>One client that comes to an app.</summary>
    /// <param name="Name">The name that it asks for; null: none.</param>
    /// <param name="Protocols">The protocols that it offers; empty: none.</param>
    /// <param name="Versions">Its versions of TLS; none: 1.2 and 1.3.</param>
    /// <param name="Offset">Which of the app's ports it comes to.</param>
    /// <param name="Address">Which of this machine's addresses.</param>
    private sealed record Client(string? Name = "localhost", string Protocols = "h2 http/1.1", SslProtocols Versions = SslProtocols.None, int Offset = 0, string Address = "127.0.0.1");

    /// <summary>Who comes to an app where nothing else is said: a browser, clients that speak less, one that speaks something else, and one that names the older protocol first.</summary>
    private static readonly Client[] s_clients =
    [
        new(), new(Protocols: "http/1.1"), new(Protocols: "h2"), new(Protocols: ""), new(Protocols: "spdy/3"), new(Protocols: "http/1.1 h2", Versions: SslProtocols.Tls13), new(Versions: SslProtocols.Tls12),
        new(Protocols: "", Versions: SslProtocols.Tls12),
    ];

    /// <summary>Clients that differ in the name that they ask for: every kind that "Sni" in a configuration tells apart.</summary>
    private static readonly Client[] s_names =
        [.. new[] { "a.example.org", "b.example.org", "x.a.example.org", "deep.x.a.example.org", "example.org", "A.Example.ORG", "other.test", "localhost", null }.Select(static name => new Client(name))];

    /// <summary>A way to ask for HTTPS.</summary>
    /// <param name="Say">Says it, for a first port of three free ones in a row.</param>
    /// <param name="Expected">What the first client sees then, as far as it matters: "Tls13 h2 CN=own". Or the exception that the start ends with, by its class: "InvalidOperationException". One of several: with "|" between.</param>
    /// <param name="Clients">Who comes; none: <see cref="s_clients"/>.</param>
    private sealed record Way(Action<WebApplicationBuilder, int, HttpsCertificates> Say, string Expected, params Client[] Clients);

    /// <summary>What an app says of Kestrel's options in <c>ConfigureKestrel</c>.</summary>
    /// <param name="builder">The app's builder.</param>
    /// <param name="configure">The callback.</param>
    private static void In(WebApplicationBuilder builder, Action<KestrelServerOptions> configure) => builder.WebHost.ConfigureKestrel(configure);

    /// <summary>A way that is said of one endpoint in code.</summary>
    /// <param name="use">Says it.</param>
    /// <param name="expected">As <see cref="Way.Expected"/>.</param>
    /// <param name="clients">Who comes; none: <see cref="s_clients"/>.</param>
    /// <returns>The way.</returns>
    private static Way Code(Action<ListenOptions, HttpsCertificates> use, string expected = "Tls13 h2 CN=own:", params Client[] clients) =>
        new((b, p, c) => In(b, o => o.Listen(IPAddress.Loopback, p, listen => use(listen, c))), expected, clients);

    /// <summary>A way that is said of the settings of one endpoint in code, whose certificate is "own".</summary>
    /// <param name="set">Says it.</param>
    /// <param name="expected">As <see cref="Way.Expected"/>.</param>
    /// <returns>The way.</returns>
    private static Way Set(Action<HttpsConnectionAdapterOptions, HttpsCertificates> set, string expected = "Tls13 h2 CN=own:") =>
        Code((listen, c) => listen.UseHttps(c.Own, https => set(https, c)), expected);

    /// <summary>A way that is said in the "Kestrel" section of the configuration.</summary>
    /// <param name="expected">As <see cref="Way.Expected"/>.</param>
    /// <param name="settings">Its settings, below "Kestrel": "{0}" stands for the port, "{1}" for the next one, "~" for the folder with the certificates' files.</param>
    /// <returns>The way.</returns>
    private static Way Configured(string expected, params (string Key, string Value)[] settings) => Configured(expected, [], settings);

    /// <summary>The same for clients of its own.</summary>
    /// <param name="expected">As <see cref="Way.Expected"/>.</param>
    /// <param name="clients">Who comes; none: <see cref="s_clients"/>.</param>
    /// <param name="settings">Its settings, as above.</param>
    /// <returns>The way.</returns>
    private static Way Configured(string expected, Client[] clients, params (string Key, string Value)[] settings) => new((b, p, c) =>
    {
        foreach ((string key, string value) in settings)
            b.Configuration["Kestrel:" + key] = value.Replace("{0}", p.ToString()).Replace("{1}", (p + 1).ToString()).Replace("~", c.Folder);
    }, expected, clients);

    /// <summary>One line of a configuration, for an https endpoint at the first port.</summary>
    private static readonly (string, string) s_url = ("Endpoints:Web:Url", "https://127.0.0.1:{0}");

    /// <summary>Its certificate, from a file.</summary>
    private static readonly (string, string) s_file = ("Endpoints:Web:Certificate:Path", "~/own.pfx"), s_password = ("Endpoints:Web:Certificate:Password", HttpsCertificates.Password);

    /// <summary>The certificate of every endpoint of a configuration that names none.</summary>
    private static readonly (string, string) s_default = ("Certificates:Default:Path", "~/own.pfx"), s_defaultPassword = ("Certificates:Default:Password", HttpsCertificates.Password);

    /// <summary>What an app without any certificate comes to: Kestrel takes the development certificate then, where the machine's user has one, and does not start where there is none. (.NET's SDK makes one as it runs for the
    /// first time.) Either way the two servers have to do the same.</summary>
    private const string Nobodys = "Tls13 h2 CN=localhost:|InvalidOperationException: ";

    /// <summary>A certificate for a name of the configuration's.</summary>
    /// <param name="name">The name.</param>
    /// <param name="file">The certificate's file, whose password is the usual one.</param>
    /// <returns>The lines.</returns>
    private static (string, string)[] Sni(string name, string file) => [($"Endpoints:Web:Sni:{name}:Certificate:Path", $"~/{file}"), ($"Endpoints:Web:Sni:{name}:Certificate:Password", HttpsCertificates.Password)];

    /// <summary>The ways, by name.</summary>
    private static readonly Dictionary<string, Way> s_ways = new()
    {
        // In code, by each of the calls.
        ["UseHttps(certificate)"] = Code((listen, c) => listen.UseHttps(c.Own)),
        ["UseHttps(certificate, configure)"] = Code((listen, c) => listen.UseHttps(c.Own, _ => { })),
        ["UseHttps(certificate, configure), which names another"] = Code((listen, c) => listen.UseHttps(c.Own, https => https.ServerCertificate = c.Other), "Tls13 h2 CN=other:"),
        ["UseHttps(configure)"] = Code((listen, c) => listen.UseHttps(https => https.ServerCertificate = c.Own)),
        ["UseHttps(file)"] = Code((listen, c) => listen.UseHttps(c.In("open.pfx"))),
        ["UseHttps(file, password)"] = Code((listen, c) => listen.UseHttps(c.In("own.pfx"), HttpsCertificates.Password)),
        ["UseHttps(file, password, configure)"] = Code((listen, c) => listen.UseHttps(c.In("own.pfx"), HttpsCertificates.Password, https => https.SslProtocols = SslProtocols.Tls12), "Tls12 h2 CN=own:"),
        ["UseHttps(file), which is not there"] = Code((listen, c) => listen.UseHttps(c.In("none.pfx")), "OpenSslCryptographicException"),
        ["UseHttps(file, a wrong password)"] = Code((listen, c) => listen.UseHttps(c.In("own.pfx"), "wrong"), nameof(CryptographicException)),
        ["UseHttps(store, subject), which is not there"] = Code((listen, _) => listen.UseHttps(StoreName.My, "nobody.example.org"), nameof(InvalidOperationException)),
        ["UseHttps() and nothing else"] = Code((listen, _) => listen.UseHttps(), Nobodys),
        ["UseHttps() with defaults"] = new((b, p, c) =>
        {
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
            In(b, o => o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps()));
        }, "Tls13 h2 CN=own:"),
        ["UseHttps() with defaults of the same callback"] = new((b, p, c) => In(b, o =>
        {
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
        }), "Tls13 h2 CN=own:"),
        ["defaults, and what an endpoint says itself"] = new((b, p, c) => In(b, o =>
        {
            o.ConfigureHttpsDefaults(https => (https.ServerCertificate, https.SslProtocols) = (c.Own, SslProtocols.Tls12));
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps(c.Other));
        }), "Tls12 h2 CN=other:"),
        ["defaults that are set twice"] = new((b, p, c) => In(b, o =>
        {
            o.ConfigureHttpsDefaults(https => (https.ServerCertificate, https.SslProtocols) = (c.Other, SslProtocols.Tls12));
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
        }), "Tls13 h2 CN=own:"),
        ["defaults that change between two endpoints"] = new((b, p, c) => In(b, o =>
        {
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Other);
            o.Listen(IPAddress.Loopback, p + 1, listen => listen.UseHttps());
        }), "Tls13 h2 CN=own:", new(), new(Offset: 1)),
        ["defaults that come too late"] = new((b, p, c) => In(b, o =>
        {
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
        }), Nobodys),
        ["defaults that fail"] = new((b, p, c) => In(b, o =>
        {
            o.ConfigureHttpsDefaults(_ => throw new TimeZoneNotFoundException("mine"));
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps(c.Own));
        }), nameof(TimeZoneNotFoundException)),
        ["defaults that fail, and no HTTPS"] = new((b, p, _) =>
        {
            In(b, o => o.ConfigureHttpsDefaults(_ => throw new TimeZoneNotFoundException("mine")));
            b.WebHost.UseUrls($"http://127.0.0.1:{p}");
        }, "no handshake"),
        ["defaults that ask for a service"] = new((b, p, c) => In(b, o =>
        {
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = o.ApplicationServices.GetService<ILoggerFactory>() is null ? c.Other : c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
        }), "Tls13 h2 CN=own:"),
        ["UseHttps() with the configuration's certificate"] = new((b, p, c) =>
        {
            b.Configuration["Kestrel:Certificates:Default:Path"] = c.In("own.pfx");
            b.Configuration["Kestrel:Certificates:Default:Password"] = HttpsCertificates.Password;
            In(b, o => o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps()));
        }, "Tls13 h2 CN=own:"),
        ["code and the configuration"] = new((b, p, c) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            b.Configuration["Kestrel:Endpoints:Web:Certificate:Path"] = c.In("own.pfx");
            b.Configuration["Kestrel:Endpoints:Web:Certificate:Password"] = HttpsCertificates.Password;
            In(b, o => o.Listen(IPAddress.Loopback, p + 1, listen => listen.UseHttps(c.Other)));
        }, "Tls13 h2 CN=own:", new(), new(Offset: 1)),
        // (The first UseHttps has the configuration loaded, whose endpoint is made in the middle of this one.)
        ["the configuration and two in code"] = new((b, p, c) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            b.Configuration["Kestrel:Endpoints:Web:Certificate:Path"] = c.In("own.pfx");
            b.Configuration["Kestrel:Endpoints:Web:Certificate:Password"] = HttpsCertificates.Password;
            In(b, o =>
            {
                o.Listen(IPAddress.Loopback, p + 1, listen => listen.UseHttps(c.Other));
                o.Listen(IPAddress.Loopback, p + 2, listen => listen.UseHttps(c.Leaf));
            });
        }, "Tls13 h2 CN=own:", new(), new(Offset: 1), new(Offset: 2)),
        ["one certificate for two endpoints, and one without HTTPS"] = new((b, p, c) => In(b, o =>
        {
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps(c.Own));
            o.Listen(IPAddress.Loopback, p + 1);
            o.Listen(IPAddress.Loopback, p + 2, listen => listen.UseHttps(c.Own, https => https.SslProtocols = SslProtocols.Tls12));
        }), "Tls13 h2 CN=own:", new(), new(Offset: 1), new(Offset: 2)),
        ["a port that is taken"] = new((b, p, c) => In(b, o =>
        {
            o.Listen(IPAddress.Loopback, p);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps(c.Own));
        }), nameof(IOException)),
        ["localhost where ::1 is taken"] = new((b, p, c) => In(b, o =>
        {
            o.Listen(IPAddress.IPv6Loopback, p);
            o.ListenLocalhost(p, listen => listen.UseHttps(c.Own));
        }), $"{nameof(IOException)}: |{nameof(System.Net.Sockets.SocketException)}: "),                        // (the latter where this machine has no ::1 at all)
        ["localhost"] = new((b, p, c) => In(b, o => o.ListenLocalhost(p, listen => listen.UseHttps(c.Own))), "Tls13 h2 CN=own:", new(), new(Address: "::1")),
        ["every address"] = new((b, p, c) => In(b, o => o.ListenAnyIP(p, listen => listen.UseHttps(c.Own))), "Tls13 h2 CN=own:", new(), new(Address: "127.0.0.2"), new(Address: "::1")),
        // What follows for the protocols and the versions.
        ["HTTP/1.1 alone"] = Code((listen, c) => listen.UseHttps(c.Own).Protocols = HttpProtocols.Http1, "Tls13 http/1.1 CN=own:"),
        ["HTTP/2 alone"] = Code((listen, c) => listen.UseHttps(c.Own).Protocols = HttpProtocols.Http2),
        ["HTTP/2 alone, said before"] = Code((listen, c) =>
        {
            listen.Protocols = HttpProtocols.Http2;
            listen.UseHttps(c.Own);
        }),
        ["TLS 1.2 alone"] = Set((https, _) => https.SslProtocols = SslProtocols.Tls12, "Tls12 h2 CN=own:"),
        ["TLS 1.3 alone"] = Set((https, _) => https.SslProtocols = SslProtocols.Tls13),
        ["TLS 1.2 and 1.3"] = Set((https, _) => https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13),
        ["whatever the system has"] = Set((https, _) => https.SslProtocols = SslProtocols.None),
        // Certificates of every kind, and what stands behind them.
        ["a key on P-384"] = Code((listen, _) => listen.UseHttps(HttpsCertificates.Alone("p384", ECDsa.Create(ECCurve.NamedCurves.nistP384))), "Tls13 h2 CN=p384:"),
        ["a key on P-521"] = Code((listen, _) => listen.UseHttps(HttpsCertificates.Alone("p521", ECDsa.Create(ECCurve.NamedCurves.nistP521))), "Tls13 h2 CN=p521:"),
        ["an RSA key"] = Code((listen, _) => listen.UseHttps(HttpsCertificates.Alone("rsa", RSA.Create(2048))), "Tls13 h2 CN=rsa:"),
        ["a certificate that says nothing of what it is for"] = Code((listen, _) => listen.UseHttps(HttpsCertificates.Alone("anything", ECDsa.Create(ECCurve.NamedCurves.nistP256), purpose: null)), "Tls13 h2 CN=anything:"),
        ["a certificate for clients alone"] = Code((listen, c) => listen.UseHttps(c.ForClients), nameof(InvalidOperationException)),
        ["a large certificate"] = Code((listen, c) => listen.UseHttps(c.Large), "Tls13 h2 CN=large:"),
        ["a certificate without its key"] = Code((listen, c) => listen.UseHttps(X509CertificateLoader.LoadCertificate(c.Own.RawData)), nameof(NotSupportedException)),
        ["a certificate and the one between it and its root"] = Code((listen, c) => listen.UseHttps(c.Leaf, https => https.ServerCertificateChain = [c.Middle]), "Tls13 h2 CN=leaf CN=middle:"),
        ["a certificate with its root, and one that is a stranger to it"] = Code((listen, c) => listen.UseHttps(c.Leaf, https => https.ServerCertificateChain = [c.Other, c.Root, c.Middle]), "Tls13 h2 CN=leaf CN=middle:"),
        ["a certificate, and nobody knows the one behind it"] = Code((listen, c) => listen.UseHttps(c.Leaf), "Tls13 h2 CN=leaf:"),
        // By URLs.
        ["an https URL with defaults"] = new((b, p, c) =>
        {
            b.WebHost.UseUrls($"https://127.0.0.1:{p}");
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        }, "Tls13 h2 CN=own:"),
        ["an https URL with the configuration's certificate"] = new((b, p, c) =>
        {
            b.WebHost.UseUrls($"HTTPS://127.0.0.1:{p}/");
            b.Configuration["Kestrel:Certificates:Default:Path"] = c.In("own.pfx");
            b.Configuration["Kestrel:Certificates:Default:Password"] = HttpsCertificates.Password;
            b.Configuration["Kestrel:EndpointDefaults:SslProtocols:0"] = "Tls12";
        }, "Tls12 h2 CN=own:"),
        ["an https URL and no certificate"] = new((b, p, _) => b.WebHost.UseUrls($"https://127.0.0.1:{p}"), Nobodys),
        ["both kinds of URL"] = new((b, p, c) =>
        {
            b.WebHost.UseUrls($"https://localhost:{p};http://127.0.0.1:{p + 1}");
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        }, "Tls13 h2 CN=own:", new(), new(Offset: 1), new(Address: "::1")),
        ["the setting https_ports"] = new((b, p, c) =>
        {
            b.WebHost.UseSetting("https_ports", p.ToString());
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        }, "Tls13 h2 CN=own:", new(), new(Address: "127.0.0.2"), new(Address: "::1")),
        // In the configuration.
        ["a configured file"] = Configured("Tls13 h2 CN=own:", s_url, s_file, s_password),
        ["a configured PEM file with its key"] = Configured("Tls13 h2 CN=own:", s_url, ("Endpoints:Web:Certificate:Path", "~/own.crt"), ("Endpoints:Web:Certificate:KeyPath", "~/own.key")),
        ["a configured PEM file with a sealed key"] = Configured("Tls13 h2 CN=own:", s_url, ("Endpoints:Web:Certificate:Path", "~/own.crt"), ("Endpoints:Web:Certificate:KeyPath", "~/sealed.key"), s_password),
        ["a configured PEM file with those behind it"] = Configured("Tls13 h2 CN=leaf CN=middle:", s_url, ("Endpoints:Web:Certificate:Path", "~/chain.crt"), ("Endpoints:Web:Certificate:KeyPath", "~/leaf.key")),
        ["a configured default certificate"] = Configured("Tls13 h2 CN=own:", s_url, s_default, s_defaultPassword),
        ["a configured file that is not there"] = Configured(nameof(FileNotFoundException), s_url, ("Endpoints:Web:Certificate:Path", "~/none.pfx")),
        ["a configured file with a wrong password"] = Configured(nameof(CryptographicException), s_url, s_file, ("Endpoints:Web:Certificate:Password", "wrong")),
        ["a configured certificate of two places"] = Configured(nameof(InvalidOperationException), s_url, s_file, s_password, ("Endpoints:Web:Certificate:Subject", "own")),
        ["a configured certificate for clients alone"] = Configured(nameof(InvalidOperationException), s_url, ("Endpoints:Web:Certificate:Path", "~/client.pfx"), s_password),
        ["a configured endpoint without a certificate"] = Configured(Nobodys, s_url),
        ["configured protocols and versions"] = Configured("Tls12 http/1.1 CN=own:", s_url, s_file, s_password, ("Endpoints:Web:Protocols", "Http1"), ("Endpoints:Web:SslProtocols:0", "Tls12")),
        ["configured defaults for protocols and versions"] = Configured("Tls12 h2 CN=own:", [new(), new(Offset: 1)], s_url, s_file, s_password, ("EndpointDefaults:Protocols", "Http2"), ("EndpointDefaults:SslProtocols:0", "Tls12"),
            ("Endpoints:Two:Url", "https://127.0.0.1:{1}"), ("Endpoints:Two:Protocols", "Http1"), ("Endpoints:Two:SslProtocols:0", "Tls13"), s_default, s_defaultPassword),
        ["a configured endpoint with defaults in code"] = new((b, p, c) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            In(b, o => o.ConfigureHttpsDefaults(https => (https.ServerCertificate, https.SslProtocols) = (c.Own, SslProtocols.Tls12)));
        }, "Tls12 h2 CN=own:"),
        ["a configured endpoint with a callback for it"] = new((b, p, c) =>
        {
            b.Configuration["Mine:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            b.WebHost.ConfigureKestrel((context, o) => o.Configure(context.Configuration.GetSection("Mine")).Endpoint("Web", web => web.HttpsOptions.ServerCertificate = c.Own));
        }, "Tls13 h2 CN=own:"),
        ["the loader's endpoints"] = new((b, p, c) => In(b, o => o.Configure().LocalhostEndpoint(p, listen => listen.UseHttps(c.Own))), "Tls13 h2 CN=own:", new(), new(Address: "::1")),
        // By the name that a client asks for.
        ["names, one of each kind"] = Configured("Tls13 h2 CN=own:", s_names, [s_url, .. Sni("a.example.org", "own.pfx"), .. Sni("*.example.org", "other.pfx"),
            ("Endpoints:Web:Sni:*:Certificate:Path", "~/chain.crt"), ("Endpoints:Web:Sni:*:Certificate:KeyPath", "~/leaf.key")]),
        ["names, and nothing for the others"] = Configured("Tls13 h2 CN=own:", s_names, [s_url, .. Sni("a.example.org", "own.pfx")]),
        ["names, one ending within another"] = Configured("Tls13 h2 CN=other:", s_names, [s_url, .. Sni("*.example.org", "other.pfx"), .. Sni("*.a.example.org", "own.pfx")]),
        ["names with protocols and versions of their own"] = Configured("Tls12 http/1.1 CN=own:", [.. s_names, new("b.example.org", "http/1.1"), new("b.example.org", "")], [s_url, .. Sni("a.example.org", "own.pfx"),
            .. Sni("b.example.org", "own.pfx"), .. Sni("*", "other.pfx"), ("Endpoints:Web:Sni:a.example.org:Protocols", "Http1"), ("Endpoints:Web:Sni:a.example.org:SslProtocols:0", "Tls12"),
            ("Endpoints:Web:Sni:b.example.org:Protocols", "Http2"), ("Endpoints:Web:Sni:b.example.org:SslProtocols:0", "Tls13")]),
        ["names that leave it to the endpoint"] = Configured("Tls12 http/1.1 CN=other:", s_names, [s_url, s_file, s_password, .. Sni("a.example.org", "other.pfx"), ("Endpoints:Web:Sni:*:Protocols", "Http2"),
            ("Endpoints:Web:Protocols", "Http1"), ("Endpoints:Web:SslProtocols:0", "Tls12")]),
        ["names that leave it to the default certificate"] = Configured("Tls13 h2 CN=other:", s_names, [s_url, s_default, s_defaultPassword, .. Sni("a.example.org", "other.pfx"), ("Endpoints:Web:Sni:*:Protocols", "Http1AndHttp2")]),
        ["names that leave it to nobody"] = Configured(Nobodys, s_names, [s_url, ("Endpoints:Web:Sni:a.example.org:Protocols", "Http1AndHttp2"), .. Sni("*", "own.pfx")]),
        ["names, one with a large certificate"] = Configured("Tls13 h2 CN=large:", s_names, [s_url, .. Sni("a.example.org", "large.pfx"), .. Sni("*", "own.pfx")]),
        ["names of two endpoints"] = Configured("Tls13 h2 CN=own:", [new("a.example.org"), new("a.example.org", Offset: 1), new("b.example.org"), new("b.example.org", Offset: 1)], [s_url, .. Sni("a.example.org", "own.pfx"),
            .. Sni("b.example.org", "other.pfx"), ("Endpoints:Two:Url", "https://127.0.0.1:{1}"), ("Endpoints:Two:Sni:*:Certificate:Path", "~/chain.crt"), ("Endpoints:Two:Sni:*:Certificate:KeyPath", "~/leaf.key")]),
        ["names for an endpoint without HTTPS"] = Configured(nameof(InvalidOperationException), s_names, [("Endpoints:Web:Url", "http://127.0.0.1:{0}"), .. Sni("*", "own.pfx")]),
        ["names with a callback for the endpoint"] = new((b, p, c) =>
        {
            b.Configuration["Mine:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            b.Configuration["Mine:Endpoints:Web:Sni:*:Protocols"] = "Http1";
            b.WebHost.ConfigureKestrel((context, o) => o.Configure(context.Configuration.GetSection("Mine")).Endpoint("Web", web => web.HttpsOptions.ServerCertificate = c.Own));
        }, "Tls13 http/1.1 CN=own:", s_names),
        // By a callback.
        ["a callback by name"] = Code((listen, c) => listen.UseHttps(https => https.ServerCertificateSelector = (_, name) => name switch
        {
            "a.example.org" => c.Own,
            "b.example.org" => c.Leaf,
            "x.a.example.org" => c.ForClients,                          // (which is refused, there and then)
            "deep.x.a.example.org" => throw new TimeZoneNotFoundException("mine"),
            "localhost" => null,
            _ => c.Other,
        }), "Tls13 h2 CN=own:", s_names),
        ["a callback and a certificate"] = Code((listen, c) => listen.UseHttps(c.Other, https => https.ServerCertificateSelector = (_, name) => name == "localhost" ? null : c.Own), "Tls13 h2 CN=own:", s_names),
        ["a callback by defaults"] = new((b, p, c) =>
        {
            b.WebHost.UseUrls($"https://127.0.0.1:{p}");
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificateSelector = (_, name) => name == "a.example.org" ? c.Own : c.Other));
        }, "Tls13 h2 CN=own:", s_names),
        ["a callback with protocols and versions"] = Code((listen, c) => listen.UseHttps(https => (https.ServerCertificateSelector, https.SslProtocols) = ((_, _) => c.Own, SslProtocols.Tls12)).Protocols = HttpProtocols.Http1,
            "Tls12 http/1.1 CN=own:"),
        ["a callback that names one of a chain"] = Code((listen, c) => listen.UseHttps(https => (https.ServerCertificateSelector, https.ServerCertificateChain) = ((_, _) => c.Leaf, [c.Middle])), "Tls13 h2 CN=leaf:"),
        ["names that leave it to a callback"] = new((b, p, c) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            b.Configuration["Kestrel:Endpoints:Web:Sni:*.example.org:Protocols"] = "Http1";
            b.Configuration["Kestrel:Endpoints:Web:Sni:other.test:Protocols"] = "Http2";
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificateSelector = (_, name) => name switch { "a.example.org" => c.Own, "b.example.org" => null, _ => c.Other }));
        }, "Tls13 http/1.1 CN=own:", s_names),
    };

    /// <summary>The ways' names.</summary>
    public static TheoryData<string> Ways => new(s_ways.Keys);

    /// <summary>
    /// Whichever way an app asks for HTTPS, every client sees of it what it sees on Kestrel: the certificate with those behind it, the version of TLS, the protocol and the answer, or that there is nothing for it. The server
    /// names the same addresses and logs the same of its start. Where the settings are wrong, the start fails with the same exception and words.
    /// </summary>
    /// <param name="way">Which of <see cref="Ways"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task ClientsSeeWhatTheySeeOnKestrel(string way)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(3);
        string kestrel = await Seen("kestrel", s_ways[way], port), ours = await Seen("httpasm", s_ways[way], port);
        Assert.True(s_ways[way].Expected.Split('|').Any(expected => kestrel.StartsWith(expected, StringComparison.Ordinal)), $"{s_ways[way].Expected} was expected on Kestrel, and not {kestrel}");
        Assert.Equal(kestrel, ours);
    }

    /// <summary>What Kestrel says of a single connection, or of the machine, and the library does not: that a client went without a protocol, and what an app's callback threw for one (<see cref="WhatACallbackThrowsIsLogged"/>
    /// has our words for it).</summary>
    private static readonly string[] s_unsaid = ["HTTP/2 is not enabled for", "the heartbeat has been running", "HTTP/2 over TLS was not negotiated on an HTTP/2-only endpoint", "Unhandled exception while processing"];

    /// <summary>What there is to see of an app that asks for HTTPS in one way.</summary>
    /// <param name="server">The server.</param>
    /// <param name="way">The way.</param>
    /// <param name="port">The first of its ports.</param>
    /// <returns>What each client saw, or how the start failed; then the server's addresses, and the log.</returns>
    private async Task<string> Seen(string server, Way way, int port)
    {
        var journal = new Journal();
        var said = new StringBuilder();
        WebApplication? app = null;
        Exception? failure = null;
        try
        {
            app = AspNetCoreApp.Build(server, builder => way.Say(builder, port, certificates.All), Tell, journal);
            await app.StartAsync(Ct);
        }
        catch (Exception e)
        {
            failure = e;
        }
        if (failure is null)
        {
            foreach (Client client in way.Clients.Length == 0 ? s_clients : way.Clients)
            {
                IPAddress address = IPAddress.Parse(client.Address);
                if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork || AspNetCoreApp.HasIPv6)
                    said.Append(TlsVisitor.Visit(port + client.Offset, client.Name, client.Protocols, client.Versions, address: address)).Append(" <- ").Append(client).Append('\n');
            }
            said.AppendJoin(' ', AspNetCoreApp.AddressesOf(app!)).Append('\n');
        }
        for (Exception? e = failure; e is not null; e = e.InnerException)
            said.Append(e.GetType().Name).Append(": ").Append(e.Message).Append('\n');
        foreach (string line in journal.Of("Microsoft.AspNetCore.Server.Kestrel").Concat(journal.Of("Microsoft.Hosting.Lifetime")).Concat(journal.Of("Microsoft.AspNetCore.Server.Kestrel.Https.Internal.HttpsConnectionMiddleware", LogLevel.Warning)))
            if (!s_unsaid.Any(line.Contains))
                said.Append(line).Append('\n');
        if (app is not null)
        {
            await app.StopAsync(Ct);
            await app.DisposeAsync();
        }
        return said.ToString();
    }

    /// <summary>What stands in this user's own store, by its subject: whichever way an app names it there, in code or in the configuration, it is served; a certificate without its key is found there with it; and one that says
    /// that it is the development certificate is taken where the app names none.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task CertificatesOfTheUsersStoreAreServed()
    {
        Platform.RequireLinuxX64();
        string name = $"httpasm-{Guid.NewGuid():N}";
        using X509Certificate2 stored = HttpsCertificates.Alone(name, ECDsa.Create(ECCurve.NamedCurves.nistP256));
        // (As "dotnet dev-certs https" makes one: the extension's octet is its version. It lies in the store for as long as this test runs, beside one that may be there anyway.)
        using X509Certificate2 development = HttpsCertificates.Alone("localhost", ECDsa.Create(ECCurve.NamedCurves.nistP256), more: new X509Extension("1.3.6.1.4.1.311.84.1.1", [6], critical: false));
        using IDisposable first = HttpsCertificates.Stored(stored), second = HttpsCertificates.Stored(development);
        foreach ((string what, Way way) in new (string, Way)[]
        {
            ("store, subject, allowInvalid", Code((listen, _) => listen.UseHttps(StoreName.My, name, allowInvalid: true), $"Tls13 h2 CN={name}:")),
            ("store, subject, allowInvalid, location", Code((listen, _) => listen.UseHttps(StoreName.My, name, true, StoreLocation.CurrentUser), $"Tls13 h2 CN={name}:")),
            ("store, subject, allowInvalid, location, configure", Code((listen, _) => listen.UseHttps(StoreName.My, name, true, StoreLocation.CurrentUser, https => https.SslProtocols = SslProtocols.Tls12), $"Tls12 h2 CN={name}:")),
            ("one that nobody vouches for", Code((listen, _) => listen.UseHttps(StoreName.My, name, allowInvalid: false), nameof(InvalidOperationException))),
            ("the configuration", Configured($"Tls13 h2 CN={name}:", s_url, ("Endpoints:Web:Certificate:Subject", name), ("Endpoints:Web:Certificate:Store", "My"), ("Endpoints:Web:Certificate:Location", "CurrentUser"),
                ("Endpoints:Web:Certificate:AllowInvalid", "true"))),
            ("a name of the configuration's", Configured($"Tls13 h2 CN={name}:", s_url, ("Endpoints:Web:Sni:*:Certificate:Subject", name), ("Endpoints:Web:Sni:*:Certificate:AllowInvalid", "true"))),
            ("a certificate whose key is in the store", Code((listen, _) => listen.UseHttps(X509CertificateLoader.LoadCertificate(stored.RawData)), $"Tls13 h2 CN={name}:")),
            ("the development certificate", Code((listen, _) => listen.UseHttps(), "Tls13 h2 CN=localhost:")),
            ("the development certificate for a URL", new((b, p, _) => b.WebHost.UseUrls($"https://127.0.0.1:{p}"), "Tls13 h2 CN=localhost:")),
        })
        {
            int port = AspNetCoreApp.FreePorts(3);
            string kestrel = await Seen("kestrel", way, port);
            Assert.True(kestrel.StartsWith(way.Expected, StringComparison.Ordinal), $"{what}: {kestrel}");
            Assert.Equal($"{what}: {kestrel}", $"{what}: {await Seen("httpasm", way, port)}");
        }
    }

    // ---- the server's own options ----------------------------------------------------------------------------

    /// <summary>What an app says of HTTPS to the server's own options, or to Kestrel's in other ways than <c>ConfigureKestrel</c>, by name.</summary>
    private static readonly Dictionary<string, Action<WebApplicationBuilder, int, HttpsCertificates>> s_own = new()
    {
        ["UseHttpAsm"] = (b, p, c) => b.WebHost.UseHttpAsm(o => o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps(c.Own))),
        ["UseHttpAsm with defaults"] = (b, p, c) => b.WebHost.UseHttpAsm(o =>
        {
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
        }),
        ["UseHttpAsm with defaults by Kestrel's class"] = (b, p, c) => b.WebHost.UseHttpAsm(o =>
        {
            ((KestrelServerOptions)o).ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
        }),
        ["defaults in ConfigureKestrel, the endpoint in UseHttpAsm"] = (b, p, c) =>
        {
            b.WebHost.UseHttpAsm(o => o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps()));
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        },
        ["defaults in both, of which the last counts"] = (b, p, c) =>
        {
            In(b, o => o.ConfigureHttpsDefaults(https => (https.ServerCertificate, https.SslProtocols) = (c.Other, SslProtocols.Tls12)));
            b.WebHost.UseHttpAsm(o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
            b.WebHost.UseUrls($"https://127.0.0.1:{p}");
        },
        ["Configure<KestrelServerOptions>"] = (b, p, c) => b.Services.Configure<KestrelServerOptions>(o => o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps(c.Own))),
        ["PostConfigure<KestrelServerOptions>"] = (b, p, c) => b.Services.PostConfigure<KestrelServerOptions>(o =>
        {
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
        }),
        ["PostConfigure<HttpAsmServerOptions>"] = (b, p, c) => b.Services.PostConfigure<HttpAsmServerOptions>(o =>
        {
            o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps());
        }),
        ["HTTPS by the endpoints' defaults, in code"] = (b, p, c) => b.WebHost.UseHttpAsm(o =>
        {
            o.ConfigureEndpointDefaults(listen => listen.UseHttps(c.Own));
            o.Listen(IPAddress.Loopback, p);
        }),
        ["HTTPS by the endpoints' defaults, for a URL"] = (b, p, c) => b.WebHost.UseUrls($"http://127.0.0.1:{p}").UseHttpAsm(o => o.ConfigureEndpointDefaults(listen => listen.UseHttps(c.Own))),
        ["HTTPS by the endpoints' defaults, for the configuration"] = (b, p, c) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}";
            b.WebHost.UseHttpAsm(o => o.ConfigureEndpointDefaults(listen => listen.UseHttps(c.Own)));
        },
        ["defaults that keep what the configuration says"] = (b, p, c) =>
        {
            b.Configuration["Kestrel:EndpointDefaults:SslProtocols:0"] = "Tls13";
            b.WebHost.UseUrls($"https://127.0.0.1:{p}");
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        },
    };

    /// <summary>The names of these.</summary>
    public static TheoryData<string> OwnWays => new(s_own.Keys);

    /// <summary>The server's own options take the same lines as Kestrel's, <c>ConfigureHttpsDefaults</c> by either class, and defaults that use HTTPS for every endpoint, which <c>ConfigureKestrel</c> has to refuse.</summary>
    /// <param name="way">Which of <see cref="OwnWays"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(OwnWays))]
    public async Task TheServersOwnOptionsTakeTheSameLines(string way)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => s_own[way](builder, port, certificates.All), Tell);
        Assert.Equal($"Tls13 h2 CN=own: 200 https://localhost/ in HTTP/2, safe, at {port}", TlsVisitor.Visit(port));
        Assert.Throws<ArgumentNullException>(() => new HttpAsmServerOptions().ConfigureHttpsDefaults(null!));
    }

    /// <summary>
    /// What an app says of HTTPS for every endpoint, an endpoint has: each setting that there is, and nothing else but as it was. And what the configuration says of every endpoint stands as far as the app's word leaves it.
    /// (This server asks the app's callback before there is an endpoint, over settings that nobody goes by, and repeats what it did with them: whatever it forgot would be gone without a word.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task DefaultsReachAnEndpointWhole(string server)
    {
        Platform.RequireLinuxX64();
        PropertyInfo[] settings = typeof(HttpsConnectionAdapterOptions).GetProperties();
        Dictionary<string, object?> Values(HttpsConnectionAdapterOptions of) => settings.ToDictionary(static setting => setting.Name, setting => setting.GetValue(of));
        async Task<Dictionary<string, object?>> Seen(Action<HttpsConnectionAdapterOptions> defaults, params (string Key, string Value)[] configuration)
        {
            Dictionary<string, object?>? seen = null;
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
            {
                foreach ((string key, string value) in configuration)
                    builder.Configuration["Kestrel:EndpointDefaults:" + key] = value;
                In(builder, options =>
                {
                    options.ConfigureHttpsDefaults(defaults);
                    options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(https =>
                    {
                        seen = Values(https);
                        // (From here on it is an endpoint as any other: the server refuses some of these.)
                        foreach (PropertyInfo setting in settings)
                            setting.SetValue(https, setting.GetValue(new HttpsConnectionAdapterOptions()));
                        https.ServerCertificate = certificates.All.Own;
                    }));
                });
            });
            return seen!;
        }

        Assert.Equal(Values(new HttpsConnectionAdapterOptions()), await Seen(_ => { }));
        foreach (PropertyInfo setting in settings)
        {
            Dictionary<string, object?> expected = Values(new HttpsConnectionAdapterOptions());
            object another = expected[setting.Name] = setting.Name switch
            {
                nameof(HttpsConnectionAdapterOptions.ServerCertificate) => certificates.All.Other,
                nameof(HttpsConnectionAdapterOptions.ServerCertificateChain) => new X509Certificate2Collection(certificates.All.Middle),
                _ => AspNetCoreSettingsTests.Another(setting.PropertyType, expected[setting.Name]),
            };
            Assert.Equal(expected, await Seen(https => setting.SetValue(https, another)));
        }

        (string, string)[] configured = [("SslProtocols:0", "Tls12"), ("ClientCertificateMode", "AllowCertificate")];
        foreach ((string what, Action<HttpsConnectionAdapterOptions> defaults, SslProtocols versions, ClientCertificateMode mode) in new (string, Action<HttpsConnectionAdapterOptions>, SslProtocols, ClientCertificateMode)[]
        {
            ("of something else", https => https.ServerCertificate = certificates.All.Own, SslProtocols.Tls12, ClientCertificateMode.AllowCertificate),
            ("a version added", https => https.SslProtocols |= SslProtocols.Tls13, SslProtocols.Tls12 | SslProtocols.Tls13, ClientCertificateMode.AllowCertificate),
            ("other versions", https => https.SslProtocols = SslProtocols.Tls13, SslProtocols.Tls13, ClientCertificateMode.AllowCertificate),
            ("a version taken away", https => https.SslProtocols &= ~SslProtocols.Tls12, SslProtocols.None, ClientCertificateMode.AllowCertificate),
            ("another mode", https => https.ClientCertificateMode = ClientCertificateMode.DelayCertificate, SslProtocols.Tls12, ClientCertificateMode.DelayCertificate),
            ("a mode by the mode", https => https.ClientCertificateMode = https.ClientCertificateMode == ClientCertificateMode.AllowCertificate ? ClientCertificateMode.RequireCertificate : ClientCertificateMode.DelayCertificate,
                SslProtocols.Tls12, ClientCertificateMode.RequireCertificate),
        })
        {
            Dictionary<string, object?> seen = await Seen(defaults, configured);
            Assert.Equal((what, versions, mode), (what, (SslProtocols)seen[nameof(HttpsConnectionAdapterOptions.SslProtocols)]!, (ClientCertificateMode)seen[nameof(HttpsConnectionAdapterOptions.ClientCertificateMode)]!));
        }
    }

    /// <summary>Once the server listens, nobody asks for the app's defaults any more, whoever asks the options for a service: this server would take the configuration out of them for a moment to look, and Kestrel may be
    /// reading it again.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task DefaultsAreNotAskedOnceTheServerRuns(string server)
    {
        Platform.RequireLinuxX64();
        KestrelServerOptions? options = null;
        int asked = 0;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, those => (options = those).Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificates.All.Own))), Tell);
        options!.ConfigureHttpsDefaults(_ => asked++);
        Assert.NotNull(options.ApplicationServices.GetRequiredService<ILoggerFactory>());
        Assert.Equal(0, asked);
    }

    /// <summary>However many callbacks an app has for the options, each finds the same services there, and not those of the callback before with one more hand between; and they are the app's own, those with a key too.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task EachCallbackFindsTheSameServices(string server)
    {
        Platform.RequireLinuxX64();
        List<IServiceProvider> found = [];
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            for (int i = 0; i < 3; i++)
                In(builder, options => found.Add(options.ApplicationServices));
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Services.AddKeyedSingleton("key", "of the key");
        });
        Assert.Equal(3, found.Count);
        Assert.All(found, services => Assert.Same(found[0], services));
        Assert.Same(app.Services.GetRequiredService<ILoggerFactory>(), found[0].GetRequiredService<ILoggerFactory>());
        Assert.Same(app.Services.GetRequiredService<ILoggerFactory>(), found[0].GetService<ILoggerFactory>());
        Assert.Null(found[0].GetService<AspNetCoreHttpsTests>());
        Assert.Throws<InvalidOperationException>(() => found[0].GetRequiredService<AspNetCoreHttpsTests>());
        Assert.Equal("of the key", found[0].GetKeyedService<string>("key"));
        Assert.Equal("of the key", found[0].GetRequiredKeyedService<string>("key"));
        Assert.Null(found[0].GetKeyedService<string>("another"));
        Assert.Throws<InvalidOperationException>(() => found[0].GetRequiredKeyedService<string>("another"));
    }

    /// <summary>
    /// The configuration may change in the very moment that Kestrel makes an https URL's endpoint, and has all of its own made once more then, in the middle of that one: the URL goes by its own settings all the same.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task AConfigurationThatChangesMeanwhileTakesNothingFromAUrl(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(2), changes = 0;
        (string, string)[] saying =
        [
            ("Endpoints:Web:Url", $"https://127.0.0.1:{port + 1}"), ("Endpoints:Web:Certificate:Path", certificates.All.In("other.pfx")), ("Endpoints:Web:Certificate:Password", HttpsCertificates.Password),
            ("Certificates:Default:Path", certificates.All.In("own.pfx")), ("Certificates:Default:Password", HttpsCertificates.Password),
        ];
        var configuration = new AspNetCoreEndpointsTests.Changing(saying);
        void Change(ListenOptions listen)
        {
            if (listen.IPEndPoint!.Port == port && changes++ == 0)
                configuration.Become(saying);
        }
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.Configuration.Sources.Add(configuration);
            builder.WebHost.UseUrls($"https://127.0.0.1:{port}").PreferHostingUrls(true);
            if (server == "kestrel")
                In(builder, options => options.ConfigureEndpointDefaults(Change));
            else
                builder.WebHost.UseHttpAsm(options => options.ConfigureEndpointDefaults(Change));
        }, Tell);
        Assert.True(changes > 0);
        Assert.StartsWith("Tls13 h2 CN=own:", TlsVisitor.Visit(port));
    }

    // ---- certificates that change ----------------------------------------------------------------------------

    /// <summary>When the configuration names another certificate while the app runs, new clients get that one, as on Kestrel; an endpoint that did not change keeps its connections and its own.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ACertificateOfTheConfigurationMayChange(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(2);
        (string, string)[] Saying(string file, string name) =>
        [
            ("Endpoints:Changes:Url", $"https://127.0.0.1:{port}"), ("Endpoints:Changes:Certificate:Path", certificates.All.In(file)), ("Endpoints:Changes:Certificate:Password", HttpsCertificates.Password),
            ("Endpoints:Changes:Sni:*:Protocols", "Http1"), ($"Endpoints:Changes:Sni:{name}:Protocols", "Http2"),
            ("Endpoints:Stays:Url", $"https://127.0.0.1:{port + 1}"), ("Endpoints:Stays:Certificate:Path", certificates.All.In("own.pfx")), ("Endpoints:Stays:Certificate:Password", HttpsCertificates.Password),
        ];
        var configuration = new AspNetCoreEndpointsTests.Changing(Saying("own.pfx", "a.example.org"));
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.Configuration.Sources.Add(configuration), Tell);
        using TlsVisitor visitor = TlsVisitor.Connect(port + 1, protocols: "http/1.1");
        using RawConnection kept = visitor.Http1();
        void AskKept()
        {
            kept.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            Assert.Equal(200, kept.ReadResponse().Status);
        }
        AskKept();
        Assert.StartsWith("Tls13 h2 CN=own:", TlsVisitor.Visit(port, "a.example.org"));
        Assert.StartsWith("Tls13 http/1.1 CN=own:", TlsVisitor.Visit(port, "b.example.org"));

        configuration.Become(Saying("other.pfx", "b.example.org"));
        await AspNetCoreEndpointsTests.Until("the other certificate is there", () => Try(port, "b.example.org").StartsWith("Tls13 h2 CN=other:", StringComparison.Ordinal));
        Assert.StartsWith("Tls13 http/1.1 CN=other:", TlsVisitor.Visit(port, "a.example.org"));
        AskKept();
        Assert.StartsWith("Tls13 h2 CN=own:", TlsVisitor.Visit(port + 1));
    }

    /// <summary>Visits an endpoint that is about to change: between the one listener and the next nobody listens there, and who came to the one that goes is let go of, on Kestrel as here.</summary>
    /// <param name="port">The port.</param>
    /// <param name="name">The name to ask for.</param>
    /// <returns>What the client sees (<see cref="TlsVisitor.Visit"/>); empty: it came at such a moment.</returns>
    private static string Try(int port, string? name = "localhost")
    {
        try
        {
            return TlsVisitor.Visit(port, name);
        }
        catch (System.Net.Sockets.SocketException)
        {
            return "";
        }
    }

    /// <summary>
    /// An endpoint may change as often as an app lives: a hundred times here, with another certificate each time. (At each new one the server looks whether there is connection middleware on it, by how deep a call goes, and
    /// .NET compiles again what runs often.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnEndpointMayChangeAHundredTimes()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        (string, string)[] Saying(string file) =>
            [("Endpoints:Web:Url", $"https://127.0.0.1:{port}"), ("Endpoints:Web:Certificate:Path", certificates.All.In(file)), ("Endpoints:Web:Certificate:Password", HttpsCertificates.Password)];
        var configuration = new AspNetCoreEndpointsTests.Changing(Saying("other.pfx"));
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => builder.Configuration.Sources.Add(configuration), Tell);
        for (int i = 0; i < 100; i++)
        {
            string name = i % 2 == 0 ? "own" : "other";
            configuration.Become(Saying($"{name}.pfx"));
            await AspNetCoreEndpointsTests.Until($"change {i}", () => Try(port).StartsWith($"Tls13 h2 CN={name}:", StringComparison.Ordinal));
        }
        Assert.DoesNotContain(app.Journal.Lines, static line => line.Level >= LogLevel.Error);
    }

    /// <summary>
    /// Connection middleware that an app's callback puts on an endpoint of the configuration by its name, and that comes with a change alone, is refused like any other, wherever it stands and whatever the app had before:
    /// the server has never seen an endpoint of that kind then. One without any that comes later is served.
    /// </summary>
    /// <param name="first">What the app has at first: an endpoint with HTTPS or without.</param>
    /// <param name="way">Where the middleware stands.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http", "before HTTPS")]
    [InlineData("http", "behind HTTPS")]
    [InlineData("http", "in HTTP's place, behind HTTPS")]
    [InlineData("http", "without HTTPS")]
    [InlineData("https", "before HTTPS")]
    [InlineData("https", "behind HTTPS")]
    [InlineData("https", "in HTTP's place, behind HTTPS")]
    [InlineData("https", "without HTTPS")]
    public async Task MiddlewareThatComesWithAChangeIsRefused(string first, string way)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(4);
        (string, string)[] stays =
        [
            ("Endpoints:Stays:Url", $"{first}://127.0.0.1:{port}"), ("Certificates:Default:Path", certificates.All.In("own.pfx")), ("Certificates:Default:Password", HttpsCertificates.Password),
        ];
        var configuration = new AspNetCoreEndpointsTests.Changing(stays);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.Configuration.Sources.Add(configuration);
            builder.WebHost.ConfigureKestrel((context, options) => options.Configure(context.Configuration.GetSection("Kestrel"), reloadOnChange: true).Endpoint("Watched", watched =>
            {
                ListenOptions listen = watched.ListenOptions;
                if (way.EndsWith("behind HTTPS", StringComparison.Ordinal))
                    listen.UseHttps(certificates.All.Own);
                if (way.StartsWith("in HTTP's place", StringComparison.Ordinal))
                    listen.Use(_ => connection => Task.FromResult(connection.Transport.Input));
                else if (way == "behind HTTPS")
                    listen.Use(next => async connection => await next(connection));
                else
                    listen.Use(next => connection => next(connection));
            }));
        }, Tell);
        Journal.Line[] Failures() => [.. app.Journal.Lines.Where(line => line.Level == LogLevel.Critical)];
        for (int i = 0; i < 2; i++)
        {
            configuration.Become([.. stays, ("Endpoints:Watched:Url", $"{(way == "without HTTPS" ? "http" : "https")}://127.0.0.1:{port + 1}")]);
            await AspNetCoreEndpointsTests.Until("the change is refused", () => Failures().Length > i);
            Assert.Contains("connection middleware", Assert.IsType<NotSupportedException>(Failures()[i].Error).Message);
            // One of each kind without middleware, between the two.
            configuration.Become([.. stays, ("Endpoints:Open:Url", $"http://127.0.0.1:{port + 2}"), ("Endpoints:Safe:Url", $"https://127.0.0.1:{port + 3}")]);
            foreach ((int offset, string seen) in new[] { (2, "no handshake"), (3, "Tls13 h2 CN=own:") })
                await AspNetCoreEndpointsTests.Until($"the endpoint at {offset} is served", () => Try(port + offset).StartsWith(seen, StringComparison.Ordinal));
        }
        Assert.Equal(2, Failures().Length);
    }

    /// <summary>
    /// How deep a call goes changes as .NET compiles a method again, here once for each number of <paramref name="changes"/>: an endpoint that has no middleware is known for one all the same, and one that has some too.
    /// </summary>
    /// <param name="changes">How many ways have been gone, of either kind, when it changes.</param>
    [Theory]
    [InlineData]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(1, 2, 3, 4)]
    [InlineData(2, 4)]
    public void TwoWaysAreComparedInOneMoment(params int[] changes)
    {
        int gone = 0;
        int Depth()
        {
            int depth = 9 - changes.Count(change => gone >= change);
            gone++;
            return depth;
        }
        ConnectionDelegate clear = connection => Deeper(connection, Depth()), same = connection => Deeper(connection, Depth()), other = connection => Deeper(connection, Depth() + 1);
        Assert.True(HttpsWatch.IsSameWay(same, clear));
        gone = 0;
        Assert.False(HttpsWatch.IsSameWay(other, clear));

        [MethodImpl(MethodImplOptions.NoInlining)]
        static Task Deeper(ConnectionContext connection, int calls)
        {
            Task way = calls == 0 ? Task.FromResult(connection.Transport) : Deeper(connection, calls - 1);
            GC.KeepAlive(way);                  // (or the call above would be a jump)
            return way;
        }
    }

    /// <summary>
    /// A callback may name another certificate any time, as an app does whose certificate is renewed: who comes then gets it, and who is there goes on. Each certificate is prepared for the library once, however many objects
    /// of it the callback makes.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ACallbackMayNameAnotherCertificateAnyTime(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        string file = "own.pfx";
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
            https.ServerCertificateSelector = (_, _) => X509CertificateLoader.LoadPkcs12FromFile(certificates.All.In(file), HttpsCertificates.Password)))), Tell);
        using TlsVisitor visitor = TlsVisitor.Connect(port, protocols: "http/1.1");
        using RawConnection kept = visitor.Http1();
        for (int i = 0; i < 5; i++)
            Assert.StartsWith("Tls13 h2 CN=own:", TlsVisitor.Visit(port));
        file = "other.pfx";
        for (int i = 0; i < 5; i++)
            Assert.StartsWith("Tls13 h2 CN=other:", TlsVisitor.Visit(port, "a.example.org"));
        kept.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
        Assert.Equal(200, kept.ReadResponse().Status);
        if (Ours(app) is { } ours)
            Assert.Equal(3, Assert.Single(ours.Servers).Tls!.Configurations);           // (the one that connections start with, and these two)
    }

    /// <summary>The app's server, where it is this one.</summary>
    /// <param name="app">The app.</param>
    /// <returns>The server; null: Kestrel.</returns>
    private static HttpAsmServer? Ours(AspNetCoreApp app) => app.Services.GetRequiredService<IServer>() as HttpAsmServer;

    /// <summary>
    /// A callback that throws, or names a certificate that cannot be served, costs that client its handshake and nobody else anything. The log says for which name and why. One that names none says so in the usual way, and
    /// nobody has to be told.
    /// </summary>
    /// <returns>The test.</returns>
    /// <exception cref="TimeZoneNotFoundException">Its own callback's, which goes no further than the server.</exception>
    [Fact]
    public async Task WhatACallbackThrowsIsLogged()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        int attempts = 0;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
            https.ServerCertificateSelector = (_, name) => name switch
            {
                "throws.example" => throw new TimeZoneNotFoundException("mine"),
                "client.example" => certificates.All.ForClients,
                "large.example" => certificates.All.Large,
                "keyless.example" => X509CertificateLoader.LoadCertificate(certificates.All.Other.RawData),
                "later.example" when attempts++ == 0 => certificates.All.ForClients,
                "none.example" => null,
                _ => certificates.All.Own,
            }))), Tell);
        foreach (string name in new[] { "throws.example", "client.example", "large.example", "keyless.example", "later.example", "none.example" })
        {
            Assert.Equal("no handshake", TlsVisitor.Visit(port, name));
            Assert.StartsWith("Tls13 h2 CN=own:", TlsVisitor.Visit(port));
        }
        Assert.Equal(2, Assert.Single(Ours(app)!.Servers).Tls!.Configurations);         // (what cannot be served leaves nothing behind)
        Assert.StartsWith("Tls13 h2 CN=own:", TlsVisitor.Visit(port, "later.example"));
        (string, string)[] expected =
        [
            ("throws.example", "mine"), ("client.example", "cannot be used as an SSL server certificate"), ("large.example", "more than the 16384 octets"), ("keyless.example", "has no private key"),
            ("later.example", "cannot be used as an SSL server certificate"),
        ];
        Journal.Line[] errors = [.. app.Journal.Lines.Where(line => line.Category == "HttpAsm.AspNetCore.Kestrel" && line.Level >= LogLevel.Warning)];
        Assert.Equal(expected.Length, errors.Length);
        foreach (((string name, string why), Journal.Line error) in expected.Zip(errors))
        {
            Assert.Equal((LogLevel.Error, $"https://127.0.0.1:{port}: the ServerCertificateSelector failed for the name '{name}', or named a certificate that cannot be served."), (error.Level, error.Text));
            Assert.Contains(why, error.Error!.Message);
        }
    }

    /// <summary>A certificate of a callback's that could not be served is tried again with the next client, as on Kestrel, for what it lacked may be there by then: its key, which the user's store gets while the app runs.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ACertificateThatCouldNotBeServedIsTriedAgain(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        string name = $"httpasm-{Guid.NewGuid():N}";
        using X509Certificate2 whole = HttpsCertificates.Alone(name, ECDsa.Create(ECCurve.NamedCurves.nistP256)), keyless = X509CertificateLoader.LoadCertificate(whole.RawData);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
            https.ServerCertificateSelector = (_, _) => keyless))), Tell);
        Assert.Equal("no handshake", TlsVisitor.Visit(port));
        Assert.Equal("no handshake", TlsVisitor.Visit(port));
        using (HttpsCertificates.Stored(whole))
            Assert.StartsWith($"Tls13 h2 CN={name}:", TlsVisitor.Visit(port));
    }

    /// <summary>
    /// A callback hears the name as it does on Kestrel: in the letters that people write it in, where it came in ASCII's ("xn--"), and what there is where it sent none. What is no host name at all, an address say, or octets
    /// that are no text, it hears as there too.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ACallbackHearsTheNameAsOnKestrel()
    {
        Platform.RequireLinuxX64();
        // .NET's client, with names as people write them; and hellos of ours, with whatever stands here in the name's place.
        string[] written = ["a.example.org", "A.Example.ORG", "b\u00fccher.example", "\u65e5\u672c\u8a9e.example", new string('a', 63) + ".example", "localhost", "127.0.0.1", "::1", ""];
        string[] sent =
        [
            "xn--bcher-kva.example", "XN--BCHER-KVA.Example", "xn--99999999.example", "xn--.example", "xn--a.example", "a.xn--wgv71a.example", "x_y.example", "-.example", "a..example", ".example", "a.example.", "1.2.3.4",
            "[::1]", "a b.example", "a/b.example", "a:443", "B\u00fccher.example", "a\u3002example", "xn--ls8h.example", "xn--zcka90c.example", "\u0085.example", new string('a', 64) + ".example", "\ufffd\ufffe.example",
        ];
        byte[][] octets = [.. sent.Select(Encoding.UTF8.GetBytes), [0xff, 0xfe, .. ".example"u8], [.. "b\u00fccher.example".Select(letter => (byte)letter)], [0xc3], [0xed, 0xa0, 0x80, .. ".example"u8]];
        var heard = new Dictionary<string, string[]>();
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            int port = AspNetCoreApp.FreePorts(1);
            string? last = null;
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
                https.ServerCertificateSelector = (_, name) =>
                {
                    Volatile.Write(ref last, name is null ? "null" : $"'{name}'");
                    return certificates.All.Own;
                }))), Tell);
            string Heard(string what, Action come)
            {
                Volatile.Write(ref last, "nothing");
                come();
                return $"{what}: {Volatile.Read(ref last)}";
            }
            heard[server] =
            [
                .. written.Select(name => Heard(name, () =>
                {
                    using TlsVisitor visitor = TlsVisitor.Connect(port, name);
                    Assert.Equal("Tls13 h2 CN=own", visitor.Seen);
                })),
                Heard("no name", () => Hello(port, null)),
                .. octets.Select(name => Heard(Convert.ToHexString(name), () => Hello(port, name))),
            ];
        }
        Assert.Equal(heard["kestrel"], heard["httpasm"]);
        Assert.Contains("b\u00fccher.example: 'b\u00fccher.example'", heard["httpasm"]);
        Assert.Contains($"{Convert.ToHexString("1.2.3.4"u8)}: '1.2.3.4'", heard["httpasm"]);
        Assert.DoesNotContain(heard["httpasm"], line => line.EndsWith("nothing", StringComparison.Ordinal));
    }

    /// <summary>
    /// Sends a client's first hello with any octets where its name stands, and waits for the server's answer, whatever that is. The library's own client sends host names alone, so another name of the same length is
    /// written over the one that it was given. (Nothing comes of the handshake then: the two ends have read two different hellos.)
    /// </summary>
    /// <param name="port">The server's port.</param>
    /// <param name="name">The octets, one to 253 of them; null: a hello without a name.</param>
    private static void Hello(int port, byte[]? name)
    {
        // (Labels of 63 letters at the most, and a letter at each end.)
        string? place = name is null ? null : string.Concat(Enumerable.Range(0, name.Length).Select(i => i % 60 == 59 && i != name.Length - 1 ? '.' : 'n'));
        using var client = new HttpsWire(port, ["h2"], serverName: place) { AutoFlush = false };
        byte[] hello = client.Tls.TakeOutput();
        if (name is not null)
        {
            // (With its kind and its length before it, RFC 6066 3: a single letter stands among the hello's random octets as well.)
            byte[] entry = [0, 0, (byte)name.Length, .. Encoding.ASCII.GetBytes(place!)];
            int at = hello.AsSpan().IndexOf(entry);
            Assert.True(at > 0 && hello.AsSpan(at + 1).IndexOf(entry) < 0, "the name does not stand in the hello as it was given, or twice");
            name.CopyTo(hello, at + 3);
        }
        client.SendRaw(hello);
        Assert.True(client.Pump(wire => wire.ReceivedOctets > 0), "no answer to the hello");
    }

    /// <summary>
    /// Who asks for a name that nobody has gets no connection, from either server. This one says why, in TLS' own word for it (RFC 6066 3: unrecognized_name); Kestrel closes without any.
    /// </summary>
    /// <param name="way">How the endpoint says its certificates: by names, or by a callback that knows none for this one.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("names")]
    [InlineData("a callback")]
    public async Task ANameThatNobodyHasIsAnsweredWithTlsOwnWord(string way)
    {
        Platform.RequireLinuxX64();
        foreach ((string server, uint? alert) in new (string, uint?)[] { ("kestrel", null), ("httpasm", 112) })
        {
            int port = AspNetCoreApp.FreePorts(1);
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
            {
                if (way == "names")
                    foreach ((string key, string value) in new[] { ("Endpoints:Web:Url", $"https://127.0.0.1:{port}") }.Concat(Sni("a.example.org", "own.pfx")))
                        builder.Configuration["Kestrel:" + key] = value.Replace("~", certificates.All.Folder);
                else
                    In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https => https.ServerCertificateSelector = (_, name) => name == "a.example.org" ? certificates.All.Own : null)));
            }, Tell);
            using var client = new HttpsWire(port, ["h2"], serverName: "b.example.org");
            Assert.False(client.Pump(wire => wire.ConnectedFlags is not null), $"{server} served it");
            Assert.True(client.Ended || client.Alert is not null, $"{server} let it wait");
            Assert.Equal((server, alert, alert is not null), (server, client.Alert, client.AlertFromPeer));
        }
    }

    // ---- sessions, load, and clients that are none -----------------------------------------------------------

    /// <summary>
    /// A client that comes back goes on with its session, over either version of TLS, whether the endpoint has one certificate, names, or a callback: the keys of its tickets outlive one renewal, and not two.
    /// </summary>
    /// <param name="way">How the endpoint says its certificate.</param>
    /// <param name="version">The version of TLS that it speaks.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("one certificate", SslProtocols.Tls13)]
    [InlineData("one certificate", SslProtocols.Tls12)]
    [InlineData("names", SslProtocols.Tls13)]
    [InlineData("names", SslProtocols.Tls12)]
    [InlineData("a callback", SslProtocols.Tls13)]
    [InlineData("a callback", SslProtocols.Tls12)]
    public async Task AClientThatComesBackGoesOnWithItsSession(string way, SslProtocols version)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            if (way == "names")
            {
                builder.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{port}";
                builder.Configuration["Kestrel:Endpoints:Web:Sni:*:Certificate:Path"] = certificates.All.In("own.pfx");
                builder.Configuration["Kestrel:Endpoints:Web:Sni:*:Certificate:Password"] = HttpsCertificates.Password;
                builder.Configuration["Kestrel:Endpoints:Web:Sni:*:SslProtocols:0"] = version.ToString();
            }
            else
                In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.All.Own, https =>
                {
                    https.SslProtocols = version;
                    if (way == "a callback")
                        https.ServerCertificateSelector = (_, _) => certificates.All.Own;
                })));
        }, Tell);
        TlsEndpoint tls = Assert.Single(Ours(app)!.Servers).Tls!;
        using var world = new TlsTickets();
        world.UseRealTime();
        byte[] session = Came(null, resumed: false)!;
        Assert.NotNull(session);
        Came(session, resumed: true);
        tls.RenewTickets();
        Came(session, resumed: true);
        tls.RenewTickets();
        Came(session, resumed: false);

        // One connection: a request and its answer; the session that it leaves behind.
        byte[]? Came(byte[]? with, bool resumed)
        {
            using var client = new HttpsWire(port, ["http/1.1"], world, with);
            Assert.True(client.Pump(wire => wire.ConnectedFlags is not null), $"no handshake: alert {client.Alert}");
            Assert.Equal(resumed, (client.ConnectedFlags & TlsEngine.EventResumed) != 0);
            client.Write("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            Assert.True(client.Pump(wire => Encoding.Latin1.GetString([.. wire.Plain]).Contains($"at {port}")), "no answer");
            Assert.Equal(version == SslProtocols.Tls13 ? 0x0304 : 0x0303, client.Tls.Version());
            return client.Tls.Sessions.FirstOrDefault();
        }
    }

    /// <summary>Clients that come all at once each get the certificate of the name that they ask for, though the first of each has it prepared while the others wait, and the app's answers.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ManyClientsAtOnceGetTheirOwnCertificates(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
            https.ServerCertificateSelector = (_, name) => X509CertificateLoader.LoadPkcs12FromFile(certificates.All.In(name == "own.example" ? "own.pfx" : "other.pfx"), HttpsCertificates.Password)))), Tell);
        string[] seen = await Task.WhenAll(Enumerable.Range(0, 200).Select(i => Task.Run(() => TlsVisitor.Visit(port, i % 2 == 0 ? "own.example" : "other.example", i % 3 == 0 ? "http/1.1" : "h2",
            i % 5 == 0 ? SslProtocols.Tls12 : SslProtocols.None), Ct)));
        for (int i = 0; i < seen.Length; i++)
        {
            string name = i % 2 == 0 ? "own" : "other";
            Assert.Equal($"{(i % 5 == 0 ? "Tls12" : "Tls13")} {(i % 3 == 0 ? "http/1.1" : "h2")} CN={name}: 200 https://{name}.example/ in {(i % 3 == 0 ? "HTTP/1.1" : "HTTP/2")}, safe, at {port}", seen[i]);
        }
        if (Ours(app) is { } ours)
            Assert.Equal(3, Assert.Single(ours.Servers).Tls!.Configurations);
    }

    /// <summary>What comes to an HTTPS endpoint and is no TLS gets no HTTP in answer, as on Kestrel, and nobody else minds: a request in the clear, HTTP/2's preface, octets that are nothing.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task AnHttpsEndpointAnswersNothingInTheClear(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        int requests = 0;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.All.Own))), app =>
        {
            app.Use((context, next) =>
            {
                Interlocked.Increment(ref requests);
                return next(context);
            });
            Tell(app);
        });
        foreach (byte[] octets in new[] { "GET / HTTP/1.1\r\nHost: test\r\n\r\n"u8.ToArray(), H2Connection.Preface, new byte[64], [22, 3, 1, 0, 4, 1, 0, 0, 0] })
        {
            using var client = new RawConnection(port);
            client.Send(octets);
            Exception end = Assert.ThrowsAny<Exception>(() => client.ReadResponse());
            Assert.True(end is IOException or System.Net.Sockets.SocketException { SocketErrorCode: System.Net.Sockets.SocketError.ConnectionReset }, $"{end}");
        }
        Assert.StartsWith("Tls13 h2 CN=own:", TlsVisitor.Visit(port));
        Assert.Equal(1, requests);
    }

    /// <summary>
    /// Requests and answers of every size go through TLS whole, in every model, over HTTP/1.1 and HTTP/2: small ones, some that fill records exactly, and some of megabytes, which HttpAsm sends from the app's own buffers.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task BodiesOfEverySizeGoThroughTls(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, options => options.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(certificates.All.Own))), app => app.Run(async context =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body);
            context.Response.ContentType = context.Request.ContentType;
            context.Response.ContentLength = body.Length;
            await context.Response.Body.WriteAsync(body.GetBuffer().AsMemory(0, (int)body.Length));
        }));
        using var handler = new SocketsHttpHandler { SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true } };
        using var client = new HttpClient(handler) { BaseAddress = new Uri($"https://127.0.0.1:{port}"), Timeout = TimeSpan.FromSeconds(60) };
        foreach (Version version in new[] { HttpVersion.Version11, HttpVersion.Version20 })
            foreach (int size in new[] { 0, 1, 1000, 16_383, 16_384, 16_385, 100_000, 3_000_000 })
            {
                byte[] content = new byte[size];
                new Random(size).NextBytes(content);
                using var request = new HttpRequestMessage(HttpMethod.Post, "/") { Version = version, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = new ByteArrayContent(content) };
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                using HttpResponseMessage response = await client.SendAsync(request, Ct);
                Assert.Equal((HttpStatusCode.OK, version), (response.StatusCode, response.Version));
                byte[] answer = await response.Content.ReadAsByteArrayAsync(Ct);
                Assert.True(content.AsSpan().SequenceEqual(answer), $"{size} octets over HTTP/{version}");
            }
        if (Ours(app) is { } ours)
            Assert.True(SpinWait.SpinUntil(() => ours.LentBuffers == 0, 10_000), $"{ours.LentBuffers} buffers are still out");
    }

    /// <summary>An app that tells how its request came.</summary>
    /// <param name="app">The app.</param>
    private static void Tell(WebApplication app) => app.Run(context =>
    {
        string text = $"{context.Request.Scheme}://{context.Request.Host}{context.Request.Path} in {context.Request.Protocol}, {(context.Request.IsHttps ? "safe" : "open")}, at {context.Connection.LocalPort}";
        context.Response.ContentLength = text.Length;       // (the tests' client reads no chunks)
        return context.Response.WriteAsync(text);
    });
}
