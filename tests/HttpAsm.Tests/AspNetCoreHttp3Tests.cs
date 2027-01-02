using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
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
/// HTTP/3 as an ASP.NET Core app asks for it: every way to say so, who finds it and who is told of it, by which certificate it is served; what the app hears of such a request; how it ends, changes and is refused. Each way is said on
/// Kestrel in the same lines, whose HTTP/3 stands on Microsoft's msquic: where the machine has one, the same client has to see the same of both servers.
/// </summary>
/// <remarks>
/// <para>Until 2027-01-01 the server refused to start where an app asks for HTTP/3 over HTTPS.</para>
/// <para>Few machines have a msquic. Without one Kestrel's tests here are skipped, and this server is held to the same expectations alone: tests/interop/run.sh runs this class where there is one.</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificates, and the files of them.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreHttp3Tests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>The certificates of this class' tests, made once.</summary>
    public sealed class Certificates : IDisposable
    {
        /// <summary>They themselves.</summary>
        internal HttpsCertificates All { get; } = new();

        /// <inheritdoc/>
        public void Dispose() => All.Dispose();
    }

    /// <summary>All three versions of HTTP.</summary>
    private const HttpProtocols All = HttpProtocols.Http1AndHttp2AndHttp3;

    /// <summary>The certificate that most apps have.</summary>
    private X509Certificate2 Own => certificates.All.Own;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- every way to ask for it ---------------------------------------------------------------------------

    /// <summary>One client that comes to an app, and what it is to see.</summary>
    /// <param name="Version">3: it comes over QUIC; 2: over TCP, and offers HTTP/2 and HTTP/1.1; 1: HTTP/1.1 alone.</param>
    /// <param name="Sees">The protocol and the certificates, behind the version of TLS where that is not 1.3: "h3 CN=own", "Tls12 h2 CN=own"; with " +h3" where the answer tells of HTTP/3 at the same port. Or "nobody", "no handshake".</param>
    /// <param name="Name">The name that it asks for; null: none.</param>
    /// <param name="Offset">Which of the app's ports it comes to.</param>
    /// <param name="Address">Which of this machine's addresses.</param>
    /// <param name="OnKestrel">What it sees on Kestrel; null: the same; empty: it does not come there.</param>
    private sealed record Client(int Version, string Sees, string? Name = "localhost", int Offset = 0, string Address = "127.0.0.1", string? OnKestrel = null);

    /// <summary>A way to ask for HTTP/3.</summary>
    /// <param name="Say">Says it, for a first port of three free ones in a row.</param>
    /// <param name="Clients">Who comes, and what they see.</param>
    private sealed record Way(Action<WebApplicationBuilder, int, HttpsCertificates> Say, params Client[] Clients);

    /// <summary>What an app says of Kestrel's options in <c>ConfigureKestrel</c>.</summary>
    /// <param name="builder">The app's builder.</param>
    /// <param name="configure">The callback.</param>
    private static void In(WebApplicationBuilder builder, Action<KestrelServerOptions> configure) => builder.WebHost.ConfigureKestrel(configure);

    /// <summary>A way that is said of one endpoint in code.</summary>
    /// <param name="use">Says it.</param>
    /// <param name="clients">Who comes.</param>
    /// <returns>The way.</returns>
    private static Way Code(Action<ListenOptions, HttpsCertificates> use, params Client[] clients) => new((b, p, c) => In(b, o => o.Listen(IPAddress.Loopback, p, listen => use(listen, c))), clients);

    /// <summary>A way that is said in the "Kestrel" section of the configuration, beside a certificate for all endpoints, "own".</summary>
    /// <param name="clients">Who comes.</param>
    /// <param name="settings">Its settings, below "Kestrel": "{0}" stands for the port, "{1}" for the next one, "~" for the folder with the certificates' files.</param>
    /// <returns>The way.</returns>
    private static Way Configured(Client[] clients, params (string Key, string Value)[] settings) => new((b, p, c) =>
    {
        foreach ((string key, string value) in settings.Prepend(("Certificates:Default:Password", HttpsCertificates.Password)).Prepend(("Certificates:Default:Path", "~/own.pfx")))
            b.Configuration["Kestrel:" + key] = value.Replace("{0}", p.ToString()).Replace("{1}", (p + 1).ToString()).Replace("~", c.Folder);
    }, clients);

    /// <summary>One line of a configuration, for an https endpoint at the first port.</summary>
    private static readonly (string, string) s_url = ("Endpoints:Web:Url", "https://127.0.0.1:{0}");

    /// <summary>One more, for all versions at that endpoint.</summary>
    private static readonly (string, string) s_all = ("Endpoints:Web:Protocols", "Http1AndHttp2AndHttp3");

    /// <summary>A certificate for a name of the configuration's.</summary>
    /// <param name="name">The name.</param>
    /// <param name="file">The certificate's file, whose password is the usual one.</param>
    /// <returns>The lines.</returns>
    private static (string, string)[] Sni(string name, string file) => [($"Endpoints:Web:Sni:{name}:Certificate:Path", $"~/{file}"), ($"Endpoints:Web:Sni:{name}:Certificate:Password", HttpsCertificates.Password)];

    /// <summary>Who comes to an endpoint with all three versions and the certificate "own": one client of each, of whom those over TCP are told of HTTP/3.</summary>
    private static readonly Client[] s_ofAll = [new(3, "h3 CN=own"), new(2, "h2 CN=own +h3"), new(1, "http/1.1 CN=own +h3")];

    /// <summary>A client that comes to one of the machine's further addresses, and is answered from that one. (msquic answers from the machine's first address on this way, which is somebody else to a client: nobody reaches Kestrel so.)</summary>
    private static readonly Client s_atAnotherAddress = new(3, "h3 CN=own", Address: "127.0.0.2", OnKestrel: "");

    /// <summary>A client over HTTP/3 for a name of the configuration's: Kestrel has HTTP/3 for none of those, whatever protocols they name.</summary>
    /// <param name="name">The name.</param>
    /// <param name="sees">What it sees.</param>
    /// <returns>The client.</returns>
    private static Client Named(string? name, string sees) => new(3, sees, name, OnKestrel: "no handshake");

    /// <summary>The ways, by name.</summary>
    private static readonly Dictionary<string, Way> s_ways = new()
    {
        // In code.
        ["Protocols behind UseHttps"] = Code((listen, c) => listen.UseHttps(c.Own).Protocols = All, s_ofAll),
        ["Protocols before UseHttps"] = Code((listen, c) =>
        {
            listen.Protocols = All;
            listen.UseHttps(c.Own);
        }, s_ofAll),
        ["HTTP/3 alone"] = Code((listen, c) => listen.UseHttps(c.Own).Protocols = HttpProtocols.Http3, new(3, "h3 CN=own"), new(2, "nobody")),
        ["HTTP/3 beside HTTP/1.1"] = Code((listen, c) => listen.UseHttps(c.Own).Protocols = HttpProtocols.Http1 | HttpProtocols.Http3, new(3, "h3 CN=own"), new(2, "http/1.1 CN=own +h3")),
        ["HTTP/3 beside HTTP/2"] = Code((listen, c) => listen.UseHttps(c.Own).Protocols = HttpProtocols.Http2 | HttpProtocols.Http3, new(3, "h3 CN=own"), new(2, "h2 CN=own +h3")),
        ["DisableAltSvcHeader"] = Code((listen, c) =>
        {
            listen.UseHttps(c.Own).Protocols = All;
            listen.DisableAltSvcHeader = true;
        }, new(3, "h3 CN=own"), new(2, "h2 CN=own"), new(1, "http/1.1 CN=own")),
        ["DisableAltSvcHeader, HTTP/3 alone"] = Code((listen, c) =>
        {
            listen.UseHttps(c.Own).Protocols = HttpProtocols.Http3;
            listen.DisableAltSvcHeader = true;
        }, new(3, "h3 CN=own"), new(2, "nobody")),
        ["no word of it"] = Code((listen, c) => listen.UseHttps(c.Own), new(3, "nobody"), new(2, "h2 CN=own"), new(1, "http/1.1 CN=own")),
        ["two endpoints, each its own"] = new((b, p, c) => In(b, o =>
        {
            o.Listen(IPAddress.Loopback, p, listen => listen.UseHttps(c.Own).Protocols = All);
            o.Listen(IPAddress.Loopback, p + 1, listen => listen.UseHttps(c.Other).Protocols = HttpProtocols.Http3);
            o.Listen(IPAddress.Loopback, p + 2, listen => listen.UseHttps(c.Leaf, https => https.ServerCertificateChain = [c.Middle]));
        }), [.. s_ofAll, new(3, "h3 CN=other", Offset: 1), new(2, "nobody", Offset: 1), new(3, "nobody", Offset: 2), new(2, "h2 CN=leaf CN=middle", Offset: 2)]),
        // For URLs, by defaults.
        ["a URL and defaults"] = new((b, p, c) =>
        {
            b.WebHost.UseUrls($"https://127.0.0.1:{p}");
            In(b, o =>
            {
                o.ConfigureEndpointDefaults(listen => listen.Protocols = All);
                o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own);
            });
        }, s_ofAll),
        ["two URLs and defaults, one of them in the clear"] = new((b, p, c) =>
        {
            b.WebHost.UseUrls($"https://127.0.0.1:{p};http://127.0.0.1:{p + 1}");
            In(b, o => o.ConfigureEndpointDefaults(listen => listen.Protocols |= HttpProtocols.Http3));
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        }, [.. s_ofAll, new(3, "nobody", Offset: 1), new(2, "no handshake", Offset: 1)]),
        ["defaults that hide it"] = new((b, p, c) =>
        {
            b.WebHost.UseUrls($"https://127.0.0.1:{p}");
            In(b, o => o.ConfigureEndpointDefaults(listen => (listen.Protocols, listen.DisableAltSvcHeader) = (All, true)));
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        }, new(3, "h3 CN=own"), new(2, "h2 CN=own")),
        ["defaults that take it away again"] = new((b, p, c) =>
        {
            b.Configuration["Kestrel:EndpointDefaults:Protocols"] = "Http1AndHttp2AndHttp3";
            b.WebHost.UseUrls($"https://127.0.0.1:{p}");
            In(b, o => o.ConfigureEndpointDefaults(listen => listen.Protocols &= ~HttpProtocols.Http3));
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificate = c.Own));
        }, new(3, "nobody"), new(2, "h2 CN=own")),
        // In the configuration.
        ["a configured endpoint"] = Configured(s_ofAll, s_url, s_all),
        ["a configured endpoint, HTTP/3 alone"] = Configured([new(3, "h3 CN=own"), new(2, "nobody")], s_url, ("Endpoints:Web:Protocols", "http3")),
        ["configured defaults, and an endpoint that says otherwise"] = Configured([.. s_ofAll, new(3, "nobody", Offset: 1), new(2, "http/1.1 CN=own", Offset: 1)], s_url, ("EndpointDefaults:Protocols", "Http1AndHttp2AndHttp3"),
            ("Endpoints:Two:Url", "https://127.0.0.1:{1}"), ("Endpoints:Two:Protocols", "Http1")),
        ["a configured endpoint with a callback for it"] = new((b, p, c) =>
        {
            b.Configuration["Mine:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            b.WebHost.ConfigureKestrel((context, o) => o.Configure(context.Configuration.GetSection("Mine")).Endpoint("Web", web =>
            {
                web.HttpsOptions.ServerCertificate = c.Own;
                web.ListenOptions.Protocols = All;
            }));
        }, s_ofAll),
        ["the loader's endpoint"] = new((b, p, c) => In(b, o => o.Configure().Endpoint(IPAddress.Loopback, p, listen => listen.UseHttps(c.Own).Protocols = All)), s_ofAll),
        // Where it listens.
        ["localhost"] = new((b, p, c) => In(b, o => o.ListenLocalhost(p, listen => listen.UseHttps(c.Own).Protocols = All)),
            // (msquic has UDP's port on every address, and lets who comes to another one wait.)
            [.. s_ofAll, new(3, "h3 CN=own", Address: "::1"), new(2, "h2 CN=own +h3", Address: "::1"), new(3, "nobody", Address: "127.0.0.2", OnKestrel: "")]),
        ["localhost, HTTP/3 alone"] = new((b, p, c) => In(b, o => o.ListenLocalhost(p, listen => listen.UseHttps(c.Own).Protocols = HttpProtocols.Http3)),
            new(3, "h3 CN=own"), new(3, "h3 CN=own", Address: "::1"), new(2, "nobody"), new(2, "nobody", Address: "::1")),
        ["every address"] = new((b, p, c) => In(b, o => o.ListenAnyIP(p, listen => listen.UseHttps(c.Own).Protocols = All)),
            [.. s_ofAll, s_atAnotherAddress, new(3, "h3 CN=own", Address: "::1"), new(2, "h2 CN=own +h3", Address: "::1")]),
        ["every address, HTTP/3 alone"] = new((b, p, c) => In(b, o => o.ListenAnyIP(p, listen => listen.UseHttps(c.Own).Protocols = HttpProtocols.Http3)),
            new(3, "h3 CN=own"), s_atAnotherAddress, new(3, "h3 CN=own", Address: "::1")),
        ["every address of IPv4"] = new((b, p, c) => In(b, o => o.Listen(IPAddress.Any, p, listen => listen.UseHttps(c.Own).Protocols = All)),
            new(3, "h3 CN=own"), s_atAnotherAddress, new(2, "h2 CN=own +h3", Address: "127.0.0.2")),
        // By which certificate.
        ["TLS 1.2 alone for the others"] = Code((listen, c) => listen.UseHttps(c.Own, https => https.SslProtocols = SslProtocols.Tls12).Protocols = All, new(3, "h3 CN=own"), new(2, "Tls12 h2 CN=own +h3")),
        ["a certificate and the one between it and its root"] = Code((listen, c) => listen.UseHttps(c.Leaf, https => https.ServerCertificateChain = [c.Middle]).Protocols = All,
            // (.NET's QUIC goes by the certificate alone, and has the one between from nowhere.)
            new(3, "h3 CN=leaf CN=middle", OnKestrel: "h3 CN=leaf"), new(2, "h2 CN=leaf CN=middle +h3")),
        ["a certificate that takes many packets"] = Code((listen, c) => listen.UseHttps(c.Large).Protocols = All, new(3, "h3 CN=large"), new(2, "h2 CN=large +h3")),
        ["an RSA key"] = Code((listen, _) => listen.UseHttps(HttpsCertificates.Alone("rsa", RSA.Create(2048))).Protocols = All, new(3, "h3 CN=rsa"), new(2, "h2 CN=rsa +h3")),
        ["a key on P-384"] = Code((listen, _) => listen.UseHttps(HttpsCertificates.Alone("p384", ECDsa.Create(ECCurve.NamedCurves.nistP384))).Protocols = All, new(3, "h3 CN=p384"), new(2, "h2 CN=p384 +h3")),
        // By the name that a client asks for.
        ["names"] = Configured([
            Named("a.example.org", "h3 CN=own"), Named("b.example.org", "h3 CN=other"), Named("x.a.example.org", "h3 CN=other"), Named("A.Example.ORG", "h3 CN=own"), Named("other.test", "h3 CN=leaf CN=middle"),
            Named(null, "h3 CN=leaf CN=middle"), new(2, "h2 CN=own +h3", "a.example.org"), new(2, "h2 CN=leaf CN=middle +h3", "other.test"),
        ], [s_url, s_all, .. Sni("a.example.org", "own.pfx"), .. Sni("*.example.org", "other.pfx"), ("Endpoints:Web:Sni:*:Certificate:Path", "~/chain.crt"), ("Endpoints:Web:Sni:*:Certificate:KeyPath", "~/leaf.key")]),
        ["names, and nothing for the others"] = Configured([Named("a.example.org", "h3 CN=other"), new(3, "no handshake", "b.example.org"), new(3, "no handshake", null)], [s_url, s_all, .. Sni("a.example.org", "other.pfx")]),
        // (Of the first name nobody is told that there is HTTP/3: it has none.)
        ["a name without HTTP/3 beside one with it"] = Configured([
            new(3, "no handshake", "a.example.org"), Named("b.example.org", "h3 CN=own"), new(2, "h2 CN=own", "a.example.org"), new(1, "http/1.1 CN=own", "a.example.org"), new(2, "h2 CN=own +h3", "b.example.org"),
        ], s_url, s_all, ("Endpoints:Web:Sni:a.example.org:Protocols", "Http1AndHttp2"), ("Endpoints:Web:Sni:*:Protocols", "Http1AndHttp2AndHttp3")),
        // (Kestrel serves the first name in HTTP/1.1, which nobody has asked it for.)
        ["a name with HTTP/3 alone"] = Configured([
            Named("a.example.org", "h3 CN=own"), new(2, "no handshake", "a.example.org", OnKestrel: "- CN=own"), new(2, "h2 CN=own +h3", "b.example.org"),
        ], s_url, s_all, ("Endpoints:Web:Sni:a.example.org:Protocols", "Http3"), ("Endpoints:Web:Sni:*:Protocols", "Http1AndHttp2AndHttp3")),
        ["a name with HTTP/3 where the endpoint has none"] = Configured([new(3, "nobody", "a.example.org"), new(2, "h2 CN=own", "a.example.org", OnKestrel: "h2 CN=own +h3")], s_url,
            ("Endpoints:Web:Sni:a.example.org:Protocols", "Http1AndHttp2AndHttp3")),
        // By a callback.
        ["a callback by name"] = Code((listen, c) => listen.UseHttps(https => https.ServerCertificateSelector = (_, name) => name switch
        {
            "a.example.org" => c.Own,
            "b.example.org" => null,
            "c.example.org" => throw new TimeZoneNotFoundException("mine"),
            "d.example.org" => c.ForClients,                            // (which is refused, there and then)
            _ => c.Other,
        }).Protocols = All, new(3, "h3 CN=own", "a.example.org"), new(3, "no handshake", "b.example.org"), new(3, "no handshake", "c.example.org"), new(3, "no handshake", "d.example.org"), new(3, "h3 CN=other", "e.example.org"),
            new(3, "h3 CN=other", null), new(2, "h2 CN=own +h3", "a.example.org")),
        ["a callback by name, HTTP/3 alone"] = Code((listen, c) => listen.UseHttps(https => https.ServerCertificateSelector = (_, name) => name == "a.example.org" ? c.Own : c.Other).Protocols = HttpProtocols.Http3,
            new(3, "h3 CN=own", "a.example.org"), new(3, "h3 CN=other", "b.example.org")),
        ["names that leave it to a callback"] = new((b, p, c) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"https://127.0.0.1:{p}";
            b.Configuration["Kestrel:Endpoints:Web:Protocols"] = "Http1AndHttp2AndHttp3";
            b.Configuration["Kestrel:Endpoints:Web:Sni:*.example.org:ClientCertificateMode"] = "NoCertificate";
            In(b, o => o.ConfigureHttpsDefaults(https => https.ServerCertificateSelector = (_, name) => name == "a.example.org" ? c.Own : c.Other));
        }, Named("a.example.org", "h3 CN=own"), Named("b.example.org", "h3 CN=other"), new(3, "no handshake", "other.test"), new(2, "h2 CN=other +h3", "b.example.org")),
    };

    /// <summary>The ways' names.</summary>
    public static TheoryData<string> Ways => new(s_ways.Keys);

    /// <summary>
    /// Whichever way an app asks for HTTP/3, its clients find it where it was asked for, at the port of the other versions, by the certificate for their name; clients over TCP are told of it, unless the app has them not told, or their
    /// name has none.
    /// </summary>
    /// <param name="way">Which of <see cref="Ways"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task ClientsFindWhatTheAppAsksFor(string way)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(3);
        (string saw, _) = await Seen("httpasm", s_ways[way], port);
        Assert.Equal(Expected(s_ways[way], port, isKestrel: false), saw);
    }

    /// <summary>The same lines on Kestrel lead to the same, but where a way says otherwise; and the two servers name the same addresses and log the same of their start.</summary>
    /// <param name="way">Which of <see cref="Ways"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task KestrelShowsThemTheSame(string way)
    {
        AspNetCoreApp.RequireHttp3Of("kestrel");
        int port = AspNetCoreApp.FreePorts(3);
        (string saw, string said) = await Seen("kestrel", s_ways[way], port);
        Assert.Equal(Expected(s_ways[way], port, isKestrel: true), saw);
        Assert.Equal(said, (await Seen("httpasm", s_ways[way], AspNetCoreApp.FreePorts(3))).Said);         // (elsewhere: msquic lets go of its port some time behind Kestrel's stop)
    }

    /// <summary>What the clients of a way are to say, each in a line.</summary>
    /// <param name="way">The way.</param>
    /// <param name="port">The first of its ports.</param>
    /// <param name="isKestrel">Whether they come to Kestrel.</param>
    /// <returns>The lines.</returns>
    private static string Expected(Way way, int port, bool isKestrel) => string.Join('\n', Coming(way, isKestrel).Select(client => Whole(client, isKestrel ? client.OnKestrel ?? client.Sees : client.Sees, port)));

    /// <summary>The clients of a way that can come on this machine.</summary>
    /// <param name="way">The way.</param>
    /// <param name="isKestrel">Whether they come to Kestrel.</param>
    /// <returns>The clients.</returns>
    private static IEnumerable<Client> Coming(Way way, bool isKestrel) => way.Clients.Where(client => (AspNetCoreApp.HasIPv6 || !client.Address.Contains(':')) && !(isKestrel && client.OnKestrel == ""));

    /// <summary>What a client says of its visit, in full.</summary>
    /// <param name="client">The client.</param>
    /// <param name="sees">What it sees, as <see cref="Client.Sees"/> has it.</param>
    /// <param name="port">The first of the app's ports.</param>
    /// <returns>The line.</returns>
    private static string Whole(Client client, string sees, int port)
    {
        string text = sees.Replace(" +h3", "");
        if (text.Contains("CN="))
        {
            string spoken = client.Version == 3 ? "HTTP/3" : text.Contains("h2 ") ? "HTTP/2" : "HTTP/1.1";
            text = $"{(text.StartsWith("Tls", StringComparison.Ordinal) ? "" : "Tls13 ")}{text}: 200 https://{client.Name ?? "127.0.0.1"}/ in {spoken}, safe, at {port + client.Offset}";
            if (sees.EndsWith(" +h3", StringComparison.Ordinal))
                text += $" [h3=\":{port + client.Offset}\"; ma=86400]";
        }
        return $"{text} <- {client.Version} {client.Name} {client.Address}+{client.Offset}";
    }

    /// <summary>One client's visit.</summary>
    /// <param name="client">The client.</param>
    /// <param name="port">The first of the app's ports.</param>
    /// <param name="patience">For how long it waits for a handshake over QUIC, in milliseconds.</param>
    /// <returns>What it says, as <see cref="Whole"/> has it.</returns>
    private static string Visit(Client client, int port, int patience = 10_000)
    {
        IPAddress address = IPAddress.Parse(client.Address);
        string text;
        try
        {
            text = client.Version == 3 ? Http3Visitor.Visit(port + client.Offset, client.Name, address: address, patience: patience)
                : TlsVisitor.Visit(port + client.Offset, client.Name, client.Version == 2 ? "h2 http/1.1" : "http/1.1", address: address, tellsAltSvc: true);
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
        {
            text = "nobody";
        }
        return $"{text} <- {client.Version} {client.Name} {client.Address}+{client.Offset}";
    }

    /// <summary>What Kestrel says of a single connection, or of the machine, and the library does not; and of HTTP/2 without TLS, which is there on this server.</summary>
    private static readonly string[] s_unsaid = ["HTTP/2 is not enabled for", "the heartbeat has been running", "Unhandled exception while processing", "HTTP/2 over TLS was not negotiated on an HTTP/2-only endpoint"];

    /// <summary>What there is to see of an app that asks for HTTP/3 in one way.</summary>
    /// <param name="server">The server.</param>
    /// <param name="way">The way.</param>
    /// <param name="port">The first of its ports.</param>
    /// <returns>What each client saw; and the server's addresses with what was logged of its start, each port as its place in the row: ":+0".</returns>
    private async Task<(string Saw, string Said)> Seen(string server, Way way, int port)
    {
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => way.Say(builder, port, certificates.All), Tell);
        string said = string.Join('\n', app.Addresses.Concat(app.Journal.Of("Microsoft.AspNetCore.Server.Kestrel")).Concat(app.Journal.Of("Microsoft.Hosting.Lifetime")).Where(static line => !s_unsaid.Any(line.Contains)));
        for (int i = 0; i < 3; i++)
            said = said.Replace($":{port + i}", $":+{i}");
        said = said.Replace("will use HTTP/1.1 and HTTP/2.", "will use HTTP/1.1.");                // (of an endpoint in the clear, where this server has both, and says so)
        return (string.Join('\n', Coming(way, server == "kestrel").Select(client => Visit(client, port))), said);
    }

    /// <summary>An app that tells how its request came.</summary>
    /// <param name="app">The app.</param>
    private static void Tell(WebApplication app) => app.Run(static context =>
        Say(context, $"{context.Request.Scheme}://{context.Request.Host}{context.Request.Path} in {context.Request.Protocol}, {(context.Request.IsHttps ? "safe" : "open")}, at {context.Connection.LocalPort}"));

    /// <summary>Answers with a text, and says how long it is: Kestrel would send it in chunks else, which this suite's client of HTTP/1.1 does not read.</summary>
    /// <param name="context">The request.</param>
    /// <param name="text">The text.</param>
    /// <returns>The answer.</returns>
    private static Task Say(HttpContext context, string text)
    {
        byte[] octets = Encoding.UTF8.GetBytes(text);
        context.Response.ContentLength = octets.Length;
        return context.Response.Body.WriteAsync(octets).AsTask();
    }

    /// <summary>The server's own options take the same lines, and defaults for every endpoint, of which <c>ConfigureKestrel</c>'s are Kestrel's class' alone.</summary>
    /// <param name="byDefaults">Whether the protocols are said of every endpoint.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheServersOwnOptionsTakeTheSameLines(bool byDefaults)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => builder.WebHost.UseHttpAsm(o =>
        {
            if (byDefaults)
                o.ConfigureEndpointDefaults(listen => listen.UseHttps(Own).Protocols = All);
            o.Listen(IPAddress.Loopback, port, listen =>
            {
                if (!byDefaults)
                    listen.UseHttps(Own).Protocols = All;
            });
        }), Tell);
        Assert.Equal([.. s_ofAll.Select(client => Whole(client, client.Sees, port))], s_ofAll.Select(client => Visit(client, port)));
    }

    /// <summary>
    /// An app that says itself which other versions there are is not contradicted, over either of the older ones. Who does not is told by its server: with the first answer of each connection, where Kestrel says it with every one, over
    /// HTTP/3 too.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task AnAppsOwnAltSvcStands(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = All)), app => app.Run(static context =>
        {
            if (context.Request.Path == "/own")
                context.Response.Headers.AltSvc = "h3=\"elsewhere.example:443\"";
            return Say(context, "ok");
        }));
        string own = "h3=\"elsewhere.example:443\"", servers = $"h3=\":{port}\"; ma=86400";
        string? again = server == "kestrel" ? servers : null;
        foreach (string protocol in new[] { "http/1.1", "h2" })
        {
            using TlsVisitor visitor = TlsVisitor.Connect(port, protocols: protocol);
            using IDisposable wire = protocol == "h2" ? visitor.Http2() : visitor.Http1();
            Assert.Equal([servers, again, own, again], new[] { "/", "/", "/own", "/" }.Select((path, i) => Told(wire, path, 1 + 2 * i)));
        }
        foreach ((string first, string? said) in new[] { ("/own", own), ("/", servers) })
        {
            using TlsVisitor visitor = TlsVisitor.Connect(port);
            Assert.Equal(("200 ok", said), (visitor.Get(first), visitor.AltSvc));
        }
        using Http3Visitor three = Http3Visitor.Connect(port);
        Assert.Equal([again, own], new[] { "/", "/own" }.Select(path => three.Ask("GET", path).Field("alt-svc")));

        // What one answer on a connection says of it.
        static string? Told(IDisposable wire, string path, int stream)
        {
            if (wire is H2Connection two)
            {
                two.SendRequest(stream, path: path);
                return two.ReadResponse(stream).Fields.SingleOrDefault(static field => field.Name == "alt-svc")?.Value;
            }
            var one = (RawConnection)wire;
            one.Send($"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            return one.ReadResponse().Field("Alt-Svc");
        }
    }

    // ---- where it listens ------------------------------------------------------------------------------------

    /// <summary>
    /// The kernel may choose the port of an endpoint that has HTTP/3 alone. Beside TCP it cannot: UDP's port of the same number may be somebody else's. Kestrel leaves HTTP/3 out then, says so in its log, and tells its clients of it all
    /// the same; this server leaves it out and tells nobody.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ThePortMayBeTheKernelsForOneTransportAlone(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        await using (AspNetCoreApp app = await Listening(HttpProtocols.Http3))
        {
            int port = new Uri(Assert.Single(app.Addresses)).Port;
            Assert.NotEqual(0, port);
            Assert.Equal($"Tls13 h3 CN=own: 200 https://localhost/ in HTTP/3, safe, at {port}", Http3Visitor.Visit(port));
            Assert.DoesNotContain(app.Journal.Of("Microsoft.AspNetCore.Server.Kestrel", LogLevel.Warning), static line => line.Contains("HTTP/3"));
        }
        await using (AspNetCoreApp app = await Listening(All))
        {
            int port = new Uri(Assert.Single(app.Addresses)).Port;
            Assert.Equal("nobody", Http3Visitor.Visit(port));
            Assert.Equal($"Tls13 h2 CN=own: 200 https://localhost/ in HTTP/2, safe, at {port}{(server == "kestrel" ? $" [h3=\":{port}\"; ma=86400]" : "")}", TlsVisitor.Visit(port, tellsAltSvc: true));
            Assert.Single(app.Journal.Of("Microsoft.AspNetCore.Server.Kestrel", LogLevel.Error), static line => line.Contains("dynamic port", StringComparison.OrdinalIgnoreCase));
        }

        Task<AspNetCoreApp> Listening(HttpProtocols protocols) =>
            AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(Own).Protocols = protocols)), Tell);
    }

    /// <summary>
    /// UDP's port may be taken where TCP's of the same number is free. The start fails then, in Kestrel's words, and nobody is left at TCP's; also where whoever has it lets others share it (SO_REUSEPORT), as this server's own workers do
    /// among themselves: half of the clients would be the other's.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="protocols">The endpoint's protocols.</param>
    /// <param name="where">Where it listens.</param>
    /// <param name="holder">The address that the other one has.</param>
    /// <param name="shares">Whether the other one lets others share.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", All, "127.0.0.1", "127.0.0.1", false)]
    [InlineData("httpasm", All, "127.0.0.1", "127.0.0.1", false)]
    [InlineData("httpasm", All, "127.0.0.1", "127.0.0.1", true)]
    [InlineData("kestrel", HttpProtocols.Http3, "127.0.0.1", "127.0.0.1", false)]
    [InlineData("httpasm", HttpProtocols.Http3, "127.0.0.1", "127.0.0.1", false)]
    [InlineData("httpasm", HttpProtocols.Http3, "127.0.0.1", "127.0.0.1", true)]
    [InlineData("kestrel", All, "localhost", "127.0.0.1", false)]
    [InlineData("httpasm", All, "localhost", "127.0.0.1", false)]
    [InlineData("kestrel", All, "localhost", "::1", false)]
    [InlineData("httpasm", All, "localhost", "::1", false)]
    [InlineData("httpasm", HttpProtocols.Http3, "localhost", "::1", true)]
    [InlineData("kestrel", All, "*", "127.0.0.1", false)]
    [InlineData("httpasm", All, "*", "127.0.0.1", false)]
    public async Task APortThatSomebodyHasOverUdpIsRefused(string server, HttpProtocols protocols, string where, string holder, bool shares)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        IPAddress address = IPAddress.Parse(holder);
        Assert.SkipUnless(AspNetCoreApp.HasIPv6 || address.AddressFamily == AddressFamily.InterNetwork, "This machine has no ::1.");
        int port = AspNetCoreApp.FreePorts(1);
        using var other = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (shares)
            other.SetRawSocketOption(1, 15, BitConverter.GetBytes(1));          // (SOL_SOCKET, SO_REUSEPORT)
        other.Bind(new IPEndPoint(address, port));
        IOException refused = await Assert.ThrowsAsync<IOException>(() => AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.WebHost.UseUrls($"https://{where}:{port}");
            In(builder, o =>
            {
                o.ConfigureEndpointDefaults(listen => listen.Protocols = protocols);
                o.ConfigureHttpsDefaults(https => https.ServerCertificate = Own);
            });
        }, Tell));
        Assert.IsType<AddressInUseException>(refused.InnerException);
        Assert.Matches($@"^Failed to bind to address https://\S+:{port}: address already in use\.$", refused.Message);
        foreach (IPAddress left in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
            if (AspNetCoreApp.HasIPv6 || left.AddressFamily == AddressFamily.InterNetwork)
            {
                using var client = new Socket(left.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                Assert.Equal(SocketError.ConnectionRefused, (await Assert.ThrowsAnyAsync<SocketException>(async () => await client.ConnectAsync(left, port, Ct))).SocketErrorCode);
            }
    }

    // ---- what an app is told of it ---------------------------------------------------------------------------

    /// <summary>
    /// The app finds both ends of the connection as the client's own socket has them, also where the server listens on every address, of which it is told the one that the client reached; with each request of a connection the same, and one
    /// id for all of them, which no other open connection has.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task AnAppIsToldBothEndsOfItsConnection(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(2);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o =>
        {
            o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = All);
            o.ListenAnyIP(port + 1, listen => listen.UseHttps(Own).Protocols = All);
        }), app => app.Run(static context =>
        {
            ConnectionInfo connection = context.Connection;
            return Say(context, $"{connection.RemoteIpAddress} {connection.RemotePort} {connection.LocalIpAddress} {connection.LocalPort} id {connection.Id}");
        }));
        var visitors = new List<Http3Visitor>();
        var ids = new List<string>();
        try
        {
            // (Over TCP an endpoint for both families has IPv4's addresses mapped into IPv6, on Kestrel as here, and over QUIC it has them as they are.)
            foreach ((int offset, string at) in new[] { (0, "127.0.0.1"), (0, "127.0.0.1"), (1, "127.0.0.1"), (1, "127.0.0.2"), (1, "::1") })
            {
                if ((at == "::1" && !AspNetCoreApp.HasIPv6) || (at == "127.0.0.2" && server == "kestrel"))         // (which nobody reaches there: s_atAnotherAddress)
                    continue;
                Http3Visitor visitor = Http3Visitor.Connect(port + offset, address: IPAddress.Parse(at));
                visitors.Add(visitor);
                var client = (IPEndPoint)visitor.Wire.Quic.Socket.LocalEndPoint!;
                string[] first = visitor.Get().Split(" id ");
                Assert.Equal($"200 {client.Address} {client.Port} {at} {port + offset}", first[0]);
                Assert.Equal(first, visitor.Get("/again").Split(" id "));
                Assert.NotEqual("", first[1]);
                ids.Add(first[1]);
            }
        }
        finally
        {
            foreach (Http3Visitor visitor in visitors)
                visitor.Dispose();
        }
        Assert.Equal(ids.Count, ids.Distinct().Count());
    }

    /// <summary>What was agreed on in the connection's TLS an app is told over HTTP/3 as over HTTP/2, by the same features. (Kestrel tells it over HTTP/3 of a client's certificate and of nothing else.)</summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task WhatTlsAgreedOnIsToldAsOverHttp2(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = All)), app => app.Run(static context =>
        {
            var tls = context.Features.Get<ITlsHandshakeFeature>()!;
            return Say(context, $"{tls.Protocol} {tls.NegotiatedCipherSuite} '{tls.HostName}' '{Encoding.ASCII.GetString(context.Features.Get<ITlsApplicationProtocolFeature>()!.ApplicationProtocol.Span)}' "
                + $"{context.Features.Get<ITlsConnectionFeature>()!.ClientCertificate is null} {context.Request.Protocol} {context.Request.IsHttps} {HttpProtocol.IsHttp3(context.Request.Protocol)}");
        }));
        foreach (string? name in new[] { "localhost", "a.example.org", null })
        {
            using Http3Visitor three = Http3Visitor.Connect(port, name);
            using TlsVisitor two = TlsVisitor.Connect(port, name);
            // (Each client has suites of its own: the one that a server chooses is its own first among them.)
            string over2 = two.Get(), suite = over2.Split(' ')[2];
            Assert.Equal($"200 Tls13 {suite} '{name}' 'h2' True HTTP/2 True False", over2);
            Assert.Equal($"200 Tls13 {TlsSuite(three)} '{name}' 'h3' True HTTP/3 True True", three.Get());
        }
    }

    /// <summary>The cipher suite that a visitor's own end has.</summary>
    /// <param name="visitor">The visitor.</param>
    /// <returns>The suite.</returns>
    private static unsafe TlsCipherSuite TlsSuite(Http3Visitor visitor)
    {
        uint suite;
        Assert.Equal(2, Native.Tls13Negotiated(visitor.Wire.Quic.Connection.Tls, &suite, null, null));          // (2: its handshake is over)
        return (TlsCipherSuite)suite;
    }

    // ---- requests and answers --------------------------------------------------------------------------------

    /// <summary>Requests and answers of every size go through whole, in every model: none, some that fill packets, windows and buffers exactly, and some of megabytes, which HttpAsm sends from the app's own buffers.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task BodiesOfEverySizeGoThrough(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http3)), Echo);
        Http3Visitor visitor = Http3Visitor.Connect(port);
        try
        {
            int again = server == "kestrel" ? 2 : 0;
            foreach (int size in new[] { 0, 1, 1_000, 1_200, 16_383, 16_384, 16_385, 65_536, 262_144, 262_145, 1_048_576, 3_000_000 })
            {
                byte[] content = RandomOctets(size);
                H3Answer answer;
                while (true)
                {
                    try
                    {
                        answer = visitor.Ask("POST", "/", body: content, fields: ("content-type", "application/octet-stream"));
                        break;
                    }
                    catch (TimeoutException) when (again > 0)
                    {
                        // (An answer of .NET's QUIC stands still now and then, in the middle of a few megabytes, with a client that has acknowledged all that came: once in sixty runs of this.)
                        again--;
                        visitor.Dispose();
                        visitor = Http3Visitor.Connect(port);
                    }
                }
                Assert.Equal((size, 200, "application/octet-stream", size.ToString()), (size, answer.Code, answer.Field("content-type"), answer.Field("content-length")));
                Assert.True(content.AsSpan().SequenceEqual(answer.Body), $"{size} octets came back as {answer.Body.Length}, or others");
            }
            // (The client runs meanwhile. The answer is the server's until its last packet is acknowledged, and where that one came alone a client says so up to 25 ms later, if it runs then.)
            if (Ours(app) is { } ours)
                visitor.Wire.Quic.Pump(() => ours.LentBuffers == 0, 10_000, "the last buffer of an answer");
        }
        finally
        {
            visitor.Dispose();
        }
    }

    /// <summary>
    /// A request without content says so, by the feature that a minimal API asks before it reads any: what looks for a body in a GET answers 415 or 400. (Kestrel says of every request over HTTP/3 that it may have some.)
    /// </summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task ARequestWithoutContentSaysSo(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http3)), app =>
            app.Run(static context => Say(context, $"{context.Features.Get<IHttpRequestBodyDetectionFeature>()!.CanHaveBody} {context.Request.ContentLength?.ToString() ?? "null"}")));
        using Http3Visitor visitor = Http3Visitor.Connect(port);
        foreach ((string method, int size, bool says, string expected) in new[]
        {
            ("GET", 0, false, "False null"), ("POST", 0, false, "False null"), ("POST", 0, true, "False 0"), ("POST", 5, true, "True 5"), ("POST", 5, false, "True null"), ("GET", 1, false, "True null"),
        })
            Assert.Equal((method, size, says, expected), (method, size, says, visitor.Ask(method, "/", body: new byte[size], fields: says ? [("content-length", size.ToString())] : []).Text));
    }

    /// <summary>An app that sends back what it is sent.</summary>
    /// <param name="app">The app.</param>
    private static void Echo(WebApplication app) => app.Run(static async context =>
    {
        using var body = new MemoryStream();
        await context.Request.Body.CopyToAsync(body);
        context.Response.ContentType = context.Request.ContentType;
        context.Response.ContentLength = body.Length;
        await context.Response.Body.WriteAsync(body.GetBuffer().AsMemory(0, (int)body.Length));
    });

    /// <summary>Octets that are the same each time for one number of them.</summary>
    /// <param name="size">How many.</param>
    /// <returns>The octets.</returns>
    private static byte[] RandomOctets(int size)
    {
        byte[] octets = new byte[size];
        new Random(size).NextBytes(octets);
        return octets;
    }

    /// <summary>The app's server, where it is this one.</summary>
    /// <param name="app">The app.</param>
    /// <returns>The server; null: Kestrel.</returns>
    private static HttpAsmServer? Ours(AspNetCoreApp app) => app.Services.GetRequiredService<IServer>() as HttpAsmServer;

    /// <summary>
    /// The clients that .NET programs have speak HTTP/3 with the server: .NET's own handler, which needs a msquic, and HttpAsm's. Requests one after the other and many at once, with content and without, each of which gets its own answer.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="handler">Whose client comes: "dotnet" or "httpasm".</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", "httpasm")]
    [InlineData("inlined", "httpasm")]
    [InlineData("ring", "httpasm")]
    [InlineData("ringpool", "httpasm")]
    [InlineData("inlined", "dotnet")]
    [InlineData("ring", "dotnet")]
    [InlineData("ringpool", "dotnet")]
    public async Task TheClientsOfDotNetProgramsSpeakIt(string server, string handler)
    {
        AspNetCoreApp.RequireHttp3Of(handler == "dotnet" ? "kestrel" : server);         // (either needs the msquic)
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = All)), Echo);
        using HttpMessageHandler way = handler == "dotnet"
            ? new SocketsHttpHandler { SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = static (_, _, _, _) => true } }
            : new HttpAsmHandler(new HttpAsmClientOptions { Tls = new HttpAsmTlsOptions { TrustedRoots = [Own] } });
        using var client = new HttpClient(way)
        {
            // (.NET's QUIC takes the first address of a name, which "localhost" has two of, and asks no other.)
            BaseAddress = new Uri($"https://{(handler == "dotnet" ? "127.0.0.1" : "localhost")}:{port}"), DefaultRequestVersion = HttpVersion.Version30, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact, Timeout = TimeSpan.FromSeconds(60),
        };
        await Send(0);
        await Task.WhenAll(Enumerable.Range(1, 60).Select(i => Send(i * 997)));
        await Send(2_000_000);

        async Task Send(int size)
        {
            byte[] content = RandomOctets(size);
            using HttpResponseMessage response = await client.PostAsync($"/{size}", new ByteArrayContent(content), Ct);
            Assert.Equal((HttpStatusCode.OK, HttpVersion.Version30), (response.StatusCode, response.Version));
            byte[] answer = await response.Content.ReadAsByteArrayAsync(Ct);
            Assert.True(content.AsSpan().SequenceEqual(answer), $"{size} octets came back as {answer.Length}, or others");
        }
    }

    /// <summary>
    /// A client may have as many requests open at once as the app says of its QUIC (<c>UseQuic</c>), and as Kestrel has by default, 100; and as many streams that go one way, of which HTTP/3 needs three itself. The next request goes once one
    /// of them is answered.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="requests">The first number; 0: the app says nothing.</param>
    /// <param name="streams">The second.</param>
    /// <param name="mayHave">How many requests a client may have.</param>
    /// <param name="mayOpen">How many streams of the other kind.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", 0, 0, 100, 10)]
    [InlineData("httpasm", 0, 0, 100, 10)]
    [InlineData("kestrel", 7, 5, 7, 5)]
    [InlineData("httpasm", 7, 5, 7, 5)]
    [InlineData("kestrel", 1, 3, 1, 3)]
    [InlineData("httpasm", 1, 3, 1, 3)]
    [InlineData("httpasm", 1, -1, 1, 3)]                                        // (-1: none, with which nobody could speak HTTP/3 on Kestrel)
    public async Task AClientMayHaveAsManyRequestsAsTheAppSays(string server, int requests, int streams, int mayHave, int mayOpen)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1), open = 0;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = All));
#pragma warning disable CA2252 // (Marked as a preview since .NET 6, as all of QUIC was then.)
            if (requests != 0)
                builder.WebHost.UseQuic(quic => (quic.MaxBidirectionalStreamCount, quic.MaxUnidirectionalStreamCount) = (requests, Math.Max(0, streams)));
#pragma warning restore CA2252
        }, app => app.Run(async context =>
        {
            Interlocked.Increment(ref open);
            await release.Task;
            await Say(context, "ok");
        }));
        try
        {
            using Http3Visitor visitor = Http3Visitor.Connect(port);
            QuicUdpClient quic = visitor.Wire.Quic;
            // (Kestrel says how many it lets in with its transport parameters, and may say so once more: whatever is on its way has come once a first request has.)
            var asked = new List<ulong> { visitor.Wire.Send(H3Client.Request("GET", "/")) };
            quic.Pump(() => Volatile.Read(ref open) == 1, 10_000, "the first request");
            for (long stream; (stream = quic.Connection.OpenStream()) >= 0;)
            {
                visitor.Wire.Write((ulong)stream, visitor.Wire.Headers((ulong)stream, H3Client.Request("GET", "/")), fin: true);
                asked.Add((ulong)stream);
            }
            Assert.Equal(mayHave, asked.Count);
            quic.Pump(() => Volatile.Read(ref open) == mayHave, 10_000, "all requests");
            int others = 1;                                                     // (the control stream is there)
            while (quic.Connection.OpenStream(unidirectional: true) >= 0)
                others++;
            Assert.Equal(mayOpen, others);
            release.SetResult();
            Assert.All(asked, stream => Assert.Equal("ok", visitor.Wire.Await(stream, 10_000).Text));
            long next = -1;
            quic.Pump(() => next >= 0 || (next = quic.Connection.OpenStream()) >= 0, 10_000, "room for the next request");
        }
        finally
        {
            release.TrySetResult();
        }
    }

    /// <summary>Beyond the app's limit for requests at once, a request is reset with the code that says that nothing was done with it (H3_REQUEST_REJECTED, RFC 9114 4.1.1), so its client may send it again; one that comes later is served.</summary>
    /// <param name="model">How the server runs the app.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task RequestsPastTheLimitAreRejectedUnprocessed(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1), served = 0;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder =>
        {
            In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http3));
            builder.WebHost.UseHttpAsm(o => o.Admission.MaxRequestsInFlight = 1);
        }, app => app.Run(async context =>
        {
            Interlocked.Increment(ref served);
            await release.Task;
            await Say(context, "ok");
        }));
        try
        {
            using Http3Visitor visitor = Http3Visitor.Connect(port);
            ulong first = visitor.Wire.Send(H3Client.Request("GET", "/"));
            visitor.Wire.Quic.Pump(() => Volatile.Read(ref served) == 1, 10_000, "the first request");
            for (int i = 0; i < 3; i++)
                Assert.Equal("reset 0x10b", visitor.Get());
            Assert.Equal(1, Volatile.Read(ref served));
            release.SetResult();
            Assert.Equal("ok", visitor.Wire.Await(first, 10_000).Text);
            Assert.Equal("200 ok", visitor.Get());
        }
        finally
        {
            release.TrySetResult();
        }
    }

    /// <summary>A body beyond the app's limit is answered with 413, whether its request says how long it is or not, and the connection goes on.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ABodyBeyondTheLimitIsAnswered413(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o =>
        {
            o.Limits.MaxRequestBodySize = 1_000;
            o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http3);
        }), Echo);
        using Http3Visitor visitor = Http3Visitor.Connect(port);
        foreach ((int size, bool says, int status) in new[] { (1_000, true, 200), (1_000, false, 200), (1_001, true, 413), (1_001, false, 413), (100_000, false, 413), (10, false, 200) })
            Assert.Equal((size, says, status), (size, says, visitor.Ask("POST", "/", body: new byte[size], fields: says ? [("content-length", size.ToString())] : []).Code));
    }

    // ---- clients that come and go ----------------------------------------------------------------------------

    /// <summary>
    /// A client that comes back goes on with its session, whether the endpoint has one certificate, names, or a callback: the keys of its tickets outlive one renewal, and not two. A session of the endpoint's TCP is none of its QUIC's.
    /// </summary>
    /// <param name="way">How the endpoint says its certificate.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("one certificate")]
    [InlineData("names")]
    [InlineData("a callback")]
    public async Task AClientThatComesBackGoesOnWithItsSession(string way)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            if (way == "names")
                foreach ((string key, string value) in new[] { s_url, s_all }.Concat(Sni("*", "own.pfx")))
                    builder.Configuration["Kestrel:" + key] = value.Replace("{0}", port.ToString()).Replace("~", certificates.All.Folder);
            else
                In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own, https =>
                {
                    if (way == "a callback")
                        https.ServerCertificateSelector = (_, _) => Own;
                }).Protocols = All));
        }, Tell);
        TlsEndpoint tls = Assert.Single(Ours(app)!.Servers).Tls!;
        using var world = new QuicWorld();
        world.Tickets.UseRealTime();
        byte[] session = Came(null, resumed: false);
        Came(session, resumed: true);
        tls.RenewTickets();
        Came(session, resumed: true);
        tls.RenewTickets();
        Came(session, resumed: false);

        // One connection: a request and its answer; the session that it leaves behind.
        byte[] Came(byte[]? with, bool resumed)
        {
            using Http3Visitor visitor = Http3Visitor.Connect(port, world: world, session: with);
            Assert.Equal((resumed, resumed ? 0 : 1), (visitor.IsResumed, visitor.Chain.Length));
            Assert.Equal($"200 https://localhost/ in HTTP/3, safe, at {port}", visitor.Get());
            visitor.Wire.Quic.Pump(() => visitor.Sessions.Count != 0, 10_000, "a ticket");
            return visitor.Sessions[0];
        }
    }

    /// <summary>
    /// What a client is told of its connection: how long it may say nothing (0: QUIC itself sets no limit to that, on either server, for an answer may take the app longer, and the client waits for it in silence), how much it may send that
    /// nobody has read yet - on the whole, for one request, on a stream that goes one way -, how many of either it may have, and which versions of QUIC there are.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task AClientIsToldWhatItMayDo(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http3)), Tell);
        using Http3Visitor visitor = Http3Visitor.Connect(port);
        string told = Told(visitor);
        Assert.StartsWith("silent 0, ", told);
        Assert.Contains(", requests 100, streams 10, ", told);
        if (server != "kestrel")
            Assert.Equal("silent 0, all 16777216, a request 262144, a stream 65536, requests 100, streams 10, versions 2", told);

        static unsafe string Told(Http3Visitor visitor)
        {
            (int answer, byte[]? raw) = TlsQuic.PeerParams(visitor.Wire.Quic.Connection.Tls);
            Assert.Equal(0, answer);
            QuicParams told;
            fixed (byte* octets = raw)
                Assert.Equal(0, Native.QuicParamsRead(octets, (nuint)raw!.Length, 1, &told));
            return $"silent {told.MaxIdleTimeout}, all {told.InitialMaxData}, a request {told.InitialMaxStreamDataBidiRemote}, a stream {told.InitialMaxStreamDataUni}, requests {told.InitialMaxStreamsBidi}, "
                + $"streams {told.InitialMaxStreamsUni}, versions {told.AvailableCount}";
        }
    }

    /// <summary>The two keys of a server's QUIC are its own, made at random with each start: by one it says that it has forgotten a client's connection, which whoever knows the key could say as well, and by the other it takes a client's address
    /// for proven.</summary>
    [Fact]
    public unsafe void TheKeysOfAServersQuicAreItsOwn()
    {
        Platform.RequireLinuxX64();
        var seen = new HashSet<string>();
        for (int i = 0; i < 2; i++)
        {
            using var tls = new TlsConfiguration(Own, null, HttpProtocols.Http3, isQuic: true, SslProtocols.None, ClientCertificateMode.NoCertificate);
            using var quic = new QuicConfiguration(tls, 100, 10);
            Assert.True(seen.Add(Convert.ToHexString(new ReadOnlySpan<byte>(quic.Pointer->ResetKey, 32))), "a second server has the first one's key of resets");
            Assert.True(seen.Add(Convert.ToHexString(new ReadOnlySpan<byte>(quic.Pointer->TokenKey, 16))), "a second server has the first one's key of proofs");
        }
        Assert.DoesNotContain(seen, static key => key.Trim('0').Length == 0);
    }

    /// <summary>A worker holds as many connections as come, thousands of them, as over TCP. (The library's own limit is 1,024 a worker where nobody says another.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AWorkerHoldsThousandsOfConnections()
    {
        Platform.RequireLinuxX64();
        const int Threads = 11, Each = 200;                                     // (more than 1,024 for each of the two workers, however the kernel shares them out)
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http3)), Tell);
        await Task.WhenAll(Enumerable.Range(0, Threads).Select(_ => Task.Factory.StartNew(() =>
        {
            for (int i = 0; i < Each; i++)
            {
                // (Left open: the client goes without a word, and the server keeps its connection for the minute that it may be silent.)
                using Http3Visitor visitor = Http3Visitor.Connect(port, patience: 20_000);
                visitor.Wire.LeaveOpen = true;
            }
        }, Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default)));
        for (int i = 0; i < 10; i++)
            Assert.StartsWith("Tls13 h3 CN=own: 200 ", Http3Visitor.Visit(port));
    }

    /// <summary>
    /// An app may have many endpoints, and each has workers of its own, to each of which 65,536 clients may come over QUIC: none of them takes memory for those before they are there. (It did until 2027-01-01, 40 MiB a worker, and an app on sixteen
    /// endpoints was not up after ten seconds on a machine of 16 processors, for each start cleared it.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SixteenEndpointsTakeLittleAndAreAllServed()
    {
        Platform.RequireLinuxX64();
        const int Endpoints = 16, Workers = 2;                                  // (AspNetCoreApp.Build: two workers for each endpoint)
        int port = AspNetCoreApp.FreePorts(Endpoints);
        using var heap = new OwnHeap();
        long before = heap.InUse;
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => In(builder, o =>
        {
            for (int i = 0; i < Endpoints; i++)
                o.Listen(IPAddress.Loopback, port + i, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http1AndHttp2AndHttp3);
        }), Tell);
        long took = heap.InUse - before;
        Assert.True(took < Endpoints * Workers * (6L << 20), $"{took >> 20} MiB for {Endpoints} endpoints with {Workers} workers each to which nobody has come");
        for (int i = 0; i < Endpoints; i++)
            Assert.StartsWith("Tls13 h3 CN=own: 200 ", Http3Visitor.Visit(port + i));
    }

    /// <summary>
    /// Whoever sends first packets in the name of others pays nothing for the memory that a server keeps for each. So a worker that has 256 handshakes in progress keeps nothing more for a client that has not shown that it is where it says:
    /// it is sent a Retry (RFC 9000 8.1.2), goes one round trip further, and is served.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ClientsProveTheirAddressWhereManyAreHalfWayIn()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = HttpProtocols.Http3)), Tell);
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        var halfWay = new List<QuicUdpClient>();
        try
        {
            QuicUdpClient next;
            while (true)
            {
                halfWay.Add(next = new QuicUdpClient(world, port));
                next.Flush();
                next.TakeUntil(() => next.Received.Count != 0, 10_000, "the server's first word");
                if ((next.Received[0][0] & 0xF0) == 0xF0)                       // (version 1's Retry: a long header of the last type)
                    break;
                Assert.True(halfWay.Count < 1_000, "nobody was asked");
            }
            // (Two workers, and the kernel shares the clients out between them: the first that has its 256 asks.)
            Assert.InRange(halfWay.Count - 1, (int)QuicConfiguration.RetryAbove, 2 * (int)QuicConfiguration.RetryAbove);
            Assert.True(next.Connect(10_000));
            Assert.StartsWith("Tls13 h3 CN=own: 200 ", Http3Visitor.Visit(port));
        }
        finally
        {
            halfWay.ForEach(static client => client.Dispose());
        }
    }

    /// <summary>Clients that come all at once each get the certificate of the name that they ask for, over either transport, though the first of each has it prepared while the others wait, and the app's answers.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ManyClientsAtOnceGetTheirOwnCertificates(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
            https.ServerCertificateSelector = (_, name) => X509CertificateLoader.LoadPkcs12FromFile(certificates.All.In(name == "own.example" ? "own.pfx" : "other.pfx"), HttpsCertificates.Password)).Protocols = All)), Tell);
        // (Each on a thread of its own: they wait where they are, and Kestrel needs the pool's threads for the callback. Fewer come to it: on a busy machine it lets the last of so many wait for longer than they do.)
        string[] seen = await Task.WhenAll(Enumerable.Range(0, server == "kestrel" ? 24 : 120).Select(i => Task.Factory.StartNew(() =>
        {
            string name = i % 2 == 0 ? "own.example" : "other.example";
            if (i % 3 == 0)
                return TlsVisitor.Visit(port, name);
            // (And now and then it says nothing more to one of them, for good: in one of five runs beside sixteen busy loops, 2027-01-01. Which certificate a client gets is the question here, so Kestrel's may begin anew; ours may not.)
            for (int again = server == "kestrel" ? 3 : 0; ; again--)
                try
                {
                    return Http3Visitor.Visit(port, name, patience: server == "kestrel" ? 30_000 : 60_000);
                }
                catch (TimeoutException) when (again > 0)
                {
                }
        }, Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default)));
        for (int i = 0; i < seen.Length; i++)
        {
            string name = i % 2 == 0 ? "own" : "other", spoken = i % 3 == 0 ? "2" : "3";
            Assert.Equal($"Tls13 h{spoken} CN={name}: 200 https://{name}.example/ in HTTP/{spoken}, safe, at {port}", seen[i]);
        }
        if (Ours(app) is { } ours)
            Assert.Equal(6, Assert.Single(ours.Servers).Tls!.Configurations);           // (for each transport the one that connections start with, and these two)
    }

    /// <summary>A client that offers HTTP/3 over TCP, where it does not go, gets what it offers beside it, and no handshake where that is nothing.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task NobodyGetsItOverTcp(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = All)), Tell);
        Assert.Equal($"Tls13 h2 CN=own: 200 https://localhost/ in HTTP/2, safe, at {port}", TlsVisitor.Visit(port, protocols: "h3 h2 http/1.1"));
        Assert.Equal($"Tls13 http/1.1 CN=own: 200 https://localhost/ in HTTP/1.1, safe, at {port}", TlsVisitor.Visit(port, protocols: "h3 http/1.1"));
        Assert.Equal("no handshake", TlsVisitor.Visit(port, protocols: "h3"));
    }

    /// <summary>
    /// Whom the server does not serve is told why, by TLS' own alerts: nobody has the name, or not over this transport, or the app's callback failed. The app reads of the last in its log, as over TCP. (Kestrel ends such a handshake too,
    /// and says something else.)
    /// </summary>
    /// <returns>The test.</returns>
    /// <exception cref="TimeZoneNotFoundException">Its own callback's, which goes no further than the server.</exception>
    [Fact]
    public async Task WhoIsNotServedIsToldWhy()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(2);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            foreach ((string key, string value) in new[]
            {
                s_url, s_all, ("Endpoints:Web:Sni:a.example.org:Protocols", "Http1AndHttp2"), ("Endpoints:Web:Sni:b.example.org:Protocols", "Http3"), ("Certificates:Default:Path", certificates.All.In("own.pfx")),
                ("Certificates:Default:Password", HttpsCertificates.Password),
            })
                builder.Configuration["Kestrel:" + key] = value.Replace("{0}", port.ToString());
            In(builder, o => o.Listen(IPAddress.Loopback, port + 1, listen => listen.UseHttps(https => https.ServerCertificateSelector = (_, name) => name switch
            {
                "throws.example" => throw new TimeZoneNotFoundException("mine"),
                "client.example" => certificates.All.ForClients,
                "none.example" => null,
                _ => Own,
            }).Protocols = HttpProtocols.Http3));
        }, Tell);
        foreach ((int offset, string name, uint alert) in new (int, string, uint)[]
        {
            (0, "a.example.org", 120), (0, "c.example.org", 112), (1, "throws.example", 80), (1, "client.example", 80), (1, "none.example", 112),
        })
            Assert.Equal((name, $"alert {alert}"), (name, Assert.Throws<AuthenticationException>(() => Http3Visitor.Connect(port + offset, name).Dispose()).Message));
        Assert.Equal((uint?)120, Alert("b.example.org"));
        Assert.StartsWith("Tls13 h3 CN=own:", Http3Visitor.Visit(port, "b.example.org"));
        Assert.StartsWith("Tls13 h3 CN=own:", Http3Visitor.Visit(port + 1));

        Journal.Line[] errors = [.. app.Journal.Lines.Where(static line => line.Level >= LogLevel.Warning)];
        Assert.Equal(["throws.example", "client.example"], errors.Select(line => line.Text.Split('\'')[1]));
        Assert.All(errors, line => Assert.StartsWith($"https://127.0.0.1:{port + 1}: the ServerCertificateSelector failed for the name '", line.Text));
        string[] told = [.. app.Journal.Of("HttpAsm.AspNetCore.Kestrel").Where(static line => line.Contains("a client asked for the name"))];
        Assert.Equal([
            $"Debug: https://127.0.0.1:{port}: a client asked for the name 'a.example.org' over QUIC, over which none of its protocols goes.",
            $"Debug: https://127.0.0.1:{port}: a client asked for the name 'c.example.org', which the endpoint's \"Sni\" does not have.",
            $"Debug: https://127.0.0.1:{port}: a client asked for the name 'b.example.org' over TCP, over which none of its protocols goes.",
        ], told);

        // What a client over TCP is told that asks for a name.
        uint? Alert(string name)
        {
            using var client = new HttpsWire(port, ["h2"], serverName: name);
            Assert.False(client.Pump(static wire => wire.ConnectedFlags is not null), "it was served");
            return client.AlertFromPeer ? client.Alert : null;
        }
    }

    /// <summary>
    /// A server that stops lets the requests end that it has, tells their client that it takes no more (GOAWAY), and is gone from UDP's port behind that. A client whose connection rests is told so too.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task AStopLetsRequestsEnd(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(1);
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously), release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(Own).Protocols = All)), app => app.Run(async context =>
        {
            if (context.Request.Path == "/slow")
            {
                entered.SetResult();
                await release.Task;
            }
            await Say(context, "ok");
        }));
        using Http3Visitor busy = Http3Visitor.Connect(port), resting = Http3Visitor.Connect(port);
        Assert.Equal("200 ok", resting.Get());
        ulong slow = busy.Wire.Send(H3Client.Request("GET", "/slow"));
        busy.Wire.Quic.Pump(() => entered.Task.IsCompleted, 10_000, "the request");
        Task stop = app.StopAsync();
        try
        {
            busy.Wire.Quic.Pump(() => IsTold(busy), 10_000, "the word that the server stops");
            resting.Wire.Quic.Pump(() => IsTold(resting) || resting.Wire.Closed is not null, 10_000, "the same for the one that rests");
            Assert.False(stop.IsCompleted, "the server did not wait");
        }
        finally
        {
            release.SetResult();
        }
        Assert.Equal((200, "ok", true), (busy.Wire.Await(slow, 10_000).Code, busy.Wire.Answer(slow).Text, busy.Wire.Answer(slow).Fin));
        busy.Dispose();
        resting.Dispose();
        await stop.WaitAsync(TimeSpan.FromSeconds(20), Ct);
        // (Of ours alone: msquic lets go of its socket some time behind Kestrel's stop, and beside a busy machine that was more than ten seconds.)
        if (server != "kestrel")
            Assert.Equal("nobody", Http3Visitor.Visit(port));

        // (Kestrel's word names 2^62 - 1 as the last stream it takes, which is no request's number. RFC 9114 7.2.6 has a client end its connection for that, H3_ID_ERROR, and so the library's reader says.)
        bool IsTold(Http3Visitor visitor) => visitor.Wire.ServerStreams().Values.Any(static octets => octets.Length > 0 && octets[0] == H3.ControlStream)
            && visitor.Wire.ServerControl() is { } control && (control.Events.Any(static e => e.Event == H3.EventFrame && e.Type == H3.Goaway) || (server == "kestrel" && control.Error == H3Codes.IdError));
    }

    // ---- changes while the app runs --------------------------------------------------------------------------

    /// <summary>
    /// An endpoint of the configuration may get HTTP/3 while the app runs, lose it, have it alone, or serve it by another certificate, as on Kestrel; another endpoint that did not change keeps its connections meanwhile.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ItComesAndGoesWithTheConfiguration(string server)
    {
        AspNetCoreApp.RequireHttp3Of(server);
        int port = AspNetCoreApp.FreePorts(2);
        (string, string)[] Saying(string protocols, string file) =>
        [
            ("Endpoints:Changes:Url", $"https://127.0.0.1:{port}"), ("Endpoints:Changes:Protocols", protocols), ("Endpoints:Changes:Certificate:Path", certificates.All.In(file)),
            ("Endpoints:Changes:Certificate:Password", HttpsCertificates.Password),
            ("Endpoints:Stays:Url", $"https://127.0.0.1:{port + 1}"), ("Endpoints:Stays:Protocols", "Http1AndHttp2AndHttp3"), ("Endpoints:Stays:Certificate:Path", certificates.All.In("own.pfx")),
            ("Endpoints:Stays:Certificate:Password", HttpsCertificates.Password),
        ];
        var configuration = new AspNetCoreEndpointsTests.Changing(Saying("Http1AndHttp2", "own.pfx"));
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.Configuration.Sources.Add(configuration), Tell);
        using Http3Visitor kept = Http3Visitor.Connect(port + 1);
        AssertKept();
        Assert.Equal([Line(new(3, "nobody")), Line(new(2, "h2 CN=own"))], [Visit(new(3, ""), port), Visit(new(2, ""), port)]);
        foreach ((string protocols, string file, string three, string two) in new[]
        {
            ("Http1AndHttp2AndHttp3", "own.pfx", "h3 CN=own", "h2 CN=own +h3"), ("Http1AndHttp2AndHttp3", "other.pfx", "h3 CN=other", "h2 CN=other +h3"), ("Http3", "own.pfx", "h3 CN=own", "nobody"),
            ("Http1", "own.pfx", "nobody", "http/1.1 CN=own"), ("Http3", "other.pfx", "h3 CN=other", "nobody"), ("Http1AndHttp2AndHttp3", "own.pfx", "h3 CN=own", "h2 CN=own +h3"),
        })
        {
            configuration.Become(Saying(protocols, file));
            await AspNetCoreEndpointsTests.Until($"{protocols} by {file}", () =>
            {
                AssertKept();                   // (each time: a client that says nothing for a quarter of a minute msquic takes for gone)
                return Try(new(3, three)) && Try(new(2, two));
            });
        }
        Assert.DoesNotContain(app.Journal.Lines, static line => line.Level >= LogLevel.Error);

        string Line(Client client) => Whole(client, client.Sees, port);
        void AssertKept()
        {
            string answer = kept.Get();
            Assert.True(answer == $"200 https://localhost/ in HTTP/3, safe, at {port + 1}", $"the connection that was to stay: {answer}, {kept.Wire.Closed}");
        }

        // (Between the one listener and the next nobody listens there, and who came to the one that goes is let go of, or waits for nobody.)
        bool Try(Client client)
        {
            try
            {
                return Visit(client, port, patience: 1_000) == Line(client);
            }
            catch (Exception e) when (e is SocketException or TimeoutException)
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Middleware before HTTP/3 that comes with a change of the configuration, by the callback that an app has for that endpoint, is refused like any other: on an endpoint with HTTP/3 alone, which the server has never seen the like of, as on
    /// one with all three. One without any that comes later is served.
    /// </summary>
    /// <param name="protocols">The endpoint's protocols.</param>
    /// <param name="isLogging">Whether it is <c>UseConnectionLogging</c>, which stands before each version; else middleware of the app's own before HTTP/3 alone.</param>
    /// <param name="usesHttps">Whether the callback uses HTTPS by itself before it, and does not leave that to Kestrel, which would do it behind the callback.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Http3", true, false)]
    [InlineData("Http3", false, false)]
    [InlineData("Http1AndHttp2AndHttp3", true, false)]
    [InlineData("Http1AndHttp2AndHttp3", false, false)]
    [InlineData("Http3", true, true)]
    [InlineData("Http3", false, true)]
    [InlineData("Http1AndHttp2AndHttp3", true, true)]
    [InlineData("Http1AndHttp2AndHttp3", false, true)]
    public async Task MiddlewareThatComesWithAChangeIsRefused(string protocols, bool isLogging, bool usesHttps)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(3);
        (string, string)[] stays =
            [("Endpoints:Stays:Url", $"http://127.0.0.1:{port}"), ("Certificates:Default:Path", certificates.All.In("own.pfx")), ("Certificates:Default:Password", HttpsCertificates.Password)];
        var configuration = new AspNetCoreEndpointsTests.Changing(stays);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.Configuration.Sources.Add(configuration);
            builder.WebHost.ConfigureKestrel((context, options) => options.Configure(context.Configuration.GetSection("Kestrel"), reloadOnChange: true).Endpoint("Watched", watched =>
            {
                if (usesHttps)
                    watched.ListenOptions.UseHttps(Own);
                if (isLogging)
                    watched.ListenOptions.UseConnectionLogging();
                else
                    ((IMultiplexedConnectionBuilder)watched.ListenOptions).Use(static next => connection => next(connection));
            }));
        }, Tell);
        Journal.Line[] Failures() => [.. app.Journal.Lines.Where(static line => line.Level == LogLevel.Critical)];
        for (int i = 0; i < 2; i++)
        {
            configuration.Become([.. stays, ("Endpoints:Watched:Url", $"https://127.0.0.1:{port + 1}"), ("Endpoints:Watched:Protocols", protocols)]);
            await AspNetCoreEndpointsTests.Until("the change is refused", () => Failures().Length > i);
            Assert.Contains("connection middleware", Assert.IsType<NotSupportedException>(Failures()[i].Error).Message);
            Assert.False(Http3Visitor.IsThere(port + 1), "somebody listens there");
            configuration.Become([.. stays, ("Endpoints:Open:Url", $"https://127.0.0.1:{port + 2}"), ("Endpoints:Open:Protocols", protocols)]);
            await AspNetCoreEndpointsTests.Until("one without any is served", () => Http3Visitor.IsThere(port + 2));
            Assert.StartsWith("Tls13 h3 CN=own: 200", Http3Visitor.Visit(port + 2));
        }
        Assert.Equal(2, Failures().Length);
    }

    /// <summary>An app that has stopped leaves nothing of its endpoint: its TLS over both transports, its QUIC's keys and its callback are gone, for an app may start many servers in its life, as a test's do.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnAppThatStoppedLeavesNothingOfItsEndpoint()
    {
        Platform.RequireLinuxX64();
        (WeakReference endpoint, QuicConfiguration quic) = await Run(certificates.All.Own);
        unsafe
        {
            Assert.True(quic.Pointer == null, "the keys of its QUIC are there still");
        }
        for (int i = 0; i < 100 && endpoint.IsAlive; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(20, Ct);
        }
        Assert.False(endpoint.IsAlive, "somebody has the endpoint's TLS still");

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static async Task<(WeakReference Tls, QuicConfiguration Quic)> Run(X509Certificate2 own)
        {
            int port = AspNetCoreApp.FreePorts(1);
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => In(builder, o => o.Listen(IPAddress.Loopback, port, listen => listen.UseHttps(https =>
                https.ServerCertificateSelector = (_, _) => own).Protocols = All)), Tell);
            Assert.StartsWith("Tls13 h3 CN=own: 200", Http3Visitor.Visit(port));
            TlsEndpoint tls = Assert.Single(Ours(app)!.Servers).Tls!;
            return (new WeakReference(tls), tls.Quic!);
        }
    }
}
