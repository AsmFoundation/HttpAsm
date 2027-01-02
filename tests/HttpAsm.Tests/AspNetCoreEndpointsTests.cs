using System.Net;
using System.Net.Sockets;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace HttpAsm.Tests;

/// <summary>
/// Where an ASP.NET Core app listens: everything by which it can say so - in code, in its configuration, by URLs, by nothing at all - and what follows when the configuration changes. Each way runs on Kestrel as
/// well, at the same ports and with the same lines, and both have to answer at the same addresses, name the same ones, log the same words and fail with the same exceptions.
/// </summary>
/// <remarks>
/// <para>Until 2026-12-31 the server had one endpoint of its own setting and read nothing of Kestrel's: an application that moved over listened somewhere else than it said, or in the clear where it had asked for
/// HTTPS. What it cannot serve yet it refuses by name (<see cref="AspNetCoreSettingsTests"/>).</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreEndpointsTests
{
    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- every way to say where ----------------------------------------------------------------------------

    /// <summary>A way to say where an app listens.</summary>
    /// <param name="Say">Says it, for a first port of four free ones in a row.</param>
    /// <param name="Expected">Where the app answers then, as "127.0.0.1+0 ::1+2": an address and which of the four ports. Or the exception that the start ends with, by its class: "IOException".</param>
    private sealed record Way(Action<WebApplicationBuilder, int> Say, string Expected);

    /// <summary>The ways, by name. (127.0.0.2 stands for every other address of this machine: whoever answers there listens on all.)</summary>
    private static readonly Dictionary<string, Way> s_ways = new()
    {
        // In code, by each of the calls.
        ["Listen(IPAddress, int)"] = new((b, p) => In(b, o => o.Listen(IPAddress.Loopback, p)), "127.0.0.1+0"),
        ["Listen(IPAddress, int, configure)"] = new((b, p) => In(b, o => o.Listen(IPAddress.Parse("127.0.0.2"), p, _ => { })), "127.0.0.2+0"),
        ["Listen(IPEndPoint)"] = new((b, p) => In(b, o => o.Listen(new IPEndPoint(IPAddress.IPv6Loopback, p))), "::1+0"),
        ["Listen(IPEndPoint, configure)"] = new((b, p) => In(b, o => o.Listen(new IPEndPoint(IPAddress.Loopback, p), _ => { })), "127.0.0.1+0"),
        ["Listen(EndPoint)"] = new((b, p) => In(b, o => o.Listen((EndPoint)new IPEndPoint(IPAddress.Loopback, p))), "127.0.0.1+0"),
        ["Listen(EndPoint, configure)"] = new((b, p) => In(b, o => o.Listen((EndPoint)new IPEndPoint(IPAddress.Loopback, p), _ => { })), "127.0.0.1+0"),
        ["Listen(IPAddress.Any)"] = new((b, p) => In(b, o => o.Listen(IPAddress.Any, p)), "127.0.0.1+0 127.0.0.2+0"),
        ["Listen(IPAddress.IPv6Any)"] = new((b, p) => In(b, o => o.Listen(IPAddress.IPv6Any, p)), "127.0.0.1+0 127.0.0.2+0 ::1+0"),
        ["ListenAnyIP(int)"] = new((b, p) => In(b, o => o.ListenAnyIP(p)), "127.0.0.1+0 127.0.0.2+0 ::1+0"),
        ["ListenAnyIP(int, configure)"] = new((b, p) => In(b, o => o.ListenAnyIP(p, _ => { })), "127.0.0.1+0 127.0.0.2+0 ::1+0"),
        ["ListenLocalhost(int)"] = new((b, p) => In(b, o => o.ListenLocalhost(p)), "127.0.0.1+0 ::1+0"),
        ["ListenLocalhost(int, configure)"] = new((b, p) => In(b, o => o.ListenLocalhost(p, _ => { })), "127.0.0.1+0 ::1+0"),
        ["several"] = new((b, p) => In(b, o =>
        {
            o.Listen(IPAddress.Loopback, p + 2);
            o.ListenLocalhost(p);
            o.Listen(IPAddress.IPv6Loopback, p + 1);
        }), "127.0.0.1+0 ::1+0 ::1+1 127.0.0.1+2"),
        ["one port, an endpoint for each family"] = new((b, p) => In(b, o =>
        {
            o.Listen(IPAddress.Loopback, p);
            o.Listen(IPAddress.IPv6Loopback, p);
        }), "127.0.0.1+0 ::1+0"),
        ["code that runs behind the configuration's defaults"] = new((b, p) =>
        {
            b.Configuration["Kestrel:EndpointDefaults:Protocols"] = "Http1AndHttp2";
            In(b, o => o.Listen(IPAddress.Loopback, p));
        }, "127.0.0.1+0"),
        // By URLs.
        ["a URL with an address"] = new((b, p) => b.WebHost.UseUrls($"http://127.0.0.1:{p}"), "127.0.0.1+0"),
        ["a URL with an IPv6 address"] = new((b, p) => b.WebHost.UseUrls($"http://[::1]:{p}"), "::1+0"),
        ["a URL for localhost"] = new((b, p) => b.WebHost.UseUrls($"http://localhost:{p}"), "127.0.0.1+0 ::1+0"),
        ["a URL for LOCALHOST"] = new((b, p) => b.WebHost.UseUrls($"HTTP://LOCALHOST:{p}/"), "127.0.0.1+0 ::1+0"),
        ["a URL for a name below localhost"] = new((b, p) => b.WebHost.UseUrls($"http://shop.localhost:{p}"), "127.0.0.1+0 ::1+0"),
        ["a URL for *"] = new((b, p) => b.WebHost.UseUrls($"http://*:{p}"), "127.0.0.1+0 127.0.0.2+0 ::1+0"),
        ["a URL for +"] = new((b, p) => b.WebHost.UseUrls($"http://+:{p}"), "127.0.0.1+0 127.0.0.2+0 ::1+0"),
        ["a URL for a host's name"] = new((b, p) => b.WebHost.UseUrls($"http://example.org:{p}"), "127.0.0.1+0 127.0.0.2+0 ::1+0"),
        ["a URL for 0.0.0.0"] = new((b, p) => b.WebHost.UseUrls($"http://0.0.0.0:{p}"), "127.0.0.1+0 127.0.0.2+0"),
        ["a URL for [::]"] = new((b, p) => b.WebHost.UseUrls($"http://[::]:{p}"), "127.0.0.1+0 127.0.0.2+0 ::1+0"),
        ["several URLs"] = new((b, p) => b.WebHost.UseUrls($"http://localhost:{p + 1};http://127.0.0.1:{p}", $"http://[::1]:{p + 2}"), "127.0.0.1+0 127.0.0.1+1 ::1+1 ::1+2"),
        ["the setting urls"] = new((b, p) => b.WebHost.UseSetting("urls", $"http://127.0.0.1:{p}"), "127.0.0.1+0"),
        ["the setting http_ports"] = new((b, p) => b.WebHost.UseSetting("http_ports", $"{p};{p + 1}"), "127.0.0.1+0 127.0.0.2+0 ::1+0 127.0.0.1+1 127.0.0.2+1 ::1+1"),
        // In the configuration.
        ["the configuration"] = new((b, p) => b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}", "127.0.0.1+0"),
        ["the configuration, several"] = new((b, p) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://*:{p}";
            b.Configuration["Kestrel:Endpoints:Admin:Url"] = $"http://localhost:{p + 1}";
            b.Configuration["Kestrel:Endpoints:Admin:Protocols"] = "Http1AndHttp2";
        }, "127.0.0.1+0 127.0.0.2+0 ::1+0 127.0.0.1+1 ::1+1"),
        ["a configured protocol that there is not"] = new((b, p) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}";
            b.Configuration["Kestrel:Endpoints:Web:Protocols"] = "Http9";                 // (Kestrel takes it for nothing said)
        }, "127.0.0.1+0"),
        ["the configuration and code"] = new((b, p) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}";
            In(b, o => o.Listen(IPAddress.Loopback, p + 1));
        }, "127.0.0.1+0 127.0.0.1+1"),
        ["another section of the configuration"] = new((b, p) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}";     // (which nobody reads once the app names a section of its own)
            b.Configuration["Mine:Endpoints:Web:Url"] = $"http://127.0.0.1:{p + 1}";
            In(b, (context, o) => o.Configure(context.Configuration.GetSection("Mine")));
        }, "127.0.0.1+1"),
        ["the loader's own calls"] = new((b, p) => In(b, o => o.Configure()
            .Endpoint(IPAddress.Loopback, p).Endpoint(new IPEndPoint(IPAddress.IPv6Loopback, p + 1), _ => { }).LocalhostEndpoint(p + 2).AnyIPEndpoint(p + 3, _ => { })),
            "127.0.0.1+0 ::1+1 127.0.0.1+2 ::1+2 127.0.0.1+3 127.0.0.2+3 ::1+3"),
        ["the loader, loaded by the app"] = new((b, p) =>
        {
            b.Configuration["Mine:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}";
            In(b, (context, o) => o.Configure(context.Configuration.GetSection("Mine")).Endpoint(IPAddress.Loopback, p + 1).Load());
        }, "127.0.0.1+0 127.0.0.1+1"),
        ["the configuration with a callback for its endpoint"] = new((b, p) =>
        {
            b.Configuration["Mine:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}";
            In(b, (context, o) => o.Configure(context.Configuration.GetSection("Mine")).Endpoint("Web", web => web.ListenOptions.DisableAltSvcHeader = !web.IsHttps));
        }, "127.0.0.1+0"),
        // Several of these at once: who counts, and what is said of the others.
        ["code before URLs"] = new((b, p) =>
        {
            b.WebHost.UseUrls($"http://127.0.0.1:{p}", $"http://127.0.0.1:{p + 1}");
            In(b, o => o.Listen(IPAddress.Loopback, p + 2));
        }, "127.0.0.1+2"),
        ["the configuration before URLs"] = new((b, p) =>
        {
            b.WebHost.UseUrls($"http://127.0.0.1:{p}");
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p + 1}";
        }, "127.0.0.1+1"),
        ["URLs before code, where the host prefers them"] = new((b, p) =>
        {
            b.WebHost.UseUrls($"http://127.0.0.1:{p}").PreferHostingUrls(true);
            In(b, o => o.Listen(IPAddress.Loopback, p + 1));
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p + 2}";
        }, "127.0.0.1+0"),
        ["code, where the host prefers URLs and has none"] = new((b, p) =>
        {
            b.WebHost.PreferHostingUrls(true);
            In(b, o => o.Listen(IPAddress.Loopback, p));
        }, "127.0.0.1+0"),
        // What cannot be.
        ["a port that is taken"] = new((b, p) => In(b, o =>
        {
            o.Listen(IPAddress.Loopback, p);
            o.Listen(IPAddress.Loopback, p);
        }), nameof(IOException)),
        ["the same URL twice"] = new((b, p) => b.WebHost.UseUrls($"http://127.0.0.1:{p};http://127.0.0.1:{p}"), nameof(IOException)),
        ["a port that a URL's endpoint has on every address"] = new((b, p) => b.WebHost.UseUrls($"http://*:{p};http://127.0.0.1:{p}"), nameof(IOException)),
        ["localhost where ::1 is taken"] = new((b, p) => In(b, o =>
        {
            o.Listen(IPAddress.IPv6Loopback, p);
            o.ListenLocalhost(p);
        }), nameof(IOException)),
        ["an address that this machine does not have"] = new((b, p) => In(b, o => o.Listen(IPAddress.Parse("192.0.2.1"), p)), nameof(SocketException)),
        ["an IPv6 address that this machine does not have"] = new((b, p) => In(b, o => o.Listen(IPAddress.Parse("2001:db8::1"), p)), nameof(SocketException)),
        ["localhost and any port"] = new((b, _) => In(b, o => o.ListenLocalhost(0)), nameof(InvalidOperationException)),
        ["a URL for localhost and any port"] = new((b, _) => b.WebHost.UseUrls("http://localhost:0"), nameof(InvalidOperationException)),
        ["a URL with a path"] = new((b, p) => b.WebHost.UseUrls($"http://127.0.0.1:{p}/base"), nameof(InvalidOperationException)),
        ["a URL of another scheme"] = new((b, p) => b.WebHost.UseUrls($"ftp://127.0.0.1:{p}"), nameof(InvalidOperationException)),
        ["no URL at all"] = new((b, _) => b.WebHost.UseUrls("127.0.0.1"), nameof(FormatException)),
        ["a port that is none"] = new((b, _) => b.WebHost.UseUrls("http://127.0.0.1:99999"), nameof(ArgumentOutOfRangeException)),
        ["a configured endpoint without a URL"] = new((b, _) => b.Configuration["Kestrel:Endpoints:Web:Protocols"] = "Http1", nameof(InvalidOperationException)),
        ["HTTP/3 alone, without HTTPS"] = new((b, p) => In(b, o => o.Listen(IPAddress.Loopback, p, listen => listen.Protocols = HttpProtocols.Http3)), nameof(InvalidOperationException)),
        ["HTTP/1.1 and HTTP/3 without HTTPS"] = new((b, p) => In(b, o => o.Listen(IPAddress.Loopback, p, listen => listen.Protocols = HttpProtocols.Http1 | HttpProtocols.Http3)), "127.0.0.1+0"),
        ["HTTP/2 and HTTP/3 without HTTPS"] = new((b, p) => In(b, o => o.Listen(IPAddress.Loopback, p, listen => listen.Protocols = HttpProtocols.Http2 | HttpProtocols.Http3)), nameof(InvalidOperationException)),
        ["a certificate for an endpoint without HTTPS"] = new((b, p) =>
        {
            b.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{p}";
            b.Configuration["Kestrel:Endpoints:Web:Certificate:Path"] = "mine.pfx";
        }, nameof(InvalidOperationException)),
        ["a callback of an endpoint's that fails"] = new((b, p) => In(b, o => o.Listen(IPAddress.Loopback, p, _ => throw new TimeZoneNotFoundException("mine"))), nameof(TimeZoneNotFoundException)),
        ["endpoint defaults that fail"] = new((b, p) => In(b, o =>
        {
            o.ConfigureEndpointDefaults(_ => throw new TimeZoneNotFoundException("mine"));
            o.Listen(IPAddress.Loopback, p);
        }), nameof(TimeZoneNotFoundException)),
        ["endpoint defaults that fail for a URL"] = new((b, p) =>
        {
            b.WebHost.UseUrls($"http://127.0.0.1:{p}");
            In(b, o => o.ConfigureEndpointDefaults(_ => throw new TimeZoneNotFoundException("mine")));
        }, nameof(TimeZoneNotFoundException)),
    };

    /// <summary>The ways' names.</summary>
    public static TheoryData<string> Ways => new(s_ways.Keys);

    /// <summary>What an app says of Kestrel's options in <c>ConfigureKestrel</c>.</summary>
    /// <param name="builder">The app's builder.</param>
    /// <param name="configure">The callback.</param>
    private static void In(WebApplicationBuilder builder, Action<KestrelServerOptions> configure) => builder.WebHost.ConfigureKestrel(configure);

    /// <summary>The same with the host's context, which has the configuration.</summary>
    /// <param name="builder">The app's builder.</param>
    /// <param name="configure">The callback.</param>
    private static void In(WebApplicationBuilder builder, Action<WebHostBuilderContext, KestrelServerOptions> configure) => builder.WebHost.ConfigureKestrel(configure);

    /// <summary>
    /// Whichever way an app says where it listens, it listens there and nowhere else, as on Kestrel: the same addresses answer, IPv4 and IPv6, the server names the same ones, and what is logged of it is the same. Where
    /// it cannot be, the start fails with the same exception and words, and no port stays open.
    /// </summary>
    /// <param name="way">Which of <see cref="Ways"/>.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task AnAppListensWhereItDoesOnKestrel(string way)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(4);
        string kestrel = await Seen("kestrel", s_ways[way], port), ours = await Seen("httpasm", s_ways[way], port);
        if (AspNetCoreApp.HasIPv6)                  // (elsewhere Kestrel alone knows what becomes of an endpoint at ::1)
            Assert.StartsWith($"{s_ways[way].Expected}\n", kestrel);
        Assert.Equal(kestrel, ours);
    }

    /// <summary>What there is to see of an app that says where it listens in one way.</summary>
    /// <param name="server">The server.</param>
    /// <param name="way">The way.</param>
    /// <param name="port">The first of its ports.</param>
    /// <returns>Where it answers, or how the start failed; then the server's addresses, what each answer says, and the log.</returns>
    private static async Task<string> Seen(string server, Way way, int port)
    {
        var journal = new Journal();
        var said = new StringBuilder();
        WebApplication? app = null;
        Exception? failure = null;
        try
        {
            app = AspNetCoreApp.Build(server, builder => way.Say(builder, port), Tell, journal);        // (which has the options made, so what a callback throws comes from here)
            await app.StartAsync(Ct);
        }
        catch (Exception e)
        {
            failure = e;
        }
        (string places, string answers) = Answers(port);
        if (failure is null)
            said.Append(places).Append('\n').AppendJoin(' ', AspNetCoreApp.AddressesOf(app!)).Append('\n').Append(answers);
        else
        {
            said.Append(failure.GetType().Name).Append('\n');
            Assert.Equal("", places);
            for (Exception? e = failure; e is not null; e = e.InnerException)
                said.Append(e.GetType()).Append(": ").Append(e.Message).Append('\n');
        }
        // (What Kestrel says of its own connections, and that HTTP/2 is not there without TLS, is not so here: KestrelLog. The clock's warning is about a busy machine.)
        foreach (string line in journal.Of("Microsoft.AspNetCore.Server.Kestrel").Concat(journal.Of("Microsoft.Hosting.Lifetime")))
            if (!line.Contains("HTTP/2 is not enabled for") && !line.Contains("the heartbeat has been running"))
                said.Append(line).Append('\n');
        if (app is not null)
        {
            await app.StopAsync(Ct);
            await app.DisposeAsync();
        }
        Assert.Equal("", Answers(port).Places);
        return said.ToString();
    }

    /// <summary>An app that tells what it is told of its request's connection.</summary>
    /// <param name="app">The app.</param>
    private static void Tell(WebApplication app) => app.Run(context =>
    {
        ConnectionInfo connection = context.Connection;
        string text = $"{connection.RemoteIpAddress} to port {connection.LocalPort}, {context.Request.Scheme}://{context.Request.Host} {context.Request.Protocol}";
        context.Response.ContentLength = text.Length;       // (the tests' client reads no chunks)
        return context.Response.WriteAsync(text);
    });

    /// <summary>Asks at every address and port at which an app of these tests could be.</summary>
    /// <param name="port">The first of four ports.</param>
    /// <returns>Where somebody answers, as <see cref="Way.Expected"/> has it, and what each says. An endpoint that closes in this very moment may leave a client without an answer: "closing" stands for one that did.</returns>
    private static (string Places, string Said) Answers(int port)
    {
        var places = new List<string>();
        var said = new StringBuilder();
        for (int offset = 0; offset < 4; offset++)
            foreach (string address in new[] { "127.0.0.1", "127.0.0.2", "::1" })
            {
                if (Ask(IPAddress.Parse(address), port + offset) is not { } answer)
                    continue;
                places.Add($"{address}+{offset}{(answer == "closing" ? "?" : "")}");
                said.Append($"{address}+{offset}: {answer}\n");
            }
        return (string.Join(' ', places), said.ToString());
    }

    /// <summary>One request on a connection of its own.</summary>
    /// <param name="address">The server's address.</param>
    /// <param name="port">Its port.</param>
    /// <returns>The answer's content; null: nobody listens there; "closing": somebody did, and the connection ended without an answer.</returns>
    private static string? Ask(IPAddress address, int port)
    {
        RawConnection client;
        try
        {
            client = new RawConnection(port, remote: address);
        }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionRefused or SocketError.AddressNotAvailable)
        {
            return null;                // (the second: this machine has no such address, ::1 that is)
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset)
        {
            return "closing";           // (the kernel had answered for a listener that closed before this side's connect() came back: CI, 2026-12-31)
        }
        using (client)
            try
            {
                client.Send("GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
                RawResponse response = client.ReadResponse();
                Assert.Equal(200, response.Status);
                return response.Text;
            }
            catch (Exception e) when (e is IOException or SocketException { SocketErrorCode: SocketError.ConnectionReset or SocketError.Shutdown })
            {
                return "closing";       // (what the kernel had for a listener and no worker had taken yet is reset as the listener closes, Kestrel's too)
            }
    }

    /// <summary>
    /// An app that says nothing of where it listens is at http://localhost:5000, on both of this machine's own addresses, as on Kestrel. Where somebody has that port, the start fails and says so.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task ByItselfItIsAtLocalhost5000(string server)
    {
        Platform.RequireLinuxX64();
        // (The one port of these tests that is not theirs to choose. It may be somebody's.)
        using (var somebody = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = true })
            try
            {
                somebody.Bind(new IPEndPoint(IPAddress.IPv6Any, 5000));
            }
            catch (SocketException)
            {
                Assert.Contains("http://localhost:5000", (await Assert.ThrowsAsync<IOException>(() => AspNetCoreApp.StartAsync(server, null, Tell))).Message.Replace("127.0.0.1", "localhost"));
                return;
            }
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, null, Tell);
        Assert.Equal(["http://localhost:5000"], app.Addresses);
        if (app.Services.GetRequiredService<IServer>() is HttpAsmServer ours)
            Assert.Single(ours.Servers);                                // (one set of workers for both addresses)
        Assert.Contains("127.0.0.1 to port 5000", Ask(IPAddress.Loopback, 5000));
        if (AspNetCoreApp.HasIPv6)
            Assert.Contains("::1 to port 5000", Ask(IPAddress.IPv6Loopback, 5000));
        Assert.Null(Ask(IPAddress.Parse("127.0.0.2"), 5000));
        Assert.Contains("Debug: No listening endpoints were configured. Binding to http://localhost:5000 by default.", app.Journal.Of("Microsoft.AspNetCore.Server.Kestrel"));
    }

    /// <summary>Port 0 is one that the kernel chooses, another for each endpoint, and the server names each: in its addresses, in the log, and to the app with every request.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task EveryEndpointGetsAPortOfItsOwn(string server)
    {
        Platform.RequireLinuxX64();
        Assert.SkipUnless(AspNetCoreApp.HasIPv6, "This machine has no ::1.");
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            In(builder, options =>
            {
                options.Listen(IPAddress.Loopback, 0);
                options.Listen(IPAddress.IPv6Loopback, 0);
                options.ListenAnyIP(0);
            });
        }, Tell);
        int[] ports = [.. app.Addresses.Select(address => int.Parse(address[(address.LastIndexOf(':') + 1)..]))];
        Assert.Equal([$"http://127.0.0.1:{ports[0]}", $"http://[::1]:{ports[1]}", $"http://[::]:{ports[2]}"], app.Addresses);
        Assert.Equal(3, ports.Distinct().Count());
        Assert.StartsWith($"127.0.0.1 to port {ports[0]},", Ask(IPAddress.Loopback, ports[0]));
        Assert.StartsWith($"::1 to port {ports[1]},", Ask(IPAddress.IPv6Loopback, ports[1]));
        Assert.StartsWith($"::ffff:127.0.0.1 to port {ports[2]},", Ask(IPAddress.Loopback, ports[2]));
        Assert.StartsWith($"::1 to port {ports[2]},", Ask(IPAddress.IPv6Loopback, ports[2]));
        Assert.Equal(app.Addresses.Select(address => $"Information: Now listening on: {address}"), app.Journal.Of("Microsoft.Hosting.Lifetime").Where(line => line.Contains("Now listening on")));
    }

    /// <summary>
    /// A port that another program listens on is refused, and the start fails. HttpAsm's workers share a port among themselves (SO_REUSEPORT), and the kernel lets any program of the same user into that share: so an
    /// app that was started twice by mistake would run twice, and each of the two would get some of the clients.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="way">Where the app says that it listens: "localhost", or an address.</param>
    /// <param name="holder">Which address the other program has the port of.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", "127.0.0.1", "127.0.0.1")]
    [InlineData("httpasm", "127.0.0.1", "127.0.0.1")]
    [InlineData("kestrel", "localhost", "127.0.0.1")]
    [InlineData("httpasm", "localhost", "127.0.0.1")]
    [InlineData("kestrel", "localhost", "::1")]
    [InlineData("httpasm", "localhost", "::1")]
    [InlineData("kestrel", "*", "127.0.0.1")]
    [InlineData("httpasm", "*", "127.0.0.1")]
    public async Task ATakenPortIsRefusedThoughItsHolderShares(string server, string way, string holder)
    {
        Platform.RequireLinuxX64();
        IPAddress address = IPAddress.Parse(holder);
        Assert.SkipUnless(AspNetCoreApp.HasIPv6 || address.AddressFamily == AddressFamily.InterNetwork, "This machine has no ::1.");
        int port = AspNetCoreApp.FreePorts(1);
        // (SOL_SOCKET, SO_REUSEPORT: as the server's own listeners have it.)
        using var other = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        other.SetRawSocketOption(1, 15, BitConverter.GetBytes(1));
        other.Bind(new IPEndPoint(address, port));
        other.Listen();
        IOException refused = await Assert.ThrowsAsync<IOException>(() => AspNetCoreApp.StartAsync(server, builder => builder.WebHost.UseUrls($"http://{way}:{port}"), Tell));
        Assert.IsType<AddressInUseException>(refused.InnerException);
        Assert.Matches($@"^Failed to bind to address http://\S+:{port}: address already in use\.$", refused.Message);
    }

    // ---- the configuration changes ---------------------------------------------------------------------------

    /// <summary>A configuration that a test changes under a running app.</summary>
    /// <param name="first">What it says at first.</param>
    internal sealed class Changing(params (string Key, string Value)[] first) : ConfigurationProvider, IConfigurationSource
    {
        /// <inheritdoc/>
        public override void Load() => Say(first);

        /// <inheritdoc/>
        public IConfigurationProvider Build(IConfigurationBuilder builder) => this;

        /// <summary>Says something else from now on, and has everybody hear of it.</summary>
        /// <param name="now">All that it says.</param>
        public void Become(params (string Key, string Value)[] now)
        {
            Say(now);
            OnReload();
        }

        /// <summary>Puts what it says in the place of what it said.</summary>
        /// <param name="now">All that it says.</param>
        private void Say((string Key, string Value)[] now) => Data = now.ToDictionary(pair => "Kestrel:" + pair.Key, pair => (string?)pair.Value, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Waits until something is so, for ten seconds.</summary>
    /// <param name="what">What it is, for the message.</param>
    /// <param name="isSo">Asks.</param>
    /// <returns>The wait; the test fails where it never is.</returns>
    internal static async Task Until(string what, Func<bool> isSo)
    {
        for (int i = 0; i < 500; i++)
        {
            if (isSo())
                return;
            await Task.Delay(20, Ct);
        }
        Assert.Fail($"Not within ten seconds: {what}");
    }

    /// <summary>
    /// When the configuration changes while the app runs, the server follows it, as Kestrel does: an endpoint that is new opens, one that is gone closes, one that moved is at its new port alone, and one that stayed keeps
    /// its connections.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ItFollowsAChangeOfTheConfiguration(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(4);
        string At(int offset) => $"http://127.0.0.1:{port + offset}";
        var configuration = new Changing(("Endpoints:Stays:Url", At(0)), ("Endpoints:Moves:Url", At(1)));
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.Configuration.Sources.Add(configuration), Tell);
        Assert.Equal("127.0.0.1+0 127.0.0.1+1", Answers(port).Places);
        using var kept = new RawConnection(port);
        void AskKept()
        {
            kept.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            Assert.Equal(200, kept.ReadResponse().Status);
        }
        AskKept();

        string another = $"http://127.0.0.2:{port + 3}";
        configuration.Become(("Endpoints:Stays:Url", At(0)), ("Endpoints:Moves:Url", At(2)), ("Endpoints:New:Url", another));
        await Until("the endpoint moved, and there is a new one", () => Answers(port).Places == "127.0.0.1+0 127.0.0.1+2 127.0.0.2+3");
        AskKept();
        // (Kestrel writes an address down once its endpoint is open, and the endpoint answers from that moment on: whoever asks at once can be ahead of the list. What goes is off the list before anything new opens.)
        await Until("the app is told of all three addresses", () => app.Addresses.Length == 3);
        Assert.Equal([At(0), At(2), another], app.Addresses.Order(StringComparer.Ordinal));

        configuration.Become(("Endpoints:Stays:Url", At(0)), ("Endpoints:Moves:Url", At(2)));
        await Until("the new one is gone again", () => Answers(port).Places == "127.0.0.1+0 127.0.0.1+2");
        AskKept();
        if (app.Services.GetRequiredService<IServer>() is HttpAsmServer ours)
        {
            // (What was closed is freed, and nothing is kept of the endpoints that Kestrel makes again with every change.)
            await Until("two servers are left", () => ours.Servers.Length == 2);
            Assert.Empty(app.Services.GetRequiredService<IOptions<HttpAsmServerOptions>>().Value.Watch.Endpoints);
        }
        Assert.Equal(
        [
            $"Information: Config changed. Stopping the following endpoints: '{At(1)}'", $"Information: Config changed. Starting the following endpoints: '{At(2)}', '{another}'",
            $"Information: Config changed. Stopping the following endpoints: '{another}'",
        ], app.Journal.Of("Microsoft.AspNetCore.Server.Kestrel", LogLevel.Information));
    }

    /// <summary>A request that is under way at an endpoint that the configuration drops gets its answer, as on Kestrel, while nobody new can come any more.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Servers), MemberType = typeof(AspNetCoreApp))]
    public async Task ARequestOutlivesItsEndpoint(string server)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(4);
        var configuration = new Changing(("Endpoints:Stays:Url", $"http://127.0.0.1:{port}"), ("Endpoints:Goes:Url", $"http://127.0.0.1:{port + 1}"));
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously), release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.Configuration.Sources.Add(configuration), app =>
        {
            app.Use(async (context, next) =>
            {
                if (context.Request.Path != "/slow")
                {
                    await next(context);
                    return;
                }
                entered.SetResult();
                await release.Task;
                context.Response.ContentLength = 4;
                await context.Response.WriteAsync("done");
            });
            Tell(app);
        });
        using var client = new RawConnection(port + 1);
        client.Send("GET /slow HTTP/1.1\r\nHost: test\r\n\r\n");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        configuration.Become(("Endpoints:Stays:Url", $"http://127.0.0.1:{port}"));
        await Until("the endpoint is closed", () => Answers(port).Places == "127.0.0.1+0");
        release.SetResult();
        Assert.Equal("done", client.ReadResponse().Text);
    }

    /// <summary>
    /// A change of the configuration that asks for something that the server cannot do is logged as Kestrel logs an endpoint that it cannot open, with what is missing, each time its own; the other endpoints go on, and so
    /// does this one once it can be served.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AChangeThatCannotBeServedIsLoggedByName()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(4);
        (string, string) stays = ("Endpoints:Stays:Url", $"http://127.0.0.1:{port}"), url = ("Endpoints:New:Url", $"http://127.0.0.1:{port + 1}");
        var configuration = new Changing(stays);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.Configuration.Sources.Add(configuration);
            In(builder, (context, options) => options.Configure(context.Configuration.GetSection("Kestrel"), reloadOnChange: true)
                .Endpoint("Watched", watched => watched.ListenOptions.Use(next => connection => next(connection))));
        }, Tell);
        Assert.Equal("127.0.0.1+0", Answers(port).Places);
        int failed = 0;
        foreach (((string, string)[] change, string missing) in new ((string, string)[], string)[]
        {
            ([url, ("Endpoints:New:Protocols", "None")], "Protocols = None"),
            ([("Endpoints:New:Url", "http://unix:/tmp/an.app.sock")], "Unix sockets"),
            ([("Endpoints:Watched:Url", $"http://127.0.0.1:{port + 2}")], "connection middleware"),
        })
        {
            configuration.Become([stays, .. change]);
            Journal.Line[] Failures() => [.. app.Journal.Lines.Where(line => line.Level == LogLevel.Critical)];
            await Until($"{missing} is logged", () => Failures().Length > failed);
            Journal.Line last = Failures()[failed++];
            Assert.Matches(@"^Unable to bind to 'http://(127\.0\.0\.1:\d+|unix:/tmp/an\.app\.sock)' on config reload\.$", last.Text);
            Assert.Contains(missing, Assert.IsType<NotSupportedException>(last.Error).Message);
            Assert.Equal("127.0.0.1+0", Answers(port).Places);
        }
        configuration.Become(stays, url);
        await Until("the endpoint is served", () => Answers(port).Places == "127.0.0.1+0 127.0.0.1+1");
    }

    // ---- whose word counts -----------------------------------------------------------------------------------

    /// <summary>
    /// What an app sets as defaults for its endpoints holds for each of them, whichever way it says so and wherever the endpoint comes from: Kestrel's own call in <c>ConfigureKestrel</c>, which takes the place that the
    /// server watches the endpoints from, and the one in <c>UseHttpAsm</c>. It is seen by a default that the server cannot serve: each endpoint is refused for it.
    /// </summary>
    /// <param name="way">Where the defaults are set.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("ConfigureKestrel")]
    [InlineData("Configure<KestrelServerOptions>")]
    [InlineData("PostConfigure<KestrelServerOptions>")]
    [InlineData("UseHttpAsm")]
    [InlineData("UseHttpAsm, as Kestrel's options")]
    [InlineData("PostConfigure<HttpAsmServerOptions>, as Kestrel's options")]
    [InlineData("the configuration")]
    public async Task DefaultsHoldForEveryEndpoint(string way)
    {
        Platform.RequireLinuxX64();
        static void Nothing(ListenOptions listen) => listen.Protocols = HttpProtocols.None;
        await using WebApplication app = AspNetCoreApp.Build("httpasm", builder =>
        {
            switch (way)
            {
                case "ConfigureKestrel":
                    In(builder, options => options.ConfigureEndpointDefaults(Nothing));
                    break;
                case "Configure<KestrelServerOptions>":
                    builder.Services.Configure<KestrelServerOptions>(options => options.ConfigureEndpointDefaults(Nothing));
                    break;
                case "PostConfigure<KestrelServerOptions>":
                    builder.Services.PostConfigure<KestrelServerOptions>(options => options.ConfigureEndpointDefaults(Nothing));
                    break;
                case "UseHttpAsm":
                    builder.WebHost.UseHttpAsm(options => options.ConfigureEndpointDefaults(Nothing));
                    break;
                case "UseHttpAsm, as Kestrel's options":
                    builder.WebHost.UseHttpAsm(options => ((KestrelServerOptions)options).ConfigureEndpointDefaults(Nothing));
                    break;
                case "PostConfigure<HttpAsmServerOptions>, as Kestrel's options":
                    builder.Services.PostConfigure<HttpAsmServerOptions>(options => ((KestrelServerOptions)options).ConfigureEndpointDefaults(Nothing));
                    break;
                default:
                    builder.Configuration["Kestrel:EndpointDefaults:Protocols"] = "None";
                    break;
            }
            builder.WebHost.UseHttpAsm(options =>
            {
                options.Listen(IPAddress.Loopback, 1111);
                options.ListenLocalhost(2222);
            });
            // (An endpoint of the configuration is made last. One that a callback for Kestrel's options adds is there before the defaults of UseHttpAsm, and not behind them, as in any order of calls.)
            builder.Configuration["Kestrel:Endpoints:Web:Url"] = "http://*:3333";
        }, Tell, new Journal());
        string refused = (await Assert.ThrowsAsync<NotSupportedException>(() => app.StartAsync(Ct))).Message;
        // (Those that UseHttpAsm adds are there already when PostConfigure runs.)
        bool isLast = way.StartsWith("PostConfigure<HttpAsmServerOptions>", StringComparison.Ordinal);
        foreach ((string endpoint, bool isHeld) in new[] { ("http://127.0.0.1:1111", !isLast), ("http://localhost:2222", !isLast), ("http://[::]:3333", true) })
            Assert.Equal((endpoint, isHeld), (endpoint, refused.Contains($"- {endpoint}: Protocols = None.")));
    }

    /// <summary>
    /// The configuration is loaded once the app has said all that it has to say of it, as on Kestrel: looking at an app's defaults loads nothing, though such as use HTTPS ask the configuration for a certificate. An endpoint
    /// that was made too early would miss the callback that the app has for it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LookingAtDefaultsLoadsNoConfiguration()
    {
        Platform.RequireLinuxX64();
        var asked = new List<string>();
        await using WebApplication app = AspNetCoreApp.Build("httpasm", builder =>
        {
            builder.Configuration["Kestrel:Endpoints:Web:Url"] = "http://127.0.0.1:1111";
            In(builder, options => options.ConfigureEndpointDefaults(listen => listen.UseHttps(https => https.ServerCertificateSelector = (_, _) => null)));
            In(builder, options => options.ConfigurationLoader!.Endpoint("Web", web => asked.Add(web.ListenOptions.ToString()!)));
        }, Tell, new Journal());
        Assert.Contains("uses UseHttps", (await Assert.ThrowsAsync<NotSupportedException>(() => app.StartAsync(Ct))).Message);
        Assert.Equal(["http://127.0.0.1:1111"], asked);
    }

    /// <summary>What the defaults change of an endpoint's protocols they change of every endpoint's, and leave the rest as the configuration has it: adding one, taking one away, and nothing.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task DefaultsChangeWhatTheyChangeAndNoMore()
    {
        foreach ((Action<ListenOptions> defaults, string configured, HttpProtocols expected) in new (Action<ListenOptions>, string, HttpProtocols)[]
        {
            (listen => listen.Protocols |= HttpProtocols.Http3, "Http2", HttpProtocols.Http2 | HttpProtocols.Http3),
            (listen => listen.Protocols &= ~HttpProtocols.Http2, "Http1AndHttp2AndHttp3", HttpProtocols.Http1 | HttpProtocols.Http3),
            (listen => listen.DisableAltSvcHeader = true, "Http2", HttpProtocols.Http2),
            (_ => { }, "Http1", HttpProtocols.Http1),
        })
        {
            await using WebApplication app = AspNetCoreApp.Build("httpasm", builder =>
            {
                builder.Configuration["Kestrel:EndpointDefaults:Protocols"] = configured;
                In(builder, options => options.ConfigureEndpointDefaults(defaults));
                In(builder, options => options.Listen(IPAddress.Loopback, 1111));
            }, Tell, new Journal());
            Assert.Equal(expected, Assert.Single(app.Services.GetRequiredService<IOptions<HttpAsmServerOptions>>().Value.Watch.Endpoints).Protocols);
        }
    }

    /// <summary>
    /// Endpoints that one callback adds behind defaults of its own, by the calls of Kestrel's own class, the server cannot see being made. It starts none of them, and says what to do; both of the ways that it names work.
    /// </summary>
    /// <param name="host">Where the endpoint listens: "localhost" is two for Kestrel, which goes on without one of them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("localhost")]
    public async Task AnEndpointBehindDefaultsInOneCallbackIsRefusedWithTheWayOut(string host)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(4);
        void Add(KestrelServerOptions options)
        {
            if (host == "localhost")
                options.ListenLocalhost(port);
            else
                options.Listen(IPAddress.Loopback, port);
        }
        static void Defaults(ListenOptions listen) => listen.Protocols = HttpProtocols.Http1AndHttp2;
        string refused = (await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", builder => In(builder, options =>
        {
            options.ConfigureEndpointDefaults(Defaults);
            Add(options);
        }), Tell))).Message;
        Assert.Contains($":{port}: ConfigureKestrel adds this endpoint behind a call of ConfigureEndpointDefaults", refused);
        Assert.Equal("", Answers(port).Places);
        // Nor is it taken for one that the server did see, in a callback before that one or behind it.
        foreach (bool isBefore in new[] { true, false })
            Assert.Contains($":{port}: ConfigureKestrel adds this endpoint", (await Assert.ThrowsAsync<NotSupportedException>(() => AspNetCoreApp.StartAsync("httpasm", builder =>
            {
                void Seen() => In(builder, options => options.Listen(IPAddress.Loopback, port + 1));
                if (isBefore)
                    Seen();
                In(builder, options =>
                {
                    options.ConfigureEndpointDefaults(Defaults);
                    Add(options);
                });
                if (!isBefore)
                    Seen();
            }, Tell))).Message);
        Assert.Equal("", Answers(port).Places);
        foreach (Action<WebApplicationBuilder> way in new Action<WebApplicationBuilder>[]
        {
            builder =>
            {
                In(builder, options => options.ConfigureEndpointDefaults(Defaults));
                In(builder, Add);
            },
            builder => builder.WebHost.UseHttpAsm(options =>
            {
                options.ConfigureEndpointDefaults(Defaults);
                Add(options);
            }),
        })
        {
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", way, Tell);
            Assert.StartsWith("127.0.0.1+0", Answers(port).Places);
        }
    }

    /// <summary>
    /// The callbacks for Kestrel's options run on the server's own object, each group in its order, and before those of <c>UseHttpAsm</c>; whoever asks for either kind of options gets that object. An app's own check of
    /// Kestrel's options counts, and its failure is the same exception as on Kestrel.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KestrelsOptionsAreTheServersOwn()
    {
        Platform.RequireLinuxX64();
        var order = new List<string>();
        var objects = new HashSet<object>(ReferenceEqualityComparer.Instance);
        void Note(string who, KestrelServerOptions options)
        {
            order.Add($"{who} behind {options.Limits.MaxRequestBodySize}");
            options.Limits.MaxRequestBodySize = order.Count;
            objects.Add(options);
            Assert.NotNull(options.ApplicationServices.GetService<ILoggerFactory>());
        }
        await using (AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder =>
        {
            builder.WebHost.UseHttpAsm(options => Note("UseHttpAsm", options));
            builder.Services.PostConfigure<KestrelServerOptions>(options => Note("PostConfigure", options));
            In(builder, options => Note("ConfigureKestrel", options));
            builder.Services.Configure<KestrelServerOptions>(options => Note("Configure", options));
            builder.WebHost.UseHttpAsm(options => Note("UseHttpAsm again", options));
            builder.WebHost.UseUrls("http://127.0.0.1:0");
        }, Tell))
        {
            Assert.Equal(["ConfigureKestrel behind 30000000", "Configure behind 1", "PostConfigure behind 2", "UseHttpAsm behind 3", "UseHttpAsm again behind 4"], order);
            object options = Assert.Single(objects);
            Assert.Same(options, app.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value);
            Assert.Same(options, app.Services.GetRequiredService<IOptions<HttpAsmServerOptions>>().Value);
        }
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            OptionsValidationException refused = await Assert.ThrowsAsync<OptionsValidationException>(() => AspNetCoreApp.StartAsync(server, builder =>
                builder.Services.AddOptions<KestrelServerOptions>().Validate(options => options.Limits.MaxRequestBodySize < 100, "too large a body").Validate(options => !options.AddServerHeader, "a name to hide")));
            Assert.Equal(["too large a body", "a name to hide"], refused.Failures);
            Assert.Equal(typeof(KestrelServerOptions), refused.OptionsType);
        }
    }

    /// <summary>The last server that an app names serves it: Kestrel, where <c>UseKestrel</c> comes behind <c>UseHttpAsm</c>. Both read the same options, and Kestrel works with them as ever.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TheLastServerNamedServes()
    {
        Platform.RequireLinuxX64();
        foreach ((bool kestrelLast, string expected) in new[] { (false, "HttpAsm"), (true, "Kestrel") })
        {
            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            if (kestrelLast)
                builder.WebHost.UseHttpAsm().UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
            else
                builder.WebHost.UseKestrel(options => options.Listen(IPAddress.Loopback, 0)).UseHttpAsm();
            await using WebApplication app = builder.Build();
            Tell(app);
            await app.StartAsync(Ct);
            using var client = new RawConnection(new Uri(AspNetCoreApp.AddressesOf(app).Single()).Port);
            client.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            Assert.Equal(expected, client.ReadResponse().Field("Server"));
            await app.StopAsync(Ct);
        }
    }

    // ---- the server's life -----------------------------------------------------------------------------------

    /// <summary>The limit on requests is the server's, and not each endpoint's: a request at one of them takes the only place, and the next is refused at the other.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreServerTests.Models), MemberType = typeof(AspNetCoreServerTests))]
    public async Task OneLimitHoldsForAllEndpoints(string model)
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(4);
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously), release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(model, builder => builder.WebHost.UseHttpAsm(options =>
        {
            options.Listen(IPAddress.Loopback, port);
            options.Listen(IPAddress.Loopback, port + 1);
            options.Admission.MaxRequestsInFlight = 1;
        }), app => app.Run(async context =>
        {
            entered.TrySetResult();
            await release.Task;
            await context.Response.WriteAsync("served");
        }));
        using RawConnection first = new(port), second = new(port + 1);
        first.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        second.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
        Assert.Equal(503, second.ReadResponse().Status);
        release.SetResult();
        Assert.Equal("served", first.ReadResponse().Text);
        // (The place is free again behind the answer, a moment later at the latest.)
        await Until("the other endpoint serves", () =>
        {
            second.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
            return second.ReadResponse().Status == 200;
        });
    }

    /// <summary>A server is started once: a second start is refused, and the app that runs goes on. One that never ran can be let go of, and one that was stopped can be stopped again.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AServerIsStartedOnceAndStoppedAsOftenAsAsked()
    {
        Platform.RequireLinuxX64();
        await using (WebApplication never = AspNetCoreApp.Build("httpasm", null, Tell, new Journal()))
            Assert.IsType<HttpAsmServer>(never.Services.GetRequiredService<IServer>());
        int port = AspNetCoreApp.FreePorts(4);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync("httpasm", builder => builder.WebHost.UseUrls($"http://127.0.0.1:{port}"), Tell);
        IServer server = app.Services.GetRequiredService<IServer>();
        Assert.Contains("already started", (await Assert.ThrowsAsync<InvalidOperationException>(() => server.StartAsync(new NoApplication(), Ct))).Message);
        Assert.Equal("127.0.0.1+0", Answers(port).Places);
        await Assert.ThrowsAsync<ArgumentNullException>(() => server.StartAsync<object>(null!, Ct));
        await server.StopAsync(Ct);
        Assert.Equal("", Answers(port).Places);
        await server.StopAsync(Ct);
        server.Dispose();
        server.Dispose();
    }

    /// <summary>An app that hosting is not there for.</summary>
    private sealed class NoApplication : Microsoft.AspNetCore.Hosting.Server.IHttpApplication<object>
    {
        /// <inheritdoc/>
        public object CreateContext(Microsoft.AspNetCore.Http.Features.IFeatureCollection contextFeatures) => this;

        /// <inheritdoc/>
        public Task ProcessRequestAsync(object context) => Task.CompletedTask;

        /// <inheritdoc/>
        public void DisposeContext(object context, Exception? exception) { }
    }

    /// <summary>
    /// An endpoint without HTTPS that speaks one version of HTTP alone serves that one, in code and in the configuration, and tells the other's clients so in the very octets that Kestrel has for them: 400 with a line of text
    /// for HTTP/1.x where HTTP/2 is spoken, GOAWAY with HTTP_1_1_REQUIRED for HTTP/2 where it is not, and with PROTOCOL_ERROR for what is neither.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task OneVersionAloneTellsTheOthersClientsAsKestrelDoes()
    {
        Platform.RequireLinuxX64();
        int port = AspNetCoreApp.FreePorts(3);
        byte[] hello = [.. H2Connection.Preface, 0, 0, 0, H2Connection.Settings, 0, 0, 0, 0, 0];
        var seen = new Dictionary<string, string>();
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
            {
                In(builder, options =>
                {
                    options.Listen(IPAddress.Loopback, port, listen => listen.Protocols = HttpProtocols.Http1);
                    options.Listen(IPAddress.Loopback, port + 1, listen => listen.Protocols = HttpProtocols.Http2);
                });
                builder.Configuration["Kestrel:Endpoints:Web:Url"] = $"http://127.0.0.1:{port + 2}";
                builder.Configuration["Kestrel:Endpoints:Web:Protocols"] = "http2";
            }, Tell);
            Assert.Contains("HTTP/1.1", Ask(IPAddress.Loopback, port));
            foreach (int offset in new[] { 1, 2 })
            {
                using var client = new H2Connection(port + offset);
                client.SendRequest(1);
                Assert.Contains("HTTP/2", Encoding.UTF8.GetString(client.ReadResponse(1).Body));
            }
            seen[server] = string.Join('\n',
                $"HTTP/2 at HTTP/1.1's: {Said(port, hello)}",
                $"HTTP/1.1 at HTTP/2's: {Said(port + 1, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"u8)}",
                $"HTTP/1.0 at HTTP/2's: {Said(port + 1, "GET / HTTP/1.0\r\n\r\n"u8)}",
                $"neither at HTTP/2's: {Said(port + 1, "\u0016\u0003\u0001 is how TLS begins\r\n\r\n"u8)}",
                $"HTTP/1.1 at the configured one: {Said(port + 2, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"u8)}");
        }
        Assert.Contains("HTTP/1.1 400 Bad Request", seen["kestrel"]);
        Assert.Equal(seen["kestrel"], seen["httpasm"]);

        // All that a server says to some octets, up to the end of the connection, which is due.
        static string Said(int port, ReadOnlySpan<byte> octets)
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ReceiveTimeout = 10_000 };
            socket.Connect(IPAddress.Loopback, port);
            socket.Send(octets);
            var said = new StringBuilder();
            byte[] buffer = new byte[4096];
            try
            {
                for (int n; (n = socket.Receive(buffer)) != 0;)
                    said.Append(Encoding.Latin1.GetString(buffer, 0, n));
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset)
            {
                // (Something that the client sent was not read any more. What was said before that is here.)
            }
            return string.Concat(said.ToString().Select(static c => c is >= ' ' and <= '~' ? c.ToString() : $"<{(int)c:x2}>"));
        }
    }

    /// <summary>
    /// With no setting of its own at all the server listens at an address of either family, with a worker for each processor, and answers over HTTP/1.1 and HTTP/2 there; the log says so once, and what Kestrel would
    /// say of HTTP/2 without TLS, that it is not there, it does not say.
    /// </summary>
    /// <param name="protocols">The endpoint's protocols, set by the app, which is when Kestrel says it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpProtocols.Http1AndHttp2)]
    [InlineData(HttpProtocols.Http1AndHttp2AndHttp3)]
    public async Task ItAnswersOverBothVersionsAndSaysNothingElse(HttpProtocols protocols)
    {
        Platform.RequireLinuxX64();
        const string General = "Microsoft.AspNetCore.Server.Kestrel";
        foreach (bool kestrel in new[] { true, false })
        {
            var journal = new Journal();
            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders().AddProvider(journal);
            In(builder, options => options.ListenAnyIP(0, listen => listen.Protocols = protocols));
            if (!kestrel)
                builder.WebHost.UseHttpAsm();
            await using WebApplication app = builder.Build();
            Tell(app);
            await app.StartAsync(Ct);
            string address = AspNetCoreApp.AddressesOf(app).Single();
            int port = int.Parse(address[(address.LastIndexOf(':') + 1)..]);
            string[] warnings = [.. journal.Of(General, LogLevel.Warning)];
            if (kestrel)
                Assert.Contains(warnings, warning => warning.Contains("HTTP/2 is not enabled for [::]:0."));       // (the control: what is not said below)
            else
            {
                Assert.Equal(protocols == HttpProtocols.Http1AndHttp2 ? [] : ["Warning: HTTP/3 is not enabled for [::]:0. HTTP/3 requires TLS. Connections to this endpoint will use HTTP/1.1 and HTTP/2."], warnings);
                // (The version is the one that the packages have, and the level what this process runs at, which HTTPASM_CPU may have lowered.)
                Assert.Equal([$"Information: Served by HttpAsm {VersionTests.OfThePackages} (x86-64-{VersionTests.Level()}): SinglethreadDecoupled, {Environment.ProcessorCount} workers for each endpoint"], journal.Of("HttpAsm.AspNetCore.Kestrel"));
                using var client = H2Connection.From(IPAddress.Loopback, port);
                client.SendRequest(1);
                Assert.Contains("HTTP/2", Encoding.UTF8.GetString(client.ReadResponse(1).Body));
            }
            if (AspNetCoreApp.HasIPv6)
                Assert.Contains("::1 to port", Ask(IPAddress.IPv6Loopback, port));
            Assert.Contains("HTTP/1.1", Ask(IPAddress.Loopback, port));
            await app.StopAsync(Ct);
        }
    }
}
