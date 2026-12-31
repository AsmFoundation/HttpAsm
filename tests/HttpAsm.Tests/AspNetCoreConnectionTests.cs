using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;

namespace HttpAsm.Tests;

/// <summary>
/// What an ASP.NET Core app is told of the connection that a request came over (HttpContext.Connection): the addresses and ports of both
/// ends, and an id. And what hangs on it: whose word an X-Forwarded-For is.
/// </summary>
/// <remarks>
/// <para>Until 2026-12-28 the server told nothing of it, and no test asked. ASP.NET Core takes a client without an address for one of a
/// server without a network, and so UseForwardedHeaders believed any client that called itself another, with the scheme and the host that
/// it named; a much copied check for "is this request local" says yes to it; a limit by address had one place for all clients.</para>
/// <para>Each test runs on Kestrel as well, with the same expectations, so that what they and the guide say of Kestrel stays true. Run
/// alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreConnectionTests
{
    /// <summary>Kestrel, and every way this server runs an app (<see cref="AspNetCoreServerTests.Models"/>).</summary>
    public static TheoryData<string> Servers => new("kestrel", "inlined", "ring", "ringpool");

    /// <summary>Every way this server runs an app.</summary>
    public static TheoryData<string> Models => AspNetCoreServerTests.Models;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// The app finds both ends of the connection as the client's own socket has them, over HTTP/1.1 and HTTP/2; with each request of a
    /// connection the same, and one id for all of them, which no other open connection has.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task AnAppIsToldBothEndsOfItsConnection(string server)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(server, app => app.Run(context => Answer(context, $"{Told(context)} id {context.Connection.Id}")));
        var ids = new List<string>();
        foreach (IPAddress from in new[] { IPAddress.Loopback, IPAddress.Parse("127.100.200.255") })
        {
            using var one = new RawConnection(host.Port, local: from);
            using var other = new RawConnection(host.Port, local: from);
            using var multiplexed = H2Connection.From(from, host.PortOfHttp2);
            foreach ((int port, int local, Func<int, string> ask) in new (int, int, Func<int, string>)[]
            {
                (host.Port, one.LocalPort, _ => Ask(one, "/")), (host.Port, other.LocalPort, _ => Ask(other, "/")),
                (host.PortOfHttp2, multiplexed.LocalPort, i => Ask(multiplexed, 1 + 2 * i, "/")),
            })
            {
                string[] first = ask(0).Split(" id ");
                Assert.Equal($"{from} {local} 127.0.0.1 {port}", first[0]);
                Assert.Equal(first, ask(1).Split(" id "));
                Assert.NotEqual("", first[1]);
                ids.Add(first[1]);
            }
        }
        Assert.Equal(ids.Count, ids.Distinct().Count());
    }

    /// <summary>
    /// What an app puts in the place of what it was told, null as well, it finds from then on, behind its answer too, and no later request does,
    /// not one of the same connection either. The connection's id stays what it was when only the address is changed.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task WhatAnAppPutsInItsPlaceIsThatRequestsAlone(string server)
    {
        Platform.RequireLinuxX64();
        var behind = new BlockingCollection<string>();
        await using Host host = await StartAsync(server, app => app.Run(async context =>
        {
            ConnectionInfo connection = context.Connection;
            string own = connection.Id;
            if (context.Request.Path == "/all")
            {
                (connection.RemoteIpAddress, connection.RemotePort) = (IPAddress.Parse("2001:db8::7"), 1);
                (connection.LocalIpAddress, connection.LocalPort) = (IPAddress.Parse("203.0.113.10"), 2);
                connection.Id = "mine";
            }
            else if (context.Request.Path == "/none")
                connection.RemoteIpAddress = connection.LocalIpAddress = null;
            string told = $"{Told(context)} {(connection.Id == own ? "its own" : connection.Id)}";
            context.Response.OnCompleted(() =>
            {
                behind.Add($"{Told(context)} {(context.Connection.Id == own ? "its own" : context.Connection.Id)}", Ct);
                return Task.CompletedTask;
            });
            await Answer(context, told);
        }));
        using var client = new RawConnection(host.Port, local: IPAddress.Parse("127.0.0.7"));
        string unchanged = $"127.0.0.7 {client.LocalPort} 127.0.0.1 {host.Port} its own";
        foreach ((string path, string expected) in new[]
        {
            ("/", unchanged), ("/all", "2001:db8::7 1 203.0.113.10 2 mine"), ("/", unchanged), ("/none", $"none {client.LocalPort} none {host.Port} its own"), ("/", unchanged),
        })
        {
            Assert.Equal(expected, Ask(client, path));
            Assert.True(behind.TryTake(out string? said, 10_000, Ct), $"{path}: the callback did not run");
            Assert.Equal(expected, said);
        }
    }

    /// <summary>
    /// An app that first asks behind its answer is told its own client's address, when others have been answered meanwhile: by then the memory that
    /// the worker had for the request may be anyone's.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task WhoAsksBehindTheAnswerIsToldTheSame(string server)
    {
        Platform.RequireLinuxX64();
        var others = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var behind = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Host host = await StartAsync(server, app => app.Run(async context =>
        {
            if (context.Request.Path == "/later")
                context.Response.OnCompleted(async () =>
                {
                    await others.Task;
                    behind.SetResult(Told(context));
                });
            await Answer(context, "ok");
        }));
        string expected;
        using (var client = new RawConnection(host.Port, local: IPAddress.Parse("127.0.0.7")))
        {
            expected = $"127.0.0.7 {client.LocalPort} 127.0.0.1 {host.Port}";
            Assert.Equal("ok", Ask(client, "/later"));
        }
        for (int i = 0; i < 20; i++)
        {
            using var stranger = new RawConnection(host.Port, local: IPAddress.Parse($"127.0.1.{i + 1}"));
            Assert.Equal("ok", Ask(stranger, "/"));
        }
        others.SetResult();
        Assert.Equal(expected, await behind.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    /// <summary>
    /// UseForwardedHeaders takes a client's address, scheme and host from the proxies that the app knows, and from nobody else: who
    /// calls itself another is still who it is.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task AForwardedAddressIsAKnownProxysWordAlone(string server)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(server, app =>
        {
            var options = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.All };
            options.KnownIPNetworks.Clear();                // (all of 127.0.0.0/8 by itself)
            options.KnownProxies.Clear();
            options.KnownProxies.Add(IPAddress.Parse("127.0.0.9"));
            app.UseForwardedHeaders(options);
            app.Run(context => Answer(context, $"{context.Connection.RemoteIpAddress} {context.Request.Scheme} {context.Request.Host}"));
        });
        (string, string)[] forwarded = [("x-forwarded-for", "203.0.113.7"), ("x-forwarded-proto", "https"), ("x-forwarded-host", "example.org")];
        foreach ((string from, string expected) in new[] { ("127.0.0.9", "203.0.113.7 https example.org"), ("127.0.0.8", "127.0.0.8 http 127.0.0.1") })
        {
            using var client = new RawConnection(host.Port, local: IPAddress.Parse(from));
            using var multiplexed = H2Connection.From(IPAddress.Parse(from), host.PortOfHttp2);
            Assert.Equal(expected, Ask(client, "/", forwarded));
            Assert.Equal($"{from} http 127.0.0.1", Ask(client, "/"));
            Assert.Equal(expected, Ask(multiplexed, 1, "/", forwarded));
        }
    }

    /// <summary>
    /// A server that listens on every address says to which of them the client came, with each request of a connection, over HTTP/1.1 and HTTP/2. An IPv4 address is mapped to IPv6, the client's as the server's, where the server listens for
    /// both families, as on Kestrel, which has one socket for the two.
    /// </summary>
    /// <remarks>Until 2027-01-01 there was none, where Kestrel names one: an app that has a door of its own for each address of its machine could not tell by which one somebody had come.</remarks>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task AServerOnEveryAddressSaysWhichOneWasReached(string server)
    {
        Platform.RequireLinuxX64();
        foreach ((string url, bool isForBoth) in new[] { ("http://0.0.0.0:0", false), ("http://*:0", true) })
        {
            await using Host host = await StartAsync(server, app => app.Run(context => Answer(context, Told(context))), url);
            string mapped = isForBoth && Socket.OSSupportsIPv6 ? "::ffff:" : "";
            foreach (string reached in new[] { "127.0.0.1", "127.0.0.2", "127.100.200.255", "127.0.0.1" })
            {
                using var client = new RawConnection(host.Port, local: IPAddress.Parse("127.0.0.7"), remote: IPAddress.Parse(reached));
                for (int i = 0; i < 2; i++)
                    Assert.Equal((url, $"{mapped}127.0.0.7 {client.LocalPort} {mapped}{reached} {host.Port}"), (url, Ask(client, "/")));
            }
            if (isForBoth && AspNetCoreApp.HasIPv6)
            {
                using var client = new RawConnection(host.Port, remote: IPAddress.IPv6Loopback);
                Assert.Equal($"::1 {client.LocalPort} ::1 {host.Port}", Ask(client, "/"));
            }
            if (server != "kestrel")                    // (whose endpoints without TLS have HTTP/1.1 here)
            {
                using var multiplexed = H2Connection.From(IPAddress.Loopback, host.PortOfHttp2);
                Assert.Equal([$"{mapped}127.0.0.1 {multiplexed.LocalPort} {mapped}127.0.0.1 {host.Port}", $"{mapped}127.0.0.1 {multiplexed.LocalPort} {mapped}127.0.0.1 {host.Port}"], new[] { Ask(multiplexed, 1, "/"), Ask(multiplexed, 3, "/") });
            }
        }
    }

    /// <summary>
    /// The address that was reached is asked for as the app first wants it, on this server: whoever asked before the answer finds it behind that as well, and who did not finds none, for the exchange is over and the next one's by then. (On
    /// Kestrel each connection knows it from its beginning.) What an app puts in its place, null as well, stands, and for that request alone.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task TheAddressThatWasReachedIsAskedForInTime(string server)
    {
        Platform.RequireLinuxX64();
        var behind = new BlockingCollection<string>();
        await using Host host = await StartAsync(server, app => app.Run(async context =>
        {
            ConnectionInfo connection = context.Connection;
            string told = "nobody asked";
            if (context.Request.Path == "/none")
                connection.LocalIpAddress = null;
            if (context.Request.Path == "/another")
                connection.LocalIpAddress = IPAddress.Parse("203.0.113.10");
            if (context.Request.Path != "/behind")
                told = $"{connection.LocalIpAddress}";
            context.Response.OnCompleted(() =>
            {
                behind.Add($"{connection.LocalIpAddress}", Ct);
                return Task.CompletedTask;
            });
            await Answer(context, told);
        }), "http://0.0.0.0:0");
        using var client = new RawConnection(host.Port, remote: IPAddress.Parse("127.0.0.3"));
        foreach ((string path, string before, string after) in new[]
        {
            ("/", "127.0.0.3", "127.0.0.3"), ("/none", "", ""), ("/another", "203.0.113.10", "203.0.113.10"), ("/behind", "nobody asked", server == "kestrel" ? "127.0.0.3" : ""), ("/", "127.0.0.3", "127.0.0.3"),
        })
        {
            Assert.Equal((path, before), (path, Ask(client, path)));
            Assert.True(behind.TryTake(out string? said, 10_000, Ct), $"{path}: the callback did not run");
            Assert.Equal((path, after), (path, said));
        }
    }

    /// <summary>A client of either family finds the server's address of its own family: "localhost" is two addresses, and what one client was told no other is.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task EachFamilyIsToldItsOwnAddresses(string server)
    {
        Platform.RequireLinuxX64();
        Assert.SkipUnless(AspNetCoreApp.HasIPv6, "This machine has no ::1.");
        int port = AspNetCoreApp.FreePorts(1);
        await using Host host = await StartAsync(server, app => app.Run(context => Answer(context, Told(context))), $"http://localhost:{port}");
        foreach (IPAddress address in new[] { IPAddress.IPv6Loopback, IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            using var client = new RawConnection(port, remote: address);
            Assert.Equal($"{address} {client.LocalPort} {address} {port}", Ask(client, "/"));
        }
    }

    // ---- the app and its clients ---------------------------------------------------------------------------

    /// <summary>What a request's connection says of its two ends.</summary>
    /// <param name="context">The request.</param>
    /// <returns>The client's address and port, then the server's; "none" for an address that is not known.</returns>
    private static string Told(HttpContext context)
    {
        ConnectionInfo connection = context.Connection;
        return $"{connection.RemoteIpAddress?.ToString() ?? "none"} {connection.RemotePort} {connection.LocalIpAddress?.ToString() ?? "none"} {connection.LocalPort}";
    }

    /// <summary>Answers with a text and its length, for the tests' client reads no chunks, which Kestrel would send.</summary>
    /// <param name="context">The request.</param>
    /// <param name="text">The text, in ASCII.</param>
    /// <returns>The write.</returns>
    private static Task Answer(HttpContext context, string text)
    {
        context.Response.ContentLength = text.Length;
        return context.Response.WriteAsync(text);
    }

    /// <summary>One request over HTTP/1.1.</summary>
    /// <param name="client">The connection, which stays open.</param>
    /// <param name="path">The path.</param>
    /// <param name="lines">Its field lines beside Host.</param>
    /// <returns>The answer's content; the test fails when its status is not 200.</returns>
    private static string Ask(RawConnection client, string path, params (string Name, string Value)[] lines)
    {
        client.Send($"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{string.Concat(lines.Select(line => $"{line.Name}: {line.Value}\r\n"))}\r\n");
        RawResponse response = client.ReadResponse();
        Assert.Equal(200, response.Status);
        return response.Text;
    }

    /// <summary>One request over HTTP/2.</summary>
    /// <param name="client">The connection, which stays open.</param>
    /// <param name="stream">The request's stream: 1, 3 and so on.</param>
    /// <param name="path">The path.</param>
    /// <param name="fields">Its fields beside the pseudo-headers.</param>
    /// <returns>The answer's content; the test fails when its status is not 200.</returns>
    private static string Ask(H2Connection client, int stream, string path, params (string Name, string Value)[] fields)
    {
        client.SendRequest(stream, true, "GET", path, fields);
        H2Response response = client.ReadResponse(stream);
        Assert.Equal(200, response.Status);
        return Encoding.UTF8.GetString(response.Body);
    }

    // ---- the servers ---------------------------------------------------------------------------------------

    /// <summary>An app that runs.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Port">Its port for HTTP/1.1.</param>
    /// <param name="PortOfHttp2">Its port for HTTP/2 without TLS: HttpAsm's is the same one, Kestrel wants one for itself.</param>
    private sealed record Host(WebApplication App, int Port, int PortOfHttp2) : IAsyncDisposable
    {
        /// <summary>Stops the app and frees its server.</summary>
        /// <returns>The stop.</returns>
        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
    }

    /// <summary>Starts an app on one of the servers, this one with one worker: so a request has the context that the one before it left.</summary>
    /// <param name="server">"kestrel", or this server's model.</param>
    /// <param name="map">Makes the app.</param>
    /// <param name="url">Where it listens, as ASPNETCORE_URLS would say it; null: on 127.0.0.1, with a port for each version on Kestrel.</param>
    /// <returns>The app, started.</returns>
    /// <exception cref="Exception">Whatever starting it throws.</exception>
    private static async Task<Host> StartAsync(string server, Action<WebApplication> map, string? url = null)
    {
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        if (server == "kestrel")
            builder.WebHost.UseKestrelCore().ConfigureKestrel(options =>
            {
                if (url is not null)
                    return;
                options.Listen(IPAddress.Loopback, 0);
                options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
            });
        else
            builder.WebHost.UseHttpAsm(options =>
            {
                if (url is null)
                    options.Listen(IPAddress.Loopback, 0);
                options.Workers = 1;
                options.ExecutionModel = server == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
                options.OffloadToThreadPool = server == "ringpool";
            });
        if (url is not null)
            builder.WebHost.UseUrls(url);
        WebApplication app = builder.Build();
        map(app);
        await app.StartAsync(Ct);
        // (An address of its own form for every address, "http://[::]:5000": the port is what stands behind the last colon.)
        int[] ports = [.. app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Select(address => int.Parse(address[(address.LastIndexOf(':') + 1)..]))];
        return new Host(app, ports[0], ports[^1]);
    }
}
