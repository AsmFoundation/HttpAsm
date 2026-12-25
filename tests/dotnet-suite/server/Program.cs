// =============================================================================
// Program.cs - the host of .NET's own test server (EchoServer.csproj), for the tests of its "outer loop", which ask corefx-net-http11.azurewebsites.net and its neighbours otherwise: what comes back is made by .NET's handlers, the
// same as there.
//
// Usage: dotnet HttpAsm.DotNetSuite.Server.dll FILE        opens three ports of the machine's choice on 127.0.0.1 and writes FILE, which a shell reads, once they are open: the variables by which .NET's tests find their servers
//                                                          (Configuration.Http.cs). It runs until it is told to end. HTTPASM_SUITE_ROOT, the root of its certificate, is the tests' own (Certificates.cs).
// =============================================================================
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Test.Common;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NetCoreServer;

using var certificate = Configuration.Certificates.GetServerCertificate();

// (Not Host.CreateDefaultBuilder: it reads settings from the folder that it is started in and watches that one for changes, with everything below it. In a clone of this repository, on a busy disk, that took it more than a minute.)
using var host = new HostBuilder()
    .ConfigureLogging(logging => logging.AddConsole().SetMinimumLevel(LogLevel.Warning))
    .ConfigureWebHostDefaults(web => web
        .ConfigureKestrel(kestrel =>
        {
            // As the servers on the Internet are: one host for HTTP/1.1, in the clear and over TLS, and one that speaks HTTP/2 as well.
            kestrel.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http1);
            kestrel.Listen(IPAddress.Loopback, 0, listen => { listen.Protocols = HttpProtocols.Http1; listen.UseHttps(certificate); });
            kestrel.Listen(IPAddress.Loopback, 0, listen => { listen.Protocols = HttpProtocols.Http1AndHttp2; listen.UseHttps(certificate); });
        })
        .UseStartup<Startup>())
    .Build();
host.Start();
var ports = host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>().Addresses.Select(address => new Uri(address).Port).ToArray();

// Under another name first: whoever waits for the file finds it whole.
File.WriteAllText(args[0] + ".new", $"""
    export DOTNET_TEST_HTTPHOST=localhost:{ports[0]}
    export DOTNET_TEST_SECUREHTTPHOST=localhost:{ports[1]}
    export DOTNET_TEST_HTTP2HOST=localhost:{ports[2]}
    export DOTNET_TEST_HTTP2NOPUSHHOST=localhost:{ports[2]}

    """);
File.Move(args[0] + ".new", args[0], overwrite: true);
host.WaitForShutdown();
