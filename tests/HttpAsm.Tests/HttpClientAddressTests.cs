using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (2026-12-18, the owner's "one address type everywhere": IPv6 literals refused before, naming IPv4) HttpAsmHandler
/// over IPv6. An IPv6 literal's origin is reached through both engines - the workers engine's upstream member and the
/// blocking engine's client both dial AF_INET6 - with the literal as Host (brackets and port), and one connection kept
/// for both requests. (Names: HostResolverTests, the first IPv4 address kept first and an IPv6-only name's first IPv6
/// one taken.)
/// </summary>
public sealed class HttpClientAddressTests
{
    /// <summary>Two GETs of http://[::1]:port/ against an origin listening on ::1 alone: answered, on one connection,
    /// each with Host: [::1]:port.</summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ReachesAnIpv6Literal(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        var heads = new ConcurrentQueue<string>();
        using var origin = new RawUpstream((socket, _) =>
        {
            // (named out variables: inside a lambda whose parameter is called _, "out _" would bind that int)
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> _rest))
            {
                heads.Enqueue(head);
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv6"u8.ToArray());
            }
        }, IPAddress.IPv6Loopback);
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));

        for (int i = 0; i < 2; i++)
        {
            Assert.Equal("v6", await client.GetStringAsync($"http://[::1]:{origin.Port}/{i}", TestContext.Current.CancellationToken));
        }

        Assert.Equal(1, origin.Connections);
        Assert.Equal(2, heads.Count);
        // (a head's lines, its last without the CRLF that TryReadHead strips with the empty line)
        Assert.All(heads, head => Assert.Contains($"Host: [::1]:{origin.Port}", head.Split("\r\n"), StringComparer.OrdinalIgnoreCase));
    }
}
