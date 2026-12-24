using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) HTTP's Basic and Digest against .NET's own handler, SocketsHttpHandler, and against curl: each is given the same
/// challenges, the same user and the same password over a real connection, and what it sends must be what this library writes - for
/// Basic octet for octet, for Digest the same response to the same cnonce, count, qop and target (both put their parameters in another
/// order). So three implementations that share no line compute one answer. Where one departs from RFC 7616, its answer is not asked
/// for: .NET knows no SHA-512-256, and hashes a realm or a nonce with its quoting slashes still in it, which curl does not; curl
/// takes no digest of a content for auth-int, and sends a name past US-ASCII as raw octets. For a tunnel .NET names and hashes "/", the
/// path of its proxy's URI, where the request-target is the origin's host and port (3.4.6), as curl has it.
/// </summary>
public sealed class DigestPeerTests
{
    /// <summary>
    /// An origin that asks for credentials: it answers a request without an Authorization field with 401 and the challenge, and one with it
    /// with 200, on one connection after another until it is disposed, and keeps what every request said. Or a proxy that asks: 407 to a
    /// CONNECT without a Proxy-Authorization, and 502 to one with it, for the tunnel leads nowhere.
    /// </summary>
    private sealed class ChallengingOrigin : IDisposable
    {
        /// <summary>The listener, on a port of the kernel's choice.</summary>
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);

        /// <summary>The challenge.</summary>
        private readonly string challenge;

        /// <summary>Whether it is a proxy.</summary>
        private readonly bool proxy;

        /// <summary>The thread that serves.</summary>
        private readonly Thread thread;

        /// <summary>Its port.</summary>
        public int Port { get; }

        /// <summary>The Authorization values that came, or a proxy's Proxy-Authorization ones, in order. Read it after the answers did.</summary>
        public List<string> Credentials { get; } = [];

        /// <summary>The request-lines of the requests that brought them.</summary>
        public List<string> Lines { get; } = [];

        /// <summary>Starts it.</summary>
        /// <param name="challenge">The WWW-Authenticate or Proxy-Authenticate value, US-ASCII.</param>
        /// <param name="proxy">Whether it is a proxy.</param>
        /// <exception cref="SocketException">No port is free.</exception>
        public ChallengingOrigin(string challenge, bool proxy = false)
        {
            this.challenge = challenge;
            this.proxy = proxy;
            listener.Start();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            thread = new Thread(Serve) { IsBackground = true };
            thread.Start();
        }

        /// <summary>One connection after another: each request read to its content's end, and answered.</summary>
        private void Serve()
        {
            string credentials = proxy ? "Proxy-Authorization: " : "Authorization: ";
            string refused = proxy ? "407 Proxy Authentication Required\r\nProxy-Authenticate: " : "401 Unauthorized\r\nWWW-Authenticate: ", answered = proxy ? "502 Bad Gateway" : "200 OK";
            try
            {
                while (true)
                {
                    using TcpClient client = listener.AcceptTcpClient();
                    using NetworkStream stream = client.GetStream();
                    var reader = new StreamReader(stream, Encoding.Latin1);
                    while (reader.ReadLine() is { Length: > 0 } request)
                    {
                        string? authorization = null;
                        int length = 0;
                        while (reader.ReadLine() is { Length: > 0 } line)
                        {
                            if (line.StartsWith(credentials, StringComparison.OrdinalIgnoreCase))
                            {
                                authorization = line[credentials.Length..];
                            }
                            else if (line.StartsWith("Content-Length: ", StringComparison.OrdinalIgnoreCase))
                            {
                                length = int.Parse(line["Content-Length: ".Length..], CultureInfo.InvariantCulture);
                            }
                        }

                        for (; length > 0; length--)
                        {
                            reader.Read();
                        }

                        if (authorization is not null)
                        {
                            Credentials.Add(authorization);
                            Lines.Add(request);
                        }

                        stream.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 {(authorization is null ? refused + challenge : answered)}\r\nContent-Length: 0\r\n\r\n"));
                    }
                }
            }
            catch (Exception e) when (e is SocketException or IOException or ObjectDisposedException or InvalidOperationException)
            {
                // The listener is closed, or a client went: the test's end.
            }
        }

        /// <summary>Stops it.</summary>
        public void Dispose()
        {
            listener.Stop();
            thread.Join();
        }
    }

    /// <summary>What .NET's handler sends for a request to an origin with a challenge.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <param name="user">The user name.</param>
    /// <param name="password">The password.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The path and query.</param>
    /// <param name="content">The content, US-ASCII; null for none.</param>
    /// <returns>Its Authorization value.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">It was not let in, or tried more than once.</exception>
    private static async Task<string> WhatDotNetSends(string challenge, string user, string password, string method, string target, string? content)
    {
        using var origin = new ChallengingOrigin(challenge);
        using var client = new HttpClient(new SocketsHttpHandler { Credentials = new NetworkCredential(user, password), UseProxy = false }) { Timeout = TimeSpan.FromSeconds(30) };
        using var request = new HttpRequestMessage(new HttpMethod(method), $"http://127.0.0.1:{origin.Port}{target}");
        if (content is not null)
        {
            request.Content = new StringContent(content, Encoding.ASCII);
        }

        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return Assert.Single(origin.Credentials);
    }

    /// <summary>Basic: the same field, octet for octet, for names and passwords in US-ASCII and past it.</summary>
    /// <param name="user">The user name.</param>
    /// <param name="password">The password.</param>
    /// <returns>A task done when both were compared.</returns>
    [Theory]
    [InlineData("Aladdin", "open sesame")]
    [InlineData("test", "123\u00a3")]
    [InlineData("\u65e5\u672c", "p:w:\u00e4 \"x\" \\")]
    [InlineData("u", "")]
    public async Task SendsTheBasicThatDotNetSends(string user, string password)
    {
        Platform.RequireLinuxX64();
        string theirs = await WhatDotNetSends("Basic realm=\"x\"", user, password, "GET", "/", null);
        byte[] u = Encoding.UTF8.GetBytes(user), p = Encoding.UTF8.GetBytes(password), text = new byte[256];
        long length;
        unsafe
        {
            fixed (byte* a = u, b = p, o = text)
            {
                length = Native.BasicWrite(o, (nuint)text.Length, a, (nuint)u.Length, b, (nuint)p.Length);
            }
        }

        Assert.Equal(theirs, Encoding.ASCII.GetString(text, 0, (int)length));
    }

    /// <summary>
    /// Digest: .NET's cnonce is sixteen letters and digits, which are the Base64 of twelve octets, so a session made of those octets has the
    /// same one; then the response, the count, the qop, the name, the target and the algorithm are the same.
    /// </summary>
    /// <param name="algorithm">The algorithm; null: none is named.</param>
    /// <param name="qop">The qop; null: none is offered.</param>
    /// <param name="user">The user name.</param>
    /// <param name="more">More of the challenge.</param>
    /// <param name="content">The content; null: a GET.</param>
    /// <returns>A task done when both were compared.</returns>
    [Theory]
    [InlineData(null, null, "Mufasa", "", null)]
    [InlineData(null, "auth", "Mufasa", ", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"", null)]
    [InlineData("MD5", "auth", "Mufasa", "", null)]
    [InlineData("MD5", "auth,auth-int", "Mufasa", "", "a content")]
    [InlineData("MD5", "auth-int", "Mufasa", "", "a content")]
    [InlineData("MD5-sess", "auth", "Mufasa", "", null)]
    [InlineData("SHA-256", "auth", "Mufasa", ", userhash=true", null)]
    [InlineData("SHA-256", "auth-int", "J\u00e4s\u00f8n Doe", ", charset=UTF-8, userhash=true", "a content")]
    [InlineData("SHA-256", null, "Mufasa", "", null)]
    [InlineData("SHA-256-sess", "auth", "Mufasa", ", opaque=\"\"", "a content")]
    [InlineData("SHA-256", "auth", "J\u00e4s\u00f8n Doe", "", null)]
    public async Task AnswersAsDotNetAnswers(string? algorithm, string? qop, string user, string more, string? content)
    {
        Platform.RequireLinuxX64();
        const string password = "Circle Of Life", nonce = "dcd98b7102dd2f0e8b11d0f600bfb0c093", target = "/dir/index.html?a=b&c=d%20e";
        string challenge = $"Digest realm=\"testrealm@host.com\", nonce=\"{nonce}\"{(algorithm is null ? "" : $", algorithm={algorithm}")}{(qop is null ? "" : $", qop=\"{qop}\"")}{more}";
        string method = content is null ? "GET" : "POST";
        string theirs = await WhatDotNetSends(challenge, user, password, method, target, content);
        string? cnonce = Regex.Match(theirs, "cnonce=\"([0-9A-Za-z]{16})\"") is { Success: true } m ? m.Groups[1].Value : null;
        Assert.Equal(qop is not null, cnonce is not null);
        string ours;
        using (DigestSession session = DigestSession.Make(challenge, user, password, cnonce ?? "AAAAAAAAAAAAAAAA"))
        {
            ours = session.Write(method, target, qop == "auth-int" ? Encoding.ASCII.GetBytes(content!) : null).Text;
        }

        Assert.Equal(Parameters(theirs), Parameters(ours));
    }

    /// <summary>Runs curl to its end, whatever that is.</summary>
    /// <param name="arguments">What it is asked for.</param>
    /// <remarks>Skips the test where there is no curl.</remarks>
    private static void Curl(params string[] arguments)
    {
        try
        {
            using var curl = Process.Start(new ProcessStartInfo("curl", ["--silent", "--max-time", "30", "--output", "/dev/null", .. arguments]))!;
            curl.WaitForExit();
        }
        catch (Win32Exception)
        {
            Assert.Skip("curl is not installed");
        }
    }

    /// <summary>
    /// Whether this curl computes SHA-512/256, which its library does from 8.7.0 on. An older one knows the algorithm's name and computes SHA-256
    /// under it (lib/vauth/digest.c of 8.5.0, which Ubuntu 24.04 has): its answer judges nothing.
    /// </summary>
    /// <returns>True from libcurl 8.7.0 on.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">curl names no version of its library.</exception>
    /// <remarks>Skips the test where there is no curl. Asked of the library, whose code it is: the program's own version may be another.</remarks>
    private static bool CurlHasSha512256()
    {
        string said = "";
        try
        {
            using var curl = Process.Start(new ProcessStartInfo("curl", ["--version"]) { RedirectStandardOutput = true })!;
            said = curl.StandardOutput.ReadToEnd();
            curl.WaitForExit();
        }
        catch (Win32Exception)
        {
            Assert.Skip("curl is not installed");
        }

        Match version = Regex.Match(said, @"libcurl/(\d+)\.(\d+)");
        Assert.True(version.Success, $"curl --version names no libcurl: {said}");
        return (int.Parse(version.Groups[1].Value, CultureInfo.InvariantCulture), int.Parse(version.Groups[2].Value, CultureInfo.InvariantCulture)).CompareTo((8, 7)) >= 0;
    }

    /// <summary>What curl --digest sends for a request to an origin with a challenge.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <param name="user">The user name, without a colon.</param>
    /// <param name="password">The password.</param>
    /// <param name="target">The path and query.</param>
    /// <returns>Its Authorization value; null when it sent none.</returns>
    /// <remarks>Skips the test where there is no curl.</remarks>
    private static string? WhatCurlSends(string challenge, string user, string password, string target)
    {
        using var origin = new ChallengingOrigin(challenge);
        Curl("--noproxy", "*", "--digest", "--user", $"{user}:{password}", $"http://127.0.0.1:{origin.Port}{target}");
        return origin.Credentials.SingleOrDefault();
    }

    /// <summary>
    /// A proxy's challenge to a CONNECT, answered by curl and by .NET's handler for an https origin: a session of the same cnonce writes what
    /// each of them sends. curl's uri is the request-target, as 3.4.6 has it and as this library's caller gives it, so the pair is CONNECT and the
    /// origin's host and port. .NET's is "/": given the same, ours writes the same, which shows that the target is all they differ in.
    /// </summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="origin">The origin's host and port.</param>
    /// <returns>A task done when both were compared.</returns>
    [Theory]
    [InlineData("MD5", "www.example.org:443")]
    [InlineData("SHA-256", "www.example.org:8443")]
    [InlineData("SHA-256-sess", "[2001:db8::1]:443")]
    [Requirement("RFC7616-3.4.6-p1#2")]
    public async Task AnswersAProxyAsBothAnswer(string algorithm, string origin)
    {
        Platform.RequireLinuxX64();
        const string user = "Mufasa", password = "Circle Of Life";
        string challenge = $"Digest realm=\"a proxy\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm={algorithm}, qop=\"auth\"";
        using (var proxy = new ChallengingOrigin(challenge, proxy: true))
        {
            using var client = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy($"http://127.0.0.1:{proxy.Port}") { Credentials = new NetworkCredential(user, password) } }) { Timeout = TimeSpan.FromSeconds(30) };
            HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri($"https://{origin}/"), TestContext.Current.CancellationToken));
            Assert.Equal((HttpRequestError.ProxyTunnelError, HttpStatusCode.BadGateway), (refused.HttpRequestError, refused.StatusCode));
            Assert.Equal($"CONNECT {origin} HTTP/1.1", Assert.Single(proxy.Lines));
            Same(Assert.Single(proxy.Credentials), "/");
        }

        using (var proxy = new ChallengingOrigin(challenge, proxy: true))
        {
            Curl("--noproxy", "", "--proxy", $"http://127.0.0.1:{proxy.Port}", "--proxy-digest", "--proxy-user", $"{user}:{password}", $"https://{origin}/");
            Assert.Equal($"CONNECT {origin} HTTP/1.1", Assert.Single(proxy.Lines));
            Same(Assert.Single(proxy.Credentials), origin);
        }

        void Same(string theirs, string target)
        {
            Assert.Contains($"uri=\"{target}\"", theirs, StringComparison.Ordinal);
            using DigestSession session = DigestSession.Make(challenge, user, password, Regex.Match(theirs, "cnonce=\"([0-9A-Za-z+/=]+)\"").Groups[1].Value);
            Assert.Equal(Parameters(theirs), Parameters(session.Write("CONNECT", target).Text));
        }
    }

    /// <summary>
    /// Digest as curl has it: its cnonce is the Base64 of the octets it drew, twelve or thirty-two of them by its version, so a session made of
    /// those octets has the same one; then every parameter is the same, the response above all. SHA-512-256's cases need a curl that computes it.
    /// </summary>
    /// <param name="algorithm">The algorithm; null: none is named.</param>
    /// <param name="qop">The qop; null: none is offered.</param>
    /// <param name="user">The user name.</param>
    /// <param name="realm">The realm, as it stands between its quotes.</param>
    /// <param name="more">More of the challenge.</param>
    [Theory]
    [InlineData(null, null, "Mufasa", "testrealm@host.com", "")]
    [InlineData(null, "auth", "Mufasa", "testrealm@host.com", ", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")]
    [InlineData("MD5", "auth,auth-int", "Mufasa", "a \\\"quoted\\\" \\\\ realm", "")]
    [InlineData("MD5", null, "The \"Lion\" \\ King", "testrealm@host.com", ", opaque=\"x\"")]
    [InlineData("MD5-sess", "auth", "Mufasa", "testrealm@host.com", "")]
    [InlineData("SHA-256", "auth", "Mufasa", "a \\\"quoted\\\" realm", ", userhash=true")]
    [InlineData("SHA-256-sess", "auth", "The \"Lion\" \\ King", "testrealm@host.com", ", opaque=\"x\"")]
    [InlineData("SHA-512-256", "auth", "Mufasa", "testrealm@host.com", "")]
    [InlineData("SHA-512-256-sess", "auth", "Mufasa", "testrealm@host.com", ", userhash=true")]
    public void AnswersAsCurlAnswers(string? algorithm, string? qop, string user, string realm, string more)
    {
        Platform.RequireLinuxX64();
        const string password = "Circle Of: Life", nonce = "dcd98b7102dd2f0e8b11d0f600bfb0c093", target = "/dir/index.html?a=b&c=d%20e";
        string challenge = $"Digest realm=\"{realm}\", nonce=\"{nonce}\"{(algorithm is null ? "" : $", algorithm={algorithm}")}{(qop is null ? "" : $", qop=\"{qop}\"")}{more}";
        if (algorithm?.StartsWith("SHA-512", StringComparison.Ordinal) == true && !CurlHasSha512256())
        {
            Assert.Skip("this curl computes no SHA-512/256: it came with 8.7.0");
        }

        string? theirs = WhatCurlSends(challenge, user, password, target);
        Assert.NotNull(theirs);
        string? cnonce = Regex.Match(theirs, "cnonce=\"([0-9A-Za-z+/=]+)\"") is { Success: true } m ? m.Groups[1].Value : null;
        Assert.Equal(qop is not null, cnonce is not null);
        string ours;
        using (DigestSession session = DigestSession.Make(challenge, user, password, cnonce ?? "AAAAAAAAAAAAAAAA"))
        {
            ours = session.Write("GET", target).Text;
        }

        Assert.Equal(Parameters(theirs), Parameters(ours));
    }

    /// <summary>A field's parameters by name, for a comparison that asks for no order: each once.</summary>
    /// <param name="credentials">The Authorization value.</param>
    /// <returns>Lines of name=value, sorted; the charset's name in a username* without its case (RFC 8187 3.2.1).</returns>
    /// <exception cref="Xunit.Sdk.XunitException">It is no Digest credentials.</exception>
    private static string[] Parameters(string credentials)
    {
        ChallengeTests.Item item = Assert.Single(ChallengeTests.Reference(credentials));
        Assert.Equal("Digest", item.Scheme);
        return [.. item.Params!.Select(p => $"{p.Name}={(p.Name == "username*" ? p.Value.Replace("utf-8''", "UTF-8''", StringComparison.Ordinal) : p.Value)}").Order(StringComparer.Ordinal)];
    }
}
