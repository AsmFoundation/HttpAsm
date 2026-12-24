using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The handler's credentials against other people's servers, in a Kerberos realm made for it: Apache's Negotiate (mod_auth_gssapi: Kerberos, and gss-ntlmssp's NTLM), Digest and Basic, lighttpd's Digest, nginx's Basic. .NET's handler does each case beside ours.
/// tests/interop/credentials/run.sh sets all of it up and runs this class; everywhere else it skips.
/// </summary>
/// <remarks>
/// Kerberos and NTLM are GSS-API's here, the machine's own libraries, unless HTTPASM_MANAGED_NTLM is set: then NTLM and SPNEGO's frame around it are .NET's, gss-ntlmssp is left out
/// (<see cref="HttpClientNegotiateTests.UseManagedNtlm"/>), and what takes Kerberos skips, for .NET 10 offers none inside Negotiate then. Both runs must pass.
/// <para>
/// Few conversations here may begin with a password: gss-ntlmssp 1.2.0 leaks three pthread keys with each, for Kerberos too (a password is tried on every mechanism there is), and a process has 1,024.
/// After 336 of them no NTLM works in it any more, whoever asks.
/// </para>
/// </remarks>
public sealed partial class HttpClientCredentialsInteropTests
{
    /// <summary>The servers' ports, as the script has them.</summary>
    private const int Apache = 18881, ApacheTls = 18882, Lighttpd = 18883, Nginx = 18884;

    /// <summary>The user everywhere, and in the realm.</summary>
    private const string User = "rightusername", Principal = "rightusername@HTTPASM.TEST";

    /// <summary>Asks for .NET's NTLM where the environment says so, before the runtime looks.</summary>
    static HttpClientCredentialsInteropTests()
    {
        if (Managed)
        {
            HttpClientNegotiateTests.UseManagedNtlm();
        }
    }

    /// <summary>Whether NTLM and SPNEGO are .NET's in this run, and not GSS-API's.</summary>
    private static bool Managed => Environment.GetEnvironmentVariable("HTTPASM_MANAGED_NTLM") is { Length: > 0 };

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>The user's name and password, for every scheme; no domain: in Kerberos the realm is the machine's own.</summary>
    /// <returns>The credentials.</returns>
    private static NetworkCredential Right() => new(User, "rightpassword");

    /// <summary>The script's folder; the test skips where there is none.</summary>
    /// <returns>It.</returns>
    private static string Folder()
    {
        Platform.RequireLinuxX64();
        string? folder = Environment.GetEnvironmentVariable("HTTPASM_CREDENTIALS");
        if (folder is null)
        {
            Assert.Skip("no servers: tests/interop/credentials/run.sh runs this class");
        }

        return folder;
    }

    /// <summary><see cref="Folder"/>, for what takes Kerberos.</summary>
    /// <returns>The folder.</returns>
    private static string Realm()
    {
        if (Managed)
        {
            Assert.Skip("with its own NTLM and without gss-ntlmssp .NET tries no Kerberos inside Negotiate: the run without HTTPASM_MANAGED_NTLM asks this");
        }

        return Folder();
    }

    /// <summary>A program's credentials for one scheme alone.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="credential">What it is answered with.</param>
    private sealed class Only(string scheme, NetworkCredential credential) : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType) => authType == scheme ? credential : null;
    }

    /// <summary>What a page of the servers' answers for this user and content.</summary>
    /// <param name="user">Who the server took the client for.</param>
    /// <param name="protocol">The protocol it was asked by.</param>
    /// <param name="content">The content that came.</param>
    /// <returns>Its text.</returns>
    private static string Page(string user, string protocol, byte[] content) => $"{user} {protocol} {Convert.ToHexStringLower(SHA256.HashData(content))}";

    /// <summary>One request, and what became of it.</summary>
    /// <param name="client">The client.</param>
    /// <param name="uri">Where to.</param>
    /// <param name="content">Its content, or null for a GET.</param>
    /// <param name="change">Changes the request (null: as it is).</param>
    /// <returns>The answer's status and content; or the exception as <see cref="SideBySide.Describe(Exception)"/> has it.</returns>
    private static async Task<string> AskAsync(HttpClient client, string uri, byte[]? content = null, Action<HttpRequestMessage>? change = null)
    {
        using var request = new HttpRequestMessage(content is null ? HttpMethod.Get : HttpMethod.Post, uri) { Content = content is null ? null : new ByteArrayContent(content) };
        change?.Invoke(request);
        try
        {
            using HttpResponseMessage response = await client.SendAsync(request, Ends);
            string text = await response.Content.ReadAsStringAsync(Ends);
            return response.StatusCode == HttpStatusCode.OK ? $"200 {text}" : ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (HttpRequestException e)
        {
            return SideBySide.Describe(e);
        }
    }

    /// <summary>
    /// Kerberos, asked for by a password and by the ticket that the user has already (the system's credentials): GETs and POSTs, where the server keeps a connection for its user and where it wants a token with each request; in the clear and over TLS.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task LetsKerberosUsersIn(SideBySideHandler which)
    {
        string folder = Realm();
        using X509Certificate2 root = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(folder, "ca.pem"));
        byte[] content = RandomNumberGenerator.GetBytes(200_000);
        foreach (ICredentials credentials in new ICredentials[] { Right(), CredentialCache.DefaultCredentials })
        {
            foreach ((string scheme, int port) in new[] { ("http", Apache), ("https", ApacheTls) })
            {
                foreach (string path in new[] { "krb", "krb-bound" })
                {
                    using HttpClient client = SideBySide.Client(which, h => h.Credentials = credentials, root: root);
                    string uri = $"{scheme}://localhost:{port}/{path}";
                    for (int i = 0; i < 3; i++)
                    {
                        Assert.Equal((which, uri, "200 " + Page(Principal, "HTTP/1.1", [])), (which, uri, await AskAsync(client, uri)));
                        Assert.Equal((which, uri, "200 " + Page(Principal, "HTTP/1.1", content)), (which, uri, await AskAsync(client, uri, content)));
                        Assert.Equal((which, uri, "200 " + Page(Principal, "HTTP/1.1", content)), (which, uri, await AskAsync(client, uri, content, r => r.Headers.ExpectContinue = true)));
                    }
                }
            }
        }
    }

    /// <summary>Credentials the realm does not know: no ticket, no token, and the server's 401 is the program's.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task GivesTheRefusalToTheProgramWithoutATicket(SideBySideHandler which)
    {
        Realm();
        foreach (NetworkCredential wrong in new NetworkCredential[] { new(User, "wrong"), new("nobody", "wrong"), new(User, "rightpassword", "NO.SUCH.REALM") })
        {
            using HttpClient client = SideBySide.Client(which, h => h.Credentials = wrong);
            Assert.Equal("401", await AskAsync(client, $"http://localhost:{Apache}/krb"));
        }
    }

    /// <summary>Many requests at once, over connections that belong to their user and over ones that do not.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task LetsManyInAtOnce(SideBySideHandler which)
    {
        Realm();
        // (the user's ticket and no password: see the class)
        using HttpClient client = SideBySide.Client(which, h => (h.Credentials, h.MaxConnectionsPerServer) = (CredentialCache.DefaultCredentials, 6));
        foreach (string path in new[] { "krb", "krb-bound" })
        {
            string[] all = await Task.WhenAll(Enumerable.Range(0, 100).Select(async i =>
            {
                await Task.Yield();
                byte[] content = [.. Encoding.ASCII.GetBytes($"content {i}")];
                return await AskAsync(client, $"http://localhost:{Apache}/{path}", content) == "200 " + Page(Principal, "HTTP/1.1", content) ? "right" : "wrong";
            }));
            Assert.Equal((which, path, 100), (which, path, all.Count(a => a == "right")));
        }
    }

    /// <summary>A token in a 200's field.</summary>
    /// <returns>The pattern: group token.</returns>
    [GeneratedRegex("(?<=WWW-Authenticate: Negotiate )(?<token>[A-Za-z0-9+/]+)(?==*\r\n)", RegexOptions.CultureInvariant)]
    private static partial Regex LastWord();

    /// <summary>Somebody between a client and a server who changes one thing: the token in each 200, the server's own proof. Everything else goes by as it is.</summary>
    private sealed class Meddler : IDisposable
    {
        /// <summary>The listener.</summary>
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);

        /// <summary>Every socket, closed at the end.</summary>
        private readonly ConcurrentBag<Socket> sockets = [];

        /// <summary>Begins to listen.</summary>
        /// <param name="port">The server's port.</param>
        public Meddler(int port)
        {
            listener.Start();
            Task.Factory.StartNew(() =>
            {
                try
                {
                    while (true)
                    {
                        Socket client = listener.AcceptSocket();
                        var server = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                        server.Connect(IPAddress.Loopback, port);
                        sockets.Add(client);
                        sockets.Add(server);
                        client.NoDelay = true;
                        Interlocked.Increment(ref connections);
                        Pass(client, server, text => text);
                        Pass(server, client, text => text.StartsWith("HTTP/1.1 200", StringComparison.Ordinal) ? LastWord().Replace(text, Broken) : text);
                    }
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException)
                {
                    // the end
                }
            }, TaskCreationOptions.LongRunning);
        }

        /// <summary>Connections so far.</summary>
        private int connections;

        /// <summary>Tokens changed so far.</summary>
        private int changed;

        /// <summary>Its port.</summary>
        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

        /// <summary>How many connections it carried.</summary>
        public int Connections => Volatile.Read(ref connections);

        /// <summary>How many proofs it broke.</summary>
        public int Changed => Volatile.Read(ref changed);

        /// <summary>The token with its last octets changed: what is encrypted there no longer opens.</summary>
        /// <param name="token">The match.</param>
        /// <returns>As many characters.</returns>
        private string Broken(Match token)
        {
            Interlocked.Increment(ref changed);
            int at = token.Value.Length - 12;
            return string.Concat(token.Value.AsSpan(0, at), token.Value[at] == 'A' ? "B" : "A", token.Value.AsSpan(at + 1));
        }

        /// <summary>Passes one direction on, on a thread of its own. (A head is in one read here: the server writes it in one piece, over loopback.)</summary>
        /// <param name="from">Where it comes from.</param>
        /// <param name="to">Where it goes.</param>
        /// <param name="change">What becomes of each piece.</param>
        private static void Pass(Socket from, Socket to, Func<string, string> change) => new Thread(() =>
        {
            byte[] piece = new byte[1 << 20];
            try
            {
                for (int n; (n = from.Receive(piece)) > 0;)
                {
                    to.Send(Encoding.Latin1.GetBytes(change(Encoding.Latin1.GetString(piece, 0, n))));
                }

                to.Shutdown(SocketShutdown.Send);
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // one side went
            }
        }) { IsBackground = true }.Start();

        /// <summary>Ends it, and every connection.</summary>
        public void Dispose()
        {
            listener.Stop();
            foreach (Socket socket in sockets)
            {
                socket.Dispose();
            }
        }
    }

    /// <summary>
    /// A server whose proof is wrong: somebody else answers in its name. The program is told so, instead of being given that answer; and nothing more goes over that connection, which we alone authenticated: the next request there would be answered with no proof asked for.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task BelievesNoServerThatProvesItselfWrongly(SideBySideHandler which)
    {
        Realm();
        using var between = new Meddler(Apache);
        using HttpClient client = SideBySide.Client(which, h => h.Credentials = Right());
        for (int i = 1; i <= 3; i++)
        {
            Assert.Equal((which, i, "HttpRequestException: UserAuthenticationError, status 401"), (which, i, await AskAsync(client, $"http://localhost:{between.Port}/krb-bound")));
            Assert.Equal((which, i, i), (which, between.Changed, between.Connections));
        }
    }

    /// <summary>
    /// NTLM of another make on both ends: gss-ntlmssp's server, and the client's from GSS-API or .NET, by its own name and inside Negotiate. One of the four gets nowhere, whoever's handler asks, and ours fails as .NET's does:
    /// inside Negotiate GSS-API's SPNEGO sends a MIC of its own and wants the server's, which this one leaves out of its last word.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task LetsNtlmUsersIn(SideBySideHandler which)
    {
        if (!File.Exists(Path.Combine(Folder(), "has-ntlm")))
        {
            Assert.Skip("gss-ntlmssp is not installed");
        }

        byte[] content = RandomNumberGenerator.GetBytes(50_000);
        async Task<string[]> ThreeOf(SideBySideHandler handler, string scheme)
        {
            using HttpClient client = SideBySide.Client(handler, h => h.Credentials = new Only(scheme, new NetworkCredential(User, "rightpassword", "rightdomain")));
            string[] got = new string[3];
            for (int i = 0; i < got.Length; i++)
            {
                got[i] = $"{scheme}: {await AskAsync(client, $"http://localhost:{Apache}/ntlm", content)}";
            }

            return got;
        }

        foreach (string scheme in new[] { "NTLM", "Negotiate" })
        {
            string[] theirs = await ThreeOf(SideBySideHandler.DotNet, scheme), ours = await ThreeOf(which, scheme);
            Assert.Equal(theirs, ours);
            if (scheme == "NTLM" || Managed)
            {
                Assert.All(ours, got => Assert.Equal($"{scheme}: 200 {Page(@"rightdomain\rightusername", "HTTP/1.1", content)}", got));
            }
        }
    }

    /// <summary>Digest with Apache and lighttpd, SHA-256 with the latter, and Basic with all three: many requests, one session, refused once.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task AnswersOtherPeoplesDigestAndBasic(SideBySideHandler which)
    {
        Folder();
        byte[] content = RandomNumberGenerator.GetBytes(50_000);
        foreach (string place in new[] { $"{Apache}/digest", $"{Lighttpd}/digest", $"{Lighttpd}/sha256", $"{Apache}/basic", $"{Lighttpd}/basic", $"{Nginx}/" })
        {
            foreach (bool kept in new[] { false, true })
            {
                using HttpClient client = SideBySide.Client(which, h => (h.Credentials, h.PreAuthenticate, h.MaxConnectionsPerServer) = (Right(), kept, 8));
                string uri = $"http://localhost:{place}";
                bool nginx = place.StartsWith($"{Nginx}", StringComparison.Ordinal);
                string expected = nginx ? $"200 {User} HTTP/1.1" : "200 " + Page(User, "HTTP/1.1", content);
                Assert.Equal((which, place, expected), (which, place, await AskAsync(client, uri, content)));
                string[] all = await Task.WhenAll(Enumerable.Range(0, 60).Select(i => AskAsync(client, $"{uri}?{i}", content)));
                Assert.Equal((which, place, 60), (which, place, all.Count(a => a == expected)));
            }
        }
    }

    /// <summary>
    /// Over HTTP/2, which carries no session scheme: a server that offers Basic beside Negotiate is answered with that; one that offers Negotiate alone is asked again over HTTP/1.1. .NET's handler gives both 401s to the program.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task FindsAnotherWayOverHttp2(SideBySideHandler which)
    {
        string folder = Realm();
        using X509Certificate2 root = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(folder, "ca.pem"));
        using HttpClient client = SideBySide.Client(which, h => h.Credentials = Right(), root: root);
        void Two(HttpRequestMessage r) => r.Version = HttpVersion.Version20;
        byte[] content = RandomNumberGenerator.GetBytes(100_000);
        bool ours = which != SideBySideHandler.DotNet;
        Assert.Equal(ours ? "200 " + Page(Principal, "HTTP/2.0", content) : "401", await AskAsync(client, $"https://localhost:{ApacheTls}/krb-or-basic", content, Two));
        Assert.Equal(ours ? "200 " + Page(Principal, "HTTP/1.1", content) : "401", await AskAsync(client, $"https://localhost:{ApacheTls}/krb", content, Two));
        Assert.Equal("200 " + Page(User, "HTTP/2.0", content), await AskAsync(client, $"https://localhost:{ApacheTls}/basic", content, Two));
    }
}
