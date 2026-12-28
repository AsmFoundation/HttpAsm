// Versions.cs ADDRESS - one request over each version of HTTP through the package's handler, and what both sides say of it: the status and the version
// of the answer as the handler has them, then the answer's text, in which the server (docs/examples/http3.md's) names the version that it saw.
//
// tests/packages/run.sh builds it against HttpAsm.Net.Http's package, and runs it as each kind of application that .NET publishes: one that takes the
// machine's .NET, one that brings its own in a single file, a trimmed one, one compiled ahead of time, and the first of them on Alpine.
//
// The certificate is judged as in any program: by the machine's roots, or by the file that SSL_CERT_FILE names.
// Exit status: 0; an exception ends it otherwise, and its text says which version failed.
using System.Net;
using HttpAsm.Net.Http;

using var client = new HttpClient(new HttpAsmHandler());
foreach (Version version in new[] { HttpVersion.Version11, HttpVersion.Version20, HttpVersion.Version30 })
{
    using var request = new HttpRequestMessage(HttpMethod.Get, args[0]) { Version = version, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
    using HttpResponseMessage response = await client.SendAsync(request);
    Console.WriteLine($"{(int)response.StatusCode} {response.Version} {(await response.Content.ReadAsStringAsync()).Trim()}");
}
