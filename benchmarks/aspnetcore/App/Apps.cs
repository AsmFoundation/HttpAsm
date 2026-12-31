using System.Collections.Concurrent;
using System.Text;

namespace HttpAsm.Benchmarks.AspNetCore;

/// <summary>
/// The two apps every server of the measurements serves (Program.cs describes them): the same code
/// whichever server runs it, so a difference in CPU per request is the server's, not the app's.
/// </summary>
internal static class Apps
{
    /// <summary>The plaintext answer's body, encoded once: what samples/Hello answers too.</summary>
    private static readonly byte[] s_hello = Encoding.ASCII.GetBytes("Hello, World!");

    /// <summary>The octets that /bytes/N answers with the first N of.</summary>
    private static readonly byte[] s_octets = [.. Enumerable.Repeat((byte)'x', MostOctets)];

    /// <summary>The largest answer of /bytes/N, and the longest list of /json/N.</summary>
    private const int MostOctets = 4 << 20, MostMessages = 1 << 17;

    /// <summary>The lists that /json/N answered with so far, by their lengths: the measurement is of what an answer costs, not of what makes its objects.</summary>
    private static readonly ConcurrentDictionary<int, JsonMessage[]> s_lists = new();

    /// <summary>
    /// Adds the chosen app's endpoints or middleware to <paramref name="app"/>.
    /// </summary>
    /// <param name="app">The built application, before it starts.</param>
    /// <param name="kind">"minimal" (minimal APIs with routing) or "raw" (one terminal middleware).</param>
    /// <exception cref="ArgumentException"><paramref name="kind"/> is neither app.</exception>
    public static void Map(WebApplication app, string kind)
    {
        switch (kind)
        {
            case "minimal":
                // The canonical minimal API: a string result is written as text/plain by the framework.
                app.MapGet("/", () => "Hello, World!");
                app.MapGet("/json", () => new JsonMessage("Hello, World!"));
                // An answer of N octets in one write, with its length, as a page from a cache is; and a list of N of those messages, 28 octets each, which the serializer writes piece by piece.
                app.MapGet($"/bytes/{{count:int:range(0,{MostOctets})}}", static (int count, HttpResponse response) =>
                {
                    response.ContentLength = count;
                    return response.Body.WriteAsync(s_octets, 0, count);
                });
                app.MapGet($"/json/{{count:int:range(0,{MostMessages})}}", static (int count) =>
                    s_lists.GetOrAdd(count, static n => [.. Enumerable.Repeat(new JsonMessage("Hello, World!"), n)]));
                break;
            case "raw":
                // No routing, no result types: the headers set by hand and the body written once,
                // so the app's own share is as small as ASP.NET Core allows.
                app.Run(static context =>
                {
                    HttpResponse response = context.Response;
                    response.StatusCode = 200;
                    response.ContentType = "text/plain";
                    response.ContentLength = s_hello.Length;
                    return response.Body.WriteAsync(s_hello, 0, s_hello.Length);
                });
                break;
            default:
                throw new ArgumentException($"no app named \"{kind}\"", nameof(kind));
        }
    }

    /// <summary>The JSON answer's shape: serialized as {"message":"Hello, World!"} (minimal APIs write
    /// JSON with the web defaults, which camel-case property names).</summary>
    /// <param name="Message">The text it carries.</param>
    public sealed record JsonMessage(string Message);
}
