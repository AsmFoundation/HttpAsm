using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text;
using Microsoft.AspNetCore.Http.Features;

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

    /// <summary>A piece of /pieces/N: what .NET copies a stream by, rounded to a power of two.</summary>
    private const int Piece = 16384;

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
                // The first two again behind a wait, as behind a question to a database: the app goes on on the thread pool.
                app.MapGet("/later", static async () =>
                {
                    await Task.Yield();
                    return "Hello, World!";
                });
                app.MapGet("/json/later", static async () =>
                {
                    await Task.Yield();
                    return new JsonMessage("Hello, World!");
                });
                // JSON for an app that wants each flush to leave at once: what an answer costs in two parts that the server could have sent in one.
                app.MapGet("/json/now", static (HttpContext context) =>
                {
                    context.Features.Get<IHttpResponseBodyFeature>()!.DisableBuffering();
                    return new JsonMessage("Hello, World!");
                });
                // N server-sent events, each behind a wait and flushed by itself; and N pieces of a download whose length nobody tells.
                app.MapGet("/events/{count:int:min(0)}", static (int count) => TypedResults.ServerSentEvents(Events(count)));
                app.MapGet("/pieces/{count:int:min(0)}", static async (int count, HttpResponse response) =>
                {
                    for (int i = 0; i < count; i++)
                        await response.Body.WriteAsync(s_octets.AsMemory(0, Piece));
                });
                // Events for as long as somebody listens, one each so many seconds; and as little memory as .NET can make do with, for streams.py, which asks what such streams hold.
                app.MapGet("/ticks/{seconds:int:min(1)}", static (int seconds, HttpContext context) => TypedResults.ServerSentEvents(Ticks(seconds, context.RequestAborted)));
                app.MapGet("/collect", static () =>
                {
                    GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
                    GC.WaitForPendingFinalizers();
                    return "collected";
                });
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

    /// <summary>What /events/N tells.</summary>
    /// <param name="count">How many events.</param>
    /// <returns>Each behind a wait that is over at once, so that the next one is made on the thread pool.</returns>
    private static async IAsyncEnumerable<string> Events(int count)
    {
        for (int i = 0; i < count; i++)
        {
            await Task.Yield();
            yield return "Hello, World!";
        }
    }

    /// <summary>What /ticks/SECONDS tells.</summary>
    /// <param name="seconds">How long there is between two events.</param>
    /// <param name="over">Ends it.</param>
    /// <returns>An event at once, and one more each time that so many seconds are over.</returns>
    private static async IAsyncEnumerable<string> Ticks(int seconds, [EnumeratorCancellation] CancellationToken over)
    {
        while (true)
        {
            yield return "Hello, World!";
            await Task.Delay(seconds * 1000, over);
        }
    }

    /// <summary>The JSON answer's shape: serialized as {"message":"Hello, World!"} (minimal APIs write
    /// JSON with the web defaults, which camel-case property names).</summary>
    /// <param name="Message">The text it carries.</param>
    public sealed record JsonMessage(string Message);
}
