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
