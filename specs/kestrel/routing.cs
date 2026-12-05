#:sdk Microsoft.NET.Sdk.Web
#:property PublishAot=false
// The premise of the route registry (docs/DESIGN.md, section 7, "M5's server, pulled forward"): when
// the server has already set the request's endpoint (IEndpointFeature) before the pipeline runs,
// ASP.NET Core's routing middleware skips its own matching and runs that endpoint. Checked by
// running the real pipeline in memory on a request for /a whose endpoint is preset to /b's: the
// answer must be /b's. Run: dotnet run specs/kestrel/routing.cs (output kept in routing.txt).
using System.Reflection;
using Microsoft.AspNetCore.Http.Features;

var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
var app = builder.Build();
app.UseRouting();
app.MapGet("/a", () => "endpoint a");
app.MapGet("/b", () => "endpoint b");
await app.StartAsync();

// The routing middleware's log messages name its branches; "MatchSkipped" is the skip's.
var middleware = typeof(Microsoft.AspNetCore.Routing.EndpointDataSource).Assembly.GetTypes()
    .FirstOrDefault(t => t.Name == "EndpointRoutingMiddleware");
var logNames = middleware?.GetNestedTypes(BindingFlags.NonPublic | BindingFlags.Public)
    .SelectMany(n => n.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)).Select(m => m.Name)
    .Distinct().OrderBy(n => n).ToArray() ?? [];
Console.WriteLine("EndpointRoutingMiddleware log methods: " + string.Join(", ", logNames));

// The real pipeline, in memory: a request for /a whose endpoint was preset to /b's endpoint, as a
// server that matched the route itself would hand it over.
var endpoints = app.Services.GetRequiredService<EndpointDataSource>().Endpoints;
var endpointB = endpoints.First(e => e.DisplayName!.Contains("/b"));
var factory = app.Services.GetRequiredService<IHttpContextFactory>();
var features = new FeatureCollection();
features.Set<IHttpRequestFeature>(new HttpRequestFeature { Method = "GET", Path = "/a", Protocol = "HTTP/1.1", Scheme = "http" });
var body = new MemoryStream();
features.Set<IHttpResponseFeature>(new HttpResponseFeature());
features.Set<IHttpResponseBodyFeature>(new StreamResponseBodyFeature(body));
var context = factory.Create(features);
context.SetEndpoint(endpointB);
var pipeline = ((IApplicationBuilder)app).Build();
await pipeline(context);
await context.Response.Body.FlushAsync();
Console.WriteLine($"request /a with endpoint preset to {endpointB.DisplayName}: answered \"{System.Text.Encoding.UTF8.GetString(body.ToArray())}\"");
await app.StopAsync();
Console.WriteLine($"runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
