// Elsewhere.cs - what an application hears that asks for HttpAsm's client on a machine that the library does not run on: a line for each way in, with the
// exception that it got. Every one has to be a PlatformNotSupportedException, as the packages' pages say; a DllNotFoundException would mean that the check of the
// platform came behind the call that it is for.
//
// tests/packages/elsewhere.sh builds it against HttpAsm.Extensions.Http's package, which brings HttpAsm.Net.Http, and runs it on Windows and on macOS. Port 9 answers
// nobody, and nothing gets so far as to ask it.
using HttpAsm.Net.Http;
using Microsoft.Extensions.DependencyInjection;

const string Nobody = "http://127.0.0.1:9/";

Console.WriteLine($"supported: {HttpAsmHandler.IsSupported}");
await Hears("a request", async () =>
{
    using var client = new HttpClient(new HttpAsmHandler());
    await client.GetStringAsync(Nobody);
});
await Hears("a synchronous request", () =>
{
    using var client = new HttpClient(new HttpAsmHandler());
    using var request = new HttpRequestMessage(HttpMethod.Get, Nobody);
    client.Send(request).Dispose();
    return Task.CompletedTask;
});
await Hears("a request over the blocking engine", async () =>
{
    using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Blocking }));
    await client.GetStringAsync(Nobody);
});
await Hears("a cookie", () =>
{
    new HttpAsmCookies().SetCookie("https://example.com/", "a=b");
    return Task.CompletedTask;
});
await Hears("IHttpClientFactory", async () =>
{
    var services = new ServiceCollection();
    services.AddHttpClient("site").UseHttpAsm();
    await using ServiceProvider provider = services.BuildServiceProvider();
    await provider.GetRequiredService<IHttpClientFactory>().CreateClient("site").GetStringAsync(Nobody);
});

// Runs one way in, and prints its name with the type of what it threw, or "nothing".
static async Task Hears(string name, Func<Task> ask)
{
    string heard = "nothing";
    try
    {
        await ask();
    }
    catch (Exception e)
    {
        heard = e.GetType().Name;
    }

    Console.WriteLine($"{name}: {heard}");
}
