// Browser.cs - what an application hears in a browser that asks for HttpAsm's client, and whether the advice that it gets is good there: it follows it, and asks a server.
//
// .NET has no SocketsHttpHandler in a browser, and there our messages sent people to just that one until 2027-01-02, which throws the same exception as ours. An
// application of Blazor WebAssembly is this kind of program.
//
// tests/packages/elsewhere.sh builds it with Microsoft.NET.Sdk.WebAssembly, which needs no workload, against HttpAsm.Net.Http's package. tests/packages/browser.mjs runs it in
// Node, on the .NET runtime that a browser gets, with a server's address as its argument. (No page is needed for it: what .NET asks of a browser here, fetch, Node has too.)
using HttpAsm.Net.Http;

string address = args[0];
Console.WriteLine($"supported: {HttpAsmHandler.IsSupported}");
await Hears("a request", async () =>
{
    using var client = new HttpClient(new HttpAsmHandler());
    await client.GetStringAsync(address);
});
await Hears("a cookie", () =>
{
    new HttpAsmCookies().SetCookie("https://example.com/", "a=b");
    return Task.CompletedTask;
});

using var advised = new HttpClient();
Console.WriteLine($"as advised: {await advised.GetStringAsync(address)}");

// Runs one way in, and prints its name with the type of what it threw, or "nothing", and whether the message names what works here.
static async Task Hears(string name, Func<Task> ask)
{
    string heard = "nothing";
    try
    {
        await ask();
    }
    catch (Exception e)
    {
        bool works = e.Message.Contains("use new HttpClient() here", StringComparison.Ordinal) && !e.Message.Contains("SocketsHttpHandler", StringComparison.Ordinal);
        heard = $"{e.GetType().Name}, {(works ? "and what works" : $"and not what works: {e.Message}")}";
    }

    Console.WriteLine($"{name}: {heard}");
}
