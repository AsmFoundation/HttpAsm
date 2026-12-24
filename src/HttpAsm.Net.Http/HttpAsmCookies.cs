namespace HttpAsm.Net.Http;

/// <summary>
/// (M5's client, C5) The cookies a handler keeps, by RFC 6265, in HttpAsm's own store: what <see cref="HttpAsmClientOptions.Cookies"/> holds.
/// One may serve several handlers at once, and a program that keeps a reference reads there what the servers set.
/// </summary>
/// <remarks>The owner's pick of 2026-12-24, "Ours alone": .NET's <see cref="System.Net.CookieContainer"/> is not taken in its place - on .NET
/// 10 it kept 20 of 50 cookies one site set, where RFC 6265 6.1 asks for 50 or more, and let an answer over http replace a Secure cookie.</remarks>
public sealed class HttpAsmCookies
{
    /// <summary>An empty store. Nothing of the library is touched until a first cookie comes, so one is made on any platform.</summary>
    public HttpAsmCookies()
    {
    }
}
