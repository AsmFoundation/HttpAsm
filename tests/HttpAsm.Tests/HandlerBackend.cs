using System.Runtime.CompilerServices;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The run of the tests that is to prove io_uring (HTTPASM_TEST_IO=uring) proves it for the <c>HttpClient</c> handler as well: every handler a test makes, and says nothing of the interface to, has its workers on io_uring then.
/// </summary>
/// <remarks>Until 2026-12-25 that run asked the servers alone for it (<see cref="TestServer.UringRun"/>), and each test of the handler ran on epoll twice.</remarks>
internal static class HandlerBackend
{
    /// <summary>Chooses it, before anything of the tests runs.</summary>
    [ModuleInitializer]
    internal static void Choose()
    {
        if (TestServer.UringRun)
        {
            HttpAsmClientOptions.DefaultIoBackend = HttpAsmIoBackend.IoUring;
        }
    }
}
