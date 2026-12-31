using System.Runtime.CompilerServices;

namespace HttpAsm.Tests;

/// <summary>
/// Kestrel's own switch against watching the certificates' files that a configuration names, on for all of these tests. As it begins to watch one, Kestrel may stand still for good, in its start or a reload, though nobody touches
/// the file: the watcher's timer and the thread that registers the file each hold the lock that the other one waits for. That is a fault of ASP.NET Core's, up to 10.0.16 at least (its issue 70027). An app starts once, and hardly
/// ever meets it. These tests start such apps by the hundred, on Kestrel and on this server, which has Kestrel read the configuration: two of CI's runs stood still there on 2026-12-31.
/// </summary>
/// <remarks>Footgun: what an app does as such a file changes no test of this process can see. The configuration itself is reloaded as ever.</remarks>
internal static class UnwatchedCertificates
{
    /// <summary>Sets the switch, which Kestrel reads once, with the first of its options.</summary>
    [ModuleInitializer]
    internal static void Begin() => AppContext.SetSwitch("Microsoft.AspNetCore.Server.Kestrel.DisableCertificateFileWatching", true);
}
