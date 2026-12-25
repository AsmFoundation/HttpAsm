// Aliases.cs - puts the classes of tests/dotnet-suite/Shims.cs, HttpAsmHandler under .NET's names, in the place of .NET's own handlers in grpc-dotnet's functional tests. Not a line of those is changed for it: an alias comes before a
// namespace that is only used, and .NET's own tests, for which the shims were written, find them by standing in the same namespace, which these do not. Beside it the root that these servers' certificate stands under: Shims.cs
// trusts one root where a test accepts any certificate, and looks for it where .NET's tests have theirs.
global using HttpClientHandler = System.Net.Http.Functional.Tests.HttpClientHandler;
global using SocketsHttpHandler = System.Net.Http.Functional.Tests.SocketsHttpHandler;

using System.Security.Cryptography.X509Certificates;

namespace System.Net.Test.Common
{
    /// <summary>The place where Shims.cs looks for the root, as .NET's tests have it.</summary>
    internal static class Configuration
    {
        /// <summary>The certificates.</summary>
        internal static class Certificates
        {
            /// <summary>The root of the servers' certificate, out of the file that run.sh made and that HTTPASM_GRPC_ROOT names. Without that variable the first handler that accepts any certificate throws.</summary>
            internal static X509Certificate2 Root { get; } = X509CertificateLoader.LoadCertificateFromFile(Environment.GetEnvironmentVariable("HTTPASM_GRPC_ROOT")!);
        }
    }
}
