// =============================================================================
// Certificates.cs - the certificates that .NET's test servers show in this suite, in the place of .NET's own file of this name (Common/tests/System/Net/Configuration.Certificates.cs), with its members.
//
// .NET's come out of a package, for names under contoso.com, and its handlers are told to take whatever comes. HttpAsm's handler takes what a trusted root has signed for the name that was asked, and has no way around that.
// So here a root is made when the first certificate is asked for, and every certificate names the machine itself: Shims.cs trusts the root where a test's callback would have waved the server through, and .NET's own handler, the
// control, finds nothing changed. The names of contoso.com stay in the certificates too, for the tests that look for them.
// The server that runs beside the tests (server/) is a process of its own and shows a certificate of the same root: run.sh has the root made once then (WriteRoot) and names its file in HTTPASM_SUITE_ROOT.
// =============================================================================
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace System.Net.Test.Common
{
    /// <summary>.NET's settings of its tests; its other parts are .NET's own files.</summary>
    public static partial class Configuration
    {
        /// <summary>The certificates, made once a process. Everybody who asks gets a copy, which is theirs to dispose.</summary>
        public static partial class Certificates
        {
            /// <summary>What says "a TLS server's" in a certificate, and "a client's".</summary>
            private const string ServerUse = "1.3.6.1.5.5.7.3.1", ClientUse = "1.3.6.1.5.5.7.3.2";

            /// <summary>Names that no resolver knows and tests ask for all the same, over connections that they make themselves.</summary>
            private static readonly string[] s_invented = ["doesntmatter", "foo", "foo.bar", "foo.com", "example.com", "www.example.com", "host", "server", "dummy", "a"];

            /// <summary>The root of them all, with its key: the one of the file that HTTPASM_SUITE_ROOT names, else one that this process makes for itself.</summary>
            private static readonly X509Certificate2 s_root = Environment.GetEnvironmentVariable("HTTPASM_SUITE_ROOT") is { Length: > 0 } path ? X509CertificateLoader.LoadPkcs12FromFile(path, null) : MakeRoot();

            /// <summary>One for each of .NET's five files.</summary>
            private static readonly X509Certificate2
                s_server = Make("testservereku.contoso.com", ServerUse, s_root),
                s_client = Make("testclienteku.contoso.com", ClientUse, s_root),
                s_noUse = Make("testnoeku.contoso.com", null, s_root),
                s_selfSignedServer = Make("testselfsignedservereku.contoso.com", ServerUse, null),
                s_selfSignedClient = Make("testselfsignedclienteku.contoso.com", ClientUse, null);

            /// <summary>The root alone, without its key: what a handler is told to trust.</summary>
            internal static X509Certificate2 Root { get; } = X509CertificateLoader.LoadCertificate(s_root.RawData);

            /// <summary>A server's, for localhost and every address of this machine.</summary>
            /// <returns>A copy with its key.</returns>
            public static X509Certificate2 GetServerCertificate() => new(s_server);

            /// <summary>A client's.</summary>
            /// <returns>A copy with its key.</returns>
            public static X509Certificate2 GetClientCertificate() => new(s_client);

            /// <summary>One that says nothing of its use.</summary>
            /// <returns>A copy with its key.</returns>
            public static X509Certificate2 GetNoEKUCertificate() => new(s_noUse);

            /// <summary>A server's that nobody but itself has signed.</summary>
            /// <returns>A copy with its key.</returns>
            public static X509Certificate2 GetSelfSignedServerCertificate() => new(s_selfSignedServer);

            /// <summary>A client's that nobody but itself has signed.</summary>
            /// <returns>A copy with its key.</returns>
            public static X509Certificate2 GetSelfSignedClientCertificate() => new(s_selfSignedClient);

            /// <summary>.NET has another one here, with an elliptic curve's key, for TLS 1.3: all of these have such a key.</summary>
            /// <returns>A copy with its key.</returns>
            public static X509Certificate2 GetSelfSigned13ServerCertificate() => new(s_selfSignedServer);

            /// <summary>Makes a root for several processes, and says it to the machine's owner alone: whoever has the file signs what the tests trust.</summary>
            /// <param name="path">The file, PKCS #12 without a password.</param>
            /// <exception cref="IOException">It cannot be written.</exception>
            internal static void WriteRoot(string path)
            {
                using var root = MakeRoot();
                File.WriteAllBytes(path, []);
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                File.WriteAllBytes(path, root.Export(X509ContentType.Pkcs12));
            }

            /// <summary>Makes the root.</summary>
            /// <returns>It, with its key.</returns>
            private static X509Certificate2 MakeRoot()
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request = new CertificateRequest("CN=HttpAsm dotnet-suite root", key, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
                return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30));
            }

            /// <summary>Makes one certificate for this machine.</summary>
            /// <param name="name">Its subject, a name of .NET's.</param>
            /// <param name="use">What it is for, an object identifier; null: it does not say.</param>
            /// <param name="root">Who signs it; null: itself.</param>
            /// <returns>It, with its key.</returns>
            private static X509Certificate2 Make(string name, string use, X509Certificate2 root)
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
                if (use is not null)
                    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(use)], false));
                var names = new SubjectAlternativeNameBuilder();
                names.AddDnsName(name);
                names.AddDnsName("localhost");
                names.AddDnsName(Environment.MachineName);
                foreach (var other in s_invented)
                    names.AddDnsName(other);
                // Every address of this machine, the loopback ones among them: one of the tests asks for its link-local one. (A certificate has no place for the scope that such an address has here.)
                foreach (var address in NetworkInterface.GetAllNetworkInterfaces().SelectMany(static i => i.GetIPProperties().UnicastAddresses).Select(static a => new IPAddress(a.Address.GetAddressBytes())).Distinct())
                    names.AddIpAddress(address);
                request.CertificateExtensions.Add(names.Build());
                var (from, to) = (DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(29));
                if (root is null)
                    return request.CreateSelfSigned(from, to);
                using var bare = request.Create(root, from, to, Guid.NewGuid().ToByteArray());
                return bare.CopyWithPrivateKey(key);
            }
        }
    }
}
