// =============================================================================
// make-windows.cs - the PKCS #12 files Windows itself writes, for Pkcs12Tests (M3 step 5): run once
// on Windows, its output committed beside it. On Windows, X509Certificate2.Export(Pfx) and
// X509Certificate2Collection.Export(Pfx) hand the work to the operating system's own writer
// (crypt32's PFXExportCertStoreEx), so these are the files Windows' certificate manager, IIS and
// PowerShell produce under their defaults - not .NET's managed writer, which the tests reach on
// Linux through ExportPkcs12.
//
//   windows-ecdsa.pfx       a P-256 leaf with its key
//   windows-rsa.pfx         an RSA-2048 leaf with its key
//   windows-chain.pfx       the P-256 leaf, its key and its issuer (a collection exported whole)
//
// Password "P12 pass". The certificates are self-made here (a root and a leaf under it); the tests
// read the expected certificates back from the companion .crt files written beside each.
// Usage (Windows): dotnet run make-windows.cs
// =============================================================================
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("make-windows.cs: run on Windows (the point is its own PFX writer)");
    return 1;
}

string here = AppContext.GetData("EntryPointFileDirectoryPath") as string ?? Directory.GetCurrentDirectory();
DateTimeOffset from = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), to = new(2126, 1, 1, 0, 0, 0, TimeSpan.Zero);

using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var rootRequest = new CertificateRequest("CN=P12 Windows Root", rootKey, HashAlgorithmName.SHA256);
rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
using X509Certificate2 root = rootRequest.CreateSelfSigned(from, to);

using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var leafRequest = new CertificateRequest("CN=windows.p12.example", leafKey, HashAlgorithmName.SHA256);
leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
using X509Certificate2 leafPublic = leafRequest.Create(root, from, to, [3]);
using X509Certificate2 leaf = leafPublic.CopyWithPrivateKey(leafKey);

using RSA rsaKey = RSA.Create(2048);
var rsaRequest = new CertificateRequest("CN=rsa.windows.p12.example", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
// (the root's key is ECDSA: the RSA request is signed through a generator of the root's key)
using X509Certificate2 rsaPublic = rsaRequest.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), from, to, [4]);
using X509Certificate2 rsa = rsaPublic.CopyWithPrivateKey(rsaKey);

// Windows exports only keys it holds as exportable: a PFX round trip through Windows' own import
// (the flags make the keys exportable and keep them in memory) before the export proper
X509Certificate2 Exportable(X509Certificate2 c) =>
    X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx, "t"), "t", X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);

using X509Certificate2 leafExportable = Exportable(leaf);
using X509Certificate2 rsaExportable = Exportable(rsa);
File.WriteAllBytes(Path.Combine(here, "windows-ecdsa.pfx"), leafExportable.Export(X509ContentType.Pfx, "P12 pass"));
File.WriteAllBytes(Path.Combine(here, "windows-rsa.pfx"), rsaExportable.Export(X509ContentType.Pfx, "P12 pass"));
var collection = new X509Certificate2Collection { leafExportable, root };
File.WriteAllBytes(Path.Combine(here, "windows-chain.pfx"), collection.Export(X509ContentType.Pfx, "P12 pass")!);
File.WriteAllText(Path.Combine(here, "windows-ecdsa.crt"), leaf.ExportCertificatePem() + "\n");
File.WriteAllText(Path.Combine(here, "windows-rsa.crt"), rsa.ExportCertificatePem() + "\n");
File.WriteAllText(Path.Combine(here, "windows-root.crt"), root.ExportCertificatePem() + "\n");
Console.WriteLine("make-windows.cs: 3 files");
return 0;
