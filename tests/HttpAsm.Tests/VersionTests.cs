using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>Which library is this? httpasm_version says it in a process, and its words in the file to whoever has nothing but that (2027-01-02). Until then all prereleases were alike to a program: the ABI's version is 0 in each.</summary>
public sealed class VersionTests
{
    /// <summary>The version of the .NET packages, which the library's own has to be the same as: they are made together, and each asks for the library of exactly its version. (Without the commit that a build writes behind a plus.)</summary>
    internal static string OfThePackages { get; } = typeof(HttpAsmHandler).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    /// <summary>The level of x86-64 at which the library runs in this process.</summary>
    /// <returns>"v1" to "v4".</returns>
    internal static string Level() => (Native.CpuFeatures() & 7) switch { 7 => "v4", 3 => "v3", 1 => "v2", _ => "v1" };

    /// <summary>The library says the version that the packages have, and its file has the same behind the product's name, once: what "strings" finds.</summary>
    [Fact]
    public unsafe void TheLibrarySaysItsVersion()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(OfThePackages, Marshal.PtrToStringUTF8((nint)Native.Version()));
        byte[] file = File.ReadAllBytes(Directory.GetFiles(AppContext.BaseDirectory, "libhttpasm.so", SearchOption.AllDirectories).Single());
        ReadOnlySpan<byte> words = [.. Encoding.ASCII.GetBytes($"HttpAsm {OfThePackages}"), 0];
        int first = file.AsSpan().IndexOf(words);
        Assert.True(first > 0, "the file does not say its version");
        Assert.Equal(-1, file.AsSpan(first + 1).IndexOf(words));
    }
}
