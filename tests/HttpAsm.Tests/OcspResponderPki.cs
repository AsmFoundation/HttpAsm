using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// A CA and a leaf for OpenSSL's OCSP responder (`openssl ocsp -index -port`), run as a real server on loopback for
/// the fetch tests (M3 step 7d): the files it reads (the CA's certificate and key, an index naming the leaf valid) in
/// a directory of their own, our request for the leaf (httpasm_ocsp_request_write), and the reader that judges what the
/// responder answered (httpasm_ocsp_response_read and its cursor).
/// </summary>
internal sealed unsafe class OcspResponderPki : IDisposable
{
    /// <summary>The openssl binary.</summary>
    private readonly string openssl;

    /// <summary>Makes the root, the CA and the leaf (valid around now: OpenSSL dates its answers now) and writes ca.pem,
    /// ca.key and index.txt.</summary>
    /// <param name="openssl">The openssl binary to run.</param>
    public OcspResponderPki(string openssl)
    {
        this.openssl = openssl;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Root = Pki.SelfSigned("CN=Fetch OCSP Root", Pki.CaExtensions(), now.AddDays(-2), now.AddDays(60));
        Ca = Root.Issue("CN=Fetch OCSP CA", Pki.CaExtensions(), now.AddDays(-2), now.AddDays(60));
        Leaf = Ca.Issue("CN=Fetch OCSP Leaf", [], now.AddDays(-2), now.AddDays(60));
        Directory = System.IO.Directory.CreateTempSubdirectory("httpasm-fetch-ocsp-").FullName;
        File.WriteAllText(Path.Combine(Directory, "ca.pem"), PemEncoding.WriteString("CERTIFICATE", Ca.Der) + "\n");
        File.WriteAllText(Path.Combine(Directory, "ca.key"), Ca.Key.ExportPkcs8PrivateKeyPem());
        string serial = Convert.ToHexString(Revocations.SerialOf(Leaf.Der));
        string expiry = now.AddDays(60).ToString("yyMMddHHmmss") + "Z";
        File.WriteAllText(Path.Combine(Directory, "index.txt"), $"V\t{expiry}\t\t{serial}\tunknown\t/CN=Fetch OCSP Leaf\n");
    }

    /// <summary>The anchor.</summary>
    public Cert Root { get; }

    /// <summary>The CA: the leaf's issuer, and the responses' signer.</summary>
    public Cert Ca { get; }

    /// <summary>The certificate asked about.</summary>
    public Cert Leaf { get; }

    /// <summary>The files' directory.</summary>
    public string Directory { get; }

    /// <summary>A responder process and the port it listens on.</summary>
    /// <param name="Process">The openssl process (killed at disposal).</param>
    /// <param name="Port">Its port.</param>
    internal sealed record Running(Process Process, int Port) : IDisposable
    {
        /// <summary>Kills the responder (it would serve its one request and end; a test that failed first leaves it
        /// waiting) and waits for it.</summary>
        public void Dispose()
        {
            try
            {
                Process.Kill();
            }
            catch (InvalidOperationException)
            {
                // it ended already
            }

            Process.WaitForExit(10000);
            Process.Dispose();
        }
    }

    /// <summary>Starts `openssl ocsp -index index.txt -port 0` signing with the CA, for one request, and reads the port
    /// from its "ACCEPT 0.0.0.0:port" line.</summary>
    /// <returns>The running responder.</returns>
    /// <exception cref="InvalidOperationException">It did not say where it listens within 20 s (its output says why).</exception>
    public Running Serve()
    {
        var start = new ProcessStartInfo(openssl, "ocsp -index index.txt -port 0 -rsigner ca.pem -rkey ca.key -CA ca.pem -nrequest 1 -ndays 1")
        {
            WorkingDirectory = Directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        Process process = Process.Start(start)!;
        var seen = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var accepted = new ManualResetEventSlim();
        int port = 0;
        void Line(object sender, DataReceivedEventArgs e)
        {
            if (e.Data is null)
            {
                return;
            }

            seen.Enqueue(e.Data);
            int at = e.Data.IndexOf("ACCEPT ", StringComparison.Ordinal);
            if (at >= 0 && Volatile.Read(ref port) == 0)
            {
                // "ACCEPT 0.0.0.0:41234 PID=..." - the port after the last ":" of the address
                string address = e.Data[(at + 7)..].Split(' ')[0];
                Volatile.Write(ref port, int.Parse(address[(address.LastIndexOf(':') + 1)..], System.Globalization.CultureInfo.InvariantCulture));
                accepted.Set();
            }
        }

        process.OutputDataReceived += Line;
        process.ErrorDataReceived += Line;
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        if (!accepted.Wait(TimeSpan.FromSeconds(20)))
        {
            try
            {
                process.Kill();
            }
            catch (InvalidOperationException)
            {
                // it ended already
            }

            throw new InvalidOperationException($"{openssl} ocsp never listened: {string.Join(" | ", seen)}");
        }

        return new Running(process, Volatile.Read(ref port));
    }

    /// <summary>Our request for the leaf under the CA: httpasm_ocsp_request_write, SHA-256, no nonce.</summary>
    /// <returns>The OCSPRequest's DER.</returns>
    public byte[] Request()
    {
        byte* leaf = (byte*)NativeMemory.Alloc((nuint)Leaf.Der.Length);
        byte* ca = (byte*)NativeMemory.Alloc((nuint)Ca.Der.Length);
        byte* output = (byte*)NativeMemory.Alloc(1024);
        try
        {
            Leaf.Der.CopyTo(new Span<byte>(leaf, Leaf.Der.Length));
            Ca.Der.CopyTo(new Span<byte>(ca, Ca.Der.Length));
            Certificate l, c;
            Assert.Equal(0, Native.CertificateRead(&l, leaf, (nuint)Leaf.Der.Length));
            Assert.Equal(0, Native.CertificateRead(&c, ca, (nuint)Ca.Der.Length));
            long n = Native.OcspRequestWrite(output, 1024, &l, &c, 3, null, 0);
            Assert.True(n > 0, $"request_write {n}");
            return new ReadOnlySpan<byte>(output, (int)n).ToArray();
        }
        finally
        {
            NativeMemory.Free(leaf);
            NativeMemory.Free(ca);
            NativeMemory.Free(output);
        }
    }

    /// <summary>What a response says of its first single response: read whole (httpasm_ocsp_response_read), then its
    /// cursor's first entry.</summary>
    /// <param name="response">The OCSPResponse's DER.</param>
    /// <returns>HTTPASM_OCSP_GOOD (0), _REVOKED (1) or _UNKNOWN (2); -1 when it does not read, -2 when it is not
    /// successful, -3 when it holds no single response.</returns>
    public static int ReadStatus(byte[] response)
    {
        byte* p = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, response.Length));
        try
        {
            response.CopyTo(new Span<byte>(p, response.Length));
            OcspResponse r;
            if (Native.OcspResponseRead(&r, p, (nuint)response.Length) != 0)
            {
                return -1;
            }

            if (r.Status != 0)
            {
                return -2;
            }

            OcspCursor cursor;
            Native.OcspCursorInit(&cursor, &r);
            OcspSingle single;
            return Native.OcspNext(&cursor, &single) == 1 ? (int)single.Status : -3;
        }
        finally
        {
            NativeMemory.Free(p);
        }
    }

    /// <summary>Removes the directory and the keys.</summary>
    public void Dispose()
    {
        System.IO.Directory.Delete(Directory, recursive: true);
        Leaf.Dispose();
        Ca.Dispose();
        Root.Dispose();
    }
}
