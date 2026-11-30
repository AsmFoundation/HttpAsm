using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Octets copied into native memory this instance owns: a configuration keeps its protocol list
/// by pointer (M2 step 4f), and a managed array could move under it.
/// </summary>
internal sealed unsafe class NativeOctets : IDisposable
{
    /// <summary>The copy (one octet allocated at least, so the pointer is never null).</summary>
    public byte* Pointer { get; }

    /// <summary>Its octets.</summary>
    public int Length { get; }

    /// <summary>Copies the octets.</summary>
    /// <param name="octets">What to copy.</param>
    public NativeOctets(ReadOnlySpan<byte> octets)
    {
        Length = octets.Length;
        Pointer = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, octets.Length));
        octets.CopyTo(new Span<byte>(Pointer, octets.Length));
    }

    /// <summary>Frees the copy. Footgun: a configuration still pointing at it must not be used
    /// after this.</summary>
    public void Dispose() => NativeMemory.Free(Pointer);
}

/// <summary>RFC 7301's lists, as the tests write them (4f).</summary>
internal static class Protocols
{
    /// <summary>A ProtocolNameList's contents: each name its length octet, then its ASCII octets.</summary>
    /// <param name="names">The names, in order.</param>
    /// <returns>The list's octets (no length of its own: a configuration's alpn field holds them so).</returns>
    public static byte[] List(params string[] names) => [.. names.SelectMany(n => (byte[])[(byte)n.Length, .. Encoding.ASCII.GetBytes(n)])];

    /// <summary>The application_layer_protocol_negotiation extension's data for a list.</summary>
    /// <param name="names">The names.</param>
    /// <returns>The ProtocolNameList with its uint16 length.</returns>
    public static byte[] Extension(params string[] names)
    {
        byte[] list = List(names);
        return [(byte)(list.Length >> 8), (byte)list.Length, .. list];
    }
}

/// <summary>
/// An SNI callback for the tests (4f, httpasm_tls_sni_fn): every call recorded (the name as it
/// came, null for none), the answer and the configuration decided by the test. A GCHandle to this
/// object is the callback's context, so the callback finds it from native code.
/// </summary>
internal sealed unsafe class SniScript : IDisposable
{
    /// <summary>The handle the context carries.</summary>
    private GCHandle handle;

    /// <summary>A Decide answer's configuration that makes the callback set *config to NULL.</summary>
    public const nint NullConfig = -1;

    /// <summary>The names the callback was called with, in order (null: the hello named none).</summary>
    public List<string?> Names { get; } = [];

    /// <summary>The raw octets of each name (a name may hold octets ASCII does not show).</summary>
    public List<byte[]> Octets { get; } = [];

    /// <summary>Decides each call: the answer (0 or an alert) and the configuration to switch to
    /// (0: leave *config as it is; <see cref="NullConfig"/>: set it to NULL).</summary>
    public Func<string?, (int Answer, nint Config)> Decide { get; set; } = _ => (0, 0);

    /// <summary>Makes the script.</summary>
    public SniScript() => handle = GCHandle.Alloc(this);

    /// <summary>Points a server configuration's sni and sni_context at this script.</summary>
    /// <param name="config">The configuration (before its init).</param>
    public void Install(TlsServerConfig* config)
    {
        config->Sni = &Choose;
        config->SniContext = (void*)GCHandle.ToIntPtr(handle);
    }

    /// <summary>The callback the engine calls: records the name, asks <see cref="Decide"/>.</summary>
    /// <param name="context">The script's handle.</param>
    /// <param name="name">The host_name, or null.</param>
    /// <param name="length">Its octets (0 with null).</param>
    /// <param name="config">The configuration to serve the hello (in: the connection's own).</param>
    /// <returns>The script's answer; 80 (internal_error) when the engine's name and length disagree
    /// about there being a name, so a test sees that as a failure of its own.</returns>
    [UnmanagedCallersOnly]
    private static int Choose(void* context, byte* name, nuint length, TlsServerConfig** config)
    {
        var script = (SniScript)GCHandle.FromIntPtr((nint)context).Target!;
        if ((name == null) != (length == 0))
        {
            script.Names.Add("<inconsistent>");
            return 80;
        }

        byte[] octets = name == null ? [] : new ReadOnlySpan<byte>(name, (int)length).ToArray();
        string? text = name == null ? null : Encoding.Latin1.GetString(octets);
        script.Names.Add(text);
        script.Octets.Add(octets);
        (int answer, nint chosen) = script.Decide(text);
        if (chosen == NullConfig)
        {
            *config = null;
        }
        else if (chosen != 0)
        {
            *config = (TlsServerConfig*)chosen;
        }

        return answer;
    }

    /// <summary>Frees the handle. Footgun: a configuration still pointing at it must not be used
    /// after this.</summary>
    public void Dispose()
    {
        if (handle.IsAllocated)
        {
            handle.Free();
        }
    }
}

/// <summary>
/// A key log for the tests (4f, RFC 9850's labels; httpasm_tls_keylog_fn): every line the engine
/// logs, with the order it came in, its client random and its secret.
/// </summary>
internal sealed unsafe class KeyLogBook : IDisposable
{
    /// <summary>The handle the context carries.</summary>
    private GCHandle handle;

    /// <summary>The lines, in order.</summary>
    public List<(string Label, byte[] Random, byte[] Secret)> Lines { get; } = [];

    /// <summary>Makes the book.</summary>
    public KeyLogBook() => handle = GCHandle.Alloc(this);

    /// <summary>Points a server configuration's key log at this book.</summary>
    /// <param name="config">The configuration (before its init).</param>
    public void Install(TlsServerConfig* config)
    {
        config->KeyLog = &Log;
        config->KeyLogContext = (void*)GCHandle.ToIntPtr(handle);
    }

    /// <summary>Points a client configuration's key log at this book.</summary>
    /// <param name="config">The configuration (before its init).</param>
    public void Install(TlsClientConfig* config)
    {
        config->KeyLog = &Log;
        config->KeyLogContext = (void*)GCHandle.ToIntPtr(handle);
    }

    /// <summary>The secret logged under a label (the last such line).</summary>
    /// <param name="label">The label.</param>
    /// <returns>Its secret, or null when none was logged.</returns>
    public byte[]? Secret(string label) => Lines.LastOrDefault(l => l.Label == label).Secret;

    /// <summary>The book as an SSLKEYLOGFILE (RFC 9850 2): "label random secret" lines in hex.</summary>
    /// <returns>The file's text.</returns>
    public string File() => string.Concat(Lines.Select(l => $"{l.Label} {Convert.ToHexString(l.Random)} {Convert.ToHexString(l.Secret)}\n"));

    /// <summary>The callback the engine calls.</summary>
    /// <param name="context">The book's handle.</param>
    /// <param name="label">The label, NUL-terminated.</param>
    /// <param name="random">The client random (32 octets).</param>
    /// <param name="secret">The secret.</param>
    /// <param name="length">Its octets.</param>
    [UnmanagedCallersOnly]
    private static void Log(void* context, byte* label, byte* random, byte* secret, nuint length)
    {
        var book = (KeyLogBook)GCHandle.FromIntPtr((nint)context).Target!;
        string text = Marshal.PtrToStringAnsi((nint)label) ?? "";
        book.Lines.Add((text, new ReadOnlySpan<byte>(random, 32).ToArray(), new ReadOnlySpan<byte>(secret, (int)length).ToArray()));
    }

    /// <summary>Frees the handle.</summary>
    public void Dispose()
    {
        if (handle.IsAllocated)
        {
            handle.Free();
        }
    }
}
