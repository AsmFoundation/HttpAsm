using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>An HPKE suite and mode (RFC 9180 5, 7): what a setup is asked for.</summary>
/// <param name="Kem">kem_id.</param>
/// <param name="Kdf">kdf_id.</param>
/// <param name="Aead">aead_id.</param>
/// <param name="Mode">The mode: 0 base, 1 psk, 2 auth, 3 auth_psk.</param>
internal sealed record HpkeSuite(ushort Kem, ushort Kdf, ushort Aead, byte Mode);

/// <summary>
/// A random source for httpasm_hpke_setup_sender's drawn ephemeral key (M2 step 4f4): it counts
/// its calls and the octets asked for, and fails every draw when told to. Its cell is native, so
/// the engine's context pointer never moves.
/// </summary>
internal sealed unsafe class HpkeRandom : IDisposable
{
    /// <summary>[0] the calls, [1] the last call's octets, [2] nonzero: fail.</summary>
    public ulong* Cell { get; } = (ulong*)NativeMemory.AllocZeroed(24);

    /// <summary>Makes every later draw fail (-1) or succeed again.</summary>
    public bool Fails
    {
        set => Cell[2] = value ? 1ul : 0ul;
    }

    /// <summary>The draws made.</summary>
    public ulong Calls => Cell[0];

    /// <summary>The octets the last draw asked for.</summary>
    public ulong LastLength => Cell[1];

    /// <summary>The engine's callback: the system's CSPRNG, or -1 when told to fail.</summary>
    /// <param name="context">The cell.</param>
    /// <param name="output">Where the octets go.</param>
    /// <param name="length">Their count.</param>
    /// <returns>0 (filled), or -1.</returns>
    [UnmanagedCallersOnly]
    public static int Draw(void* context, byte* output, nuint length)
    {
        ulong* cell = (ulong*)context;
        cell[0]++;
        cell[1] = length;
        if (cell[2] != 0)
        {
            return -1;
        }

        RandomNumberGenerator.Fill(new Span<byte>(output, (int)length));
        return 0;
    }

    /// <summary>Frees the cell. Footgun: a parameters struct still pointing at it must not be used
    /// after this.</summary>
    public void Dispose() => NativeMemory.Free(Cell);
}

/// <summary>
/// One HPKE context of the library (httpasm_hpke_context, in native memory: its AES-GCM key and
/// secrets never move) and the calls on it: a setup as sender or recipient from managed inputs
/// (pinned for the call), Seal, Open and Export, and its secrets read back for comparison with
/// the CFRG's vectors and <see cref="HpkeReference"/>. Wiped and freed on dispose.
/// </summary>
internal sealed unsafe class HpkeSession : IDisposable
{
    /// <summary>The context.</summary>
    public HpkeContext* Context { get; } = (HpkeContext*)NativeMemory.AllocZeroed((nuint)sizeof(HpkeContext));

    /// <summary>
    /// httpasm_hpke_setup_sender with a parameters struct built from the inputs (null arrays
    /// passed as NULL with 0; an empty one is NULL with 0 too, as C# pins it).
    /// </summary>
    /// <param name="suite">The suite and mode.</param>
    /// <param name="pkR">The recipient's public key.</param>
    /// <param name="info">info.</param>
    /// <param name="psk">The PSK.</param>
    /// <param name="pskId">Its identifier.</param>
    /// <param name="skS">The sender's private key (auth modes).</param>
    /// <param name="ikm">The ephemeral key's material (null: drawn from <paramref name="random"/>).</param>
    /// <param name="random">The random source.</param>
    /// <param name="capacity">enc's room.</param>
    /// <param name="edit">Edits the parameters before the call (the refusals).</param>
    /// <param name="noEnc">Pass enc as NULL (its room claimed all the same).</param>
    /// <returns>The answer (Npk, -1, -2, -3) and enc (its octets when the answer is Npk).</returns>
    public (long Answer, byte[] Enc) Sender(HpkeSuite suite, byte[]? pkR, byte[]? info = null, byte[]? psk = null, byte[]? pskId = null,
        byte[]? skS = null, byte[]? ikm = null, HpkeRandom? random = null, int capacity = 133, Action<nint>? edit = null, bool noEnc = false)
    {
        byte[] enc = new byte[Math.Max(capacity, 1)];
        fixed (byte* i = info, p = psk, pi = pskId, pe = pkR, k = skS, ik = ikm, e = enc)
        {
            HpkeParams h = Parameters(suite, i, info, p, psk, pi, pskId, pe, pkR, k, skS, ik, ikm, random);
            edit?.Invoke((nint)(&h));
            long n = Native.HpkeSetupSender(Context, &h, noEnc ? null : e, (nuint)capacity);
            return (n, n > 0 ? enc[..(int)n] : []);
        }
    }

    /// <summary>httpasm_hpke_setup_receiver with a parameters struct built from the inputs.</summary>
    /// <param name="suite">The suite and mode.</param>
    /// <param name="enc">The encapsulated key (null: NULL).</param>
    /// <param name="skR">The recipient's private key.</param>
    /// <param name="info">info.</param>
    /// <param name="psk">The PSK.</param>
    /// <param name="pskId">Its identifier.</param>
    /// <param name="pkS">The sender's public key (auth modes).</param>
    /// <param name="edit">Edits the parameters before the call.</param>
    /// <param name="encLength">enc's octets to claim (-1: its own).</param>
    /// <returns>The answer: 0 or -1.</returns>
    public int Receiver(HpkeSuite suite, byte[]? enc, byte[]? skR, byte[]? info = null, byte[]? psk = null, byte[]? pskId = null,
        byte[]? pkS = null, Action<nint>? edit = null, int encLength = -1)
    {
        fixed (byte* i = info, p = psk, pi = pskId, pe = pkS, k = skR, e = enc)
        {
            HpkeParams h = Parameters(suite, i, info, p, psk, pi, pskId, pe, pkS, k, skR, null, null, null);
            edit?.Invoke((nint)(&h));
            return Native.HpkeSetupReceiver(Context, &h, e, (nuint)(encLength >= 0 ? encLength : enc?.Length ?? 0));
        }
    }

    /// <summary>The parameters struct of a call (its pointers the caller's pinned ones).</summary>
    /// <param name="suite">The suite and mode.</param>
    /// <param name="i">info's pointer.</param>
    /// <param name="info">info.</param>
    /// <param name="p">psk's pointer.</param>
    /// <param name="psk">psk.</param>
    /// <param name="pi">psk_id's pointer.</param>
    /// <param name="pskId">psk_id.</param>
    /// <param name="pe">peer's pointer.</param>
    /// <param name="peer">peer.</param>
    /// <param name="k">key's pointer.</param>
    /// <param name="key">key.</param>
    /// <param name="ik">ikm's pointer.</param>
    /// <param name="ikm">ikm.</param>
    /// <param name="random">The random source, or null.</param>
    /// <returns>The struct.</returns>
    private static HpkeParams Parameters(HpkeSuite suite, byte* i, byte[]? info, byte* p, byte[]? psk, byte* pi, byte[]? pskId,
        byte* pe, byte[]? peer, byte* k, byte[]? key, byte* ik, byte[]? ikm, HpkeRandom? random)
    {
        HpkeParams h = default;
        h.Kem = suite.Kem;
        h.Kdf = suite.Kdf;
        h.Aead = suite.Aead;
        h.Mode = suite.Mode;
        h.Info = i;
        h.InfoLength = (nuint)(info?.Length ?? 0);
        h.Psk = p;
        h.PskLength = (nuint)(psk?.Length ?? 0);
        h.PskId = pi;
        h.PskIdLength = (nuint)(pskId?.Length ?? 0);
        h.Peer = pe;
        h.PeerLength = (nuint)(peer?.Length ?? 0);
        h.Key = k;
        h.KeyLength = (nuint)(key?.Length ?? 0);
        h.Ikm = ik;
        h.IkmLength = (nuint)(ikm?.Length ?? 0);
        if (random is not null)
        {
            h.Random = &HpkeRandom.Draw;
            h.RandomContext = random.Cell;
        }

        return h;
    }

    /// <summary>httpasm_hpke_seal.</summary>
    /// <param name="aad">The associated data.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <returns>The answer (length + 16, or -1) and the ciphertext (its octets on success; the
    /// untouched output buffer otherwise).</returns>
    public (long Answer, byte[] Output) Seal(byte[] aad, byte[] plaintext)
    {
        byte[] output = new byte[plaintext.Length + 16];
        fixed (byte* a = aad, m = plaintext, o = output)
        {
            long n = Native.HpkeSeal(Context, a, (nuint)aad.Length, m, (nuint)plaintext.Length, o);
            return (n, output);
        }
    }

    /// <summary>httpasm_hpke_open.</summary>
    /// <param name="aad">The associated data.</param>
    /// <param name="ciphertext">The ciphertext, its tag last.</param>
    /// <returns>The answer (length - 16, or -1) and the output buffer (the plaintext on success,
    /// zeros after a tag that failed).</returns>
    public (long Answer, byte[] Output) Open(byte[] aad, byte[] ciphertext)
    {
        byte[] output = Enumerable.Repeat((byte)0xEE, Math.Max(ciphertext.Length - 16, 1)).ToArray();
        fixed (byte* a = aad, c = ciphertext, o = output)
        {
            long n = Native.HpkeOpen(Context, a, (nuint)aad.Length, c, (nuint)ciphertext.Length, o);
            return (n, n >= 0 ? output[..(int)n] : output);
        }
    }

    /// <summary>httpasm_hpke_export.</summary>
    /// <param name="exporterContext">exporter_context.</param>
    /// <param name="length">L.</param>
    /// <returns>The answer (0 or -1) and the output.</returns>
    public (int Answer, byte[] Output) Export(byte[] exporterContext, int length)
    {
        byte[] output = new byte[Math.Max(length, 1)];
        fixed (byte* x = exporterContext, o = output)
        {
            int n = Native.HpkeExport(Context, x, (nuint)exporterContext.Length, o, (nuint)length);
            return (n, output[..length]);
        }
    }

    /// <summary>The context's key (Nk octets).</summary>
    public byte[] Key => new ReadOnlySpan<byte>(Context->Key, (int)Context->KeyLength).ToArray();

    /// <summary>The context's base_nonce (12 octets; zeros for export-only).</summary>
    public byte[] BaseNonce => new ReadOnlySpan<byte>(Context->BaseNonce, 12).ToArray();

    /// <summary>The context's exporter_secret (Nh octets).</summary>
    public byte[] ExporterSecret => new ReadOnlySpan<byte>(Context->ExporterSecret, (int)Context->HashLength).ToArray();

    /// <summary>The context's octets, whole (to see a wipe).</summary>
    public byte[] Octets => new ReadOnlySpan<byte>(Context, sizeof(HpkeContext)).ToArray();

    /// <summary>httpasm_hpke_derive_key_pair.</summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <returns>The answer and the key pair (Nsk and Npk octets; zeros on -1).</returns>
    public static (int Answer, byte[] Sk, byte[] Pk) DeriveKeyPair(ushort kem, byte[]? ikm)
    {
        int nsk = HpkeReference.Kems.TryGetValue(kem, out HpkeReference.Kem? k) ? k.Nsk : 66;
        int npk = k?.Npk ?? 133;
        byte[] sk = new byte[nsk];
        byte[] pk = new byte[npk];
        fixed (byte* i = ikm, s = sk, p = pk)
        {
            int n = Native.HpkeDeriveKeyPair(kem, i, (nuint)(ikm?.Length ?? 0), s, p);
            return (n, sk, pk);
        }
    }

    /// <summary>Wipes (httpasm_hpke_wipe) and frees the context.</summary>
    public void Dispose()
    {
        Native.HpkeWipe(Context);
        NativeMemory.Free(Context);
    }
}
