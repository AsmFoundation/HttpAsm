using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The rules of RFC 9345 4.2 a delegating leaf must meet, broken one at a time (4f3): the leaves
/// <see cref="Delegation.Leaf"/> makes with OpenSSL.
/// </summary>
internal enum LeafRule
{
    /// <summary>DelegationUsage (NULL, not critical) and keyUsage with digitalSignature.</summary>
    Good,

    /// <summary>No DelegationUsage.</summary>
    NoDelegationUsage,

    /// <summary>DelegationUsage marked critical (4.2-3#1: MUST be non-critical).</summary>
    CriticalDelegationUsage,

    /// <summary>DelegationUsage whose value is not NULL (an empty OCTET STRING).</summary>
    DelegationUsageNotNull,

    /// <summary>No keyUsage at all.</summary>
    NoKeyUsage,

    /// <summary>keyUsage without digitalSignature (keyEncipherment alone).</summary>
    NoDigitalSignature,

    /// <summary>DelegationUsage whose value is three octets (05 01 00): not NULL's two, so refused
    /// by its length before its octets are compared.</summary>
    DelegationUsageLong,

    /// <summary>keyUsage's value of three octets (03 01 00): too short for a BIT STRING with a bit
    /// in it.</summary>
    KeyUsageShort,

    /// <summary>keyUsage's value an OCTET STRING (04 02 07 80) where its BIT STRING belongs.</summary>
    KeyUsageNotBitString,

    /// <summary>keyUsage's BIT STRING with a long-form length (03 81 02 07 80): keyUsage's nine
    /// bits never need one, and the check reads the short form only.</summary>
    KeyUsageLongForm,

    /// <summary>keyUsage's BIT STRING followed by a stray octet (03 02 07 80 00): the BIT STRING is
    /// not the whole value.</summary>
    KeyUsageTrailing,

    /// <summary>keyUsage's BIT STRING claiming 8 unused bits (03 02 08 80): over DER's 7.</summary>
    KeyUsageUnusedBits,
}

/// <summary>
/// A private key loaded by the library into native memory (httpasm_private_key_load), for a
/// configuration's dc_key or the maker's certificate_key: it must not move while a configuration
/// points at it. Wiped and freed on dispose.
/// </summary>
internal sealed unsafe class NativeKey : IDisposable
{
    /// <summary>The loaded key.</summary>
    public PrivateKey* Pointer { get; }

    /// <summary>Loads a key file (PEM or DER, as the library takes it).</summary>
    /// <param name="file">The key's octets.</param>
    /// <exception cref="InvalidOperationException">The library refused the key.</exception>
    public NativeKey(byte[] file)
    {
        Pointer = (PrivateKey*)NativeMemory.AllocZeroed((nuint)sizeof(PrivateKey));
        fixed (byte* f = file)
        {
            if (Native.PrivateKeyLoad(Pointer, f, (nuint)file.Length) <= 0)
            {
                NativeMemory.Free(Pointer);
                throw new InvalidOperationException("the key does not load");
            }
        }
    }

    /// <summary>Wipes and frees the key. Footgun: a configuration still pointing at it must not
    /// be used after this.</summary>
    public void Dispose()
    {
        new Span<byte>(Pointer, sizeof(PrivateKey)).Clear();
        NativeMemory.Free(Pointer);
    }
}

/// <summary>
/// Delegated credentials' fixtures (M2 step 4f3, RFC 9345), written apart from the engine: leaf
/// certificates that may delegate (or break one rule of 4.2) and credential keys, both made by
/// OpenSSL; the maker's call (httpasm_tls_delegated_credential_make); a credential's fields read
/// and written by the RFC's structs; the delegation's signed content rebuilt; OpenSSL's pkeyutl to
/// verify the library's delegation signatures and to make independent ones; and the
/// configuration setters that give a server or a client a credential and a clock.
/// </summary>
internal static unsafe class Delegation
{
    /// <summary>A credential's fields as RFC 9345 4 lays them out.</summary>
    /// <param name="ValidTime">valid_time: seconds after the leaf's notBefore.</param>
    /// <param name="Scheme">dc_cert_verify_algorithm.</param>
    /// <param name="Spki">ASN1_subjectPublicKeyInfo.</param>
    /// <param name="Algorithm">algorithm: the delegation signature's scheme.</param>
    /// <param name="Signature">The delegation's signature.</param>
    /// <param name="SignedLength">The octets of cred || algorithm (what the signature covers after
    /// the certificate).</param>
    internal sealed record Fields(uint ValidTime, ushort Scheme, byte[] Spki, ushort Algorithm, byte[] Signature, int SignedLength);

    /// <summary>The leaves made, by kind and rule (each costs an OpenSSL run or two).</summary>
    private static readonly Dictionary<(string, LeafRule), TlsInteropTests.Credential> Leaves = [];

    /// <summary>The credential keys made, by kind.</summary>
    private static readonly Dictionary<string, (byte[] Key, byte[] Spki)> Keys = [];

    /// <summary>genpkey's arguments for a kind.</summary>
    /// <param name="kind">"p256", "p384", "p521", "ed25519", "ed448", "rsa" (rsaEncryption),
    /// "rsa-pss" (RSASSA-PSS, any hash), "rsa-pss-sha256" (RSASSA-PSS whose parameters bind
    /// SHA-256 and a salt of 32: only rsa_pss_pss_sha256 may use it), "rsa-pss-salt64" (bound to
    /// SHA-256 with a minimum salt of 64, over TLS's hash-length salt: no scheme may use it).</param>
    /// <returns>The arguments.</returns>
    /// <exception cref="ArgumentException">Another kind.</exception>
    private static string Algorithm(string kind) => kind switch
    {
        "rsa" => "-algorithm RSA -pkeyopt rsa_keygen_bits:2048",
        "rsa-pss" => "-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048",
        "rsa-pss-sha256" => "-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha256 " +
            "-pkeyopt rsa_pss_keygen_mgf1_md:sha256 -pkeyopt rsa_pss_keygen_saltlen:32",
        "rsa-pss-salt64" => "-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha256 " +
            "-pkeyopt rsa_pss_keygen_mgf1_md:sha256 -pkeyopt rsa_pss_keygen_saltlen:64",
        "p256" => "-algorithm EC -pkeyopt ec_paramgen_curve:P-256",
        "p384" => "-algorithm EC -pkeyopt ec_paramgen_curve:P-384",
        "p521" => "-algorithm EC -pkeyopt ec_paramgen_curve:P-521",
        "ed25519" => "-algorithm ED25519",
        "ed448" => "-algorithm ED448",
        _ => throw new ArgumentException($"unknown kind {kind}", nameof(kind)),
    };

    /// <summary>Runs openssl in a directory, failing the test with its output when it fails.</summary>
    /// <param name="arguments">Its arguments.</param>
    /// <param name="directory">The working directory.</param>
    /// <exception cref="InvalidOperationException">openssl failed.</exception>
    private static void OpenSsl(string arguments, string directory)
    {
        (int exit, string output, string error) = TlsOpenSslCliTests.Run("openssl", arguments, directory);
        if (exit != 0)
        {
            throw new InvalidOperationException($"openssl {arguments}: {output}{error}");
        }
    }

    /// <summary>
    /// A leaf certificate for "localhost" valid 30 days from now, self-signed by a new key of a
    /// kind, with the extensions a rule says (OpenSSL's req -x509 with -addext): DelegationUsage
    /// as 1.3.6.1.4.1.44363.44 = DER 05 00, keyUsage digitalSignature.
    /// </summary>
    /// <param name="kind">The key's kind (see <see cref="Algorithm"/>).</param>
    /// <param name="rule">The rule broken, if any.</param>
    /// <returns>The key's PEM and the certificate's DER.</returns>
    /// <exception cref="InvalidOperationException">OpenSSL failed.</exception>
    /// <exception cref="ArgumentException">An unknown kind or rule.</exception>
    internal static TlsInteropTests.Credential Leaf(string kind, LeafRule rule = LeafRule.Good)
    {
        lock (Leaves)
        {
            if (Leaves.TryGetValue((kind, rule), out TlsInteropTests.Credential? made))
            {
                return made;
            }

            string extensions = rule switch
            {
                LeafRule.Good => "-addext 1.3.6.1.4.1.44363.44=DER:05:00 -addext keyUsage=digitalSignature",
                LeafRule.NoDelegationUsage => "-addext keyUsage=digitalSignature",
                LeafRule.CriticalDelegationUsage => "-addext 1.3.6.1.4.1.44363.44=critical,DER:05:00 -addext keyUsage=digitalSignature",
                LeafRule.DelegationUsageNotNull => "-addext 1.3.6.1.4.1.44363.44=DER:04:00 -addext keyUsage=digitalSignature",
                LeafRule.NoKeyUsage => "-addext 1.3.6.1.4.1.44363.44=DER:05:00",
                LeafRule.NoDigitalSignature => "-addext 1.3.6.1.4.1.44363.44=DER:05:00 -addext keyUsage=keyEncipherment",
                LeafRule.DelegationUsageLong => "-addext 1.3.6.1.4.1.44363.44=DER:05:01:00 -addext keyUsage=digitalSignature",
                // keyUsage written by its OID with raw DER (OpenSSL's generic extension: embedded
                // as given, never parsed), each value broken in one way the check reads
                LeafRule.KeyUsageShort => "-addext 1.3.6.1.4.1.44363.44=DER:05:00 -addext 2.5.29.15=DER:03:01:00",
                LeafRule.KeyUsageNotBitString => "-addext 1.3.6.1.4.1.44363.44=DER:05:00 -addext 2.5.29.15=DER:04:02:07:80",
                LeafRule.KeyUsageLongForm => "-addext 1.3.6.1.4.1.44363.44=DER:05:00 -addext 2.5.29.15=DER:03:81:02:07:80",
                LeafRule.KeyUsageTrailing => "-addext 1.3.6.1.4.1.44363.44=DER:05:00 -addext 2.5.29.15=DER:03:02:07:80:00",
                LeafRule.KeyUsageUnusedBits => "-addext 1.3.6.1.4.1.44363.44=DER:05:00 -addext 2.5.29.15=DER:03:02:08:80",
                _ => throw new ArgumentException($"unknown rule {rule}", nameof(rule)),
            };
            string directory = Directory.CreateTempSubdirectory("httpasm-dc-").FullName;
            try
            {
                OpenSsl($"genpkey {Algorithm(kind)} -out key.pem", directory);
                OpenSsl($"req -x509 -new -key key.pem -subj /CN=localhost -days 30 {extensions} -outform DER -out cert.der", directory);
                made = new TlsInteropTests.Credential(File.ReadAllBytes(Path.Combine(directory, "key.pem")), File.ReadAllBytes(Path.Combine(directory, "cert.der")));
                Leaves[(kind, rule)] = made;
                return made;
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    /// <summary>A credential's key pair: a new key of a kind (its PKCS#8 PEM) and its
    /// SubjectPublicKeyInfo (DER), by OpenSSL.</summary>
    /// <param name="kind">The key's kind.</param>
    /// <returns>The key's PEM and its SPKI's DER.</returns>
    /// <exception cref="InvalidOperationException">OpenSSL failed.</exception>
    /// <exception cref="ArgumentException">An unknown kind.</exception>
    internal static (byte[] Key, byte[] Spki) Key(string kind)
    {
        lock (Keys)
        {
            if (Keys.TryGetValue(kind, out (byte[], byte[]) made))
            {
                return made;
            }

            string directory = Directory.CreateTempSubdirectory("httpasm-dc-").FullName;
            try
            {
                OpenSsl($"genpkey {Algorithm(kind)} -out key.pem", directory);
                OpenSsl("pkey -in key.pem -pubout -outform DER -out spki.der", directory);
                made = (File.ReadAllBytes(Path.Combine(directory, "key.pem")), File.ReadAllBytes(Path.Combine(directory, "spki.der")));
                Keys[kind] = made;
                return made;
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    /// <summary>A certificate's validity as the library reads it (httpasm_certificate_read).</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>notBefore and notAfter, seconds since 1970.</returns>
    /// <exception cref="InvalidOperationException">The library does not read it.</exception>
    internal static (long NotBefore, long NotAfter) Validity(byte[] der)
    {
        Certificate c;
        fixed (byte* d = der)
        {
            if (Native.CertificateRead(&c, d, (nuint)der.Length) != 0)
            {
                throw new InvalidOperationException("the certificate does not read");
            }
        }

        return (c.NotBefore, c.NotAfter);
    }

    /// <summary>The random source the maker draws from: the system's CSPRNG.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="output">Where the octets go.</param>
    /// <param name="length">Their count.</param>
    /// <returns>0 (filled).</returns>
    [UnmanagedCallersOnly]
    private static int Fill(void* context, byte* output, nuint length)
    {
        RandomNumberGenerator.Fill(new Span<byte>(output, (int)length));
        return 0;
    }

    /// <summary>A random source that fails every draw.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="output">Untouched.</param>
    /// <param name="length">Unused.</param>
    /// <returns>-1 (failed).</returns>
    [UnmanagedCallersOnly]
    private static int Fail(void* context, byte* output, nuint length) => -1;

    /// <summary>
    /// Calls the maker: a credential for <paramref name="spki"/> under <paramref name="scheme"/>,
    /// delegated by <paramref name="leaf"/> under <paramref name="algorithm"/>.
    /// </summary>
    /// <param name="leaf">The delegating certificate and its key.</param>
    /// <param name="spki">The credential's SubjectPublicKeyInfo.</param>
    /// <param name="algorithm">The delegation's scheme.</param>
    /// <param name="scheme">The credential's dc_cert_verify_algorithm.</param>
    /// <param name="validTime">Seconds after the leaf's notBefore.</param>
    /// <param name="role">Its role.</param>
    /// <param name="now">The maker's time (0: not checked).</param>
    /// <param name="capacity">The output's room.</param>
    /// <param name="failingRandom">A random source that fails.</param>
    /// <param name="edit">Edits the delegation before the call (the refusals).</param>
    /// <param name="certificateKey">The key handed as the certificate's (null: the leaf's own).</param>
    /// <returns>The maker's answer and the output (the credential's octets when it made one;
    /// else the whole room, to see what was written).</returns>
    /// <exception cref="InvalidOperationException">The certificate's key does not load.</exception>
    internal static (long Answer, byte[] Output) Make(TlsInteropTests.Credential leaf, byte[] spki, ushort algorithm, ushort scheme,
        uint validTime, uint role = TlsEngine.DelegationServer, ulong now = 0, int capacity = 8192, bool failingRandom = false,
        Action<nint>? edit = null, byte[]? certificateKey = null)
    {
        using var key = new NativeKey(certificateKey ?? leaf.Key);
        byte[] output = new byte[capacity];
        fixed (byte* certificate = leaf.Certificate, publicKey = spki, o = output)
        {
            TlsDelegation d = default;
            d.Certificate = certificate;
            d.CertificateLength = (nuint)leaf.Certificate.Length;
            d.CertificateKey = key.Pointer;
            d.PublicKey = publicKey;
            d.PublicKeyLength = (nuint)spki.Length;
            d.Algorithm = algorithm;
            d.DcCertVerifyAlgorithm = scheme;
            d.ValidTime = validTime;
            d.Role = role;
            d.Random = failingRandom ? &Fail : &Fill;
            d.Now = now;
            edit?.Invoke((nint)(&d));
            long n = Native.TlsDelegatedCredentialMake(o, (nuint)capacity, &d);
            return (n, n > 0 ? output[..(int)n] : output);
        }
    }

    /// <summary>A credential's fields (the RFC's structs; the test's own reader).</summary>
    /// <param name="dc">The DelegatedCredential's octets.</param>
    /// <returns>Its fields.</returns>
    internal static Fields Read(byte[] dc)
    {
        uint valid = (uint)((dc[0] << 24) | (dc[1] << 16) | (dc[2] << 8) | dc[3]);
        ushort scheme = (ushort)((dc[4] << 8) | dc[5]);
        int key = (dc[6] << 16) | (dc[7] << 8) | dc[8];
        byte[] spki = dc[9..(9 + key)];
        int at = 9 + key;
        ushort algorithm = (ushort)((dc[at] << 8) | dc[at + 1]);
        int n = (dc[at + 2] << 8) | dc[at + 3];
        return new Fields(valid, scheme, spki, algorithm, dc[(at + 4)..(at + 4 + n)], at + 2);
    }

    /// <summary>cred || algorithm: what a delegation signs after the certificate.</summary>
    /// <param name="validTime">valid_time.</param>
    /// <param name="scheme">dc_cert_verify_algorithm.</param>
    /// <param name="spki">The credential's key.</param>
    /// <param name="algorithm">The delegation's scheme.</param>
    /// <returns>The octets.</returns>
    internal static byte[] Signed(uint validTime, ushort scheme, byte[] spki, ushort algorithm) =>
        [(byte)(validTime >> 24), (byte)(validTime >> 16), (byte)(validTime >> 8), (byte)validTime,
            (byte)(scheme >> 8), (byte)scheme, (byte)(spki.Length >> 16), (byte)(spki.Length >> 8), (byte)spki.Length, .. spki,
            (byte)(algorithm >> 8), (byte)algorithm];

    /// <summary>A whole credential: what it signs, then the signature.</summary>
    /// <param name="signed">cred || algorithm.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>The DelegatedCredential's octets.</returns>
    internal static byte[] Encode(byte[] signed, byte[] signature) => [.. signed, (byte)(signature.Length >> 8), (byte)signature.Length, .. signature];

    /// <summary>The delegation's content (9345 4): 64 spaces, the role's context string, 0, the
    /// certificate's DER, cred || algorithm.</summary>
    /// <param name="certificate">The delegating certificate.</param>
    /// <param name="signed">cred || algorithm.</param>
    /// <param name="role">The credential's role.</param>
    /// <returns>The octets the delegation's signature covers.</returns>
    internal static byte[] Content(byte[] certificate, byte[] signed, uint role) =>
        [.. Enumerable.Repeat((byte)0x20, 64),
            .. role == TlsEngine.DelegationServer ? "TLS, server delegated credentials"u8 : "TLS, client delegated credentials"u8,
            0, .. certificate, .. signed];

    /// <summary>pkeyutl's options for a scheme: the digest (none for EdDSA) and RSA-PSS's padding.</summary>
    /// <param name="scheme">The SignatureScheme.</param>
    /// <returns>The options.</returns>
    /// <exception cref="ArgumentException">A scheme these tests do not sign or verify so.</exception>
    private static string PkeyutlOptions(ushort scheme) => scheme switch
    {
        0x0807 or 0x0808 => "-rawin",
        0x0403 => "-rawin -digest sha256",
        0x0503 => "-rawin -digest sha384",
        0x0603 => "-rawin -digest sha512",
        0x0804 or 0x0809 => "-rawin -digest sha256 -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest -pkeyopt rsa_mgf1_md:sha256",
        0x0805 or 0x080A => "-rawin -digest sha384 -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest -pkeyopt rsa_mgf1_md:sha384",
        0x0806 or 0x080B => "-rawin -digest sha512 -pkeyopt rsa_padding_mode:pss -pkeyopt rsa_pss_saltlen:digest -pkeyopt rsa_mgf1_md:sha512",
        _ => throw new ArgumentException($"no pkeyutl options for {scheme:x4}", nameof(scheme)),
    };

    /// <summary>OpenSSL's verdict on a signature over a content by a certificate's key (pkeyutl
    /// -verify): the library's delegation signatures checked by an implementation apart from it.</summary>
    /// <param name="certificate">The certificate whose key verifies.</param>
    /// <param name="scheme">The signature's scheme.</param>
    /// <param name="content">What was signed.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>Whether OpenSSL verified it.</returns>
    /// <exception cref="InvalidOperationException">OpenSSL could not read the certificate.</exception>
    /// <exception cref="ArgumentException">A scheme without pkeyutl options here.</exception>
    internal static bool OpenSslVerifies(byte[] certificate, ushort scheme, byte[] content, byte[] signature)
    {
        string directory = Directory.CreateTempSubdirectory("httpasm-dc-").FullName;
        try
        {
            File.WriteAllBytes(Path.Combine(directory, "cert.der"), certificate);
            File.WriteAllBytes(Path.Combine(directory, "content.bin"), content);
            File.WriteAllBytes(Path.Combine(directory, "signature.bin"), signature);
            OpenSsl("x509 -inform DER -in cert.der -pubkey -noout -out public.pem", directory);
            (int exit, string output, _) = TlsOpenSslCliTests.Run("openssl",
                $"pkeyutl -verify -pubin -inkey public.pem {PkeyutlOptions(scheme)} -in content.bin -sigfile signature.bin", directory);
            return exit == 0 && output.Contains("Signature Verified Successfully", StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>OpenSSL's signature over a content by a key (pkeyutl -sign): delegations made apart
    /// from the library, for its peers to take.</summary>
    /// <param name="key">The key's PEM.</param>
    /// <param name="scheme">The scheme.</param>
    /// <param name="content">What to sign.</param>
    /// <returns>The signature.</returns>
    /// <exception cref="InvalidOperationException">OpenSSL failed.</exception>
    /// <exception cref="ArgumentException">A scheme without pkeyutl options here.</exception>
    internal static byte[] OpenSslSigns(byte[] key, ushort scheme, byte[] content)
    {
        string directory = Directory.CreateTempSubdirectory("httpasm-dc-").FullName;
        try
        {
            File.WriteAllBytes(Path.Combine(directory, "key.pem"), key);
            File.WriteAllBytes(Path.Combine(directory, "content.bin"), content);
            OpenSsl($"pkeyutl -sign -inkey key.pem {PkeyutlOptions(scheme)} -in content.bin -out signature.bin", directory);
            return File.ReadAllBytes(Path.Combine(directory, "signature.bin"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>The init buffer's octets past a Certificate message's that a credential's second
    /// message takes (the harnesses' certificateExtra): the first's octets again, the extension's
    /// 4 and the credential's.</summary>
    /// <param name="chain">The chain.</param>
    /// <param name="dc">The credential.</param>
    /// <returns>The octets.</returns>
    internal static int Extra(IReadOnlyList<byte[]> chain, byte[] dc) => 8 + chain.Sum(c => c.Length + 5) + 4 + dc.Length;

    /// <summary>A server configuration's credential, its key and a clock.</summary>
    /// <param name="dc">The credential's octets (null: none).</param>
    /// <param name="key">Its key (null: none).</param>
    /// <param name="clock">The clock (null: none).</param>
    /// <param name="flags">Flags to add (<see cref="TlsEngine.DelegatedCredentials"/>).</param>
    /// <param name="length">The length to claim (-1: the credential's).</param>
    /// <returns>The setter.</returns>
    internal static ConfigSetter Server(NativeOctets? dc, NativeKey? key, TlsClock? clock, uint flags = 0, int length = -1) => c =>
    {
        c->Dc = dc is null ? null : dc.Pointer;
        c->DcLength = (nuint)(length >= 0 ? length : dc?.Length ?? 0);
        c->DcKey = key is null ? null : key.Pointer;
        if (clock is not null)
        {
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
        }

        c->Flags |= flags;
    };

    /// <summary>A client configuration's credential, its key and a clock, as <see cref="Server"/>.</summary>
    /// <param name="dc">The credential's octets (null: none).</param>
    /// <param name="key">Its key (null: none).</param>
    /// <param name="clock">The clock (null: none).</param>
    /// <param name="flags">Flags to add (<see cref="TlsEngine.ClientDelegatedCredentials"/>).</param>
    /// <returns>The setter.</returns>
    internal static ClientConfigSetter Client(NativeOctets? dc, NativeKey? key, TlsClock? clock, uint flags = 0) => c =>
    {
        c->Dc = dc is null ? null : dc.Pointer;
        c->DcLength = (nuint)(dc?.Length ?? 0);
        c->DcKey = key is null ? null : key.Pointer;
        if (clock is not null)
        {
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
        }

        c->Flags |= flags;
    };

    /// <summary>The delegated_credential extension a ClientHello or CertificateRequest carries:
    /// type 34 and a SignatureSchemeList.</summary>
    /// <param name="schemes">The schemes.</param>
    /// <returns>The extension's data.</returns>
    internal static byte[] Offer(params ushort[] schemes) => TlsTestClient.V16([.. schemes.SelectMany(TlsTestClient.U16)]);

    /// <summary>The schemes the library offers for a credential (ha_tls_dc_offer).</summary>
    internal static readonly ushort[] Offered = [0x0403, 0x0807, 0x0503, 0x0808, 0x0603, 0x0809, 0x080A, 0x080B];

    /// <summary>A leaf entry's extensions block contents carrying one credential.</summary>
    /// <param name="dc">The credential.</param>
    /// <returns>The block's contents (type 34, the length, the credential).</returns>
    internal static byte[] Entry(byte[] dc) => [0, 34, (byte)(dc.Length >> 8), (byte)dc.Length, .. dc];

    /// <summary>The scheme a key kind's credential signs under (the one our tests use).</summary>
    /// <param name="kind">The kind.</param>
    /// <returns>The scheme.</returns>
    /// <exception cref="ArgumentException">An unknown kind.</exception>
    internal static ushort SchemeOf(string kind) => kind switch
    {
        "p256" => 0x0403,
        "p384" => 0x0503,
        "p521" => 0x0603,
        "ed25519" => 0x0807,
        "ed448" => 0x0808,
        "rsa-pss" => 0x0809,
        "rsa" => 0x0804,
        _ => throw new ArgumentException($"unknown kind {kind}", nameof(kind)),
    };
}
