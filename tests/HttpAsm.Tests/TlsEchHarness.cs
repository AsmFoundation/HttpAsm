using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// A server's ECH key made for a test (RFC 9849, M2 step 4f5): an HPKE key pair of one KEM drawn
/// from fresh randomness (RFC 9180 7.1.3's DeriveKeyPair, by <see cref="HpkeReference"/>) and the
/// ECHConfig publishing its public key, encoded by <see cref="EchReference"/> - apart from the
/// library's maker, which the tests hold to the same encoding. The private key is a test's own
/// secret: never a real deployment's.
/// </summary>
/// <param name="Config">The ECHConfig's octets (what a client encrypts to; the HPKE info's).</param>
/// <param name="PrivateKey">The private key (Nsk octets).</param>
/// <param name="Fields">The ECHConfig's fields.</param>
internal sealed record EchKey(byte[] Config, byte[] PrivateKey, EchReference.Config Fields)
{
    /// <summary>A fresh key pair and its ECHConfig.</summary>
    /// <param name="configId">config_id.</param>
    /// <param name="kem">kem_id (one of the five DHKEMs).</param>
    /// <param name="suites">cipher_suites (null: HKDF-SHA256 with AES-128-GCM alone).</param>
    /// <param name="publicName">public_name.</param>
    /// <param name="maximumNameLength">maximum_name_length.</param>
    /// <param name="extensions">The ECHConfig's extensions (null: none).</param>
    /// <returns>The key.</returns>
    /// <exception cref="KeyNotFoundException">A KEM the reference lacks.</exception>
    public static EchKey Make(byte configId = 7, ushort kem = 0x0020, (ushort Kdf, ushort Aead)[]? suites = null,
        string publicName = "public.example", byte maximumNameLength = 32, (ushort Type, byte[] Data)[]? extensions = null)
    {
        HpkeReference.Kem k = HpkeReference.Kems[kem];
        (byte[] sk, byte[] pk) = HpkeReference.DeriveKeyPair(k, RandomNumberGenerator.GetBytes(Math.Max(32, k.Nsk)));
        var fields = new EchReference.Config(configId, kem, pk, suites ?? [(1, 1)], maximumNameLength, publicName, extensions ?? []);
        return new EchKey(EchReference.Encode(fields), sk, fields);
    }
}

/// <summary>
/// A server configuration's ECH keys and retry list in native memory this instance owns (4f5):
/// httpasm_tls_ech_key entries pointing at copies of each ECHConfig and private key, and the
/// ECHConfigList sent as retry_configs. A configuration reads them on every hello naming a
/// config_id, so they must outlive every connection of the configuration: dispose this after
/// the harnesses using it.
/// </summary>
internal sealed unsafe class EchKeyRing : IDisposable
{
    /// <summary>The copies the entries point at (the configs, the keys), freed with this.</summary>
    private readonly List<NativeOctets> copies = [];

    /// <summary>The entries (one allocated at least, so the pointer is never null).</summary>
    public TlsEchKey* Keys { get; }

    /// <summary>The entries' count as installed (a test may install another, to see init refuse).</summary>
    public int Count { get; }

    /// <summary>The retry list's copy, or null for none.</summary>
    public NativeOctets? Retry { get; }

    /// <summary>Copies the keys and the retry list.</summary>
    /// <param name="keys">Each ECHConfig and its private key, in the configuration's order (a
    /// key may be paired with another config, to see init refuse the pair).</param>
    /// <param name="retry">The ECHConfigList sent as retry_configs (null: none - init refuses
    /// keys without one).</param>
    public EchKeyRing(IReadOnlyList<(byte[] Config, byte[] Key)> keys, byte[]? retry)
    {
        Count = keys.Count;
        Keys = (TlsEchKey*)NativeMemory.AllocZeroed((nuint)(Math.Max(1, keys.Count) * sizeof(TlsEchKey)));
        for (int i = 0; i < keys.Count; i++)
        {
            var config = new NativeOctets(keys[i].Config);
            var key = new NativeOctets(keys[i].Key);
            copies.Add(config);
            copies.Add(key);
            Keys[i] = new TlsEchKey { Config = config.Pointer, ConfigLength = (nuint)config.Length, Key = key.Pointer, KeyLength = (nuint)key.Length };
        }

        Retry = retry is null ? null : new NativeOctets(retry);
    }

    /// <summary>The usual ring: the keys' configs paired with their private keys, the retry list
    /// every config of them.</summary>
    /// <param name="keys">The keys.</param>
    /// <returns>The ring.</returns>
    public static EchKeyRing Of(params EchKey[] keys) =>
        new([.. keys.Select(k => (k.Config, k.PrivateKey))], EchReference.List([.. keys.Select(k => k.Config)]));

    /// <summary>Points a server configuration's ECH fields at this ring (before its init).</summary>
    /// <param name="config">The configuration.</param>
    public void Install(TlsServerConfig* config)
    {
        config->EchKeys = Count == 0 ? null : Keys;  // (an empty ring is no keys: NULL, as init wants)
        config->EchKeyCount = (ulong)Count;
        config->EchRetry = Retry is null ? null : Retry.Pointer;
        config->EchRetryLength = Retry is null ? 0 : (ulong)Retry.Length;
    }

    /// <summary>Frees the copies. Footgun: a configuration still pointing at them must not be
    /// used after this.</summary>
    public void Dispose()
    {
        foreach (NativeOctets c in copies)
        {
            c.Dispose();
        }

        Retry?.Dispose();
        NativeMemory.Free(Keys);
    }
}

/// <summary>
/// What the tests' client offers as Encrypted Client Hello (RFC 9849 6.1, 4f5): the ECHConfig it
/// encrypts to (its octets, which the HPKE info carries, and its fields), the HPKE suite, the
/// extensions EncodedClientHelloInner references from the outer hello, and the knobs a refusal
/// test turns (the encoded inner hello as the test writes it, the outer hello's extensions, the
/// extension's fields, the sealed payload). With none of them turned, the client offers ECH as
/// 6.1 says a client does: <see cref="TlsTestClient.Hello"/> then sends ClientHelloOuter.
/// </summary>
internal sealed class TlsEchOffer
{
    /// <summary>The offer of an ECHConfig, its first suite chosen.</summary>
    /// <param name="config">The ECHConfig's octets (version 0xfe0d).</param>
    /// <exception cref="InvalidDataException">The octets are not one ECHConfig.</exception>
    public TlsEchOffer(byte[] config)
    {
        Octets = config;
        Fields = EchReference.ReadConfig(config);
        (Kdf, Aead) = Fields.Suites[0];
    }

    /// <summary>The offer of a test's key.</summary>
    /// <param name="key">The key.</param>
    public TlsEchOffer(EchKey key)
        : this(key.Config)
    {
    }

    /// <summary>The ECHConfig's octets ("tls ech" || 0 || these is the HPKE info).</summary>
    public byte[] Octets { get; }

    /// <summary>Its fields.</summary>
    public EchReference.Config Fields { get; }

    /// <summary>kdf_id sent and used.</summary>
    public ushort Kdf { get; set; }

    /// <summary>aead_id sent and used.</summary>
    public ushort Aead { get; set; }

    /// <summary>The config_id sent (null: the config's).</summary>
    public byte? ConfigId { get; set; }

    /// <summary>The outer hello's server_name (null: the config's public_name).</summary>
    public string? OuterName { get; set; }

    /// <summary>The extension types EncodedClientHelloInner references from the outer hello:
    /// consecutive in the inner hello, in its order (supported_groups, signature_algorithms and
    /// supported_versions are, as the test client builds a hello).</summary>
    public ushort[] Compress { get; set; } = [10, 13, 43];

    /// <summary>EncodedClientHelloInner as a test writes it, from the inner hello's parts (null:
    /// <see cref="EchReference.EncodeInner"/> with <see cref="Compress"/> and the config's
    /// maximum_name_length).</summary>
    public Func<EchReference.Hello, byte[]>? Encode { get; set; }

    /// <summary>Edits the outer hello's extensions (the hello's index: 0 the first, 1 the second;
    /// the list before encrypted_client_hello and a GREASE pre_shared_key join it).</summary>
    public Action<int, List<(ushort Type, byte[] Data)>>? OuterEdit { get; set; }

    /// <summary>Edits the outer encrypted_client_hello's data as built (the hello's index; the
    /// data with its payload still zeros, before it becomes part of the AAD; the payload must stay
    /// its last octets).</summary>
    public Func<int, byte[], byte[]>? ExtensionEdit { get; set; }

    /// <summary>Edits the sealed payload (the hello's index; another length rebuilds the
    /// extension around it, after the AAD was taken).</summary>
    public Func<int, byte[], byte[]>? PayloadEdit { get; set; }
}
