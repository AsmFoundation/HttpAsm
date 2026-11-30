using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// HPKE (RFC 9180) written apart from the library, for the suites the CFRG's vectors leave out
/// (DHKEM(P-384, HKDF-SHA384), HKDF-SHA384 under every KEM): RFC 9180's pseudocode in C# over
/// .NET's HMAC, HKDF, ECDH (P-256, P-384, P-521) and AEADs (AesGcm, ChaCha20Poly1305). Only
/// X25519 and X448 come from the library (RFC 7748's functions, proven against Wycheproof by
/// X25519Tests and X448Tests): .NET has neither. HpkeTests first holds this reference to the
/// CFRG's vectors, then the library to it.
/// </summary>
internal static class HpkeReference
{
    /// <summary>A KEM's numbers (RFC 9180 7.1).</summary>
    /// <param name="Id">kem_id.</param>
    /// <param name="Hash">Its KDF's hash.</param>
    /// <param name="Nsecret">The shared secret's octets (its KDF's Nh).</param>
    /// <param name="Nsk">A private key's octets.</param>
    /// <param name="Npk">A public key's (and enc's) octets.</param>
    /// <param name="Mask">DeriveKeyPair's bitmask (0 for X25519 and X448: no candidates).</param>
    internal sealed record Kem(ushort Id, HashAlgorithmName Hash, int Nsecret, int Nsk, int Npk, byte Mask);

    /// <summary>The five DHKEMs, by kem_id.</summary>
    internal static readonly Dictionary<ushort, Kem> Kems = new()
    {
        [0x0010] = new(0x0010, HashAlgorithmName.SHA256, 32, 32, 65, 0xFF),
        [0x0011] = new(0x0011, HashAlgorithmName.SHA384, 48, 48, 97, 0xFF),
        [0x0012] = new(0x0012, HashAlgorithmName.SHA512, 64, 66, 133, 0x01),
        [0x0020] = new(0x0020, HashAlgorithmName.SHA256, 32, 32, 32, 0),
        [0x0021] = new(0x0021, HashAlgorithmName.SHA512, 64, 56, 56, 0),
    };

    /// <summary>A KDF's hash by kdf_id (7.2).</summary>
    /// <param name="kdf">kdf_id: 1, 2, 3.</param>
    /// <returns>The hash.</returns>
    /// <exception cref="ArgumentException">Another id.</exception>
    internal static HashAlgorithmName KdfHash(ushort kdf) => kdf switch
    {
        1 => HashAlgorithmName.SHA256,
        2 => HashAlgorithmName.SHA384,
        3 => HashAlgorithmName.SHA512,
        _ => throw new ArgumentException($"kdf {kdf}", nameof(kdf)),
    };

    /// <summary>An AEAD's Nk by aead_id (7.3): 16, 32, 32, and 0 for export-only.</summary>
    /// <param name="aead">aead_id.</param>
    /// <returns>Nk.</returns>
    /// <exception cref="ArgumentException">Another id.</exception>
    internal static int Nk(ushort aead) => aead switch
    {
        1 => 16,
        2 => 32,
        3 => 32,
        0xFFFF => 0,
        _ => throw new ArgumentException($"aead {aead}", nameof(aead)),
    };

    /// <summary>A hash's output octets.</summary>
    /// <param name="hash">The hash.</param>
    /// <returns>Nh.</returns>
    internal static int Nh(HashAlgorithmName hash) => hash == HashAlgorithmName.SHA256 ? 32 : hash == HashAlgorithmName.SHA384 ? 48 : 64;

    /// <summary>I2OSP(n, w): n big-endian in w octets.</summary>
    /// <param name="n">The value.</param>
    /// <param name="w">The octets.</param>
    /// <returns>The octets.</returns>
    internal static byte[] I2Osp(ulong n, int w)
    {
        byte[] o = new byte[w];
        for (int i = w - 1; i >= 0 && n != 0; i--, n >>= 8)
        {
            o[i] = (byte)n;
        }

        return o;
    }

    /// <summary>The KEM's suite_id: "KEM" || I2OSP(kem_id, 2) (4.1).</summary>
    /// <param name="kem">kem_id.</param>
    /// <returns>The octets.</returns>
    internal static byte[] KemSuite(ushort kem) => [.. "KEM"u8, .. I2Osp(kem, 2)];

    /// <summary>The schedule's suite_id: "HPKE" || kem_id || kdf_id || aead_id (5.1).</summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="kdf">kdf_id.</param>
    /// <param name="aead">aead_id.</param>
    /// <returns>The octets.</returns>
    internal static byte[] Suite(ushort kem, ushort kdf, ushort aead) => [.. "HPKE"u8, .. I2Osp(kem, 2), .. I2Osp(kdf, 2), .. I2Osp(aead, 2)];

    /// <summary>LabeledExtract(salt, label, ikm) = Extract(salt, "HPKE-v1" || suite_id || label || ikm)
    /// (4): HKDF-Extract is HMAC with the salt as its key (an empty salt and Nh zeros key HMAC
    /// alike).</summary>
    /// <param name="hash">The KDF's hash.</param>
    /// <param name="suite">suite_id.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="label">The label.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <returns>The PRK (Nh octets).</returns>
    internal static byte[] LabeledExtract(HashAlgorithmName hash, byte[] suite, byte[] salt, string label, byte[] ikm) =>
        HKDF.Extract(hash, [.. "HPKE-v1"u8, .. suite, .. System.Text.Encoding.ASCII.GetBytes(label), .. ikm], salt);

    /// <summary>LabeledExpand(prk, label, info, L) = Expand(prk, I2OSP(L, 2) || "HPKE-v1" ||
    /// suite_id || label || info, L) (4).</summary>
    /// <param name="hash">The KDF's hash.</param>
    /// <param name="suite">suite_id.</param>
    /// <param name="prk">The PRK.</param>
    /// <param name="label">The label.</param>
    /// <param name="info">The info.</param>
    /// <param name="length">L.</param>
    /// <returns>L octets.</returns>
    internal static byte[] LabeledExpand(HashAlgorithmName hash, byte[] suite, byte[] prk, string label, byte[] info, int length) =>
        HKDF.Expand(hash, prk, length, [.. I2Osp((ulong)length, 2), .. "HPKE-v1"u8, .. suite, .. System.Text.Encoding.ASCII.GetBytes(label), .. info]);

    /// <summary>A NIST curve by kem_id.</summary>
    /// <param name="kem">0x0010, 0x0011, 0x0012.</param>
    /// <returns>The curve.</returns>
    private static ECCurve Curve(ushort kem) => kem switch
    {
        0x0010 => ECCurve.NamedCurves.nistP256,
        0x0011 => ECCurve.NamedCurves.nistP384,
        _ => ECCurve.NamedCurves.nistP521,
    };

    /// <summary>pk(sk), serialized (7.1.1): a NIST curve's 04 || x || y by .NET (which refuses a
    /// scalar 0 or n and over: null), X25519's and X448's by the library.</summary>
    /// <param name="kem">The KEM.</param>
    /// <param name="sk">The private key.</param>
    /// <returns>The public key, or null for a scalar out of range.</returns>
    internal static unsafe byte[]? PublicKey(Kem kem, byte[] sk)
    {
        if (kem.Mask == 0)
        {
            byte[] pk = new byte[kem.Npk];
            fixed (byte* s = sk, p = pk)
            {
                if (kem.Id == 0x0020)
                {
                    Native.X25519PublicKey(p, s);
                    return pk;
                }

                return Native.X448PublicKey(p, s) == 0 ? pk : null;
            }
        }

        try
        {
            using var key = ECDiffieHellman.Create();
            key.ImportParameters(new ECParameters { Curve = Curve(kem.Id), D = sk });
            ECParameters q = key.ExportParameters(false);
            return [0x04, .. q.Q.X!, .. q.Q.Y!];
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>DH(sk, pk) (4.1): a NIST curve's x-coordinate by .NET, X25519's and X448's by the
    /// library; null when the peer key does not validate (7.1.4: off the curve, or a zero
    /// X25519/X448 output).</summary>
    /// <param name="kem">The KEM.</param>
    /// <param name="sk">Our private key.</param>
    /// <param name="pk">The peer's public key, serialized.</param>
    /// <returns>The DH output, or null.</returns>
    internal static unsafe byte[]? Dh(Kem kem, byte[] sk, byte[] pk)
    {
        if (kem.Mask == 0)
        {
            byte[] dh = new byte[kem.Npk];
            fixed (byte* s = sk, p = pk, d = dh)
            {
                int answer = kem.Id == 0x0020 ? Native.X25519(d, s, p) : Native.X448(d, s, p);
                return answer == 0 ? dh : null;
            }
        }

        int half = (kem.Npk - 1) / 2;
        try
        {
            using var ours = ECDiffieHellman.Create();
            ours.ImportParameters(new ECParameters { Curve = Curve(kem.Id), D = sk });
            using var peer = ECDiffieHellman.Create();
            if (pk.Length != kem.Npk || pk[0] != 0x04)
            {
                return null;
            }

            peer.ImportParameters(new ECParameters { Curve = Curve(kem.Id), Q = new ECPoint { X = pk[1..(1 + half)], Y = pk[(1 + half)..] } });
            return ours.DeriveRawSecretAgreement(peer.PublicKey);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>DeriveKeyPair(ikm) (7.1.3).</summary>
    /// <param name="kem">The KEM.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <returns>(sk, pk).</returns>
    /// <exception cref="CryptographicException">DeriveKeyPairError: no candidate in 256.</exception>
    internal static (byte[] Sk, byte[] Pk) DeriveKeyPair(Kem kem, byte[] ikm)
    {
        byte[] suite = KemSuite(kem.Id);
        byte[] prk = LabeledExtract(kem.Hash, suite, [], "dkp_prk", ikm);
        if (kem.Mask == 0)
        {
            byte[] sk = LabeledExpand(kem.Hash, suite, prk, "sk", [], kem.Nsk);
            return (sk, PublicKey(kem, sk) ?? throw new CryptographicException("DeriveKeyPairError"));
        }

        for (int counter = 0; counter <= 255; counter++)
        {
            byte[] bytes = LabeledExpand(kem.Hash, suite, prk, "candidate", [(byte)counter], kem.Nsk);
            bytes[0] &= kem.Mask;
            if (PublicKey(kem, bytes) is byte[] pk)
            {
                return (bytes, pk);
            }
        }

        throw new CryptographicException("DeriveKeyPairError");
    }

    /// <summary>ExtractAndExpand(dh, kem_context) (4.1).</summary>
    /// <param name="kem">The KEM.</param>
    /// <param name="dh">The DH output(s).</param>
    /// <param name="context">kem_context.</param>
    /// <returns>shared_secret.</returns>
    private static byte[] ExtractAndExpand(Kem kem, byte[] dh, byte[] context)
    {
        byte[] suite = KemSuite(kem.Id);
        byte[] prk = LabeledExtract(kem.Hash, suite, [], "eae_prk", dh);
        return LabeledExpand(kem.Hash, suite, prk, "shared_secret", context, kem.Nsecret);
    }

    /// <summary>Encap / AuthEncap with a fixed ephemeral key (4.1, 5.1.3): the shared secret and
    /// enc; null when a key does not validate.</summary>
    /// <param name="kem">The KEM.</param>
    /// <param name="pkR">The recipient's public key.</param>
    /// <param name="ikmE">The ephemeral key's material.</param>
    /// <param name="skS">The sender's private key (auth modes), or null.</param>
    /// <returns>(shared_secret, enc), or null.</returns>
    internal static (byte[] Shared, byte[] Enc)? Encap(Kem kem, byte[] pkR, byte[] ikmE, byte[]? skS)
    {
        (byte[] skE, byte[] pkE) = DeriveKeyPair(kem, ikmE);
        byte[]? dh = Dh(kem, skE, pkR);
        if (dh is null)
        {
            return null;
        }

        byte[] context = [.. pkE, .. pkR];
        if (skS is not null)
        {
            byte[]? dh2 = Dh(kem, skS, pkR);
            byte[]? pkS = PublicKey(kem, skS);
            if (dh2 is null || pkS is null)
            {
                return null;
            }

            dh = [.. dh, .. dh2];
            context = [.. context, .. pkS];
        }

        return (ExtractAndExpand(kem, dh, context), pkE);
    }

    /// <summary>Decap / AuthDecap (4.1): the shared secret; null when a key does not validate.</summary>
    /// <param name="kem">The KEM.</param>
    /// <param name="enc">The encapsulated key.</param>
    /// <param name="skR">The recipient's private key.</param>
    /// <param name="pkS">The sender's public key (auth modes), or null.</param>
    /// <returns>shared_secret, or null.</returns>
    internal static byte[]? Decap(Kem kem, byte[] enc, byte[] skR, byte[]? pkS)
    {
        byte[]? dh = Dh(kem, skR, enc);
        byte[]? pkR = PublicKey(kem, skR);
        if (dh is null || pkR is null)
        {
            return null;
        }

        byte[] context = [.. enc, .. pkR];
        if (pkS is not null)
        {
            byte[]? dh2 = Dh(kem, skR, pkS);
            if (dh2 is null)
            {
                return null;
            }

            dh = [.. dh, .. dh2];
            context = [.. context, .. pkS];
        }

        return ExtractAndExpand(kem, dh, context);
    }

    /// <summary>A context's secrets (5.1): key and base_nonce (empty for export-only),
    /// exporter_secret.</summary>
    /// <param name="Key">key (Nk octets).</param>
    /// <param name="BaseNonce">base_nonce (12; empty for export-only).</param>
    /// <param name="ExporterSecret">exporter_secret (Nh).</param>
    internal sealed record Context(byte[] Key, byte[] BaseNonce, byte[] ExporterSecret);

    /// <summary>KeySchedule (5.1), its PSK inputs as given (the caller keeps VerifyPSKInputs'
    /// rules).</summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="kdf">kdf_id.</param>
    /// <param name="aead">aead_id.</param>
    /// <param name="mode">The mode.</param>
    /// <param name="shared">shared_secret.</param>
    /// <param name="info">info.</param>
    /// <param name="psk">psk ("" when none).</param>
    /// <param name="pskId">psk_id ("" when none).</param>
    /// <returns>The context's secrets.</returns>
    internal static Context KeySchedule(ushort kem, ushort kdf, ushort aead, byte mode, byte[] shared, byte[] info, byte[] psk, byte[] pskId)
    {
        HashAlgorithmName hash = KdfHash(kdf);
        byte[] suite = Suite(kem, kdf, aead);
        byte[] pskIdHash = LabeledExtract(hash, suite, [], "psk_id_hash", pskId);
        byte[] infoHash = LabeledExtract(hash, suite, [], "info_hash", info);
        byte[] context = [mode, .. pskIdHash, .. infoHash];
        byte[] secret = LabeledExtract(hash, suite, shared, "secret", psk);
        int nk = Nk(aead);
        byte[] key = nk == 0 ? [] : LabeledExpand(hash, suite, secret, "key", context, nk);
        byte[] nonce = nk == 0 ? [] : LabeledExpand(hash, suite, secret, "base_nonce", context, 12);
        return new Context(key, nonce, LabeledExpand(hash, suite, secret, "exp", context, Nh(hash)));
    }

    /// <summary>The nonce of a sequence number (5.2): base_nonce xor I2OSP(seq, 12).</summary>
    /// <param name="baseNonce">base_nonce.</param>
    /// <param name="sequence">seq.</param>
    /// <returns>The nonce.</returns>
    internal static byte[] Nonce(byte[] baseNonce, ulong sequence)
    {
        byte[] s = I2Osp(sequence, 12);
        byte[] n = new byte[12];
        for (int i = 0; i < 12; i++)
        {
            n[i] = (byte)(baseNonce[i] ^ s[i]);
        }

        return n;
    }

    /// <summary>Seal at a sequence number (5.2): the AEAD's ciphertext || tag.</summary>
    /// <param name="aead">aead_id (not export-only).</param>
    /// <param name="c">The context.</param>
    /// <param name="sequence">seq.</param>
    /// <param name="aad">The associated data.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <returns>ct.</returns>
    internal static byte[] Seal(ushort aead, Context c, ulong sequence, byte[] aad, byte[] plaintext)
    {
        byte[] ct = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        byte[] nonce = Nonce(c.BaseNonce, sequence);
        if (aead == 3)
        {
            using var chacha = new ChaCha20Poly1305(c.Key);
            chacha.Encrypt(nonce, plaintext, ct, tag, aad);
        }
        else
        {
            using var gcm = new AesGcm(c.Key, 16);
            gcm.Encrypt(nonce, plaintext, ct, tag, aad);
        }

        return [.. ct, .. tag];
    }

    /// <summary>Open at a sequence number (5.2).</summary>
    /// <param name="aead">aead_id (not export-only).</param>
    /// <param name="c">The context.</param>
    /// <param name="sequence">seq.</param>
    /// <param name="aad">The associated data.</param>
    /// <param name="ciphertext">ct (the tag last).</param>
    /// <returns>The plaintext, or null when the tag does not verify.</returns>
    internal static byte[]? Open(ushort aead, Context c, ulong sequence, byte[] aad, byte[] ciphertext)
    {
        byte[] pt = new byte[ciphertext.Length - 16];
        byte[] nonce = Nonce(c.BaseNonce, sequence);
        try
        {
            if (aead == 3)
            {
                using var chacha = new ChaCha20Poly1305(c.Key);
                chacha.Decrypt(nonce, ciphertext[..^16], ciphertext[^16..], pt, aad);
            }
            else
            {
                using var gcm = new AesGcm(c.Key, 16);
                gcm.Decrypt(nonce, ciphertext[..^16], ciphertext[^16..], pt, aad);
            }

            return pt;
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }
    }

    /// <summary>Export (5.3): LabeledExpand(exporter_secret, "sec", exporter_context, L).</summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="kdf">kdf_id.</param>
    /// <param name="aead">aead_id.</param>
    /// <param name="c">The context.</param>
    /// <param name="exporterContext">exporter_context.</param>
    /// <param name="length">L.</param>
    /// <returns>The exported secret.</returns>
    internal static byte[] Export(ushort kem, ushort kdf, ushort aead, Context c, byte[] exporterContext, int length) =>
        LabeledExpand(KdfHash(kdf), Suite(kem, kdf, aead), c.ExporterSecret, "sec", exporterContext, length);
}
