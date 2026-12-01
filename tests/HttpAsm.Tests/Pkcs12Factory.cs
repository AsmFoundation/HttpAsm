using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>The password-based encryptions a <see cref="Pkcs12Factory"/> file may carry.</summary>
internal enum Pbe
{
    /// <summary>PBES2 (RFC 8018 6.2): PBKDF2 under <see cref="Encryption.Prf"/>, <see cref="Encryption.Cipher"/>.</summary>
    Pbes2,

    /// <summary>pbeWithSHAAnd3-KeyTripleDES-CBC (RFC 7292 C).</summary>
    P12TripleDes,

    /// <summary>pbeWithSHAAnd2-KeyTripleDES-CBC.</summary>
    P12TwoKeyTripleDes,

    /// <summary>pbeWithSHAAnd128BitRC2-CBC.</summary>
    P12Rc2With128,

    /// <summary>pbewithSHAAnd40BitRC2-CBC.</summary>
    P12Rc2With40,

    /// <summary>pbeWithSHAAnd128BitRC4 (the library refuses RC4: random octets stand for the ciphertext).</summary>
    P12Rc4With128,

    /// <summary>pbeWithSHA1AndDES-CBC (RFC 8018 6.1, PBES1).</summary>
    Pbes1Sha1Des,

    /// <summary>pbeWithSHA1AndRC2-CBC (PBES1, 64 effective bits).</summary>
    Pbes1Sha1Rc2,

    /// <summary>pbeWithMD5AndDES-CBC (the library has no MD5: random octets stand for the ciphertext).</summary>
    Pbes1Md5Des,
}

/// <summary>One encryption's parameters.</summary>
/// <param name="Scheme">The scheme.</param>
/// <param name="Prf">PBES2's PRF hash id (1-7).</param>
/// <param name="Cipher">PBES2's cipher: "aes128", "aes192", "aes256", "des3", "des", "rc2".</param>
/// <param name="Iterations">The iteration count.</param>
/// <param name="KeyLength">PBKDF2's keyLength to write (null: absent; for RC2 also the key's octets).</param>
/// <param name="Rc2Version">RC2-CBC-Parameter's version (null: absent, 32 bits).</param>
/// <param name="PrfAbsent">Leave the PRF out (DEFAULT hmacWithSHA1: then <see cref="Prf"/> must be 1).</param>
/// <param name="CipherOid">A cipher identifier written instead (for refusals).</param>
/// <param name="OtherSource">Write the salt as otherSource (unsupported).</param>
/// <param name="IvLength">PBES2: an IV of this many octets written (the encryption keeps the block's: a malformed file).</param>
/// <param name="IterationsWritten">The iteration count written in the parameters instead of <see cref="Iterations"/>
/// (which the encryption still uses): a count no test could spend - 2^63 - 1 - for files the reader must refuse
/// on the count alone, before it derives anything. The ciphertext then matches no key the count names.</param>
internal sealed record Encryption(Pbe Scheme, int Prf = 3, string Cipher = "aes256", int Iterations = 2048, int? KeyLength = null,
    int? Rc2Version = 58, bool PrfAbsent = false, string? CipherOid = null, bool OtherSource = false, int? IvLength = null,
    long? IterationsWritten = null);

/// <summary>A MacData's parameters.</summary>
/// <param name="Pbmac1">RFC 9879's PBMAC1 instead of RFC 7292's HMAC.</param>
/// <param name="Hash">The HMAC's hash id (the legacy MAC's, PBMAC1's messageAuthScheme's).</param>
/// <param name="Iterations">The KDF's iterations.</param>
/// <param name="IterationsAbsent">Leave MacData's iterations out (DEFAULT 1).</param>
/// <param name="Prf">PBMAC1: PBKDF2's PRF hash id.</param>
/// <param name="KeyLength">PBMAC1: keyLength (null: absent).</param>
/// <param name="MacDataIterations">PBMAC1: the MacData iterations written (ignored by the reader).</param>
/// <param name="NullParameters">Write the digest algorithm's parameters as NULL (else absent).</param>
/// <param name="Wrong">Corrupt the MAC's value (a MAC that does not verify).</param>
/// <param name="Forged">Write random octets for the MAC instead of computing it - for files the reader must refuse
/// before it verifies anything (a count over the work limit), which the model would take long to MAC.</param>
/// <param name="IntegerParameters">The legacy digest algorithm's parameters an INTEGER (neither NULL nor absent).</param>
/// <param name="MacSalt">PBMAC1: MacData's macSalt written instead of PBKDF2's own salt (null: the same salt, as
/// OpenSSL writes it). The reader must ignore it (RFC 9879 4-2.1.3#1), so a file whose macSalt is any other value,
/// empty included, verifies alike - which a file repeating the KDF's salt there cannot show.</param>
/// <param name="KdfOid">PBMAC1: a keyDerivationFunc identifier written instead of PBKDF2's (for refusals: the MAC is
/// still computed with PBKDF2, so only the identifier differs).</param>
/// <param name="PrfOid">PBMAC1: PBKDF2's PRF identifier written instead of <see cref="Prf"/>'s (for refusals).</param>
/// <param name="SchemeOid">PBMAC1: a messageAuthScheme identifier written instead of <see cref="Hash"/>'s (for refusals).</param>
internal sealed record MacSpec(bool Pbmac1 = false, int Hash = 3, int Iterations = 2048, bool IterationsAbsent = false, int Prf = 3,
    int? KeyLength = 32, int MacDataIterations = 1, bool NullParameters = true, bool Wrong = false, bool Forged = false,
    bool IntegerParameters = false, byte[]? MacSalt = null, string? KdfOid = null, string? PrfOid = null, string? SchemeOid = null);

/// <summary>One SafeBag.</summary>
/// <param name="Kind">"key" (keyBag), "shrouded", "cert", "sdsi", "crl", "secret", "unknown", "nested".</param>
/// <param name="Value">The key's PrivateKeyInfo DER, a certificate's DER, a CRL's DER (others: anything).</param>
/// <param name="LocalKeyId">The localKeyId attribute's value (null: none).</param>
/// <param name="Shroud">A shrouded key's encryption.</param>
/// <param name="Nested">A safeContentsBag's bags.</param>
/// <param name="FriendlyName">A friendlyName attribute (null: none).</param>
internal sealed record Bag(string Kind, byte[]? Value = null, byte[]? LocalKeyId = null, Encryption? Shroud = null,
    IReadOnlyList<Bag>? Nested = null, string? FriendlyName = null);

/// <summary>One of the AuthenticatedSafe's ContentInfos.</summary>
/// <param name="Bags">Its SafeContents.</param>
/// <param name="Encrypt">An encryptedData's encryption (null: data, in the clear).</param>
/// <param name="Enveloped">An envelopedData instead (unsupported; its content any).</param>
/// <param name="Version">The EncryptedData's version written (RFC 5652 8: 0, or 2 with unprotectedAttrs).</param>
/// <param name="Unprotected">An unprotectedAttrs [1] written after the EncryptedContentInfo.</param>
/// <param name="EditPlain">A change made to the SafeContents' DER before it is encrypted (or wrapped as data): a
/// sweep's mutant, which then reaches the bag parser behind a decryption that succeeds and a MAC that verifies.</param>
internal sealed record Safe(IReadOnlyList<Bag> Bags, Encryption? Encrypt = null, bool Enveloped = false, int Version = 0, bool Unprotected = false,
    Func<byte[], byte[]>? EditPlain = null);

/// <summary>A whole PFX's shape.</summary>
/// <param name="Safes">The AuthenticatedSafe's ContentInfos.</param>
/// <param name="Mac">The MacData (null: none).</param>
/// <param name="Password">The password (UTF-8 for PBES2/PBES1/PBMAC1, its BMPString for RFC 7292's own).</param>
/// <param name="Ber">Encode in BER: indefinite lengths and OCTET STRINGs in segments (the MAC over the BER).</param>
/// <param name="SignedData">The authSafe as signedData (unsupported).</param>
/// <param name="Version">The PFX version written.</param>
/// <param name="EmptyAsNoOctets">An empty password's BMPString form as no octets at all (OpenSSL's NULL password) rather than
/// the terminator alone: the legacy MAC and the PKCS #12 PBEs alike.</param>
/// <param name="EditAuthSafe">A change made to the AuthenticatedSafe's DER before it is MACed and wrapped: a sweep's
/// mutant, which the MAC then covers (so the refusal is the structure's, not the MAC's).</param>
/// <param name="EditMacData">A change made to the MacData's DER before it is appended (MacData lies outside what the
/// MAC covers: its own parser's refusals).</param>
internal sealed record PfxSpec(IReadOnlyList<Safe> Safes, MacSpec? Mac, string Password, bool Ber = false, bool SignedData = false, int Version = 3,
    bool EmptyAsNoOctets = false, Func<byte[], byte[]>? EditAuthSafe = null, Func<byte[], byte[]>? EditMacData = null);

/// <summary>
/// PKCS #12 files made to order for Pkcs12Tests: any scheme, MAC, bag and encoding (BER included),
/// built from the RFCs with .NET's AES, 3DES and DES, the RC2 model of Rc2Tests, and
/// <see cref="Pkcs12Model"/>'s derivations - so every path of the reader meets a file whose content
/// is known octet for octet.
/// </summary>
internal static class Pkcs12Factory
{
    /// <summary>The ids of the identifiers written.</summary>
    private const string Data = "1.2.840.113549.1.7.1", SignedData = "1.2.840.113549.1.7.2", EnvelopedData = "1.2.840.113549.1.7.3",
        EncryptedData = "1.2.840.113549.1.7.6", BagTypes = "1.2.840.113549.1.12.10.1.", X509Certificate = "1.2.840.113549.1.9.22.1",
        SdsiCertificate = "1.2.840.113549.1.9.22.2", X509Crl = "1.2.840.113549.1.9.23.1", LocalKeyId = "1.2.840.113549.1.9.21",
        FriendlyName = "1.2.840.113549.1.9.20", Pbes2 = "1.2.840.113549.1.5.13", Pbkdf2 = "1.2.840.113549.1.5.12",
        Pbmac1 = "1.2.840.113549.1.5.14";

    /// <summary>The HMAC identifiers by hash id (RFC 8018 B.1).</summary>
    private static readonly string[] HmacOids =
        ["", "1.2.840.113549.2.7", "1.2.840.113549.2.8", "1.2.840.113549.2.9", "1.2.840.113549.2.10", "1.2.840.113549.2.11", "1.2.840.113549.2.12", "1.2.840.113549.2.13"];

    /// <summary>The digest identifiers by hash id (RFC 7292's MacData).</summary>
    private static readonly string[] DigestOids =
        ["", "1.3.14.3.2.26", "2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3", "2.16.840.1.101.3.4.2.5", "2.16.840.1.101.3.4.2.6"];

    /// <summary>Makes a PFX.</summary>
    /// <param name="spec">Its shape.</param>
    /// <param name="random">The salts' and IVs' source (a seeded one for repeatable files).</param>
    /// <returns>Its encoding.</returns>
    public static byte[] Make(PfxSpec spec, Random random)
    {
        // the AuthenticatedSafe: each ContentInfo, its SafeContents encrypted where asked
        var authSafe = new AsnWriter(AsnEncodingRules.DER);
        authSafe.PushSequence();
        foreach (Safe safe in spec.Safes)
        {
            byte[] plain = SafeContents(safe.Bags, spec, random);
            if (safe.EditPlain is { } edit)
            {
                plain = edit(plain);                    // (a sweep's mutant: encrypted and MACed as it is)
            }

            byte[] contents = Encode(plain, spec.Ber, random);
            authSafe.PushSequence();
            if (safe.Enveloped)
            {
                authSafe.WriteObjectIdentifier(EnvelopedData);
                authSafe.PushSequence(Context(0));
                authSafe.WriteEncodedValue(Der(w => { w.PushSequence(); w.WriteInteger(0); w.PopSequence(); }));
                authSafe.PopSequence(Context(0));
            }
            else if (safe.Encrypt is { } encryption)
            {
                (byte[] algorithm, byte[] ciphertext) = Encrypt(encryption, spec.Password, contents, random, spec.EmptyAsNoOctets);
                authSafe.WriteObjectIdentifier(EncryptedData);
                authSafe.PushSequence(Context(0));
                // (DER here: under Ber the whole AuthenticatedSafe is re-encoded below, this inside it)
                authSafe.WriteEncodedValue(Der(w =>
                {
                    w.PushSequence();
                    w.WriteInteger(safe.Version);
                    w.PushSequence();
                    w.WriteObjectIdentifier(Data);
                    w.WriteEncodedValue(algorithm);
                    w.WriteOctetString(ciphertext, new Asn1Tag(TagClass.ContextSpecific, 0));
                    w.PopSequence();
                    if (safe.Unprotected)
                    {
                        // unprotectedAttrs [1] IMPLICIT SET OF Attribute: one attribute of one value
                        w.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 1));
                        w.PushSequence();
                        w.WriteObjectIdentifier("1.2.3.4");
                        w.PushSetOf();
                        w.WriteNull();
                        w.PopSetOf();
                        w.PopSequence();
                        w.PopSetOf(new Asn1Tag(TagClass.ContextSpecific, 1));
                    }

                    w.PopSequence();
                }));
                authSafe.PopSequence(Context(0));
            }
            else
            {
                authSafe.WriteObjectIdentifier(Data);
                authSafe.PushSequence(Context(0));
                authSafe.WriteOctetString(contents);
                authSafe.PopSequence(Context(0));
            }

            authSafe.PopSequence();
        }

        authSafe.PopSequence();
        byte[] authSafeDer = authSafe.Encode();
        if (spec.EditAuthSafe is { } editAuthSafe)
        {
            authSafeDer = editAuthSafe(authSafeDer);    // (before the MAC: the mutant is what it covers)
        }

        byte[] value = Encode(authSafeDer, spec.Ber, random);

        var pfx = new AsnWriter(AsnEncodingRules.DER);
        pfx.PushSequence();
        pfx.WriteInteger(spec.Version);
        pfx.PushSequence();
        pfx.WriteObjectIdentifier(spec.SignedData ? SignedData : Data);
        pfx.PushSequence(Context(0));
        pfx.WriteOctetString(value);
        pfx.PopSequence(Context(0));
        pfx.PopSequence();
        byte[]? editedMacData = null;
        if (spec.Mac is { } mac)
        {
            byte[] macData = MacData(mac, spec.Password, value, random, spec.EmptyAsNoOctets);
            if (spec.EditMacData is { } editMacData)
            {
                editedMacData = editMacData(macData);   // (spliced in below: a mutant need not be one element)
            }
            else
            {
                pfx.WriteEncodedValue(macData);
            }
        }

        pfx.PopSequence();
        byte[] whole = pfx.Encode();
        if (editedMacData is not null)
        {
            // the mutant's octets after the PFX's version and authSafe, whatever they are (none, two
            // elements, an element followed by more), the outer SEQUENCE's length re-encoded around them
            AsnReader fields = new AsnReader(whole, AsnEncodingRules.DER).ReadSequence();
            byte[] contents = [.. fields.ReadEncodedValue().Span, .. fields.ReadEncodedValue().Span, .. editedMacData];
            whole = [0x30, .. DerLength(contents.Length), .. contents];
        }

        return Encode(whole, spec.Ber, random);
    }

    /// <summary>DER's length octets for a count: the short form below 128, else the long form in the fewest octets.</summary>
    /// <param name="n">The contents' octets.</param>
    /// <returns>The length octets.</returns>
    private static byte[] DerLength(int n)
    {
        if (n < 0x80)
        {
            return [(byte)n];
        }

        byte[] bigEndian = [.. BitConverter.GetBytes(n).Reverse().SkipWhile(b => b == 0)];
        return [(byte)(0x80 | bigEndian.Length), .. bigEndian];
    }

    /// <summary>A SafeContents' DER.</summary>
    /// <param name="bags">Its bags.</param>
    /// <param name="spec">The file (its password, for shrouded keys).</param>
    /// <param name="random">Salts and IVs.</param>
    /// <returns>The encoding.</returns>
    /// <exception cref="ArgumentException">A bag kind the factory does not know.</exception>
    private static byte[] SafeContents(IReadOnlyList<Bag> bags, PfxSpec spec, Random random) => Der(w =>
    {
        w.PushSequence();
        foreach (Bag bag in bags)
        {
            w.PushSequence();
            (string id, byte[] value) = bag.Kind switch
            {
                "key" => (BagTypes + "1", bag.Value!),
                "shrouded" => (BagTypes + "2", Shroud(bag, spec, random)),
                "cert" => (BagTypes + "3", CertBag(X509Certificate, Der(x => x.WriteOctetString(bag.Value!)))),
                "sdsi" => (BagTypes + "3", CertBag(SdsiCertificate, Der(x => x.WriteCharacterString(UniversalTagNumber.IA5String, "sdsi")))),
                "crl" => (BagTypes + "4", CertBag(X509Crl, Der(x => x.WriteOctetString(bag.Value ?? [0x30, 0x00])))),
                "secret" => (BagTypes + "5", CertBag("1.2.3.4", Der(x => x.WriteOctetString([1, 2, 3])))),
                "unknown" => ("1.2.840.113549.1.12.10.1.99", Der(x => x.WriteNull())),
                "nested" => (BagTypes + "6", SafeContents(bag.Nested!, spec, random)),
                _ => throw new ArgumentException($"bag kind {bag.Kind}"),
            };
            w.WriteObjectIdentifier(id);
            w.PushSequence(Context(0));
            w.WriteEncodedValue(value);
            w.PopSequence(Context(0));
            if (bag.LocalKeyId is not null || bag.FriendlyName is not null)
            {
                w.PushSetOf();
                if (bag.FriendlyName is { } name)
                {
                    w.PushSequence();
                    w.WriteObjectIdentifier(FriendlyName);
                    w.PushSetOf();
                    w.WriteCharacterString(UniversalTagNumber.BMPString, name);
                    w.PopSetOf();
                    w.PopSequence();
                }

                if (bag.LocalKeyId is { } id2)
                {
                    w.PushSequence();
                    w.WriteObjectIdentifier(LocalKeyId);
                    w.PushSetOf();
                    w.WriteOctetString(id2);
                    w.PopSetOf();
                    w.PopSequence();
                }

                w.PopSetOf();
            }

            w.PopSequence();
        }

        w.PopSequence();
    });

    /// <summary>A CertBag (or CRLBag, SecretBag: the same shape) of one type and value.</summary>
    /// <param name="type">The type's identifier.</param>
    /// <param name="value">The value's DER (inside [0] EXPLICIT).</param>
    /// <returns>Its DER.</returns>
    private static byte[] CertBag(string type, byte[] value) => Der(w =>
    {
        w.PushSequence();
        w.WriteObjectIdentifier(type);
        w.PushSequence(Context(0));
        w.WriteEncodedValue(value);
        w.PopSequence(Context(0));
        w.PopSequence();
    });

    /// <summary>A pkcs8ShroudedKeyBag's EncryptedPrivateKeyInfo.</summary>
    /// <param name="bag">The bag (its key's PrivateKeyInfo, its encryption).</param>
    /// <param name="spec">The file.</param>
    /// <param name="random">Salts and IVs.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Shroud(Bag bag, PfxSpec spec, Random random)
    {
        (byte[] algorithm, byte[] ciphertext) = Encrypt(bag.Shroud!, spec.Password, bag.Value!, random, spec.EmptyAsNoOctets);
        return EncryptedPrivateKeyInfo(algorithm, ciphertext);
    }

    /// <summary>An EncryptedPrivateKeyInfo of an algorithm and its ciphertext (RFC 5958 3).</summary>
    /// <param name="algorithm">The AlgorithmIdentifier's DER.</param>
    /// <param name="ciphertext">The encrypted PrivateKeyInfo.</param>
    /// <returns>Its DER.</returns>
    public static byte[] EncryptedPrivateKeyInfo(byte[] algorithm, byte[] ciphertext) => Der(w =>
    {
        w.PushSequence();
        w.WriteEncodedValue(algorithm);
        w.WriteOctetString(ciphertext);
        w.PopSequence();
    });

    /// <summary>Encrypts with a scheme: its AlgorithmIdentifier and the ciphertext.</summary>
    /// <param name="e">The scheme and its parameters.</param>
    /// <param name="password">The password text.</param>
    /// <param name="plaintext">What is encrypted.</param>
    /// <param name="random">The salt's and IV's source.</param>
    /// <param name="emptyAsNoOctets">An empty password's BMPString as no octets (else the terminator alone).</param>
    /// <returns>The AlgorithmIdentifier's DER, the ciphertext.</returns>
    /// <exception cref="ArgumentException">A PBES2 cipher name the factory does not know.</exception>
    public static (byte[] Algorithm, byte[] Ciphertext) Encrypt(Encryption e, string password, byte[] plaintext, Random random, bool emptyAsNoOctets = false)
    {
        byte[] salt = new byte[e.Scheme is Pbe.Pbes1Sha1Des or Pbe.Pbes1Sha1Rc2 or Pbe.Pbes1Md5Des ? 8 : 16];
        random.NextBytes(salt);
        byte[] utf8 = Encoding.UTF8.GetBytes(password), bmp = password.Length == 0 ? (emptyAsNoOctets ? [] : [0, 0]) : Pkcs12Model.Bmp(password);
        switch (e.Scheme)
        {
            case Pbe.Pbes2:
            {
                (string oid, int keyLength, int block) = e.Cipher switch
                {
                    "aes128" => ("2.16.840.1.101.3.4.1.2", 16, 16),
                    "aes192" => ("2.16.840.1.101.3.4.1.22", 24, 16),
                    "aes256" => ("2.16.840.1.101.3.4.1.42", 32, 16),
                    "des3" => ("1.2.840.113549.3.7", 24, 8),
                    "des" => ("1.3.14.3.2.7", 8, 8),
                    "rc2" => ("1.2.840.113549.3.2", e.KeyLength ?? 16, 8),
                    _ => throw new ArgumentException($"cipher {e.Cipher}"),
                };
                byte[] iv = new byte[block];
                random.NextBytes(iv);
                // (a PRF of no RFC 8018 list is written for a refusal: the octets under it derived by SHA-256)
                byte[] key = Pkcs12Model.Pbkdf2(e.Prf is >= 1 and <= 7 ? e.Prf : Abi.HashSha256, utf8, salt, e.Iterations, keyLength);
                int rc2Bits = e.Rc2Version switch { null => 32, 160 => 40, 120 => 64, 58 => 128, int v => v };
                byte[] ciphertext = Cbc(e.Cipher, key, iv, plaintext, rc2Bits);
                byte[] algorithm = Der(w =>
                {
                    w.PushSequence();
                    w.WriteObjectIdentifier(Pbes2);
                    w.PushSequence();
                    w.PushSequence();
                    w.WriteObjectIdentifier(Pbkdf2);
                    w.PushSequence();
                    if (e.OtherSource)
                    {
                        w.PushSequence();
                        w.WriteObjectIdentifier("1.2.840.113549.1.5.12.1");
                        w.PopSequence();
                    }
                    else
                    {
                        w.WriteOctetString(salt);
                    }

                    w.WriteInteger(e.IterationsWritten ?? e.Iterations);
                    if (e.KeyLength is { } kl)
                    {
                        w.WriteInteger(kl);
                    }

                    if (!e.PrfAbsent)
                    {
                        w.PushSequence();
                        w.WriteObjectIdentifier(e.Prf is >= 1 and <= 7 ? HmacOids[e.Prf] : "1.2.840.113549.2.5");
                        w.WriteNull();
                        w.PopSequence();
                    }

                    w.PopSequence();
                    w.PopSequence();
                    w.PushSequence();
                    w.WriteObjectIdentifier(e.CipherOid ?? oid);
                    if (e.Cipher == "rc2")
                    {
                        w.PushSequence();
                        if (e.Rc2Version is { } version)
                        {
                            w.WriteInteger(version);
                        }

                        w.WriteOctetString(iv);
                        w.PopSequence();
                    }
                    else
                    {
                        w.WriteOctetString(e.IvLength is { } ivLength ? iv.Concat(new byte[16]).Take(ivLength).ToArray() : iv);
                    }

                    w.PopSequence();
                    w.PopSequence();
                    w.PopSequence();
                });
                return (algorithm, ciphertext);
            }

            case Pbe.P12TripleDes or Pbe.P12TwoKeyTripleDes or Pbe.P12Rc2With128 or Pbe.P12Rc2With40 or Pbe.P12Rc4With128:
            {
                (int number, int keyLength) = e.Scheme switch
                {
                    Pbe.P12TripleDes => (3, 24),
                    Pbe.P12TwoKeyTripleDes => (4, 16),
                    Pbe.P12Rc2With128 => (5, 16),
                    Pbe.P12Rc2With40 => (6, 5),
                    _ => (1, 16),
                };
                byte[] key = Pkcs12Model.Kdf(Abi.HashSha1, 1, bmp, salt, e.Iterations, keyLength);
                byte[] iv = Pkcs12Model.Kdf(Abi.HashSha1, 2, bmp, salt, e.Iterations, 8);
                byte[] ciphertext = e.Scheme switch
                {
                    Pbe.P12TripleDes => Cbc("des3", key, iv, plaintext, 0),
                    Pbe.P12TwoKeyTripleDes => Cbc("des3", [.. key, .. key[..8]], iv, plaintext, 0),
                    Pbe.P12Rc2With128 => Cbc("rc2", key, iv, plaintext, 128),
                    Pbe.P12Rc2With40 => Cbc("rc2", key, iv, plaintext, 40),
                    _ => RandomCiphertext(plaintext.Length, random),
                };
                byte[] algorithm = Der(w =>
                {
                    w.PushSequence();
                    w.WriteObjectIdentifier("1.2.840.113549.1.12.1." + number);
                    w.PushSequence();
                    w.WriteOctetString(salt);
                    w.WriteInteger(e.IterationsWritten ?? e.Iterations);
                    w.PopSequence();
                    w.PopSequence();
                });
                return (algorithm, ciphertext);
            }

            default:
            {
                byte[] dk = Pkcs12Model.Pbkdf1(utf8, salt, e.Iterations);
                byte[] ciphertext = e.Scheme switch
                {
                    Pbe.Pbes1Sha1Des => Cbc("des", dk[..8], dk[8..16], plaintext, 0),
                    Pbe.Pbes1Sha1Rc2 => Cbc("rc2", dk[..8], dk[8..16], plaintext, 64),
                    _ => RandomCiphertext(plaintext.Length, random),
                };
                string oid = e.Scheme switch { Pbe.Pbes1Sha1Des => "1.2.840.113549.1.5.10", Pbe.Pbes1Sha1Rc2 => "1.2.840.113549.1.5.11", _ => "1.2.840.113549.1.5.3" };
                byte[] algorithm = Der(w =>
                {
                    w.PushSequence();
                    w.WriteObjectIdentifier(oid);
                    w.PushSequence();
                    w.WriteOctetString(salt);
                    w.WriteInteger(e.IterationsWritten ?? e.Iterations);
                    w.PopSequence();
                    w.PopSequence();
                });
                return (algorithm, ciphertext);
            }
        }
    }

    /// <summary>CBC with PKCS #7 padding under a cipher.</summary>
    /// <param name="cipher">"aes128", "aes192", "aes256", "des3", "des", "rc2".</param>
    /// <param name="key">The key.</param>
    /// <param name="iv">The IV.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <param name="rc2Bits">RC2's effective bits.</param>
    /// <returns>The ciphertext.</returns>
    private static byte[] Cbc(string cipher, byte[] key, byte[] iv, byte[] plaintext, int rc2Bits)
    {
        switch (cipher)
        {
            case "aes128" or "aes192" or "aes256":
            {
                using var aes = Aes.Create();
                aes.Key = key;
                return aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
            }

            case "des3":
            {
                using var des3 = TripleDES.Create();
                des3.Key = key;
                return des3.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
            }

            case "des":
            {
                using var des = DES.Create();
                des.Key = key;
                return des.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
            }

            default:
            {
                var rc2 = new Rc2Model(key, rc2Bits);
                int pad = 8 - (plaintext.Length % 8);
                byte[] padded = [.. plaintext, .. Enumerable.Repeat((byte)pad, pad)];
                byte[] previous = iv, output = new byte[padded.Length];
                for (int b = 0; b < padded.Length; b += 8)
                {
                    byte[] block = new byte[8];
                    for (int k = 0; k < 8; k++)
                    {
                        block[k] = (byte)(padded[b + k] ^ previous[k]);
                    }

                    previous = rc2.EncryptBlock(block);
                    previous.CopyTo(output, b);
                }

                return output;
            }
        }
    }

    /// <summary>Random octets standing for a MAC (<see cref="MacSpec.Forged"/>).</summary>
    /// <param name="length">The digest's octets.</param>
    /// <param name="random">The source.</param>
    /// <returns>The stand-in.</returns>
    private static byte[] RandomDigest(int length, Random random)
    {
        byte[] r = new byte[length];
        random.NextBytes(r);
        return r;
    }

    /// <summary>Random octets in whole 8-octet blocks (a cipher the library refuses never decrypts them).</summary>
    /// <param name="length">The plaintext's octets.</param>
    /// <param name="random">The source.</param>
    /// <returns>The stand-in.</returns>
    private static byte[] RandomCiphertext(int length, Random random)
    {
        byte[] r = new byte[(length / 8 * 8) + 8];
        random.NextBytes(r);
        return r;
    }

    /// <summary>A MacData over the authSafe's value.</summary>
    /// <param name="mac">Its shape.</param>
    /// <param name="password">The password.</param>
    /// <param name="value">The octets MACed.</param>
    /// <param name="random">The salt's source.</param>
    /// <param name="emptyAsNoOctets">An empty password's BMPString as no octets (else the terminator alone).</param>
    /// <returns>Its DER.</returns>
    private static byte[] MacData(MacSpec mac, string password, byte[] value, Random random, bool emptyAsNoOctets)
    {
        byte[] salt = new byte[20];
        random.NextBytes(salt);
        byte[] digest;
        byte[] algorithm;
        if (mac.Pbmac1)
        {
            digest = mac.Forged ? RandomDigest(Pkcs12Model.HashOf(mac.Hash).U, random)
                : Pkcs12Model.Hmac(mac.Hash, Pkcs12Model.Pbkdf2(mac.Prf, Encoding.UTF8.GetBytes(password), salt, mac.Iterations, mac.KeyLength ?? 32), value);
            algorithm = Der(w =>
            {
                w.PushSequence();
                w.WriteObjectIdentifier(Pbmac1);
                w.PushSequence();
                w.PushSequence();
                w.WriteObjectIdentifier(mac.KdfOid ?? Pbkdf2);
                w.PushSequence();
                w.WriteOctetString(salt);
                w.WriteInteger(mac.Iterations);
                if (mac.KeyLength is { } kl)
                {
                    w.WriteInteger(kl);
                }

                w.PushSequence();
                w.WriteObjectIdentifier(mac.PrfOid ?? HmacOids[mac.Prf]);
                w.WriteNull();
                w.PopSequence();
                w.PopSequence();
                w.PopSequence();
                w.PushSequence();
                w.WriteObjectIdentifier(mac.SchemeOid ?? HmacOids[mac.Hash]);
                w.WriteNull();
                w.PopSequence();
                w.PopSequence();
                w.PopSequence();
            });
        }
        else
        {
            byte[] bmp = password.Length == 0 ? (emptyAsNoOctets ? [] : [0, 0]) : Pkcs12Model.Bmp(password);
            int u = Pkcs12Model.HashOf(mac.Hash).U;
            digest = mac.Forged ? RandomDigest(u, random)
                : Pkcs12Model.Hmac(mac.Hash, Pkcs12Model.Kdf(mac.Hash, 3, bmp, salt, mac.IterationsAbsent ? 1 : mac.Iterations, u), value);
            algorithm = Der(w =>
            {
                w.PushSequence();
                w.WriteObjectIdentifier(DigestOids[mac.Hash]);
                if (mac.IntegerParameters)
                {
                    w.WriteInteger(0);
                }
                else if (mac.NullParameters)
                {
                    w.WriteNull();
                }

                w.PopSequence();
            });
        }

        if (mac.Wrong)
        {
            digest[^1] ^= 1;
        }

        return Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.WriteEncodedValue(algorithm);
            w.WriteOctetString(digest);
            w.PopSequence();
            w.WriteOctetString(mac.Pbmac1 && mac.MacSalt is { } macSalt ? macSalt : salt);   // (PBMAC1: ignored by readers)
            if (mac.Pbmac1)
            {
                w.WriteInteger(mac.MacDataIterations);
            }
            else if (!mac.IterationsAbsent)
            {
                w.WriteInteger(mac.Iterations);
            }

            w.PopSequence();
        });
    }

    /// <summary>DER, or BER when asked (<see cref="Ber"/>).</summary>
    /// <param name="der">The DER.</param>
    /// <param name="ber">Whether to re-encode it.</param>
    /// <param name="random">The segments' sizes.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Encode(byte[] der, bool ber, Random random) => ber ? Ber(der, random) : der;

    /// <summary>
    /// DER re-encoded as BER every sender may write: every constructed element of indefinite length
    /// (its end-of-contents after it), every OCTET STRING of 2 octets or more - and an implicit [0]
    /// primitive (encryptedContent) - in BER's constructed form, its value in segments of 1 to 7
    /// octets. Values are unchanged (a MAC or a ciphertext over a value still holds).
    /// </summary>
    /// <param name="der">One or more DER elements.</param>
    /// <param name="random">The segments' sizes.</param>
    /// <returns>The BER encoding.</returns>
    public static byte[] Ber(byte[] der, Random random)
    {
        var output = new List<byte>();
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        while (reader.HasData)
        {
            ReadOnlyMemory<byte> element = reader.ReadEncodedValue();
            BerElement(element.Span, output, random);
        }

        return [.. output];
    }

    /// <summary>One element's BER (<see cref="Ber"/>).</summary>
    /// <param name="element">Its DER.</param>
    /// <param name="output">Where it goes.</param>
    /// <param name="random">The segments' sizes.</param>
    private static void BerElement(ReadOnlySpan<byte> element, List<byte> output, Random random)
    {
        Asn1Tag tag = Asn1Tag.Decode(element, out int tagLength);
        AsnDecoder.ReadEncodedValue(element, AsnEncodingRules.DER, out int contentOffset, out int contentLength, out _);
        ReadOnlySpan<byte> content = element.Slice(contentOffset, contentLength);
        bool octets = (tag.TagClass == TagClass.Universal && tag.TagValue == 4) || (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 0);
        if (!tag.IsConstructed && octets && content.Length >= 2)
        {
            output.Add((byte)(element[0] | 0x20));                          // the same tag, constructed
            output.Add(0x80);
            for (int at = 0; at < content.Length;)
            {
                int n = Math.Min(random.Next(1, 8), content.Length - at);
                output.Add(0x04);
                output.Add((byte)n);
                output.AddRange(content.Slice(at, n).ToArray());
                at += n;
            }

            output.Add(0);
            output.Add(0);
            return;
        }

        if (!tag.IsConstructed)
        {
            output.AddRange(element.ToArray());
            return;
        }

        output.AddRange(element[..tagLength].ToArray());
        output.Add(0x80);
        byte[] inner = content.ToArray();
        var reader = new AsnReader(inner, AsnEncodingRules.BER);
        while (reader.HasData)
        {
            BerElement(reader.ReadEncodedValue().Span, output, random);
        }

        output.Add(0);
        output.Add(0);
    }

    /// <summary>A context-specific tag, constructed.</summary>
    /// <param name="n">Its number.</param>
    /// <returns>The tag.</returns>
    private static Asn1Tag Context(int n) => new(TagClass.ContextSpecific, n, isConstructed: true);

    /// <summary>The DER of what a step writes.</summary>
    /// <param name="write">The writes.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Der(Action<AsnWriter> write)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        write(w);
        return w.Encode();
    }
}
