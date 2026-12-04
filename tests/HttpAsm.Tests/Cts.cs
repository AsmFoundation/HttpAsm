using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// Certificate Transparency's wire formats for the tests (M3 step 8a: RFC 6962 3.2-3.3, RFC 9162 4.5-4.8), written here
/// independently of the library: the entries an SCT stands for, SCTs signed over them by test logs, the lists that carry
/// SCTs, and the precertificate/certificate pairs whose embedded SCTs a log signed before the certificate existed. The
/// library rebuilds each entry from the certificate alone; these build it from the parts the issuance had, so an SCT
/// verifies only when both agree to the octet.
/// </summary>
internal static class Cts
{
    /// <summary>RFC 6962 3.3's SCT list extension (1.3.6.1.4.1.11129.2.4.2).</summary>
    internal const string SctListOid = "1.3.6.1.4.1.11129.2.4.2";

    /// <summary>RFC 9162 7.1.2's Transparency Information extension (1.3.101.75).</summary>
    internal const string TransparencyOid = "1.3.101.75";

    /// <summary>A log's key kind for the tests.</summary>
    internal enum LogKind
    {
        /// <summary>ECDSA on P-256 (v1 and v2).</summary>
        P256,

        /// <summary>RSA of 2,048 bits (v1).</summary>
        Rsa2048,

        /// <summary>RSA of 1,024 bits: too small for a log (httpasm_ct_log_init refuses it).</summary>
        Rsa1024,

        /// <summary>ECDSA on P-384: no log signs with it (refused).</summary>
        P384,

        /// <summary>Ed25519 (v2 only), signed by the library's own Ed25519 (RFC 8032's vectors prove it elsewhere: .NET
        /// has none).</summary>
        Ed25519,
    }

    /// <summary>A test log: its key, its SubjectPublicKeyInfo, its v1 id, and a signer of its kind.</summary>
    internal sealed unsafe class TestLog : IDisposable
    {
        /// <summary>The Ed25519 key's seed (fixed: the tests' octets are the same on every run).</summary>
        private readonly byte[] seed = [.. Enumerable.Range(0x40, 32).Select(i => (byte)i)];

        /// <summary>The ECDSA key, for the P-256 and P-384 kinds.</summary>
        private readonly ECDsa? ec;

        /// <summary>The RSA key, for the RSA kinds.</summary>
        private readonly RSA? rsa;

        /// <summary>Makes a log of a kind.</summary>
        /// <param name="kind">Its key's kind.</param>
        public TestLog(LogKind kind)
        {
            Kind = kind;
            switch (kind)
            {
                case LogKind.P256:
                    ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                    Spki = ec.ExportSubjectPublicKeyInfo();
                    break;
                case LogKind.P384:
                    ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                    Spki = ec.ExportSubjectPublicKeyInfo();
                    break;
                case LogKind.Rsa2048:
                case LogKind.Rsa1024:
                    rsa = RSA.Create(kind == LogKind.Rsa2048 ? 2048 : 1024);
                    Spki = rsa.ExportSubjectPublicKeyInfo();
                    break;
                default:
                    byte[] point = new byte[32];
                    fixed (byte* a = point)
                    fixed (byte* s = seed)
                    {
                        Native.Ed25519PublicKey(a, s);
                    }

                    // SubjectPublicKeyInfo { AlgorithmIdentifier { id-Ed25519 }, BIT STRING { 0 unused bits, A } }
                    Spki = [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00, .. point];
                    break;
            }

            Id = SHA256.HashData(Spki);
        }

        /// <summary>Its key's kind.</summary>
        public LogKind Kind { get; }

        /// <summary>Its SubjectPublicKeyInfo DER.</summary>
        public byte[] Spki { get; }

        /// <summary>Its v1 id: SHA-256 of <see cref="Spki"/>.</summary>
        public byte[] Id { get; }

        /// <summary>The v1 SignatureAndHashAlgorithm it signs under: 0x0403 for ECDSA, 0x0401 for RSA (0 for Ed25519: v2
        /// SCTs carry none).</summary>
        public ushort Algorithm => Kind switch
        {
            LogKind.P256 or LogKind.P384 => 0x0403,
            LogKind.Rsa2048 or LogKind.Rsa1024 => 0x0401,
            _ => 0,
        };

        /// <summary>Signs octets as the log signs an entry: ECDSA with SHA-256 as an Ecdsa-Sig-Value's DER,
        /// RSASSA-PKCS1-v1_5 with SHA-256, or pure Ed25519.</summary>
        /// <param name="data">The entry.</param>
        /// <returns>The signature.</returns>
        public byte[] Sign(byte[] data)
        {
            if (ec is not null)
            {
                return ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }

            if (rsa is not null)
            {
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            Ed25519PrivateKey key;
            byte[] signature = new byte[64];
            fixed (byte* s = seed)
            fixed (byte* d = data)
            fixed (byte* o = signature)
            {
                Native.Ed25519PrivateKeyInit(&key, s);
                Native.Ed25519Sign(o, &key, d, (nuint)data.Length);
            }

            return signature;
        }

        /// <summary>Disposes the keys.</summary>
        public void Dispose()
        {
            ec?.Dispose();
            rsa?.Dispose();
        }
    }

    /// <summary>A big-endian length of n octets.</summary>
    /// <param name="value">The length.</param>
    /// <param name="octets">2 or 3.</param>
    /// <returns>Its octets.</returns>
    internal static byte[] Length(int value, int octets) =>
        octets == 2 ? [(byte)(value >> 8), (byte)value] : [(byte)(value >> 16), (byte)(value >> 8), (byte)value];

    /// <summary>A timestamp's 8 octets, big-endian.</summary>
    /// <param name="milliseconds">Milliseconds since 1970.</param>
    /// <returns>Its octets.</returns>
    internal static byte[] Stamp(ulong milliseconds)
    {
        byte[] octets = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(octets, milliseconds);
        return octets;
    }

    /// <summary>RFC 6962 3.2's signed structure for an x509_entry: version 0, certificate_timestamp, the timestamp, entry
    /// type 0, the certificate as an ASN.1Cert, the CtExtensions.</summary>
    /// <param name="timestamp">The SCT's timestamp (ms).</param>
    /// <param name="certificate">The certificate's DER.</param>
    /// <param name="extensions">The SCT's extensions.</param>
    /// <returns>The octets the log signs.</returns>
    internal static byte[] V1X509Entry(ulong timestamp, byte[] certificate, byte[] extensions) =>
        [0, 0, .. Stamp(timestamp), 0, 0, .. Length(certificate.Length, 3), .. certificate, .. Length(extensions.Length, 2), .. extensions];

    /// <summary>RFC 6962 3.2's signed structure for a precert_entry: entry type 1, SHA-256 of the issuer's key, the
    /// precertificate's TBSCertificate.</summary>
    /// <param name="timestamp">The SCT's timestamp (ms).</param>
    /// <param name="issuerSpki">The issuer's SubjectPublicKeyInfo DER.</param>
    /// <param name="tbs">The precertificate's TBSCertificate DER.</param>
    /// <param name="extensions">The SCT's extensions.</param>
    /// <returns>The octets the log signs.</returns>
    internal static byte[] V1PrecertEntry(ulong timestamp, byte[] issuerSpki, byte[] tbs, byte[] extensions) =>
        [0, 0, .. Stamp(timestamp), 0, 1, .. SHA256.HashData(issuerSpki), .. Length(tbs.Length, 3), .. tbs, .. Length(extensions.Length, 2),
            .. extensions];

    /// <summary>RFC 9162 4.7's TransItem a v2 SCT signs: x509_entry_v2 (01 00) or precert_entry_v2 (01 01), then the
    /// TimestampedCertificateEntryDataV2 - timestamp, issuer_key_hash (1-octet length), TBSCertificate, sct_extensions.</summary>
    /// <param name="precert">A precert entry.</param>
    /// <param name="timestamp">The SCT's timestamp (ms).</param>
    /// <param name="issuerSpki">The issuer's SubjectPublicKeyInfo DER.</param>
    /// <param name="tbs">The TBSCertificate: the certificate's own, or the precertificate's.</param>
    /// <param name="extensions">The SCT's extensions.</param>
    /// <returns>The octets the log signs.</returns>
    internal static byte[] V2Entry(bool precert, ulong timestamp, byte[] issuerSpki, byte[] tbs, byte[] extensions) =>
        [1, (byte)(precert ? 1 : 0), .. Stamp(timestamp), 32, .. SHA256.HashData(issuerSpki), .. Length(tbs.Length, 3), .. tbs,
            .. Length(extensions.Length, 2), .. extensions];

    /// <summary>A v1 SCT (6962 3.2) a log signed over an entry.</summary>
    /// <param name="log">The log.</param>
    /// <param name="timestamp">Its timestamp (ms).</param>
    /// <param name="entry">The entry it signs (<see cref="V1X509Entry"/>, <see cref="V1PrecertEntry"/>).</param>
    /// <param name="extensions">Its extensions (the entry carries them too).</param>
    /// <param name="algorithm">The SignatureAndHashAlgorithm written (default the log's).</param>
    /// <returns>The SCT's octets.</returns>
    internal static byte[] V1Sct(TestLog log, ulong timestamp, byte[] entry, byte[] extensions, ushort? algorithm = null)
    {
        byte[] signature = log.Sign(entry);
        ushort alg = algorithm ?? log.Algorithm;
        return [0, .. log.Id, .. Stamp(timestamp), .. Length(extensions.Length, 2), .. extensions, (byte)(alg >> 8), (byte)alg,
            .. Length(signature.Length, 2), .. signature];
    }

    /// <summary>A v2 SCT TransItem (9162 4.8): x509_sct_v2 (01 02) or precert_sct_v2 (01 03), the LogID, the timestamp,
    /// the sct_extensions, the signature over the entry.</summary>
    /// <param name="log">The log.</param>
    /// <param name="logId">Its LogID (an OID's contents).</param>
    /// <param name="precert">A precert SCT.</param>
    /// <param name="timestamp">Its timestamp (ms).</param>
    /// <param name="entry">The entry it signs (<see cref="V2Entry"/>).</param>
    /// <param name="extensions">Its extensions.</param>
    /// <returns>The TransItem's octets.</returns>
    internal static byte[] V2Sct(TestLog log, byte[] logId, bool precert, ulong timestamp, byte[] entry, byte[] extensions)
    {
        byte[] signature = log.Sign(entry);
        return [1, (byte)(precert ? 3 : 2), (byte)logId.Length, .. logId, .. Stamp(timestamp), .. Length(extensions.Length, 2), .. extensions,
            .. Length(signature.Length, 2), .. signature];
    }

    /// <summary>A SignedCertificateTimestampList (or a TransItemList): the items' total, then each with its length.</summary>
    /// <param name="items">The serialized items.</param>
    /// <returns>The list's TLS encoding.</returns>
    internal static byte[] List(params byte[][] items)
    {
        byte[] body = [.. items.SelectMany(item => (byte[])[.. Length(item.Length, 2), .. item])];
        return [.. Length(body.Length, 2), .. body];
    }

    /// <summary>A certificate extension carrying a list (6962 3.3: the list's TLS encoding as an OCTET STRING, that
    /// OCTET STRING's DER the extnValue's contents).</summary>
    /// <param name="list">The list.</param>
    /// <param name="oid">The extension's OID (default 6962's).</param>
    /// <returns>The extension.</returns>
    internal static X509Extension ListExtension(byte[] list, string oid = SctListOid)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteOctetString(list);
        return new X509Extension(new Oid(oid), w.Encode(), false);
    }

    /// <summary>A certificate's TBSCertificate, whole.</summary>
    /// <param name="certificate">The certificate's DER.</param>
    /// <returns>The TBSCertificate's DER.</returns>
    internal static byte[] Tbs(byte[] certificate)
    {
        var reader = new AsnReader(certificate, AsnEncodingRules.DER).ReadSequence();
        return reader.ReadEncodedValue().ToArray();
    }

    /// <summary>
    /// A certificate issued by a CA's key - the CA's name, a serial, a validity, a key and extensions of the caller's, in
    /// order. Issued twice with one serial, validity and key, a certificate and its precertificate differ only in the
    /// extensions given: the TBSCertificate a log signed for the precertificate is the certificate's without them.
    /// </summary>
    /// <param name="issuer">The CA.</param>
    /// <param name="key">The certificate's key.</param>
    /// <param name="serial">Its serial.</param>
    /// <param name="from">notBefore.</param>
    /// <param name="to">notAfter.</param>
    /// <param name="extensions">Its extensions, in order (none: no Extensions at all).</param>
    /// <returns>Its DER.</returns>
    internal static byte[] Issue(Cert issuer, ECDsa key, byte[] serial, DateTimeOffset from, DateTimeOffset to, IEnumerable<X509Extension> extensions)
    {
        var request = new CertificateRequest(new X500DistinguishedName("CN=www.example.com"), key, HashAlgorithmName.SHA256);
        foreach (X509Extension extension in extensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        using X509Certificate2 made = request.Create(issuer.Name, X509SignatureGenerator.CreateForECDsa(issuer.Key), from, to, serial);
        return made.RawData;
    }

    /// <summary>A certificate's SubjectPublicKeyInfo DER (its issuer's key, for an entry's issuer_key_hash).</summary>
    /// <param name="certificate">The certificate's DER.</param>
    /// <returns>The SubjectPublicKeyInfo.</returns>
    internal static byte[] Spki(byte[] certificate)
    {
        using var cert = X509CertificateLoader.LoadCertificate(certificate);
        return cert.PublicKey.ExportSubjectPublicKeyInfo();
    }
}

/// <summary>
/// Logs in native memory for httpasm_ct_check and httpasm_sct_verify: each <see cref="CtLog"/> filled from its row (key,
/// OID, operator, state, interval) and initialized by httpasm_ct_log_init (whose answer each must be 0); the keys and the
/// OIDs are native copies held until disposal (an oid must outlive its log).
/// </summary>
internal sealed unsafe class NativeLogs : IDisposable
{
    /// <summary>The native copies to free.</summary>
    private readonly List<nint> copies = [];

    /// <summary>Fills and initializes the logs.</summary>
    /// <param name="rows">Each log's SPKI, v2 OID (null: v1), operator, state, state's time, interval.</param>
    /// <exception cref="InvalidOperationException">A log httpasm_ct_log_init refused.</exception>
    public NativeLogs(IReadOnlyList<(byte[] Spki, byte[]? Oid, uint Operator, uint State, long Since, long From, long Until)> rows)
    {
        Count = rows.Count;
        Logs = (CtLog*)NativeMemory.AllocZeroed((nuint)Math.Max(1, rows.Count), (nuint)sizeof(CtLog));
        for (int i = 0; i < rows.Count; i++)
        {
            var row = rows[i];
            CtLog* log = Logs + i;
            log->Key = Copy(row.Spki);
            log->KeyLength = (nuint)row.Spki.Length;
            if (row.Oid is not null)
            {
                log->Oid = Copy(row.Oid);
                log->OidLength = (nuint)row.Oid.Length;
            }

            log->Operator = row.Operator;
            log->State = row.State;
            log->StateSince = row.Since;
            log->AcceptsFrom = row.From;
            log->AcceptsUntil = row.Until;
            int answer = Native.CtLogInit(log);
            if (answer != 0)
            {
                throw new InvalidOperationException($"httpasm_ct_log_init refused log {i}: {answer}");
            }
        }
    }

    /// <summary>The logs.</summary>
    public CtLog* Logs { get; }

    /// <summary>Their count.</summary>
    public int Count { get; }

    /// <summary>Frees the logs and the copies.</summary>
    public void Dispose()
    {
        foreach (nint copy in copies)
        {
            NativeMemory.Free((void*)copy);
        }

        NativeMemory.Free(Logs);
    }

    /// <summary>A native copy of octets, freed at disposal.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The copy.</returns>
    private byte* Copy(byte[] octets)
    {
        byte* copy = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, octets.Length));
        octets.CopyTo(new Span<byte>(copy, octets.Length));
        copies.Add((nint)copy);
        return copy;
    }
}
