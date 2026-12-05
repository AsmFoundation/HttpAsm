using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static HttpAsm.Tests.Cts;

namespace HttpAsm.Tests;

/// <summary>
/// Certificate Transparency's judgment (M3 step 8a, asn1/ct.asm): SCT lists read (RFC 6962 3.3, RFC 9162 6.3), each SCT
/// verified by its log's key over the entry it stands for - rebuilt from the certificate alone - and the policy over
/// them. The public chains' real SCTs (data/chains: issued by today's CAs, signed by Chrome's logs - data/ct/logs.tsv)
/// prove the rebuild on what the Web PKI really issues; generated certificates and test logs (<see cref="Cts"/>, an
/// independent encoder) prove each entry kind, each verdict and each rule, one at a time.
/// </summary>
public sealed unsafe class CtTests
{
    /// <summary>HTTPASM_SCT_EMBEDDED, _TLS, _OCSP.</summary>
    private const int Embedded = 1, Tls = 2, Ocsp = 3;

    /// <summary>HTTPASM_SCT_* verdicts.</summary>
    private const int Valid = 0, UnknownLog = 1, Unsupported = 2, Future = 3, LogState = 4, Interval = 5, Signature = 6, Malformed = 7;

    /// <summary>HTTPASM_CT_LOG_* states.</summary>
    private const uint Pending = 0, Qualified = 1, Usable = 2, ReadOnly = 3, Retired = 4, Rejected = 5;

    /// <summary>HTTPASM_CT_* verdicts.</summary>
    private const uint Compliant = 0, NoScts = 1, TooFew = 2, OperatorsShort = 3, NotCurrent = 4;

    /// <summary>The generated certificates' time: inside every validity below, after every SCT.</summary>
    private static readonly long Now = Pki.Now;

    /// <summary>An SCT's timestamp before <see cref="Now"/> (ms).</summary>
    private static readonly ulong Stamped = (ulong)(Now - 86400) * 1000;

    /// <summary>
    /// The ABI: httpasm_sct, httpasm_sct_cursor, httpasm_ct_log, httpasm_ct_input, httpasm_ct_policy and httpasm_ct_result
    /// registered as struct ids 77 to 82 (48, 16, 2,344, 80, 16 and 88 octets). The table's end is the last id's test's
    /// to check (QuicProtectTests.StructureMatchesTheLibrary since M4 step 2 added id 83).
    /// </summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((48u, 16u, 2344u, 80u, 16u, 88u), (Native.StructSize(77), Native.StructSize(78), Native.StructSize(79),
            Native.StructSize(80), Native.StructSize(81), Native.StructSize(82)));
        Assert.Equal(((uint)sizeof(Sct), (uint)sizeof(SctCursor), (uint)sizeof(CtLog), (uint)sizeof(CtInput), (uint)sizeof(CtPolicy),
            (uint)sizeof(CtResult)), (Native.StructSize(77), Native.StructSize(78), Native.StructSize(79), Native.StructSize(80),
            Native.StructSize(81), Native.StructSize(82)));
    }

    /// <summary>The public chains' names.</summary>
    /// <returns>One row per chain.</returns>
    public static TheoryData<string> EachChain() => [.. PublicChainTests.Rows().Keys];

    /// <summary>
    /// A public chain's end entity: its own SCTs (two or three, from today's logs - Google's, Cloudflare's, DigiCert's,
    /// Sectigo's, Let's Encrypt's, Geomys', IPng's - one of them retired since it stamped) each valid against Chrome's
    /// list at the time the chain was captured, the precertificate's TBSCertificate rebuilt from the certificate as the
    /// log signed it, and the policy met: as many distinct logs as the lifetime asks, from two operators or more. Each SCT
    /// alone (httpasm_sct_verify) names its log; one octet of its signature flipped, it fails; judged as a TLS SCT (an
    /// x509 entry), it fails; at a time before it was stamped, it is in the future.
    /// </summary>
    /// <param name="name">The fixture.</param>
    [Theory]
    [MemberData(nameof(EachChain))]
    public void JudgesThePublicChainsScts(string name)
    {
        Platform.RequireLinuxX64();
        byte[] leaf = PublicChainTests.Blocks(name + ".chain.pem")[0];
        byte[] issuerSpki = IssuerKey(name, leaf);
        long captured = PublicChainTests.Rows()[name].Captured;
        using NativeLogs logs = ChromeLogs();
        using var cert = X509CertificateLoader.LoadCertificate(leaf);
        var scts = OwnScts(leaf);
        Assert.InRange(scts.Count, 2, 5);
        bool shortLived = cert.NotAfter - cert.NotBefore <= TimeSpan.FromDays(180);
        (int status, CtResult result) = Check(logs, leaf, issuerSpki, captured);
        Assert.True(status == 0 && result.Verdict == Compliant, $"{name}: {status}, verdict {result.Verdict}, embedded {result.Embedded} of {result.Needed}");
        Assert.Equal(((uint)scts.Count, (uint)scts.Count, shortLived ? 2u : 3u, 0u), (result.Count, result.Embedded, result.Needed, result.Delivered));
        Assert.True(result.Operators >= 2, $"{name}: {result.Operators} operators");
        for (int i = 0; i < scts.Count; i++)
        {
            Assert.Equal((Embedded, Valid), ((int)result.Source[i], (int)result.Why[i]));
        }

        foreach (byte[] item in scts)
        {
            Assert.Equal(Valid, Verify(logs, item, Embedded, leaf, issuerSpki, captured, out int index));
            Assert.True(index >= 0, $"{name}: no log named");
            byte[] tampered = [.. item];
            tampered[^1] ^= 1;                              // the signature's last octet
            Assert.Equal(Signature, Verify(logs, tampered, Embedded, leaf, issuerSpki, captured, out _));
            Assert.Equal(Signature, Verify(logs, item, Tls, leaf, issuerSpki, captured, out _));
            ulong stamp = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(item.AsSpan(33));
            Assert.Equal(Future, Verify(logs, item, Embedded, leaf, issuerSpki, (long)(stamp / 1000) - 1, out _));
        }
    }

    /// <summary>
    /// The list reader: a list's length must be its items' octets exactly and name one at least; an item of no octets, or
    /// past the list, is malformed and the walk stays on it; a v1 SCT's fields must end where the item does; an item of
    /// another kind (a version past 0, a TransItem other than an SCT, a lone 01) is passed over (2); a v2 SCT's LogID is 2
    /// to 127 octets and its signature one at least; each field read lands where the encoder put it; and the SCT is
    /// written only for a 1 - a malformed item or one passed over leaves it as it was.
    /// </summary>
    [Fact]
    public void ReadsTheLists()
    {
        Platform.RequireLinuxX64();
        using var log = new TestLog(LogKind.P256);
        byte[] v1 = V1Sct(log, Stamped, [1, 2, 3], [9, 9]);
        byte[] v2 = V2Sct(log, [0x2B, 0x06, 0x01], true, Stamped, [4, 5], [7]);
        // a list of three: the v1 SCT, an inclusion proof (01 06: passed over), the v2 SCT
        byte[] list = List(v1, [1, 6, 0xAA], v2);
        fixed (byte* l = list)
        {
            SctCursor cursor;
            Sct sct;
            Assert.Equal(0, Native.SctListInit(&cursor, l, (nuint)list.Length));
            Assert.Equal(1, Native.SctNext(&cursor, &sct));
            Assert.Equal((1, 0, 32, Stamped, 2, 0x0403), (sct.Version, sct.Precert, sct.LogIdLength, sct.Timestamp, sct.ExtensionsLength, sct.Algorithm));
            Assert.True(new ReadOnlySpan<byte>(sct.LogId, 32).SequenceEqual(log.Id));
            Assert.Equal(new byte[] { 9, 9 }, new ReadOnlySpan<byte>(sct.Extensions, 2).ToArray());
            Assert.Equal(2, Native.SctNext(&cursor, &sct));
            Assert.Equal(1, Native.SctNext(&cursor, &sct));
            Assert.Equal((2, 1, 3, Stamped, 1, 0), (sct.Version, sct.Precert, sct.LogIdLength, sct.Timestamp, sct.ExtensionsLength, sct.Algorithm));
            Assert.Equal(new byte[] { 0x2B, 0x06, 0x01 }, new ReadOnlySpan<byte>(sct.LogId, 3).ToArray());
            Assert.Equal(0, Native.SctNext(&cursor, &sct));
            Assert.Equal(0, Native.SctNext(&cursor, &sct));
        }

        // lists that do not init: too short, an empty one, a length other than the octets' (one past them, one short) -
        // each against an inaccessible page, so a length read before the list's size is checked kills the run
        using var guard = new GuardedBuffer();
        foreach (byte[] bad in new byte[][] { [], [0], [0, 0], [0, 4, 0, 1, 0], [0, 2, 0, 1, 0], [0, 1] })
        {
            byte* b = guard.AtPageEnd(bad);
            SctCursor cursor;
            Assert.Equal(-1, Native.SctListInit(&cursor, b, (nuint)bad.Length));
        }

        // lists whose next item does not read: each stops the walk for good
        byte[][] malformed =
        [
            [0, 2, 0, 0],                                                       // an item of no octets
            [0, 4, 0, 9, 0, 0],                                                 // an item of 9 octets in a list of 4
            [0, 1, 0],                                                          // half an item's length
            List(v1[..^1]),                                                     // a v1 SCT short of its signature
            List([.. v1, 0]),                                                   // an octet after a v1 signature
            List([0, .. new byte[45]]),                                         // a v1 SCT short of its fixed fields
            List([1, 2, 1, 0x2B, .. new byte[8], 0, 0, 0, 1, 0xAB]),            // a v2 LogID of one octet
            List([1, 3, 128, .. new byte[128], .. new byte[8], 0, 0, 0, 1, 0]), // a v2 LogID of 128 octets
            List([1, 2, 2, 0x2B, 0x06, .. new byte[8], 0, 0, 0, 0]),            // a v2 signature of no octets
            List([1, 2, 2, 0x2B, 0x06, .. new byte[8], 0, 5, 1, 2]),            // v2 extensions past the item
            List([0, 1, 2]),                                                    // a v1 SCT of three octets
            List([1, 2]),                                                       // a v2 type with nothing after it
            List([1, 3, 2, 0x2B, 0x06]),                                        // a v2 SCT ending at its LogID
            [0, 4, 0, 9, 0xF0, 0],                                              // an item of another kind past the list
            List([0, .. new byte[40], 0, 2, 0, 0, 0, 0]),                       // v1 extensions past the item (47 octets)
            List([1, 2, 2, 0x2B, 0x06, .. new byte[8], 0, 0, 0, 1, 0xAB, 0xCD]), // an octet after a v2 signature
        ];
        foreach (byte[] bad in malformed)
        {
            // each list ends against an inaccessible page: a length checked after the octets it guards are read - a
            // v1 SCT's fixed fields, a v2 one's LogID length or timestamp - reads into the page and kills the run
            byte* b = guard.AtPageEnd(bad);
            {
                SctCursor cursor;
                Sct sct;
                Unsafe.InitBlock(&sct, 0x5A, (uint)sizeof(Sct));
                Assert.Equal(0, Native.SctListInit(&cursor, b, (nuint)bad.Length));
                Assert.Equal(-1, Native.SctNext(&cursor, &sct));
                Assert.Equal(-1, Native.SctNext(&cursor, &sct));
                // every length is checked before a field is written: a malformed item - even one failing at its last
                // field, a signature short or an octet over - leaves the SCT as it was
                Assert.True(new ReadOnlySpan<byte>(&sct, sizeof(Sct)).IndexOfAnyExcept((byte)0x5A) < 0,
                    $"a malformed item ({Convert.ToHexString(bad[..Math.Min(bad.Length, 8)])}...) wrote the SCT");
            }
        }

        // items of another kind: a v1 version past 0, a reserved first octet, a lone 01, a tree head
        foreach (byte[] item in new byte[][] { [1], [2, 0], [0xF0, 1, 2], [1, 4, 0, 0] })
        {
            byte[] other = List(item);
            byte* o = guard.AtPageEnd(other);                               // (a lone 01: its type is not read past it)
            {
                SctCursor cursor;
                Sct sct;
                Unsafe.InitBlock(&sct, 0x5A, (uint)sizeof(Sct));
                Assert.Equal(0, Native.SctListInit(&cursor, o, (nuint)other.Length));
                Assert.Equal(2, Native.SctNext(&cursor, &sct));
                Assert.Equal(0, Native.SctNext(&cursor, &sct));
                Assert.True(new ReadOnlySpan<byte>(&sct, sizeof(Sct)).IndexOfAnyExcept((byte)0x5A) < 0, "an item passed over wrote the SCT");
            }
        }
    }

    /// <summary>
    /// httpasm_ct_log_init: a v1 log of P-256 or RSA-2048, a v2 log of P-256 or Ed25519 - each id the SHA-256 of its key;
    /// refused: RSA-1024, P-384, Ed25519 and RSA-PSS (of 2,048 bits: rsaEncryption alone) as a v1 log, a key that does
    /// not read, no key, an OID of 1 or 128 octets, a length
    /// without an OID, a state past REJECTED, an interval whose end is not past its start; and a state_since before 1970
    /// or past 9,223,372,036,854,775 (whose milliseconds would wrap the unsigned comparison with an SCT's timestamp: a
    /// retired log's SCTs would then all count), while 0 and that last second itself are taken.
    /// </summary>
    [Fact]
    [Requirement("RFC6962-2.1.4-p1")]
    public void InitializesTheLogs()
    {
        Platform.RequireLinuxX64();
        using var p256 = new TestLog(LogKind.P256);
        using var rsa = new TestLog(LogKind.Rsa2048);
        using var rsa1024 = new TestLog(LogKind.Rsa1024);
        using var p384 = new TestLog(LogKind.P384);
        using var ed = new TestLog(LogKind.Ed25519);
        byte[] oid = [0x2B, 0x06, 0x01, 0x04];
        // the RSA-2048 log's key under id-RSASSA-PSS (no parameters): a key of 2,048 bits, but not rsaEncryption
        var pssWriter = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (pssWriter.PushSequence())
        {
            using (pssWriter.PushSequence())
            {
                pssWriter.WriteObjectIdentifier("1.2.840.113549.1.1.10");
            }

            var spki = new System.Formats.Asn1.AsnReader(rsa.Spki, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
            spki.ReadSequence();
            pssWriter.WriteBitString(spki.ReadBitString(out _));
        }

        byte[] rsaPss = pssWriter.Encode();
        foreach ((string what, byte[]? spki, byte[]? logOid, nuint oidLength, uint state, long from, long until, int answer) in
            new (string, byte[]?, byte[]?, nuint, uint, long, long, int)[]
            {
                ("v1 P-256", p256.Spki, null, 0, Usable, 0, 0, 0),
                ("v1 RSA-2048", rsa.Spki, null, 0, ReadOnly, 100, 200, 0),
                ("v2 P-256", p256.Spki, oid, 4, Qualified, 0, 0, 0),
                ("v2 Ed25519", ed.Spki, oid, 4, Retired, 0, 0, 0),
                ("v1 RSA-1024", rsa1024.Spki, null, 0, Usable, 0, 0, -1),
                ("v1 P-384", p384.Spki, null, 0, Usable, 0, 0, -1),
                ("v1 Ed25519", ed.Spki, null, 0, Usable, 0, 0, -1),
                ("v1 RSA-PSS of 2,048 bits", rsaPss, null, 0, Usable, 0, 0, -1),
                ("v2 RSA", rsa.Spki, oid, 4, Usable, 0, 0, -1),
                ("a key that does not read", [0x30, 0x03, 0x02, 0x01, 0x00], null, 0, Usable, 0, 0, -1),
                ("no key", null, null, 0, Usable, 0, 0, -1),
                ("an OID of one octet", p256.Spki, oid, 1, Usable, 0, 0, -1),
                ("an OID of 128 octets", p256.Spki, new byte[128], 128, Usable, 0, 0, -1),
                ("a length without an OID", p256.Spki, null, 4, Usable, 0, 0, -1),
                ("a state past REJECTED", p256.Spki, null, 0, Rejected + 1, 0, 0, -1),
                ("an interval ending at its start", p256.Spki, null, 0, Usable, 100, 100, -1),
                ("an interval ending before it starts", p256.Spki, null, 0, Usable, 100, 50, -1),
                ("an interval from 0", p256.Spki, null, 0, Usable, 0, 50, 0),
            })
        {
            var log = (CtLog*)NativeMemory.AllocZeroed((nuint)sizeof(CtLog));
            try
            {
                fixed (byte* k = spki)
                fixed (byte* o = logOid)
                {
                    log->Key = k;
                    log->KeyLength = spki is null ? 0 : (nuint)spki.Length;
                    log->Oid = o;
                    log->OidLength = oidLength;
                    log->State = state;
                    log->AcceptsFrom = from;
                    log->AcceptsUntil = until;
                    Assert.True(Native.CtLogInit(log) == answer, $"{what}: expected {answer}");
                    if (answer == 0)
                    {
                        Assert.True(new ReadOnlySpan<byte>(log->Id, 32).SequenceEqual(SHA256.HashData(spki!)), $"{what}: the id");
                    }
                }
            }
            finally
            {
                NativeMemory.Free(log);
            }
        }

        // state_since: [0, (2^63 - 1) / 1000] - a retirement's milliseconds must fit the comparison with a timestamp
        foreach ((string what, long since, int answer) in new (string, long, int)[]
            {
                ("a retirement at 0", 0, 0),
                ("a retirement at the last second whose milliseconds fit", long.MaxValue / 1000, 0),
                ("a retirement a second later", long.MaxValue / 1000 + 1, -1),
                ("a retirement before 1970", -1, -1),
                ("a retirement at long.MinValue", long.MinValue, -1),
            })
        {
            var log = (CtLog*)NativeMemory.AllocZeroed((nuint)sizeof(CtLog));
            try
            {
                fixed (byte* k = p256.Spki)
                {
                    log->Key = k;
                    log->KeyLength = (nuint)p256.Spki.Length;
                    log->State = Retired;
                    log->StateSince = since;
                    Assert.True(Native.CtLogInit(log) == answer, $"{what}: expected {answer}");
                }
            }
            finally
            {
                NativeMemory.Free(log);
            }
        }
    }

    /// <summary>
    /// Each entry an SCT can stand for, rebuilt from the certificate alone and verified: v1 x509 entries delivered by TLS
    /// and by OCSP (the certificate's DER), from a P-256 log and an RSA-2048 log; v1 precert entries embedded in the
    /// certificate, the SCT list extension first, in the middle, last and alone (the [3] then gone from the
    /// precertificate's TBSCertificate), with Extensions long enough that the SCT list's removal moves every length
    /// across a DER boundary (0x82 to 0x81 and to the short form); SCT extensions carried and signed; v2 x509 and precert
    /// entries from a P-256 and an Ed25519 v2 log (the Transparency Information extension left out). Then what breaks each:
    /// a precert SCT judged as a TLS one, an x509 SCT judged as embedded, no issuer key, another issuer's key, an algorithm
    /// the log does not sign with (ECDSA claimed for the RSA log), an algorithm no log uses (SHA-384).
    /// </summary>
    [Fact]
    [Requirement("RFC6962-3.3-p4")]
    public void RebuildsEachEntry()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using Cert other = root.IssueCa("CN=CT Other CA");
        using var p256 = new TestLog(LogKind.P256);
        using var rsa = new TestLog(LogKind.Rsa2048);
        using var v2p = new TestLog(LogKind.P256);
        using var v2e = new TestLog(LogKind.Ed25519);
        byte[] oidP = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x01];
        byte[] oidE = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02];
        using var logs = new NativeLogs([(p256.Spki, null, 1, Usable, 0, 0, 0), (rsa.Spki, null, 2, Usable, 0, 0, 0),
            (v2p.Spki, oidP, 3, Usable, 0, 0, 0), (v2e.Spki, oidE, 4, Usable, 0, 0, 0)]);
        byte[] caSpki = Spki(ca.Der);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] serial = [0x01, 0x23, 0x45];
        X509Extension san = Pki.SubjectAltName(Gn.Dns("www.example.com")), eku = Pki.ExtendedKeyUsage("1.3.6.1.5.5.7.3.1");
        // a filler extension whose size sets the Extensions' length: about 300 octets with the SCT list, under 256 without
        var filler = new X509Extension(new Oid("1.2.3.4.5"), [0x04, 0x81, 0xA0, .. new byte[160]], false);

        // v1 x509 entries: the certificate as issued
        byte[] plain = Issue(ca, key, serial, Pki.From, Pki.To, [san, eku]);
        foreach (TestLog log in new[] { p256, rsa })
        {
            byte[] sct = V1Sct(log, Stamped, V1X509Entry(Stamped, plain, [0xEE]), [0xEE]);
            Assert.Equal(Valid, Verify(logs, sct, Tls, plain, caSpki, Now, out int index));
            Assert.Equal(log == p256 ? 0 : 1, index);
            Assert.Equal(Valid, Verify(logs, sct, Ocsp, plain, caSpki, Now, out _));
            Assert.Equal(Valid, Verify(logs, sct, Tls, plain, null, Now, out _));      // (an x509 entry needs no issuer key)
            Assert.Equal(Signature, Verify(logs, sct, Embedded, plain, caSpki, Now, out _));
        }

        Assert.Equal(Signature, Verify(logs, V1Sct(rsa, Stamped, V1X509Entry(Stamped, plain, []), [], 0x0403), Tls, plain, caSpki, Now, out _));
        Assert.Equal(Unsupported, Verify(logs, V1Sct(p256, Stamped, V1X509Entry(Stamped, plain, []), [], 0x0503), Tls, plain, caSpki, Now, out _));

        // v1 precert entries: the SCT list first, in the middle, last, alone
        foreach ((string where, X509Extension[] before, X509Extension[] after) in new (string, X509Extension[], X509Extension[])[]
        {
            ("first", [], [san, filler, eku]),
            ("in the middle", [san, filler], [eku]),
            ("last", [san, filler, eku], []),
            ("alone", [], []),
        })
        {
            byte[] precert = Tbs(Issue(ca, key, serial, Pki.From, Pki.To, [.. before, .. after]));
            byte[] sct1 = V1Sct(p256, Stamped, V1PrecertEntry(Stamped, caSpki, precert, []), []);
            byte[] sct2 = V1Sct(rsa, Stamped + 1, V1PrecertEntry(Stamped + 1, caSpki, precert, [1, 2, 3]), [1, 2, 3]);
            byte[] issued = Issue(ca, key, serial, Pki.From, Pki.To, [.. before, ListExtension(List(sct1, sct2)), .. after]);
            Assert.Equal(Valid, Verify(logs, sct1, Embedded, issued, caSpki, Now, out _));
            Assert.Equal(Valid, Verify(logs, sct2, Embedded, issued, caSpki, Now, out _));
            Assert.Equal(Signature, Verify(logs, sct1, Tls, issued, caSpki, Now, out _));
            Assert.Equal(Signature, Verify(logs, sct1, Embedded, issued, null, Now, out _));
            Assert.Equal(Signature, Verify(logs, sct1, Embedded, issued, Spki(other.Der), Now, out _));
            // (a year's lifetime asks 3 by default: two from two operators meet a policy of 2)
            (int status, CtResult result) = Check(logs, issued, caSpki, Now, policy: new CtPolicy { LongCount = 2 });
            Assert.True(status == 0 && result.Embedded == 2, $"{where}: {status}, verdict {result.Verdict}, embedded {result.Embedded}");
            (status, result) = Check(logs, issued, caSpki, Now);
            Assert.True(status == -1 && result.Verdict == TooFew && result.Needed == 3, $"{where}: {status}, verdict {result.Verdict}");
        }

        // v2: x509_sct_v2 over the certificate's own TBSCertificate; precert_sct_v2 over it without 1.3.101.75
        foreach ((TestLog log, byte[] oid) in new[] { (v2p, oidP), (v2e, oidE) })
        {
            byte[] x509 = V2Sct(log, oid, false, Stamped, V2Entry(false, Stamped, caSpki, Tbs(plain), [5]), [5]);
            Assert.Equal(Valid, Verify(logs, x509, Tls, plain, caSpki, Now, out int index));
            Assert.Equal(log == v2p ? 2 : 3, index);
            Assert.Equal(Valid, Verify(logs, x509, Embedded, plain, caSpki, Now, out _));       // (v2: the type names the entry)
            Assert.Equal(Signature, Verify(logs, x509, Tls, plain, null, Now, out _));          // (v2 entries hash the issuer's key)
            byte[] precert = Tbs(Issue(ca, key, serial, Pki.From, Pki.To, [san, eku]));
            byte[] pre = V2Sct(log, oid, true, Stamped, V2Entry(true, Stamped, caSpki, precert, []), []);
            byte[] issued = Issue(ca, key, serial, Pki.From, Pki.To, [san, ListExtension(List(pre), TransparencyOid), eku]);
            Assert.Equal(Valid, Verify(logs, pre, Embedded, issued, caSpki, Now, out _));
            Assert.Equal(Signature, Verify(logs, pre, Embedded, plain, Spki(other.Der), Now, out _));
        }

        // a v2 SCT whose LogID no log has
        byte[] stranger = V2Sct(v2p, [0x2B, 0x06, 0x01, 0x09], false, Stamped, V2Entry(false, Stamped, caSpki, Tbs(plain), []), []);
        Assert.Equal(UnknownLog, Verify(logs, stranger, Tls, plain, caSpki, Now, out int none));
        Assert.Equal(-1, none);
    }

    /// <summary>
    /// A log is found by its whole name, in its own version: a v1 SCT by all 32 octets of its log's id - one octet off in
    /// the id's second half names no log - and never a v2 log's (a v2 log, though its key has an id, takes v2 SCTs alone);
    /// a v2 SCT by its LogID octet for octet and length for length - a log's OID less its last octet, or with its last
    /// octet changed, names no log. And an SCT from the certificate's own source over a certificate without the SCT list
    /// extension stands for a precertificate whose TBSCertificate is the certificate's whole one (nothing to leave out).
    /// </summary>
    [Fact]
    public void NamesTheLogExactly()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using var p256 = new TestLog(LogKind.P256);
        using var v2p = new TestLog(LogKind.P256);
        byte[] oidP = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x01];
        using var logs = new NativeLogs([(p256.Spki, null, 1, Usable, 0, 0, 0), (v2p.Spki, oidP, 2, Usable, 0, 0, 0)]);
        byte[] caSpki = Spki(ca.Der);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] plain = Issue(ca, key, [7], Pki.From, Pki.To, [Pki.SubjectAltName(Gn.Dns("www.example.com"))]);

        // v1: the whole id
        byte[] v1 = V1Sct(p256, Stamped, V1X509Entry(Stamped, plain, []), []);
        Assert.Equal(Valid, Verify(logs, v1, Tls, plain, caSpki, Now, out int index));
        Assert.Equal(0, index);
        byte[] secondHalf = [.. v1];
        secondHalf[32] ^= 0x01;                                             // (the id is octets 1-32: its last one)
        Assert.Equal(UnknownLog, Verify(logs, secondHalf, Tls, plain, caSpki, Now, out index));
        Assert.Equal(-1, index);
        // a v1 SCT naming the v2 log's key (its id, SHA-256 of the key): no v1 log has it
        byte[] v1OfV2 = V1Sct(v2p, Stamped, V1X509Entry(Stamped, plain, []), []);
        Assert.Equal(UnknownLog, Verify(logs, v1OfV2, Tls, plain, caSpki, Now, out index));
        Assert.Equal(-1, index);

        // v2: the whole LogID
        byte[] entry = V2Entry(false, Stamped, caSpki, Tbs(plain), []);
        Assert.Equal(Valid, Verify(logs, V2Sct(v2p, oidP, false, Stamped, entry, []), Tls, plain, caSpki, Now, out index));
        Assert.Equal(1, index);
        Assert.Equal(UnknownLog, Verify(logs, V2Sct(v2p, oidP[..^1], false, Stamped, entry, []), Tls, plain, caSpki, Now, out _));
        Assert.Equal(UnknownLog, Verify(logs, V2Sct(v2p, [.. oidP[..^1], (byte)(oidP[^1] ^ 0x08)], false, Stamped, entry, []), Tls, plain,
            caSpki, Now, out _));

        // a precert entry over a certificate that has no SCT list: the precertificate's TBSCertificate is its whole one
        byte[] whole = V1Sct(p256, Stamped, V1PrecertEntry(Stamped, caSpki, Tbs(plain), []), []);
        Assert.Equal(Valid, Verify(logs, whole, Embedded, plain, caSpki, Now, out _));
        Assert.Equal(Signature, Verify(logs, whole, Tls, plain, caSpki, Now, out _));
    }

    /// <summary>
    /// The precertificate's TBSCertificate re-encoded at every DER length boundary. httpasm rewrites three lengths - the
    /// TBSCertificate's contents, its [3]'s, its Extensions' - and reads one more, the certificate's own [3] (whose length's
    /// octets place the [3] before the Extensions): for each, a filler extension sized so that the length lands on 127,
    /// 128, 255, 256, 65,535 and 65,536 octets (the short form's last and 0x81's first, 0x81's last and 0x82's first,
    /// 0x82's last and 0x83's first). The three rewritten ones: an SCT of an RSA log (its 256-octet signature: an SCT of
    /// a fixed size, so the certificate's lengths are known before it is signed) over the precertificate verifies embedded
    /// in the certificate. The certificate's own [3], which an SCT list would keep above 256 octets: a certificate
    /// carrying RFC 9162's Transparency Information (12 octets) and a v2 precert SCT of an Ed25519 log over its
    /// TBSCertificate without it, delivered by TLS. Each length was written in its exact form, the [3] found where its
    /// header ends. (A TBSCertificate's own contents never come down to 127 or 128 octets: its other fields are longer.)
    /// </summary>
    [Fact]
    public void RebuildsAtEachLengthBoundary()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using var rsa = new TestLog(LogKind.Rsa2048);
        using var ed = new TestLog(LogKind.Ed25519);
        byte[] oidE = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02];
        using var logs = new NativeLogs([(rsa.Spki, null, 1, Usable, 0, 0, 0), (ed.Spki, oidE, 2, Usable, 0, 0, 0)]);
        byte[] caSpki = Spki(ca.Der);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] serial = [0x01, 0x02];
        const int SctOctets = 47 + 256;                                     // a v1 SCT without extensions, an RSA-2048 signature
        X509Extension Filler(int octets) => new(new Oid("1.2.3.4.5"), new byte[octets], false);
        X509Extension transparency = ListExtension([0xAB], TransparencyOid); // (12 octets whole)
        byte[] Precertificate(int filler) => Issue(ca, key, serial, Pki.From, Pki.To, [Filler(filler)]);
        byte[] WithTransparency(int filler) => Issue(ca, key, serial, Pki.From, Pki.To, [Filler(filler), transparency]);

        // which length: 0 the precertificate's TBSCertificate contents, 1 its [3]'s, 2 its Extensions', 3 the certificate's [3]
        int Measure(int which, int filler) => which == 3 ? Lengths(WithTransparency(filler))[1] : Lengths(Precertificate(filler))[which];

        int checkedCases = 0;
        for (int which = 0; which < 4; which++)
        {
            foreach (int target in new[] { 127, 128, 255, 256, 65_535, 65_536 })
            {
                // the lengths grow with the filler about one for one: step toward the target (a jump at a boundary may
                // skip it: then no filler size gives it)
                int filler = Math.Max(0, target - Measure(which, 0)), got = Measure(which, filler);
                for (int step = 0; step < 12 && got != target && filler >= 0; step++)
                {
                    filler += target - got;
                    got = filler >= 0 ? Measure(which, filler) : -1;
                }

                if (got != target)
                {
                    Assert.True(which == 0 && target <= 128, $"length {which}: no filler gives {target} octets");
                    continue;
                }

                byte[] precert = Tbs(Precertificate(filler));
                if (which < 3)
                {
                    // the rewritten lengths: v1, embedded
                    Assert.Equal(target, Lengths(Precertificate(filler))[which]);
                    byte[] sct = V1Sct(rsa, Stamped, V1PrecertEntry(Stamped, caSpki, precert, []), []);
                    Assert.Equal(SctOctets, sct.Length);
                    byte[] issued = Issue(ca, key, serial, Pki.From, Pki.To, [Filler(filler), ListExtension(List(sct))]);
                    Assert.True(Verify(logs, sct, Embedded, issued, caSpki, Now, out _) == Valid, $"length {which} at {target} octets");
                }
                else
                {
                    // the certificate's own [3]: v2, the Transparency Information left out, delivered by TLS
                    byte[] issued = WithTransparency(filler);
                    Assert.Equal(target, Lengths(issued)[1]);
                    byte[] sct = V2Sct(ed, oidE, true, Stamped, V2Entry(true, Stamped, caSpki, precert, []), []);
                    Assert.True(Verify(logs, sct, Tls, issued, caSpki, Now, out _) == Valid, $"the certificate's [3] at {target} octets");
                }

                checkedCases++;
            }
        }

        Assert.Equal(22, checkedCases);                                     // (24, less the TBSCertificate's 127 and 128)

        // a certificate's TBSCertificate contents, its [3]'s and its Extensions' octets, read from its DER
        static int[] Lengths(byte[] certificate)
        {
            byte[] tbs = Tbs(certificate);
            int tbsContent = Content(tbs, out int header), at = header;
            while (tbs[at] != 0xA3)
            {
                at += Content(tbs.AsSpan(at), out int fieldHeader) + fieldHeader;
            }

            int a3 = Content(tbs.AsSpan(at), out int a3Header);
            return [tbsContent, a3, Content(tbs.AsSpan(at + a3Header), out _)];
        }

        // an element's contents' octets (its header's in header): DER's short form, or 1 to 3 octets of length
        static int Content(ReadOnlySpan<byte> element, out int header)
        {
            int n = element[1];
            header = 2;
            if (n >= 0x80)
            {
                int k = n & 0x7F;
                n = 0;
                for (int i = 0; i < k; i++)
                {
                    n = (n << 8) | element[2 + i];
                }

                header = 2 + k;
            }

            return n;
        }
    }

    /// <summary>
    /// The cheap verdicts before the signature: an SCT of no log in the list; stamped a millisecond after the time judged
    /// at (6962 5.2's MUST - at the time itself, valid); from a pending or a rejected log; from a retired log at or after
    /// its retirement (before it, valid); from a log whose notAfter interval the certificate's falls outside of (its last
    /// second inside, valid; at its end, outside).
    /// </summary>
    [Fact]
    [Requirement("RFC6962-5.2-p2")]
    public void JudgesTheLogsStateAndInterval()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using var log = new TestLog(LogKind.P256);
        using var stranger = new TestLog(LogKind.P256);
        byte[] caSpki = Spki(ca.Der);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] plain = Issue(ca, key, [9], Pki.From, Pki.To, [Pki.SubjectAltName(Gn.Dns("www.example.com"))]);
        long notAfter = Pki.To.ToUnixTimeSeconds();
        byte[] Sct(ulong stamp) => V1Sct(log, stamp, V1X509Entry(stamp, plain, []), []);
        foreach ((string what, uint state, long since, long from, long until, ulong stamp, long time, int verdict) in
            new (string, uint, long, long, long, ulong, long, int)[]
            {
                ("valid", Usable, 0, 0, 0, Stamped, Now, Valid),
                ("stamped at the time", Usable, 0, 0, 0, (ulong)Now * 1000, Now, Valid),
                ("stamped a millisecond after", Usable, 0, 0, 0, (ulong)Now * 1000 + 1, Now, Future),
                ("qualified", Qualified, 0, 0, 0, Stamped, Now, Valid),
                ("read-only", ReadOnly, 0, 0, 0, Stamped, Now, Valid),
                ("pending", Pending, 0, 0, 0, Stamped, Now, LogState),
                ("rejected", Rejected, 0, 0, 0, Stamped, Now, LogState),
                ("retired after it", Retired, (long)(Stamped / 1000) + 1, 0, 0, Stamped, Now, Valid),
                ("retired as it was stamped", Retired, (long)(Stamped / 1000), 0, 0, Stamped, Now, LogState),
                ("retired before it", Retired, (long)(Stamped / 1000) - 1, 0, 0, Stamped, Now, LogState),
                ("inside the interval", Usable, 0, notAfter, notAfter + 1, Stamped, Now, Valid),
                ("at the interval's end", Usable, 0, notAfter - 10, notAfter, Stamped, Now, Interval),
                ("before the interval", Usable, 0, notAfter + 1, notAfter + 100, Stamped, Now, Interval),
            })
        {
            using var logs = new NativeLogs([(log.Spki, null, 1, state, since, from, until)]);
            Assert.True(Verify(logs, Sct(stamp), Tls, plain, caSpki, time, out _) == verdict, $"{what}: expected {verdict}");
        }

        using var known = new NativeLogs([(log.Spki, null, 1, Usable, 0, 0, 0)]);
        byte[] unknown = V1Sct(stranger, Stamped, V1X509Entry(Stamped, plain, []), []);
        Assert.Equal(UnknownLog, Verify(known, unknown, Tls, plain, caSpki, Now, out int index));
        Assert.Equal(-1, index);
    }

    /// <summary>
    /// The policy: the certificate's own SCTs - two distinct logs for a lifetime of 180 days, three above it (181 days: two
    /// are too few); one log's two SCTs count once; two operators at least (two logs of one operator fall short); one log
    /// current (two retired logs' SCTs, stamped before, are not enough - unless HTTPASM_CT_ANY_LOG). The delivered rule
    /// when the certificate's own fall short: TLS and OCSP SCTs together, two distinct logs. No SCT at all: NO_SCTS; the
    /// verdict the embedded rule's when the certificate has valid SCTs of its own. A policy's own numbers: one SCT of one
    /// operator enough.
    /// </summary>
    [Fact]
    public void AppliesThePolicy()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using var a = new TestLog(LogKind.P256);
        using var b = new TestLog(LogKind.P256);
        using var c = new TestLog(LogKind.P256);
        byte[] caSpki = Spki(ca.Der);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Extension san = Pki.SubjectAltName(Gn.Dns("www.example.com"));
        DateTimeOffset from = Pki.From, to180 = Pki.From.AddDays(180), to181 = Pki.From.AddDays(181);
        // the certificate's own SCTs from the logs given, the precertificate first
        byte[] Embed(DateTimeOffset to, params TestLog[] signers)
        {
            byte[] precert = Tbs(Issue(ca, key, [7], from, to, [san]));
            byte[][] scts = [.. signers.Select(s => V1Sct(s, Stamped, V1PrecertEntry(Stamped, caSpki, precert, []), []))];
            return Issue(ca, key, [7], from, to, [san, ListExtension(List(scts))]);
        }

        using (var logs = new NativeLogs([(a.Spki, null, 1, Usable, 0, 0, 0), (b.Spki, null, 2, Usable, 0, 0, 0), (c.Spki, null, 3, Usable, 0, 0, 0)]))
        {
            Assert.Equal((0, Compliant, 2u, 2u), Summary(Check(logs, Embed(to180, a, b), caSpki, Now)));
            Assert.Equal((-1, TooFew, 2u, 3u), Summary(Check(logs, Embed(to181, a, b), caSpki, Now)));
            Assert.Equal((0, Compliant, 3u, 3u), Summary(Check(logs, Embed(to181, a, b, c), caSpki, Now)));
            Assert.Equal((-1, TooFew, 1u, 2u), Summary(Check(logs, Embed(to180, a, a), caSpki, Now)));     // one log twice
            // delivered: the certificate with one SCT of its own; a TLS SCT and an OCSP one make two logs
            byte[] one = Embed(to180, a);
            byte[] tls = List(V1Sct(b, Stamped, V1X509Entry(Stamped, one, []), []));
            byte[] ocsp = List(V1Sct(c, Stamped, V1X509Entry(Stamped, one, []), []));
            (int s1, CtResult r1) = Check(logs, one, caSpki, Now, tls: tls, ocsp: ocsp);
            Assert.True(s1 == 0 && (r1.Embedded, r1.Delivered, r1.Count) == (1u, 2u, 3u), $"{s1} {r1.Verdict} {r1.Embedded} {r1.Delivered}");
            Assert.Equal((Tls, Valid, Ocsp, Valid), ((int)r1.Source[1], (int)r1.Why[1], (int)r1.Source[2], (int)r1.Why[2]));
            (int s2, CtResult r2) = Check(logs, one, caSpki, Now, tls: tls);
            Assert.True(s2 == -1 && r2.Verdict == TooFew && (r2.Embedded, r2.Delivered) == (1u, 1u), $"{s2} {r2.Verdict}");
            // no SCT: no SCTs; a policy of one SCT from one operator: compliant with one
            byte[] none = Issue(ca, key, [8], from, to180, [san]);
            Assert.Equal((-1, NoScts, 0u, 2u), Summary(Check(logs, none, caSpki, Now)));
            var lenient = new CtPolicy { ShortCount = 1, Operators = 1 };
            Assert.Equal((0, Compliant, 1u, 1u), Summary(Check(logs, one, caSpki, Now, policy: lenient)));
        }

        // operators: two logs of one operator fall short of two operators
        using (var oneOperator = new NativeLogs([(a.Spki, null, 7, Usable, 0, 0, 0), (b.Spki, null, 7, Usable, 0, 0, 0)]))
        {
            (int s, CtResult r) = Check(oneOperator, Embed(to180, a, b), caSpki, Now);
            Assert.True(s == -1 && r.Verdict == OperatorsShort && r.Operators == 1, $"{s} {r.Verdict} {r.Operators}");
        }

        // current: two logs retired after their SCTs - valid, but none current now
        long since = (long)(Stamped / 1000) + 10;
        using (var retired = new NativeLogs([(a.Spki, null, 1, Retired, since, 0, 0), (b.Spki, null, 2, Retired, since, 0, 0)]))
        {
            Assert.Equal((-1, NotCurrent, 2u, 2u), Summary(Check(retired, Embed(to180, a, b), caSpki, Now)));
            var any = new CtPolicy { Flags = 1 };
            Assert.Equal((0, Compliant, 2u, 2u), Summary(Check(retired, Embed(to180, a, b), caSpki, Now, policy: any)));
        }

        // current: read-only logs are (no longer logging, still trusted), and so is a qualified one beside a retired one
        using (var readOnly = new NativeLogs([(a.Spki, null, 1, ReadOnly, 0, 0, 0), (b.Spki, null, 2, ReadOnly, 0, 0, 0)]))
        {
            Assert.Equal((0, Compliant, 2u, 2u), Summary(Check(readOnly, Embed(to180, a, b), caSpki, Now)));
        }

        using (var qualified = new NativeLogs([(a.Spki, null, 1, Qualified, 0, 0, 0), (b.Spki, null, 2, Retired, since, 0, 0)]))
        {
            Assert.Equal((0, Compliant, 2u, 2u), Summary(Check(qualified, Embed(to180, a, b), caSpki, Now)));
        }
    }

    /// <summary>
    /// The third source: a stapled OCSP response's single response carrying RFC 6962 3.3's SCT list
    /// (1.3.6.1.4.1.11129.2.4.5) - the OCSP reader keeps it (httpasm_ocsp_single.sct_list, not counted among the unknown
    /// identifiers), and its two SCTs, x509 entries, make the certificate compliant by the delivered rule; a single response
    /// without it has none; the list twice in one single response, or an extnValue that is no OCTET STRING (or one with
    /// octets after it), and the response does not read.
    /// </summary>
    [Fact]
    public void TakesTheStaplesScts()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using var a = new TestLog(LogKind.P256);
        using var b = new TestLog(LogKind.P256);
        byte[] caSpki = Spki(ca.Der);
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leaf = new Cert(Issue(ca, key, [5], Pki.From, Pki.To, [Pki.SubjectAltName(Gn.Dns("www.example.com"))]), key,
            new X500DistinguishedName("CN=www.example.com"));
        using var logs = new NativeLogs([(a.Spki, null, 1, Usable, 0, 0, 0), (b.Spki, null, 2, Usable, 0, 0, 0)]);
        byte[] list = List(V1Sct(a, Stamped, V1X509Entry(Stamped, leaf.Der, []), []), V1Sct(b, Stamped, V1X509Entry(Stamped, leaf.Der, []), []));
        const string OcspSctOid = "1.3.6.1.4.1.11129.2.4.5";
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        w.WriteOctetString(list);
        byte[] value = w.Encode();
        var single = Ocsps.Single(leaf, ca);
        byte[] response = Ocsps.Response(ca, single with { Extensions = [new(OcspSctOid, false, value)] });
        fixed (byte* r = response)
        {
            OcspResponse read;
            OcspCursor cursor;
            OcspSingle got;
            Assert.Equal(0, Native.OcspResponseRead(&read, r, (nuint)response.Length));
            Native.OcspCursorInit(&cursor, &read);
            Assert.Equal(1, Native.OcspNext(&cursor, &got));
            Assert.True(got.SctList != null && got.SctListLength == (nuint)list.Length && got.Unknown == 0,
                $"sct list {(nint)got.SctList:x} of {got.SctListLength}, unknown {got.Unknown}");
            Assert.True(new ReadOnlySpan<byte>(got.SctList, list.Length).SequenceEqual(list), "the list's octets");
            byte[] fromStaple = new ReadOnlySpan<byte>(got.SctList, (int)got.SctListLength).ToArray();
            (int status, CtResult result) = Check(logs, leaf.Der, caSpki, Now, ocsp: fromStaple);
            Assert.True(status == 0 && (result.Delivered, result.Count) == (2u, 2u) && result.Source[0] == Ocsp, $"{status} {result.Verdict}");
        }

        byte[] plain = Ocsps.Response(ca, single);
        fixed (byte* r = plain)
        {
            OcspResponse read;
            OcspCursor cursor;
            OcspSingle got;
            Assert.Equal(0, Native.OcspResponseRead(&read, r, (nuint)plain.Length));
            Native.OcspCursorInit(&cursor, &read);
            Assert.Equal(1, Native.OcspNext(&cursor, &got));
            Assert.True(got.SctList == null && got.SctListLength == 0, "a list where there is none");
        }

        foreach ((string what, byte[] broken) in new (string, byte[])[]
        {
            ("the list twice", Ocsps.Response(ca, single with { Extensions = [new(OcspSctOid, false, value), new(OcspSctOid, false, value)] })),
            ("an INTEGER", Ocsps.Response(ca, single with { Extensions = [new(OcspSctOid, false, [0x02, 0x01, 0x01])] })),
            ("no element", Ocsps.Response(ca, single with { Extensions = [new(OcspSctOid, false, [0x04, 0x05, 0x00])] })),
            ("octets after it", Ocsps.Response(ca, single with { Extensions = [new(OcspSctOid, false, [.. value, 0x05, 0x00])] })),
        })
        {
            fixed (byte* r = broken)
            {
                OcspResponse read;
                Assert.True(Native.OcspResponseRead(&read, r, (nuint)broken.Length) == -1, $"{what}: read");
            }
        }

        // another identifier of the SCT list's length (its last arc 6): an unknown extension, no list
        byte[] neighbour = Ocsps.Response(ca, single with { Extensions = [new("1.3.6.1.4.1.11129.2.4.6", false, value)] });
        // two single responses, the first with the list, the second without: the second's list is none (each single response
        // is written whole, so the walk's struct keeps nothing of the one before)
        using var second = new Cert(Issue(ca, key, [6], Pki.From, Pki.To, [Pki.SubjectAltName(Gn.Dns("two.example.com"))]), key,
            new X500DistinguishedName("CN=two.example.com"));
        byte[] two = Ocsps.Response(ca, single with { Extensions = [new(OcspSctOid, false, value)] }, Ocsps.Single(second, ca));
        fixed (byte* r = neighbour)
        fixed (byte* t = two)
        {
            OcspResponse read;
            OcspCursor cursor;
            OcspSingle got;
            Assert.Equal(0, Native.OcspResponseRead(&read, r, (nuint)neighbour.Length));
            Native.OcspCursorInit(&cursor, &read);
            Assert.Equal(1, Native.OcspNext(&cursor, &got));
            Assert.True(got.SctList == null && got.SctListLength == 0 && got.Unknown == 1, $"a neighbour's OID taken: unknown {got.Unknown}");
            Assert.Equal(0, Native.OcspResponseRead(&read, t, (nuint)two.Length));
            Native.OcspCursorInit(&cursor, &read);
            Assert.Equal(1, Native.OcspNext(&cursor, &got));
            Assert.True(got.SctList != null && got.SctListLength == (nuint)list.Length, "the first single response's list");
            Assert.Equal(1, Native.OcspNext(&cursor, &got));
            Assert.True(got.SctList == null && got.SctListLength == 0, "the second single response kept the first's list");
        }
    }

    /// <summary>
    /// The cap: a TLS list of 40 SCTs - 32 judged and recorded, the rest left unread (a peer's list cannot make the client
    /// verify more signatures than HTTPASM_CT_MAX); a valid SCT past the 32nd counts for nothing, and a staple's list that
    /// does not read after them makes no 33rd record. A source whose list does not read is recorded MALFORMED once; an
    /// item of another kind UNSUPPORTED, the walk going on past it.
    /// </summary>
    [Fact]
    public void CapsTheRecords()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using var a = new TestLog(LogKind.P256);
        using var b = new TestLog(LogKind.P256);
        byte[] caSpki = Spki(ca.Der);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] plain = Issue(ca, key, [3], Pki.From, Pki.To, [Pki.SubjectAltName(Gn.Dns("www.example.com"))]);
        using var logs = new NativeLogs([(a.Spki, null, 1, Usable, 0, 0, 0), (b.Spki, null, 2, Usable, 0, 0, 0)]);
        byte[] fromA = V1Sct(a, Stamped, V1X509Entry(Stamped, plain, []), []);
        byte[] fromB = V1Sct(b, Stamped, V1X509Entry(Stamped, plain, []), []);
        byte[] tls = List([.. Enumerable.Repeat(fromA, 39), fromB]);
        (int status, CtResult result) = Check(logs, plain, caSpki, Now, tls: tls);
        Assert.True(status == -1 && result.Count == 32 && result.Delivered == 1 && result.Verdict == TooFew,
            $"{status} count {result.Count} delivered {result.Delivered} verdict {result.Verdict}");
        (status, result) = Check(logs, plain, caSpki, Now, tls: List(fromA, fromB), ocsp: [0, 9, 1]);
        Assert.True(status == 0 && result.Count == 3 && result.Why[2] == Malformed && result.Source[2] == Ocsp,
            $"{status} count {result.Count} why {result.Why[2]}");
        // an item of another kind in a delivered list (01 04: a tree head): recorded UNSUPPORTED, the walk going on
        (status, result) = Check(logs, plain, caSpki, Now, tls: List([1, 4, 0, 0], fromA, fromB));
        Assert.True(status == 0 && result.Count == 3 && result.Why[0] == Unsupported && result.Source[0] == Tls && result.Delivered == 2,
            $"{status} count {result.Count} why {result.Why[0]} delivered {result.Delivered}");
        // full, then a staple's list that does not read: no 33rd record (the record's own bound, not only the walk's)
        (status, result) = Check(logs, plain, caSpki, Now, tls: tls, ocsp: [0, 9, 1]);
        Assert.True(result.Count == 32 && result.Source[31] == Tls && result.Why[31] == Valid, $"count {result.Count}, last source {result.Source[31]}");
    }

    /// <summary>
    /// What httpasm_ct_check and httpasm_sct_verify are owed: a result, an input, a certificate that reads (and whose
    /// extensions do), its length within an opaque&lt;1..2^24-1&gt; (real certificates of 2^24 - 1 and 2^24 octets on each
    /// side of it), logs when a count is given, the reserved fields zero,
    /// a source of the three, a time in [0, 9,223,372,036,854,775] (before 1970, or one whose milliseconds wrap, would
    /// put no SCT in the future: refused, not judged). httpasm_ct_check answers -2 and leaves the result as it was;
    /// httpasm_sct_verify -1. The range's ends themselves are judged.
    /// </summary>
    [Fact]
    public void RefusesWhatItIsOwed()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=CT Root");
        using Cert ca = root.IssueCa("CN=CT CA");
        using var a = new TestLog(LogKind.P256);
        byte[] caSpki = Spki(ca.Der);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] plain = Issue(ca, key, [4], Pki.From, Pki.To, [Pki.SubjectAltName(Gn.Dns("www.example.com"))]);
        using var logs = new NativeLogs([(a.Spki, null, 1, Usable, 0, 0, 0)]);
        byte[] sctOctets = V1Sct(a, Stamped, V1X509Entry(Stamped, plain, []), []);
        // a certificate of exactly so many octets: a filler extension sized by its difference (no DER length form changes
        // near 16 MiB: the lengths grow one for one) - retried, as the CA's ECDSA signature takes 70 to 72 octets at random,
        // so one issuance can miss by an octet or two (each try hits about half the time: 40 leave no chance to miss)
        byte[] Sized(int octets)
        {
            int filler = octets - Issue(ca, key, [9], Pki.From, Pki.To, [new X509Extension(new Oid("1.2.3.4.5"), new byte[1], false)]).Length + 1;
            for (int tries = 0; tries < 40; tries++)
            {
                byte[] made = Issue(ca, key, [9], Pki.From, Pki.To, [new X509Extension(new Oid("1.2.3.4.5"), new byte[filler], false)]);
                if (made.Length == octets)
                {
                    return made;
                }

                filler += octets - made.Length;
            }

            throw new InvalidOperationException($"no filler makes a certificate of {octets} octets");
        }

        fixed (byte* cert = plain)
        fixed (byte* spki = caSpki)
        fixed (byte* list = List(sctOctets))
        {
            var input = new CtInput { Certificate = cert, CertificateLength = (nuint)plain.Length, IssuerKey = spki, IssuerKeyLength = (nuint)caSpki.Length, Time = Now };
            CtResult result;
            Unsafe.InitBlock(&result, 0x5A, (uint)sizeof(CtResult));
            Assert.Equal(-2, Native.CtCheck(null, &input, logs.Logs, (nuint)logs.Count, null));
            Assert.Equal(-2, Native.CtCheck(&result, null, logs.Logs, (nuint)logs.Count, null));
            Assert.Equal(-2, Native.CtCheck(&result, &input, null, 1, null));
            CtInput reserved = input;
            reserved.Reserved = 1;
            Assert.Equal(-2, Native.CtCheck(&result, &reserved, logs.Logs, (nuint)logs.Count, null));
            var policy = new CtPolicy { Reserved = 1 };
            Assert.Equal(-2, Native.CtCheck(&result, &input, logs.Logs, (nuint)logs.Count, &policy));
            CtInput noCert = input;
            noCert.Certificate = null;
            Assert.Equal(-2, Native.CtCheck(&result, &noCert, logs.Logs, (nuint)logs.Count, null));
            CtInput tooLong = input;
            tooLong.CertificateLength = 1 << 24;
            Assert.Equal(-2, Native.CtCheck(&result, &tooLong, logs.Logs, (nuint)logs.Count, null));
            // real certificates at the bound: 2^24 - 1 octets fit an opaque<1..2^24-1> and are judged (no SCTs: -1);
            // 2^24 octets read as DER (a four-octet length) but no entry could carry them: refused
            foreach ((int octets, int expected) in new[] { ((1 << 24) - 1, -1), (1 << 24, -2) })
            {
                byte[] sized = Sized(octets);
                fixed (byte* z = sized)
                {
                    CtInput large = input;
                    large.Certificate = z;
                    large.CertificateLength = (nuint)sized.Length;
                    Assert.True(Native.CtCheck(&result, &large, logs.Logs, (nuint)logs.Count, null) == expected, $"{octets} octets");
                }
            }

            Unsafe.InitBlock(&result, 0x5A, (uint)sizeof(CtResult));         // (the judged one wrote it: the refusals below must not)
            CtInput unread = input;
            unread.CertificateLength -= 1;
            Assert.Equal(-2, Native.CtCheck(&result, &unread, logs.Logs, (nuint)logs.Count, null));
            // a certificate that reads, but whose extensions do not (an empty SCT list): refused by httpasm_ct_check, which
            // reads its own SCTs there; httpasm_sct_verify reads no extension and judges (the SCT is plain's: a signature
            // over another certificate)
            byte[] emptyList = Issue(ca, key, [4], Pki.From, Pki.To, [Pki.SubjectAltName(Gn.Dns("www.example.com")), ListExtension([0, 0])]);
            fixed (byte* e = emptyList)
            {
                CtInput badExtensions = input;
                badExtensions.Certificate = e;
                badExtensions.CertificateLength = (nuint)emptyList.Length;
                Assert.Equal(-2, Native.CtCheck(&result, &badExtensions, logs.Logs, (nuint)logs.Count, null));
                SctCursor c;
                Sct one;
                Assert.Equal(0, Native.SctListInit(&c, list, (nuint)(sctOctets.Length + 4)));
                Assert.Equal(1, Native.SctNext(&c, &one));
                Assert.Equal(Signature, Native.SctVerify(&one, Tls, &badExtensions, logs.Logs, (nuint)logs.Count, null));
            }

            CtInput before1970 = input;
            before1970.Time = -1;
            Assert.Equal(-2, Native.CtCheck(&result, &before1970, logs.Logs, (nuint)logs.Count, null));
            CtInput wrapping = input;
            wrapping.Time = long.MaxValue / 1000 + 1;
            Assert.Equal(-2, Native.CtCheck(&result, &wrapping, logs.Logs, (nuint)logs.Count, null));
            CtInput latest = input;
            latest.Time = long.MinValue;
            Assert.Equal(-2, Native.CtCheck(&result, &latest, logs.Logs, (nuint)logs.Count, null));
            Assert.Equal(0x5A5A5A5Au, result.Verdict);                      // untouched by every refusal
            Assert.Equal(-1, Native.CtCheck(&result, &input, null, 0, null));  // no logs: every SCT unknown
            Assert.Equal((NoScts, 0u), (result.Verdict, result.Count));     // (no SCT of its own: nothing judged)
            // httpasm_sct_verify: one SCT, read from the list
            SctCursor cursor;
            Sct sct;
            Assert.Equal(0, Native.SctListInit(&cursor, list, (nuint)(sctOctets.Length + 4)));
            Assert.Equal(1, Native.SctNext(&cursor, &sct));
            CtLog* found = (CtLog*)1;
            Assert.Equal(-1, Native.SctVerify(null, Tls, &input, logs.Logs, (nuint)logs.Count, &found));
            Assert.Equal(-1, Native.SctVerify(&sct, Tls, null, logs.Logs, (nuint)logs.Count, &found));
            Assert.Equal(-1, Native.SctVerify(&sct, 0, &input, logs.Logs, (nuint)logs.Count, &found));
            Assert.Equal(-1, Native.SctVerify(&sct, 4, &input, logs.Logs, (nuint)logs.Count, &found));
            Assert.Equal(-1, Native.SctVerify(&sct, Tls, &input, null, 1, &found));
            Assert.Equal(-1, Native.SctVerify(&sct, Tls, &unread, logs.Logs, (nuint)logs.Count, &found));
            Assert.Equal(-1, Native.SctVerify(&sct, Tls, &before1970, logs.Logs, (nuint)logs.Count, &found));
            Assert.Equal(-1, Native.SctVerify(&sct, Tls, &wrapping, logs.Logs, (nuint)logs.Count, &found));
            Assert.True(found == (CtLog*)1, "found written by a refusal");
            Assert.Equal(Valid, Native.SctVerify(&sct, Tls, &input, logs.Logs, (nuint)logs.Count, null));
            // the range's ends are judged: at 0 the SCT is in the future; at the last second, valid
            CtInput epoch = input;
            epoch.Time = 0;
            Assert.Equal(Future, Native.SctVerify(&sct, Tls, &epoch, logs.Logs, (nuint)logs.Count, null));
            latest.Time = long.MaxValue / 1000;
            Assert.Equal(Valid, Native.SctVerify(&sct, Tls, &latest, logs.Logs, (nuint)logs.Count, null));
            latest.Tls = list;                                              // (the SCT delivered: one log of two asked)
            latest.TlsLength = (nuint)(sctOctets.Length + 4);
            Assert.Equal(-1, Native.CtCheck(&result, &latest, logs.Logs, (nuint)logs.Count, null));
            Assert.Equal((TooFew, 1u, Valid), (result.Verdict, result.Delivered, result.Why[0]));
        }
    }

    /// <summary>
    /// Writes tests/native/transparency.h (HTTPASM_CT_FIXTURES names the file): the native checks' CT fixtures as C arrays
    /// - the Let's Encrypt chain's end entity (two embedded SCTs: Cloudflare Nimbus2027's and DigiCert Sphinx2027h1's), its
    /// issuer's SubjectPublicKeyInfo, its own SCT list, the two logs' keys and the time it was captured; and an RSA-2048
    /// test log's key with a TLS SCT list of one SCT it signed over that certificate (an x509 entry: the RSA path). Explicit:
    /// the header is committed; run this when the fixtures must change (the RSA key is new each run).
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_CT_FIXTURES is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheNativeFixtures()
    {
        string file = Environment.GetEnvironmentVariable("HTTPASM_CT_FIXTURES")
            ?? throw new InvalidOperationException("HTTPASM_CT_FIXTURES: tests/native/transparency.h's path");
        byte[] leaf = PublicChainTests.Blocks("letsencrypt.chain.pem")[0];
        byte[] issuer = IssuerKey("letsencrypt", leaf);
        long captured = PublicChainTests.Rows()["letsencrypt"].Captured;
        using var cert = X509CertificateLoader.LoadCertificate(leaf);
        byte[] own = new System.Formats.Asn1.AsnReader(cert.Extensions[SctListOid]!.RawData, System.Formats.Asn1.AsnEncodingRules.DER).ReadOctetString();
        var keys = new List<byte[]>();
        foreach (byte[] sct in OwnScts(leaf))
        {
            foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "data", "ct", "logs.tsv")).Where(l => !l.StartsWith('#')))
            {
                string[] f = line.Split('\t');
                if (Convert.FromBase64String(f[3]).AsSpan().SequenceEqual(sct.AsSpan(1, 32)))
                {
                    keys.Add(Convert.FromBase64String(f[4]));
                }
            }
        }

        using var rsa = new TestLog(LogKind.Rsa2048);
        ulong stamp = (ulong)captured * 1000 - 60_000;
        byte[] tls = List(V1Sct(rsa, stamp, V1X509Entry(stamp, leaf, []), []));
        static string Array(string name, byte[] octets) =>
            $"static const uint8_t {name}[{octets.Length}] = {{\n{string.Join(",\n", octets.Chunk(16).Select(c => "    " + string.Join(", ", c.Select(o => $"0x{o:x2}"))))}\n}};\n";
        var text = new System.Text.StringBuilder();
        text.Append("/*\n * transparency.h - M3 step 8a's native fixtures (CtTests.WritesTheNativeFixtures writes this file: do not edit): the\n");
        text.Append(" * Let's Encrypt chain's end entity with its two embedded SCTs, its issuer's key, its SCT list, the two logs' keys, the\n");
        text.Append(" * time it was captured; an RSA-2048 test log's key and a TLS list of one SCT it signed over the same certificate.\n */\n");
        text.Append("#ifndef HTTPASM_TESTS_TRANSPARENCY_H\n#define HTTPASM_TESTS_TRANSPARENCY_H\n\n#include <stdint.h>\n\n");
        text.Append(CultureInfo.InvariantCulture, $"#define TR_TIME {captured}ll\n\n");
        text.Append(Array("tr_leaf", leaf)).Append(Array("tr_issuer", issuer)).Append(Array("tr_own", own));
        text.Append(Array("tr_log_a", keys[0])).Append(Array("tr_log_b", keys[1]));
        text.Append(Array("tr_rsa_log", rsa.Spki)).Append(Array("tr_rsa_tls", tls));
        text.Append("\n#endif\n");
        File.WriteAllText(file, text.ToString().Replace("\r\n", "\n", StringComparison.Ordinal));
    }

    // ---- the fuzzer's seeds ----------------------------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/transparency.c's seeds into the folder HTTPASM_CT_SEEDS names - run by name only
    /// (explicit). Each seed is the fuzzer's input as its header describes it (33 octets of choices, then three items):
    /// transparency.h's end entity under each time, log state, retirement, interval, listing and policy choice, with
    /// the fixture's RSA list delivered and the harness's made SCTs of every kind (flipped and not, stamped before, at
    /// and after the time, with extensions of 0 to 300 octets); each public chain's end entity as a raw certificate (its
    /// own SCTs from the logs of its day); certificates the harness constructs - no extensions at all, the SCT list
    /// alone, first, in the middle, last, beside RFC 9162's extension before and after it, critical, with paddings that
    /// move the TBSCertificate's, the [3]'s and the Extensions' DER lengths across 0x80, 0x100 and 0x10000 when the SCT
    /// list leaves, at each lifetime choice - and raw lists: a public end entity's SCTs delivered (x509 entries: they
    /// fail), version 2 TransItems naming the harness's Ed25519 log, items of other kinds, malformed items and lists,
    /// and more SCTs than HTTPASM_CT_MAX. Nothing random: writing the seeds again changes no committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_CT_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_CT_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_CT_SEEDS: the seeds' folder (tests/fuzz/seeds/transparency)");
        Directory.CreateDirectory(folder);
        int n = 0;

        // the header's octets (tests/fuzz/transparency.c's comment is their definition)
        static byte Control(int certificate, bool issuer, int time, int made) => (byte)(certificate | (issuer ? 4 : 0) | (time << 3) | (made << 5));
        static byte Lists(int tls, int ocsp, bool noPolicy = false, bool anyLog = false, int shortDays = 0) =>
            (byte)(tls | (ocsp << 2) | (noPolicy ? 16 : 0) | (anyLog ? 32 : 0) | (shortDays << 6));
        static byte Counts(int shorter = 0, int longer = 0, int delivered = 0, int operators = 0) =>
            (byte)(shorter | (longer << 2) | (delivered << 4) | (operators << 6));
        static byte A(int state, int op, int since = 0) => (byte)(state | (op << 3) | (since << 5));
        static byte B(int interval = 0, bool left = false, bool twice = false) => (byte)(interval | (left ? 8 : 0) | (twice ? 16 : 0));
        static byte Made(int kind, int stamp = 0, int extensions = 0, bool flip = false) =>
            (byte)(kind | (stamp << 3) | (extensions << 5) | (flip ? 128 : 0));
        // the seven logs (A, B, RSA, H1, H2, H3, H4): usable, operators 0 1 2 3 0 1 2, no retirement, no interval
        byte[] Logs(params (int Log, byte A, byte B)[] changes)
        {
            byte[] logs = [A(2, 0), B(), A(2, 1), B(), A(2, 2), B(), A(2, 3), B(), A(2, 0), B(), A(2, 1), B(), A(2, 2), B()];
            foreach ((int log, byte a, byte b) in changes)
            {
                logs[2 * log] = a;
                logs[(2 * log) + 1] = b;
            }

            return logs;
        }

        void Seed(byte control, byte lists, byte counts, byte[] logs, byte[] made, long raw, byte[] tls, byte[] ocsp, byte[] certificate)
        {
            byte[] header = new byte[33];
            header[0] = control;
            header[1] = lists;
            header[2] = counts;
            logs.CopyTo(header, 4);
            made.CopyTo(header, 18);
            System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(25), raw);
            byte[] Item(byte[] octets) => [(byte)(octets.Length >> 8), (byte)octets.Length, .. octets];
            File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"), [.. header, .. Item(tls), .. Item(ocsp), .. Item(certificate)]);
        }

        // a constructed certificate's spec: c0, c1, the two paddings (24 bits each), then own-list items ([n][n octets])
        static byte[] Construct(int before, int after, bool sct, bool transparency, bool transparencyFirst, bool critical, int lifetime,
            int padBefore, int padAfter, params byte[][] own)
        {
            byte c0 = (byte)(before | (after << 2) | (sct ? 16 : 0) | (transparency ? 32 : 0) | (transparencyFirst ? 64 : 0) | (critical ? 128 : 0));
            return [c0, (byte)lifetime, (byte)(padBefore >> 16), (byte)(padBefore >> 8), (byte)padBefore, (byte)(padAfter >> 16),
                (byte)(padAfter >> 8), (byte)padAfter, .. own.SelectMany(o => (byte[])[(byte)o.Length, .. o])];
        }

        byte[] none = [], all = [Made(0), Made(1), Made(2), Made(3), Made(4), Made(5), Made(6)];
        byte[] leaf = PublicChainTests.Blocks("letsencrypt.chain.pem")[0];
        List<byte[]> leafScts = OwnScts(leaf);
        // a v2 TransItem naming the harness's Ed25519 log H3 (1.3.6.1.4.1.11129.99.3), its signature 64 octets of nothing
        byte[] h3 = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x63, 0x03];
        byte[] v2Item = [0x01, 0x02, (byte)h3.Length, .. h3, 0, 0, 0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 64, .. new byte[64]];
        byte[] v2Precert = [0x01, 0x03, .. v2Item[2..]];
        long tooEarly = -1, latest = long.MaxValue / 1000;

        // transparency.h's end entity: compliant as captured, then each choice that changes the verdict
        Seed(Control(0, true, 0, 0), Lists(0, 0), Counts(), Logs(), none, 0, [], [], []);
        Seed(Control(0, true, 0, 0), Lists(3, 3), Counts(), Logs(), none, 0, [], [], []);
        Seed(Control(0, true, 1, 0), Lists(3, 0), Counts(), Logs(), none, 0, [], [], []);                 // before the stamps
        Seed(Control(0, true, 2, 0), Lists(3, 3), Counts(), Logs(), none, tooEarly, [], [], []);           // refused
        Seed(Control(0, true, 3, 0), Lists(0, 3), Counts(), Logs(), none, 0, [], [], []);                  // the latest time
        Seed(Control(0, true, 0, 0), Lists(0, 0), Counts(), Logs((0, A(4, 0, 5), B()), (1, A(4, 1, 4), B())), none, 0, [], [], []);
        Seed(Control(0, true, 0, 0), Lists(3, 0), Counts(), Logs((0, A(0, 0), B()), (1, A(5, 1), B())), none, 0, [], [], []);
        Seed(Control(0, true, 0, 0), Lists(3, 3), Counts(), Logs((0, A(1, 0), B(1)), (1, A(3, 1), B(2)), (2, A(2, 2), B(3))), none, 0, [], [], []);
        Seed(Control(0, true, 0, 0), Lists(0, 0), Counts(), Logs((0, A(2, 0), B(4)), (1, A(2, 1), B(6)), (2, A(2, 2), B(7))), none, 0, [], [], []);
        Seed(Control(0, true, 0, 0), Lists(3, 0), Counts(), Logs((3, A(7, 3), B()), (4, A(2, 0, 6), B()), (5, A(2, 1, 7), B()), (6, A(2, 2), B(5))),
            none, 0, [], [], []);                                                                          // refused inits
        Seed(Control(0, true, 0, 0), Lists(0, 0), Counts(), Logs((0, A(2, 0), B(0, false, true)), (1, A(2, 1), B(0, true))), none, 0, [], [], []);
        Seed(Control(0, false, 0, 0), Lists(3, 3), Counts(), Logs(), none, 0, [], [], []);                // no issuer key
        Seed(Control(0, true, 0, 0), Lists(3, 3, noPolicy: true), Counts(), Logs(), none, 0, [], [], []);
        Seed(Control(0, true, 0, 0), Lists(3, 3, anyLog: true, shortDays: 3), Counts(3, 3, 3, 3), Logs((0, A(3, 0), B()), (1, A(4, 1, 4), B())),
            none, 0, [], [], []);
        Seed(Control(0, true, 0, 0), Lists(3, 3, shortDays: 2), Counts(1, 1, 1, 1), Logs((0, A(2, 0), B()), (1, A(2, 0), B()), (2, A(2, 0), B())),
            none, 0, [], [], []);                                                                          // one operator
        // the harness's made SCTs over the end entity: every kind, delivered by TLS and by OCSP (even and odd), then variants
        Seed(Control(0, true, 0, 7), Lists(2, 2), Counts(), Logs(), all, 0, [], [], []);
        Seed(Control(0, true, 0, 7), Lists(2, 2), Counts(), Logs(),
            [Made(0, 1), Made(2, 2), Made(4, 3, 3, true), Made(5, 0, 1), Made(6, 1, 2, true), Made(7), Made(3, 0, 3)],
            (TrTime() - 3600) * 1000, [], [], []);
        Seed(Control(0, false, 0, 5), Lists(2, 2), Counts(), Logs(), [Made(2), Made(3), Made(4), Made(5), Made(6)], 0, [], [], []);
        Seed(Control(0, true, 0, 6), Lists(2, 2), Counts(), Logs((3, A(4, 3, 3), B()), (4, A(2, 0), B(2)), (5, A(0, 1), B())),
            [Made(2), Made(3), Made(5), Made(4), Made(6), Made(2, 2)], 0, [], [], []);
        Seed(Control(0, true, 0, 4), Lists(2, 2), Counts(), Logs(), [Made(2), Made(3), Made(2), Made(3)], 0, [0, 2, 0xAB, 0xCD], [1, 4, 0, 0], []);

        // each public chain's end entity, as a raw certificate: its own SCTs judged at its capture
        foreach (string name in PublicChainTests.Rows().Keys.Order(StringComparer.Ordinal))
        {
            byte[] raw = PublicChainTests.Blocks(name + ".chain.pem")[0];
            long captured = PublicChainTests.Rows()[name].Captured;
            Seed(Control(1, true, 2, 3), Lists(2, 0), Counts(), Logs(), [Made(0), Made(2), Made(4)], captured, [], [], raw);
        }

        Seed(Control(1, true, 0, 7), Lists(2, 2), Counts(), Logs(), all, 0, [], [], leaf);

        // constructed certificates: each layout, each length boundary, each lifetime
        Seed(Control(2, true, 0, 2), Lists(0, 0), Counts(), Logs(), [Made(0), Made(1)], 0, [], [], Construct(0, 0, true, false, false, false, 1, 0, 0));
        Seed(Control(2, true, 0, 0), Lists(0, 0), Counts(), Logs(), none, 0, [], [], Construct(0, 0, false, false, false, false, 1, 0, 0));
        Seed(Control(2, true, 0, 7), Lists(2, 2), Counts(), Logs(), all, 0, [], [], Construct(1, 1, true, true, true, false, 4, 100, 50));
        Seed(Control(2, true, 0, 7), Lists(2, 2), Counts(), Logs(), all, 0, [], [], Construct(2, 1, true, true, false, true, 6, 120, 0));
        Seed(Control(3, true, 0, 4), Lists(2, 2), Counts(), Logs(), [Made(4), Made(6), Made(5), Made(0)], 0, [], [],
            Construct(1, 0, false, true, false, false, 0, 30, 0));
        foreach ((int padBefore, int padAfter, int lifetime) in new[]
            { (60, 0, 2), (90, 30, 3), (200, 10, 5), (300, 300, 7), (65_300, 0, 1), (65_400, 200, 4), (65_520, 0, 6), (69_999, 69_999, 0) })
        {
            Seed(Control(2, true, 0, 3), Lists(2, 0), Counts(), Logs(), [Made(0), Made(1), Made(2)], 0, [], [],
                Construct(1, 1, true, false, false, false, lifetime, padBefore, padAfter, [0, 1, 2], [1, 4, 0]));
        }

        Seed(Control(2, true, 0, 2), Lists(0, 0), Counts(), Logs(), [Made(0, 0, 3), Made(1, 1, 1, true)], 0, [], [],
            Construct(3, 3, true, true, true, true, 3, 1000, 2000, [.. v2Item], [0xFF], [1], [0, 0, 0]));

        // raw delivered lists: an end entity's own SCTs as TLS ones, TransItems, other kinds, malformed, past the cap
        Seed(Control(0, true, 0, 0), Lists(1, 1), Counts(), Logs(), none, 0, List([.. leafScts]), List(v2Item, v2Precert), []);
        Seed(Control(0, true, 0, 0), Lists(1, 1), Counts(), Logs(), none, 0, List([1, 4, 0, 0], [0xF0, 1], [2], v2Item), [0, 9, 1], []);
        Seed(Control(0, true, 0, 0), Lists(1, 1), Counts(), Logs(), none, 0, [0, 0], [0, 3, 0, 0, 0], []);
        Seed(Control(0, true, 0, 0), Lists(1, 0), Counts(), Logs(), none, 0, List([.. Enumerable.Repeat(leafScts[0], 40)]), [], []);
        Seed(Control(0, true, 0, 0), Lists(1, 2), Counts(), Logs(), none, 0, List(leafScts[0][..^1]), List(leafScts[1]), []);
        Seed(Control(0, true, 2, 0), Lists(1, 1), Counts(), Logs(), none, latest, List(leafScts[1], leafScts[0]), List(v2Precert), []);
    }

    /// <summary>transparency.h's TR_TIME: the Let's Encrypt chain's capture, seconds since 1970 (the fuzzer's fixture
    /// time).</summary>
    /// <returns>The time.</returns>
    private static long TrTime() => PublicChainTests.Rows()["letsencrypt"].Captured;

    // ---- helpers ---------------------------------------------------------------------------------------------------

    /// <summary>A result's (status, verdict, embedded or delivered count, needed) - the count the rule judged.</summary>
    /// <param name="check">A check's status and result.</param>
    /// <returns>Status, verdict, the embedded count (else the delivered), the needed count.</returns>
    private static (int, uint, uint, uint) Summary((int Status, CtResult Result) check) =>
        (check.Status, check.Result.Verdict, check.Result.Embedded, check.Result.Needed);

    /// <summary>httpasm_ct_check over a certificate, its issuer's key, delivered lists, a time and a policy.</summary>
    /// <param name="logs">The logs.</param>
    /// <param name="certificate">The end entity's DER.</param>
    /// <param name="issuerSpki">Its issuer's SubjectPublicKeyInfo.</param>
    /// <param name="time">The time (seconds).</param>
    /// <param name="tls">A TLS list, or null.</param>
    /// <param name="ocsp">An OCSP list, or null.</param>
    /// <param name="policy">A policy, or null for the defaults.</param>
    /// <returns>The status and the result.</returns>
    private static (int Status, CtResult Result) Check(NativeLogs logs, byte[] certificate, byte[] issuerSpki, long time, byte[]? tls = null,
        byte[]? ocsp = null, CtPolicy? policy = null)
    {
        CtResult result;
        fixed (byte* c = certificate)
        fixed (byte* i = issuerSpki)
        fixed (byte* t = tls)
        fixed (byte* o = ocsp)
        {
            var input = new CtInput
            {
                Certificate = c, CertificateLength = (nuint)certificate.Length, IssuerKey = i, IssuerKeyLength = (nuint)issuerSpki.Length,
                Tls = t, TlsLength = tls is null ? 0 : (nuint)tls.Length, Ocsp = o, OcspLength = ocsp is null ? 0 : (nuint)ocsp.Length, Time = time,
            };
            CtPolicy p = policy ?? default;
            int status = Native.CtCheck(&result, &input, logs.Logs, (nuint)logs.Count, policy is null ? null : &p);
            return (status, result);
        }
    }

    /// <summary>httpasm_sct_verify of one serialized SCT (read from a list of it alone).</summary>
    /// <param name="logs">The logs.</param>
    /// <param name="item">The SCT's octets (a v1 SCT or a v2 TransItem).</param>
    /// <param name="source">Its source.</param>
    /// <param name="certificate">The end entity's DER.</param>
    /// <param name="issuerSpki">Its issuer's key, or null.</param>
    /// <param name="time">The time (seconds).</param>
    /// <param name="index">The index of the log found, -1 for none.</param>
    /// <returns>The verdict.</returns>
    private static int Verify(NativeLogs logs, byte[] item, int source, byte[] certificate, byte[]? issuerSpki, long time, out int index)
    {
        byte[] list = List(item);
        fixed (byte* l = list)
        fixed (byte* c = certificate)
        fixed (byte* i = issuerSpki)
        {
            SctCursor cursor;
            Sct sct;
            Assert.Equal(0, Native.SctListInit(&cursor, l, (nuint)list.Length));
            Assert.Equal(1, Native.SctNext(&cursor, &sct));
            var input = new CtInput
            {
                Certificate = c, CertificateLength = (nuint)certificate.Length, IssuerKey = i,
                IssuerKeyLength = issuerSpki is null ? 0 : (nuint)issuerSpki.Length, Time = time,
            };
            CtLog* found;
            int verdict = Native.SctVerify(&sct, source, &input, logs.Logs, (nuint)logs.Count, &found);
            index = found == null ? -1 : (int)(found - logs.Logs);
            return verdict;
        }
    }

    /// <summary>A certificate's own SCTs, each serialized as the list holds it (read with .NET's ASN.1 reader).</summary>
    /// <param name="certificate">The certificate's DER.</param>
    /// <returns>The SCTs, in order.</returns>
    /// <exception cref="InvalidDataException">The certificate has no SCT list extension.</exception>
    private static List<byte[]> OwnScts(byte[] certificate)
    {
        using var cert = X509CertificateLoader.LoadCertificate(certificate);
        X509Extension extension = cert.Extensions[SctListOid] ?? throw new InvalidDataException("no SCT list");
        byte[] list = new System.Formats.Asn1.AsnReader(extension.RawData, System.Formats.Asn1.AsnEncodingRules.DER).ReadOctetString();
        var scts = new List<byte[]>();
        for (int at = 2; at < list.Length;)
        {
            int length = list[at] << 8 | list[at + 1];
            scts.Add(list[(at + 2)..(at + 2 + length)]);
            at += 2 + length;
        }

        return scts;
    }

    /// <summary>A public chain's end entity's issuer's SubjectPublicKeyInfo (the issuer from the chain, else the anchors).</summary>
    /// <param name="name">The fixture.</param>
    /// <param name="leaf">Its end entity.</param>
    /// <returns>The SubjectPublicKeyInfo DER.</returns>
    /// <exception cref="InvalidDataException">Neither the chain nor the anchors hold the issuer.</exception>
    private static byte[] IssuerKey(string name, byte[] leaf)
    {
        using var end = X509CertificateLoader.LoadCertificate(leaf);
        foreach (byte[] der in PublicChainTests.Blocks(name + ".chain.pem").Skip(1).Concat(PublicChainTests.Blocks(name + ".anchors.pem")))
        {
            using var candidate = X509CertificateLoader.LoadCertificate(der);
            if (candidate.SubjectName.RawData.AsSpan().SequenceEqual(end.IssuerName.RawData))
            {
                return candidate.PublicKey.ExportSubjectPublicKeyInfo();
            }
        }

        throw new InvalidDataException($"{name}: no issuer");
    }

    /// <summary>Chrome's log list as of 2026-12-03 (data/ct/logs.tsv: 162 logs and tiled logs), in native memory.</summary>
    /// <returns>The logs.</returns>
    private static NativeLogs ChromeLogs()
    {
        var rows = new List<(byte[], byte[]?, uint, uint, long, long, long)>();
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "data", "ct", "logs.tsv")))
        {
            if (line.StartsWith('#'))
            {
                continue;
            }

            string[] f = line.Split('\t');
            uint state = f[5] switch
            {
                "qualified" => Qualified,
                "usable" => Usable,
                "readonly" => ReadOnly,
                "retired" => Retired,
                "rejected" => Rejected,
                _ => Pending,
            };
            rows.Add((Convert.FromBase64String(f[4]), null, uint.Parse(f[0], CultureInfo.InvariantCulture), state,
                long.Parse(f[6], CultureInfo.InvariantCulture), long.Parse(f[7], CultureInfo.InvariantCulture), long.Parse(f[8], CultureInfo.InvariantCulture)));
        }

        return new NativeLogs(rows);
    }
}
