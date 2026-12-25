using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// CRL stores (M3 step 7a: asn1/crlstore.asm): each CRL read, judged usable by RFC 5280's rules, its entries indexed
/// and sorted by serial, its issuer indexed by canonical form - the room's arithmetic, every refusal and its answer,
/// the lookups (a binary search; an indirect CRL's certificate issuers), the issuer searches, the PEM bundles' all or
/// nothing, and the flags (delta, profile) validation reads.
/// </summary>
public sealed unsafe class CrlStoreTests
{
    /// <summary>The CRLs' default issuer, a test PKI's root (its key signs them).</summary>
    private static readonly Cert Issuer = Pki.Root("CN=CRL Store Issuer, O=HttpAsm");

    /// <summary>The structures are the sizes the header gives them, in .NET's copies too (httpasm_struct_size 65-68;
    /// the table goes on with step 7b's OCSP structures, whose class checks them and the table's end).</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(456u, Native.StructSize(65));
        Assert.Equal((uint)Unsafe.SizeOf<CrlRecord>(), Native.StructSize(65));
        Assert.Equal(64u, Native.StructSize(66));
        Assert.Equal((uint)Unsafe.SizeOf<CrlStore>(), Native.StructSize(66));
        Assert.Equal(32u, Native.StructSize(67));
        Assert.Equal((uint)Unsafe.SizeOf<CrlQuery>(), Native.StructSize(67));
        Assert.Equal(64u, Native.StructSize(68));
        Assert.Equal((uint)Unsafe.SizeOf<Revocation>(), Native.StructSize(68));
    }

    /// <summary>The room is httpasm.h's formula - 464 octets a CRL, 32 an entry, the DER, 192 of alignment, then an
    /// eight-thousandth and 512 more for the buckets - and SIZE_MAX when any step passes 64 bits.</summary>
    /// <param name="crls">The CRLs.</param>
    /// <param name="entries">Their entries.</param>
    /// <param name="der">Their DER's octets.</param>
    [Theory]
    [InlineData(0UL, 0UL, 0UL)]
    [InlineData(1UL, 0UL, 300UL)]
    [InlineData(3UL, 10_000UL, 400_000UL)]
    [InlineData(100UL, 1_000_000UL, 30_000_000UL)]
    public void SizesItsRoom(ulong crls, ulong entries, ulong der)
    {
        Platform.RequireLinuxX64();
        ulong core = (crls * 464) + (entries * 32) + der + 192;
        Assert.Equal((nuint)(core + (core >> 13) + 512), Native.CrlStoreRoom((nuint)crls, (nuint)entries, (nuint)der));
        Assert.Equal(nuint.MaxValue, Native.CrlStoreRoom(nuint.MaxValue / 300, 0, 0));
        Assert.Equal(nuint.MaxValue, Native.CrlStoreRoom(0, nuint.MaxValue / 16, 0));
        Assert.Equal(nuint.MaxValue, Native.CrlStoreRoom(1, 1, nuint.MaxValue - 100));
        Assert.Equal(nuint.MaxValue, Native.CrlStoreRoom(0, 0, nuint.MaxValue));
    }

    /// <summary>
    /// init refuses no room, a room past the address space's end, and a room that does not hold the buckets - -1 with
    /// the store all zeros, so it holds and finds nothing; a refused store's add has no room (-2) and its query finds
    /// nothing. Sixteen buckets are 64 octets: a room of 64 starting an octet past a 64-aligned address cannot hold
    /// them (their end aligned past its top), one starting on it holds them exactly - taken, with no room for a CRL.
    /// </summary>
    /// <remarks>The rooms are carved from one 64-aligned allocation: a stackalloc's alignment varies from run to run, and
    /// a 64-octet one on a 64-aligned address holds the buckets - init took it about one run in four (CI run
    /// 46928354322's coverage step, where the test expected the refusal).</remarks>
    [Fact]
    public void RefusesRoomsThatCannotHoldIt()
    {
        Platform.RequireLinuxX64();
        CrlStore store;
        Assert.Equal(-1, Native.CrlStoreInit(&store, null, 4096));
        Assert.True(store.Count == 0 && store.Buckets == 0 && store.Room is null);
        Assert.Equal(-1, Native.CrlStoreInit(&store, (void*)(nuint.MaxValue - 16), 64));
        byte* aligned = (byte*)NativeMemory.AlignedAlloc(256, 64);
        try
        {
            Assert.Equal(-1, Native.CrlStoreInit(&store, aligned + 1, 64));    // the buckets aligned past its top
            byte[] crl = Crl(Issuer);
            CrlQuery query;
            byte[] name = Issuer.Name.RawData;
            fixed (byte* p = crl)
            fixed (byte* n = name)
            {
                Assert.Equal(-2, Native.CrlStoreAdd(&store, p, (nuint)crl.Length));
                Assert.Equal(0, Native.CrlStoreQuery(&store, &query, n, (nuint)name.Length));
                Assert.True(Native.CrlStoreNext(&store, &query) is null);
                Assert.Equal(0, Native.CrlStoreInit(&store, aligned, 64));         // the buckets exactly
                Assert.Equal(16u, store.Buckets);
                Assert.Equal(-2, Native.CrlStoreAdd(&store, p, (nuint)crl.Length));
                Assert.Equal(0, Native.CrlStoreQuery(&store, &query, n, (nuint)name.Length));
                Assert.True(Native.CrlStoreNext(&store, &query) is null);
            }
        }
        finally
        {
            NativeMemory.AlignedFree(aligned);
        }
    }

    /// <summary>A CRL added once is held (1), its DER copied (the caller's buffer may go), its parts and extensions
    /// read; the same octets again are held already (0, nothing changes); the record reads back by index.</summary>
    [Fact]
    public void HoldsWhatItAdds()
    {
        Platform.RequireLinuxX64();
        byte[] crl = Crl(Issuer, [Entry([0x05], 1)], number: 7);
        using var store = new NativeCrlStore([crl, (byte[])crl.Clone()]);
        Assert.Equal([1, 0], store.Added);
        Assert.Equal(1u, store.Store->Count);
        CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
        Assert.True(record is not null);
        Assert.True(Native.CrlStoreRecord(store.Store, 1) is null);
        Assert.Equal(crl, new ReadOnlySpan<byte>(record->Der, (int)record->DerLength).ToArray());
        Assert.Equal(1ul, record->IndexCount);
        Assert.Equal(0u, record->Flags);
        Assert.Equal([7], new ReadOnlySpan<byte>(record->Extensions.CrlNumber, (int)record->Extensions.CrlNumberLength).ToArray());
    }

    /// <summary>
    /// What RFC 5280 forbids to use for any certificate's status is refused (-3), nothing kept: a v2 CRL without
    /// cRLNumber, or a critical one (5.2.3: x509-limbo's crlnumber-missing, -critical); no nextUpdate (5.1.2.5); a
    /// critical CRL extension, or entry extension, the library does not process (5.2, 5.3); onlyContainsAttributeCerts
    /// (it covers no public-key certificate); a serial listed twice for one certificate issuer (x509-limbo's
    /// crl-duplicate-revoked-serial).
    /// </summary>
    /// <param name="which">The refusal.</param>
    /// <exception cref="ArgumentOutOfRangeException">A refusal this test does not know (a typo in its data).</exception>
    [Theory]
    [InlineData("no number")]
    [InlineData("critical number")]
    [InlineData("no nextUpdate")]
    [InlineData("critical unknown")]
    [InlineData("critical unknown entry")]
    [InlineData("attribute certificates")]
    [InlineData("twice")]
    [Requirement("RFC5280-5.2-p1", "RFC5280-5.3-p1", "RFC5280-5.2.3-p1#1", "RFC5280-5.2.3-p1#2", "RFC5280-5.1.2.5-p2#1",
        "RFC5280-5.2.5-p8#4")]
    public void RefusesWhatCannotBeUsed(string which)
    {
        Platform.RequireLinuxX64();
        var unknown = new CertificateFactory.Extension("1.3.6.1.4.1.55555.7", true, [0x05, 0x00]);
        byte[] crl = which switch
        {
            "no number" => Crl(Issuer, number: null),
            "critical number" => Crl(Issuer, number: null, extensions: [CrlNumber(1, critical: true)]),
            "no nextUpdate" => CrlFactory.Make(new CrlShape
            {
                Issuer = Issuer.Name.RawData,
                NextUpdate = null,
                Extensions = [AuthorityKeyId(KeyId(Issuer)), CrlNumber(1)],
                Key = Issuer.Key,
            }),
            "critical unknown" => Crl(Issuer, extensions: [unknown]),
            "critical unknown entry" => Crl(Issuer, [Entry([0x05], extensions: [unknown])]),
            "attribute certificates" => Crl(Issuer, extensions: [Idp(onlyAttribute: true)]),
            "twice" => Crl(Issuer, [Entry([0x05], 1), Entry([0x06]), Entry([0x05], 4)]),
            _ => throw new ArgumentOutOfRangeException(nameof(which)),
        };
        using var store = new NativeCrlStore([crl]);
        Assert.Equal([-3], store.Added);
        Assert.Equal(0u, store.Store->Count);
        Assert.Equal((nuint)0, store.Store->DataUsed);
    }

    /// <summary>What does not read is refused (-1): octets that are no CRL, a CRL cut short, and a CRL whose
    /// extension breaks its syntax (httpasm_crl_extensions' refusal) - and an issuer of 65 RDNs, whose canonical form
    /// cannot be made (no query could find it).</summary>
    [Fact]
    public void RefusesWhatDoesNotRead()
    {
        Platform.RequireLinuxX64();
        byte[] good = Crl(Issuer);
        byte[] cut = good[..^1];
        byte[] badExtension = Crl(Issuer, extensions: [new CertificateFactory.Extension("2.5.29.28", true, [0x30, 0x00])]);
        string rdns = string.Join(", ", Enumerable.Range(0, 65).Select(i => $"OU=u{i}"));
        using Cert deep = Pki.Root(rdns);
        byte[] deepIssuer = Crl(deep);
        using var store = new NativeCrlStore([[0x30, 0x00], cut, badExtension, deepIssuer, good]);
        Assert.Equal([-1, -1, -1, -1, 1], store.Added);
    }

    /// <summary>
    /// A v1 CRL - no extensions, so no cRLNumber - is taken (RFC 5280 5's p10: applications that support CRLs
    /// process v1 complete CRLs), flagged HTTPASM_CRL_RECORD_PROFILE (CRLs issued are v2: STRICT does not consult it).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5-p10#2", "RFC5280-5-p10#1")]
    public void TakesVersionOneCrls()
    {
        Platform.RequireLinuxX64();
        byte[] v1 = CrlFactory.Make(new CrlShape { Issuer = Issuer.Name.RawData, Version = null, Key = Issuer.Key });
        using var store = new NativeCrlStore([v1]);
        Assert.Equal([1], store.Added);
        Assert.Equal(2u, Native.CrlStoreRecord(store.Store, 0)->Flags);
    }

    /// <summary>
    /// The tolerable MUSTs of RFC 5280 5 - a CRL that breaks one is held, flagged HTTPASM_CRL_RECORD_PROFILE (only
    /// HTTPASM_PATH_STRICT passes it over): no authorityKeyIdentifier, or a critical one (5.2.1); a cRLNumber past 20
    /// octets (5.2.3); a deltaCRLIndicator or issuingDistributionPoint not critical (5.2.4, 5.2.5); a freshestCRL
    /// critical (5.2.6); (10a) an authorityInfoAccess critical (5.2.7); an entry's certificateIssuer not critical, its
    /// reasonCode or invalidityDate critical (5.3); removeFromCRL in a complete CRL (5.3.1) - and a conforming CRL,
    /// complete or delta (or with an authorityInfoAccess not critical), unflagged.
    /// </summary>
    /// <param name="which">The rule broken, or "none".</param>
    /// <param name="flags">The record's flags expected: 1 delta, 2 profile.</param>
    /// <exception cref="ArgumentOutOfRangeException">A rule this test does not know (a typo in its data).</exception>
    [Theory]
    [InlineData("none", 0u)]
    [InlineData("delta", 1u)]
    [InlineData("no aki", 2u)]
    [InlineData("critical aki", 2u)]
    [InlineData("number 21 octets", 2u)]
    [InlineData("number 20 octets", 0u)]
    [InlineData("delta not critical", 3u)]
    [InlineData("idp not critical", 2u)]
    [InlineData("freshest critical", 2u)]
    [InlineData("aia", 0u)]
    [InlineData("aia critical", 2u)]
    [InlineData("certificate issuer not critical", 2u)]
    [InlineData("critical reason", 2u)]
    [InlineData("critical invalidity", 2u)]
    [InlineData("remove in complete", 2u)]
    [InlineData("remove in delta", 1u)]
    [Requirement("RFC5280-5.2.1-p2#1", "RFC5280-5.2.3-p4#1", "RFC5280-5.2.3-p4#2", "RFC5280-5.2.4-p3", "RFC5280-5.2.6-p1#1",
        "RFC5280-5.3.3-p5", "RFC5280-5-p10#1", "RFC5280-5.2-p2", "RFC5280-5.2.1-p2#2", "RFC5280-5.2.7-p2", "RFC5280-B-p3#1",
        "RFC5280-B-p3#2")]
    public void FlagsWhatBreaksTheProfile(string which, uint flags)
    {
        Platform.RequireLinuxX64();
        byte[] twenty = [0x7F, .. Enumerable.Repeat((byte)0x11, 19)];
        byte[] invalidity = Pki.Der(w => w.WriteGeneralizedTime(RevokedOn, omitFractionalSeconds: true));
        byte[] freshest = Pki.Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, true));
            w.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, true));
            Gn.Uri("http://example.com/delta.crl").Write(w);
            w.PopSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, true));
            w.PopSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, true));
            w.PopSequence();
            w.PopSequence();
        });
        // (M3 step 10a) authorityInfoAccess (5.2.7): one caIssuers AccessDescription, well formed - so only its
        // criticality counts
        byte[] aia = Pki.Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.WriteObjectIdentifier("1.3.6.1.5.5.7.48.2");
            Gn.Uri("http://example.com/ca.cer").Write(w);
            w.PopSequence();
            w.PopSequence();
        });
        byte[] crl = which switch
        {
            "none" => Crl(Issuer, [Entry([0x05], 1)]),
            "aia" => Crl(Issuer, extensions: [new("1.3.6.1.5.5.7.1.1", false, aia)]),
            "aia critical" => Crl(Issuer, extensions: [new("1.3.6.1.5.5.7.1.1", true, aia)]),
            "delta" => Crl(Issuer, number: 2, extensions: [Delta(1)]),
            "no aki" => Crl(Issuer, aki: false),
            "critical aki" => Crl(Issuer, aki: false, extensions: [AuthorityKeyId(KeyId(Issuer), critical: true)]),
            "number 21 octets" => Crl(Issuer, number: null,
                extensions: [new("2.5.29.20", false, [0x02, 21, 0x00, 0x80, .. Enumerable.Repeat((byte)0x11, 19)])]),
            "number 20 octets" => Crl(Issuer, number: null, extensions: [new("2.5.29.20", false, [0x02, 20, .. twenty])]),
            "delta not critical" => Crl(Issuer, number: 2, extensions: [Delta(1, critical: false)]),
            "idp not critical" => Crl(Issuer, extensions: [Idp(onlyUser: true, critical: false)]),
            "freshest critical" => Crl(Issuer, extensions: [new("2.5.29.46", true, freshest)]),
            "certificate issuer not critical" => Crl(Issuer, [Entry([0x05], extensions:
                [CertificateIssuer([Gn.Directory("CN=Other CA")], critical: false)])], extensions: [Idp(indirect: true)]),
            "critical reason" => Crl(Issuer, [Entry([0x05], extensions: [ReasonCode(1, critical: true)])]),
            "critical invalidity" => Crl(Issuer, [Entry([0x05], extensions: [new("2.5.29.24", true, invalidity)])]),
            "remove in complete" => Crl(Issuer, [Entry([0x05], 8)]),
            "remove in delta" => Crl(Issuer, [Entry([0x05], 8)], number: 2, extensions: [Delta(1)]),
            _ => throw new ArgumentOutOfRangeException(nameof(which)),
        };
        using var store = new NativeCrlStore([crl]);
        Assert.Equal([1], store.Added);
        Assert.Equal(flags, Native.CrlStoreRecord(store.Store, 0)->Flags);
    }

    /// <summary>
    /// Every entry of a CRL is found by its serial and the CRL's issuer, whatever the order it is listed in and
    /// whatever its length - one octet to twenty, negative ones (4.1.2.2: users handle them gracefully), serials that
    /// agree in their first eight octets and differ after - and a serial not listed is not found, nor a listed one
    /// under another issuer. The entry found is the listing's: its serial, date and reason.
    /// </summary>
    /// <param name="order">The order the CRL lists them in.</param>
    [Theory]
    [InlineData("ascending")]
    [InlineData("descending")]
    [InlineData("shuffled")]
    public void FindsEveryEntry(string order)
    {
        Platform.RequireLinuxX64();
        var random = new Random(7);
        var serials = new List<byte[]>();
        for (int length = 1; length <= 20; length++)
        {
            for (int k = 0; k < 6; k++)
            {
                byte[] s = new byte[length];
                random.NextBytes(s);
                s[0] = length > 1 ? (byte)((s[0] & 0x7F) | 0x01) : (byte)(k + 1);   // positive, minimal
                serials.Add(s);
            }
        }

        serials.Add([0xFF]);                                    // -1
        serials.Add([0x80, 0x00]);                              // a negative two-octet serial
        byte[] shared = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x08, 0x01];
        serials.Add(shared);                                    // the same first eight, then apart
        serials.Add([.. shared[..8], 0x02]);
        serials.Add([.. shared[..8], 0x02, 0x00]);
        serials = order switch
        {
            "ascending" => [.. serials.OrderBy(s => s.Length).ThenBy(s => Convert.ToHexString(s))],
            "descending" => [.. serials.OrderByDescending(s => s.Length).ThenByDescending(s => Convert.ToHexString(s))],
            _ => [.. serials.OrderBy(_ => random.Next())],
        };
        byte[] crl = Crl(Issuer, [.. serials.Select((s, i) => Entry(s, i % 11 == 7 ? 0 : i % 11))]);
        using var store = new NativeCrlStore([crl]);
        Assert.Equal([1], store.Added);
        CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
        byte[] issuer = Issuer.Name.RawData;
        for (int i = 0; i < serials.Count; i++)
        {
            CrlEntry entry;
            Assert.Equal(1, Find(record, &entry, serials[i], issuer));
            Assert.Equal(serials[i], new ReadOnlySpan<byte>(entry.Serial, (int)entry.SerialLength).ToArray());
            Assert.Equal((uint)(i % 11 == 7 ? 0 : i % 11), entry.Reason);
            Assert.Equal(RevokedOn.ToUnixTimeSeconds(), entry.RevocationDate);
        }

        CrlEntry none;
        Assert.Equal(0, Find(record, &none, [0x7E, 0x01, 0x02], issuer));
        Assert.Equal(0, Find(record, &none, [.. shared[..8], 0x03], issuer));
        Assert.Equal(0, Find(record, &none, [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], issuer));
        Assert.Equal(0, Find(record, &none, serials[0], new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=Someone Else").RawData));
    }

    /// <summary>A large CRL - ten thousand entries, x509-limbo's crl-very-large - is indexed and every entry found by
    /// a binary search; its room is the formula's exactly.</summary>
    [Fact]
    public void IndexesLargeCrls()
    {
        Platform.RequireLinuxX64();
        var entries = new List<CrlEntrySpec>();
        for (int i = 0; i < 10_000; i++)
        {
            byte[] s = BitConverter.GetBytes(0x4000_0000 + (i * 7919 % 10_000));
            Array.Reverse(s);
            entries.Add(Entry(s));
        }

        byte[] crl = Crl(Issuer, entries);
        using var store = new NativeCrlStore([crl]);
        Assert.Equal([1], store.Added);
        CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
        Assert.Equal(10_000ul, record->IndexCount);
        byte[] issuer = Issuer.Name.RawData;
        for (int i = 0; i < 10_000; i += 97)
        {
            byte[] s = BitConverter.GetBytes(0x4000_0000 + i);
            Array.Reverse(s);
            CrlEntry entry;
            Assert.Equal(1, Find(record, &entry, s, issuer));
        }
    }

    /// <summary>
    /// An indirect CRL (RFC 5280 5.3.3): entries before any certificateIssuer are the CRL issuer's certificates; an
    /// entry's certificateIssuer names whose they are from it on. One serial may be listed for several issuers
    /// (sorted by serial then issuer, so each listing is found), up to 64 of them; 65 is refused (-3: the bound a
    /// lookup's walk keeps).
    /// </summary>
    [Fact]
    public void FindsAnIndirectCrlsCertificatesByIssuer()
    {
        Platform.RequireLinuxX64();
        byte[] serial = [0x2A];
        var entries = new List<CrlEntrySpec> { Entry(serial, 1) };            // the CRL issuer's own
        for (int i = 0; i < 63; i++)
        {
            entries.Add(Entry(serial, 4, [CertificateIssuer([Gn.Directory($"CN=Sub CA {i}")])]));
        }

        byte[] indirect = Crl(Issuer, entries, extensions: [Idp(indirect: true)]);
        byte[] tooMany = Crl(Issuer, [.. entries, Entry(serial, 5, [CertificateIssuer([Gn.Directory("CN=Sub CA 63")])])],
            extensions: [Idp(indirect: true)]);
        using var store = new NativeCrlStore([indirect, tooMany]);
        Assert.Equal([1, -3], store.Added);
        CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
        CrlEntry entry;
        Assert.Equal(1, Find(record, &entry, serial, Issuer.Name.RawData));
        Assert.Equal(1u, entry.Reason);
        Assert.True(entry.CertificateIssuer is null, "the CRL issuer's own entry names no certificate issuer");
        // another encoding of a sub-CA's name finds its entry: RFC 5280 7.1's comparison
        Assert.Equal(1, Find(record, &entry, serial,
            new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=sub ca 41").RawData));
        Assert.Equal(4u, entry.Reason);
        Assert.True(entry.CertificateIssuer is not null);
        Assert.Equal(0, Find(record, &entry, serial,
            new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=Sub CA 99").RawData));
    }

    /// <summary>One serial twice for two certificate issuers is no twin (an indirect CRL lists both), and the store
    /// holds it.</summary>
    [Fact]
    public void TakesOneSerialForTwoIssuers()
    {
        Platform.RequireLinuxX64();
        byte[] crl = Crl(Issuer, [Entry([0x05], 1), Entry([0x05], 1, [CertificateIssuer([Gn.Directory("CN=Other CA")])])],
            extensions: [Idp(indirect: true)]);
        using var store = new NativeCrlStore([crl]);
        Assert.Equal([1], store.Added);
    }

    /// <summary>A search by issuer finds an issuer's CRLs newest added first, for the issuer's name in another
    /// encoding too (7.1), nothing for another name, and -1 for octets that are no Name.</summary>
    [Fact]
    public void FindsAnIssuersCrls()
    {
        Platform.RequireLinuxX64();
        using Cert other = Pki.Root("CN=Another CRL Issuer");
        byte[] first = Crl(Issuer, number: 1);
        byte[] second = Crl(Issuer, number: 2);
        byte[] third = Crl(other);
        using var store = new NativeCrlStore([first, second, third]);
        Assert.Equal([1, 1, 1], store.Added);
        byte[] folded = new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=crl store issuer, O=httpasm").RawData;
        foreach (byte[] name in new[] { Issuer.Name.RawData, folded })
        {
            CrlQuery query;
            fixed (byte* n = name)
            {
                Assert.Equal(0, Native.CrlStoreQuery(store.Store, &query, n, (nuint)name.Length));
                CrlRecord* a = Native.CrlStoreNext(store.Store, &query);
                CrlRecord* b = Native.CrlStoreNext(store.Store, &query);
                Assert.True(a == Native.CrlStoreRecord(store.Store, 1) && b == Native.CrlStoreRecord(store.Store, 0));
                Assert.True(Native.CrlStoreNext(store.Store, &query) is null);
            }
        }

        byte[] nobody = new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=Nobody").RawData;
        CrlQuery q;
        fixed (byte* n = nobody)
        {
            Assert.Equal(0, Native.CrlStoreQuery(store.Store, &q, n, (nuint)nobody.Length));
            Assert.True(Native.CrlStoreNext(store.Store, &q) is null);
        }

        byte[] junk = [0x04, 0x01, 0x00];
        fixed (byte* n = junk)
        {
            Assert.Equal(-1, Native.CrlStoreQuery(store.Store, &q, n, (nuint)junk.Length));
            Assert.True(Native.CrlStoreNext(store.Store, &q) is null);
        }
    }

    /// <summary>
    /// The room's bounds: a store sized for some CRLs takes them and answers -2 for one more (its record and DER, or
    /// its index beside them); nothing of the refused one is kept.
    /// </summary>
    [Fact]
    public void RefusesWhatTheRoomDoesNotHold()
    {
        Platform.RequireLinuxX64();
        byte[] small = Crl(Issuer, [Entry([0x01])]);
        byte[] wide = Crl(Issuer, [.. Enumerable.Range(1, 200).Select(i => Entry([(byte)(i % 100 + 1), (byte)i]))], number: 2);
        nuint exact = Native.CrlStoreRoom(1, 1, (nuint)small.Length);
        using var one = new NativeCrlStore([small, wide], exact);
        Assert.Equal(1, one.Added[0]);
        Assert.Equal(-2, one.Added[1]);
        Assert.Equal(1u, one.Store->Count);
        // the index alone not fitting: room for the second's record and DER, not its 200 entries
        nuint tight = Native.CrlStoreRoom(2, 1, (nuint)(small.Length + wide.Length));
        using var two = new NativeCrlStore([small, wide], tight);
        Assert.Equal([1, -2], two.Added);
    }

    /// <summary>
    /// A PEM bundle: every X509 CRL block added, CRLs refused counted in skipped (-1, -3), CRLs held passed over,
    /// other labels ignored - "CERTIFICATE", and (10a) "CRL", the label RFC 7468 6 has generators never write and
    /// parsers not take for "X509 CRL"; a malformed block, or a room that runs out, leaves the store as it was before
    /// the call - all or nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC7468-6-p1", "RFC7468-6-p4#3")]
    public void AddsPemBundlesAllOrNothing()
    {
        Platform.RequireLinuxX64();
        using Cert other = Pki.Root("CN=PEM CRL Issuer");
        byte[] a = Crl(Issuer, number: 11);
        byte[] b = Crl(other, [Entry([0x09], 1)]);
        byte[] refused = Crl(Issuer, number: null);
        // (M3 step 10a) a good CRL under the label RFC 7468 6 forbids generators, "CRL": no "X509 CRL", so passed over
        // as any other label (6: parsers SHOULD NOT treat it as equivalent) - neither added nor counted as skipped
        byte[] legacy = Crl(other, number: 21);
        string text = Pem("X509 CRL", a) + Pem("CERTIFICATE", other.Der) + Pem("X509 CRL", refused) + Pem("CRL", legacy) +
            Pem("X509 CRL", b) + Pem("X509 CRL", a);
        nuint room = Native.CrlStoreRoom(3, 1, (nuint)(a.Length + b.Length + refused.Length));
        void* memory = NativeMemory.AllocZeroed(room);
        try
        {
            CrlStore store;
            Assert.Equal(0, Native.CrlStoreInit(&store, memory, room));
            byte[] octets = Encoding.ASCII.GetBytes(text);
            fixed (byte* p = octets)
            {
                Assert.Equal(2L, Native.CrlStoreAddPem(&store, p, (nuint)octets.Length));
            }

            Assert.Equal(2u, store.Count);
            Assert.Equal(1u, store.Skipped);
            nuint used = store.DataUsed;
            byte[] broken = Encoding.ASCII.GetBytes(Pem("X509 CRL", Crl(Issuer, number: 12)) + "-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n");
            fixed (byte* p = broken)
            {
                Assert.Equal(-1L, Native.CrlStoreAddPem(&store, p, (nuint)broken.Length));
            }

            Assert.True(store.Count == 2 && store.Skipped == 1 && store.DataUsed == used, "a malformed block left the store as it was");
            byte[] big = Encoding.ASCII.GetBytes(Pem("X509 CRL", Crl(Issuer, number: 13)) +
                Pem("X509 CRL", Crl(Issuer, [.. Enumerable.Range(1, 3000).Select(i => Entry([(byte)(i % 120 + 1), (byte)i, 1]))], number: 14)));
            fixed (byte* p = big)
            {
                Assert.Equal(-2L, Native.CrlStoreAddPem(&store, p, (nuint)big.Length));
            }

            Assert.True(store.Count == 2 && store.Skipped == 1 && store.DataUsed == used, "a room run out left the store as it was");
            CrlQuery query;
            byte[] name = Issuer.Name.RawData;
            fixed (byte* n = name)
            {
                Assert.Equal(0, Native.CrlStoreQuery(&store, &query, n, (nuint)name.Length));
                CrlRecord* found = Native.CrlStoreNext(&store, &query);
                Assert.True(found is not null && found->DerLength == (nuint)a.Length);
                Assert.True(Native.CrlStoreNext(&store, &query) is null, "the rolled-back CRLs are unlinked");
            }
        }
        finally
        {
            NativeMemory.Free(memory);
        }
    }

    /// <summary>
    /// (M3 step 7d) httpasm_crl_store_load: a DER file is one CRL (the whole file); a PEM file's "X509 CRL" blocks
    /// are its CRLs (a CERTIFICATE block passed over, a CRL add refuses counted in skipped); a CRL named twice is
    /// held once; a directory's entries are read as files - hidden ones, subdirectories, a DER that is no CRL, a
    /// malformed PEM and an empty file left out. The loaded store is searchable (each issuer's CRLs found, newest
    /// added first) and httpasm_crl_store_free frees it. A missing path (-3), a named DER that is no CRL (-1) and a
    /// named PEM with a malformed block (-1) fail the load; no paths make an empty store, and a named PEM text with no
    /// CRL adds none. The DER file's CRL lists 64 revoked certificates and the PEM's one: the store's room is sized
    /// from the counts the loader takes of each (a DER file's entries uncounted left its CRL no room - add's -2,
    /// "skipped" - which a CRL of no entries never showed: the step 7d mutation run's t4). (M5's client, C5) A pipe in the directory is
    /// passed over, and the load does not wait for its writer; but a file of more than 64 MiB there fails the load (-5), for a list left out in silence is one nobody checks against.
    /// </summary>
    [Fact]
    public void LoadsCrlFilesAndDirectories()
    {
        Platform.RequireLinuxX64();
        using Cert other = Pki.Root("CN=Loaded CRL Issuer");
        byte[] a = Crl(Issuer, [.. Enumerable.Range(1, 64).Select(i => Entry([(byte)i]))], number: 21);
        byte[] b = Crl(other, [Entry([0x0A], 1)], number: 22);
        byte[] refused = Crl(Issuer, number: null);                   // a v2 CRL without cRLNumber: add's -3
        string dir = Directory.CreateTempSubdirectory("httpasm-crls-").FullName;
        try
        {
            string der = Path.Combine(dir, "a.crl");
            File.WriteAllBytes(der, a);
            string pem = Path.Combine(dir, "bundle.pem");
            File.WriteAllText(pem, Pem("X509 CRL", b) + Pem("CERTIFICATE", other.Der) + Pem("X509 CRL", refused) + Pem("X509 CRL", a));
            File.WriteAllBytes(Path.Combine(dir, ".hidden.crl"), Crl(other, number: 23));
            Directory.CreateDirectory(Path.Combine(dir, "sub"));
            File.WriteAllBytes(Path.Combine(dir, "sub", "c.crl"), Crl(other, number: 24));
            string notACrl = Path.Combine(dir, "certificate.der");
            File.WriteAllBytes(notACrl, other.Der);
            string broken = Path.Combine(dir, "broken.pem");
            File.WriteAllText(broken, "-----BEGIN X509 CRL-----\n!!!!\n-----END X509 CRL-----\n");
            File.WriteAllBytes(Path.Combine(dir, "empty"), []);
            string noCrl = Path.Combine(dir, "only-a-certificate.pem");
            File.WriteAllText(noCrl, Pem("CERTIFICATE", other.Der));
            Assert.Equal(0, Native.MakeFifo(Path.Combine(dir, "pipe"), 0x180));

            foreach ((string what, string[] paths, uint count, uint skipped) in new (string, string[], uint, uint)[]
            {
                ("a DER file", [der], 1, 0),
                ("a PEM file", [pem], 2, 1),
                ("a CRL named twice", [der, pem], 2, 1),
                ("a directory", [dir], 2, 1),
                ("a PEM text of no CRL", [noCrl], 0, 0),
                ("no paths", [], 0, 0),
            })
            {
                CrlStore* store = LoadCrls(out int error, paths);
                try
                {
                    Assert.True(store is not null && error == 0, $"{what}: error {error}");
                    Assert.True(store->Count == count && store->Skipped == skipped, $"{what}: {store->Count} held, {store->Skipped} skipped");
                    if (count == 2)
                    {
                        // each issuer's CRL found where it is held (the issuer's own: a by its number, b by its entry)
                        foreach ((Cert issuer, byte[] crl) in new[] { (Issuer, a), (other, b) })
                        {
                            CrlQuery query;
                            byte[] name = issuer.Name.RawData;
                            fixed (byte* n = name)
                            {
                                Assert.Equal(0, Native.CrlStoreQuery(store, &query, n, (nuint)name.Length));
                                CrlRecord* found = Native.CrlStoreNext(store, &query);
                                Assert.True(found is not null && new ReadOnlySpan<byte>(found->Der, (int)found->DerLength).SequenceEqual(crl),
                                    $"{what}: {issuer.Name.Name}'s CRL");
                                Assert.True(Native.CrlStoreNext(store, &query) is null, $"{what}: one CRL of {issuer.Name.Name}");
                            }
                        }
                    }
                }
                finally
                {
                    Native.CrlStoreFree(store);
                }
            }

            foreach ((string what, string path, int expected) in new[]
            {
                ("a missing file", Path.Combine(dir, "missing.crl"), -3),
                ("a named DER that is no CRL", notACrl, -1),
                ("a named PEM with a malformed block", broken, -1),
            })
            {
                CrlStore* store = LoadCrls(out int error, path);
                Assert.True(store is null && error == expected, $"{what}: error {error}");
            }

            using (FileStream large = File.Create(Path.Combine(dir, "large.crl")))
            {
                large.SetLength((64L << 20) + 1);
            }

            Assert.True(LoadCrls(out int refusal, dir) is null && refusal == -5, $"a directory with a file past 64 MiB: error {refusal}");
            Native.CrlStoreFree(null);                                   // nothing, as free(NULL)
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>httpasm_crl_store_load over paths.</summary>
    /// <param name="error">Receives *error.</param>
    /// <param name="paths">The paths.</param>
    /// <returns>The store (CrlStoreFree it), or null.</returns>
    private static CrlStore* LoadCrls(out int error, params string[] paths)
    {
        nint[] strings = [.. paths.Select(p => Marshal.StringToCoTaskMemUTF8(p))];
        try
        {
            int e;
            CrlStore* store;
            fixed (nint* p = strings)
            {
                store = Native.CrlStoreLoad((byte**)p, (nuint)strings.Length, &e);
            }

            error = e;
            return store;
        }
        finally
        {
            foreach (nint s in strings)
            {
                Marshal.FreeCoTaskMem(s);
            }
        }
    }

    /// <summary>
    /// The benchmarks' committed revocation fixtures (data/revocation: RevocationTests.WritesTheBenchmarksCrls' files,
    /// without which benchmarks/bench's revocation rows abort) still hold: the CA's CRL is added and its 10,000 entries
    /// indexed; it lists its first entry's serial and not the leaf's; and the [leaf, CA] path validates at 2026-06-01
    /// with both CRLs consulted for every certificate, hard - so a change to the library or to the files that would
    /// break the rows fails here first (PathTests.ValidatesTheBenchmarksChains' twin).
    /// </summary>
    [Fact]
    public void HoldsTheBenchmarksFixtures()
    {
        Platform.RequireLinuxX64();
        string folder = Path.Combine(AppContext.BaseDirectory, "data", "revocation");
        byte[] Read(string name) => File.ReadAllBytes(Path.Combine(folder, name));
        byte[] root = Read("root.der"), ca = Read("ca.der"), leaf = Read("leaf.der"), rootCrl = Read("root.crl"), caCrl = Read("ca.crl");
        using var store = new NativeCrlStore([caCrl]);
        Assert.Equal([1], store.Added);
        CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
        Assert.Equal(10_000ul, record->IndexCount);
        // the first entry's serial and the CRL's issuer, by .NET's own reader: CertificateList { TBSCertList { version,
        // signature, issuer, thisUpdate, nextUpdate, revokedCertificates { { userCertificate, ... } ... } ... } }
        System.Formats.Asn1.AsnReader tbs = new System.Formats.Asn1.AsnReader(caCrl, System.Formats.Asn1.AsnEncodingRules.DER)
            .ReadSequence().ReadSequence();
        tbs.ReadInteger();
        tbs.ReadSequence();
        byte[] issuer = tbs.ReadEncodedValue().ToArray();
        tbs.ReadEncodedValue();
        tbs.ReadEncodedValue();
        byte[] first = tbs.ReadSequence().ReadSequence().ReadIntegerBytes().ToArray();
        CrlEntry entry;
        Assert.Equal(1, Find(record, &entry, first, issuer));
        Assert.Equal(0, Find(record, &entry, SerialOf(leaf), issuer));
        long at = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        Verdict v = Pki.Validate(root, [leaf, ca], time: at, purpose: 1u << 1, revocation: new RevocationSpec([rootCrl, caCrl]));
        Assert.True(v.Status == 0, v.ToString());
    }

    /// <summary>
    /// httpasm_crl_record_find takes an issuer of the CRL issuer's very octets for the CRL's own at once (no Name
    /// checked nor compared) and compares any other by RFC 5280 7.1 - so an issuer of the same length that differs in
    /// one octet, early (where the comparison takes eight octets at a time) or last (one at a time), names another
    /// issuer: the serial is not its; and one written otherwise but naming the same - an attribute's PrintableString
    /// for its UTF8String, or the reverse - is the CRL's issuer: the serial found.
    /// </summary>
    [Fact]
    public void ComparesIssuersOfTheSameLengthOctetByOctet()
    {
        Platform.RequireLinuxX64();
        byte[] serial = [0x12, 0x34, 0x56];
        using var store = new NativeCrlStore([Crl(Issuer, [Entry(serial, 1)])]);
        CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
        byte[] issuer = Issuer.Name.RawData;
        // an attribute's value inside the eight-octet steps, and a tail the octet steps take (the name's length no
        // multiple of eight)
        int at = issuer.AsSpan().IndexOf("HttpAsm"u8);
        Assert.True(at > 2 && at < issuer.Length - issuer.Length % 8 && issuer.Length % 8 != 0, $"HttpAsm at {at} of {issuer.Length}");
        byte[] early = (byte[])issuer.Clone();
        early[at] ^= 0x02;                                              // "JttpAsm": another name (not a case: 7.1 folds those)
        byte[] last = (byte[])issuer.Clone();
        last[^1] ^= 0x01;                                               // the last value's last letter another ("Issues")
        byte[] retyped = (byte[])issuer.Clone();
        retyped[at - 2] = retyped[at - 2] == 0x0C ? (byte)0x13 : (byte)0x0C; // UTF8String <-> PrintableString
        CrlEntry entry;
        Assert.Equal(1, Find(record, &entry, serial, issuer));
        Assert.Equal(0, Find(record, &entry, serial, early));
        Assert.Equal(0, Find(record, &entry, serial, last));
        Assert.Equal(0, Find(record, &entry, serial, issuer[..^1]));   // its octets but the last: no Name at all
        Assert.Equal(1, Find(record, &entry, serial, retyped));
        Assert.Equal(1u, entry.Reason);
    }

    /// <summary>
    /// Serials that share their first eight octets as the index holds them (a short serial left-aligned, zeros after
    /// it) but differ in length are apart: the search compares the lengths with the prefixes, as one number, and finds
    /// each of 0x12, 0x1200 and 0x120000, and of two long serials of one eight-octet start; 0x12000000 and a third long
    /// length, listed nowhere, are not found.
    /// </summary>
    [Fact]
    public void FindsSerialsOfOnePrefixAndOtherLengths()
    {
        Platform.RequireLinuxX64();
        byte[] start = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
        byte[][] listed = [[0x12], [0x12, 0x00], [0x12, 0x00, 0x00], [.. start, 0x01], [.. start, 0x01, 0x02], [0x7F]];
        using var store = new NativeCrlStore([Crl(Issuer, [.. listed.Select(s => Entry(s))])]);
        CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
        byte[] issuer = Issuer.Name.RawData;
        CrlEntry entry;
        foreach (byte[] s in listed)
        {
            Assert.Equal(1, Find(record, &entry, s, issuer));
            Assert.Equal(s, new ReadOnlySpan<byte>(entry.Serial, (int)entry.SerialLength).ToArray());
        }

        Assert.Equal(0, Find(record, &entry, [0x12, 0x00, 0x00, 0x00], issuer));
        Assert.Equal(0, Find(record, &entry, [.. start, 0x01, 0x02, 0x03], issuer));
    }

    /// <summary>
    /// A CRL's digest is made once, when the store adds it (7a's lever), by its signatureAlgorithm's hash: SHA-256,
    /// SHA-384 or SHA-512 of its TBSCertList for ECDSA, PKCS #1 v1.5 and RSASSA-PSS (the hash its parameters name), the
    /// octets past it zeros; none for pure EdDSA (Ed25519 signs the list itself), an algorithm the library does not
    /// verify (ecdsa-with-SHA1) or a malformed one (ECDSA with parameters). The CRL is added either way: its signature
    /// is verified in a validation alone (the signatures here are ECDSA's whatever the algorithm says).
    /// </summary>
    [Fact]
    public void MakesEachCrlsDigestOnceWhenAdded()
    {
        Platform.RequireLinuxX64();
        using RSA rsa = RSA.Create(2048);
        byte[] Ecdsa(HashAlgorithmName hash) => X509SignatureGenerator.CreateForECDsa(Issuer.Key).GetSignatureAlgorithmIdentifier(hash);
        byte[] Pkcs1(HashAlgorithmName hash) =>
            X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1).GetSignatureAlgorithmIdentifier(hash);
        byte[] Pss(HashAlgorithmName hash) => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pss).GetSignatureAlgorithmIdentifier(hash);
        var cases = new (string Name, byte[] Algorithm, HashAlgorithmName Hash, uint Digest)[]
        {
            ("ecdsa-with-SHA256", Ecdsa(HashAlgorithmName.SHA256), HashAlgorithmName.SHA256, 3),
            ("ecdsa-with-SHA384", Ecdsa(HashAlgorithmName.SHA384), HashAlgorithmName.SHA384, 4),
            ("ecdsa-with-SHA512", Ecdsa(HashAlgorithmName.SHA512), HashAlgorithmName.SHA512, 5),
            ("sha256WithRSAEncryption", Pkcs1(HashAlgorithmName.SHA256), HashAlgorithmName.SHA256, 3),
            ("sha512WithRSAEncryption", Pkcs1(HashAlgorithmName.SHA512), HashAlgorithmName.SHA512, 5),
            ("RSASSA-PSS over SHA-384", Pss(HashAlgorithmName.SHA384), HashAlgorithmName.SHA384, 4),
            ("Ed25519", [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70], HashAlgorithmName.SHA256, 0),
            ("Ed448", [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71], HashAlgorithmName.SHA256, 0),
            ("ecdsa-with-SHA1", [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01], HashAlgorithmName.SHA1, 0),
            ("ecdsa-with-SHA256 with NULL parameters",
                [0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x05, 0x00], HashAlgorithmName.SHA256, 0),
        };
        foreach ((string name, byte[] algorithm, HashAlgorithmName hash, uint digest) in cases)
        {
            byte[] crl = CrlFactory.Make(new CrlShape
            {
                Issuer = Issuer.Name.RawData,
                Entries = null,
                Extensions = [AuthorityKeyId(KeyId(Issuer)), CrlNumber(1)],
                ThisUpdate = ThisUpdate,
                NextUpdate = NextUpdate,
                Algorithm = algorithm,
                Hash = hash,
                Key = Issuer.Key,
            });
            using var store = new NativeCrlStore([crl]);
            Assert.True(store.Added[0] == 1, $"{name}: added {store.Added[0]}");
            CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
            Assert.True(record->DigestHash == digest, $"{name}: digest hash {record->DigestHash}");
            byte[] tbs = new AsnReader(crl, AsnEncodingRules.DER).ReadSequence().ReadEncodedValue().ToArray();
            byte[] expected = digest switch { 3 => SHA256.HashData(tbs), 4 => SHA384.HashData(tbs), 5 => SHA512.HashData(tbs), _ => [] };
            Assert.True(record->DigestLength == (uint)expected.Length, $"{name}: digest length {record->DigestLength}");
            Assert.Equal(expected, new ReadOnlySpan<byte>(record->Digest, expected.Length).ToArray());
            Assert.True(new ReadOnlySpan<byte>(record->Digest + expected.Length, 64 - expected.Length).IndexOfAnyExcept((byte)0) < 0,
                $"{name}: past the digest, zeros");
        }
    }

    /// <summary>httpasm_crl_record_find over a record and a serial (the C ABI's lookup).</summary>
    /// <param name="record">The record.</param>
    /// <param name="entry">Receives the entry.</param>
    /// <param name="serial">The serial's contents.</param>
    /// <param name="issuer">The certificate's issuer Name's DER.</param>
    /// <returns>1 listed, 0 not.</returns>
    private static int Find(CrlRecord* record, CrlEntry* entry, byte[] serial, byte[] issuer)
    {
        fixed (byte* s = serial)
        fixed (byte* i = issuer)
        {
            return Native.CrlRecordFind(record, entry, s, (nuint)serial.Length, i, (nuint)issuer.Length);
        }
    }

    /// <summary>One PEM block of a label (RFC 7468), base64 in lines of 64.</summary>
    /// <param name="label">The label.</param>
    /// <param name="der">The octets.</param>
    /// <returns>The block's text, ending in a newline.</returns>
    private static string Pem(string label, byte[] der) =>
        $"-----BEGIN {label}-----\n{Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks).Replace("\r", "")}\n-----END {label}-----\n";

    /// <summary>
    /// The room's arithmetic refuses every step that passes 64 bits (SIZE_MAX): the CRLs' records with the entries'
    /// index, the buckets' share added to a sum near the top, and the last 512 octets alone.
    /// </summary>
    [Fact]
    public void RefusesEveryOverflowOfTheRoom()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(nuint.MaxValue, Native.CrlStoreRoom(nuint.MaxValue / 464, (nuint)1 << 58, 0));
        Assert.Equal(nuint.MaxValue, Native.CrlStoreRoom(0, 0, nuint.MaxValue - 200));
        // a core whose eight-thousandth fits but whose last 512 octets do not
        ulong core = ulong.MaxValue / 8193 * 8192;
        while (core + (core >> 13) <= ulong.MaxValue - 512)
        {
            core += 64;
        }

        Assert.True(core + (core >> 13) >= core, "the bucket share itself does not wrap");
        Assert.Equal(nuint.MaxValue, Native.CrlStoreRoom(0, 0, (nuint)(core - 192)));
    }

    /// <summary>
    /// Many issuers in few buckets (a store's sixteen at least): every CRL found by its own issuer and no other's,
    /// two CRLs of one issuer and one length but other octets both held, a CRL whose issuer is no Name's canonical
    /// form (65 RDNs) found by no search, and an empty serial found nowhere.
    /// </summary>
    [Fact]
    public void SharesBucketsWithoutConfusingIssuers()
    {
        Platform.RequireLinuxX64();
        var issuers = Enumerable.Range(0, 40).Select(i => Pki.Root($"CN=Bucket Issuer {i:D2}")).ToList();
        try
        {
            var crls = issuers.Select(c => Crl(c, [Entry([0x05], 1)])).ToList();
            crls.Add(Crl(issuers[0], [Entry([0x06], 1)]));             // the same issuer and length, other octets
            using var store = new NativeCrlStore(crls);
            Assert.True(store.Added.All(a => a == 1), string.Join(" ", store.Added));
            for (int i = 0; i < issuers.Count; i++)
            {
                byte[] name = issuers[i].Name.RawData;
                CrlQuery query;
                fixed (byte* n = name)
                {
                    Assert.Equal(0, Native.CrlStoreQuery(store.Store, &query, n, (nuint)name.Length));
                    int found = 0;
                    for (CrlRecord* r = Native.CrlStoreNext(store.Store, &query); r != null; r = Native.CrlStoreNext(store.Store, &query))
                    {
                        Assert.Equal(name, new ReadOnlySpan<byte>(r->Crl.Issuer, (int)r->Crl.IssuerLength).ToArray());
                        found++;
                    }

                    Assert.Equal(i == 0 ? 2 : 1, found);
                }
            }

            string deep = string.Join(", ", Enumerable.Range(0, 65).Select(i => $"OU=u{i}"));
            byte[] deepName = new System.Security.Cryptography.X509Certificates.X500DistinguishedName(deep).RawData;
            CrlQuery q;
            fixed (byte* n = deepName)
            {
                Assert.Equal(0, Native.CrlStoreQuery(store.Store, &q, n, (nuint)deepName.Length));
                Assert.True(Native.CrlStoreNext(store.Store, &q) is null);
            }

            CrlEntry entry;
            Assert.Equal(0, Find(Native.CrlStoreRecord(store.Store, 0), &entry, [], issuers[0].Name.RawData));
        }
        finally
        {
            issuers.ForEach(c => c.Dispose());
        }
    }

    /// <summary>An indirect CRL's certificateIssuer of several names: names of other forms before the directoryName
    /// are passed over, the directoryName found.</summary>
    [Fact]
    public void FindsTheDirectoryNameAmongACertificateIssuersNames()
    {
        Platform.RequireLinuxX64();
        byte[] crl = Crl(Issuer, [Entry([0x09], 4, [CertificateIssuer([Gn.Uri("http://ca.example.com/"), Gn.Directory("CN=Named CA")])])],
            extensions: [Idp(indirect: true)]);
        using var store = new NativeCrlStore([crl]);
        Assert.Equal([1], store.Added);
        CrlEntry entry;
        Assert.Equal(1, Find(Native.CrlStoreRecord(store.Store, 0), &entry, [0x09],
            new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=Named CA").RawData));
        Assert.Equal(4u, entry.Reason);
    }

    /// <summary>
    /// A PEM bundle's room boundaries: a block of another 8-character label is ignored; a room without a record's
    /// slot, one with the slot but not the DER, and one with both but not the index are each -2, the store as it
    /// was.
    /// </summary>
    [Fact]
    public void RefusesPemBlocksTheRoomDoesNotHold()
    {
        Platform.RequireLinuxX64();
        byte[] small = Crl(Issuer, [Entry([0x01])]);
        byte[] wide = Crl(Issuer, [.. Enumerable.Range(1, 300).Select(i => Entry([(byte)(i % 100 + 1), (byte)i]))], number: 2);
        string other = Pem("X509 XYZ", small);
        foreach ((string text, nuint room, long expected) in new[]
        {
            (other + Pem("X509 CRL", small), Native.CrlStoreRoom(1, 1, (nuint)small.Length), 1L),
            (Pem("X509 CRL", small), (nuint)400, -2L),                                            // buckets, no record slot
            (Pem("X509 CRL", wide), Native.CrlStoreRoom(1, 0, 0) + 64, -2L),                    // a slot, not the DER
            (Pem("X509 CRL", wide), Native.CrlStoreRoom(1, 1, (nuint)wide.Length), -2L),        // not the index
        })
        {
            void* memory = NativeMemory.AllocZeroed(room);
            try
            {
                CrlStore store;
                Assert.Equal(0, Native.CrlStoreInit(&store, memory, room));
                byte[] octets = Encoding.ASCII.GetBytes(text);
                fixed (byte* p = octets)
                {
                    Assert.Equal(expected, Native.CrlStoreAddPem(&store, p, (nuint)octets.Length));
                }

                Assert.Equal(expected == 1 ? 1u : 0u, store.Count);
            }
            finally
            {
                NativeMemory.Free(memory);
            }
        }
    }
}
