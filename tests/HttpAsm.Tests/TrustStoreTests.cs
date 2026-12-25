using System.Formats.Asn1;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 6b: trust stores - asn1/store.asm (a store in the caller's room: each anchor read,
/// its extensions read and its key prepared once, indexed by its subject's canonical form) and
/// trust.asm (stores loaded from PEM files, directories and the system's bundle). Held to the
/// room the size function promises at every alignment, to every refusal leaving nothing behind,
/// to add_pem's all-or-nothing (the room's octets compared before and after a refused call), to
/// RFC 5280 7.1's name matching in the search (another string type, case and spacing find the
/// same anchors; a hash collision never answers), and to the machine's own bundle: every root of
/// it an anchor, found by its subject. In <see cref="SerialCollection"/>: the system store's test
/// sets SSL_CERT_FILE and SSL_CERT_DIR in the C library's environment, which no other test may
/// read (getenv) while it changes.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed unsafe class TrustStoreTests
{
    /// <summary>httpasm_trust_store_add's answers.</summary>
    private const int Added = 1, Held = 0, NoAnchor = -1, Full = -2;

    /// <summary>HTTPASM_KEY_*: the kinds httpasm_public_key_read answers.</summary>
    private const uint KeyRsa = 1, KeyRsaPss = 2, KeyP256 = 3, KeyP384 = 4, KeyP521 = 5, KeyEd25519 = 6, KeyEd448 = 7;

    /// <summary>The system's bundle on Debian, Ubuntu and CI's runners.</summary>
    private const string Bundle = "/etc/ssl/certs/ca-certificates.crt";

    /// <summary>When the tests' certificates are valid: their validity never matters to a store.</summary>
    private static readonly DateTimeOffset From = DateTimeOffset.UtcNow.AddDays(-1), To = DateTimeOffset.UtcNow.AddDays(30);

    // ---- the structures and the room ----------------------------------------------------------------

    /// <summary>The three structures are the sizes the header gives them, in .NET's copies too
    /// (httpasm_struct_size 58, 59, 60). The table's end is checked by the newest structures' test
    /// (PathTests: path validation's 61-63 follow these).</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(2816u, Native.StructSize(58));
        Assert.Equal((uint)Unsafe.SizeOf<TrustAnchor>(), Native.StructSize(58));
        Assert.Equal(64u, Native.StructSize(59));
        Assert.Equal((uint)Unsafe.SizeOf<TrustStore>(), Native.StructSize(59));
        Assert.Equal(32u, Native.StructSize(60));
        Assert.Equal((uint)Unsafe.SizeOf<TrustQuery>(), Native.StructSize(60));
    }

    /// <summary>
    /// httpasm_trust_store_room's capacity holds exactly what it was asked for, at every alignment of
    /// the room (0, 1, 7 and 63 octets past a 64-aligned address): n anchors of d octets of DER all
    /// added, then one more refused (-2) - for n of 0, 1, 3 and 40; a room with an anchor's slot but no
    /// room for the DER beside it refuses too (add and add_pem alike), as does one without the slot. A
    /// capacity past 64 bits is SIZE_MAX, whichever of the size's additions passes it. init: the
    /// buckets one per 4 KiB of room, a power of two from 16; a NULL room, a room that wraps and a
    /// capacity that does not hold the index refused, the store then all zeros.
    /// </summary>
    [Fact]
    public void HoldsWhatItsRoomPromises()
    {
        Platform.RequireLinuxX64();
        List<byte[]> pool = [.. Enumerable.Range(0, 41).Select(i => Ca($"CN=Room {i}"))];
        foreach (int n in new[] { 0, 1, 3, 40 })
        {
            nuint d = (nuint)pool.Take(n).Sum(c => c.Length);
            nuint capacity = Native.TrustStoreRoom((nuint)n, d);
            foreach (int offset in new[] { 0, 1, 7, 63 })
            {
                using var room = new Room(capacity, offset);
                for (int i = 0; i < n; i++)
                {
                    Assert.Equal(Added, room.Add(pool[i]));
                }

                Assert.Equal((uint)n, room.Store->Count);
                Assert.Equal(d, room.Store->DerUsed);
                Assert.Equal(Full, room.Add(pool[n]));
                Assert.Equal((uint)n, room.Store->Count);
            }
        }

        // an anchor's slot without the room for its DER, and no slot at all: both refused
        using RSA rsa = RSA.Create(2048);
        byte[] rsaCa = Ca("CN=Room RSA", rsa);
        using (var slot = new Room(Native.TrustStoreRoom(1, 0)))
        {
            Assert.True(rsaCa.Length > 512, $"{rsaCa.Length} octets");      // (past the slot's slack)
            Assert.Equal(Full, slot.Add(rsaCa));
            Assert.Equal(Full, slot.AddPem(Pem("CERTIFICATE", rsaCa)));
            Assert.Equal(0u, slot.Store->Count);
        }

        using (var none = new Room(Native.TrustStoreRoom(0, 0)))
        {
            Assert.Equal(Full, none.Add(pool[0]));
            Assert.Equal(Full, none.AddPem(Pem("CERTIFICATE", pool[0])));
        }

        // each addition of the size passing 64 bits: the product, the DER, the alignments, the index's
        // share, the last 256
        Assert.Equal(nuint.MaxValue, Native.TrustStoreRoom(nuint.MaxValue / 2816 + 1, 0));
        Assert.Equal(nuint.MaxValue, Native.TrustStoreRoom(1, nuint.MaxValue - 100));
        Assert.Equal(nuint.MaxValue, Native.TrustStoreRoom(0, nuint.MaxValue - 100));
        Assert.Equal(nuint.MaxValue, Native.TrustStoreRoom(0, nuint.MaxValue - 1000));
        Assert.Equal(nuint.MaxValue, Native.TrustStoreRoom(0, LastAdditionsEdge()));
        Assert.Equal(448u, Native.TrustStoreRoom(0, 0));

        TrustStore store;
        Assert.Equal(-1, Native.TrustStoreInit(&store, null, 1 << 20));
        Assert.True(IsZero(&store));
        byte* top = (byte*)nuint.MaxValue - 15;
        Assert.Equal(-1, Native.TrustStoreInit(&store, top, 64));      // room + capacity wraps
        Assert.True(IsZero(&store));
        byte* small = stackalloc byte[40];
        Assert.Equal(-1, Native.TrustStoreInit(&store, small, 40));    // 16 buckets need 64 octets
        Assert.True(IsZero(&store));
        foreach ((nuint capacity, uint buckets) in new (nuint, uint)[] { (0x1000, 16), (0x10000, 16), (0x100000, 256), (0x140000, 256), (0x200000, 512) })
        {
            using var room = new Room(capacity);
            Assert.Equal(buckets, room.Store->Buckets);
        }
    }

    // ---- adding -----------------------------------------------------------------------------------

    /// <summary>
    /// Every kind of key the library verifies with makes an anchor - RSA, PSS, P-256, P-384, P-521,
    /// Ed25519, Ed448 (.NET's CAs and OpenSSL's fixtures) - each read whole: its DER the store's own
    /// copy (the caller's array overwritten afterwards changes nothing), its parts pointing into it, its
    /// extensions read, its key prepared - a certificate the anchor's key signed verifies under it.
    /// The same DER twice is held once (0); an RFC 9925 unsigned certificate, and one whose
    /// self-signature is broken, are anchors: a store never checks an anchor's own signature.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p5", "RFC9925-5-3")]
    public void AddsCertificatesAsAnchors()
    {
        Platform.RequireLinuxX64();
        using ECDsa p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] ca = Ca("CN=Anchor CA, O=HttpAsm", p256);
        byte[] copy = (byte[])ca.Clone();
        using var room = new Room(Native.TrustStoreRoom(32, 64 * 1024));
        Assert.Equal(Added, room.Add(copy));
        Array.Fill(copy, (byte)0xEE);                   // the caller's array: the store kept its own
        Assert.Equal(Held, room.Add(ca));
        Assert.Equal(1u, room.Store->Count);
        TrustAnchor* anchor = Native.TrustStoreAnchor(room.Store, 0);
        Assert.True(anchor != null);
        Assert.True(Native.TrustStoreAnchor(room.Store, 1) == null);
        Assert.True(anchor->Der >= room.Memory && anchor->Der + anchor->DerLength <= room.Memory + room.Capacity);
        Assert.Equal(ca, new ReadOnlySpan<byte>(anchor->Der, (int)anchor->DerLength).ToArray());
        Assert.True(anchor->Certificate.Subject > anchor->Der && anchor->Certificate.Subject < anchor->Der + anchor->DerLength);
        Assert.Equal(1u, anchor->Extensions.Ca);
        Assert.Equal(KeyP256, anchor->Key.Kind);

        // the anchor's key verifies what it signed
        byte[] leaf = Issue(ca, p256, "CN=leaf.example");
        fixed (byte* l = leaf)
        {
            Certificate c;
            Assert.Equal(0, Native.CertificateRead(&c, l, (nuint)leaf.Length));
            Assert.Equal(0, Native.CertificateVerify(&c, &anchor->Key));
        }

        // every key kind
        using RSA rsa = RSA.Create(2048);
        using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384), p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        (string What, byte[] Der, uint Kind)[] kinds =
        [
            ("RSA", Ca("CN=RSA Anchor", rsa), KeyRsa),
            ("P-384", Ca("CN=P-384 Anchor", p384), KeyP384),
            ("P-521", Ca("CN=P-521 Anchor", p521), KeyP521),
            ("RSASSA-PSS", Fixture("rsapss-sha256.crt"), KeyRsaPss),
            ("Ed25519", Fixture("ed25519.crt"), KeyEd25519),
            ("Ed448", Fixture("ed448.crt"), KeyEd448),
            ("RFC 9925 unsigned", Unsigned("CN=Unsigned Anchor", p256), KeyP256),
            ("a broken self-signature", BreakSignature(Ca("CN=Broken Self-Signature", p256)), KeyP256),
        ];
        foreach ((string what, byte[] der, uint kind) in kinds)
        {
            Assert.True(room.Add(der) == Added, what);
            TrustAnchor* a = Native.TrustStoreAnchor(room.Store, room.Store->Count - 1);
            Assert.True(a->Key.Kind == kind, $"{what}: kind {a->Key.Kind}");
        }

        Assert.Equal(9u, room.Store->Count);
    }

    /// <summary>
    /// What cannot be an anchor is refused (-1) and leaves nothing behind - the count, the DER used and
    /// the next add's place unchanged: no certificate (nothing, garbage, a certificate cut short), an
    /// extension that breaks its syntax (basicConstraints twice: RFC 5280 4.2), a key the library does
    /// not verify with (brainpoolP256r1), a subject whose canonical form passes 8 KiB (one value of
    /// 9,000 characters) or that has 65 RDNs.
    /// </summary>
    [Fact]
    public void RefusesWhatIsNoAnchor()
    {
        Platform.RequireLinuxX64();
        using ECDsa p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] good = Ca("CN=Good Anchor", p256);
        using ECDsa brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        (string What, byte[] Der)[] cases =
        [
            ("nothing", []),
            ("garbage", "not a certificate at all"u8.ToArray()),
            ("a certificate cut short", good[..^1]),
            ("basicConstraints twice", TwiceBasicConstraints(p256)),
            ("a brainpoolP256r1 key", Ca("CN=Brainpool Anchor", brainpool)),
            ("a subject past 8 KiB", Ca(new X500DistinguishedName(Name(("2.5.4.3", UniversalTagNumber.UTF8String, new string('x', 9000)))), p256)),
            ("65 RDNs", Ca(new X500DistinguishedName(Name([.. Enumerable.Range(0, 65).Select(i => ("2.5.4.11", UniversalTagNumber.UTF8String, $"unit {i}"))])), p256)),
        ];
        using var room = new Room(Native.TrustStoreRoom(4, 64 * 1024));
        foreach ((string what, byte[] der) in cases)
        {
            Assert.True(room.Add(der) == NoAnchor, what);
            Assert.True(room.Store->Count == 0 && room.Store->DerUsed == 0, what);
        }

        Assert.Equal(Added, room.Add(good));
        Assert.Equal((nuint)good.Length, room.Store->DerUsed);
    }

    /// <summary>
    /// A PEM text's certificates, all or nothing: text between the blocks, a private key's block (never
    /// decoded: its octets are nowhere in the room after), blocks of other labels (a CRL, a certificate
    /// request: one no certificate's length, one TRUSTED CERTIFICATE's), a "TRUSTED CERTIFICATE" block and a
    /// certificate that is no anchor (both counted in skipped), a certificate twice (held once). A
    /// malformed block answers -1 and a room that runs out -2, each leaving the store as it was: its
    /// fields, and the octets of its index, DER and anchors, compared before and after.
    /// </summary>
    [Fact]
    public void LoadsPemTextAllOrNothing()
    {
        Platform.RequireLinuxX64();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        byte[] a = Ca("CN=PEM A", key), b = Ca("CN=PEM B", key), c = Ca("CN=PEM C", key);
        byte[] privateKey = key.ExportPkcs8PrivateKey();
        string text = "a bundle's preamble\n" + Pem("CERTIFICATE", a) + "between the blocks\n" + Pem("PRIVATE KEY", privateKey)
            + Pem("CERTIFICATE", b) + Pem("TRUSTED CERTIFICATE", c) + Pem("CERTIFICATE", Ca("CN=PEM Brainpool", brainpool))
            + Pem("CERTIFICATE", a) + Pem("CERTIFICATE", c) + Pem("X509 CRL", [0x30, 0x00]) + Pem("CERTIFICATE REQUEST", [0x30, 0x00])
            + "and after\n";
        using var room = new Room(Native.TrustStoreRoom(16, 64 * 1024));
        Assert.Equal(3, room.AddPem(text));
        Assert.Equal(3u, room.Store->Count);
        Assert.Equal(2u, room.Store->Skipped);
        Assert.Equal(-1, new ReadOnlySpan<byte>(room.Memory, (int)room.Capacity).IndexOf(privateKey.AsSpan(0, 64)));
        Assert.Equal(0, room.AddPem(""));
        Assert.Equal(0, room.AddPem("no PEM here\n"));

        // a malformed block: nothing changes
        byte[] d = Ca("CN=PEM D", key), e = Ca("CN=PEM E", key);
        // (a TRUSTED CERTIFICATE before the damage: the refusal must take its skipped count back too)
        string broken = Pem("CERTIFICATE", d) + Pem("TRUSTED CERTIFICATE", c) + Pem("CERTIFICATE", e).Replace("MII", "M*I", StringComparison.Ordinal);
        Snapshot before = room.Snap();
        Assert.Equal(-1, room.AddPem(broken));
        Assert.Equal(before, room.Snap());

        // a room that runs out: nothing changes
        using var tight = new Room(Native.TrustStoreRoom(2, (nuint)(a.Length + b.Length)));
        before = tight.Snap();
        Assert.Equal(Full, tight.AddPem(Pem("CERTIFICATE", a) + Pem("TRUSTED CERTIFICATE", c) + Pem("CERTIFICATE", b) + Pem("CERTIFICATE", d)));
        Assert.Equal(before, tight.Snap());
        Assert.Equal(2, tight.AddPem(Pem("CERTIFICATE", a) + Pem("CERTIFICATE", b)));
    }

    // ---- searching --------------------------------------------------------------------------------

    /// <summary>
    /// A search finds the anchors whose subject matches the name by RFC 5280 7.1 - the same octets, or
    /// another string type, case and spacing ("Alpha Root" as a PrintableString found by "ALPHA  ROOT"
    /// as a UTF8String, and by "ALPHA ROOT", octets of the same length that differ) - and only those: two anchors of one subject (two keys) both, then NULL; a name
    /// of none, NULL at once. A name that is not a Name answers -1 and finds nothing; one whose
    /// canonical form passes 8 KiB finds nothing (no anchor's is that long).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-7.1-p2#1", "RFC5280-7.1-p2#2", "RFC5280-7.1-p3", "RFC5280-7.1-p1#1")]
    public void FindsAnchorsByTheirSubjects()
    {
        Platform.RequireLinuxX64();
        using ECDsa k1 = ECDsa.Create(ECCurve.NamedCurves.nistP256), k2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] alphaName = Name(("2.5.4.3", UniversalTagNumber.PrintableString, "Alpha Root"), ("2.5.4.10", UniversalTagNumber.PrintableString, "Example"));
        byte[] alpha = Ca(new X500DistinguishedName(alphaName), k1);
        byte[] twinA = Ca("CN=Twin Root", k1), twinB = Ca("CN=Twin Root", k2);
        using var room = new Room(Native.TrustStoreRoom(40, 256 * 1024));
        Assert.Equal(Added, room.Add(alpha));
        Assert.Equal(Added, room.Add(twinA));
        Assert.Equal(Added, room.Add(twinB));
        for (int i = 0; i < 20; i++)
        {
            Assert.Equal(Added, room.Add(Ca($"CN=Other Root {i}", k1)));
        }

        Assert.Equal([alpha], room.Find(alphaName));
        byte[] spelledOtherwise = Name(("2.5.4.3", UniversalTagNumber.UTF8String, "ALPHA  ROOT"), ("2.5.4.10", UniversalTagNumber.UTF8String, " example "));
        Assert.Equal([alpha], room.Find(spelledOtherwise));
        byte[] sameLength = Name(("2.5.4.3", UniversalTagNumber.PrintableString, "ALPHA ROOT"), ("2.5.4.10", UniversalTagNumber.PrintableString, "EXAMPLE"));
        Assert.Equal(alphaName.Length, sameLength.Length);      // (its octets compared first, then by name)
        Assert.Equal([alpha], room.Find(sameLength));
        byte[][] twins = room.Find(new X500DistinguishedName("CN=Twin Root").RawData);
        Assert.Equal(2, twins.Length);
        Assert.Contains(twins, t => t.AsSpan().SequenceEqual(twinA));
        Assert.Contains(twins, t => t.AsSpan().SequenceEqual(twinB));
        Assert.Empty(room.Find(new X500DistinguishedName("CN=Nobody").RawData));

        TrustQuery query;
        fixed (byte* p = (byte[])[0x04, 0x00])
        {
            Assert.Equal(-1, Native.TrustStoreQuery(room.Store, &query, p, 2));
            Assert.True(Native.TrustStoreNext(room.Store, &query) == null);
        }

        byte[] huge = Name(("2.5.4.3", UniversalTagNumber.UTF8String, new string('y', 9000)));
        fixed (byte* p = huge)
        {
            Assert.Equal(0, Native.TrustStoreQuery(room.Store, &query, p, (nuint)huge.Length));
            Assert.True(Native.TrustStoreNext(room.Store, &query) == null);
        }

        // a store init refused finds nothing either
        TrustStore empty;
        Assert.Equal(-1, Native.TrustStoreInit(&empty, null, 0));
        fixed (byte* p = alphaName)
        {
            Assert.Equal(0, Native.TrustStoreQuery(&empty, &query, p, (nuint)alphaName.Length));
            Assert.True(Native.TrustStoreNext(&empty, &query) == null);
        }
    }

    /// <summary>
    /// 300 anchors in a store sized for them (256 buckets: many shared): each found by its own subject
    /// and no other answering for it; two certificates of one subject and one RSA key (its signatures
    /// of one length) that differ only in their serial number are two anchors (their DER compared
    /// whole, not by length), the same DER once.
    /// </summary>
    [Fact]
    public void ResolvesEveryBucketMate()
    {
        Platform.RequireLinuxX64();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        List<byte[]> all = [.. Enumerable.Range(0, 300).Select(i => Ca($"CN=Bucket Root {i:D3}", key))];
        using var room = new Room(Native.TrustStoreRoom(302, (nuint)all.Sum(c => c.Length) + 4096));
        foreach (byte[] der in all)
        {
            Assert.Equal(Added, room.Add(der));
        }

        Assert.True(room.Store->Buckets < 300, $"{room.Store->Buckets} buckets");
        for (int i = 0; i < all.Count; i++)
        {
            using var c = X509CertificateLoader.LoadCertificate(all[i]);
            Assert.Equal([all[i]], room.Find(c.SubjectName.RawData));
        }

        // one subject, one key, two serials: the same length (RSA's signatures are the modulus' length,
        // where ECDSA's DER varies), other octets
        using RSA rsa = RSA.Create(2048);
        byte[] first = Ca("CN=Serial Twin", rsa, serial: [0x11, 0x22]), second = Ca("CN=Serial Twin", rsa, serial: [0x11, 0x23]);
        Assert.Equal(first.Length, second.Length);
        Assert.Equal(Added, room.Add(first));
        Assert.Equal(Added, room.Add(second));
        Assert.Equal(Held, room.Add(second));
        Assert.Equal(2, room.Find(new X500DistinguishedName("CN=Serial Twin").RawData).Length);
    }

    // ---- files ------------------------------------------------------------------------------------

    /// <summary>
    /// httpasm_trust_store_load over files and directories: a directory's PEM files read (a link to
    /// one too, its certificates held once; a file of other blocks, a CRL's, measured and passed over),
    /// its hidden files, subdirectories, links to directories (read's EISDIR), malformed and unreadable
    /// files, and an entry whose path would pass 4,095 octets left out; a path ending in '/' read as
    /// one without; a named file that is malformed (-1), missing (-3), empty or too long to name its
    /// entries (-3), or more than 64 MiB of text (-5), fails the load - (C5) not a directory's file of that size, which is
    /// left out, but two that pass it together -; no
    /// paths makes an empty store. Each store is sized to its certificates; error may be NULL.
    /// </summary>
    [Fact]
    public void LoadsFilesAndDirectories()
    {
        Platform.RequireLinuxX64();
        using var dir = new TempDirectory();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] a1 = Ca("CN=File A1", key), a2 = Ca("CN=File A2", key), b1 = Ca("CN=File B1", key);
        string a = dir.Write("a.pem", Pem("CERTIFICATE", a1) + Pem("CERTIFICATE", a2));
        dir.Write("b.crt", Pem("CERTIFICATE", b1) + Pem("PRIVATE KEY", key.ExportPkcs8PrivateKey()));
        dir.Write(".hidden.pem", Pem("CERTIFICATE", Ca("CN=Hidden", key)));
        string bad = dir.Write("bad.pem", Pem("CERTIFICATE", Ca("CN=Bad", key)).Replace("MII", "M*I", StringComparison.Ordinal));
        string unreadable = dir.Write("unreadable.pem", Pem("CERTIFICATE", Ca("CN=Unreadable", key)));
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(unreadable, UnixFileMode.None);
        }
        dir.Write("empty.pem", "");
        dir.Write("binary.der", Encoding.Latin1.GetString(a1));
        Directory.CreateDirectory(Path.Combine(dir.Path, "sub"));
        File.WriteAllText(Path.Combine(dir.Path, "sub", "deeper.pem"), Pem("CERTIFICATE", Ca("CN=Deeper", key)));
        File.CreateSymbolicLink(Path.Combine(dir.Path, "link.pem"), a);
        File.CreateSymbolicLink(Path.Combine(dir.Path, "sublink"), Path.Combine(dir.Path, "sub"));
        dir.Write("crl.pem", Pem("X509 CRL", [0x30, 0x00]));
        bool root = Environment.UserName == "root";   // root reads a file of mode 000

        Assert.Equal(new[] { "CN=File A1", "CN=File A2", "CN=File B1" }.Concat(root ? new[] { "CN=Unreadable" } : Array.Empty<string>()).Order(), Load(out int error, dir.Path).Order());
        Assert.Equal(0, error);
        Assert.Equal(["CN=File A1", "CN=File A2"], Load(out error, a));
        Assert.Equal(3 + (root ? 1 : 0), Load(out error, dir.Path, a).Length);
        Assert.Empty(Load(out error));
        Assert.Equal(0, error);
        Assert.Null(LoadOrNull(out error, bad));
        Assert.Equal(-1, error);
        Assert.Null(LoadOrNull(out error, Path.Combine(dir.Path, "missing.pem")));
        Assert.Equal(-3, error);
        Assert.Null(LoadOrNull(out error, a, Path.Combine(dir.Path, "missing")));
        Assert.Equal(-3, error);

        string big = Path.Combine(dir.Path, "big", "big.pem");
        Directory.CreateDirectory(Path.GetDirectoryName(big)!);
        using (FileStream f = File.Create(big))
        {
            f.SetLength((64L << 20) + 1);               // zeros past the 64 MiB the loader reads in all
        }

        Assert.Null(LoadOrNull(out error, big));
        Assert.Equal(-5, error);
        Assert.Empty(Load(out error, Path.GetDirectoryName(big)!));
        Assert.Equal(0, error);
        using (FileStream f = File.Create(big))
        {
            f.Write(Encoding.ASCII.GetBytes(Pem("CERTIFICATE", a1)));
            f.SetLength(64L << 20);
        }

        Assert.Equal(["CN=File A1"], Load(out error, Path.GetDirectoryName(big)!));
        File.Delete(big);
        foreach (string half in new[] { "half.pem", "other-half.pem" })
        {
            using FileStream f = File.Create(Path.Combine(Path.GetDirectoryName(big)!, half));
            f.SetLength(33L << 20);
        }

        Assert.Null(LoadOrNull(out error, Path.GetDirectoryName(big)!));
        Assert.Equal(-5, error);

        // the paths themselves: one ending in '/', an empty one, one too long to name its entries
        Assert.Equal(["CN=File A1", "CN=File A2"], Load(out error, Path.GetDirectoryName(a)! + "/a.pem"));
        Assert.Equal(3 + (root ? 1 : 0), Load(out error, dir.Path + "/").Length);
        Assert.Null(LoadOrNull(out error, ""));
        Assert.Equal(-3, error);
        Assert.Null(LoadOrNull(out error, "/" + new string('x', 5000)));
        Assert.Equal(-3, error);

        // a directory 3,900 octets deep: its short entry read, its 255-octet one (a path of 4,156) left out
        string deep = dir.Path;
        while (deep.Length + 252 < 3900)                // (so the last component takes 1 to 251 octets)
        {
            deep = Path.Combine(deep, new string('d', 250));
        }

        deep = Path.Combine(deep, new string('e', 3900 - deep.Length - 1));
        Assert.Equal(3900, deep.Length);
        Directory.CreateDirectory(deep);
        File.WriteAllText(Path.Combine(deep, "ok.pem"), Pem("CERTIFICATE", Ca("CN=Deep OK", key)));
        string shortcut = Path.Combine(dir.Path, "shortcut");
        File.CreateSymbolicLink(shortcut, deep);       // (the long name made through a short path)
        string tooLong = Path.Combine(shortcut, new string('n', 255));
        File.WriteAllText(tooLong, Pem("CERTIFICATE", Ca("CN=Deep Too Long", key)));
        try
        {
            Assert.Equal(["CN=Deep OK"], Load(out error, deep));
        }
        finally
        {
            File.Delete(tooLong);                       // (its full path is past what unlink takes)
        }

        // error NULL: the store or NULL alone
        nint missing = Marshal.StringToCoTaskMemUTF8(Path.Combine(dir.Path, "missing.pem")), good = Marshal.StringToCoTaskMemUTF8(a);
        try
        {
            Assert.True(Native.TrustStoreLoad((byte**)&missing, 1, null) == null);
            TrustStore* loaded = Native.TrustStoreLoad((byte**)&good, 1, null);
            Assert.True(loaded != null && loaded->Count == 2);
            Native.TrustStoreFree(loaded);
            Native.TrustStoreFree(null);
        }
        finally
        {
            Marshal.FreeCoTaskMem(missing);
            Marshal.FreeCoTaskMem(good);
        }
    }

    /// <summary>
    /// httpasm_trust_store_load_first over lists of its own: a file and directories, which count both (C5). With neither variable set these are the first file that reads, the missing ones before it passed over, and every
    /// directory that opens; a malformed bundle fails the load (-1), whatever the directories hold; an anchor in none of it is -3, never an empty store: an empty list, an empty directory, a certificate that is no anchor.
    /// SSL_CERT_FILE takes the files' place and SSL_CERT_DIR the directories', whatever they name: nothing at all (""), a directory for a file, an entry past 4,095 octets. Each leaves the other half as it is, a file too that lies in
    /// one of the directories whose place was taken. More than 64 MiB of text is a failure (-5), of a file of the list by itself too. error may be NULL. The variables are restored afterwards.
    /// </summary>
    [Fact]
    public void LoadsAFileAndTheDirectories()
    {
        Platform.RequireLinuxX64();
        string? file = Environment.GetEnvironmentVariable("SSL_CERT_FILE"), dirs = Environment.GetEnvironmentVariable("SSL_CERT_DIR");
        using var temp = new TempDirectory();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256), brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        string first = temp.Write("first.pem", Pem("CERTIFICATE", Ca("CN=First Bundle", key)));
        string second = temp.Write("second.pem", Pem("CERTIFICATE", Ca("CN=Second Bundle", key)));
        string bad = temp.Write("bad.pem", "-----BEGIN CERTIFICATE-----\n*\n-----END CERTIFICATE-----\n");
        string refused = temp.Write("refused.pem", Pem("CERTIFICATE", Ca("CN=No Anchor", brainpool)));
        string missing = Path.Combine(temp.Path, "missing.pem"), missingDir = Path.Combine(temp.Path, "missing-dir");
        string d1 = Path.Combine(temp.Path, "d1"), d2 = Path.Combine(temp.Path, "d2"), empty = Path.Combine(temp.Path, "empty");
        Directory.CreateDirectory(d1);
        Directory.CreateDirectory(d2);
        Directory.CreateDirectory(empty);
        string heavy = Directory.CreateDirectory(Path.Combine(temp.Path, "heavy")).FullName;
        foreach (string half in new[] { "half.pem", "other-half.pem" })
        {
            using FileStream f = File.Create(Path.Combine(heavy, half));
            f.SetLength(33L << 20);
        }

        string large = Path.Combine(temp.Path, "large.pem"), x = Path.Combine(d1, "x.pem"), y = Path.Combine(d2, "y.pem");
        using (FileStream f = File.Create(large))
        {
            f.SetLength((64L << 20) + 1);
        }

        File.WriteAllText(x, Pem("CERTIFICATE", Ca("CN=Dir One", key)));
        File.WriteAllText(y, Pem("CERTIFICATE", Ca("CN=Dir Two", key)));
        try
        {
            void Holds(string[] subjects, string[] files, string[] directories)
            {
                string[]? held = LoadFirstOrNull(out int error, files, directories);
                Assert.Equal(subjects.Length > 0 ? 0 : -3, error);
                Assert.Equal(subjects.Length > 0 ? subjects : null, held?.Order(StringComparer.Ordinal));
            }

            void Set(string? theFile, string? theDirectories)
            {
                Assert.Equal(0, theFile is null ? Native.UnsetEnv("SSL_CERT_FILE") : Native.SetEnv("SSL_CERT_FILE", theFile, 1));
                Assert.Equal(0, theDirectories is null ? Native.UnsetEnv("SSL_CERT_DIR") : Native.SetEnv("SSL_CERT_DIR", theDirectories, 1));
            }

            Set(null, null);
            Holds(["CN=Dir One", "CN=Second Bundle"], [missing, missing, second, first], [d1]);
            Holds(["CN=Dir One", "CN=Dir Two"], [missing], [missingDir, first, d2, d1]);
            Holds(["CN=First Bundle"], [first], [empty, missingDir]);
            Holds([], [missing], [missingDir, empty]);
            Holds([], [refused], [empty]);
            Holds([], [], []);
            Assert.Null(LoadFirstOrNull(out int error, [missing, bad, first], [d1]));
            Assert.Equal(-1, error);
            Assert.Null(LoadFirstOrNull(out error, [first], [heavy, d1]));
            Assert.Equal(-5, error);                        // (more than 64 MiB of text in all)
            Assert.Null(LoadFirstOrNull(out error, [large, first], [d1]));
            Assert.Equal(-5, error);                        // (a file of the list is not passed over for its size, as a directory's is: who made it meant it)

            // SSL_CERT_FILE: the file it names alone, or none
            Set(second, null);
            Holds(["CN=Dir Two", "CN=Second Bundle"], [first], [d2]);
            foreach (string none in new[] { "", d1, missing })
            {
                Set(none, null);
                Holds(["CN=Dir Two"], [first], [d2]);
                Holds([], [first], []);
            }

            Set(bad, null);
            Assert.Null(LoadFirstOrNull(out error, [first], [d2]));
            Assert.Equal(-1, error);

            // SSL_CERT_DIR: the directories it names alone, or none; the file goes on counting, wherever it lies
            Set(null, new string('x', 5000) + "::" + d1 + ":" + missingDir);
            Holds(["CN=Dir One", "CN=First Bundle"], [first], [d2]);
            Holds(["CN=Dir One", "CN=Dir Two"], [missing, y], [d2]);
            Holds(["CN=Dir One"], [missing], [d2]);
            Set(null, heavy + ":" + d1);
            Assert.Null(LoadFirstOrNull(out error, [first], [d2]));
            Assert.Equal(-5, error);
            Set(null, "");
            Holds(["CN=First Bundle"], [first], [d2]);
            Holds(["CN=Dir Two"], [y], [d2]);
            Holds([], [missing], [d2]);

            // both: nothing of the lists counts
            Set(second, d1);
            Holds(["CN=Dir One", "CN=Second Bundle"], [first], [d2]);
            Set(null, null);

            // error NULL
            nint one = Marshal.StringToCoTaskMemUTF8(first);
            try
            {
                TrustStore* store = Native.TrustStoreLoadFirst((byte**)&one, 1, null, 0, null);
                Assert.True(store != null && store->Count == 1);
                Native.TrustStoreFree(store);
                Assert.True(Native.TrustStoreLoadFirst(null, 0, null, 0, null) == null);
            }
            finally
            {
                Marshal.FreeCoTaskMem(one);
            }
        }
        finally
        {
            Restore("SSL_CERT_FILE", file);
            Restore("SSL_CERT_DIR", dirs);
        }
    }

    /// <summary>
    /// (M5's client, C5) Nothing that lies in a directory holds a load up or fails it, however it came there: a pipe that nobody writes to, links to a device without an end, to nothing and to themselves, a socket, a file of
    /// more than 64 MiB, a text without a certificate. What is a root beside them is held: a file, one that a link names elsewhere, and one that is hidden itself; and once where two names lead to it. So it is of a directory
    /// that is named, of a system's and of SSL_CERT_DIR's; and a pipe that SSL_CERT_FILE names is no file. A pipe that a caller names is read to its end.
    /// </summary>
    [Fact]
    public void IsHeldUpByNothingInADirectory()
    {
        Platform.RequireLinuxX64();
        string? file = Environment.GetEnvironmentVariable("SSL_CERT_FILE"), dirs = Environment.GetEnvironmentVariable("SSL_CERT_DIR");
        using var temp = new TempDirectory();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string roots = Path.Combine(temp.Path, "roots"), pipe = Path.Combine(roots, "pipe");
        temp.Write("elsewhere.pem", Pem("CERTIFICATE", Ca("CN=Elsewhere", key)));
        string farther = temp.Write("farther.pem", Pem("CERTIFICATE", Ca("CN=Farther", key)));
        Directory.CreateDirectory(roots);
        File.WriteAllText(Path.Combine(roots, "good.pem"), Pem("CERTIFICATE", Ca("CN=Good", key)));
        File.WriteAllText(Path.Combine(roots, ".kept.pem"), Pem("CERTIFICATE", Ca("CN=Hidden", key)));
        File.WriteAllText(Path.Combine(roots, "notes.txt"), "no certificate here\n");
        foreach ((string name, string target) in new[]
        {
            ("0a1b2c3d.0", "good.pem"), ("absolute.crt", farther), ("relative.crt", "../elsewhere.pem"), ("hidden.crt", ".kept.pem"), ("nowhere", "../missing.pem"), ("itself", "itself"), ("zeros", "/dev/zero"),
        })
        {
            File.CreateSymbolicLink(Path.Combine(roots, name), target);
        }

        using (FileStream f = File.Create(Path.Combine(roots, "large.pem")))
        {
            f.SetLength((64L << 20) + 1);
        }

        Assert.Equal(0, Native.MakeFifo(pipe, 0x180));
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(roots, "socket")));
        string[] all = ["CN=Elsewhere", "CN=Farther", "CN=Good", "CN=Hidden"];
        try
        {
            Assert.Equal(0, Native.UnsetEnv("SSL_CERT_FILE"));
            Assert.Equal(0, Native.UnsetEnv("SSL_CERT_DIR"));
            Assert.Equal(all, WithinSeconds(() => Load(out _, roots)));
            Assert.Equal(all, WithinSeconds(() => LoadFirst(out _, [pipe], [roots])));
            Assert.Equal(0, Native.SetEnv("SSL_CERT_FILE", pipe, 1));
            Assert.Equal(0, Native.SetEnv("SSL_CERT_DIR", roots, 1));
            Assert.Equal(all, WithinSeconds(() => LoadSystem(out _)));

            string root = Pem("CERTIFICATE", Ca("CN=Piped", key));
            var writer = new Thread(() => File.WriteAllText(pipe, root));
            writer.Start();
            Assert.Equal(["CN=Piped"], WithinSeconds(() => Load(out _, pipe)));
            writer.Join();
        }
        finally
        {
            Restore("SSL_CERT_FILE", file);
            Restore("SSL_CERT_DIR", dirs);
        }
    }

    /// <summary>
    /// httpasm_trust_store_load_system: with neither variable set, the distribution's bundle - every
    /// certificate of /etc/ssl/certs/ca-certificates.crt an anchor (none skipped), each found by its
    /// subject - (C5) and whatever root lies beside it in /etc/ssl/certs. SSL_CERT_FILE names another file, and the directory goes on
    /// counting; SSL_CERT_DIR names other directories (':'-separated, one missing passed over), and the bundle goes on counting; a
    /// malformed file fails the load (-1); nothing found is -3. The variables are restored afterwards.
    /// </summary>
    [Fact]
    public void LoadsTheSystemStore()
    {
        Platform.RequireLinuxX64();
        if (!File.Exists(Bundle))
        {
            string reason = $"{Bundle} is not here (a container without ca-certificates)";
            if (Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_VECTORS") == "1")
            {
                Assert.Fail(reason);
            }

            Assert.Skip(reason);
        }

        string? file = Environment.GetEnvironmentVariable("SSL_CERT_FILE"), dirs = Environment.GetEnvironmentVariable("SSL_CERT_DIR");
        try
        {
            Assert.Equal(0, Native.UnsetEnv("SSL_CERT_FILE"));
            Assert.Equal(0, Native.UnsetEnv("SSL_CERT_DIR"));
            var bundle = new X509Certificate2Collection();
            bundle.ImportFromPemFile(Bundle);
            HashSet<string> distinct = [.. bundle.Select(c => Convert.ToHexString(c.RawData)), .. CertificatesIn(Path.GetDirectoryName(Bundle)!)];
            int error;
            TrustStore* store = Native.TrustStoreLoadSystem(&error);
            Assert.True(store != null, $"error {error}");
            try
            {
                Assert.Equal(0, error);
                Assert.Equal((uint)distinct.Count, store->Count);
                Assert.Equal(0u, store->Skipped);
                foreach (X509Certificate2 c in bundle)
                {
                    byte[] name = c.SubjectName.RawData;
                    Assert.Contains(Room.Find(store, name), d => d.AsSpan().SequenceEqual(c.RawData));
                }
            }
            finally
            {
                Native.TrustStoreFree(store);
            }

            using var temp = new TempDirectory();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string one = temp.Write("one.pem", Pem("CERTIFICATE", Ca("CN=Env File", key)));
            string bad = temp.Write("bad.pem", "-----BEGIN CERTIFICATE-----\n*\n-----END CERTIFICATE-----\n");
            string d1 = Path.Combine(temp.Path, "d1"), d2 = Path.Combine(temp.Path, "d2");
            Directory.CreateDirectory(d1);
            Directory.CreateDirectory(d2);
            File.WriteAllText(Path.Combine(d1, "x.pem"), Pem("CERTIFICATE", Ca("CN=Env Dir 1", key)));
            File.WriteAllText(Path.Combine(d2, "y.pem"), Pem("CERTIFICATE", Ca("CN=Env Dir 2", key)));

            string[] system = LoadSystem(out error);
            Assert.Equal(0, Native.SetEnv("SSL_CERT_FILE", one, 1));
            Assert.Equal([.. system.Append("CN=Env File").Order()], LoadSystem(out error).Order());
            Assert.Equal(0, Native.SetEnv("SSL_CERT_FILE", "", 1));
            Assert.Equal(system.Order(), LoadSystem(out error).Order());
            Assert.Equal(0, Native.UnsetEnv("SSL_CERT_FILE"));
            Assert.Equal(0, Native.SetEnv("SSL_CERT_DIR", "", 1));
            string[] bundled = LoadSystem(out error);
            Assert.Equal(bundle.Select(c => Convert.ToHexString(c.RawData)).Distinct().Count(), bundled.Length);
            Assert.Equal(0, Native.SetEnv("SSL_CERT_DIR", d1, 1));
            Assert.Equal([.. bundled.Append("CN=Env Dir 1").Order()], LoadSystem(out error).Order());
            Assert.Equal(0, Native.SetEnv("SSL_CERT_FILE", Path.Combine(temp.Path, "missing.pem"), 1));
            Assert.Equal(0, Native.SetEnv("SSL_CERT_DIR", $"{d1}::{Path.Combine(temp.Path, "missing")}:{d2}", 1));
            Assert.Equal(["CN=Env Dir 1", "CN=Env Dir 2"], LoadSystem(out error).Order());
            Assert.Equal(0, Native.SetEnv("SSL_CERT_FILE", one, 1));
            Assert.Equal(["CN=Env Dir 1", "CN=Env Dir 2", "CN=Env File"], LoadSystem(out error).Order());
            Assert.Equal(0, Native.SetEnv("SSL_CERT_FILE", bad, 1));
            Assert.Null(LoadSystemOrNull(out error));
            Assert.Equal(-1, error);
            Assert.Equal(0, Native.SetEnv("SSL_CERT_FILE", Path.Combine(temp.Path, "missing.pem"), 1));
            Assert.Equal(0, Native.SetEnv("SSL_CERT_DIR", Path.Combine(temp.Path, "missing"), 1));
            Assert.Null(LoadSystemOrNull(out error));
            Assert.Equal(-3, error);
        }
        finally
        {
            Restore("SSL_CERT_FILE", file);
            Restore("SSL_CERT_DIR", dirs);
        }
    }

    // ---- the fuzzer's seeds -----------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/store.c's seeds into the folder HTTPASM_STORE_SEEDS names, run by
    /// name only (explicit). Each seed is the fuzzer's framing - one octet of room size (in 4 KiB pages,
    /// less one), then a PEM text (or a certificate's DER, the add path): bundles of .NET's CAs in a room
    /// that holds them and in one that runs out, every OpenSSL fixture's key kind, a private key, a
    /// TRUSTED CERTIFICATE and a brainpool CA among certificates, a malformed block, two anchors of one
    /// subject, the first roots of the machine's bundle, one DER certificate, and nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_STORE_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_STORE_SEEDS") ?? throw new InvalidOperationException("HTTPASM_STORE_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        int n = 0;
        void Seed(byte pages, byte[] body) => File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"), [pages, .. body]);
        void Text(byte pages, string text) => Seed(pages, Encoding.ASCII.GetBytes(text));
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256), other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using RSA rsa = RSA.Create(2048);
        using ECDsa brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        string five = string.Concat(Enumerable.Range(0, 5).Select(i => Pem("CERTIFICATE", Ca($"CN=Seed Root {i}, O=HttpAsm", i % 2 == 0 ? key : rsa))));
        Text(255, five);
        Text(0, five);                                  // 4 KiB: the second certificate does not fit
        Text(2, five);
        string fixtures = string.Concat(Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "data", "certsig"), "*.crt").Order().Select(File.ReadAllText));
        Text(255, fixtures);
        Text(255, "preamble\n" + Pem("CERTIFICATE", Ca("CN=Mixed A", key)) + Pem("PRIVATE KEY", key.ExportPkcs8PrivateKey())
            + Pem("TRUSTED CERTIFICATE", Ca("CN=Mixed B", key)) + Pem("CERTIFICATE", Ca("CN=Mixed Brainpool", brainpool)) + "trailer\n");
        Text(255, Pem("CERTIFICATE", Ca("CN=Broken A", key)) + Pem("CERTIFICATE", Ca("CN=Broken B", key)).Replace("MII", "M*I", StringComparison.Ordinal));
        Text(255, Pem("CERTIFICATE", Ca("CN=Twin Seed", key)) + Pem("CERTIFICATE", Ca("CN=Twin Seed", other)) + Pem("CERTIFICATE", Ca("CN=TWIN  seed", key)));
        if (File.Exists(Bundle))
        {
            var bundle = new X509Certificate2Collection();
            bundle.ImportFromPemFile(Bundle);
            Text(255, string.Concat(bundle.Take(20).Select(c => Pem("CERTIFICATE", c.RawData))));
            Text(40, string.Concat(bundle.Skip(20).Take(20).Select(c => Pem("CERTIFICATE", c.RawData))));
        }

        Seed(255, Ca("CN=DER Seed", key));
        Seed(255, Unsigned("CN=Unsigned Seed", key));
        Seed(255, []);
        Assert.True(n >= 10, $"{n} seeds");
    }

    // ---- helpers ----------------------------------------------------------------------------------

    /// <summary>A DER length whose size passes 64 bits only at the size's last addition (its 256): r =
    /// length + 192 with r + r / 512 in [2^64 - 256, 2^64).</summary>
    /// <returns>The length.</returns>
    private static nuint LastAdditionsEdge()
    {
        UInt128 limit = UInt128.One << 64;
        UInt128 r = (limit - 128) * 512 / 513;
        while (r + (r >> 9) < limit - 256)
        {
            r++;
        }

        while (r + (r >> 9) >= limit)
        {
            r--;
        }

        return (nuint)(r - 192);
    }

    /// <summary>A self-signed CA certificate .NET makes (basicConstraints cA, keyCertSign) under a new
    /// P-256 key.</summary>
    /// <param name="subject">Its subject, as .NET parses a distinguished name.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Ca(string subject)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Ca(subject, key);
    }

    /// <summary>A self-signed CA certificate of a subject under the key given.</summary>
    /// <param name="subject">Its subject, as .NET parses a distinguished name.</param>
    /// <param name="key">Its key: ECDSA or RSA.</param>
    /// <param name="serial">Its serial number, or null for .NET's random one.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Ca(string subject, AsymmetricAlgorithm key, byte[]? serial = null) => Ca(new X500DistinguishedName(subject), key, serial);

    /// <summary>A self-signed CA certificate of a subject name under the key given.</summary>
    /// <param name="subject">Its subject, encoded as given.</param>
    /// <param name="key">Its key: ECDSA or RSA.</param>
    /// <param name="serial">Its serial number, or null for .NET's random one.</param>
    /// <returns>Its DER.</returns>
    /// <exception cref="ArgumentException">The key is neither ECDSA nor RSA.</exception>
    private static byte[] Ca(X500DistinguishedName subject, AsymmetricAlgorithm key, byte[]? serial = null)
    {
        CertificateRequest request = key switch
        {
            ECDsa ec => new CertificateRequest(subject, ec, HashAlgorithmName.SHA256),
            RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            _ => throw new ArgumentException("ECDSA or RSA", nameof(key)),
        };
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        if (serial is null)
        {
            using X509Certificate2 self = request.CreateSelfSigned(From, To);
            return self.RawData;
        }

        X509SignatureGenerator generator = key is ECDsa e ? X509SignatureGenerator.CreateForECDsa(e) : X509SignatureGenerator.CreateForRSA((RSA)key, RSASignaturePadding.Pkcs1);
        using X509Certificate2 made = request.Create(subject, generator, From, To, serial);
        return made.RawData;
    }

    /// <summary>A leaf the CA certificate's key signs.</summary>
    /// <param name="ca">The CA certificate's DER.</param>
    /// <param name="caKey">Its key.</param>
    /// <param name="subject">The leaf's subject.</param>
    /// <returns>The leaf's DER.</returns>
    private static byte[] Issue(byte[] ca, ECDsa caKey, string subject)
    {
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issuer = X509CertificateLoader.LoadCertificate(ca);
        var request = new CertificateRequest(subject, leafKey, HashAlgorithmName.SHA256);
        using X509Certificate2 leaf = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), From, To, [0x01, 0x02]);
        return leaf.RawData;
    }

    /// <summary>An RFC 9925 unsigned certificate of a subject and key: id-alg-unsigned in both algorithm
    /// fields, no parameters, an empty signature.</summary>
    /// <param name="subject">Its subject (also its issuer).</param>
    /// <param name="key">Its key.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Unsigned(string subject, ECDsa key)
    {
        byte[] unsigned = KeyTests.Der(0x30, KeyTests.Der(0x06, [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24]));
        byte[] name = new X500DistinguishedName(subject).RawData;
        byte[] validity = Validity();
        byte[] tbs = KeyTests.Der(0x30,
            KeyTests.Der(0xA0, [0x02, 0x01, 0x02]),
            [0x02, 0x01, 0x05],
            unsigned, name, validity, name,
            key.ExportSubjectPublicKeyInfo());
        return KeyTests.Der(0x30, tbs, unsigned, [0x03, 0x01, 0x00]);
    }

    /// <summary>A Validity of From to To as two UTCTimes.</summary>
    /// <returns>Its DER.</returns>
    private static byte[] Validity()
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteUtcTime(From);
            w.WriteUtcTime(To);
        }

        return w.Encode();
    }

    /// <summary>The certificate with its signature's last octet changed: it still reads, its
    /// self-signature fails.</summary>
    /// <param name="der">A certificate's DER.</param>
    /// <returns>The changed copy.</returns>
    private static byte[] BreakSignature(byte[] der)
    {
        byte[] broken = (byte[])der.Clone();
        broken[^1] ^= 0x01;
        return broken;
    }

    /// <summary>A CA certificate whose extensions hold basicConstraints twice (RFC 5280 4.2: an extension
    /// at most once), built by hand - its signature is never checked by a store.</summary>
    /// <param name="key">Its key.</param>
    /// <returns>Its DER.</returns>
    private static byte[] TwiceBasicConstraints(ECDsa key)
    {
        byte[] ecdsaSha256 = KeyTests.Der(0x30, KeyTests.Der(0x06, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]));
        byte[] name = new X500DistinguishedName("CN=Twice").RawData;
        byte[] basic = KeyTests.Der(0x30, KeyTests.Der(0x06, [0x55, 0x1D, 0x13]), [0x01, 0x01, 0xFF], KeyTests.Der(0x04, KeyTests.Der(0x30, [0x01, 0x01, 0xFF])));
        byte[] extensions = KeyTests.Der(0xA3, KeyTests.Der(0x30, basic, basic));
        byte[] tbs = KeyTests.Der(0x30, KeyTests.Der(0xA0, [0x02, 0x01, 0x02]), [0x02, 0x01, 0x07], ecdsaSha256, name, Validity(), name,
            key.ExportSubjectPublicKeyInfo(), extensions);
        return KeyTests.Der(0x30, tbs, ecdsaSha256, KeyTests.Der(0x03, [0x00, .. new byte[8]]));
    }

    /// <summary>A Name of single-attribute RDNs, each value in the string type given.</summary>
    /// <param name="attributes">(OID, string type, value) for each RDN, in order.</param>
    /// <returns>The Name's DER.</returns>
    private static byte[] Name(params (string Oid, UniversalTagNumber Type, string Value)[] attributes)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            foreach ((string oid, UniversalTagNumber type, string value) in attributes)
            {
                using (w.PushSetOf())
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(oid);
                    w.WriteCharacterString(type, value);
                }
            }
        }

        return w.Encode();
    }

    /// <summary>A PEM block of a label around octets (RFC 7468: 64 characters a line).</summary>
    /// <param name="label">The label.</param>
    /// <param name="der">The octets.</param>
    /// <returns>The block, its last line ended.</returns>
    private static string Pem(string label, byte[] der) => new string(PemEncoding.Write(label, der)) + "\n";

    /// <summary>A certificate of tests/HttpAsm.Tests/data/certsig (OpenSSL's: M3 step 6a), as DER - its
    /// PEM block decoded directly (.NET refuses to load an RSA-PSS key's certificate).</summary>
    /// <param name="file">The file's name.</param>
    /// <returns>Its certificate's DER.</returns>
    private static byte[] Fixture(string file)
    {
        string text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "data", "certsig", file));
        PemFields pem = PemEncoding.Find(text);
        return Convert.FromBase64String(text[pem.Base64Data]);
    }

    /// <summary>httpasm_trust_store_load over paths; the subjects of what it took, as .NET writes them.</summary>
    /// <param name="error">Receives *error.</param>
    /// <param name="paths">The paths.</param>
    /// <returns>Each anchor's subject.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The load failed.</exception>
    private static string[] Load(out int error, params string[] paths) =>
        LoadOrNull(out error, paths) ?? throw new Xunit.Sdk.XunitException($"the load failed: {error}");

    /// <summary>httpasm_trust_store_load over paths.</summary>
    /// <param name="error">Receives *error.</param>
    /// <param name="paths">The paths.</param>
    /// <returns>Each anchor's subject, or null when it answered NULL.</returns>
    private static string[]? LoadOrNull(out int error, params string[] paths)
    {
        nint[] strings = [.. paths.Select(p => Marshal.StringToCoTaskMemUTF8(p))];
        try
        {
            int e;
            TrustStore* store;
            fixed (nint* p = strings)
            {
                store = Native.TrustStoreLoad((byte**)p, (nuint)strings.Length, &e);
            }

            error = e;
            return Subjects(store);
        }
        finally
        {
            foreach (nint s in strings)
            {
                Marshal.FreeCoTaskMem(s);
            }
        }
    }

    /// <summary>What a load answers, given ten seconds: one that waits for a pipe's writer has no end, and a test that waited with it would have none either.</summary>
    /// <param name="load">The load, on a thread of its own.</param>
    /// <returns>Its answer, in order.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">It did not end in time, or it failed.</exception>
    private static string[] WithinSeconds(Func<string[]> load)
    {
        string[]? answer = null;
        string said = "nothing";
        var thread = new Thread(() =>
        {
            try
            {
                answer = [.. load().Order(StringComparer.Ordinal)];
            }
            catch (Xunit.Sdk.XunitException failed)
            {
                said = failed.Message;
            }
        })
        { IsBackground = true };
        thread.Start();
        return !thread.Join(TimeSpan.FromSeconds(10)) ? throw new Xunit.Sdk.XunitException("the load waits for something") : answer ?? throw new Xunit.Sdk.XunitException(said);
    }

    /// <summary>The certificates in a directory's files as .NET reads them, whatever the files are called: what the system's directory adds to its bundle.</summary>
    /// <param name="path">The directory.</param>
    /// <returns>Each certificate's DER, in hex, once.</returns>
    private static HashSet<string> CertificatesIn(string path)
    {
        HashSet<string> found = [];
        foreach (string name in Directory.GetFiles(path).Where(f => Path.GetFileName(f)[0] != '.' && File.Exists(f)))
        {
            var read = new X509Certificate2Collection();
            try
            {
                read.ImportFromPemFile(name);
            }
            catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException)
            {
                continue;                                   // (left out whole, as the library leaves it out)
            }

            found.UnionWith(read.Select(c => Convert.ToHexString(c.RawData)));
        }

        return found;
    }

    /// <summary>httpasm_trust_store_load_first over two lists; the subjects of what it took.</summary>
    /// <param name="error">Receives *error.</param>
    /// <param name="files">The bundles, in order.</param>
    /// <param name="dirs">The directories, in order.</param>
    /// <returns>Each anchor's subject.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The load failed.</exception>
    private static string[] LoadFirst(out int error, string[] files, string[] dirs) =>
        LoadFirstOrNull(out error, files, dirs) ?? throw new Xunit.Sdk.XunitException($"the load failed: {error}");

    /// <summary>httpasm_trust_store_load_first over two lists.</summary>
    /// <param name="error">Receives *error.</param>
    /// <param name="files">The bundles, in order.</param>
    /// <param name="dirs">The directories, in order.</param>
    /// <returns>Each anchor's subject, or null when it answered NULL.</returns>
    private static string[]? LoadFirstOrNull(out int error, string[] files, string[] dirs)
    {
        nint[] f = [.. files.Select(Marshal.StringToCoTaskMemUTF8)], d = [.. dirs.Select(Marshal.StringToCoTaskMemUTF8)];
        try
        {
            int e;
            TrustStore* store;
            fixed (nint* fp = f)
            fixed (nint* dp = d)
            {
                store = Native.TrustStoreLoadFirst((byte**)fp, (nuint)f.Length, (byte**)dp, (nuint)d.Length, &e);
            }

            error = e;
            return Subjects(store);
        }
        finally
        {
            foreach (nint x in f.Concat(d))
            {
                Marshal.FreeCoTaskMem(x);
            }
        }
    }

    /// <summary>httpasm_trust_store_load_system; the subjects of what it took.</summary>
    /// <param name="error">Receives *error.</param>
    /// <returns>Each anchor's subject.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The load failed.</exception>
    private static string[] LoadSystem(out int error) =>
        LoadSystemOrNull(out error) ?? throw new Xunit.Sdk.XunitException($"the load failed: {error}");

    /// <summary>httpasm_trust_store_load_system.</summary>
    /// <param name="error">Receives *error.</param>
    /// <returns>Each anchor's subject, or null when it answered NULL.</returns>
    private static string[]? LoadSystemOrNull(out int error)
    {
        int e;
        TrustStore* store = Native.TrustStoreLoadSystem(&e);
        error = e;
        return Subjects(store);
    }

    /// <summary>The subjects of a loaded store's anchors (.NET's rendering), and the store freed.</summary>
    /// <param name="store">The store, or NULL.</param>
    /// <returns>The subjects, or null for NULL.</returns>
    private static string[]? Subjects(TrustStore* store)
    {
        if (store == null)
        {
            return null;
        }

        try
        {
            var subjects = new string[store->Count];
            for (uint i = 0; i < store->Count; i++)
            {
                TrustAnchor* a = Native.TrustStoreAnchor(store, i);
                subjects[i] = new X500DistinguishedName(new ReadOnlySpan<byte>(a->Certificate.Subject, (int)a->Certificate.SubjectLength)).Name;
            }

            return subjects;
        }
        finally
        {
            Native.TrustStoreFree(store);
        }
    }

    /// <summary>Whether a store is all zeros (what a refused init leaves).</summary>
    /// <param name="store">The store.</param>
    /// <returns>True when every octet is 0.</returns>
    private static bool IsZero(TrustStore* store) => new ReadOnlySpan<byte>(store, sizeof(TrustStore)).IndexOfAnyExcept((byte)0) < 0;

    /// <summary>An environment variable put back as it was, in the C library's environment (where
    /// secure_getenv reads it; .NET keeps a copy of its own).</summary>
    /// <param name="name">The variable.</param>
    /// <param name="value">Its value before, or null when it was unset.</param>
    private static void Restore(string name, string? value)
    {
        _ = value is null ? Native.UnsetEnv(name) : Native.SetEnv(name, value, 1);
    }

    /// <summary>A store's fields and the octets of its index, DER and anchors: what a refused add_pem
    /// must leave as they were.</summary>
    /// <param name="Fields">The store's 64 octets.</param>
    /// <param name="Index">Its buckets' octets.</param>
    /// <param name="Der">The DER copies' octets in use.</param>
    /// <param name="Anchors">The anchors' octets.</param>
    private sealed record Snapshot(string Fields, string Index, string Der, string Anchors);

    /// <summary>A store over native memory - its struct and its room, freed together - and the calls
    /// the tests make on it.</summary>
    private sealed class Room : IDisposable
    {
        /// <summary>The store.</summary>
        public readonly TrustStore* Store;

        /// <summary>The room as given to init (the allocation plus the offset asked for).</summary>
        public readonly byte* Memory;

        /// <summary>Its octets.</summary>
        public readonly nuint Capacity;

        /// <summary>The allocation (64-aligned): the room starts offset octets into it.</summary>
        private readonly void* allocation;

        /// <summary>Allocates the store and a room of capacity octets offset octets past a 64-aligned
        /// address, and inits the store over it.</summary>
        /// <param name="capacity">The room's octets.</param>
        /// <param name="offset">Its misalignment, 0 to 63.</param>
        /// <exception cref="Xunit.Sdk.XunitException">init refused the room.</exception>
        public Room(nuint capacity, int offset = 0)
        {
            allocation = NativeMemory.AlignedAlloc(capacity + 64 + (nuint)sizeof(TrustStore), 64);
            Store = (TrustStore*)allocation;
            Memory = (byte*)allocation + sizeof(TrustStore) + offset;
            Capacity = capacity;
            Assert.Equal(0, Native.TrustStoreInit(Store, Memory, capacity));
        }

        /// <summary>httpasm_trust_store_add.</summary>
        /// <param name="der">A certificate's DER (or anything).</param>
        /// <returns>Its answer.</returns>
        public int Add(byte[] der)
        {
            fixed (byte* p = der)
            {
                return Native.TrustStoreAdd(Store, p, (nuint)der.Length);
            }
        }

        /// <summary>httpasm_trust_store_add_pem over a text's ASCII octets.</summary>
        /// <param name="text">The PEM text.</param>
        /// <returns>Its answer.</returns>
        public long AddPem(string text)
        {
            byte[] octets = Encoding.ASCII.GetBytes(text);
            fixed (byte* p = octets)
            {
                return Native.TrustStoreAddPem(Store, p, (nuint)octets.Length);
            }
        }

        /// <summary>The DER of every anchor a search for the name finds, in the order found.</summary>
        /// <param name="name">A Name's DER.</param>
        /// <returns>The anchors' DER.</returns>
        public byte[][] Find(byte[] name) => Find(Store, name);

        /// <summary>The DER of every anchor a search of a store for the name finds.</summary>
        /// <param name="store">The store.</param>
        /// <param name="name">A Name's DER.</param>
        /// <returns>The anchors' DER.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">The query refused the name.</exception>
        public static byte[][] Find(TrustStore* store, byte[] name)
        {
            var found = new List<byte[]>();
            TrustQuery query;
            fixed (byte* p = name)
            {
                Assert.Equal(0, Native.TrustStoreQuery(store, &query, p, (nuint)name.Length));
                for (TrustAnchor* a = Native.TrustStoreNext(store, &query); a != null; a = Native.TrustStoreNext(store, &query))
                {
                    found.Add(new ReadOnlySpan<byte>(a->Der, (int)a->DerLength).ToArray());
                }
            }

            return [.. found];
        }

        /// <summary>The store's state, to compare before and after a call.</summary>
        /// <returns>Its snapshot.</returns>
        public Snapshot Snap()
        {
            TrustStore s = *Store;
            nuint anchors = s.Count * (nuint)sizeof(TrustAnchor);
            return new Snapshot(
                Convert.ToHexString(new ReadOnlySpan<byte>(Store, sizeof(TrustStore))),
                Convert.ToHexString(new ReadOnlySpan<byte>(s.Index, (int)s.Buckets * 4)),
                Convert.ToHexString(new ReadOnlySpan<byte>(s.Der, (int)s.DerUsed)),
                Convert.ToHexString(new ReadOnlySpan<byte>(s.Top - anchors, (int)anchors)));
        }

        /// <summary>Frees the allocation (the store and its room).</summary>
        public void Dispose() => NativeMemory.AlignedFree(allocation);
    }

    /// <summary>A directory of its own under the system's temporary one, removed with what it holds.</summary>
    private sealed class TempDirectory : IDisposable
    {
        /// <summary>Makes the directory.</summary>
        public TempDirectory() => Path = Directory.CreateTempSubdirectory("httpasm-trust-").FullName;

        /// <summary>Its path.</summary>
        public string Path { get; }

        /// <summary>Writes a file of the directory.</summary>
        /// <param name="name">Its name.</param>
        /// <param name="text">Its text (ASCII, or Latin-1 for octets).</param>
        /// <returns>Its path.</returns>
        public string Write(string name, string text)
        {
            string path = System.IO.Path.Combine(Path, name);
            File.WriteAllBytes(path, Encoding.Latin1.GetBytes(text));
            return path;
        }

        /// <summary>Removes the directory and everything in it: a file's own mode never matters (its
        /// directory's does), and links are removed, never followed - so no mode is changed first (a
        /// chmod through a link to a directory would lock the walk out of it).</summary>
        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
