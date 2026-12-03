using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The certs-only CMS reader (M3 step 7d: asn1/pkcs7.asm's httpasm_pkcs7_certificates), which reads what an AIA's
/// caIssuers may publish besides one certificate (RFC 5280 4.2.2.1: "a collection of certificates in a BER or DER
/// encoded certs-only CMS message"): messages written here with .NET's AsnWriter (DER) and by hand (BER's indefinite
/// lengths), OpenSSL's own (`openssl crl2pkcs7 -nocrl`), every field's refusal, and every member kind of the set.
/// Each message sits at a page's end: a read past it faults.
/// </summary>
public sealed unsafe class Pkcs7Tests
{
    /// <summary>id-signedData, 1.2.840.113549.1.7.2.</summary>
    private const string SignedData = "1.2.840.113549.1.7.2";

    /// <summary>id-data, 1.2.840.113549.1.7.1.</summary>
    private const string Data = "1.2.840.113549.1.7.1";

    /// <summary>A root and two certificates under it, the messages' contents.</summary>
    private static readonly Cert Root = Pki.Root("CN=Pkcs7 Root");

    /// <summary>A CA under the root.</summary>
    private static readonly Cert Ca = Root.IssueCa("CN=Pkcs7 CA");

    /// <summary>A leaf under the CA.</summary>
    private static readonly Cert Leaf = Ca.IssueLeaf("CN=Pkcs7 Leaf");

    /// <summary>What a message's fields are written as (each null: the default certs-only shape).</summary>
    /// <param name="ContentType">ContentInfo's contentType.</param>
    /// <param name="Version">SignedData's version.</param>
    /// <param name="Members">The CertificateSet's members' whole encodings (null: no certificates field).</param>
    /// <param name="Crls">Write a crls [1] field (empty).</param>
    /// <param name="SignerInfos">Write signerInfos (false: leave it out - malformed).</param>
    /// <param name="Trailing">Octets after the ContentInfo.</param>
    /// <param name="DigestAlgorithms">digestAlgorithms' whole encoding (null: an empty SET).</param>
    /// <param name="EncapFirst">encapContentInfo's first element's whole encoding (null: id-data's OBJECT IDENTIFIER).</param>
    /// <param name="AfterSigners">An element written after signerInfos, inside SignedData (null: none).</param>
    private sealed record Shape(string ContentType = SignedData, int Version = 1, IReadOnlyList<byte[]>? Members = null, bool Crls = false,
        bool SignerInfos = true, byte[]? Trailing = null, byte[]? DigestAlgorithms = null, byte[]? EncapFirst = null,
        byte[]? AfterSigners = null);

    /// <summary>A certs-only message of a shape, in definite lengths, the CertificateSet's members in the order given.</summary>
    /// <param name="shape">The shape.</param>
    /// <returns>The ContentInfo's encoding, then the trailing octets.</returns>
    /// <remarks>Written under BER rules: a DER writer sorts a SET OF's members by their encodings, and the certificates'
    /// lengths vary with their ECDSA signatures from run to run - the answer's order, which the tests check, would
    /// then be the sort's, not the shape's. Everything else AsnWriter writes alike under both (definite, shortest
    /// lengths).</remarks>
    private static byte[] Message(Shape shape)
    {
        var w = new AsnWriter(AsnEncodingRules.BER);
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier(shape.ContentType);
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            using (w.PushSequence())
            {
                w.WriteInteger(shape.Version);
                if (shape.DigestAlgorithms is null)
                {
                    using (w.PushSetOf())
                    {
                    }
                }
                else
                {
                    w.WriteEncodedValue(shape.DigestAlgorithms);
                }

                using (w.PushSequence())
                {
                    if (shape.EncapFirst is null)
                    {
                        w.WriteObjectIdentifier(Data);
                    }
                    else
                    {
                        w.WriteEncodedValue(shape.EncapFirst);
                    }
                }

                if (shape.Members is not null)
                {
                    using (w.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                    {
                        foreach (byte[] m in shape.Members)
                        {
                            w.WriteEncodedValue(m);
                        }
                    }
                }

                if (shape.Crls)
                {
                    using (w.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
                    {
                    }
                }

                if (shape.SignerInfos)
                {
                    using (w.PushSetOf())
                    {
                    }
                }

                if (shape.AfterSigners is not null)
                {
                    w.WriteEncodedValue(shape.AfterSigners);
                }
            }
        }

        return [.. w.Encode(), .. shape.Trailing ?? []];
    }

    /// <summary>Reads a message at a page's end, counting first (no room), then with room for every certificate - one
    /// more slot past the room holding a canary, which must stay untouched (an off-by-one past the room is then a
    /// failed assertion, not a corrupted heap) - and, for a refusal, with room for 16 holding canaries, which must
    /// stay untouched too (nothing is written before the whole message and every member of its set read).</summary>
    /// <param name="message">The message's octets.</param>
    /// <returns>The answer, and the certificates' DER copied out (none on -1).</returns>
    private static (long Answer, List<byte[]> Certificates) Read(byte[] message)
    {
        using var guard = new GuardedBuffer();
        byte* at = guard.AtPageEnd(message);
        long count = Native.Pkcs7Certificates(at, (nuint)message.Length, null, null, 0);
        if (count < 0)
        {
            // (pointer-sized integers: a pointer type is no generic argument for Fill and All)
            var canaries = new nint[16];
            var canaryLengths = new nuint[16];
            Array.Fill(canaries, 1);
            Array.Fill(canaryLengths, (nuint)0xC0FFEE);
            fixed (nint* p = canaries)
            fixed (nuint* l = canaryLengths)
            {
                Assert.Equal(count, Native.Pkcs7Certificates(at, (nuint)message.Length, (byte**)p, l, 16));
            }

            Assert.True(canaries.All(c => c == 1) && canaryLengths.All(l => l == 0xC0FFEE), "a refusal wrote a certificate");
            return (count, []);
        }

        // the room is count exactly; the slot after it is the canary (written only by a reader that overruns)
        var pointers = new byte*[count + 1];
        var lengths = new nuint[count + 1];
        pointers[count] = (byte*)1;
        lengths[count] = 0xC0FFEE;
        fixed (byte** p = pointers)
        fixed (nuint* l = lengths)
        {
            Assert.Equal(count, Native.Pkcs7Certificates(at, (nuint)message.Length, p, l, (nuint)count));
        }

        Assert.True(pointers[count] == (byte*)1 && lengths[count] == 0xC0FFEE, "a certificate written past the room");

        var certificates = new List<byte[]>();
        for (int i = 0; i < count; i++)
        {
            Assert.True(pointers[i] >= at && pointers[i] + lengths[i] <= at + message.Length, "a certificate outside the message");
            certificates.Add(new ReadOnlySpan<byte>(pointers[i], (int)lengths[i]).ToArray());
        }

        return (count, certificates);
    }

    /// <summary>
    /// A certs-only message's certificates, in the set's order, each its DER as written: one, three, none (an empty
    /// set, or no certificates field at all), beside a crls field, under every CMSVersion (0 to 5).
    /// </summary>
    [Fact]
    public void ReadsTheCertificatesOfACertsOnlyMessage()
    {
        Platform.RequireLinuxX64();
        var (one, oneList) = Read(Message(new Shape(Members: [Leaf.Der])));
        Assert.Equal(1, one);
        Assert.Equal(Leaf.Der, Assert.Single(oneList));
        var (three, list) = Read(Message(new Shape(Members: [Leaf.Der, Ca.Der, Root.Der], Crls: true)));
        Assert.Equal(3, three);
        Assert.Equal([Leaf.Der, Ca.Der, Root.Der], list);
        Assert.Equal(0, Read(Message(new Shape(Members: []))).Answer);
        Assert.Equal(0, Read(Message(new Shape())).Answer);
        for (int version = 0; version <= 5; version++)
        {
            Assert.Equal(1, Read(Message(new Shape(Version: version, Members: [Ca.Der]))).Answer);
        }
    }

    /// <summary>
    /// What is no certs-only message is -1, nothing written: another content type (id-data, envelopedData), a version
    /// past 5, negative or of two octets, digestAlgorithms that is no SET, an encapContentInfo whose first element is no OBJECT
    /// IDENTIFIER, no signerInfos, an element after signerInfos, octets after the ContentInfo, a member of the set that
    /// is no element (cut short), and every truncation of a valid message.
    /// </summary>
    [Fact]
    public void RefusesWhatIsNoCertsOnlyMessage()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(-1, Read(Message(new Shape(ContentType: Data, Members: [Leaf.Der]))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(ContentType: "1.2.840.113549.1.7.3", Members: [Leaf.Der]))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(Version: 6, Members: [Leaf.Der]))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(Version: -1, Members: [Leaf.Der]))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(Version: 256, Members: [Leaf.Der]))).Answer);    // two octets: no CMSVersion
        Assert.Equal(-1, Read(Message(new Shape(Members: [Leaf.Der], SignerInfos: false))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(Members: [Leaf.Der], Trailing: [0]))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(Members: [Leaf.Der], DigestAlgorithms: [0x30, 0x00]))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(Members: [Leaf.Der], EncapFirst: [0x02, 0x01, 0x00]))).Answer);
        Assert.Equal(-1, Read(Message(new Shape(Members: [Leaf.Der], AfterSigners: [0x05, 0x00]))).Answer);
        // a member that is no element: the set's last, its length then raised to claim one octet past the set's end
        // (AsnWriter takes only a whole element, so the octet is changed in the message written; a [3] - another
        // CertificateChoices - so that DER's SET OF order puts it after the certificate)
        byte[] filler = [0xA3, 0x10, .. new byte[16]];
        byte[] message = Message(new Shape(Members: [Ca.Der, filler]));
        int at = message.AsSpan().LastIndexOf(filler);
        message[at + 1]++;
        Assert.Equal(-1, Read(message).Answer);
        byte[] whole = Message(new Shape(Members: [Leaf.Der, Ca.Der]));
        for (int n = 0; n < whole.Length; n++)
        {
            Assert.True(Read(whole[..n]).Answer == -1, $"cut at {n}");
        }
    }

    /// <summary>
    /// Each field out of place, one at a time, from a message that reads (checked first, so each refusal is its one
    /// change's): every element missing where one must be, every element of another tag than its own, an element
    /// after content [0] inside the ContentInfo and after SignedData inside content [0], the optional fields out of
    /// order or twice - each -1, nothing written.
    /// </summary>
    [Fact]
    public void RefusesEachFieldOutOfPlace()
    {
        Platform.RequireLinuxX64();
        byte[] signedOid = Oid(SignedData);
        byte[] version = [0x02, 0x01, 0x01];
        byte[] digests = Tlv(0x31);
        byte[] encap = Tlv(0x30, Oid(Data));
        byte[] certificates = Tlv(0xA0, Leaf.Der);
        byte[] signers = Tlv(0x31);
        byte[] nul = [0x05, 0x00];
        // ContentInfo { contentType, content [0] { SignedData { fields } } }, then what follows content in it
        byte[] Info(byte[][] fields, params byte[][] afterContent) => Tlv(0x30, [signedOid, Tlv(0xA0, Tlv(0x30, fields)), .. afterContent]);
        Assert.Equal(1, Read(Info([version, digests, encap, certificates, signers])).Answer);
        (string Why, byte[] Message)[] cases =
        [
            ("a ContentInfo that is no SEQUENCE", Tlv(0x31, signedOid, Tlv(0xA0, Tlv(0x30, version, digests, encap, certificates, signers)))),
            ("an empty ContentInfo", Tlv(0x30)),
            // an OCTET STRING holding signedData's identifier octets: only the tag tells it from the content type
            ("a contentType that is no OBJECT IDENTIFIER", Tlv(0x30, [0x04, .. signedOid[1..]], Tlv(0xA0, Tlv(0x30, version, digests, encap, certificates, signers)))),
            ("no content", Tlv(0x30, signedOid)),
            ("an element after content [0]", Info([version, digests, encap, certificates, signers], nul)),
            ("content that is no [0]", Tlv(0x30, signedOid, Tlv(0xA1, Tlv(0x30, version, digests, encap, certificates, signers)))),
            ("an empty content [0]", Tlv(0x30, signedOid, Tlv(0xA0))),
            ("an element after SignedData", Tlv(0x30, signedOid, Tlv(0xA0, Tlv(0x30, version, digests, encap, certificates, signers), nul))),
            ("a SignedData that is no SEQUENCE", Tlv(0x30, signedOid, Tlv(0xA0, Tlv(0x31, version, digests, encap, certificates, signers)))),
            ("an empty SignedData", Info([])),
            ("a version that is no INTEGER", Info([[0x0A, 0x01, 0x01], digests, encap, certificates, signers])),
            ("no digestAlgorithms", Info([version])),
            ("no encapContentInfo", Info([version, digests])),
            ("an encapContentInfo that is no SEQUENCE", Info([version, digests, Tlv(0x31, Oid(Data)), certificates, signers])),
            ("an empty encapContentInfo", Info([version, digests, Tlv(0x30), certificates, signers])),
            ("nothing after encapContentInfo", Info([version, digests, encap])),
            ("nothing after crls", Info([version, digests, encap, certificates, Tlv(0xA1)])),
            ("signerInfos that is no SET", Info([version, digests, encap, certificates, Tlv(0x30)])),
            ("crls before certificates", Info([version, digests, encap, Tlv(0xA1), certificates, signers])),
            ("certificates twice", Info([version, digests, encap, certificates, certificates, signers])),
        ];
        foreach ((string why, byte[] message) in cases)
        {
            Assert.True(Read(message).Answer == -1, why);
        }
    }

    /// <summary>An element in the definite form, its length octets the shortest (DER's), its contents the parts given in
    /// order - for messages built field by field, where AsnWriter would refuse a malformed nesting.</summary>
    /// <param name="tag">The identifier octet.</param>
    /// <param name="parts">The contents, concatenated.</param>
    /// <returns>The element's encoding.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The contents are 64 KiB or more (no test writes that much; the two
    /// length octets would not hold it).</exception>
    private static byte[] Tlv(byte tag, params byte[][] parts)
    {
        byte[] body = [.. parts.SelectMany(p => p)];
        ArgumentOutOfRangeException.ThrowIfGreaterThan(body.Length, 0xFFFF);
        byte[] length = body.Length switch
        {
            < 0x80 => [(byte)body.Length],
            <= 0xFF => [0x81, (byte)body.Length],
            _ => [0x82, (byte)(body.Length >> 8), (byte)body.Length],
        };
        return [tag, .. length, .. body];
    }

    /// <summary>An OBJECT IDENTIFIER's whole DER encoding.</summary>
    /// <param name="dotted">The identifier in dotted form.</param>
    /// <returns>Its encoding (tag, length, contents).</returns>
    private static byte[] Oid(string dotted)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteObjectIdentifier(dotted);
        return w.Encode();
    }

    /// <summary>
    /// Members that are no usable certificate are passed over, the others kept in order: an attribute certificate
    /// ([1], [2]: v1AttrCert, v2AttrCert), another choice ([3]), and a SEQUENCE that is no Certificate (an empty one,
    /// one whose signature algorithm is cut) - the count only the Certificates that read.
    /// </summary>
    [Fact]
    public void PassesOverMembersThatAreNoCertificate()
    {
        Platform.RequireLinuxX64();
        byte[] attribute = [0xA1, 0x03, 0x02, 0x01, 0x00];
        byte[] other = [0xA3, 0x00];
        byte[] empty = [0x30, 0x00];
        var (count, list) = Read(Message(new Shape(Members: [attribute, Leaf.Der, other, empty, Ca.Der])));
        Assert.Equal(2, count);
        Assert.Equal([Leaf.Der, Ca.Der], list);
    }

    /// <summary>
    /// The room: certificates past it counted, not written (the answer is how many the message holds); NULL arrays
    /// with no room count them.
    /// </summary>
    [Fact]
    public void CountsPastTheRoom()
    {
        Platform.RequireLinuxX64();
        byte[] message = Message(new Shape(Members: [Leaf.Der, Ca.Der, Root.Der]));
        using var guard = new GuardedBuffer();
        byte* at = guard.AtPageEnd(message);
        var pointers = new byte*[3];
        var lengths = new nuint[3];
        fixed (byte** p = pointers)
        fixed (nuint* l = lengths)
        {
            Assert.Equal(3, Native.Pkcs7Certificates(at, (nuint)message.Length, p, l, 1));
            Assert.True(pointers[1] == null && lengths[1] == 0, "a certificate written past the room");
            Assert.Equal(Leaf.Der, new ReadOnlySpan<byte>(pointers[0], (int)lengths[0]).ToArray());
        }

        Assert.Equal(3, Native.Pkcs7Certificates(at, (nuint)message.Length, null, null, 0));
    }

    /// <summary>
    /// BER as RFC 5280 4.2.2.1 allows ("a BER or DER encoded certs-only CMS message"): every constructed element of the
    /// message in the indefinite form - the ContentInfo, content [0], SignedData, the sets, encapContentInfo,
    /// certificates [0] - its certificates still DER, each found.
    /// </summary>
    [Fact]
    public void ReadsBerIndefiniteLengths()
    {
        Platform.RequireLinuxX64();
        static byte[] Indefinite(byte tag, params byte[][] contents) => [tag, 0x80, .. contents.SelectMany(c => c), 0x00, 0x00];
        byte[] oid(string dotted)
        {
            var w = new AsnWriter(AsnEncodingRules.DER);
            w.WriteObjectIdentifier(dotted);
            return w.Encode();
        }

        byte[] message = Indefinite(0x30, oid(SignedData),
            Indefinite(0xA0,
                Indefinite(0x30, [0x02, 0x01, 0x01], Indefinite(0x31), Indefinite(0x30, oid(Data)), Indefinite(0xA0, Leaf.Der, Ca.Der),
                    Indefinite(0x31))));
        var (count, list) = Read(message);
        Assert.Equal(2, count);
        Assert.Equal([Leaf.Der, Ca.Der], list);
    }

    /// <summary>
    /// OpenSSL's own certs-only message (`openssl crl2pkcs7 -nocrl -certfile`, DER: what CAs publish as .p7c) reads into
    /// its certificates, in its order.
    /// </summary>
    [Fact]
    public void ReadsOpenSslsCertsOnlyMessage()
    {
        Platform.RequireLinuxX64();
        string directory = Directory.CreateTempSubdirectory("httpasm-p7c-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(directory, "chain.pem"),
                PemEncoding.WriteString("CERTIFICATE", Leaf.Der) + "\n" + PemEncoding.WriteString("CERTIFICATE", Ca.Der) + "\n");
            (int exit, string output, string error) = TlsOpenSslCliTests.Run("openssl",
                "crl2pkcs7 -nocrl -certfile chain.pem -outform DER -out chain.p7c", directory);
            Assert.True(exit == 0, output + error);
            var (count, list) = Read(File.ReadAllBytes(Path.Combine(directory, "chain.p7c")));
            Assert.Equal(2, count);
            Assert.Equal([Leaf.Der, Ca.Der], list);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
