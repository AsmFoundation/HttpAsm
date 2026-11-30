using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// Encrypted Client Hello (RFC 9849) written apart from the library, for the tests of 4f5: the
/// ECHConfig and ECHConfigList encodings, the HPKE info string, EncodedClientHelloInner's
/// encoding (with "ech_outer_extensions" compression and the recommended padding) and its
/// decoding back into ClientHelloInner (with every rule 5.1 sets), ClientHelloOuterAAD, and the
/// acceptance confirmations of 7.2 and 7.2.1. HPKE is <see cref="HpkeReference"/>'s, so nothing
/// here leans on the library's own ECH or HPKE.
/// </summary>
internal static class EchReference
{
    /// <summary>The ECHConfig version (and extension type) RFC 9849 defines.</summary>
    internal const ushort Version = 0xFE0D;

    /// <summary>The "ech_outer_extensions" extension type (5.1).</summary>
    internal const ushort OuterExtensions = 0xFD00;

    /// <summary>An ECHConfig's fields (4).</summary>
    /// <param name="ConfigId">config_id.</param>
    /// <param name="Kem">kem_id.</param>
    /// <param name="PublicKey">public_key.</param>
    /// <param name="Suites">cipher_suites: (kdf_id, aead_id) pairs.</param>
    /// <param name="MaximumNameLength">maximum_name_length.</param>
    /// <param name="PublicName">public_name.</param>
    /// <param name="Extensions">extensions: (type, data) pairs.</param>
    internal sealed record Config(byte ConfigId, ushort Kem, byte[] PublicKey, (ushort Kdf, ushort Aead)[] Suites,
        byte MaximumNameLength, string PublicName, (ushort Type, byte[] Data)[] Extensions);

    /// <summary>An ECHConfig's octets (4): version 0xfe0d, the length, ECHConfigContents.</summary>
    /// <param name="c">The fields.</param>
    /// <returns>The octets.</returns>
    internal static byte[] Encode(Config c)
    {
        byte[] name = System.Text.Encoding.ASCII.GetBytes(c.PublicName);
        byte[] contents =
        [
            c.ConfigId, .. TlsTestClient.U16(c.Kem), .. TlsTestClient.V16(c.PublicKey),
            .. TlsTestClient.V16([.. c.Suites.SelectMany(s => (byte[])[.. TlsTestClient.U16(s.Kdf), .. TlsTestClient.U16(s.Aead)])]),
            c.MaximumNameLength, (byte)name.Length, .. name,
            .. TlsTestClient.V16([.. c.Extensions.SelectMany(e => (byte[])[.. TlsTestClient.U16(e.Type), .. TlsTestClient.V16(e.Data)])]),
        ];
        return [.. TlsTestClient.U16(Version), .. TlsTestClient.V16(contents)];
    }

    /// <summary>An ECHConfigList of configs' octets: their total length, then each.</summary>
    /// <param name="configs">The ECHConfigs' octets.</param>
    /// <returns>The list.</returns>
    internal static byte[] List(params byte[][] configs) => TlsTestClient.V16([.. configs.SelectMany(c => c)]);

    /// <summary>
    /// Version 0xfe0d ECHConfigs whose ECHConfigContents do not read (4), framed whole (their
    /// length the contents'), each breaking one rule in the order a reader meets them: contents
    /// shorter than config_id, kem_id and the key's length; a key of no octets (public_key<1..>)
    /// or past the contents; cipher_suites' length missing, of no octets (<4..>), not whole pairs
    /// of pairs, or past the contents; public_name's length missing, of no octets (<1..255>) or
    /// past the contents; extensions' length missing or not exactly the contents' rest; an
    /// extension whose header, or whose data, runs past the block. Each is a config no client can
    /// read - not one it may skip as unusable (another version, an unknown KEM): a list holding
    /// one before any config it could use does not read, and a server given one as a key's config
    /// refuses it.
    /// </summary>
    /// <returns>(what breaks, the ECHConfig: version, length, contents).</returns>
    internal static IReadOnlyList<(string What, byte[] Config)> Malformed()
    {
        byte[] head = [1, 0x00, 0x20];                                  // config_id 1, DHKEM(X25519)
        byte[] key = [0x00, 0x20, .. Enumerable.Repeat((byte)9, 32)];   // (a reader never looks into it)
        byte[] suites = [0x00, 0x04, 0x00, 0x01, 0x00, 0x01];           // HKDF-SHA256, AES-128-GCM
        byte[] name = [0x00, 0x01, (byte)'a'];                          // maximum_name_length 0, "a"
        static byte[] Framed(params byte[][] parts) => [.. TlsTestClient.U16(Version), .. TlsTestClient.V16([.. parts.SelectMany(p => p)])];
        return
        [
            ("contents of 4 octets", Framed([1, 0x00, 0x20, 0x00])),
            ("a key of no octets", Framed(head, [0x00, 0x00], suites, name, [0x00, 0x00])),
            ("a key past the contents", Framed(head, [0x00, 0x21], key[2..])),
            ("no cipher_suites length", Framed(head, key, [0x00])),
            ("cipher_suites of no octets", Framed(head, key, [0x00, 0x00], name, [0x00, 0x00])),
            ("cipher_suites of 6 octets", Framed(head, key, [0x00, 0x06, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01], name, [0x00, 0x00])),
            ("cipher_suites past the contents", Framed(head, key, [0x00, 0x08, 0x00, 0x01, 0x00, 0x01])),
            ("no public_name length", Framed(head, key, suites, [0x00])),
            ("a public_name of no octets", Framed(head, key, suites, [0x00, 0x00], [0x00, 0x00])),
            ("a public_name past the contents", Framed(head, key, suites, [0x00, 0x0E, .. "public"u8])),
            ("no extensions length", Framed(head, key, suites, name, [0x00])),
            ("extensions' length not the rest", Framed(head, key, suites, name, [0x00, 0x01])),
            ("an extension's header past the block", Framed(head, key, suites, name, [0x00, 0x02, 0x0A, 0x0A])),
            ("an extension's data past the block", Framed(head, key, suites, name, [0x00, 0x04, 0x0A, 0x0A, 0x00, 0x01])),
        ];
    }

    /// <summary>
    /// An ECHConfig's fields read back (4): what the library's maker wrote, or a server's retry
    /// configs. Version 0xfe0d alone, and its contents exactly: every field within them, nothing
    /// after the extensions, cipher_suites a whole number of pairs. A reader for the tests'
    /// checks, stricter than a client must be (a client skips a config of another version).
    /// </summary>
    /// <param name="octets">The ECHConfig, its version first.</param>
    /// <returns>Its fields.</returns>
    /// <exception cref="InvalidDataException">Another version, a length that is not the octets',
    /// or contents that do not read exactly.</exception>
    internal static Config ReadConfig(byte[] octets)
    {
        try
        {
            if (((octets[0] << 8) | octets[1]) != Version)
            {
                throw new InvalidDataException("an ECHConfig of another version");
            }

            if (4 + ((octets[2] << 8) | octets[3]) != octets.Length)
            {
                throw new InvalidDataException("the ECHConfig's length is not its octets'");
            }

            int at = 4;
            byte id = octets[at];
            ushort kem = (ushort)((octets[at + 1] << 8) | octets[at + 2]);
            int keyLength = (octets[at + 3] << 8) | octets[at + 4];
            byte[] key = octets[(at + 5)..(at + 5 + keyLength)];
            at += 5 + keyLength;
            int suiteOctets = (octets[at] << 8) | octets[at + 1];
            if (suiteOctets == 0 || suiteOctets % 4 != 0)
            {
                throw new InvalidDataException("cipher_suites is not a list of pairs");
            }

            var suites = new (ushort Kdf, ushort Aead)[suiteOctets / 4];
            for (int i = 0; i < suites.Length; i++)
            {
                int s = at + 2 + (4 * i);
                suites[i] = ((ushort)((octets[s] << 8) | octets[s + 1]), (ushort)((octets[s + 2] << 8) | octets[s + 3]));
            }

            at += 2 + suiteOctets;
            byte maximum = octets[at];
            int nameLength = octets[at + 1];
            string name = System.Text.Encoding.ASCII.GetString(octets, at + 2, nameLength);
            at += 2 + nameLength;
            int end = at + 2 + ((octets[at] << 8) | octets[at + 1]);
            at += 2;
            if (end != octets.Length)
            {
                throw new InvalidDataException("the extensions are not the contents' rest");
            }

            var extensions = new List<(ushort Type, byte[] Data)>();
            while (at < end)
            {
                int length = (octets[at + 2] << 8) | octets[at + 3];
                extensions.Add(((ushort)((octets[at] << 8) | octets[at + 1]), octets[(at + 4)..(at + 4 + length)]));
                at += 4 + length;
            }

            if (at != end)
            {
                throw new InvalidDataException("an extension past the block");
            }

            return new Config(id, kem, key, suites, maximum, name, [.. extensions]);
        }
        catch (Exception e) when (e is IndexOutOfRangeException or ArgumentOutOfRangeException or ArgumentException)
        {
            // a field past the octets: the array reads above throw before anything is trusted
            throw new InvalidDataException("an ECHConfig cut short", e);
        }
    }

    /// <summary>An ECHConfigList's ECHConfigs, each whole (its version and length first), in
    /// order; versions are not looked into (a client skips those it lacks).</summary>
    /// <param name="list">The list: its uint16 length, then the configs.</param>
    /// <returns>Each ECHConfig's octets.</returns>
    /// <exception cref="InvalidDataException">The length is not the rest's, or a config runs past
    /// the list.</exception>
    internal static List<byte[]> ReadList(byte[] list)
    {
        if (list.Length < 2 || ((list[0] << 8) | list[1]) != list.Length - 2)
        {
            throw new InvalidDataException("the list's length is not its octets'");
        }

        var configs = new List<byte[]>();
        int at = 2;
        while (at < list.Length)
        {
            if (at + 4 > list.Length || at + 4 + ((list[at + 2] << 8) | list[at + 3]) > list.Length)
            {
                throw new InvalidDataException("an ECHConfig past the list");
            }

            int end = at + 4 + ((list[at + 2] << 8) | list[at + 3]);
            configs.Add(list[at..end]);
            at = end;
        }

        return configs;
    }

    /// <summary>The HPKE info of a configuration (6.1): "tls ech" || 0 || ECHConfig.</summary>
    /// <param name="config">The ECHConfig's octets.</param>
    /// <returns>The info.</returns>
    internal static byte[] Info(byte[] config) => [.. "tls ech"u8, 0, .. config];

    /// <summary>A ClientHello body's parts (RFC 8446 4.1.2), its extensions in order.</summary>
    /// <param name="LegacyVersion">legacy_version.</param>
    /// <param name="Random">random.</param>
    /// <param name="SessionId">legacy_session_id.</param>
    /// <param name="Suites">cipher_suites' octets.</param>
    /// <param name="Compression">legacy_compression_methods' octets.</param>
    /// <param name="Extensions">extensions: (type, data).</param>
    internal sealed record Hello(ushort LegacyVersion, byte[] Random, byte[] SessionId, byte[] Suites, byte[] Compression,
        List<(ushort Type, byte[] Data)> Extensions);

    /// <summary>Reads a ClientHello body (no handshake header).</summary>
    /// <param name="body">The body.</param>
    /// <param name="end">Where the body ends within the octets (its own reading: what follows is
    /// padding, for EncodedClientHelloInner).</param>
    /// <returns>Its parts.</returns>
    /// <exception cref="InvalidDataException">A body that does not read.</exception>
    internal static Hello ReadHello(byte[] body, out int end)
    {
        try
        {
            int at = 0;
            ushort version = (ushort)((body[0] << 8) | body[1]);
            byte[] random = body[2..34];
            at = 34;
            byte[] session = body[(at + 1)..(at + 1 + body[at])];
            at += 1 + body[at];
            int suites = (body[at] << 8) | body[at + 1];
            byte[] suiteOctets = body[(at + 2)..(at + 2 + suites)];
            at += 2 + suites;
            byte[] compression = body[(at + 1)..(at + 1 + body[at])];
            at += 1 + body[at];
            int total = (body[at] << 8) | body[at + 1];
            at += 2;
            int stop = at + total;
            var extensions = new List<(ushort, byte[])>();
            while (at < stop)
            {
                ushort type = (ushort)((body[at] << 8) | body[at + 1]);
                int n = (body[at + 2] << 8) | body[at + 3];
                extensions.Add((type, body[(at + 4)..(at + 4 + n)]));
                at += 4 + n;
            }

            if (at != stop)
            {
                throw new InvalidDataException("the extensions overrun their block");
            }

            end = stop;
            return new Hello(version, random, session, suiteOctets, compression, extensions);
        }
        catch (IndexOutOfRangeException)
        {
            throw new InvalidDataException("a ClientHello cut short");
        }
        catch (ArgumentOutOfRangeException)
        {
            throw new InvalidDataException("a ClientHello cut short");
        }
    }

    /// <summary>A ClientHello body's octets.</summary>
    /// <param name="h">The parts.</param>
    /// <returns>The body (no handshake header).</returns>
    internal static byte[] WriteHello(Hello h) =>
    [
        .. TlsTestClient.U16(h.LegacyVersion), .. h.Random, (byte)h.SessionId.Length, .. h.SessionId,
        .. TlsTestClient.V16(h.Suites), (byte)h.Compression.Length, .. h.Compression,
        .. TlsTestClient.V16([.. h.Extensions.SelectMany(e => (byte[])[.. TlsTestClient.U16(e.Type), .. TlsTestClient.V16(e.Data)])]),
    ];

    /// <summary>
    /// EncodedClientHelloInner (5.1): ClientHelloInner with its legacy_session_id emptied, the
    /// extensions named in <paramref name="compress"/> (consecutive in the inner hello, in its
    /// order) replaced by one "ech_outer_extensions" at their place, then the recommended padding
    /// (6.1.3): the server name's (max(0, M - D), or M + 9 without one) and up to a multiple of 32.
    /// </summary>
    /// <param name="inner">ClientHelloInner's parts.</param>
    /// <param name="compress">The extension types to reference from the outer hello (empty: none).</param>
    /// <param name="maximumNameLength">The configuration's maximum_name_length.</param>
    /// <returns>The encoded inner hello.</returns>
    /// <exception cref="ArgumentException">The compressed extensions are not consecutive.</exception>
    internal static byte[] EncodeInner(Hello inner, IReadOnlyList<ushort> compress, int maximumNameLength)
    {
        var extensions = new List<(ushort, byte[])>();
        int first = compress.Count == 0 ? -1 : inner.Extensions.FindIndex(e => e.Type == compress[0]);
        for (int i = 0; i < inner.Extensions.Count; i++)
        {
            if (i == first)
            {
                for (int k = 0; k < compress.Count; k++)
                {
                    if (inner.Extensions[i + k].Type != compress[k])
                    {
                        throw new ArgumentException("the compressed extensions are not consecutive", nameof(compress));
                    }
                }

                extensions.Add((OuterExtensions, [(byte)(2 * compress.Count), .. compress.SelectMany(TlsTestClient.U16)]));
                i += compress.Count - 1;
                continue;
            }

            extensions.Add(inner.Extensions[i]);
        }

        byte[] body = WriteHello(inner with { SessionId = [], Extensions = extensions });
        int nameLength = inner.Extensions.FirstOrDefault(e => e.Type == 0).Data is byte[] sni ? sni.Length - 5 : -1;
        int padding = nameLength >= 0 ? Math.Max(0, maximumNameLength - nameLength) : maximumNameLength + 9;
        int length = body.Length + padding;
        padding += 31 - ((length - 1) % 32);
        return [.. body, .. new byte[padding]];
    }

    /// <summary>
    /// ClientHelloInner from EncodedClientHelloInner and the outer hello (5.1): the padding all
    /// zeros, legacy_session_id the outer's, "ech_outer_extensions" replaced by the outer's
    /// extensions it names. Null for anything 5.1 makes the server refuse (illegal_parameter): a
    /// non-zero padding octet, a referenced extension missing from the outer hello, one named
    /// twice, encrypted_client_hello named, the outer's order not kept; or a body that does not
    /// read.
    /// </summary>
    /// <param name="encoded">EncodedClientHelloInner.</param>
    /// <param name="outer">ClientHelloOuter's parts.</param>
    /// <returns>ClientHelloInner's parts, or null.</returns>
    internal static Hello? DecodeInner(byte[] encoded, Hello outer)
    {
        Hello inner;
        int end;
        try
        {
            inner = ReadHello(encoded, out end);
        }
        catch (InvalidDataException)
        {
            return null;
        }

        if (encoded.AsSpan(end).ContainsAnyExcept((byte)0) || inner.SessionId.Length != 0)
        {
            return null;
        }

        var extensions = new List<(ushort, byte[])>();
        int cursor = 0;                                         // the outer's next extension
        foreach ((ushort type, byte[] data) in inner.Extensions)
        {
            if (type != OuterExtensions)
            {
                extensions.Add((type, data));
                continue;
            }

            if (data.Length < 3 || data[0] != data.Length - 1 || data[0] % 2 != 0)
            {
                return null;
            }

            var seen = new HashSet<ushort>();
            for (int i = 1; i < data.Length; i += 2)
            {
                ushort wanted = (ushort)((data[i] << 8) | data[i + 1]);
                if (wanted == Version || !seen.Add(wanted))
                {
                    return null;
                }

                while (cursor < outer.Extensions.Count && outer.Extensions[cursor].Type != wanted)
                {
                    cursor++;
                }

                if (cursor == outer.Extensions.Count)
                {
                    return null;                                // missing, or out of the outer's order
                }

                extensions.Add(outer.Extensions[cursor]);
                cursor++;
            }
        }

        return inner with { SessionId = outer.SessionId, Extensions = extensions };
    }

    /// <summary>Where an extension's data begins in a hello's body as <see cref="WriteHello"/>
    /// writes it: past the fixed fields, the extensions before it and its own type and length.</summary>
    /// <param name="h">The hello's parts.</param>
    /// <param name="index">The extension's place among them.</param>
    /// <returns>The offset.</returns>
    internal static int DataOffset(Hello h, int index) =>
        2 + 32 + 1 + h.SessionId.Length + 2 + h.Suites.Length + 1 + h.Compression.Length + 2
        + h.Extensions.Take(index).Sum(e => 4 + e.Data.Length) + 4;

    /// <summary>ClientHelloOuterAAD (5.2): the outer hello's body with the ECH payload's octets
    /// zeroed.</summary>
    /// <param name="outerBody">ClientHelloOuter's body.</param>
    /// <param name="payloadAt">The payload's offset within it.</param>
    /// <param name="payloadLength">Its octets.</param>
    /// <returns>The AAD.</returns>
    internal static byte[] Aad(byte[] outerBody, int payloadAt, int payloadLength)
    {
        byte[] aad = [.. outerBody];
        aad.AsSpan(payloadAt, payloadLength).Clear();
        return aad;
    }

    /// <summary>The outer "encrypted_client_hello" extension's data (5): type outer (0), the cipher
    /// suite, config_id, enc, payload.</summary>
    /// <param name="kdf">kdf_id.</param>
    /// <param name="aead">aead_id.</param>
    /// <param name="configId">config_id.</param>
    /// <param name="enc">enc.</param>
    /// <param name="payload">payload.</param>
    /// <returns>The data.</returns>
    internal static byte[] Outer(ushort kdf, ushort aead, byte configId, byte[] enc, byte[] payload) =>
        [0, .. TlsTestClient.U16(kdf), .. TlsTestClient.U16(aead), configId, .. TlsTestClient.V16(enc), .. TlsTestClient.V16(payload)];

    /// <summary>
    /// The acceptance confirmation (7.2, 7.2.1): HKDF-Expand-Label(HKDF-Extract(0, the inner
    /// random), "ech accept confirmation" or "hrr ech accept confirmation", the transcript hash,
    /// 8) under the handshake's hash.
    /// </summary>
    /// <param name="hash">The suite's hash.</param>
    /// <param name="innerRandom">ClientHelloInner's random (the first inner's, after a retry).</param>
    /// <param name="transcriptHash">The transcript hash through the message with its confirmation
    /// zeroed.</param>
    /// <param name="hrr">The HelloRetryRequest's label.</param>
    /// <returns>The 8 octets.</returns>
    internal static byte[] Confirmation(HashAlgorithmName hash, byte[] innerRandom, byte[] transcriptHash, bool hrr)
    {
        int length = HpkeReference.Nh(hash);
        byte[] prk = HKDF.Extract(hash, innerRandom, new byte[length]);
        byte[] label = [.. "tls13 "u8, .. (hrr ? "hrr ech accept confirmation"u8 : "ech accept confirmation"u8)];
        byte[] info = [0, 8, (byte)label.Length, .. label, (byte)transcriptHash.Length, .. transcriptHash];
        return HKDF.Expand(hash, prk, 8, info);
    }
}
