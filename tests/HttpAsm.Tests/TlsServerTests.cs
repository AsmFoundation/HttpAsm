using System.Numerics;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// TLS 1.3's server (tls/server.asm, tls/engine.asm, tls/kex.asm, tls/sign.asm, tls/config.asm)
/// through the C ABI: RFC 8448's server flights reproduced octet for octet from the traces'
/// ClientHellos with the traces' randomness replayed (the server random and ephemeral key are in
/// the traces; the RSA-PSS salt is recovered from the trace's CertificateVerify with the trace's
/// RSA key), then the client's flight, application data and close_notify taken.
/// </summary>
public sealed unsafe class TlsServerTests
{
    /// <summary>
    /// The .NET copies of httpasm_tls13_server_config, httpasm_tls13_event,
    /// httpasm_tls13_connection, httpasm_tls13_client_config, 4e's ticket keys, ticket state and
    /// replay filter header, 4f's client options, 4f3's delegation and 4f5's ECH key and config
    /// parameters have the library's sizes - 552 (4g's compression fields, 6f's validation fields, 7a's
    /// revocation, 7c's stapling and 7d3's search fields included), 32, 3,992 (M3 step 9's TLS 1.2 fields too, M4 step 3's QUIC span pointer), 552 (8b and 8c's CT fields too), 112, 192, 64, 80, 96, 32 and 80 octets - under struct ids
    /// 31 to 39, 42 and 43 (40 and
    /// 41 are HpkeTests'), the registry's last: id 44 answers 0. A copy of the wrong size would make
    /// the library write past the tests' memory (the connection's zeroing runs to the size it
    /// knows; a store callback writes a whole state), so this is checked before anything else.
    /// </summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(552, sizeof(TlsServerConfig));                        // (8b, 8c: the CT fields, 24 compressed lengths)
        Assert.Equal(32, sizeof(TlsEvent));
        Assert.Equal(3992, sizeof(TlsConnection));                       // (M3 step 9: TLS 1.2's server random, a server's ECDHE private parts; M4 step 3: the QUIC span's place)
        Assert.Equal(552, sizeof(TlsClientConfig));
        Assert.Equal(112, sizeof(TicketKeys));
        Assert.Equal(192, sizeof(TicketState));
        Assert.Equal(64, sizeof(Replay));
        Assert.Equal(80, sizeof(TlsClientOptions));
        Assert.Equal((uint)sizeof(TlsServerConfig), Native.StructSize(31));
        Assert.Equal((uint)sizeof(TlsEvent), Native.StructSize(32));
        Assert.Equal((uint)sizeof(TlsConnection), Native.StructSize(33));
        Assert.Equal((uint)sizeof(TlsClientConfig), Native.StructSize(34));
        Assert.Equal((uint)sizeof(TicketKeys), Native.StructSize(35));
        Assert.Equal((uint)sizeof(TicketState), Native.StructSize(36));
        Assert.Equal((uint)sizeof(Replay), Native.StructSize(37));
        Assert.Equal((uint)sizeof(TlsClientOptions), Native.StructSize(38));
        Assert.Equal(96, sizeof(TlsDelegation));
        Assert.Equal((uint)sizeof(TlsDelegation), Native.StructSize(39));
        Assert.Equal(32, sizeof(TlsEchKey));
        Assert.Equal((uint)sizeof(TlsEchKey), Native.StructSize(42));
        Assert.Equal(80, sizeof(TlsEchConfigParams));
        Assert.Equal((uint)sizeof(TlsEchConfigParams), Native.StructSize(43));
        // (40, 41: HpkeTests'; 44, 45: Sha1Tests' and HmacSha1Tests', M3 step 2; 99, 100: UpstreamTests'; 101-103:
        // ProxyTests' - phase G's, renumbered at its merge into M5's branch, 2026-12-12; the table's end: H1RequestTests')
    }

    /// <summary>One section of RFC 8448 as a server sees it.</summary>
    /// <param name="Section">The section.</param>
    private sealed record Trace(int Section)
    {
        /// <summary>The section's steps.</summary>
        private IReadOnlyList<Rfc8448.Step> Steps { get; } = Rfc8448.Steps.Where(s => s.Section == Section).ToList();

        /// <summary>A field of the nth step of a party and action that has it.</summary>
        /// <param name="who">"client" or "server".</param>
        /// <param name="action">The step's action.</param>
        /// <param name="field">The field's label.</param>
        /// <param name="nth">Which of those steps (0: the first).</param>
        /// <returns>Its octets.</returns>
        public byte[] Field(string who, string action, string field, int nth = 0) =>
            Steps.Where(s => s.Who == who && s.Action == action && s.Fields.ContainsKey(field)).ElementAt(nth).Fields[field];

        /// <summary>The steps of a party and action, in order.</summary>
        /// <param name="who">"client" or "server".</param>
        /// <param name="action">The step's action.</param>
        /// <returns>The steps.</returns>
        public IEnumerable<Rfc8448.Step> All(string who, string action) => Steps.Where(s => s.Who == who && s.Action == action);

        /// <summary>The leaf certificate of the server's Certificate message.</summary>
        public byte[] Certificate
        {
            get
            {
                byte[] message = Field("server", "construct a Certificate handshake message", "Certificate");
                int length = (message[8] << 16) | (message[9] << 8) | message[10];     // the first cert_data
                return message[11..(11 + length)];
            }
        }

        /// <summary>The server's CertificateVerify signature.</summary>
        public byte[] Signature
        {
            get
            {
                byte[] message = Field("server", "construct a CertificateVerify handshake message", "CertificateVerify");
                return message[8..];
            }
        }
    }

    /// <summary>
    /// The salt of an RSASSA-PSS signature (RFC 8017 9.1.2's steps run backwards): EM = s^e mod n,
    /// DB = maskedDB xor MGF1(H), the salt the end of DB past its 0x01. What lets a test replay
    /// the randomness a trace's signer drew.
    /// </summary>
    /// <param name="signature">The signature.</param>
    /// <param name="keyDer">The signer's RSAPrivateKey (its n and e are used).</param>
    /// <param name="hashLength">The hash's octets (SHA-256's 32: MGF1 over SHA-256).</param>
    /// <returns>The salt.</returns>
    private static byte[] PssSalt(byte[] signature, byte[] keyDer, int hashLength)
    {
        using var rsa = RSA.Create();
        rsa.ImportRSAPrivateKey(keyDer, out _);
        RSAParameters p = rsa.ExportParameters(false);
        var n = new BigInteger(p.Modulus, isUnsigned: true, isBigEndian: true);
        var e = new BigInteger(p.Exponent, isUnsigned: true, isBigEndian: true);
        int emBits = (int)n.GetBitLength() - 1;
        int emLength = (emBits + 7) / 8;
        byte[] m = BigInteger.ModPow(new BigInteger(signature, true, true), e, n).ToByteArray(true, true);
        byte[] em = [.. new byte[emLength - m.Length], .. m];
        Assert.Equal(0xBC, em[^1]);
        byte[] h = em[(emLength - hashLength - 1)..(emLength - 1)];
        byte[] db = em[..(emLength - hashLength - 1)];
        var mask = new List<byte>();
        for (uint counter = 0; mask.Count < db.Length; counter++)
        {
            mask.AddRange(SHA256.HashData([.. h, (byte)(counter >> 24), (byte)(counter >> 16), (byte)(counter >> 8), (byte)counter]));
        }

        for (int i = 0; i < db.Length; i++)
        {
            db[i] ^= mask[i];
        }

        db[0] &= (byte)(0xFF >> (8 * emLength - emBits));
        int one = Array.IndexOf(db, (byte)1);
        Assert.True(one >= 0 && db[..one].All(b => b == 0), "DB: PS then 0x01");
        return db[(one + 1)..];
    }

    /// <summary>AES-128-GCM's opening of a TLS 1.3 record under a key and IV at a sequence number:
    /// the inner plaintext (content and its type), for checking a record the engine sealed under
    /// a trace's keys.</summary>
    /// <param name="record">The record.</param>
    /// <param name="key">The write key.</param>
    /// <param name="iv">The write IV.</param>
    /// <param name="sequence">The record's sequence number.</param>
    /// <returns>TLSInnerPlaintext.</returns>
    internal static byte[] OpenGcm(byte[] record, byte[] key, byte[] iv, ulong sequence)
    {
        byte[] nonce = (byte[])iv.Clone();
        for (int i = 0; i < 8; i++)
        {
            nonce[nonce.Length - 1 - i] ^= (byte)(sequence >> (8 * i));
        }

        int length = (record[3] << 8) | record[4];
        Assert.Equal(record.Length, 5 + length);
        byte[] plain = new byte[length - 16];
        using var gcm = new AesGcm(key, 16);
        gcm.Decrypt(nonce, record.AsSpan(5, length - 16), record.AsSpan(5 + length - 16, 16), plain, record.AsSpan(0, 5));
        return plain;
    }

    /// <summary>AES-128-GCM's sealing of a TLS 1.3 record (RFC 9846 5.2): what a test plays the
    /// client with when no trace has the record its transcript needs (its own Finished over a
    /// transcript the trace never saw).</summary>
    /// <param name="inner">TLSInnerPlaintext: the content, then its type (no padding).</param>
    /// <param name="key">The write key.</param>
    /// <param name="iv">The write IV.</param>
    /// <param name="sequence">The record's sequence number.</param>
    /// <returns>The record: application_data, 0x0303, its length, the ciphertext and its tag.</returns>
    internal static byte[] SealGcm(byte[] inner, byte[] key, byte[] iv, ulong sequence)
    {
        byte[] nonce = (byte[])iv.Clone();
        for (int i = 0; i < 8; i++)
        {
            nonce[nonce.Length - 1 - i] ^= (byte)(sequence >> (8 * i));
        }

        int length = inner.Length + 16;
        byte[] record = new byte[5 + length];
        record[0] = 23;
        record[1] = 3;
        record[2] = 3;
        record[3] = (byte)(length >> 8);
        record[4] = (byte)length;
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(nonce, inner, record.AsSpan(5, inner.Length), record.AsSpan(5 + inner.Length, 16), record.AsSpan(0, 5));
        return record;
    }

    /// <summary>HKDF-Expand-Label over SHA-256 (RFC 9846 7.1), by .NET's HKDF and this test's own
    /// HkdfLabel: the derivation a test checks the engine's keys with where a trace's transcript
    /// is not the engine's, independent of the library's schedule.</summary>
    /// <param name="secret">The secret (32 octets).</param>
    /// <param name="label">The label without "tls13 ".</param>
    /// <param name="context">The context (a transcript hash, or empty).</param>
    /// <param name="length">The octets wanted.</param>
    /// <returns>The expansion.</returns>
    internal static byte[] ExpandLabel(byte[] secret, string label, byte[] context, int length)
    {
        byte[] full = System.Text.Encoding.ASCII.GetBytes("tls13 " + label);
        byte[] info = [(byte)(length >> 8), (byte)length, (byte)full.Length, .. full, (byte)context.Length, .. context];
        return HKDF.Expand(HashAlgorithmName.SHA256, secret, length, info);
    }

    /// <summary>A ServerHello-shaped record (a HelloRetryRequest's, RFC 9846 4.1.3) with one
    /// extension taken out and its three lengths - the record's, the message's and the extension
    /// block's - made to match: the trace's retry as a server that sends no cookie sends it.</summary>
    /// <param name="record">The record: a header, then one ServerHello message.</param>
    /// <param name="type">The extension to take out (it must be there, once).</param>
    /// <returns>The record without it.</returns>
    private static byte[] WithoutExtension(byte[] record, ushort type)
    {
        int at = 5 + 4 + 2 + 32;                                // header, message header, version, random
        at += 1 + record[at];                                   // legacy_session_id_echo
        at += 2 + 1;                                            // cipher_suite, legacy_compression_method
        int block = at;
        int end = at + 2 + ((record[at] << 8) | record[at + 1]);
        Assert.Equal(record.Length, end);                       // the extensions end the record
        var kept = new List<byte>();
        int found = 0;
        for (at += 2; at < end;)
        {
            int length = (record[at + 2] << 8) | record[at + 3];
            if (((record[at] << 8) | record[at + 1]) == type)
            {
                found++;
            }
            else
            {
                kept.AddRange(record.AsSpan(at, 4 + length).ToArray());
            }

            at += 4 + length;
        }

        Assert.Equal(1, found);
        byte[] result = [.. record[..block], (byte)(kept.Count >> 8), (byte)kept.Count, .. kept];
        int message = result.Length - 5 - 4;
        result[3] = (byte)((message + 4) >> 8);
        result[4] = (byte)(message + 4);
        result[6] = (byte)(message >> 16);
        result[7] = (byte)(message >> 8);
        result[8] = (byte)message;
        return result;
    }

    /// <summary>
    /// The key log (M2 step 4f, RFC 9850) against RFC 8448 section 3: the server replaying the
    /// trace with a key log installed logs, in the order it makes them, CLIENT_HANDSHAKE_TRAFFIC_
    /// SECRET, SERVER_HANDSHAKE_TRAFFIC_SECRET, CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0
    /// and EXPORTER_SECRET, each the trace's own derivation ("expanded" of its derive secret step)
    /// and each with the trace's ClientHello random (no ECH: 9850 2.1, the hello's own); the
    /// handshake's octets are the trace's still (the log changes nothing it sends).
    /// </summary>
    [Fact]
    [Requirement("RFC9850-2.1-1#2")]
    public unsafe void LogsRfc8448sSecrets()
    {
        Platform.RequireLinuxX64();
        var trace = new Trace(3);
        byte[] serverHello = trace.Field("server", "send handshake record", "complete record", 0);
        byte[] flight = trace.Field("server", "send handshake record", "complete record", 1);
        byte[] salt = PssSalt(trace.Signature, Rfc8448.ServerRsaKey, 32);
        var script = new RandomScript { Fallback = false }.Then(serverHello[11..43], trace.Field("server", "create an ephemeral x25519 key pair", "private key"), salt);
        ushort[] groups = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
        using var book = new KeyLogBook();
        using var server = new TlsServerHarness(Rfc8448.ServerRsaKey, [trace.Certificate], script, groups, configure: c => book.Install(c));
        byte[] clientHello = trace.Field("client", "send handshake record", "complete record", 0);
        Assert.Equal(clientHello.Length, server.Receive(clientHello).Answer);
        Assert.Equal(Convert.ToHexString([.. serverHello, .. flight]), Convert.ToHexString(server.TakeOutput()));
        Assert.Equal(TlsEngine.EventConnected, server.Receive(trace.Field("client", "send handshake record", "complete record", 1)).Event.Kind);
        (string Label, string Derived)[] expected =
        [
            ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "c hs traffic"), ("SERVER_HANDSHAKE_TRAFFIC_SECRET", "s hs traffic"),
            ("CLIENT_TRAFFIC_SECRET_0", "c ap traffic"), ("SERVER_TRAFFIC_SECRET_0", "s ap traffic"), ("EXPORTER_SECRET", "exp master"),
        ];
        Assert.Equal(expected.Select(e => e.Label).ToArray(), book.Lines.Select(l => l.Label).ToArray());
        byte[] random = clientHello[11..43];
        for (int i = 0; i < expected.Length; i++)
        {
            Assert.Equal(random, book.Lines[i].Random);
            Assert.Equal(trace.Field("server", $"derive secret \"tls13 {expected[i].Derived}\"", "expanded"), book.Lines[i].Secret);
        }
    }

    /// <summary>
    /// RFC 8448 section 3, the simple 1-RTT handshake, from the server's side: the trace's
    /// ClientHello taken with the trace's server random, ephemeral X25519 key and (recovered) PSS
    /// salt replayed, the server answers the trace's ServerHello record and its flight record
    /// (EncryptedExtensions with supported_groups, record_size_limit and server_name's
    /// acknowledgment; Certificate; CertificateVerify under rsa_pss_rsae_sha256; Finished) octet
    /// for octet; then takes the client's Finished (connected), its application data (the trace's
    /// 50 octets) and its close_notify (closed); and what it sends after, application data and
    /// its own close_notify, opens under the trace's server application key at sequences 0 and 1
    /// (the trace's server sent a NewSessionTicket first, 4e's).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.4.1-1", "RFC9846-4.5.2-1#1", "RFC9846-4.5.2-14", "RFC9846-4.2.3-4.12.1#2", "RFC9846-4.2.3-4.2.1#1",
        "RFC9846-4.5.3-15", "RFC9846-4-3#1", "RFC9846-4.2.3-4.4.1#2", "RFC9846-4.2.3-4.4.1#3", "RFC9846-4.2.3-4.10.1#1",
        "RFC9846-4.2.3-4.12.1#1", "RFC9846-4.3.1-5#3", "RFC9846-4.3.1-5#4", "RFC9846-4.3.7-7#3", "RFC9846-4.3.7-7#4",
        "RFC9846-4.5.1-2", "RFC9846-4.5.2-1#3", "RFC9846-5.1-3.2.1#4", "RFC9846-5.1-9#2", "RFC9846-9.2-4.1.1",
        "RFC9846-4.3.3-7.6.1#1", "RFC6066-1.1-p12")]
    public void ReproducesRfc8448sSimpleHandshake()
    {
        Platform.RequireLinuxX64();
        var trace = new Trace(3);
        byte[] serverHello = trace.Field("server", "send handshake record", "complete record", 0);
        byte[] flight = trace.Field("server", "send handshake record", "complete record", 1);
        byte[] random = serverHello[11..43];
        byte[] ephemeral = trace.Field("server", "create an ephemeral x25519 key pair", "private key");
        byte[] salt = PssSalt(trace.Signature, Rfc8448.ServerRsaKey, 32);
        var script = new RandomScript { Fallback = false }.Then(random, ephemeral, salt);
        ushort[] groups = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
        using var server = new TlsServerHarness(Rfc8448.ServerRsaKey, [trace.Certificate], script, groups);
        Assert.Equal(0, server.ConfigAnswer);

        // the ClientHello: the server's first flight, whole
        byte[] clientHello = trace.Field("client", "send handshake record", "complete record", 0);
        TlsServerHarness.Received r = server.Receive(clientHello);
        Assert.Equal(clientHello.Length, r.Answer);
        Assert.Equal(TlsEngine.EventNone, r.Event.Kind);
        Assert.Empty(script.Failures);
        Assert.Equal([32, 32, 32], script.Lengths);
        Assert.Equal(Convert.ToHexString([.. serverHello, .. flight]), Convert.ToHexString(server.TakeOutput()));
        Assert.Equal((1, 0x1301u, (uint)TlsEngine.X25519, 0x0804u), server.Negotiated());

        // the client's Finished
        byte[] finished = trace.Field("client", "send handshake record", "complete record", 1);
        r = server.Receive(finished);
        Assert.Equal(finished.Length, r.Answer);
        Assert.Equal(TlsEngine.EventConnected, r.Event.Kind);
        Assert.Equal((2, 0x1301u, (uint)TlsEngine.X25519, 0x0804u), server.Negotiated());
        Assert.Empty(server.TakeOutput());

        // the client's application data and close_notify
        byte[] data = trace.Field("client", "send application_data record", "complete record");
        r = server.Receive(data);
        Assert.Equal(TlsEngine.EventData, r.Event.Kind);
        Assert.Equal(trace.Field("client", "send application_data record", "payload"), r.Data);
        byte[] alert = trace.Field("client", "send alert record", "complete record");
        r = server.Receive(alert);
        Assert.Equal(alert.Length, r.Answer);
        Assert.Equal(TlsEngine.EventClosed, r.Event.Kind);

        // ours, under the trace's server application key: data at sequence 0, close_notify at 1
        byte[] key = trace.Field("server", "derive write traffic keys for application data", "key expanded");
        byte[] iv = trace.Field("server", "derive write traffic keys for application data", "iv expanded");
        byte[] payload = trace.Field("server", "send application_data record", "payload");
        Assert.Equal(payload.Length, server.Send(payload));
        byte[] sent = server.TakeOutput();
        Assert.Equal([.. payload, 23], OpenGcm(sent, key, iv, 0));
        Assert.Equal(0, server.Close());
        Assert.Equal(new byte[] { 1, 0, 21 }, OpenGcm(server.TakeOutput(), key, iv, 1));
        Assert.Equal(-1, server.Send(payload));                     // nothing after our close_notify
    }

    /// <summary>
    /// RFC 8448 section 7, middlebox compatibility mode (Appendix E.4): the client's 32-octet
    /// legacy_session_id is echoed in the ServerHello, the server's change_cipher_spec record
    /// follows it, then the flight, each octet for octet the trace's; the client's own
    /// change_cipher_spec before its Finished is dropped, its Finished connects, and its
    /// close_notify closes.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-E.4-3", "RFC9846-5-3#1")]
    public void ReproducesRfc8448sCompatibilityMode()
    {
        Platform.RequireLinuxX64();
        var trace = new Trace(7);
        byte[] serverHello = trace.Field("server", "send handshake record", "complete record", 0);
        byte[] ccs = trace.Field("server", "send change_cipher_spec record", "complete record");
        byte[] flight = trace.Field("server", "send handshake record", "complete record", 1);
        byte[] random = serverHello[11..43];
        byte[] ephemeral = trace.Field("server", "create an ephemeral x25519 key pair", "private key");
        byte[] salt = PssSalt(trace.Signature, Rfc8448.ServerRsaKey, 32);
        var script = new RandomScript { Fallback = false }.Then(random, ephemeral, salt);
        ushort[] groups = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
        using var server = new TlsServerHarness(Rfc8448.ServerRsaKey, [trace.Certificate], script, groups);
        Assert.Equal(0, server.ConfigAnswer);

        byte[] clientHello = trace.Field("client", "send handshake record", "complete record", 0);
        TlsServerHarness.Received r = server.Receive(clientHello);
        Assert.True(r.Answer == clientHello.Length, $"answer {r.Answer}, alert {r.Event.Alert}, failures {string.Join("; ", script.Failures)}");
        Assert.Equal(Convert.ToHexString([.. serverHello, .. ccs, .. flight]), Convert.ToHexString(server.TakeOutput()));

        byte[] clientCcs = trace.Field("client", "send change_cipher_spec record", "complete record");
        r = server.Receive(clientCcs);
        Assert.Equal(clientCcs.Length, r.Answer);
        Assert.Equal(TlsEngine.EventNone, r.Event.Kind);
        byte[] finished = trace.Field("client", "send handshake record", "complete record", 1);
        r = server.Receive(finished);
        Assert.Equal(TlsEngine.EventConnected, r.Event.Kind);
        r = server.Receive(trace.Field("client", "send alert record", "complete record"));
        Assert.Equal(TlsEngine.EventClosed, r.Event.Kind);
        Assert.Empty(server.TakeOutput());
    }

    /// <summary>
    /// RFC 8448 section 5, the HelloRetryRequest, from the server's side where it still holds (M2
    /// step 6b). The trace's server keeps no state across its retry - the retry carries a cookie
    /// of 114 octets (RFC 9846 4.2.2's MAY) - and ours keeps its state and sends none, so the
    /// trace's retry, and every secret hashed over it, differ from ours by the cookie alone. With
    /// the server's order ruling (HTTPASM_TLS_SERVER_GROUP_ORDER; P-256, P-384 and X25519, as the
    /// trace's EncryptedExtensions lists them) the trace's first ClientHello, its one share
    /// X25519's, gets our retry for P-256 - the trace's octet for octet with its cookie extension
    /// taken out, drawing nothing. The trace's second ClientHello (the cookie echoed: a server
    /// that sent none passes it over) gets the trace's ServerHello record octet for octet (the
    /// trace's server random and P-256 key replayed) and the flight in one record of the trace's
    /// length. That record opens under the server handshake key this test derives itself
    /// (.NET's HKDF) from the trace's handshake secret - which hashes no transcript, so it is the
    /// trace's - over our transcript (message_hash, our retry, the second hello, the
    /// ServerHello): the trace's EncryptedExtensions and Certificate octet for octet, a
    /// CertificateVerify under rsa_pss_rsae_sha256 that the trace's RSA key verifies over our
    /// transcript with the trace's salt, and our transcript's Finished. The trace's own client
    /// Finished, sealed under a client handshake key hashed over the cookie's retry, does not open
    /// (bad_record_mac); a Finished over ours connects, and application data and close_notify go
    /// both ways under the application keys of the trace's master secret (no transcript in it
    /// either) over our transcript.
    /// </summary>
    [Fact]
    public void ReproducesRfc8448sHelloRetryRequestWhereItHolds()
    {
        Platform.RequireLinuxX64();
        var trace = new Trace(5);
        byte[] hello1 = trace.Field("client", "send handshake record", "complete record", 0);
        byte[] retry = trace.Field("server", "send handshake record", "complete record", 0);
        byte[] hello2 = trace.Field("client", "send handshake record", "complete record", 1);
        byte[] serverHello = trace.Field("server", "send handshake record", "complete record", 1);
        byte[] flight = trace.Field("server", "send handshake record", "complete record", 2);
        byte[] salt = PssSalt(trace.Signature, Rfc8448.ServerRsaKey, 32);
        byte[] ephemeral = trace.Field("server", "create an ephemeral P-256 key pair", "private key");
        ushort[] groups = [TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.X25519];

        // the run to the server's flight, twice: once for the trace's client Finished, once for ours
        (TlsServerHarness Server, byte[] Retry, byte[] Flight) Start()
        {
            var script = new RandomScript { Fallback = false }.Then(serverHello[11..43], ephemeral, salt);
            var harness = new TlsServerHarness(Rfc8448.ServerRsaKey, [trace.Certificate], script, groups, flags: TlsEngine.ServerGroupOrder);
            Assert.Equal(0, harness.ConfigAnswer);

            // the first hello: our retry for P-256, the trace's but its cookie, nothing drawn
            TlsServerHarness.Received first = harness.Receive(hello1);
            Assert.Equal(hello1.Length, first.Answer);
            Assert.Equal(TlsEngine.EventNone, first.Event.Kind);
            Assert.Empty(script.Lengths);
            byte[] ours = harness.TakeOutput();
            Assert.Equal(Convert.ToHexString(WithoutExtension(retry, 44)), Convert.ToHexString(ours));
            // (a retry sent: under way, the suite, group and scheme chosen from the first hello)
            Assert.Equal((1, 0x1301u, (uint)TlsEngine.Secp256r1, 0x0804u), harness.Negotiated());

            // the second hello: the trace's ServerHello, then the flight in one record
            TlsServerHarness.Received second = harness.Receive(hello2);
            Assert.Equal(hello2.Length, second.Answer);
            Assert.Equal(TlsEngine.EventNone, second.Event.Kind);
            Assert.Empty(script.Failures);
            Assert.Equal([32, 32, 32], script.Lengths);
            byte[] output = harness.TakeOutput();
            Assert.Equal(Convert.ToHexString(serverHello), Convert.ToHexString(output[..serverHello.Length]));
            Assert.Equal(flight.Length, output.Length - serverHello.Length);
            Assert.Equal((1, 0x1301u, (uint)TlsEngine.Secp256r1, 0x0804u), harness.Negotiated());
            return (harness, ours, output[serverHello.Length..]);
        }

        (TlsServerHarness server, byte[] ourRetry, byte[] ourFlight) = Start();
        using (server)
        {
            // our transcript: message_hash (4.4.1), our retry, the second hello, the ServerHello
            var transcript = new List<byte>([0xFE, 0, 0, 32, .. SHA256.HashData(hello1.AsSpan(5))]);
            transcript.AddRange(ourRetry[5..]);
            transcript.AddRange(hello2[5..]);
            transcript.AddRange(serverHello[5..]);
            byte[] toServerHello = SHA256.HashData([.. transcript]);
            byte[] handshakeSecret = trace.Field("server", "extract secret \"handshake\"", "secret");
            byte[] serverSecret = ExpandLabel(handshakeSecret, "s hs traffic", toServerHello, 32);
            byte[] clientSecret = ExpandLabel(handshakeSecret, "c hs traffic", toServerHello, 32);
            // (the trace's, hashed over its cookie, is not ours: the difference is the retry's)
            Assert.NotEqual(trace.Field("server", "derive secret \"tls13 s hs traffic\"", "expanded"), serverSecret);

            // the flight: the trace's EncryptedExtensions and Certificate, our CertificateVerify
            // (the trace's salt) and Finished, in the handshake record's one inner plaintext
            byte[] inner = OpenGcm(ourFlight, ExpandLabel(serverSecret, "key", [], 16), ExpandLabel(serverSecret, "iv", [], 12), 0);
            Assert.Equal(22, inner[^1]);
            byte[] encryptedExtensions = trace.Field("server", "construct an EncryptedExtensions handshake message", "EncryptedExtensions");
            byte[] certificate = trace.Field("server", "construct a Certificate handshake message", "Certificate");
            byte[] traceVerify = trace.Field("server", "construct a CertificateVerify handshake message", "CertificateVerify");
            int at = encryptedExtensions.Length;
            Assert.Equal(Convert.ToHexString(encryptedExtensions), Convert.ToHexString(inner[..at]));
            Assert.Equal(Convert.ToHexString(certificate), Convert.ToHexString(inner[at..(at + certificate.Length)]));
            at += certificate.Length;
            transcript.AddRange(inner[..at]);
            byte[] verify = inner[at..(at + traceVerify.Length)];
            at += traceVerify.Length;
            Assert.Equal(traceVerify[..8], verify[..8]);           // 0f 00 00 84, 08 04, 00 80
            Assert.NotEqual(traceVerify, verify);
            byte[] signed = [.. Enumerable.Repeat((byte)0x20, 64), .. "TLS 1.3, server CertificateVerify"u8, 0, .. SHA256.HashData([.. transcript])];
            using (var rsa = RSA.Create())
            {
                rsa.ImportRSAPrivateKey(Rfc8448.ServerRsaKey, out _);
                Assert.True(rsa.VerifyData(signed, verify[8..], HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
            }

            Assert.Equal(salt, PssSalt(verify[8..], Rfc8448.ServerRsaKey, 32));
            transcript.AddRange(verify);
            byte[] serverFinished = [0x14, 0, 0, 32, .. HMACSHA256.HashData(ExpandLabel(serverSecret, "finished", [], 32), SHA256.HashData([.. transcript]))];
            Assert.Equal(Convert.ToHexString(serverFinished), Convert.ToHexString(inner[at..^1]));
            transcript.AddRange(serverFinished);
            byte[] toServerFinished = SHA256.HashData([.. transcript]);

            // a client Finished over our transcript, under the client handshake key: connected
            byte[] clientFinished = [0x14, 0, 0, 32, .. HMACSHA256.HashData(ExpandLabel(clientSecret, "finished", [], 32), toServerFinished)];
            TlsServerHarness.Received r = server.Receive(SealGcm([.. clientFinished, 22], ExpandLabel(clientSecret, "key", [], 16), ExpandLabel(clientSecret, "iv", [], 12), 0));
            Assert.Equal(TlsEngine.EventConnected, r.Event.Kind);
            Assert.Equal((2, 0x1301u, (uint)TlsEngine.Secp256r1, 0x0804u), server.Negotiated());

            // application data and close_notify both ways: the trace's master secret (it hashes no
            // transcript), our transcript's traffic secrets
            byte[] master = trace.Field("server", "extract secret \"master\"", "secret");
            byte[] clientApplication = ExpandLabel(master, "c ap traffic", toServerFinished, 32);
            byte[] serverApplication = ExpandLabel(master, "s ap traffic", toServerFinished, 32);
            byte[] payload = "RFC 8448 section 5, where it still holds"u8.ToArray();
            byte[] clientKey = ExpandLabel(clientApplication, "key", [], 16), clientIv = ExpandLabel(clientApplication, "iv", [], 12);
            r = server.Receive(SealGcm([.. payload, 23], clientKey, clientIv, 0));
            Assert.Equal(TlsEngine.EventData, r.Event.Kind);
            Assert.Equal(payload, r.Data);
            byte[] serverKey = ExpandLabel(serverApplication, "key", [], 16), serverIv = ExpandLabel(serverApplication, "iv", [], 12);
            Assert.Equal(payload.Length, server.Send(payload));
            Assert.Equal([.. payload, 23], OpenGcm(server.TakeOutput(), serverKey, serverIv, 0));
            r = server.Receive(SealGcm([1, 0, 21], clientKey, clientIv, 1));
            Assert.Equal(TlsEngine.EventClosed, r.Event.Kind);
            Assert.Equal(0, server.Close());
            Assert.Equal(new byte[] { 1, 0, 21 }, OpenGcm(server.TakeOutput(), serverKey, serverIv, 1));
        }

        // the trace's client Finished: its record sealed under the trace's client handshake key,
        // hashed over the retry with the cookie, does not open under ours
        (TlsServerHarness again, _, _) = Start();
        using (again)
        {
            TlsServerHarness.Received r = again.Receive(trace.Field("client", "send handshake record", "complete record", 2));
            Assert.Equal(TlsEngine.EventFailed, r.Event.Kind);
            Assert.Equal(20u, r.Event.Alert);                       // bad_record_mac (5.2)
        }
    }

    /// <summary>
    /// RFC 8448 section 6, client authentication, from the server's side where it still holds (M2
    /// step 6b). The trace's server signs with an ECDSA P-256 key the RFC does not give, and its
    /// CertificateRequest lists rsa_pkcs1_sha1, ecdsa_sha1 and DSA's four schemes besides those
    /// it verifies (RFC 9846 4.3.3's backward compatibility with TLS 1.2), where ours lists the
    /// schemes it verifies - so from the CertificateRequest on no server can replay the trace,
    /// ours included. What holds: with section 3's RSA key and certificate in place of the trace's
    /// and its random and X25519 key replayed, the trace's ClientHello gets the trace's ServerHello
    /// record octet for octet; the flight's record opens under the trace's server handshake key
    /// (the transcript to the ServerHello is the trace's), its first message the trace's
    /// EncryptedExtensions octet for octet, then our CertificateRequest (its context empty, as the
    /// trace's; no SHA-1 or DSA scheme). The trace's client flight opens under the trace's client
    /// handshake key: the engine reads its Certificate (the trace's RSA client certificate, kept
    /// for httpasm_tls13_peer_certificates) and refuses its CertificateVerify, made over the
    /// trace's transcript, with decrypt_error (4.4.3): a signature binds the transcript it was
    /// made over.
    /// </summary>
    [Fact]
    public void ReproducesRfc8448sClientAuthenticationWhereItHolds()
    {
        Platform.RequireLinuxX64();
        var trace = new Trace(6);
        byte[] serverHello = trace.Field("server", "send handshake record", "complete record", 0);
        byte[] flight = trace.Field("server", "send handshake record", "complete record", 1);
        byte[] ephemeral = trace.Field("server", "create an ephemeral x25519 key pair", "private key");
        var script = new RandomScript { Fallback = false }.Then(serverHello[11..43], ephemeral, RandomNumberGenerator.GetBytes(32));
        ushort[] groups = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
        using var server = new TlsServerHarness(Rfc8448.ServerRsaKey, [new Trace(3).Certificate], script, groups, flags: TlsEngine.ClientAuthRequire);
        Assert.Equal(0, server.ConfigAnswer);

        byte[] clientHello = trace.Field("client", "send handshake record", "complete record", 0);
        TlsServerHarness.Received r = server.Receive(clientHello);
        Assert.Equal(clientHello.Length, r.Answer);
        Assert.Equal(TlsEngine.EventNone, r.Event.Kind);
        Assert.Empty(script.Failures);
        byte[] output = server.TakeOutput();
        Assert.Equal(Convert.ToHexString(serverHello), Convert.ToHexString(output[..serverHello.Length]));
        Assert.Equal(-1, server.PeerCount());                       // nothing from the client yet

        // the flight under the trace's server handshake key: the trace's EncryptedExtensions, then
        // our CertificateRequest
        byte[] key = trace.Field("server", "derive write traffic keys for handshake data", "key expanded");
        byte[] iv = trace.Field("server", "derive write traffic keys for handshake data", "iv expanded");
        byte[] inner = OpenGcm(output[serverHello.Length..], key, iv, 0);
        byte[] encryptedExtensions = trace.Field("server", "construct an EncryptedExtensions handshake message", "EncryptedExtensions");
        Assert.Equal(Convert.ToHexString(encryptedExtensions), Convert.ToHexString(inner[..encryptedExtensions.Length]));
        byte[] request = inner[encryptedExtensions.Length..];
        Assert.Equal(13, request[0]);                               // certificate_request
        Assert.Equal(0, request[4]);                                // an empty context, as the trace's
        byte[] traceRequest = trace.Field("server", "construct a CertificateRequest handshake message", "CertificateRequest");
        Assert.Equal(0, traceRequest[4]);
        ushort[] Schemes(byte[] message)
        {
            // the request's signature_algorithms: its one list, after the context and the block's length
            int at = 5 + message[4] + 2;
            while (((message[at] << 8) | message[at + 1]) != 13)
            {
                at += 4 + ((message[at + 2] << 8) | message[at + 3]);
            }

            int n = (message[at + 4] << 8) | message[at + 5];
            return [.. Enumerable.Range(0, n / 2).Select(i => (ushort)((message[at + 6 + 2 * i] << 8) | message[at + 7 + 2 * i]))];
        }

        ushort[] legacy = [0x0201, 0x0203, 0x0202, 0x0402, 0x0502, 0x0602];     // SHA-1's and DSA's
        Assert.All(legacy, s => Assert.Contains(s, Schemes(traceRequest)));
        Assert.All(legacy, s => Assert.DoesNotContain(s, Schemes(request)));
        Assert.Contains((ushort)0x0804, Schemes(request));        // the client's: rsa_pss_rsae_sha256

        // the trace's client flight under the trace's client handshake key: its Certificate read,
        // its CertificateVerify (over the trace's transcript) refused
        r = server.Receive(trace.Field("client", "send handshake record", "complete record", 1));
        Assert.Equal(TlsEngine.EventFailed, r.Event.Kind);
        Assert.Equal(51u, r.Event.Alert);                           // decrypt_error
        byte[] clientCertificate = trace.Field("client", "construct a Certificate handshake message", "Certificate");
        int length = (clientCertificate[8] << 16) | (clientCertificate[9] << 8) | clientCertificate[10];
        List<byte[]> chain = server.PeerChain();
        Assert.Single(chain);
        Assert.Equal(clientCertificate[11..(11 + length)], chain[0]);
    }
}
