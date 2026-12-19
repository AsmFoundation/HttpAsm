using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's server at its edges, against the tests' own client (<see cref="TlsTestClient"/>):
/// the random source failing at each draw in turn and scalars drawn out of range; the output span
/// full, partly taken, and at AES-GCM's record limit; a configuration edited after init (its
/// bounds checked again by server_init, an output_min that lies met by the engine's room checks
/// at every point of a handshake, nothing written past the spans); records and messages cut where
/// the rules tests do not cut them; the hello shapes the engine takes without a fuss; and the
/// calls' answers on a failed connection and an unstarted one.
/// </summary>
public sealed unsafe class TlsServerEdgeTests
{
    /// <summary>A P-256 credential shared by the tests (key generation is the slow part).</summary>
    private static readonly TlsInteropTests.Credential P256 = TlsInteropTests.Make("p256");

    /// <summary>The credentials made so far, by kind (each kind made once for the class).</summary>
    private static readonly Dictionary<string, TlsInteropTests.Credential> Credentials = [];

    /// <summary>floor(2^24.5): AES-GCM's records under one key (HTTPASM_TLS_GCM_RECORDS, RFC 9846 5.5).</summary>
    private const ulong GcmRecords = 23726566;

    /// <summary>A credential of a kind, made on first use: "p256", "p384", "p521" and
    /// "rsa2048" by .NET, "ed25519" and "ed448" by openssl (.NET makes no EdDSA keys).</summary>
    /// <param name="kind">The kind.</param>
    /// <returns>The credential.</returns>
    private static TlsInteropTests.Credential Credential(string kind)
    {
        lock (Credentials)
        {
            if (!Credentials.TryGetValue(kind, out TlsInteropTests.Credential? c))
            {
                c = kind is "ed25519" or "ed448" ? TlsOpenSslCliTests.Make(kind) : TlsInteropTests.Make(kind);
                Credentials[kind] = c;
            }

            return c;
        }
    }

    /// <summary>A server and a client connected (P-256 key, the client's defaults: x25519,
    /// AES-128-GCM).</summary>
    /// <returns>Both sides.</returns>
    private static (TlsServerHarness Server, TlsTestClient Client) Connected()
    {
        var server = new TlsServerHarness(P256.Key, [P256.Certificate]);
        var client = new TlsTestClient();
        TlsServerRulesTests.Complete(server, client);
        return (server, client);
    }

    /// <summary>A server and a client past the server's flight: the server waits for the
    /// client's Finished.</summary>
    /// <returns>Both sides.</returns>
    private static (TlsServerHarness Server, TlsTestClient Client) Flight()
    {
        var server = new TlsServerHarness(P256.Key, [P256.Certificate]);
        var client = new TlsTestClient();
        Assert.True(server.Receive(client.Hello()).Answer > 0);
        client.Take(server.TakeOutput());
        Assert.True(client.ServerFinished);
        return (server, client);
    }

    /// <summary>The records of an output: each one's type and its length field.</summary>
    /// <param name="output">Whole records.</param>
    /// <returns>(type, length) of each, in order.</returns>
    private static List<(byte Type, int Length)> Records(ReadOnlySpan<byte> output)
    {
        var records = new List<(byte, int)>();
        while (output.Length >= 5)
        {
            int n = (output[3] << 8) | output[4];
            records.Add((output[0], n));
            output = output[(5 + n)..];
        }

        Assert.True(output.IsEmpty, "a record cut short");
        return records;
    }

    /// <summary>A protected-looking record of random octets (outer type application_data): what
    /// a client sends as early data, which no key of the server's opens.</summary>
    /// <param name="n">Its fragment's octets.</param>
    /// <returns>The record.</returns>
    private static byte[] Garbage(int n) => [23, 3, 3, (byte)(n >> 8), (byte)n, .. RandomNumberGenerator.GetBytes(n)];

    /// <summary>The key exchange's draws in a group, in the engine's order (the share's private
    /// parts: tls/kex.asm's header).</summary>
    /// <param name="group">The group.</param>
    /// <returns>Each draw's octets.</returns>
    private static int[] KexDraws(ushort group) => group switch
    {
        TlsEngine.X25519 => [32],
        TlsEngine.X448 => [56],
        TlsEngine.Secp256r1 => [32],
        TlsEngine.Secp384r1 => [48],
        TlsEngine.Secp521r1 => [66],
        0x0100 => [29],
        0x0101 => [35],
        0x0102 => [41],
        0x0103 => [47],
        0x0104 => [50],
        TlsEngine.X25519MlKem768 => [32, 32],       // ML-KEM's m, then the X25519 scalar
        TlsEngine.Secp256r1MlKem768 => [32, 32],    // the P-256 scalar, then m
        _ => [48, 32],                              // SecP384r1MLKEM1024: the P-384 scalar, then m
    };

    /// <summary>The CertificateVerify's draws for a key kind under the client's default
    /// signature_algorithms: ECDSA's hedge (the scalar's octets), RSA-PSS's salt (SHA-256's 32:
    /// rsa_pss_rsae_sha256 is the client's first RSA scheme), none for EdDSA (deterministic).</summary>
    /// <param name="kind">The key kind.</param>
    /// <returns>Each draw's octets.</returns>
    private static int[] SignDraws(string kind) => kind switch
    {
        "p256" => [32],
        "p384" => [48],
        "p521" => [66],
        "rsa2048" => [32],
        _ => [],
    };

    /// <summary>Every group with the P-256 key, and every other key kind with x25519.</summary>
    /// <returns>(key kind, group) pairs.</returns>
    public static TheoryData<string, ushort> DrawCases() => new()
    {
        { "p256", TlsEngine.X25519 }, { "p256", TlsEngine.X448 }, { "p256", TlsEngine.Secp256r1 }, { "p256", TlsEngine.Secp384r1 },
        { "p256", TlsEngine.Secp521r1 }, { "p256", 0x0100 }, { "p256", 0x0101 }, { "p256", 0x0102 }, { "p256", 0x0103 }, { "p256", 0x0104 },
        { "p256", TlsEngine.X25519MlKem768 }, { "p256", TlsEngine.Secp256r1MlKem768 }, { "p256", TlsEngine.Secp384r1MlKem1024 },
        { "p384", TlsEngine.X25519 }, { "p521", TlsEngine.X25519 }, { "rsa2048", TlsEngine.X25519 }, { "ed25519", TlsEngine.X25519 },
        { "ed448", TlsEngine.X25519 },
    };

    /// <summary>
    /// The random source failing at each draw of a handshake in turn - the server random, each
    /// private part of the share (both halves of a hybrid's), the CertificateVerify's hedge or
    /// salt - fails it with internal_error (RFC 9846 6.2) at that draw, no later draw made: in the
    /// clear while no key is in use (every draw up to the share's), under the server's handshake
    /// key after the ServerHello went out (the signature's draw), which the client then reads.
    /// Past the last draw nothing more is drawn and the handshake completes: EdDSA's signers draw
    /// nothing (RFC 8032: deterministic).
    /// </summary>
    /// <param name="kind">The key kind.</param>
    /// <param name="group">The group the client shares alone.</param>
    [Theory]
    [MemberData(nameof(DrawCases))]
    public void FailsAtEachDraw(string kind, ushort group)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential credential = Credential(kind);
        int[] draws = [32, .. KexDraws(group), .. SignDraws(kind)];
        int clear = 1 + KexDraws(group).Length;                     // the draws before any key
        for (int k = 1; k <= draws.Length; k++)
        {
            var script = new RandomScript { FailAt = k };
            using var server = new TlsServerHarness(credential.Key, [credential.Certificate], script);
            using var client = new TlsTestClient { Groups = [group], ShareGroups = [group] };
            TlsServerHarness.Received r = server.Receive(client.Hello());
            string what = $"{kind}, {group:X4}: draw {k} of {draws.Length} refused";
            Assert.True(r.Answer == -1 && r.Event.Alert == 80 && r.Event.Flags == 0, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal(draws[..k], script.Lengths);
            byte[] output = server.TakeOutput();
            if (k <= clear)
            {
                Assert.Equal(TlsTestClient.Plain(21, [2, 80]), output);
            }
            else
            {
                client.Take(output);
                Assert.Equal(group, client.Group);
                Assert.False(client.ServerFinished, what);
                Assert.Equal([((byte)2, (byte)80)], client.Alerts);
            }
        }

        var past = new RandomScript { FailAt = draws.Length + 1 };
        using var whole = new TlsServerHarness(credential.Key, [credential.Certificate], past);
        using var c2 = new TlsTestClient { Groups = [group], ShareGroups = [group] };
        TlsServerRulesTests.Complete(whole, c2);
        Assert.Equal(draws, past.Lengths);
    }

    /// <summary>
    /// An ECDH scalar drawn out of range (all ones: n or more, P-521's after its 521-bit mask) is
    /// drawn again, and the handshake completes with the next one: in each NIST curve's own group
    /// and in both hybrids that carry one. Eight out of range in a row (2^-256 at P-256 from a
    /// real source) and the engine stops drawing: internal_error in the clear, no ninth draw.
    /// </summary>
    /// <param name="group">The group.</param>
    /// <param name="size">The scalar's octets.</param>
    [Theory]
    [InlineData(TlsEngine.Secp256r1, 32)]
    [InlineData(TlsEngine.Secp384r1, 48)]
    [InlineData(TlsEngine.Secp521r1, 66)]
    [InlineData(TlsEngine.Secp256r1MlKem768, 32)]
    [InlineData(TlsEngine.Secp384r1MlKem1024, 48)]
    public void DrawsScalarsAgainWhileOutOfRange(ushort group, int size)
    {
        Platform.RequireLinuxX64();
        byte[] high = Enumerable.Repeat((byte)0xFF, size).ToArray();
        var once = new RandomScript().Then(RandomNumberGenerator.GetBytes(32), high);
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], once))
        using (var client = new TlsTestClient { Groups = [group], ShareGroups = [group] })
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(new[] { 32, size, size }, once.Lengths.Take(3));
        }

        var always = new RandomScript { Fallback = false }.Then([RandomNumberGenerator.GetBytes(32), .. Enumerable.Repeat(high, 8)]);
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], always))
        using (var client = new TlsTestClient { Groups = [group], ShareGroups = [group] })
        {
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"eight scalars out of range: answer {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal([32, .. Enumerable.Repeat(size, 8)], always.Lengths);
            Assert.Equal(0, always.Left);
            Assert.Equal(TlsTestClient.Plain(21, [2, 80]), server.TakeOutput());
        }
    }

    /// <summary>The library's own random source (httpasm_tls_random, the C header's choice for
    /// the configuration's random field, its context unused) runs a whole handshake.</summary>
    [Fact]
    public void DrawsFromTheLibrarysOwnSource()
    {
        Platform.RequireLinuxX64();
        using var server = new TlsServerHarness(P256.Key, [P256.Certificate], libraryRandom: true);
        using var client = new TlsTestClient();
        TlsServerRulesTests.Complete(server, client);
        Assert.Empty(server.Random.Lengths);
        Assert.Equal(2, server.Progress());
    }

    /// <summary>
    /// The output span full (a caller that sends and takes nothing): send takes nothing more (0,
    /// not -1: the caller takes and calls again), and a KeyUpdate or close_notify that cannot fit
    /// is refused (-1) with nothing changed. A KeyUpdate the peer asks for is owed then and goes
    /// before our next application data (RFC 9846 4.7.3), so send takes nothing while it cannot
    /// fit either; once the caller takes the output, the KeyUpdate goes first and the data after
    /// it under the new key, and close_notify fits again.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.3-4#1")]
    public void RefusesWhatTheFullOutputCannotHold()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Connected();
        using (server)
        using (client)
        {
            byte[] data = RandomNumberGenerator.GetBytes(1 << 16);
            long total = 0;
            long taken;
            while ((taken = server.Send(data)) > 0)
            {
                total += taken;
            }

            Assert.True(total > 0);
            Assert.Equal(-1, server.KeyUpdate(false));
            Assert.Equal(-1, server.Close());
            TlsServerHarness.Received r = server.Receive(client.KeyUpdate(true));
            Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"the peer's KeyUpdate: {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal(0, server.Send([1, 2, 3]));

            client.Take(server.TakeOutput());
            Assert.Equal(total, client.Data.Sum(d => (long)d.Length));
            Assert.Empty(client.KeyUpdates);
            Assert.Equal(3, server.Send([1, 2, 3]));
            client.Take(server.TakeOutput());
            Assert.Equal([0], client.KeyUpdates);                           // update_not_requested, before the data
            Assert.Equal([1, 2, 3], client.Data[^1]);
            Assert.Equal(0, server.Close());
        }
    }

    /// <summary>
    /// After its own close_notify the server sends nothing more - no KeyUpdate answer, and no
    /// error alert when the client's records then fail the connection (RFC 9846 6.1: close_notify
    /// closes the sender's write side; it tells the peer "the sender will not send any more
    /// messages on this connection") - while it still reads what the client sends (6.1 closes
    /// one direction): data arrives after the close, a KeyUpdate asking for ours is read and
    /// left unanswered (the client's next record still opens under the client's next key), and
    /// a record of no TLS 1.3 content type is reported as the failure it is (FAILED,
    /// unexpected_message) with nothing queued. M2 step 6f's tls_post fuzzer found the alert
    /// sealed after the close_notify; without ha_tls_fail's TF_CLOSED check the last assertion
    /// fails.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6.1-3")]
    public void SendsNothingAfterItsCloseNotify()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Connected();
        using (server)
        using (client)
        {
            Assert.Equal(0, server.Close());
            client.Take(server.TakeOutput());
            Assert.Equal([((byte)1, (byte)0)], client.Alerts);              // close_notify, warning
            TlsServerHarness.Received data = server.Receive(client.SealData([1, 2, 3]));
            Assert.True(data.Answer > 0 && data.Event.Kind == TlsEngine.EventData, $"data after our close: {data.Answer}, event {data.Event.Kind}");
            Assert.Equal([1, 2, 3], data.Data);
            TlsServerHarness.Received update = server.Receive(client.KeyUpdate(true));
            Assert.True(update.Answer > 0 && update.Event.Kind == TlsEngine.EventNone, $"the KeyUpdate: {update.Answer}, alert {update.Event.Alert}");
            Assert.Empty(server.TakeOutput());                              // (no answer after the close)
            TlsServerHarness.Received more = server.Receive(client.SealData([4]));
            Assert.True(more.Answer > 0 && more.Event.Kind == TlsEngine.EventData, $"data under the client's next key: {more.Answer}, alert {more.Event.Alert}");
            TlsServerHarness.Received r = server.Receive(client.Seal(99, [1]));    // no TLS 1.3 type (5)
            Assert.True(r.Answer == -1 && r.Event.Kind == TlsEngine.EventFailed && r.Event.Alert == 10 && r.Event.Flags == 0,
                        $"the unknown type: {r.Answer}, alert {r.Event.Alert}");
            Assert.Empty(server.TakeOutput());                              // no alert after our close_notify
        }
    }

    /// <summary>
    /// A caller that took only part of the output (its socket took that much): the rest stays
    /// queued, and what is sent next goes after it, the queued octets moved to the span's front
    /// first - so a record that would not fit behind them does (send takes it whole). The client
    /// reads both records whole, in order.
    /// </summary>
    [Fact]
    public void KeepsWhatTheCallerHasNotTaken()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Connected();
        using (server)
        using (client)
        {
            TlsServerConfig config = server.Config;
            int capacity = (int)(config.Memory - config.MaxMessage);   // the output span (server_init's split)
            byte[] first = RandomNumberGenerator.GetBytes(capacity / 2 - 22);
            Assert.Equal(first.Length, server.Send(first));
            byte[] part = server.TakeOutput(capacity / 4);
            int left = server.Queued;
            Assert.Equal(capacity / 2 - capacity / 4, left);
            // the most a record may hold once the queued octets moved to the front (the reserve
            // of 64 kept): behind them where they were, it would not fit
            byte[] second = RandomNumberGenerator.GetBytes(capacity - left - 64 - 22);
            Assert.Equal(second.Length, server.Send(second));
            byte[] rest = server.TakeOutput();
            Assert.Equal(left + second.Length + 22, rest.Length);
            client.Take([.. part, .. rest]);
            Assert.Equal([first, second], client.Data);
        }
    }

    /// <summary>
    /// AES-GCM's limit (RFC 9846 5.5: 2^24.5 records under one key): two records short of it, our
    /// next record goes after a KeyUpdate of ours, under the new key, so the old key is never
    /// used up. The connection's sequence number is set near the limit instead of sealing 23
    /// million records, after checking it holds the records sent so far (the field is where the
    /// harness reads it). With the output full at that point, send takes nothing until the
    /// KeyUpdate fits. At the limit itself the key seals nothing more: close_notify and a
    /// KeyUpdate are refused (-1), and send takes nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-5.5-1#1")]
    public void UpdatesItsKeyBeforeAesGcmRunsOut()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Connected();
        using (server)
        using (client)
        {
            Assert.Equal(0x1301, client.Suite);
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal(100, server.Send(new byte[100]));
            }

            client.Take(server.TakeOutput());
            Assert.Equal(3ul, server.WriteSequence);

            server.WriteSequence = GcmRecords - 3;
            client.SetReadSequence(GcmRecords - 3);
            byte[] a = RandomNumberGenerator.GetBytes(100), b = RandomNumberGenerator.GetBytes(100);
            Assert.Equal(100, server.Send(a));                              // record L - 3: the old key still
            Assert.Equal(GcmRecords - 2, server.WriteSequence);
            Assert.Equal(100, server.Send(b));                              // L - 2: a KeyUpdate first
            client.Take(server.TakeOutput());
            Assert.Equal([0], client.KeyUpdates);
            Assert.Equal([a, b], client.Data[^2..]);
            Assert.Equal(1ul, server.WriteSequence);                        // b, the new key's first

            // the output full when the limit comes: nothing taken until the KeyUpdate fits
            byte[] fill = new byte[1 << 16];
            while (server.Send(fill) > 0)
            {
            }

            server.WriteSequence = GcmRecords - 2;
            Assert.Equal(0, server.Send([1]));
            server.WriteSequence = GcmRecords;                              // the key used up
            Assert.Equal(-1, server.Close());
            Assert.Equal(-1, server.KeyUpdate(false));
            _ = server.TakeOutput();                                        // (records the client cannot follow now)
            Assert.Equal(-1, server.Close());                               // room now, the key still refuses
            Assert.Equal(0, server.Send([1]));
        }
    }

    /// <summary>
    /// httpasm_tls13_send_to (M2 step 6g): send's records sealed straight into the caller's
    /// buffer. Records as large as the buffer holds - one of 2^14 octets and one of what is left
    /// for the rest - with nothing written past them, the output untouched, and the client reading
    /// the data in order; a buffer that holds no octet of content (22 octets: header, type, tag)
    /// takes nothing and is not written. Behind a non-empty output nothing is sealed: our own
    /// KeyUpdate queued there makes it answer 0 until it went, and the data after it opens under
    /// the next key. A KeyUpdate the peer asked for, owed because the output was full when the
    /// request was read, goes into the output by the call itself (0 taken), the data after it;
    /// so does ours at AES-GCM's record limit (5.5). After our close_notify: -1.
    /// </summary>
    [Fact]
    public void SealsIntoTheCallersBuffer()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Connected();
        using (server)
        using (client)
        {
            byte[] data = RandomNumberGenerator.GetBytes(40000);
            (long taken, byte[] records, byte[] buffer) = server.SendTo(data, 16406 + 1000);
            Assert.Equal(16384 + 1000 - 22, taken);                         // a whole record, then the rest's
            Assert.Equal(16406 + 1000, records.Length);
            Assert.Equal(2, Records(records).Count);
            Assert.Equal(0, server.Queued);                                 // the output untouched
            client.Take(records);
            Assert.True(data.AsSpan(0, (int)taken).SequenceEqual(client.Data.SelectMany(d => d).ToArray()), "the data in order");

            (taken, records, buffer) = server.SendTo(data.AsSpan((int)taken), 22);
            Assert.True(taken == 0 && records.Length == 0 && buffer.All(b => b == 0xEE), $"22 octets: {taken} taken, {records.Length} written");

            // behind our queued KeyUpdate: nothing, then the data under the next key
            Assert.Equal(0, server.KeyUpdate(false));
            (taken, records, _) = server.SendTo([1, 2, 3], 1000);
            Assert.True(taken == 0 && records.Length == 0, $"behind a KeyUpdate: {taken} taken");
            client.Take(server.TakeOutput());
            Assert.Equal([0], client.KeyUpdates);
            (taken, records, _) = server.SendTo([1, 2, 3], 1000);
            Assert.Equal(3, taken);
            client.Take(records);
            Assert.Equal([1, 2, 3], client.Data[^1]);

            // a KeyUpdate owed to the peer: queued by the call, the data after it
            byte[] fill = new byte[1 << 16];
            while (server.Send(fill) > 0)
            {
            }

            TlsServerHarness.Received r = server.Receive(client.KeyUpdate(true));
            Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"the peer's KeyUpdate: {r.Answer}, alert {r.Event.Alert}");
            client.Take(server.TakeOutput());                               // the fill (the answer could not fit)
            Assert.Equal([0], client.KeyUpdates);
            (taken, records, _) = server.SendTo([4, 5], 1000);
            Assert.True(taken == 0 && records.Length == 0 && server.Queued > 0, $"the owed KeyUpdate: {taken} taken, {server.Queued} queued");
            client.Take(server.TakeOutput());
            Assert.Equal([0, 0], client.KeyUpdates);
            (taken, records, _) = server.SendTo([4, 5], 1000);
            Assert.Equal(2, taken);
            client.Take(records);
            Assert.Equal([4, 5], client.Data[^1]);

            // AES-GCM's record limit: our KeyUpdate into the output first, then the data
            server.WriteSequence = GcmRecords - 2;
            client.SetReadSequence(GcmRecords - 2);
            (taken, records, _) = server.SendTo([6], 1000);
            Assert.True(taken == 0 && records.Length == 0 && server.Queued > 0, $"at the limit: {taken} taken, {server.Queued} queued");
            client.Take(server.TakeOutput());
            Assert.Equal([0, 0, 0], client.KeyUpdates);
            (taken, records, _) = server.SendTo([6], 1000);
            Assert.Equal(1, taken);
            client.Take(records);
            Assert.Equal([6], client.Data[^1]);
            Assert.Equal(1ul, server.WriteSequence);                        // the new key's first record

            Assert.Equal(0, server.Close());
            client.Take(server.TakeOutput());
            Assert.Equal(-1, server.SendTo([7], 1000).Answer);
        }
    }

    /// <summary>
    /// The peer's update_requested is answered as it is read (M2 step 6d: tlsfuzzer's request
    /// split around its KeyUpdate, the rest sent only once ours came, waited forever on a server
    /// that answered with its next data): the receive queues our update_not_requested, no data of
    /// ours needed. Requests read while we send no data share that one answer (4.7.3's single
    /// update; BoGo's KeyUpdate-Requested refuses a second): three more queue nothing, our epoch
    /// stays 1, and our next data opens under the answer's key. Once that data went, the next
    /// request is answered again at once. After our close_notify a request queues nothing (6.1).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.3-4#1")]
    public void AnswersAKeyUpdateRequestAtOnce()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Connected();
        using (server)
        using (client)
        {
            Assert.True(server.Receive(client.KeyUpdate(true)).Answer > 0);
            client.Take(server.TakeOutput());
            Assert.Equal([0], client.KeyUpdates);                           // ours, before any data
            Assert.Equal(1ul, server.WriteEpoch);

            List<TlsServerHarness.Received> answers = server.ReceiveAll([.. client.KeyUpdate(true), .. client.KeyUpdate(true), .. client.KeyUpdate(true)]);
            Assert.All(answers, r => Assert.True(r.Answer > 0));
            Assert.Empty(server.TakeOutput());                              // the first answer stands for them
            Assert.Equal(1ul, server.WriteEpoch);
            byte[] data = RandomNumberGenerator.GetBytes(100);
            TlsServerRulesTests.SendAll(server, client, data);
            Assert.Equal(data, client.Data[^1]);                            // under the answer's key
            Assert.Equal([0], client.KeyUpdates);

            Assert.True(server.Receive(client.KeyUpdate(true)).Answer > 0);  // our data went: answered again
            client.Take(server.TakeOutput());
            Assert.Equal([0, 0], client.KeyUpdates);
            Assert.Equal(2ul, server.WriteEpoch);

            // data again (a request now would be answered), then our close_notify: nothing more
            TlsServerRulesTests.SendAll(server, client, data);
            Assert.Equal(0, server.Close());
            client.Take(server.TakeOutput());
            Assert.True(server.Receive(client.KeyUpdate(true)).Answer > 0);
            Assert.Empty(server.TakeOutput());                              // nothing after close_notify
            Assert.Equal(2ul, server.WriteEpoch);
        }
    }

    /// <summary>
    /// KeyUpdate's sender rules (RFC 9846 4.7.3). One update_requested outstanding at most: a
    /// second request before the client's KeyUpdate goes as update_not_requested, our key moving
    /// all the same (the client opens the data after it under our third key); once the client's
    /// KeyUpdate came, the next request goes as asked. The epoch: our updates, counted in the
    /// connection (white-box, checked first to hold the updates sent), stop at 2^48 - 1 - one
    /// short of it a KeyUpdate goes, the next is refused (-1, nothing queued), and the client's
    /// update_requested is ignored then (4.7.3-8: no KeyUpdate of ours goes before our data, which
    /// still opens under the last key). The client's own KeyUpdates are taken whatever their
    /// count (a receiver does not hold the peer to the bound).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.3-4#2", "RFC9846-4.7.3-8#1", "RFC9846-4.7.3-8#3", "RFC9846-4.7.3-8#4")]
    public void KeepsItsKeyUpdatesWithinTheirRules()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Connected();
        using (server)
        using (client)
        {
            Assert.Equal(0ul, server.WriteEpoch);
            Assert.Equal(0, server.KeyUpdate(true));
            Assert.Equal(0, server.KeyUpdate(true));                        // our first still unanswered
            client.Take(server.TakeOutput());
            Assert.Equal([1, 0], client.KeyUpdates);
            Assert.Equal(2ul, server.WriteEpoch);
            byte[] a = RandomNumberGenerator.GetBytes(100);
            TlsServerRulesTests.SendAll(server, client, a);
            Assert.Equal(a, client.Data[^1]);

            // the client's KeyUpdate answers our request: the next request goes as asked
            Assert.True(server.Receive(client.KeyUpdate(false)).Answer > 0);
            Assert.Equal(0, server.KeyUpdate(true));
            client.Take(server.TakeOutput());
            Assert.Equal([1, 0, 1], client.KeyUpdates);
            Assert.Equal(3ul, server.WriteEpoch);

            // the epoch's end: one KeyUpdate left, then none
            server.WriteEpoch = (1UL << 48) - 2;
            Assert.True(server.Receive(client.KeyUpdate(false)).Answer > 0);    // (our request answered)
            Assert.Equal(0, server.KeyUpdate(false));
            client.Take(server.TakeOutput());
            Assert.Equal([1, 0, 1, 0], client.KeyUpdates);
            Assert.Equal((1UL << 48) - 1, server.WriteEpoch);
            Assert.Equal(-1, server.KeyUpdate(false));
            Assert.Equal(-1, server.KeyUpdate(true));
            Assert.Empty(server.TakeOutput());

            // the client asks for ours: ignored, the data goes under the same key, no KeyUpdate first
            Assert.True(server.Receive(client.KeyUpdate(true)).Answer > 0);
            byte[] b = RandomNumberGenerator.GetBytes(100);
            TlsServerRulesTests.SendAll(server, client, b);
            Assert.Equal(b, client.Data[^1]);
            Assert.Equal(4, client.KeyUpdates.Count);
            Assert.Equal((1UL << 48) - 1, server.WriteEpoch);
        }
    }

    /// <summary>
    /// A failed connection forgets its secrets at once (RFC 9846 6: "MUST forget the secret values
    /// and keys established in failed connections"), not when its caller wipes it - white-box,
    /// the connection's octets read through the harness: the key schedule's secrets
    /// (httpasm_tls13_connection's .secret through .resumption, octets 344 to 632) and both record
    /// keys (.read and .write, 640 to 2,752), in use the moment before, are zeros after a failure
    /// of ours (a client Finished that does not verify: our decrypt_error, sealed under our
    /// handshake key before the keys went, which the client reads) and after the peer's (a
    /// fatal alert from the client once connected, reported as the peer's). The failure itself
    /// stays reported.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6-3#3")]
    public void ForgetsTheSecretsOfAFailedConnection()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness server, TlsTestClient client) = Flight();
        using (server)
        using (client)
        {
            Assert.Contains(Secrets(server), o => o != 0);                   // in use
            TlsServerRulesTests.Refused(server, client, server.Receive(client.Seal(22, TlsTestClient.Message(20, new byte[32]))), 51,
                "a Finished that does not verify");
            int left = Array.FindIndex(Secrets(server), o => o != 0);
            Assert.True(left < 0, $"our failure: secret octet {left} kept");
        }

        (server, client) = Connected();
        using (server)
        using (client)
        {
            Assert.Contains(Secrets(server), o => o != 0);
            TlsServerHarness.Received r = server.Receive(client.Seal(21, [2, 40]));
            Assert.True(r.Answer == -1 && r.Event.Alert == 40 && r.Event.Flags == TlsEngine.EventPeer,
                $"the client's alert: answer {r.Answer}, alert {r.Event.Alert}, flags {r.Event.Flags}");
            int left = Array.FindIndex(Secrets(server), o => o != 0);
            Assert.True(left < 0, $"the peer's failure: secret octet {left} kept");
        }

        // the connection's secret octets: .secret .. .resumption, then .read and .write
        static byte[] Secrets(TlsServerHarness s)
        {
            byte[] c = s.ConnectionOctets();
            return [.. c[344..632], .. c[640..2752]];
        }
    }

    /// <summary>
    /// A failed connection answers every call as failed: send, close and KeyUpdate -1, the
    /// progress -1 (asked with every out pointer NULL, which the C header allows). Before the
    /// failure the progress was 0.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6.2-2#1", "RFC9846-6.2-2#2")]
    public void AnswersEveryCallAfterAFailure()
    {
        Platform.RequireLinuxX64();
        using var server = new TlsServerHarness(P256.Key, [P256.Certificate]);
        Assert.Equal(0, server.Progress());
        Assert.Equal(-1, server.Receive(TlsTestClient.Plain(21, [2, 40])).Answer);     // the peer's handshake_failure
        Assert.Equal(-1, server.Send([1]));
        Assert.Equal(-1, server.Close());
        Assert.Equal(-1, server.KeyUpdate(false));
        Assert.Equal(-1, server.Progress());
    }

    /// <summary>A connection never started (zeroed: no spans) is wiped without a fault and stays
    /// zeroed: wipe skips the spans it does not have.</summary>
    [Fact]
    public void WipesAConnectionNeverStarted()
    {
        Platform.RequireLinuxX64();
        TlsConnection c = default;
        Native.Tls13Wipe(&c);
        Assert.True(new ReadOnlySpan<byte>(&c, sizeof(TlsConnection)).IndexOfAnyExcept((byte)0) < 0);
    }

    /// <summary>
    /// A configuration edited after init is checked again where it bounds memory: server_init
    /// refuses (-1) a max_message raised past what memory holds beside output_min, an output_min
    /// that carries the sum past 2^64, and lists of 0 or more than 16 groups or 0 or more than 4
    /// suites (the server's frame copies them). An edit inside the bounds starts.
    /// </summary>
    [Fact]
    public void RefusesAConfigurationEditedPastItsBounds()
    {
        Platform.RequireLinuxX64();
        var cases = new (string What, ConfigSetter Edit)[]
        {
            ("max_message raised past the memory", c => c->MaxMessage += 16),
            ("output_min carried past 2^64", c => c->OutputMin = nuint.MaxValue),
            ("no groups", c => c->GroupCount = 0),
            ("17 groups", c => c->GroupCount = 17),
            ("no suites", c => c->SuiteCount = 0),
            ("5 suites", c => c->SuiteCount = 5),
        };
        foreach ((string what, ConfigSetter edit) in cases)
        {
            var e = Assert.Throws<InvalidOperationException>(() => new TlsServerHarness(P256.Key, [P256.Certificate], beforeStart: edit));
            Assert.True(e.Message.Contains("does not start", StringComparison.Ordinal), $"{what}: {e.Message}");
        }

        using var inside = new TlsServerHarness(P256.Key, [P256.Certificate], beforeStart: c => c->GroupCount = 1);
        using var client = new TlsTestClient { Groups = [TlsEngine.X25519MlKem768], ShareGroups = [TlsEngine.X25519MlKem768] };
        TlsServerRulesTests.Complete(inside, client);
    }

    /// <summary>The configuration's output_min (and max_message beside it, so server_init's
    /// bounds still hold) edited to leave the connection an output span of the given octets.</summary>
    /// <param name="octets">The output span's octets.</param>
    /// <returns>The edit.</returns>
    private static ConfigSetter Output(int octets) => c =>
    {
        c->MaxMessage = (uint)(c->Memory - (nuint)octets);
        c->OutputMin = (nuint)octets;
    };

    /// <summary>
    /// An output_min that lies (edited after init, too small for a flight) is met by the engine's
    /// own room checks, inside the spans, at every point a handshake writes: the ServerHello's
    /// room, the HelloRetryRequest's, the change_cipher_spec after it (compatibility mode), and
    /// each message of the flight - EncryptedExtensions, Certificate, CertificateVerify's header
    /// and signature, Finished. Each fails the handshake with internal_error, the alert in the
    /// reserve: in the clear before keys, under the handshake key after the ServerHello (the open
    /// flight record dropped), read by the client. The sizes: a ServerHello for x25519 without
    /// a session id is 95 octets; a HelloRetryRequest 61 plus the session id; each flight put
    /// wants its octets, a record's 22 and the reserve's 64 after what is queued.
    /// </summary>
    [Fact]
    public void KeepsInsideItsSpansWhenOutputMinLies()
    {
        Platform.RequireLinuxX64();
        static void Fails(TlsServerHarness server, TlsTestClient client, bool keyed, string what)
        {
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
            client.Take(server.TakeOutput());
            Assert.True(client.Alerts.Count == 1 && client.Alerts[0] == (2, 80), $"{what}: alerts {string.Join(",", client.Alerts)}");
            Assert.False(client.ServerFinished, what);
            Assert.Equal(keyed, client.Group != 0 && !client.Retried);
        }

        // the ServerHello: 150 - 64 = 86 octets of room, under its 133 (101 and x25519's 32)
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], beforeStart: Output(150)))
        using (var client = new TlsTestClient())
        {
            Fails(server, client, false, "the ServerHello");
        }

        // the HelloRetryRequest (61 octets): 120 - 64 = 56 of room
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: [TlsEngine.Secp256r1], beforeStart: Output(120)))
        using (var client = new TlsTestClient { Groups = [TlsEngine.X25519, TlsEngine.Secp256r1] })
        {
            Fails(server, client, false, "the HelloRetryRequest");
            Assert.False(client.Retried);
        }

        // with a session id of 4 the retry is 65 octets and fits 130 - 64 = 66; its
        // change_cipher_spec (6) then does not (1 left)
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: [TlsEngine.Secp256r1], beforeStart: Output(130)))
        using (var client = new TlsTestClient { Groups = [TlsEngine.X25519, TlsEngine.Secp256r1], SessionId = [1, 2, 3, 4] })
        {
            Fails(server, client, false, "the change_cipher_spec after the retry");
            Assert.True(client.Retried);
        }

        // the flight's messages, with an Ed25519 key (its signature always 64 octets): their sizes
        // from a handshake whose output is whole
        TlsInteropTests.Credential ed = Credential("ed25519");
        int ee;
        nuint certificate;
        using (var server = new TlsServerHarness(ed.Key, [ed.Certificate]))
        using (var client = new TlsTestClient())
        {
            TlsServerRulesTests.Complete(server, client);
            ee = 4 + client.EncryptedExtensions.Length;
            certificate = server.Config.CertificateLength;
        }

        int[] puts = [ee, (int)certificate, 8, 64, 4 + 32];
        string[] names = ["EncryptedExtensions", "Certificate", "CertificateVerify's header", "the signature", "Finished"];
        int before = 0;
        for (int i = 0; i < puts.Length; i++)
        {
            int octets = 95 + before + puts[i] + 22 + 64 - 1;               // one short of this put
            using var server = new TlsServerHarness(ed.Key, [ed.Certificate], beforeStart: Output(octets));
            using var client = new TlsTestClient();
            Fails(server, client, true, $"the flight's {names[i]}");
            before += puts[i];
        }
    }

    /// <summary>
    /// The peer's record_size_limit bounds every record of the flight (RFC 8449 4): at 64, the
    /// least a peer may ask, the flight goes in records of 63 content octets (and the type); at
    /// exactly the flight's size and one, the whole flight fills one record to the octet, the
    /// last message sealing it, and nothing is left open for the flight's end. Both handshakes
    /// complete (an Ed25519 key: the flight's size the same in both). A limit past TLS 1.3's own
    /// is taken without being enforced, and max_fragment_length beside it is ignored (RFC 8449
    /// 4, 5).
    /// </summary>
    [Fact]
    [Requirement("RFC8449-4-p4", "RFC8449-4-p6#2", "RFC8449-5-p1#1")]
    public void CutsTheFlightToThePeersRecordSizeLimit()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ed = Credential("ed25519");
        int Handshake(int limit)
        {
            using var server = new TlsServerHarness(ed.Key, [ed.Certificate]);
            using var client = new TlsTestClient();
            client.Extra.Add((28, TlsTestClient.U16((ushort)limit)));
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            byte[] output = server.TakeOutput();
            List<int> sealedRecords = [.. Records(output).Where(r => r.Type == 23).Select(r => r.Length)];
            Assert.All(sealedRecords, n => Assert.True(n <= limit + 16, $"a record of {n} octets under a limit of {limit}"));
            Assert.All(sealedRecords[..^1], n => Assert.Equal(limit + 16, n));     // full but the last
            client.Take(output);
            Assert.True(client.ServerFinished);
            foreach (TlsServerHarness.Received f in server.ReceiveAll(client.Finished()))
            {
                Assert.True(f.Answer > 0, $"the client's Finished: alert {f.Event.Alert}");
            }

            Assert.Equal(2, server.Progress());
            return sealedRecords.Sum(n => n - 17);                           // the flight's octets
        }

        int flight = Handshake(64);
        Assert.Equal(flight, Handshake(flight + 1));

        // a limit past TLS 1.3's own (65,535: an extension the server does not know might allow
        // it) is taken, not enforced (RFC 8449 4), records staying within 2^14 + 1 of content;
        // and max_fragment_length beside it is ignored (RFC 8449 5): no answer to it, the
        // handshake as without it
        using (var server = new TlsServerHarness(ed.Key, [ed.Certificate]))
        using (var client = new TlsTestClient())
        {
            client.Extra.Add((28, TlsTestClient.U16(65535)));
            client.Extra.Add((1, [4]));                                     // max_fragment_length 2^12
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            byte[] output = server.TakeOutput();
            Assert.All(Records(output).Where(r => r.Type == 23).Select(r => r.Length), n => Assert.True(n <= 16384 + 1 + 16, $"a record of {n}"));
            client.Take(output);
            Assert.True(client.ServerFinished);
            Assert.True(server.ReceiveAll(client.Finished()).All(f => f.Answer > 0));
            Assert.Equal(2, server.Progress());
        }
    }

    /// <summary>
    /// A handshake message's header cut across records (RFC 9846 5.1): one octet, then the other
    /// three with the rest - gathered, the hello taken; one octet, then three announcing 20,000
    /// octets - refused once the header is whole (over max_message: illegal_parameter); a
    /// ClientHello refused for itself (legacy_version 0x0301) after it was gathered -
    /// protocol_version.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-5.1-2")]
    public void GathersAHeaderCutAcrossRecords()
    {
        Platform.RequireLinuxX64();
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate]))
        using (var client = new TlsTestClient())
        {
            byte[] hello = client.Hello()[5..];
            Assert.Equal(6, server.Receive(TlsTestClient.Plain(22, hello[..1])).Answer);
            Assert.True(server.Receive(TlsTestClient.Plain(22, hello[1..])).Answer > 0);
            client.Take(server.TakeOutput());
            Assert.True(client.ServerFinished);
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate]))
        using (var client = new TlsTestClient())
        {
            Assert.Equal(6, server.Receive(TlsTestClient.Plain(22, [1])).Answer);
            TlsServerHarness.Received r = server.Receive(TlsTestClient.Plain(22, [0x00, 0x4E, 0x20]));
            TlsServerRulesTests.Refused(server, client, r, 47, "a header announcing 20,000 octets");
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate]))
        using (var client = new TlsTestClient { LegacyVersion = 0x0301 })
        {
            byte[] hello = client.Hello()[5..];
            Assert.Equal(6, server.Receive(TlsTestClient.Plain(22, hello[..1])).Answer);
            TlsServerRulesTests.Refused(server, client, server.Receive(TlsTestClient.Plain(22, hello[1..])), 70, "a gathered hello of 0x0301");
        }
    }

    /// <summary>
    /// Protected records that open to something the record layer refuses, waiting for the
    /// client's Finished: a TLSInnerPlaintext of 2^14 + 2 octets (record_overflow: 5.4's 2^14 + 1
    /// at most), one of zeros only (no content type: unexpected_message, 5.4), an empty handshake
    /// record and an empty alert record (unexpected_message, 5.4: a handshake or alert
    /// TLSInnerPlaintext of no content); and a handshake message gathered across protected
    /// records with a change_cipher_spec between its parts (unexpected_message, 5.1: no
    /// interleaving). Each is our alert under the handshake key.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-5.4-6", "RFC9846-5.4-5#2", "RFC9846-5.1-3.1.1#2", "RFC9846-5.4-3#2")]
    public void RefusesWhatProtectedRecordsOpenTo()
    {
        Platform.RequireLinuxX64();
        var cases = new (string What, Func<TlsTestClient, byte[]> Make, uint Alert)[]
        {
            ("2^14 + 2 octets of TLSInnerPlaintext", c => c.Seal(23, new byte[16385]), 22),
            ("zeros only", c => c.Seal(0, [], padding: 5), 10),
            ("an empty handshake record", c => c.Seal(22, []), 10),
            ("an empty alert record", c => c.Seal(21, []), 10),
        };
        foreach ((string what, Func<TlsTestClient, byte[]> make, uint alert) in cases)
        {
            (TlsServerHarness server, TlsTestClient client) = Flight();
            using (server)
            using (client)
            {
                TlsServerRulesTests.Refused(server, client, server.Receive(make(client)), alert, what);
            }
        }

        (TlsServerHarness s, TlsTestClient c2) = Flight();
        using (s)
        using (c2)
        {
            byte[] finished = TlsTestClient.Message(20, new byte[32]);
            Assert.True(s.Receive(c2.Seal(22, finished[..10])).Answer > 0);
            TlsServerRulesTests.Refused(s, c2, s.Receive(TlsTestClient.Plain(20, [1])), 10, "change_cipher_spec inside the Finished");
        }
    }

    /// <summary>
    /// Once connected: application data while a handshake message is being gathered (part of a
    /// KeyUpdate in one record, data in the next) is unexpected_message (5.1: no interleaving);
    /// empty application data records bring nothing and count toward the engine's bound, 32 in a
    /// row taken and the 33rd refused; KeyUpdates likewise (a peer could otherwise keep the
    /// server rekeying for nothing), the 33rd in a row refused.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-5.1-3.1.1#2")]
    public void RefusesInterleavingAndFloodsOnceConnected()
    {
        Platform.RequireLinuxX64();
        (TlsServerHarness s1, TlsTestClient c1) = Connected();
        using (s1)
        using (c1)
        {
            byte[] update = TlsTestClient.Message(24, [0]);
            Assert.True(s1.Receive(c1.Seal(22, update[..2])).Answer > 0);
            TlsServerRulesTests.Refused(s1, c1, s1.Receive(c1.SealData([1])), 10, "data inside a KeyUpdate");
        }

        (TlsServerHarness s2, TlsTestClient c2) = Connected();
        using (s2)
        using (c2)
        {
            for (int i = 0; i < 32; i++)
            {
                byte[] empty = c2.SealData([]);
                TlsServerHarness.Received r = s2.Receive(empty);
                Assert.True(r.Answer == empty.Length && r.Event.Kind == TlsEngine.EventNone, $"empty record {i + 1}: {r.Answer}");
            }

            TlsServerRulesTests.Refused(s2, c2, s2.Receive(c2.SealData([])), 10, "the 33rd empty record");
        }

        (TlsServerHarness s3, TlsTestClient c3) = Connected();
        using (s3)
        using (c3)
        {
            for (int i = 0; i < 32; i++)
            {
                TlsServerHarness.Received r = s3.Receive(c3.KeyUpdate(false));
                Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"KeyUpdate {i + 1}: alert {r.Event.Alert}");
            }

            TlsServerRulesTests.Refused(s3, c3, s3.Receive(c3.KeyUpdate(false)), 10, "the 33rd KeyUpdate in a row");
        }
    }

    /// <summary>
    /// Early data offered with a HelloRetryRequest coming (RFC 9846 4.3.10): the protected records
    /// before the second hello are skipped by their outer type, up to 16 KiB of them; past that,
    /// unexpected_message.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.10-14")]
    public void BoundsTheEarlyDataSkippedBeforeTheSecondHello()
    {
        Platform.RequireLinuxX64();
        using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: [TlsEngine.Secp256r1]);
        using var client = new TlsTestClient { Groups = [TlsEngine.X25519, TlsEngine.Secp256r1] };
        client.Extra.Add((42, []));
        Assert.True(server.Receive(client.Hello()).Answer > 0);
        client.Take(server.TakeOutput());
        Assert.True(client.Retried);
        TlsServerHarness.Received r = default;
        int skipped = 0;
        while (skipped <= 16384)
        {
            r = server.Receive(Garbage(4000));
            if (r.Answer < 0)
            {
                break;
            }

            skipped += 4005;
        }

        Assert.True(r.Answer == -1 && r.Event.Alert == 10, $"past the bound: {r.Answer}, alert {r.Event.Alert}");
        Assert.True(skipped > 16384 - 4005 && skipped <= 16384, $"{skipped} octets skipped first");
    }

    /// <summary>
    /// (M2 step 6d, tlsfuzzer's 0-RTT garbage script) The skipping ends at the second hello:
    /// early data skipped by its outer type before it (here 16,000 octets, near the bound), then
    /// the second hello taken and the server's flight out, a record that does not open under the
    /// client's handshake key is bad_record_mac (RFC 9846 4.3.10: the client sends no early data
    /// after the retry), where the skipping went on and spent the first hello's budget
    /// (unexpected_message). Before the bound is near, the same record (4 octets of garbage
    /// skipped first) is bad_record_mac too.
    /// </summary>
    /// <param name="before">The garbage's octets before the second hello.</param>
    [Theory]
    [InlineData(4)]
    [InlineData(16000)]
    [Requirement("RFC9846-4.3.10-14")]
    public void EndsTheSkippingAtTheSecondHello(int before)
    {
        Platform.RequireLinuxX64();
        using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: [TlsEngine.Secp256r1]);
        using var client = new TlsTestClient { Groups = [TlsEngine.X25519, TlsEngine.Secp256r1] };
        client.Extra.Add((42, []));
        Assert.True(server.Receive(client.Hello()).Answer > 0);
        client.Take(server.TakeOutput());
        Assert.True(client.Retried);
        for (int left = before; left > 0; left -= 4000)
        {
            TlsServerHarness.Received skipped = server.Receive(Garbage(Math.Min(left, 4000)));
            Assert.True(skipped.Answer > 0 && skipped.Event.Kind == TlsEngine.EventNone, $"skipped: {skipped.Answer}, alert {skipped.Event.Alert}");
        }

        client.Extra.Clear();                               // (the second hello: no early_data)
        Assert.True(server.Receive(client.Hello()).Answer > 0);
        client.Take(server.TakeOutput());
        Assert.True(client.ServerFinished);
        TlsServerHarness.Received r = server.Receive(Garbage(64));
        Assert.True(r.Answer == -1 && r.Event.Alert == 20, $"a record after the second hello: {r.Answer}, alert {r.Event.Alert}");
    }

    /// <summary>
    /// Hellos refused before their negotiation: a first message that is not a ClientHello (a
    /// Finished in the clear: unexpected_message), and a ClientHello whose body does not parse
    /// (cut after legacy_version: decode_error).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.2.2-1#1")]
    public void RefusesWhatIsNoClientHello()
    {
        Platform.RequireLinuxX64();
        var cases = new (string What, byte[] Record, uint Alert)[]
        {
            ("a Finished first", TlsTestClient.Plain(22, TlsTestClient.Message(20, new byte[32])), 10),
            ("a ClientHello cut short", TlsTestClient.Plain(22, TlsTestClient.Message(1, [3, 3])), 50),
        };
        foreach ((string what, byte[] record, uint alert) in cases)
        {
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate]);
            using var client = new TlsTestClient();
            TlsServerRulesTests.Refused(server, client, server.Receive(record), alert, what);
        }
    }

    /// <summary>
    /// (M5's client, C3d step 1) RFC 9113 9.2.3-2#1 - "HTTP/2 servers MUST NOT send post-handshake TLS 1.3
    /// CertificateRequest messages": on a connection whose ALPN chose h2, httpasm_tls13_request_certificate refuses
    /// (-1, nothing queued) though the client offered post_handshake_auth and client authentication is configured
    /// for after the handshake; after another protocol was chosen the same request goes (0, the client reads it) -
    /// http/1.1, and h3, two octets like h2.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.2.3-2#1")]
    public unsafe void RequestsNoPostHandshakeAuthenticationOnHttp2()
    {
        Platform.RequireLinuxX64();
        using var list = new NativeOctets([2, (byte)'h', (byte)'2', 2, (byte)'h', (byte)'3', 8, .. "http/1.1"u8]);
        foreach (string offered in new[] { "h2", "h3", "http/1.1" })
        {
            byte[] name = System.Text.Encoding.ASCII.GetBytes(offered);
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate], flags: TlsEngine.ClientAuthPost,
                configure: c =>
                {
                    c->Alpn = list.Pointer;
                    c->AlpnLength = (uint)list.Length;
                });
            using var client = new TlsTestClient();
            client.Extra.Add((16, [0, (byte)(name.Length + 1), (byte)name.Length, .. name]));   // ALPN: one protocol
            client.Extra.Add((49, []));                                                         // post_handshake_auth
            TlsServerRulesTests.Complete(server, client);
            int answer = server.RequestCertificate();
            byte[] queued = server.TakeOutput();
            if (offered == "h2")
            {
                Assert.Equal(-1, answer);
                Assert.Empty(queued);
            }
            else
            {
                Assert.Equal(0, answer);
                client.Take(queued);
                Assert.NotEmpty(client.PostRequestExtensions);                  // the request read
            }
        }
    }

    /// <summary>
    /// Hello shapes the server takes: post_handshake_auth offered (noted for 4c5; nothing else
    /// yet), no server_name (the EncryptedExtensions then without one), two shares in either
    /// order (the better ranked of the server's order taken, no retry), the server's own
    /// suites' order (ChaCha20-Poly1305 first: taken though the client lists it last); with
    /// HTTPASM_TLS_SERVER_GROUP_ORDER, the server's first group shared (taken at once, no retry)
    /// and no group in common (handshake_failure). What a server must ignore (RFC 9846 4.2.2,
    /// 4.3.1, 9.3; GREASE's values, RFC 8701, and TLS 1.2's): cipher suites, groups, schemes and
    /// versions it does not know or speak around its own, an unknown extension with data, and
    /// status_request_v2 (4.5.1.1: taken, never acted on) - TLS 1.3 completes with its own. An
    /// empty client_shares (4.3.8: the client asks the server to choose): a HelloRetryRequest of
    /// key_share and supported_versions alone (4.2.4: the minimal set, nothing the client did not
    /// offer, no cookie), the second hello's share then taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.2.1-8", "RFC9846-4.3-9#1", "RFC9846-4.2.2-7.8.1#1", "RFC9846-4.3.1-4#3", "RFC9846-4.3.1-4#4",
        "RFC9846-9.3-4.2.1#1", "RFC9846-4.5.1.1-2#3", "RFC9846-4.5.1.1-2#4", "RFC9846-4.3.8-8#1", "RFC9846-4.2.4-2#2", "RFC9846-4.2.4-2#3")]
    public void TakesTheHelloShapesItShould()
    {
        Platform.RequireLinuxX64();
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate]))
        using (var client = new TlsTestClient())
        {
            client.Extra.Add((49, []));                                     // post_handshake_auth
            TlsServerRulesTests.Complete(server, client);
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate]))
        using (var client = new TlsTestClient { ServerName = null })
        {
            TlsServerRulesTests.Complete(server, client);
            // the block's length, then supported_groups alone (type, length, the list's length,
            // 13 groups): no server_name acknowledged, none having been sent
            Assert.Equal(2 + 4 + 2 + 26, client.EncryptedExtensions.Length);
        }

        foreach (ushort[] order in new[] { new[] { TlsEngine.X25519, TlsEngine.Secp256r1 }, [TlsEngine.Secp256r1, TlsEngine.X25519] })
        {
            using var server = new TlsServerHarness(P256.Key, [P256.Certificate]);
            using var client = new TlsTestClient { Groups = order, ShareGroups = order };
            TlsServerRulesTests.Complete(server, client);
            Assert.False(client.Retried);
            Assert.Equal(TlsEngine.X25519, client.Group);                   // second in the library's order, before P-256
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], suites: [0x1303, 0x1301]))
        using (var client = new TlsTestClient())
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(0x1303, client.Suite);
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], flags: TlsEngine.ServerGroupOrder))
        using (var client = new TlsTestClient { Groups = [TlsEngine.X25519MlKem768, TlsEngine.X25519], ShareGroups = [TlsEngine.X25519MlKem768] })
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.False(client.Retried);
            Assert.Equal(TlsEngine.X25519MlKem768, client.Group);
        }

        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate], flags: TlsEngine.ServerGroupOrder))
        using (var client = new TlsTestClient { Groups = [0x0200], ShareGroups = [] })
        {
            TlsServerRulesTests.Refused(server, client, server.Receive(client.Hello()), 40, "no group in common, the server's order ruling");
        }

        // what the server ignores: unknown suites (GREASE's 0x0A0A, TLS 1.2's 0xC02B) before
        // its own, groups (GREASE's, an FFDHE code point no one defined) and schemes (GREASE's,
        // rsa_pkcs1_sha256) it does not take, versions it does not know or speak (GREASE's, a
        // draft's, TLS 1.2's and 1.1's) around TLS 1.3, an unknown extension carrying data, and
        // status_request_v2 (ocsp_multi with empty lists: CertificateStatusRequestListV2)
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate]))
        using (var client = new TlsTestClient
        {
            Suites = [0x0A0A, 0xC02B, 0x1301],
            Groups = [0x2A2A, 0x01FF, TlsEngine.X25519],
            ShareGroups = [TlsEngine.X25519],
            SignatureAlgorithms = [0x0A0A, 0x0401, 0x0403],
            Versions = [0x3A3A, 0x7F1C, 0x0304, 0x0303, 0x0302],
        })
        {
            client.Extra.Add((0x4A4A, [1, 2, 3]));
            client.Extra.Add((17, [0, 7, 2, 0, 4, 0, 0, 0, 0]));
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal((2, 0x1301u, (uint)TlsEngine.X25519, 0x0403u), server.Negotiated());
        }

        // an empty client_shares: the server chooses (its order: x25519 before P-256) by a
        // HelloRetryRequest of key_share and supported_versions alone, then takes the second
        // hello's share
        using (var server = new TlsServerHarness(P256.Key, [P256.Certificate]))
        using (var client = new TlsTestClient { Groups = [TlsEngine.Secp256r1, TlsEngine.X25519], ShareGroups = [] })
        {
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            byte[] retry = server.TakeOutput();
            Assert.Equal([51, 43], RetryExtensions(retry));
            client.Take(retry);
            Assert.True(client.Retried);
            Assert.True(server.Receive(client.Hello()).Answer > 0, "the second hello");
            client.Take(server.TakeOutput());
            Assert.True(client.ServerFinished);
            Assert.All(server.ReceiveAll(client.Finished()), f => Assert.True(f.Answer > 0, $"the Finished: alert {f.Event.Alert}"));
            Assert.Equal((2, 0x1301u, (uint)TlsEngine.X25519, 0x0403u), server.Negotiated());
        }
    }

    /// <summary>A HelloRetryRequest record's extension types, in their order.</summary>
    /// <param name="record">The record, its header included, the HelloRetryRequest alone in it.</param>
    /// <returns>The types.</returns>
    private static ushort[] RetryExtensions(byte[] record)
    {
        byte[] body = record[9..];                                          // past the record's and the message's headers
        int at = 2 + 32;                                                    // legacy_version, random
        at += 1 + body[at] + 2 + 1;                                         // the session id, the suite, the compression
        int end = at + 2 + ((body[at] << 8) | body[at + 1]);
        var types = new List<ushort>();
        for (at += 2; at < end; at += 4 + ((body[at + 2] << 8) | body[at + 3]))
        {
            types.Add((ushort)((body[at] << 8) | body[at + 1]));
        }

        return [.. types];
    }
}
