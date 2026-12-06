using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// libhttpasm.so's QUIC calls (httpasm.h, "QUIC's integers and packet protection", M4 step 2):
/// the variable-length integers, packet numbers, and packet protection. Kept apart from
/// Native.cs so the QUIC milestone's imports read as one block.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>int64_t httpasm_quic_varint_read(in, length, uint64_t *value).</summary>
    /// <param name="input">The octets.</param>
    /// <param name="length">How many may be read.</param>
    /// <param name="value">Receives the integer.</param>
    /// <returns>The octets taken (1, 2, 4 or 8), or 0 when the encoding runs past the input.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_varint_read")]
    internal static partial long QuicVarintRead(byte* input, nuint length, ulong* value);

    /// <summary>size_t httpasm_quic_varint_size(value).</summary>
    /// <param name="value">The integer.</param>
    /// <returns>Its shortest encoding's octets, or 0 past 2^62 - 1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_varint_size")]
    internal static partial nuint QuicVarintSize(ulong value);

    /// <summary>size_t httpasm_quic_varint_write(out, capacity, value).</summary>
    /// <param name="output">Receives the encoding.</param>
    /// <param name="capacity">The room in output.</param>
    /// <param name="value">The integer.</param>
    /// <returns>The octets written, or 0 (nothing written) past 2^62 - 1 or without room.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_varint_write")]
    internal static partial nuint QuicVarintWrite(byte* output, nuint capacity, ulong value);

    /// <summary>size_t httpasm_quic_pn_length(full, int64_t largest_acked).</summary>
    /// <param name="full">The packet number to send.</param>
    /// <param name="largestAcked">The largest one acknowledged, -1 for none.</param>
    /// <returns>The octets to send it with, 1 to 4.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_pn_length")]
    internal static partial nuint QuicPnLength(ulong full, long largestAcked);

    /// <summary>uint64_t httpasm_quic_pn_decode(int64_t largest, truncated, octets).</summary>
    /// <param name="largest">The largest number processed in the space, -1 for none.</param>
    /// <param name="truncated">The number's octets as received.</param>
    /// <param name="octets">How many octets carried it (1 to 4).</param>
    /// <returns>The full packet number.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_pn_decode")]
    internal static partial ulong QuicPnDecode(long largest, ulong truncated, nuint octets);

    /// <summary>int httpasm_quic_initial_secrets(version, dcid, dcid_length, client[32], server[32]).</summary>
    /// <param name="version">1 or 0x6b3343cf.</param>
    /// <param name="dcid">The client's first Destination Connection ID.</param>
    /// <param name="dcidLength">Its length, 20 at most.</param>
    /// <param name="client">Receives client_initial_secret.</param>
    /// <param name="server">Receives server_initial_secret.</param>
    /// <returns>0, or -1 (nothing written) for another version or a longer CID.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_initial_secrets")]
    internal static partial int QuicInitialSecrets(uint version, byte* dcid, nuint dcidLength, byte* client, byte* server);

    /// <summary>int httpasm_quic_key_init(key, version, suite, secret).</summary>
    /// <param name="key">Receives the key.</param>
    /// <param name="version">1 or 0x6b3343cf.</param>
    /// <param name="suite">0x1301, 0x1302 or 0x1303.</param>
    /// <param name="secret">The suite hash's length of secret.</param>
    /// <returns>0, or -1 (key all zeros) for an unknown version or suite.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_key_init")]
    internal static partial int QuicKeyInit(QuicKey* key, uint version, int suite, byte* secret);

    /// <summary>int httpasm_quic_key_update(current, secret, next_secret, next).</summary>
    /// <param name="current">The key in use.</param>
    /// <param name="secret">The secret that made it.</param>
    /// <param name="nextSecret">Receives the next generation's secret.</param>
    /// <param name="next">Receives the next generation's key.</param>
    /// <returns>0, or -1 for an unknown suite or version in current.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_key_update")]
    internal static partial int QuicKeyUpdate(QuicKey* current, byte* secret, byte* nextSecret, QuicKey* next);

    /// <summary>void httpasm_quic_hp_mask(key, sample[16], mask[5]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="sample">16 octets of protected payload.</param>
    /// <param name="mask">Receives 5 octets.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_hp_mask")]
    internal static partial void QuicHpMask(QuicKey* key, byte* sample, byte* mask);

    /// <summary>void httpasm_quic_hp_masks(key, samples, stride, count, masks).</summary>
    /// <param name="key">The key.</param>
    /// <param name="samples">The first sample.</param>
    /// <param name="stride">The octets from one sample to the next.</param>
    /// <param name="count">How many samples.</param>
    /// <param name="masks">Receives 5 * count octets; must not overlap the samples.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_hp_masks")]
    internal static partial void QuicHpMasks(QuicKey* key, byte* samples, nuint stride, nuint count, byte* masks);

    /// <summary>int64_t httpasm_quic_seal(key, packet, header_length, payload_length, pn).</summary>
    /// <param name="key">The key (its sealed count grows).</param>
    /// <param name="packet">The header, then the payload, with 16 octets of room after it.</param>
    /// <param name="headerLength">The header's octets, the packet number's last.</param>
    /// <param name="payloadLength">The payload's octets.</param>
    /// <param name="pn">The full packet number.</param>
    /// <returns>The packet's length, -1 refused, -2 at the AEAD's limit.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_seal")]
    internal static partial long QuicSeal(QuicKey* key, byte* packet, nuint headerLength, nuint payloadLength, ulong pn);

    /// <summary>int64_t httpasm_quic_unprotect(key, packet, length, pn_offset, largest, uint64_t *pn).</summary>
    /// <param name="key">The key whose hp key masked it.</param>
    /// <param name="packet">The packet, unmasked in place.</param>
    /// <param name="length">The packet's octets.</param>
    /// <param name="pnOffset">Where its packet number starts.</param>
    /// <param name="largest">The largest number processed in the space, -1 for none.</param>
    /// <param name="pn">Receives the full number.</param>
    /// <returns>The header's length, or -1 when the packet holds no sample.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_unprotect")]
    internal static partial long QuicUnprotect(QuicKey* key, byte* packet, nuint length, nuint pnOffset, long largest, ulong* pn);

    /// <summary>int64_t httpasm_quic_open(key, packet, header_length, length, pn).</summary>
    /// <param name="key">The key (its forged count grows on a failure).</param>
    /// <param name="packet">The packet, its header unprotected; opened in place.</param>
    /// <param name="headerLength">What httpasm_quic_unprotect returned.</param>
    /// <param name="length">The packet's octets.</param>
    /// <param name="pn">The full number httpasm_quic_unprotect recovered.</param>
    /// <returns>The payload's length, or -1 (the payload then zeros).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_open")]
    internal static partial long QuicOpen(QuicKey* key, byte* packet, nuint headerLength, nuint length, ulong pn);

    /// <summary>int httpasm_quic_retry_tag(version, odcid, odcid_length, retry, length, tag[16]).</summary>
    /// <param name="version">1 or 0x6b3343cf.</param>
    /// <param name="odcid">The client's first DCID.</param>
    /// <param name="odcidLength">Its length.</param>
    /// <param name="retry">The Retry packet without its tag.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="tag">Receives 16 octets.</param>
    /// <returns>0, or -1 (nothing written): an unknown version, an ODCID over 20 octets, or a pseudo-packet (1 + ODCID + packet) over 4,096 octets.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_retry_tag")]
    internal static partial int QuicRetryTag(uint version, byte* odcid, nuint odcidLength, byte* retry, nuint length, byte* tag);

    /// <summary>int httpasm_quic_retry_verify(version, odcid, odcid_length, retry, length).</summary>
    /// <param name="version">1 or 0x6b3343cf.</param>
    /// <param name="odcid">The client's first DCID.</param>
    /// <param name="odcidLength">Its length.</param>
    /// <param name="retry">The Retry packet with its tag last.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0 when the tag is right, else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_retry_verify")]
    internal static partial int QuicRetryVerify(uint version, byte* odcid, nuint odcidLength, byte* retry, nuint length);

    /// <summary>void httpasm_quic_reset_token(key, key_length, cid, cid_length, token[16]).</summary>
    /// <param name="key">The static key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="cid">The connection ID.</param>
    /// <param name="cidLength">Its length.</param>
    /// <param name="token">Receives 16 octets.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_reset_token")]
    internal static partial void QuicResetToken(byte* key, nuint keyLength, byte* cid, nuint cidLength, byte* token);

    /// <summary>int httpasm_quic_reset_token_equal(a[16], b[16]).</summary>
    /// <param name="a">16 octets.</param>
    /// <param name="b">16 octets.</param>
    /// <returns>1 when equal, else 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_reset_token_equal")]
    internal static partial int QuicResetTokenEqual(byte* a, byte* b);

    /// <summary>int64_t httpasm_quic_token_seal(key, nonce[12], address, address_length, content, content_length, out, capacity).</summary>
    /// <param name="key">The server's token key.</param>
    /// <param name="nonce">12 octets never used before under the key.</param>
    /// <param name="address">The client's address (the associated data).</param>
    /// <param name="addressLength">Its octets.</param>
    /// <param name="content">What the token says.</param>
    /// <param name="contentLength">Its octets.</param>
    /// <param name="output">Receives the token.</param>
    /// <param name="capacity">The room in output.</param>
    /// <returns>The token's length, or -1 (nothing written) without room.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_token_seal")]
    internal static partial long QuicTokenSeal(AesGcmKey* key, byte* nonce, byte* address, nuint addressLength, byte* content, nuint contentLength, byte* output, nuint capacity);

    /// <summary>int64_t httpasm_quic_token_open(key, address, address_length, token, length).</summary>
    /// <param name="key">The server's token key.</param>
    /// <param name="address">The address the token came from.</param>
    /// <param name="addressLength">Its octets.</param>
    /// <param name="token">The token, opened in place.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The content's length (at token + 12), or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_token_open")]
    internal static partial long QuicTokenOpen(AesGcmKey* key, byte* address, nuint addressLength, byte* token, nuint length);

    /// <summary>
    /// int httpasm_tls13_quic_server_init(c, config, memory, length, params, params_length, context, context_length)
    /// (M4 step 3): a QUIC server connection started on a configuration with HTTPASM_TLS_QUIC.
    /// </summary>
    /// <param name="connection">The connection to start.</param>
    /// <param name="config">An initialized server configuration with <see cref="TlsEngine.Quic"/> (kept by pointer).</param>
    /// <param name="memory">The connection's spans (kept until it is wiped).</param>
    /// <param name="length">Their octets: config->memory at least.</param>
    /// <param name="parameters">Our transport parameters, kept by pointer until the server's flight is built.</param>
    /// <param name="parametersLength">Their octets, <see cref="TlsEngine.QuicParamsMax"/> at most.</param>
    /// <param name="context">The early-data context whose hash every ticket carries (may be null with 0).</param>
    /// <param name="contextLength">Its octets.</param>
    /// <returns>0, or -1 (nothing written): another configuration, too many parameters, a length without its pointer,
    /// or what httpasm_tls13_server_init refuses.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_server_init")]
    internal static partial int Tls13QuicServerInit(TlsConnection* connection, TlsServerConfig* config, byte* memory, nuint length,
        byte* parameters, nuint parametersLength, byte* context, nuint contextLength);

    /// <summary>
    /// int httpasm_tls13_quic_client_init(c, config, memory, length, options, params, params_length) (M4 step 3): a QUIC
    /// client connection started, its ClientHello queued at the Initial level.
    /// </summary>
    /// <param name="connection">The connection to start.</param>
    /// <param name="config">An initialized client configuration with <see cref="TlsEngine.Quic"/> (kept by pointer).</param>
    /// <param name="memory">The connection's spans (kept until it is wiped).</param>
    /// <param name="length">Their octets: config->memory at least.</param>
    /// <param name="options">The options, or null (httpasm_tls13_client_init's).</param>
    /// <param name="parameters">Our transport parameters, kept by pointer until the ServerHello.</param>
    /// <param name="parametersLength">Their octets, <see cref="TlsEngine.QuicParamsMax"/> at most.</param>
    /// <returns>httpasm_tls13_client_init's answers; -1 also for another configuration, too many parameters, or a length
    /// without its pointer.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_client_init")]
    internal static partial int Tls13QuicClientInit(TlsConnection* connection, TlsClientConfig* config, byte* memory, nuint length,
        TlsClientOptions* options, byte* parameters, nuint parametersLength);

    /// <summary>int64_t httpasm_tls13_quic_receive(c, level, data, length, event): the peer's CRYPTO data at a level.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="level">HTTPASM_QUIC_* (<see cref="TlsEngine.QuicInitial"/>...).</param>
    /// <param name="data">The next octets of that level's stream (may be written: messages are read in place).</param>
    /// <param name="length">Their octets.</param>
    /// <param name="tlsEvent">Receives the event.</param>
    /// <returns>length, or -1 (failed: the event's alert is the QUIC error to close with).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_receive")]
    internal static partial long Tls13QuicReceive(TlsConnection* connection, int level, byte* data, nuint length, TlsEvent* tlsEvent);

    /// <summary>size_t httpasm_tls13_quic_output(c, &amp;level, &amp;out): the first queued chunk.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="level">Receives its level (-1 with nothing queued).</param>
    /// <param name="output">Receives its octets (null with nothing queued).</param>
    /// <returns>Its octets, 0 when nothing is queued or on a record connection.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_output")]
    internal static partial nuint Tls13QuicOutput(TlsConnection* connection, int* level, byte** output);

    /// <summary>void httpasm_tls13_quic_output_done(c, n): n octets taken off the first chunk.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="n">The octets taken (past the chunk's: the chunk whole).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_output_done")]
    internal static partial void Tls13QuicOutputDone(TlsConnection* connection, nuint n);

    /// <summary>int httpasm_tls13_quic_secret(c, level, write, secret[48], &amp;suite): a level's secret.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="level">EARLY, HANDSHAKE or APPLICATION.</param>
    /// <param name="write">0 the peer's direction, 1 ours.</param>
    /// <param name="secret">Receives 48 octets when the secret is there.</param>
    /// <param name="suite">Receives the cipher suite (may be null).</param>
    /// <returns>The secret's octets (32 or 48), 0 when it is not there, -1 for a level or direction out of range or a
    /// record connection.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_secret")]
    internal static partial int Tls13QuicSecret(TlsConnection* connection, int level, int write, byte* secret, uint* suite);

    /// <summary>void httpasm_tls13_quic_discard(c, level): a level's secrets forgotten, both directions.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="level">EARLY, HANDSHAKE or APPLICATION (anything else: nothing).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_discard")]
    internal static partial void Tls13QuicDiscard(TlsConnection* connection, int level);

    /// <summary>int httpasm_tls13_quic_params(c, &amp;params, &amp;length): the peer's transport parameters.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="parameters">Receives a pointer to the copy (may be null).</param>
    /// <param name="length">Receives its octets (may be null).</param>
    /// <returns>0, or -1 before they came or on a record connection.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_params")]
    internal static partial int Tls13QuicParams(TlsConnection* connection, byte** parameters, nuint* length);
}

/// <summary>
/// httpasm_quic_key (httpasm.h): one direction's packet protection at one encryption level, 1,568
/// octets - the suite, the version whose labels made it, the sealed and forged counts, the IV,
/// the AEAD key (AES-GCM's 1,024 octets, or ChaCha20-Poly1305's 32 in its first), and the header
/// protection key (AES's 496, or ChaCha20's 32 in its first).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicKey
{
    /// <summary>0x1301, 0x1302 or 0x1303.</summary>
    public uint Suite;

    /// <summary>1 or 0x6b3343cf.</summary>
    public uint Version;

    /// <summary>Packets sealed under this key.</summary>
    public ulong Sealed;

    /// <summary>Packets that failed to open, carried across key updates.</summary>
    public ulong Forged;

    /// <summary>The AEAD's IV.</summary>
    public fixed byte Iv[12];

    /// <summary>Unused: the AEAD key 16-aligned.</summary>
    public fixed byte Reserved[12];

    /// <summary>The AEAD's key.</summary>
    public AesGcmKey Aead;

    /// <summary>The header protection key.</summary>
    public AesKey Hp;
}
