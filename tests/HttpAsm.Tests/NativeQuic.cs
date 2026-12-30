using System.Net;
using System.Net.Sockets;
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

    /// <summary>int64_t httpasm_quic_seals(key, items, count) (M4 step 10): count packets sealed under one key, a burst
    /// at a time - each packet's AEAD, then the header protection masks of up to 64 packets a pass - octet for octet as
    /// count calls of httpasm_quic_seal.</summary>
    /// <param name="key">The key (its sealed count grows by count).</param>
    /// <param name="items">The packets, each with httpasm_quic_seal's arguments; they must not overlap.</param>
    /// <param name="count">How many.</param>
    /// <returns>0; -1 when an item cannot hold its number or leaves no sample, -2 when the burst would take an AES-GCM
    /// key past its 2^23 packets - nothing changed then, the items checked before anything is sealed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_seals")]
    internal static partial long QuicSeals(QuicKey* key, QuicSealItem* items, nuint count);

    /// <summary>int httpasm_quic_unprotect_ct(key, packet, length, pn_offset, largest, *pn, *pn_length) (M4 step 10e):
    /// header protection removed as httpasm_quic_unprotect does, nothing of the number made public.</summary>
    /// <param name="key">The key (its header protection key).</param>
    /// <param name="packet">The packet, unmasked in place.</param>
    /// <param name="length">The packet's octets.</param>
    /// <param name="pnOffset">Where its number starts.</param>
    /// <param name="largest">The largest number processed in its space (-1: none).</param>
    /// <param name="pn">Receives the full number.</param>
    /// <param name="pnLength">Receives the number's octets (1 to 4).</param>
    /// <returns>0, or -1 when the packet is too short for the sample (nothing changed).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_unprotect_ct")]
    internal static partial int QuicUnprotectCt(QuicKey* key, byte* packet, nuint length, nuint pnOffset, long largest, ulong* pn,
        uint* pnLength);

    /// <summary>int64_t httpasm_quic_open_ct(key, packet, length, pn_offset, pn_length, pn) (M4 step 10e): packet
    /// protection removed with nothing following the number's length until the tag verified; the plaintext at
    /// packet + pn_offset + 4.</summary>
    /// <param name="key">The key (its forged count grows on a failure).</param>
    /// <param name="packet">The packet httpasm_quic_unprotect_ct unmasked.</param>
    /// <param name="length">The packet's octets, the tag's 16 last.</param>
    /// <param name="pnOffset">Where its number starts.</param>
    /// <param name="pnLength">The number's octets, as unprotect_ct gave them.</param>
    /// <param name="pn">The full number.</param>
    /// <returns>The payload's octets (its plaintext at packet + pn_offset + 4), or -1 (the region to length - 13 then
    /// zeros).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_open_ct")]
    internal static partial long QuicOpenCt(QuicKey* key, byte* packet, nuint length, nuint pnOffset, uint pnLength, ulong pn);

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

    /// <summary>int httpasm_tls13_quic_version(c, version) (M4 step 4a-2): the QUIC version a QUIC connection runs, which
    /// a server's tickets carry and resume under alone (RFC 9369 5).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="version">The version.</param>
    /// <returns>0, or -1 for a record connection.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_quic_version")]
    internal static partial int Tls13QuicVersion(TlsConnection* connection, uint version);

    /// <summary>
    /// int64_t httpasm_quic_frame_read(in, length, level, frame) (M4 step 4a): one frame of a packet's payload, judged
    /// for its encoding and for the packet type it came in.
    /// </summary>
    /// <param name="input">The payload's rest.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="level">The packet's encryption level: 0 Initial, 1 0-RTT, 2 Handshake, 3 1-RTT.</param>
    /// <param name="frame">Receives the view; its octets fields point into <paramref name="input"/>.</param>
    /// <returns>The frame's octets, 0 at the payload's end, or -PROTOCOL_VIOLATION / -FRAME_ENCODING_ERROR.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_frame_read")]
    internal static partial long QuicFrameRead(byte* input, nuint length, int level, QuicFrame* frame);

    /// <summary>int64_t httpasm_quic_frame_write(frame, out, capacity): the inverse of the reader.</summary>
    /// <param name="frame">The frame to write.</param>
    /// <param name="output">Receives it.</param>
    /// <param name="capacity">The room in output.</param>
    /// <returns>The octets written, or -1 (no room, an unknown type, an integer past 2^62 - 1, a length the frame's rule
    /// refuses).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_frame_write")]
    internal static partial long QuicFrameWrite(QuicFrame* frame, byte* output, nuint capacity);

    /// <summary>int httpasm_quic_params_read(in, length, from_server, params): transport parameters into values.</summary>
    /// <param name="input">The quic_transport_parameters extension's contents.</param>
    /// <param name="length">Their octets.</param>
    /// <param name="fromServer">Non-zero when a server sent them (a client reads them).</param>
    /// <param name="parameters">Receives the values; its available_versions points into <paramref name="input"/>.</param>
    /// <returns>0, or -TRANSPORT_PARAMETER_ERROR.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_params_read")]
    internal static partial int QuicParamsRead(byte* input, nuint length, int fromServer, QuicParams* parameters);

    /// <summary>int64_t httpasm_quic_params_write(params, server, out, capacity): the present parameters, encoded.</summary>
    /// <param name="parameters">The values and the present bits.</param>
    /// <param name="server">Non-zero when a server sends them.</param>
    /// <param name="output">Receives the encoding.</param>
    /// <param name="capacity">The room in output.</param>
    /// <returns>The octets, or -1 (no room, or what the reader would refuse from this sender).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_params_write")]
    internal static partial long QuicParamsWrite(QuicParams* parameters, int server, byte* output, nuint capacity);

    /// <summary>int httpasm_quic_header(datagram, size, cid_length, view): the unprotected header of a packet.</summary>
    /// <param name="datagram">The packet's first octet (a datagram, or the rest after coalesced packets).</param>
    /// <param name="size">The octets from there to the datagram's end.</param>
    /// <param name="cidLength">Our connection IDs' length (a short header does not carry it).</param>
    /// <param name="view">Receives the fields; its pointers point into <paramref name="datagram"/>.</param>
    /// <returns>0, or -1 (drop it).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_header")]
    internal static partial int QuicHeader(byte* datagram, nuint size, nuint cidLength, QuicHeaderView* view);

    /// <summary>int64_t httpasm_quic_version_negotiation(received, size, versions, count, random, out, capacity).</summary>
    /// <param name="received">The view of a client datagram's first packet, in a version the server does not accept.</param>
    /// <param name="size">The datagram's octets (1,200 at least).</param>
    /// <param name="versions">The versions offered, host order.</param>
    /// <param name="count">How many (1 to 256).</param>
    /// <param name="random">The unused bits' and the reserved version's randomness.</param>
    /// <param name="output">Receives the packet.</param>
    /// <param name="capacity">The room in output.</param>
    /// <returns>Its octets, or -1 (nothing to send).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_version_negotiation")]
    internal static partial long QuicVersionNegotiation(QuicHeaderView* received, nuint size, uint* versions, nuint count, uint random,
        byte* output, nuint capacity);

    /// <summary>int64_t httpasm_quic_retry(received, scid, scid_length, token, token_length, out, capacity).</summary>
    /// <param name="received">The view of the client's Initial or 0-RTT packet.</param>
    /// <param name="scid">The connection ID the client addresses next.</param>
    /// <param name="scidLength">Its octets, 20 at most.</param>
    /// <param name="token">The address-validation token.</param>
    /// <param name="tokenLength">Its octets, 1 at least.</param>
    /// <param name="output">Receives the packet.</param>
    /// <param name="capacity">The room in output.</param>
    /// <returns>Its octets, or -1 (nothing to send).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_retry")]
    internal static partial long QuicRetry(QuicHeaderView* received, byte* scid, nuint scidLength, byte* token, nuint tokenLength,
        byte* output, nuint capacity);

    /// <summary>int64_t httpasm_quic_stateless_reset(token[16], received, random, context, out, capacity).</summary>
    /// <param name="token">The stateless reset token of the connection ID the datagram was addressed to.</param>
    /// <param name="received">The octets of the datagram answered.</param>
    /// <param name="random">The random source (an httpasm_tls_random_fn).</param>
    /// <param name="context">Its context.</param>
    /// <param name="output">Receives the reset.</param>
    /// <param name="capacity">The room in output.</param>
    /// <returns>Its octets, or -1 (send nothing).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stateless_reset")]
    internal static partial long QuicStatelessReset(byte* token, nuint received, delegate* unmanaged<void*, byte*, nuint, int> random,
        void* context, byte* output, nuint capacity);

    /// <summary>int httpasm_quic_steer_program(multiplier, shift, out) (M4 step 6a): worker steering's classic BPF
    /// program, HTTPASM_QUIC_STEER_LENGTH Linux struct sock_filter records.</summary>
    /// <param name="multiplier">M, the steering's secret odd multiplier.</param>
    /// <param name="shift">S, 1-31.</param>
    /// <param name="output">Receives the 11 records (88 octets).</param>
    /// <returns>11, or -1 (nothing written) for an even M, an S outside 1-31 or a NULL out.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_steer_program")]
    internal static partial int QuicSteerProgram(uint multiplier, uint shift, void* output);

    /// <summary>int httpasm_quic_config_init(config) (M4 step 4a-2): checks a configuration, normalizes it in place (the
    /// defaults filled) and fills its Memory.</summary>
    /// <param name="config">The configuration.</param>
    /// <returns>0, or -1 for what httpasm.h lists as refused.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_config_init")]
    internal static partial int QuicConfigInit(QuicConfig* config);

    /// <summary>int httpasm_quic_connect(c, config, memory, length, path, tls, now): a client connection started, its first
    /// flight queued.</summary>
    /// <param name="connection">The connection's HTTPASM_QUIC_CONNECTION_SIZE octets (16-aligned).</param>
    /// <param name="config">An initialized client configuration, kept by pointer while the connection lives.</param>
    /// <param name="memory">The connection's memory (config->memory octets at least), kept likewise.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="path">The path (copied).</param>
    /// <param name="tls">TLS's client options, or null.</param>
    /// <param name="now">Now, microseconds.</param>
    /// <returns>0, or -1 (nothing started).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_connect")]
    internal static partial int QuicConnect(byte* connection, QuicConfig* config, byte* memory, nuint length, QuicPath* path,
        TlsClientOptions* tls, ulong now);

    /// <summary>int httpasm_quic_accept(c, config, memory, length, datagram, size, path, ecn, now): a server connection
    /// from a client's first datagram, which it then takes.</summary>
    /// <param name="connection">The connection's octets (16-aligned).</param>
    /// <param name="config">An initialized server configuration, kept by pointer while the connection lives.</param>
    /// <param name="memory">The connection's memory, kept likewise.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="datagram">The datagram (its packets opened in place).</param>
    /// <param name="size">Its octets.</param>
    /// <param name="path">The path it came on (copied).</param>
    /// <param name="ecn">(5b) The datagram's ECN mark (HTTPASM_QUIC_ECN_*): its packets count it as a receive's do.</param>
    /// <param name="now">Now, microseconds.</param>
    /// <returns>0 (under way), -1 (no connection: drop it, or answer with Version Negotiation or a Retry), -2 (started
    /// and already closing), -3 (no connection until the client proves its address: answer with a Retry; with
    /// <see cref="QuicApi.CfRetry"/> alone).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_accept")]
    internal static partial int QuicAccept(byte* connection, QuicConfig* config, byte* memory, nuint length, byte* datagram,
        nuint size, QuicPath* path, uint ecn, ulong now);

    /// <summary>int64_t httpasm_quic_receive(c, datagram, size, path, ecn, now, events, capacity).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="datagram">The datagram (opened in place: events may point into it).</param>
    /// <param name="size">Its octets.</param>
    /// <param name="path">The path it came on.</param>
    /// <param name="ecn">Its ECN codepoint.</param>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="events">Receives the events.</param>
    /// <param name="capacity">Their room (HTTPASM_QUIC_EVENTS_MIN at least).</param>
    /// <returns>The events written, or -1 when the connection is closed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_receive")]
    internal static partial long QuicReceive(byte* connection, byte* datagram, nuint size, QuicPath* path, uint ecn, ulong now,
        QuicEvent* events, nuint capacity);

    /// <summary>int64_t httpasm_quic_send(c, out, capacity, now, burst).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="output">Receives the burst's datagrams, back to back.</param>
    /// <param name="capacity">The room (1,200 octets a datagram).</param>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="burst">Receives how the octets split into datagrams (null: not described).</param>
    /// <returns>The octets written (0: nothing due), or -1 when closed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_send")]
    internal static partial long QuicSend(byte* connection, byte* output, nuint capacity, ulong now, QuicBurst* burst);

    /// <summary>uint64_t httpasm_quic_deadline(c).</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>When httpasm_quic_expire is next due, or ulong.MaxValue for never.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_deadline")]
    internal static partial ulong QuicDeadline(byte* connection);

    /// <summary>int64_t httpasm_quic_expire(c, now, events, capacity).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="events">Receives the events.</param>
    /// <param name="capacity">Their room.</param>
    /// <returns>The events written, or -1 when closed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_expire")]
    internal static partial long QuicExpire(byte* connection, ulong now, QuicEvent* events, nuint capacity);

    /// <summary>int httpasm_quic_close(c, error, application, reason, length).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="error">The error code (below 2^62).</param>
    /// <param name="application">Non-zero: an application's error.</param>
    /// <param name="reason">The reason phrase, or null.</param>
    /// <param name="length">Its octets (512 kept at most).</param>
    /// <returns>0, or -1 when closing or closed already or for an error of 2^62 or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_close")]
    internal static partial int QuicClose(byte* connection, ulong error, int application, byte* reason, nuint length);

    /// <summary>int httpasm_quic_state(c).</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>HTTPASM_QUIC_STATE_*.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_state")]
    internal static partial int QuicState(byte* connection);

    /// <summary>size_t httpasm_quic_scid(c, &amp;cid).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="cid">Receives a pointer to our connection ID (inside the connection).</param>
    /// <returns>Its octets.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_scid")]
    internal static partial nuint QuicScid(byte* connection, byte** cid);

    /// <summary>int64_t httpasm_quic_session_save(c, index, out, capacity).</summary>
    /// <param name="connection">A client's connection.</param>
    /// <param name="index">The ticket's index, below a SESSION event's count.</param>
    /// <param name="output">Receives the session.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>Its octets, or -1 (no such ticket, a server's connection, no room).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_session_save")]
    internal static partial long QuicSessionSave(byte* connection, nuint index, byte* output, nuint capacity);

    /// <summary>int64_t httpasm_quic_send_retry(config, received, path, now, out, capacity).</summary>
    /// <param name="config">A server's initialized configuration with a token key.</param>
    /// <param name="received">The client's first packet's header.</param>
    /// <param name="path">The path the datagram came on.</param>
    /// <param name="now">Now, microseconds.</param>
    /// <param name="output">Receives the Retry.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>Its octets, or -1 (send nothing).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_send_retry")]
    internal static partial long QuicSendRetry(QuicConfig* config, QuicHeaderView* received, QuicPath* path, ulong now,
        byte* output, nuint capacity);

    /// <summary>(M4 step 12a) int64_t httpasm_quic_send_refusal(config, received, out, capacity): a server's stateless
    /// refusal of a new connection - an Initial with CONNECTION_CLOSE, CONNECTION_REFUSED (RFC 9000 5.2.2-5).</summary>
    /// <param name="config">A server's initialized configuration.</param>
    /// <param name="received">The client's first packet's header.</param>
    /// <param name="output">Receives the refusal.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>Its octets, or -1 (send nothing).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_send_refusal")]
    internal static partial long QuicSendRefusal(QuicConfig* config, QuicHeaderView* received, byte* output, nuint capacity);

    /// <summary>int httpasm_quic_set_token(c, token, length).</summary>
    /// <param name="connection">A client's connection that has not sent yet.</param>
    /// <param name="token">A NEW_TOKEN's token.</param>
    /// <param name="length">Its octets (1,024 at most).</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_set_token")]
    internal static partial int QuicSetToken(byte* connection, byte* token, nuint length);

    /// <summary>int64_t httpasm_quic_stream_open(c, unidirectional) (4b): a stream of ours.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="unidirectional">Non-zero: unidirectional.</param>
    /// <returns>Its ID, or -1 (the peer's limit, no slot, closing).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stream_open")]
    internal static partial long QuicStreamOpen(byte* connection, int unidirectional);

    /// <summary>int httpasm_quic_stream_write(c, stream, data, length, fin) (4b): data referenced until ACKED.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="data">The octets (kept by pointer until acknowledged).</param>
    /// <param name="length">Their count.</param>
    /// <param name="fin">Non-zero: the stream's FIN after them.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stream_write")]
    internal static partial int QuicStreamWrite(byte* connection, ulong stream, byte* data, nuint length, int fin);

    /// <summary>int httpasm_quic_stream_consumed(c, stream, octets) (4b): opens flow control.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="octets">The octets consumed now.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stream_consumed")]
    internal static partial int QuicStreamConsumed(byte* connection, ulong stream, ulong octets);

    /// <summary>int httpasm_quic_stream_reset(c, stream, error) (4b): RESET_STREAM.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="error">The application error.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stream_reset")]
    internal static partial int QuicStreamReset(byte* connection, ulong stream, ulong error);

    /// <summary>int httpasm_quic_stream_stop(c, stream, error) (4b): STOP_SENDING.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="error">The application error.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stream_stop")]
    internal static partial int QuicStreamStop(byte* connection, ulong stream, ulong error);

    /// <summary>int httpasm_quic_stream_priority(c, stream, urgency) (4b).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="stream">The stream, or HTTPASM_QUIC_DATAGRAMS.</param>
    /// <param name="urgency">0-7.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stream_priority")]
    internal static partial int QuicStreamPriority(byte* connection, ulong stream, uint urgency);

    /// <summary>int64_t httpasm_quic_datagram_send(c, data, length) (4b): copied into the queue.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="data">The payload.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>Its number, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_datagram_send")]
    internal static partial long QuicDatagramSend(byte* connection, byte* data, nuint length);

    /// <summary>int httpasm_quic_probe(c, path, now) (4c): a client validates a path without moving to it.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="path">The path (copied).</param>
    /// <param name="now">Now, microseconds: the validation's timers start from it.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_probe")]
    internal static partial int QuicProbe(byte* connection, QuicPath* path, ulong now);

    /// <summary>int httpasm_quic_migrate(c, path, now) (4c): a client moves to a path.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="path">The path (copied).</param>
    /// <param name="now">Now, microseconds: a validation it starts is timed from it.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_migrate")]
    internal static partial int QuicMigrate(byte* connection, QuicPath* path, ulong now);

    /// <summary>size_t httpasm_quic_max_datagram(c) (4c): the active path's PLPMTU.</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>The octets.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_max_datagram")]
    internal static partial nuint QuicMaxDatagram(byte* connection);

    /// <summary>(M5's client, C4a) uint64_t httpasm_quic_streams_left(c, unidirectional): how many streams of ours may open
    /// now - the peer's limit's rest, or the free slots when fewer; 0 once closing.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="unidirectional">0 for bidirectional streams.</param>
    /// <returns>The count.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_streams_left")]
    internal static partial ulong QuicStreamsLeft(byte* connection, int unidirectional);

    /// <summary>(M5's client, C4a) int64_t httpasm_quic_stream_detach(c, stream, copy, capacity): the octets written and not
    /// acknowledged copied into <paramref name="copy"/>, which the stream reads from then on; every buffer written before is
    /// the caller's again.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="copy">Where they are kept (the stream's until acknowledged), or null to count them alone.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The octets not acknowledged, or -1 (nothing changed).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_stream_detach")]
    internal static partial long QuicStreamDetach(byte* connection, ulong stream, byte* copy, nuint capacity);

    /// <summary>(M5's client, C4a) uint64_t httpasm_quic_idle_timeout(c): the idle timeout in force, microseconds (0:
    /// none).</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>The timeout.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_idle_timeout")]
    internal static partial ulong QuicIdleTimeout(byte* connection);

    /// <summary>(M5's client, C4a) int httpasm_quic_config_h3_client(config, tls): an HTTP/3 client's configuration with the
    /// library's own choices, initialized.</summary>
    /// <param name="config">The configuration, written whole.</param>
    /// <param name="tls">Its TLS configuration, a QUIC client's (kept by pointer).</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_config_h3_client")]
    internal static partial int QuicConfigH3Client(QuicConfig* config, TlsClientConfig* tls);

    /// <summary>int httpasm_quic_update_keys(c, now) (4d): our key update (RFC 9001 6) - refused (-1) until the handshake
    /// is confirmed, a packet of the current generation was acknowledged and three PTOs passed since, and while the
    /// previous generation is still read.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="now">Now, microseconds: compared with the earliest time the update may go.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_update_keys")]
    internal static partial int QuicUpdateKeys(byte* connection, ulong now);

    /// <summary>int httpasm_quic_ping(c) (4d): a PING owed in the next 1-RTT packet (RFC 9000 10.1.1, 10.1.2).</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>0, or -1 when not connected.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_ping")]
    internal static partial int QuicPing(byte* connection);

    /// <summary>void httpasm_quic_wipe(c): its secrets wiped, the connection left closed.</summary>
    /// <param name="connection">The connection.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_wipe")]
    internal static partial void QuicWipe(byte* connection);

    /// <summary>(M5's client, C4g) void *httpasm_quic_room(context, memory, octets): the heap as an httpasm_quic_room_fn.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="memory">What goes back, or null.</param>
    /// <param name="octets">What is asked for, or 0.</param>
    /// <returns>The memory, or null when there is none; nothing that means anything where memory went back.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_room")]
    internal static partial void* QuicRoom(void* context, void* memory, nuint octets);
}

/// <summary>httpasm_address (httpasm.h; httpasm_quic_address of M4 step 4a-2 until 2026-12-18, when the owner's "one
/// address type everywhere" made it the library's one address), 24 octets: the family (2 AF_INET, 10 AF_INET6), the
/// port in host order, the IPv6 scope, the octets in network order (IPv4's in the first four). The QUIC paths, the TCP
/// and QUIC clients, the upstream members, httpasm_exchange_peer and the servers' tls_select take it.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmAddress
{
    /// <summary>2 (AF_INET) or 10 (AF_INET6).</summary>
    public ushort Family;

    /// <summary>The port, host order.</summary>
    public ushort Port;

    /// <summary>The IPv6 scope.</summary>
    public uint ScopeId;

    /// <summary>The address, network order.</summary>
    public fixed byte Address[16];

    /// <summary>An IPv4 or IPv6 address with its port, as the library takes it (an IPv6 address's scope kept).</summary>
    /// <param name="address">The address.</param>
    /// <param name="port">The port, host order.</param>
    /// <returns>The address.</returns>
    /// <exception cref="ArgumentException">Neither IPv4 nor IPv6.</exception>
    public static HttpAsmAddress From(IPAddress address, int port)
    {
        var native = new HttpAsmAddress { Port = (ushort)port };
        switch (address.AddressFamily)
        {
            case AddressFamily.InterNetwork:
                native.Family = 2;
                address.TryWriteBytes(new Span<byte>(native.Address, 4), out _);
                break;
            case AddressFamily.InterNetworkV6:
                native.Family = 10;
                native.ScopeId = (uint)address.ScopeId;
                address.TryWriteBytes(new Span<byte>(native.Address, 16), out _);
                break;
            default:
                throw new ArgumentException($"{address} is neither IPv4 nor IPv6", nameof(address));
        }
        return native;
    }

    /// <summary>An IPv4 address given as the tests' older code holds one - a uint whose memory order is network order
    /// (127.0.0.1 is 0x0100007F) - with a port.</summary>
    /// <param name="network">The address, network byte order.</param>
    /// <param name="port">The port.</param>
    /// <returns>The address.</returns>
    public static HttpAsmAddress FromIpv4(uint network, int port)
    {
        var native = new HttpAsmAddress { Family = 2, Port = (ushort)port };
        *(uint*)native.Address = network;   // (the fixed buffer is addressable in place: the struct is a local)
        return native;
    }

    /// <summary>127.0.0.1 with a port: where the tests' servers listen over IPv4.</summary>
    /// <param name="port">The port.</param>
    /// <returns>The address.</returns>
    public static HttpAsmAddress Loopback(int port) => From(IPAddress.Loopback, port);

    /// <summary>::1 with a port: where the tests' servers listen over IPv6.</summary>
    /// <param name="port">The port.</param>
    /// <returns>The address.</returns>
    public static HttpAsmAddress Loopback6(int port) => From(IPAddress.IPv6Loopback, port);

    /// <summary>The address as .NET's: the family's octets, an IPv6 one's scope, the port.</summary>
    /// <returns>The endpoint.</returns>
    /// <exception cref="InvalidOperationException">The family is neither AF_INET nor AF_INET6.</exception>
    public readonly IPEndPoint ToEndPoint()
    {
        fixed (byte* octets = Address)
        {
            return Family switch
            {
                2 => new IPEndPoint(new IPAddress(new ReadOnlySpan<byte>(octets, 4)), Port),
                10 => new IPEndPoint(new IPAddress(new ReadOnlySpan<byte>(octets, 16), ScopeId), Port),
                _ => throw new InvalidOperationException($"family {Family}"),
            };
        }
    }
}

/// <summary>httpasm_quic_path (httpasm.h, M4 step 4a-2), 48 octets: the local and the remote address.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct QuicPath
{
    /// <summary>Ours.</summary>
    public HttpAsmAddress Local;

    /// <summary>The peer's.</summary>
    public HttpAsmAddress Remote;
}

/// <summary>httpasm_quic_config (httpasm.h, M4 step 4a-2; 4b's stream fields; 4c's IDs, MTU and steering; 5d's Careful
/// Resume, 7c's application context, M4 step 12a's NEW_TOKEN claims register), 472 octets: what a role's connections
/// share, kept by pointer while they live; (M5's client, C4g) then the room for what comes out of order, (C4h) and what a stream's window may
/// grow to: 496.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicConfig
{
    /// <summary>HTTPASM_QUIC_CF_*.</summary>
    public uint Flags;

    /// <summary>Our connection IDs' octets, 1-20 (0: 8).</summary>
    public uint CidLength;

    /// <summary>A server's TLS configuration (HTTPASM_TLS_QUIC), initialized.</summary>
    public TlsServerConfig* TlsServer;

    /// <summary>A client's.</summary>
    public TlsClientConfig* TlsClient;

    /// <summary>Our transport parameters (the connection adds its IDs, version_information and a server's reset
    /// token).</summary>
    public QuicParams Params;

    /// <summary>Our versions in preference order, 0-ended.</summary>
    public fixed uint Versions[4];

    /// <summary>A client's first flight's version (0: 1).</summary>
    public uint Version;

    /// <summary>(4c) Our connection IDs the peer may use at once (0: 4; 8 at most, and the peer's limit).</summary>
    public uint Ids;

    /// <summary>The random source (an httpasm_tls_random_fn).</summary>
    public delegate* unmanaged<void*, byte*, nuint, int> Random;

    /// <summary>Its context.</summary>
    public void* RandomContext;

    /// <summary>A server's 32-octet stateless reset key.</summary>
    public byte* ResetKey;

    /// <summary>A server's address token key, or null.</summary>
    public AesGcmKey* TokenKey;

    /// <summary>A NEW_TOKEN token's life, microseconds (0: a day).</summary>
    public ulong TokenLifetime;

    /// <summary>A Retry token's life, microseconds (0: 10 s).</summary>
    public ulong RetryLifetime;

    /// <summary>Out-of-order CRYPTO octets kept per level (0: 4,096).</summary>
    public uint CryptoRoom;

    /// <summary>(4b) Our own streams open at once (0: 16).</summary>
    public uint Streams;

    /// <summary>(4b) The writes a stream keeps until acknowledged (0: 8; 4,096 at most).</summary>
    public uint Segments;

    /// <summary>(4b) The reassembly pool's octets in the connection's own memory, in blocks of 256 (0: 32,768; 64 MiB at most).</summary>
    public uint Reassembly;

    /// <summary>(4b) The DATAGRAM queue's octets (0: 4,096 when the parameters take DATAGRAM frames, else none).</summary>
    public uint DatagramRoom;

    /// <summary>(4c) The local link's MTU, IP octets (0: 1,500; 1,228 keeps IPv4 datagrams at 1,200).</summary>
    public uint Mtu;

    /// <summary>Out: a connection's memory, octets.</summary>
    public ulong Memory;

    /// <summary>(4c) Worker steering's secret odd multiplier M (0: none).</summary>
    public uint Steer;

    /// <summary>(4c) S: an ID names worker (f x M) mod 2^32 >> S.</summary>
    public ushort SteerShift;

    /// <summary>(4c) This configuration's worker.</summary>
    public ushort Worker;

    /// <summary>Out (4c): M's inverse mod 2^32.</summary>
    public uint SteerInverse;

    /// <summary>(5b) The congestion controller, HTTPASM_QUIC_CC_* (0: the default; config_init writes the one it stands
    /// for).</summary>
    public uint Cc;

    /// <summary>(5c) The slow start, HTTPASM_QUIC_SLOW_START_* (0: the controller's own - HyStart++ for CUBIC, the standard
    /// one for NewReno; config_init writes the one it stands for).</summary>
    public uint SlowStart;

    /// <summary>(5e) The Application space's packets in flight at once - the records a connection keeps of them (0: 256;
    /// 16 to 65,536): the window's ceiling in packets, whatever the controller. It fills C's padding after the slow start:
    /// the pointer after it stays 8-aligned.</summary>
    public uint Flight;

    /// <summary>(5d) A server's Careful Resume claims register (with <see cref="QuicApi.CfResume"/>): an
    /// httpasm_tls13_replay filter, its clock the connections' now in milliseconds - one connection at a time per client and
    /// server address resumes (RFC 9959 3.2-6.2.1), each claim held two to four of its tolerances.</summary>
    public Replay* ResumeClaims;

    /// <summary>(5d) How long an observation stays usable, microseconds (0: five minutes; config_init writes it).</summary>
    public ulong ResumeLifetime;

    /// <summary>(5d) The resumed window's octets at most (0: no bound but half the observation).</summary>
    public ulong ResumeMaxJump;

    /// <summary>(M4 step 7c) A server's application part of the early-data context (HTTP/3's settings), appended by each
    /// accept to the parameters and versions whose hash the tickets carry: 0-RTT only under the same one. Kept by
    /// pointer.</summary>
    public byte* Context;

    /// <summary>(7c) <see cref="Context"/>'s octets (0: none; <see cref="QuicApi.ContextMax"/> at most).</summary>
    public uint ContextLength;

    /// <summary>Zero (unread: the struct's 8-octet alignment).</summary>
    public uint Reserved0;

    /// <summary>(M4 step 12a) A server's NEW_TOKEN claims register (optional): an httpasm_tls13_replay filter, its clock the
    /// connections' now in milliseconds - each token that validates is claimed as of its making, so it validates once (RFC
    /// 9000 8.1.4-5#3); null: no register.</summary>
    public Replay* TokenClaims;

    /// <summary>(M5's client, C4g) Memory for stream data that waits past <see cref="Reassembly"/>'s octets, an httpasm_quic_room_fn: null
    /// for none (what finds no place is dropped, unacknowledged), <see cref="RoomContext"/> its first argument.</summary>
    public delegate* unmanaged<void*, void*, nuint, void*> Room;

    /// <summary>(C4g) <see cref="Room"/>'s context.</summary>
    public void* RoomContext;

    /// <summary>(M5's client, C4h) window_most: the octets a stream's receive window may grow to while its reader waits for it (0: it does not
    /// grow).</summary>
    public ulong WindowMost;
}

/// <summary>httpasm_quic_event (httpasm.h, M4 step 4a-2), 40 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicEvent
{
    /// <summary>HTTPASM_QUIC_EVENT_*.</summary>
    public uint Kind;

    /// <summary>HTTPASM_QUIC_EF_*.</summary>
    public uint Flags;

    /// <summary>The first value (CONNECTED's version, CLOSED's error, SESSION's count).</summary>
    public ulong A;

    /// <summary>The second (CLOSED's frame type).</summary>
    public ulong B;

    /// <summary>The octets (the protocol, the peer's reason, a token): into the connection or the datagram.</summary>
    public byte* Data;

    /// <summary>Their count.</summary>
    public ulong Length;
}

/// <summary>httpasm_quic_burst (httpasm.h, M4 step 4a-2), 48 octets: how httpasm_quic_send's octets split into
/// datagrams.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicBurst
{
    /// <summary>Each datagram's octets (UDP_SEGMENT), the last one's perhaps fewer.</summary>
    public ulong Size;

    /// <summary>The datagrams.</summary>
    public ulong Count;

    /// <summary>The octets in all.</summary>
    public ulong Length;

    /// <summary>(5b) The ECN codepoint to set on its datagrams (HTTPASM_QUIC_ECN_*): ECT(0) while the active path's ECN
    /// is tested or found capable, else Not-ECT.</summary>
    public uint Ecn;

    /// <summary>(4c) An IPv6 path's flow label (0 on IPv4).</summary>
    public uint FlowLabel;

    /// <summary>The path to send on (one of the connection's).</summary>
    public QuicPath* Path;

    /// <summary>The earliest time to send, microseconds: the call's now (5b: the pacer holds back what may not go
    /// yet instead).</summary>
    public ulong Release;
}

/// <summary>
/// httpasm_quic_frame (httpasm.h, M4 step 4a): one frame as httpasm_quic_frame_read found it, 80 octets. Which field holds
/// what depends on the type (the header's table): integers in V1..V4, the octets field in Data/Length, ACK_ECN's counts
/// in Ecn.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicFrame
{
    /// <summary>The type as read (STREAM with its OFF/LEN/FIN bits, ACK or ACK_ECN...).</summary>
    public ulong Type;

    /// <summary>The first integer field.</summary>
    public ulong V1;

    /// <summary>The second integer field.</summary>
    public ulong V2;

    /// <summary>The third integer field.</summary>
    public ulong V3;

    /// <summary>The fourth integer field.</summary>
    public ulong V4;

    /// <summary>The octets field, into the payload read (null when the frame has none).</summary>
    public byte* Data;

    /// <summary>The octets field's length.</summary>
    public ulong Length;

    /// <summary>ACK_ECN's ECT(0), ECT(1) and ECN-CE counts.</summary>
    public fixed ulong Ecn[3];
}

/// <summary>
/// httpasm_quic_params (httpasm.h, M4 step 4a): the transport parameters as values, 272 octets; <see cref="Present"/>'s
/// bit n for identifier n up to 0x20, bit 33 for grease_quic_bit.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicParams
{
    /// <summary>max_idle_timeout (0x01), milliseconds.</summary>
    public ulong MaxIdleTimeout;

    /// <summary>max_udp_payload_size (0x03).</summary>
    public ulong MaxUdpPayloadSize;

    /// <summary>initial_max_data (0x04).</summary>
    public ulong InitialMaxData;

    /// <summary>initial_max_stream_data_bidi_local (0x05).</summary>
    public ulong InitialMaxStreamDataBidiLocal;

    /// <summary>initial_max_stream_data_bidi_remote (0x06).</summary>
    public ulong InitialMaxStreamDataBidiRemote;

    /// <summary>initial_max_stream_data_uni (0x07).</summary>
    public ulong InitialMaxStreamDataUni;

    /// <summary>initial_max_streams_bidi (0x08).</summary>
    public ulong InitialMaxStreamsBidi;

    /// <summary>initial_max_streams_uni (0x09).</summary>
    public ulong InitialMaxStreamsUni;

    /// <summary>ack_delay_exponent (0x0a).</summary>
    public ulong AckDelayExponent;

    /// <summary>max_ack_delay (0x0b), milliseconds.</summary>
    public ulong MaxAckDelay;

    /// <summary>active_connection_id_limit (0x0e).</summary>
    public ulong ActiveConnectionIdLimit;

    /// <summary>max_datagram_frame_size (0x20).</summary>
    public ulong MaxDatagramFrameSize;

    /// <summary>The parameters that came (read) or go (written).</summary>
    public ulong Present;

    /// <summary>Written only: a reserved parameter's identifier (31N + 27), 0 for none.</summary>
    public ulong ReservedId;

    /// <summary>version_information's Available Versions, 4-octet network-order words.</summary>
    public byte* AvailableVersions;

    /// <summary>How many.</summary>
    public uint AvailableCount;

    /// <summary>version_information's Chosen Version.</summary>
    public uint ChosenVersion;

    /// <summary>original_destination_connection_id's octets.</summary>
    public byte OriginalDcidLength;

    /// <summary>initial_source_connection_id's octets.</summary>
    public byte InitialScidLength;

    /// <summary>retry_source_connection_id's octets.</summary>
    public byte RetryScidLength;

    /// <summary>preferred_address's connection ID's octets.</summary>
    public byte PreferredCidLength;

    /// <summary>preferred_address's IPv4 port, host order.</summary>
    public ushort PreferredIpv4Port;

    /// <summary>preferred_address's IPv6 port, host order.</summary>
    public ushort PreferredIpv6Port;

    /// <summary>original_destination_connection_id (0x00).</summary>
    public fixed byte OriginalDcid[20];

    /// <summary>initial_source_connection_id (0x0f).</summary>
    public fixed byte InitialScid[20];

    /// <summary>retry_source_connection_id (0x10).</summary>
    public fixed byte RetryScid[20];

    /// <summary>stateless_reset_token (0x02).</summary>
    public fixed byte StatelessResetToken[16];

    /// <summary>preferred_address's IPv4 address, network order.</summary>
    public fixed byte PreferredIpv4[4];

    /// <summary>preferred_address's IPv6 address.</summary>
    public fixed byte PreferredIpv6[16];

    /// <summary>preferred_address's connection ID.</summary>
    public fixed byte PreferredCid[20];

    /// <summary>preferred_address's stateless reset token.</summary>
    public fixed byte PreferredToken[16];

    /// <summary>To a multiple of 8.</summary>
    public fixed byte Padding[4];
}

/// <summary>
/// httpasm_quic_header_view (httpasm.h, M4 step 4a): a packet's unprotected header fields, 56 octets; its pointers into
/// the datagram read.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicHeaderView
{
    /// <summary>A long header's Version (0: Version Negotiation); 0 for a short header.</summary>
    public uint Version;

    /// <summary>HTTPASM_QUIC_PACKET_*: 0 Initial, 1 0-RTT, 2 Handshake, 3 1-RTT, 4 Retry, 5 Version Negotiation, 6 unknown.</summary>
    public byte Type;

    /// <summary>The first octet as received.</summary>
    public byte First;

    /// <summary>The Destination Connection ID's octets.</summary>
    public byte DcidLength;

    /// <summary>The Source Connection ID's octets (0 for a short header).</summary>
    public byte ScidLength;

    /// <summary>The Destination Connection ID.</summary>
    public byte* Dcid;

    /// <summary>The Source Connection ID.</summary>
    public byte* Scid;

    /// <summary>An Initial's or a Retry's token (null when none).</summary>
    public byte* Token;

    /// <summary>Its octets.</summary>
    public ulong TokenLength;

    /// <summary>This packet's octets in the datagram.</summary>
    public ulong Length;

    /// <summary>The packet number's offset.</summary>
    public ulong PnOffset;
}

/// <summary>
/// httpasm_quic_seal_item (httpasm.h, M4 step 10; struct id 96): one packet of a burst for httpasm_quic_seals, 24
/// octets - the packet, its header's and its payload's octets, its full number.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct QuicSealItem
{
    /// <summary>The packet: its header, unprotected (the packet number's octets last), its payload, then the tag's 16
    /// octets of room.</summary>
    public byte* Packet;

    /// <summary>The header's octets.</summary>
    public uint HeaderLength;

    /// <summary>The payload's octets, sealed in place.</summary>
    public uint PayloadLength;

    /// <summary>The full packet number (the nonce's).</summary>
    public ulong Pn;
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
