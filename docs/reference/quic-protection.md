# QUIC: integers and packet protection

QUIC's integers and packet protection (M4 step 2): the variable-length integers every frame uses (RFC 9000 16), packet numbers on the wire (RFC 9000 17.1, A.2, A.3), and the protection of packets (RFC 9001 5, 6; QUIC version 2's constants, RFC 9369 3.3): the keys a version derives from a TLS secret, header protection one packet or a burst at a time, sealing and opening in place, the key update, the Retry integrity tag, and the tokens a server hands out (stateless reset tokens, address-validation tokens). The QUIC transport is built on these; they are usable alone (tests, another stack's own transport).

**In this section:** [`httpasm_quic_varint_read`](#httpasm_quic_varint_read) · [`httpasm_quic_varint_size`](#httpasm_quic_varint_size) · [`httpasm_quic_varint_write`](#httpasm_quic_varint_write) · [`httpasm_quic_pn_length`](#httpasm_quic_pn_length) · [`httpasm_quic_pn_decode`](#httpasm_quic_pn_decode) · [`httpasm_quic_key`](#httpasm_quic_key) · [`httpasm_quic_initial_secrets`](#httpasm_quic_initial_secrets) · [`httpasm_quic_key_init`](#httpasm_quic_key_init) · [`httpasm_quic_key_update`](#httpasm_quic_key_update) · [`httpasm_quic_hp_mask`](#httpasm_quic_hp_mask) · [`httpasm_quic_hp_masks`](#httpasm_quic_hp_masks) · [`httpasm_quic_seal`](#httpasm_quic_seal) · [`httpasm_quic_seal_item`](#httpasm_quic_seal_item) · [`httpasm_quic_seals`](#httpasm_quic_seals) · [`httpasm_quic_unprotect_ct`](#httpasm_quic_unprotect_ct) · [`httpasm_quic_open_ct`](#httpasm_quic_open_ct) · [`httpasm_quic_unprotect`](#httpasm_quic_unprotect) · [`httpasm_quic_open`](#httpasm_quic_open) · [`httpasm_quic_retry_tag`](#httpasm_quic_retry_tag) · [`httpasm_quic_retry_verify`](#httpasm_quic_retry_verify) · [`httpasm_quic_reset_token`](#httpasm_quic_reset_token) · [`httpasm_quic_reset_token_equal`](#httpasm_quic_reset_token_equal) · [`httpasm_quic_token_seal`](#httpasm_quic_token_seal) · [`httpasm_quic_token_open`](#httpasm_quic_token_open)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_QUIC_V1     0x00000001u     /* QUIC version 1 (RFC 9000) */
#define HTTPASM_QUIC_V2     0x6b3343cfu     /* QUIC version 2 (RFC 9369) */
#define HTTPASM_QUIC_SAMPLE 16              /* header protection's sample (RFC 9001 5.4.2) */
#define HTTPASM_QUIC_MASK   5               /* a mask's octets: the first octet's, then four for
                                             * the packet number */
```

<a id="httpasm_quic_varint_read"></a>

### `httpasm_quic_varint_read`

```c
/* The variable-length integer at in[0..length) (RFC 9000 16): *value gets it, and the return is
 * the octets it took - 1, 2, 4 or 8, as its first octet's two high bits say. Any of the four
 * lengths is accepted for any value (16: values "do not need to be encoded on the minimum
 * number of bytes"; a frame type must be, which the frame parser checks from the length).
 * Returns 0, *value untouched, when in[0..length) ends before the encoding does. */
int64_t httpasm_quic_varint_read(const uint8_t *in, size_t length, uint64_t *value);
```

<a id="httpasm_quic_varint_size"></a>

### `httpasm_quic_varint_size`

```c
/* The octets of value's shortest encoding: 1 (up to 63), 2 (16,383), 4 (2^30 - 1) or 8
 * (2^62 - 1); 0 past 2^62 - 1, which no encoding holds. */
size_t httpasm_quic_varint_size(uint64_t value);
```

<a id="httpasm_quic_varint_write"></a>

### `httpasm_quic_varint_write`

```c
/* Writes value's shortest encoding to out[0..capacity) and returns its octets; 0 (nothing
 * written) past 2^62 - 1 or when it does not fit. */
size_t httpasm_quic_varint_write(uint8_t *out, size_t capacity, uint64_t value);
```

<a id="httpasm_quic_pn_length"></a>

### `httpasm_quic_pn_length`

```c
/* How many octets (1 to 4) to send packet number `full` with, given the largest number the peer
 * acknowledged in its space (-1: none yet): the whole number while nothing is acknowledged
 * (RFC 9000 17.1: "not to be truncated"), else enough for "more than twice as large a range as
 * the difference" (17.1's MUST: one octet more than Appendix A.2's sample gives when the
 * difference is a power of two). 4 at most; full must exceed largest_acked. (M4 step 12a) The
 * library's own connections do not use it: they send every number in 4 octets, so that nothing
 * about a packet's construction reveals the number or its encoded size (RFC 9001 9.5-2) - this
 * shortest encoding is for a caller that builds its own packets and accepts that. */
size_t httpasm_quic_pn_length(uint64_t full, int64_t largest_acked);
```

<a id="httpasm_quic_pn_decode"></a>

### `httpasm_quic_pn_decode`

```c
/* The full packet number from the `octets` (1 to 4) a packet carried, `truncated`, given the
 * largest number processed in its space (-1: none): RFC 9000 A.3, the candidate closest to
 * largest + 1, within 0 .. 2^62 - 1. Branch-free. One rule past A.3's sample: at the space's very
 * top (largest 2^62 - 1) A.3 can answer 2^62 or more, which no packet number is (RFC 9000 12.3);
 * such an answer steps down a window. */
uint64_t httpasm_quic_pn_decode(int64_t largest, uint64_t truncated, size_t octets);
```

<a id="httpasm_quic_key"></a>

### `httpasm_quic_key`

```c
/* One direction's packet protection at one encryption level (1,568 octets): the suite, the
 * version whose labels made it, the counts of packets sealed (the AES suites may seal 2^23 under
 * one key: RFC 9001 6.6) and of packets that failed to open (carried across key updates: the
 * integrity limit counts every key of a connection), the AEAD's IV, its key, and the header
 * protection key. Its octets are secret: wipe it when done (explicit_bzero). Best 16-aligned. */
typedef struct httpasm_quic_key {
    uint32_t suite;                     /* HTTPASM_TLS_AES_128_GCM_SHA256, _AES_256_GCM_SHA384 or
                                           _CHACHA20_POLY1305_SHA256 */
    uint32_t version;                   /* HTTPASM_QUIC_V1 or _V2 */
    uint64_t sealed;
    uint64_t forged;
    uint8_t iv[12];
    uint8_t reserved[12];
    union {
        httpasm_aes_gcm_key gcm;
        uint8_t chacha20[32];
    } aead;
    union {
        httpasm_aes_key aes;
        uint8_t chacha20[32];
    } hp;
} httpasm_quic_key;
```

<a id="httpasm_quic_initial_secrets"></a>

### `httpasm_quic_initial_secrets`

```c
/* The Initial packets' secrets (RFC 9001 5.2; RFC 9369 3.3.1): HKDF-Extract under the version's
 * salt over the client's first Destination Connection ID, then "client in" and "server in"
 * (SHA-256), 32 octets each - for httpasm_quic_key_init with AES-128-GCM-SHA256. Returns 0, or
 * -1 (nothing written) for a version other than 1 or 2 or a CID over 20 octets. */
int httpasm_quic_initial_secrets(uint32_t version, const uint8_t *dcid, size_t dcid_length,
                                 uint8_t client[32], uint8_t server[32]);
```

<a id="httpasm_quic_key_init"></a>

### `httpasm_quic_key_init`

```c
/* A packet protection key from a TLS secret (the suite hash's length: 32 octets, or 48 for
 * AES-256-GCM-SHA384) under `version`'s labels (RFC 9001 5.1: "quic key", "quic iv", "quic hp";
 * v2's "quicv2 ..."): the AEAD key and IV and the header protection key, made ready; both
 * counts 0. Returns 0, or -1 for an unknown version or suite (the key then all zeros). */
int httpasm_quic_key_init(httpasm_quic_key *key, uint32_t version, int suite,
                          const uint8_t *secret);
```

<a id="httpasm_quic_key_update"></a>

### `httpasm_quic_key_update`

```c
/* The key update (RFC 9001 6.1): next_secret = HKDF-Expand-Label(secret, "quic ku" - or
 * "quicv2 ku" -, "", Hash.length), next made from it with current's header protection key
 * copied unchanged (RFC 9001 6: it is never updated), its sealed count 0 and current's forged
 * count carried on. secret is current's; next_secret receives Hash.length octets. Returns 0, or
 * -1 (nothing written) for an unknown suite or version in current. RFC 9001 9.5: make the next
 * keys before they are needed, so their making does not show when an update arrives. */
int httpasm_quic_key_update(const httpasm_quic_key *current, const uint8_t *secret,
                            uint8_t *next_secret, httpasm_quic_key *next);
```

<a id="httpasm_quic_hp_mask"></a>

### `httpasm_quic_hp_mask`

```c
/* One packet's header protection mask (RFC 9001 5.4) from its 16-octet sample: AES-ECB of the
 * sample (AES suites), or ChaCha20 keyed by it (counter = its first four octets little-endian,
 * nonce = the other twelve) over five zeros. */
void httpasm_quic_hp_mask(const httpasm_quic_key *key, const uint8_t sample[HTTPASM_QUIC_SAMPLE],
                          uint8_t mask[HTTPASM_QUIC_MASK]);
```

<a id="httpasm_quic_hp_masks"></a>

### `httpasm_quic_hp_masks`

```c
/* The masks of `count` packets whose samples are at samples + i * stride (a GSO burst's packets
 * share one stride), into masks[5 * i .. 5 * i + 5): the same as count single calls, several
 * samples a pass through the cipher's rounds side by side - eight under AES, eight (AVX2) or four
 * under ChaCha20 - so a burst costs far less than its packets one at a time. Footgun: masks
 * must not overlap the samples (a later pass would read a sample an earlier one overwrote). */
void httpasm_quic_hp_masks(const httpasm_quic_key *key, const uint8_t *samples, size_t stride,
                           size_t count, uint8_t *masks);
```

<a id="httpasm_quic_seal"></a>

### `httpasm_quic_seal`

```c
/* Protects a packet in place (RFC 9001 5.3, 5.4). packet[0..header_length) is its header,
 * unprotected, the packet number's octets last (their count in the first octet's low two bits);
 * the payload, packet[header_length .. + payload_length), is encrypted in place with the header
 * as associated data and pn (the full number) in the nonce, the 16-octet tag written after it;
 * then the header protection mask covers the first octet's low four bits (long header) or five
 * (short) and the number's octets, with no time that depends on the number's length (RFC 9001
 * 9.5). Returns the packet's length (header + payload + 16); -1 (nothing changed) when the
 * header cannot hold the number, or the number's and payload's octets together are fewer than
 * 4 (no sample: pad the payload, RFC 9001 5.4.2); -2 when an AES-GCM key sealed its 2^23
 * packets (RFC 9001 6.6: update the key first). */
int64_t httpasm_quic_seal(httpasm_quic_key *key, uint8_t *packet, size_t header_length,
                          size_t payload_length, uint64_t pn);
```

<a id="httpasm_quic_seal_item"></a>

### `httpasm_quic_seal_item`

```c
/* One packet of a burst for httpasm_quic_seals (M4 step 10): httpasm_quic_seal's arguments for
 * it - the packet (its header, unprotected, the packet number's octets last; its payload; the
 * tag's 16 octets of room after it), the header's and the payload's octets, the full number. */
typedef struct httpasm_quic_seal_item {
    uint8_t *packet;
    uint32_t header_length;
    uint32_t payload_length;
    uint64_t pn;
} httpasm_quic_seal_item;
```

<a id="httpasm_quic_seals"></a>

### `httpasm_quic_seals`

```c
/* Protects count packets in place under one key, a burst at a time: what count calls of
 * httpasm_quic_seal do, octet for octet - each packet's AEAD, then the header protection masks
 * of up to 64 packets a pass, several through the cipher's rounds side by side (the masks a GSO
 * burst needs cost far less than its packets' one at a time) - and the key's sealed count grows
 * by count. Every item is checked before anything is sealed: returns -1 (nothing changed) when
 * one cannot hold its number or leaves no sample (httpasm_quic_seal's -1); -2 (nothing changed)
 * when the burst would take an AES-GCM key past its 2^23 packets (RFC 9001 6.6: update the key
 * first - judged for the burst as a whole); else 0 (count 0 included). Footgun: the items'
 * packets must not overlap (each is sealed in place). */
int64_t httpasm_quic_seals(httpasm_quic_key *key, const httpasm_quic_seal_item *items,
                           size_t count);
```

<a id="httpasm_quic_unprotect_ct"></a>

### `httpasm_quic_unprotect_ct`

```c
/* (M4 step 10e) Header protection removed for httpasm_quic_open_ct: as httpasm_quic_unprotect - the
 * first octet and the number's octets unmasked in place, the number recovered given `largest` - but
 * nothing of the mask, the number's length or its value made public: the number into *pn and its
 * octets (1 to 4) into *pn_length, both secret until httpasm_quic_open_ct's tag verified (RFC 9001
 * 9.5-1: header protection removal, packet number recovery and packet protection removal "applied
 * together without timing and other side channels"). No branch, address or loop count follows
 * them. Returns 0, or -1 (nothing changed) when the packet is too short to hold the sample (RFC 9001
 * 5.4.2: drop it). */
int httpasm_quic_unprotect_ct(const httpasm_quic_key *key, uint8_t *packet, size_t length,
                              size_t pn_offset, int64_t largest, uint64_t *pn, uint32_t *pn_length);
```

<a id="httpasm_quic_open_ct"></a>

### `httpasm_quic_open_ct`

```c
/* (M4 step 10e) Packet protection removed with nothing following the packet number's length until the
 * tag verified (RFC 9001 9.5-1): packet[0..length) is a packet whose header httpasm_quic_unprotect_ct
 * unmasked, its number pn of pn_length octets (both as it gave them) from pn_offset; the ciphertext is
 * moved, by fixed-offset loads realigned in registers, to start at packet + pn_offset + 4 - where a
 * 4-octet number's payload would - and its tag checked there, every block count and address the
 * longest number's whatever this one's is, the blocks whose presence the length decides hashed
 * whatever it is and kept or dropped by mask; only a packet whose tag verified is then decrypted (no
 * unauthenticated plaintext is ever written). On success the payload's plaintext is at packet +
 * pn_offset + 4 and its length is returned (made public only then); the octets after it, to length -
 * 13, are zeros, and the tag's last 13 octets are as they came. Returns -1 when the tag does not
 * verify - the octets from pn_offset + 4 to length - 13 are then zeros and the key's forged count one
 * more - or when the packet cannot hold its number, a sample and the tag. Measured against the
 * step-by-step pair (M4 step 10e). Footgun: the plaintext is NOT at the header's
 * end, where httpasm_quic_open leaves it. */
int64_t httpasm_quic_open_ct(httpasm_quic_key *key, uint8_t *packet, size_t length, size_t pn_offset,
                             uint32_t pn_length, uint64_t pn);
```

<a id="httpasm_quic_unprotect"></a>

### `httpasm_quic_unprotect`

```c
/* Removes header protection in place from the packet at packet[0..length) - a long header
 * packet as its Length framed it, or a short header packet (the datagram's rest) - whose packet
 * number starts at pn_offset, and recovers the number given `largest`, the largest one
 * processed in its space (-1: none; RFC 9000 A.3): *pn gets it, the first octet and the
 * number's octets are written back unmasked, and the header's length is returned, for
 * httpasm_quic_open. No branch or address depends on the mask, the number's length or its value
 * (RFC 9001 9.5); the AEAD's work in httpasm_quic_open follows the length then, at its 16-octet
 * block granularity (M4 step 2 recorded this residual - which the library's own
 * receive path avoids since M4 step 10e: it takes httpasm_quic_unprotect_ct and
 * httpasm_quic_open_ct, whose open follows nothing of the length). Returns -1 (nothing
 * changed) when the packet is too short for the sample (RFC 9001 5.4.2: drop it). The header
 * protection key does not change with key updates, so a short header's Key Phase bit, read
 * after this, picks the key for httpasm_quic_open. Footgun: decide that a packet is a duplicate
 * only after it opened (RFC 9001 9.5), never from *pn alone. */
int64_t httpasm_quic_unprotect(const httpasm_quic_key *key, uint8_t *packet, size_t length,
                               size_t pn_offset, int64_t largest, uint64_t *pn);
```

<a id="httpasm_quic_open"></a>

### `httpasm_quic_open`

```c
/* Removes packet protection in place (RFC 9001 5.3) from packet[0..length), its header
 * packet[0..header_length) unprotected by httpasm_quic_unprotect, which gave pn: the AEAD opens
 * packet[header_length .. length - 16) with the header as associated data and the tag in the
 * last 16 octets. Returns the payload's length (the plaintext at packet + header_length); -1
 * when there is no room for the tag or it does not verify - the payload's octets are then zeros
 * and key->forged grows (RFC 9001 6.6: a connection whose forged packets pass 2^52 under the
 * AES suites, or 2^36 under ChaCha20-Poly1305, across its keys, closes with AEAD_LIMIT_REACHED - a
 * connection counts them itself, every key together). */
int64_t httpasm_quic_open(httpasm_quic_key *key, uint8_t *packet, size_t header_length,
                          size_t length, uint64_t pn);
```

<a id="httpasm_quic_retry_tag"></a>

### `httpasm_quic_retry_tag`

```c
/* The Retry Integrity Tag (RFC 9001 5.8; RFC 9369 3.3.3) for a Retry packet retry[0..length)
 * (everything but the tag) answering a client whose first Destination Connection ID was odcid:
 * AES-128-GCM under the version's published key and nonce over the Retry Pseudo-Packet (ODCID
 * Length, ODCID, the packet), no plaintext. Returns 0, or -1 (nothing written) for a version
 * other than 1 or 2, an ODCID over 20 octets, or a pseudo-packet over 4,096 octets (1 + the
 * ODCID's length + length: a packet of at most 4,075 octets with a 20-octet ODCID, 4,095 with
 * an empty one; real Retries carry a token of tens of octets). */
int httpasm_quic_retry_tag(uint32_t version, const uint8_t *odcid, size_t odcid_length,
                           const uint8_t *retry, size_t length, uint8_t tag[16]);
```

<a id="httpasm_quic_retry_verify"></a>

### `httpasm_quic_retry_verify`

```c
/* Whether the Retry packet retry[0..length), its tag the last 16 octets, carries the right tag
 * for odcid (RFC 9001 5.8: a client discards one that does not). Returns 0 when it does, -1 when
 * it does not or for what httpasm_quic_retry_tag refuses; the tags are compared in constant
 * time. Footgun: a client checks it against the DCID of its own first Initial, not anything the
 * Retry says. */
int httpasm_quic_retry_verify(uint32_t version, const uint8_t *odcid, size_t odcid_length,
                              const uint8_t *retry, size_t length);
```

<a id="httpasm_quic_reset_token"></a>

### `httpasm_quic_reset_token`

```c
/* The stateless reset token of connection ID cid (RFC 9000 10.3.2): the first 16 octets of
 * HMAC-SHA-256 over the CID under the server's static key - so any instance holding the key can
 * make it again for a connection it lost. The key should be 32 random octets kept secret, the
 * same on every instance that shares the connections. */
void httpasm_quic_reset_token(const uint8_t *key, size_t key_length, const uint8_t *cid,
                              size_t cid_length, uint8_t token[16]);
```

<a id="httpasm_quic_reset_token_equal"></a>

### `httpasm_quic_reset_token_equal`

```c
/* 1 when the two 16-octet tokens are equal, else 0, in the same time whatever they hold (RFC
 * 9000 10.3.1's check of a datagram's last 16 octets against the peer's reset tokens). */
int httpasm_quic_reset_token_equal(const uint8_t a[16], const uint8_t b[16]);
```

<a id="httpasm_quic_token_seal"></a>

### `httpasm_quic_token_seal`

```c
/* An address-validation token (RFC 9000 8.1.3, 8.1.4: a Retry's, or a NEW_TOKEN frame's) into
 * out[0..capacity): the nonce, content encrypted under the server's token key with the client's
 * address as associated data (the token then proves nothing from another address), the tag.
 * The nonce must never repeat under one key (a counter, or 12 random octets). What content
 * says - when the token was made, a Retry's original DCID - is the transport's. Returns the
 * token's length, 12 + content_length + 16; -1 (nothing written) when it does not fit. out must
 * not overlap the inputs. */
int64_t httpasm_quic_token_seal(const httpasm_aes_gcm_key *key, const uint8_t nonce[12],
                                const uint8_t *address, size_t address_length,
                                const uint8_t *content, size_t content_length, uint8_t *out,
                                size_t capacity);
```

<a id="httpasm_quic_token_open"></a>

### `httpasm_quic_token_open`

```c
/* Opens a token httpasm_quic_token_seal made, presented from `address`, in place: its content is
 * then at token + 12. Returns the content's length; -1 when the token is shorter than its nonce
 * and tag or does not verify (another address, another key, altered), its content's octets then
 * zeros. */
int64_t httpasm_quic_token_open(const httpasm_aes_gcm_key *key, const uint8_t *address,
                                size_t address_length, uint8_t *token, size_t length);
```
