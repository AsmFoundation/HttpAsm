# TLS 1.2: records and key schedule

TLS 1.2's record layer and key schedule (M3 step 9a; RFC 5246 6.2.3.3, 6.3, 7.4.9, RFC 7627 4, RFC 5288 3, RFC 7905 2) under the six suites the engine speaks: ECDHE with each of TLS 1.3's AEADs, one suite per certificate kind. A TLS 1.2 record key is httpasm\_tls13\_record\_key: .suite the TLS 1.2 code, .iv AES-GCM's 4-octet salt (the rest zero) or ChaCha20-Poly1305's 12-octet IV, .limit the plaintext's octets at most (2^14; RFC 8449 4 counts a TLS 1.2 record\_size\_limit so), .sequence the next record's number. TLS 1.2 cannot rekey (the engine refuses renegotiation): a key's last record ends its connection.

**In this section:** [`httpasm_tls12_record_length`](#httpasm_tls12_record_length) · [`httpasm_tls12_record_key_init`](#httpasm_tls12_record_key_init) · [`httpasm_tls12_seal`](#httpasm_tls12_seal) · [`httpasm_tls12_open`](#httpasm_tls12_open) · [`httpasm_tls12_master_secret`](#httpasm_tls12_master_secret) · [`httpasm_tls12_finished`](#httpasm_tls12_finished) · [`httpasm_tls12_record_keys`](#httpasm_tls12_record_keys) · [`httpasm_tls_extensions`](#httpasm_tls_extensions) · [`httpasm_tls13_hello`](#httpasm_tls13_hello) · [`httpasm_tls_message`](#httpasm_tls_message) · [`httpasm_tls_extensions_read`](#httpasm_tls_extensions_read) · [`httpasm_tls13_hello_read`](#httpasm_tls13_hello_read) · [`httpasm_tls13_extensions_message_read`](#httpasm_tls13_extensions_message_read) · [`httpasm_tls13_certificate_request_read`](#httpasm_tls13_certificate_request_read) · [`httpasm_tls13_certificate_read`](#httpasm_tls13_certificate_read) · [`httpasm_tls13_certificate_entry`](#httpasm_tls13_certificate_entry) · [`httpasm_tls13_certificate_verify_read`](#httpasm_tls13_certificate_verify_read) · [`httpasm_tls13_new_session_ticket_read`](#httpasm_tls13_new_session_ticket_read) · [`httpasm_tls13_key_update_read`](#httpasm_tls13_key_update_read)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256       0xC02B  /* RFC 5289: PRF SHA-256 */
#define HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256         0xC02F
#define HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384       0xC02C  /* PRF SHA-384 */
#define HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384         0xC030
#define HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 0xCCA9  /* RFC 7905: PRF SHA-256 */
#define HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256   0xCCA8
```

```c
#define HTTPASM_TLS12_CIPHERTEXT_MAX 18432  /* 2^14 + 2048: a TLS 1.2 record's fragment at most (6.2.3) */
#define HTTPASM_TLS12_EXPLICIT_NONCE 8      /* AES-GCM's nonce_explicit in each record (RFC 5288 3) */
#define HTTPASM_TLS12_MASTER         48     /* the master secret's octets (8.1) */
#define HTTPASM_TLS12_VERIFY_DATA    12     /* a Finished's verify_data (7.4.9) */
```

<a id="httpasm_tls12_record_length"></a>

### `httpasm_tls12_record_length`

```c
/* The TLS 1.2 record at the start of in[0..length): its whole length when all of it is there; 0
 * when more octets are needed; or -HTTPASM_TLS_ALERT_RECORD_OVERFLOW for a fragment over 2^14 +
 * 2048 octets, a protected record's bound of any type (6.2.3; httpasm_tls12_open holds the
 * plaintext to 2^14). A plaintext record is bound tighter, 2^14 (6.2.1): httpasm_tls_record_length's
 * rule for handshake and alert records, which a receiver applies before the keys are on. The
 * type and version are not judged here. */
int64_t httpasm_tls12_record_length(const uint8_t *in, size_t length);
```

<a id="httpasm_tls12_record_key_init"></a>

### `httpasm_tls12_record_key_init`

```c
/* A TLS 1.2 record key under suite (one of the six) from the key block's parts: write_key (16
 * octets for AES-128-GCM, 32 otherwise) and write_iv (4 octets of salt under AES-GCM, 12 under
 * ChaCha20-Poly1305); sequence 0, limit 2^14. Returns 0, or -1 for any other suite - a TLS 1.3
 * suite's code among them (the key then all zeros, which seal and open refuse). Usually made by
 * httpasm_tls12_record_keys. */
int httpasm_tls12_record_key_init(httpasm_tls13_record_key *key, int suite, const uint8_t *write_key,
                                  const uint8_t *write_iv);
```

<a id="httpasm_tls12_seal"></a>

### `httpasm_tls12_seal`

```c
/* Seals one TLS 1.2 record into out[0..capacity): the header (content_type, 0x0303, the
 * fragment's length), under AES-GCM the explicit nonce - the key's sequence number, big-endian,
 * so a key never repeats one - then the content sealed under the additional data of 6.2.3.3
 * (sequence number, type, version, length) and the tag; the sequence number advances. content
 * may lie where the record carries it (out + 5, + 8 more under AES-GCM: built in place) or must
 * not overlap out. Returns the record's length (5 + 8 under AES-GCM + length + 16); -1 (nothing
 * written) for content_type 0 or over 255, content over key->limit or 2^14 octets, a record over
 * capacity, or a key no suite made; -2 when the key has sealed every record its AEAD may - AES-
 * GCM's floor(2^24.5) (RFC 9325 4.4), ChaCha20-Poly1305's sequence numbers (6.1: they do not wrap)
 * - and the connection must end. */
int64_t httpasm_tls12_seal(httpasm_tls13_record_key *key, int content_type, const uint8_t *content,
                           size_t length, uint8_t *out, size_t capacity);
```

<a id="httpasm_tls12_open"></a>

### `httpasm_tls12_open`

```c
/* Opens one TLS 1.2 record, record[0..length) as httpasm_tls12_record_length framed it, in place:
 * *content is then the plaintext (record + 5, + 8 under AES-GCM), its type record[0], and the
 * sequence number advances. Returns the plaintext's length; or minus the alert to end the
 * connection with: DECODE_ERROR (length under 5, or the header's length is not length - 5),
 * RECORD_OVERFLOW (a fragment over 2^14 + 2048, or a plaintext over key->limit), BAD_RECORD_MAC
 * (a fragment too short for the nonce and tag, or a tag that does not verify: the ciphertext's
 * place then zeros), INTERNAL_ERROR (a key no suite made, or a sequence number that would
 * wrap). The type and version are not judged here - the version's two octets enter the
 * additional data as the record has them, so a record whose version was changed does not
 * verify. *content is written on success only and must not be NULL. */
int64_t httpasm_tls12_open(httpasm_tls13_record_key *key, uint8_t *record, size_t length,
                           uint8_t **content);
```

<a id="httpasm_tls12_master_secret"></a>

### `httpasm_tls12_master_secret`

```c
/* The extended master secret (RFC 7627 4): master[0..48) = PRF(pre_master_secret, "extended
 * master secret", session_hash) under hash's PRF - HTTPASM_HASH_SHA256 (session_hash 32 octets)
 * or HTTPASM_HASH_SHA384 (48: the AES-256-GCM suites). The session hash is the handshake's
 * transcript through ClientKeyExchange, hashed by the suite's PRF hash (RFC 7627 3). The engine
 * requires the extension both ways, so RFC 5246 8.1's master secret over the randoms is not
 * offered. master must not overlap session_hash; it may overlap premaster. Returns 0, or -1 for
 * any other hash (nothing written). */
int httpasm_tls12_master_secret(int hash, const uint8_t *premaster, size_t premaster_length,
                                const uint8_t *session_hash, uint8_t master[HTTPASM_TLS12_MASTER]);
```

<a id="httpasm_tls12_finished"></a>

### `httpasm_tls12_finished`

```c
/* A Finished message's verify_data (RFC 5246 7.4.9): verify_data[0..12) = PRF(master_secret,
 * "server finished" when server is not 0, else "client finished", transcript_hash), the hash of
 * the handshake's messages before this Finished (hash: HTTPASM_HASH_SHA256 or _SHA384, the
 * suite's). Compare what was received with these octets in constant time. verify_data must not
 * overlap transcript_hash. Returns 0, or -1 for any other hash (nothing written). */
int httpasm_tls12_finished(int hash, const uint8_t master[HTTPASM_TLS12_MASTER], int server,
                           const uint8_t *transcript_hash, uint8_t verify_data[HTTPASM_TLS12_VERIFY_DATA]);
```

<a id="httpasm_tls12_record_keys"></a>

### `httpasm_tls12_record_keys`

```c
/* Both directions' record keys (RFC 5246 6.3): the key block = PRF(master_secret, "key
 * expansion", server_random + client_random) under the suite's PRF, cut into client_write_key,
 * server_write_key, client_write_IV and server_write_IV (no MAC keys: 6.2.3.3), each pair made a
 * key by httpasm_tls12_record_key_init - *client the client's records (a server reads with it),
 * *server the server's. The keys must not overlap each other or the inputs. Returns 0, or -1 for
 * any other suite (both keys then all zeros). The key block is wiped; the keys are secrets: wipe
 * them when done. */
int httpasm_tls12_record_keys(int suite, const uint8_t master[HTTPASM_TLS12_MASTER],
                              const uint8_t client_random[32], const uint8_t server_random[32],
                              httpasm_tls13_record_key *client, httpasm_tls13_record_key *server);
```

```c
/* The handshake messages (RFC 9846 4): read strictly and in place (pointers into the octets
 * given, valid while they are). Each reader answers 0 or minus the alert the handshake must end
 * with; what needs the other side's messages (a suite that was not offered, an extension that
 * was not asked for) is the engine's to judge. */
#define HTTPASM_TLS_CLIENT_HELLO         1      /* HandshakeType */
#define HTTPASM_TLS_SERVER_HELLO         2
#define HTTPASM_TLS_NEW_SESSION_TICKET   4
#define HTTPASM_TLS_END_OF_EARLY_DATA    5
#define HTTPASM_TLS_ENCRYPTED_EXTENSIONS 8
#define HTTPASM_TLS_CERTIFICATE          11
#define HTTPASM_TLS_CERTIFICATE_REQUEST  13
#define HTTPASM_TLS_CERTIFICATE_VERIFY   15
#define HTTPASM_TLS_FINISHED             20
#define HTTPASM_TLS_KEY_UPDATE           24
#define HTTPASM_TLS_COMPRESSED_CERTIFICATE 25   /* RFC 8879 4: a Certificate compressed (4g) */
#define HTTPASM_TLS_MESSAGE_HASH         254
```

```c
/* The messages an extension may appear in: the columns of RFC 9846 4.3's table, as bits. */
#define HTTPASM_TLS_IN_CH  1                    /* ClientHello */
#define HTTPASM_TLS_IN_SH  2                    /* ServerHello */
#define HTTPASM_TLS_IN_EE  4                    /* EncryptedExtensions */
#define HTTPASM_TLS_IN_CT  8                    /* a Certificate entry */
#define HTTPASM_TLS_IN_CR  16                   /* CertificateRequest */
#define HTTPASM_TLS_IN_NST 32                   /* NewSessionTicket */
#define HTTPASM_TLS_IN_HRR 64                   /* HelloRetryRequest */
#define HTTPASM_TLS_IN_SH12 128                 /* (M3 step 9) a TLS 1.2 ServerHello: the
                                                 * extensions TLS 1.2's documents let a server
                                                 * answer with (TLS 1.3's own there, key_share
                                                 * and the rest: illegal_parameter) */
```

```c
/* The extensions the library knows, by index into httpasm_tls_extensions (the type in each
 * comment). TLS 1.2's own are known so that a TLS 1.3 answer carrying one is refused (they
 * stand in a ClientHello only). */
#define HTTPASM_TLS_EXT_SERVER_NAME               0   /* 0, RFC 6066 */
#define HTTPASM_TLS_EXT_MAX_FRAGMENT_LENGTH       1   /* 1 */
#define HTTPASM_TLS_EXT_STATUS_REQUEST            2   /* 5 */
#define HTTPASM_TLS_EXT_SUPPORTED_GROUPS          3   /* 10 */
#define HTTPASM_TLS_EXT_EC_POINT_FORMATS          4   /* 11, TLS 1.2 */
#define HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS      5   /* 13 */
#define HTTPASM_TLS_EXT_USE_SRTP                  6   /* 14 */
#define HTTPASM_TLS_EXT_HEARTBEAT                 7   /* 15 */
#define HTTPASM_TLS_EXT_ALPN                      8   /* 16, RFC 7301 */
#define HTTPASM_TLS_EXT_SCT                       9   /* 18, RFC 6962 */
#define HTTPASM_TLS_EXT_CLIENT_CERTIFICATE_TYPE   10  /* 19 */
#define HTTPASM_TLS_EXT_SERVER_CERTIFICATE_TYPE   11  /* 20 */
#define HTTPASM_TLS_EXT_PADDING                   12  /* 21, RFC 7685 */
#define HTTPASM_TLS_EXT_ENCRYPT_THEN_MAC          13  /* 22, TLS 1.2 */
#define HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET    14  /* 23, TLS 1.2 */
#define HTTPASM_TLS_EXT_COMPRESS_CERTIFICATE      15  /* 27, RFC 8879 */
#define HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT         16  /* 28, RFC 8449 */
#define HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL      17  /* 34, RFC 9345 */
#define HTTPASM_TLS_EXT_SESSION_TICKET            18  /* 35, TLS 1.2 */
#define HTTPASM_TLS_EXT_SUPPORTED_EKT_CIPHERS     19  /* 39 */
#define HTTPASM_TLS_EXT_PRE_SHARED_KEY            20  /* 41 */
#define HTTPASM_TLS_EXT_EARLY_DATA                21  /* 42 */
#define HTTPASM_TLS_EXT_SUPPORTED_VERSIONS        22  /* 43 */
#define HTTPASM_TLS_EXT_COOKIE                    23  /* 44 */
#define HTTPASM_TLS_EXT_PSK_KEY_EXCHANGE_MODES    24  /* 45 */
#define HTTPASM_TLS_EXT_CERTIFICATE_AUTHORITIES   25  /* 47 */
#define HTTPASM_TLS_EXT_OID_FILTERS               26  /* 48 */
#define HTTPASM_TLS_EXT_POST_HANDSHAKE_AUTH       27  /* 49 */
#define HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS_CERT 28  /* 50 */
#define HTTPASM_TLS_EXT_KEY_SHARE                 29  /* 51 */
#define HTTPASM_TLS_EXT_TRANSPARENCY_INFO         30  /* 52, RFC 9162 */
#define HTTPASM_TLS_EXT_EXTERNAL_ID_HASH          31  /* 55 */
#define HTTPASM_TLS_EXT_EXTERNAL_SESSION_ID       32  /* 56 */
#define HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS 33  /* 57, RFC 9001 */
#define HTTPASM_TLS_EXT_TICKET_REQUEST            34  /* 58, RFC 9149 */
#define HTTPASM_TLS_EXT_ECH_OUTER_EXTENSIONS      35  /* 0xFD00, RFC 9849 */
#define HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO    36  /* 0xFE0D, RFC 9849 */
#define HTTPASM_TLS_EXT_RENEGOTIATION_INFO        37  /* 0xFF01, TLS 1.2 */
#define HTTPASM_TLS_EXTENSIONS                    38
```

<a id="httpasm_tls_extensions"></a>

### `httpasm_tls_extensions`

```c
/* An extension block as httpasm_tls_extensions_read found it (400 octets). */
typedef struct httpasm_tls_extensions {
    uint64_t present;                   /* bit i: the extension of index i was in the block */
    uint32_t count;                     /* the block's extensions, known or not */
    uint32_t last;                      /* the type of its last one */
    const uint8_t *data[HTTPASM_TLS_EXTENSIONS];    /* each present one's extension_data */
    uint16_t length[HTTPASM_TLS_EXTENSIONS];        /* and its octets */
    uint16_t reserved[2];
} httpasm_tls_extensions;
```

<a id="httpasm_tls13_hello"></a>

### `httpasm_tls13_hello`

```c
/* A ClientHello or a ServerHello (a HelloRetryRequest among them) as httpasm_tls13_hello_read
 * found it (464 octets): pointers into the body read. */
typedef struct httpasm_tls13_hello {
    const uint8_t *random;              /* 32 octets */
    const uint8_t *session_id;          /* legacy_session_id (a ServerHello's echo) */
    const uint8_t *cipher_suites;       /* a ClientHello's list: pairs of octets */
    const uint8_t *compression;         /* a ClientHello's legacy_compression_methods */
    const uint8_t *extensions_block;    /* the block's first octet, after its length (NULL: none) */
    size_t extensions_length;
    uint32_t cipher_suites_length;      /* octets of the list */
    uint16_t legacy_version;
    uint16_t cipher_suite;              /* a ServerHello's */
    uint8_t session_id_length;
    uint8_t compression_length;
    uint8_t compression_method;         /* a ServerHello's */
    uint8_t retry;                      /* 1: a ServerHello that is a HelloRetryRequest */
    uint8_t reserved[4];
    httpasm_tls_extensions extensions;
} httpasm_tls13_hello;
```

<a id="httpasm_tls_message"></a>

### `httpasm_tls_message`

```c
/* The handshake message at the start of in[0..length): its whole length (4 + the body's) with
 * *type and *body_length set when all of it is there; 0 when more octets are needed. */
int64_t httpasm_tls_message(const uint8_t *in, size_t length, uint32_t *type, size_t *body_length);
```

<a id="httpasm_tls_extensions_read"></a>

### `httpasm_tls_extensions_read`

```c
/* Walks an extension block's octets (after its uint16 length) as found in message (one
 * HTTPASM_TLS_IN_* bit): each known extension's data by index. Returns 0; DECODE_ERROR for an
 * extension past the block; ILLEGAL_PARAMETER for a type twice (any of the 65,536), a known type
 * the message may not carry (4.3's table), or a ClientHello's pre_shared_key not last. The data
 * is not looked into (the message readers do that). */
int httpasm_tls_extensions_read(httpasm_tls_extensions *ext, int message, const uint8_t *block,
                                size_t length);
```

<a id="httpasm_tls13_hello_read"></a>

### `httpasm_tls13_hello_read`

```c
/* A ClientHello's (type 1) or ServerHello's (type 2) body: its fields, its extension block
 * walked, and the syntax of each extension the engine reads checked (decode_error; the value
 * rules: illegal_parameter); a ClientHello offering TLS 1.3 must carry compression method 0
 * alone, a ServerHello's must be 0; a ServerHello with HelloRetryRequest's random is one
 * (hello->retry). The legacy_version is returned, not judged. Returns 0, minus an alert, or -1
 * for another type. */
int httpasm_tls13_hello_read(httpasm_tls13_hello *hello, int type, const uint8_t *body,
                             size_t length);
```

<a id="httpasm_tls13_extensions_message_read"></a>

### `httpasm_tls13_extensions_message_read`

```c
/* A body that is an extension block with its uint16 length (EncryptedExtensions: message
 * HTTPASM_TLS_IN_EE), walked and checked. Returns 0 or minus an alert. */
int httpasm_tls13_extensions_message_read(httpasm_tls_extensions *ext, int message,
                                          const uint8_t *body, size_t length);
```

<a id="httpasm_tls13_certificate_request_read"></a>

### `httpasm_tls13_certificate_request_read`

```c
/* A CertificateRequest: its context and its extensions, signature_algorithms among them (else
 * MISSING_EXTENSION). Returns 0 or minus an alert. */
int httpasm_tls13_certificate_request_read(httpasm_tls_extensions *ext, const uint8_t **context,
                                           size_t *context_length, const uint8_t *body,
                                           size_t length);
```

<a id="httpasm_tls13_certificate_read"></a>

### `httpasm_tls13_certificate_read`

```c
/* A Certificate message: its context and its certificate_list, each entry's extensions checked.
 * Returns the count of entries, or minus an alert; httpasm_tls13_certificate_entry reads them. */
int64_t httpasm_tls13_certificate_read(const uint8_t *body, size_t length, const uint8_t **context,
                                       size_t *context_length, const uint8_t **list,
                                       size_t *list_length);
```

<a id="httpasm_tls13_certificate_entry"></a>

### `httpasm_tls13_certificate_entry`

```c
/* The entry at list[offset..) of a list httpasm_tls13_certificate_read accepted: its cert_data
 * and its extensions. Returns the next entry's offset (list_length after the last). The entry is
 * judged again, not trusted: DECODE_ERROR for an offset at or past the end, an entry past the
 * list or an empty cert_data; its extensions' alert otherwise. Reads nothing outside the list,
 * wherever the caller keeps it. */
int64_t httpasm_tls13_certificate_entry(const uint8_t *list, size_t list_length, size_t offset,
                                        const uint8_t **cert, size_t *cert_length,
                                        httpasm_tls_extensions *ext);
```

<a id="httpasm_tls13_certificate_verify_read"></a>

### `httpasm_tls13_certificate_verify_read`

```c
/* A CertificateVerify: its SignatureScheme and signature. Returns 0 or DECODE_ERROR. */
int httpasm_tls13_certificate_verify_read(const uint8_t *body, size_t length, uint32_t *scheme,
                                          const uint8_t **signature, size_t *signature_length);
```

<a id="httpasm_tls13_new_session_ticket_read"></a>

### `httpasm_tls13_new_session_ticket_read`

```c
/* A NewSessionTicket: *lifetime_age_add = ticket_lifetime | (uint64_t)ticket_age_add << 32;
 * *nonce at the ticket_nonce's length octet, *ticket at the ticket's uint16 length; its
 * extensions (NST's) in ext. Returns 0 or minus an alert. */
int httpasm_tls13_new_session_ticket_read(httpasm_tls_extensions *ext, const uint8_t *body,
                                          size_t length, uint64_t *lifetime_age_add,
                                          const uint8_t **nonce, const uint8_t **ticket);
```

<a id="httpasm_tls13_key_update_read"></a>

### `httpasm_tls13_key_update_read`

```c
/* A KeyUpdate: its request_update, 0 or 1; or DECODE_ERROR (another length), ILLEGAL_PARAMETER
 * (another value). */
int httpasm_tls13_key_update_read(const uint8_t *body, size_t length);
```
