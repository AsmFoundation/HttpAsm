# QUIC: codecs

QUIC's codecs (M4 step 4a): frames (RFC 9000 12.4, 19; RFC 9221 4's DATAGRAM), transport parameters (RFC 9000 18; RFC 9368 3's version\_information, RFC 9221 3, RFC 9287 3), and packet headers with the three packets a server sends with no connection - Version Negotiation (17.2.1), Retry (17.2.5) and Stateless Reset (10.3). The transport reads and writes through them; they stand alone too (a datapath routing datagrams, tests, another stack).

**In this section:** [`httpasm_quic_frame`](#httpasm_quic_frame) · [`httpasm_quic_frame_read`](#httpasm_quic_frame_read) · [`httpasm_quic_frame_write`](#httpasm_quic_frame_write) · [`httpasm_quic_params`](#httpasm_quic_params) · [`httpasm_quic_params_read`](#httpasm_quic_params_read) · [`httpasm_quic_params_write`](#httpasm_quic_params_write) · [`httpasm_quic_header_view`](#httpasm_quic_header_view) · [`httpasm_quic_header`](#httpasm_quic_header) · [`httpasm_quic_version_negotiation`](#httpasm_quic_version_negotiation) · [`httpasm_quic_retry`](#httpasm_quic_retry) · [`httpasm_quic_stateless_reset`](#httpasm_quic_stateless_reset) · [`httpasm_quic_steer_program`](#httpasm_quic_steer_program)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_QUIC_FRAME_PADDING              0x00
#define HTTPASM_QUIC_FRAME_PING                 0x01
#define HTTPASM_QUIC_FRAME_ACK                  0x02
#define HTTPASM_QUIC_FRAME_ACK_ECN              0x03    /* ACK with ECT(0), ECT(1), ECN-CE */
#define HTTPASM_QUIC_FRAME_RESET_STREAM         0x04
#define HTTPASM_QUIC_FRAME_STOP_SENDING         0x05
#define HTTPASM_QUIC_FRAME_CRYPTO               0x06
#define HTTPASM_QUIC_FRAME_NEW_TOKEN            0x07
#define HTTPASM_QUIC_FRAME_STREAM               0x08    /* 0x08-0x0f: | OFF | LEN | FIN */
#define HTTPASM_QUIC_STREAM_OFF                 0x04
#define HTTPASM_QUIC_STREAM_LEN                 0x02
#define HTTPASM_QUIC_STREAM_FIN                 0x01
#define HTTPASM_QUIC_FRAME_MAX_DATA             0x10
#define HTTPASM_QUIC_FRAME_MAX_STREAM_DATA      0x11
#define HTTPASM_QUIC_FRAME_MAX_STREAMS_BIDI     0x12
#define HTTPASM_QUIC_FRAME_MAX_STREAMS_UNI      0x13
#define HTTPASM_QUIC_FRAME_DATA_BLOCKED         0x14
#define HTTPASM_QUIC_FRAME_STREAM_DATA_BLOCKED  0x15
#define HTTPASM_QUIC_FRAME_STREAMS_BLOCKED_BIDI 0x16
#define HTTPASM_QUIC_FRAME_STREAMS_BLOCKED_UNI  0x17
#define HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID    0x18
#define HTTPASM_QUIC_FRAME_RETIRE_CONNECTION_ID 0x19
#define HTTPASM_QUIC_FRAME_PATH_CHALLENGE       0x1a
#define HTTPASM_QUIC_FRAME_PATH_RESPONSE        0x1b
#define HTTPASM_QUIC_FRAME_CONNECTION_CLOSE     0x1c    /* a transport error */
#define HTTPASM_QUIC_FRAME_APPLICATION_CLOSE    0x1d    /* an application's error */
#define HTTPASM_QUIC_FRAME_HANDSHAKE_DONE       0x1e
#define HTTPASM_QUIC_FRAME_DATAGRAM             0x30    /* RFC 9221: to the packet's end */
#define HTTPASM_QUIC_FRAME_DATAGRAM_LEN         0x31    /* with a Length */
```

```c
/* QUIC's transport error codes (RFC 9000 20.1, RFC 9368 10.2; PROTOCOL_VIOLATION,
 * TRANSPORT_PARAMETER_ERROR and CRYPTO_ERROR are defined with TLS's QUIC mode above). */
#define HTTPASM_QUIC_NO_ERROR                   0x00
#define HTTPASM_QUIC_INTERNAL_ERROR             0x01
#define HTTPASM_QUIC_CONNECTION_REFUSED         0x02
#define HTTPASM_QUIC_FLOW_CONTROL_ERROR         0x03
#define HTTPASM_QUIC_STREAM_LIMIT_ERROR         0x04
#define HTTPASM_QUIC_STREAM_STATE_ERROR         0x05
#define HTTPASM_QUIC_FINAL_SIZE_ERROR           0x06
#define HTTPASM_QUIC_FRAME_ENCODING_ERROR       0x07
#define HTTPASM_QUIC_CONNECTION_ID_LIMIT_ERROR  0x09
#define HTTPASM_QUIC_INVALID_TOKEN              0x0b
#define HTTPASM_QUIC_APPLICATION_ERROR          0x0c
#define HTTPASM_QUIC_CRYPTO_BUFFER_EXCEEDED     0x0d
#define HTTPASM_QUIC_KEY_UPDATE_ERROR           0x0e
#define HTTPASM_QUIC_AEAD_LIMIT_REACHED         0x0f
#define HTTPASM_QUIC_NO_VIABLE_PATH             0x10
#define HTTPASM_QUIC_VERSION_NEGOTIATION_ERROR  0x11
```

<a id="httpasm_quic_frame"></a>

### `httpasm_quic_frame`

```c
/* One frame as httpasm_quic_frame_read found it (80 octets). The integer fields are v1..v4 in the
 * frame's order; data/length is its octets field, pointing into the packet read:
 *   PADDING                 v1: the run's octets (every 0x00 from the first, one view)
 *   PING, HANDSHAKE_DONE    nothing
 *   ACK, ACK_ECN            v1 Largest Acknowledged, v2 ACK Delay (as sent), v3 ACK Range Count,
 *                           v4 First ACK Range; data/length the Gap/ACK Range Length pairs as
 *                           sent; ecn[] the three counts (ACK_ECN)
 *   RESET_STREAM            v1 stream, v2 application error, v3 final size
 *   STOP_SENDING            v1 stream, v2 application error
 *   CRYPTO                  v1 offset; data/length
 *   NEW_TOKEN               data/length the token
 *   STREAM                  v1 stream, v2 offset (0 without OFF); data/length; FIN in type
 *   MAX_DATA, DATA_BLOCKED, MAX_STREAMS_*, STREAMS_BLOCKED_*, RETIRE_CONNECTION_ID   v1
 *   MAX_STREAM_DATA, STREAM_DATA_BLOCKED   v1 stream, v2 the limit
 *   NEW_CONNECTION_ID       v1 sequence, v2 retire prior to; data/length the connection ID, its
 *                           16-octet stateless reset token right after it (data + length)
 *   PATH_CHALLENGE/RESPONSE data/length its 8 octets
 *   CONNECTION_CLOSE        v1 error, v2 frame type; data/length the reason
 *   APPLICATION_CLOSE       v1 error; data/length the reason
 *   DATAGRAM(_LEN)          data/length */
typedef struct httpasm_quic_frame {
    uint64_t type;                      /* as read: STREAM with its bits, ACK or ACK_ECN, ... */
    uint64_t v1, v2, v3, v4;
    const uint8_t *data;                /* NULL when the frame has no octets field */
    uint64_t length;
    uint64_t ecn[3];                    /* ACK_ECN: ECT(0), ECT(1), ECN-CE */
} httpasm_quic_frame;
```

<a id="httpasm_quic_frame_read"></a>

### `httpasm_quic_frame_read`

```c
/* Reads the frame at in[0..length) - the rest of a packet's payload - from a packet of encryption
 * level `level` (HTTPASM_QUIC_INITIAL, _EARLY for 0-RTT, _HANDSHAKE, _APPLICATION for 1-RTT) into
 * *frame. Returns the frame's octets (a PADDING run whole), 0 when length is 0, or a negated error:
 * -HTTPASM_QUIC_PROTOCOL_VIOLATION for a frame the packet type does not permit (RFC 9000 12.4
 * Table 3, 12.5: 0-RTT refuses ACK, CRYPTO, NEW_TOKEN, RETIRE_CONNECTION_ID, PATH_RESPONSE and
 * HANDSHAKE_DONE; Initial and Handshake take PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE 0x1c
 * alone), for a known type in more than one octet (12.4-18), or for a level outside 0-3;
 * -HTTPASM_QUIC_FRAME_ENCODING_ERROR for an unknown type, a field past length, an ACK range below
 * packet number 0, CRYPTO or STREAM data past 2^62 - 1, an empty NEW_TOKEN, MAX_STREAMS or
 * STREAMS_BLOCKED past 2^60, a NEW_CONNECTION_ID whose ID is not 1-20 octets or whose Retire Prior
 * To passes its Sequence Number. Who may send a frame (NEW_TOKEN or HANDSHAKE_DONE to a server,
 * DATAGRAM unnegotiated) and the limits of state are the transport's. A packet with no frame at
 * all is PROTOCOL_VIOLATION (12.4-3): the caller's, which reads a frame at a time. On an error,
 * frame->type is the type when it was read and 0 when it was cut short (RFC 9000 19.19's frame
 * type for an unknown one, which a CONNECTION_CLOSE then names); the other fields are unspecified. */
int64_t httpasm_quic_frame_read(const uint8_t *in, size_t length, int level,
                                httpasm_quic_frame *frame);
```

<a id="httpasm_quic_frame_write"></a>

### `httpasm_quic_frame_write`

```c
/* Writes the frame *frame describes (httpasm_quic_frame_read's fields) to out[0..capacity), every
 * integer in its shortest encoding: PADDING v1 zeros; ACK's ranges copied as given; STREAM's
 * Offset and Length as its OFF and LEN bits ask; NEW_CONNECTION_ID the ID and the 16 octets after
 * it in data. Returns the octets written; -1 when it does not fit, the type is unknown, an integer
 * passes 2^62 - 1, or a length breaks the frame's rule (an empty NEW_TOKEN, an ID outside 1-20
 * octets, PATH_* data not 8 octets, PADDING of 0). Values the reader refuses for their meaning
 * (ranges below 0, sums past 2^62 - 1, counts past 2^60) are written as given. out must not overlap
 * the frame's octets. */
int64_t httpasm_quic_frame_write(const httpasm_quic_frame *frame, uint8_t *out, size_t capacity);
```

```c
/* Transport parameter identifiers (RFC 9000 18.2; RFC 9368 3; RFC 9221 3; RFC 9287 3): bit n of
 * httpasm_quic_params.present for identifier n up to 0x20, bit 33 for grease_quic_bit. */
#define HTTPASM_QUIC_TP_ORIGINAL_DCID           0x00    /* server only */
#define HTTPASM_QUIC_TP_MAX_IDLE_TIMEOUT        0x01
#define HTTPASM_QUIC_TP_RESET_TOKEN             0x02    /* server only */
#define HTTPASM_QUIC_TP_MAX_UDP_PAYLOAD         0x03
#define HTTPASM_QUIC_TP_MAX_DATA                0x04
#define HTTPASM_QUIC_TP_BIDI_LOCAL              0x05
#define HTTPASM_QUIC_TP_BIDI_REMOTE             0x06
#define HTTPASM_QUIC_TP_UNI                     0x07
#define HTTPASM_QUIC_TP_STREAMS_BIDI            0x08
#define HTTPASM_QUIC_TP_STREAMS_UNI             0x09
#define HTTPASM_QUIC_TP_ACK_DELAY_EXPONENT      0x0a
#define HTTPASM_QUIC_TP_MAX_ACK_DELAY           0x0b
#define HTTPASM_QUIC_TP_DISABLE_MIGRATION       0x0c
#define HTTPASM_QUIC_TP_PREFERRED_ADDRESS       0x0d    /* server only */
#define HTTPASM_QUIC_TP_CID_LIMIT               0x0e
#define HTTPASM_QUIC_TP_INITIAL_SCID            0x0f
#define HTTPASM_QUIC_TP_RETRY_SCID              0x10    /* server only */
#define HTTPASM_QUIC_TP_VERSION_INFORMATION     0x11
#define HTTPASM_QUIC_TP_MAX_DATAGRAM            0x20
#define HTTPASM_QUIC_TP_GREASE_QUIC_BIT         0x2ab2
#define HTTPASM_QUIC_TP_GREASE_BIT              33      /* grease_quic_bit's present bit */
#define HTTPASM_QUIC_TP_PRESENT(id)             (1ull << (id))
```

<a id="httpasm_quic_params"></a>

### `httpasm_quic_params`

```c
/* The transport parameters as values (272 octets). Read: every field zeroed, the defaults set
 * (max_udp_payload_size 65527, ack_delay_exponent 3, max_ack_delay 25,
 * active_connection_id_limit 2), then each parameter that came, with its present bit. Written:
 * each parameter whose present bit is set. version_information's Available Versions stay
 * 4-octet network-order words both ways (read: pointing into the input). */
typedef struct httpasm_quic_params {
    uint64_t max_idle_timeout;                  /* milliseconds; 0: none */
    uint64_t max_udp_payload_size;
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data_bidi_local;
    uint64_t initial_max_stream_data_bidi_remote;
    uint64_t initial_max_stream_data_uni;
    uint64_t initial_max_streams_bidi;          /* 2^60 at most */
    uint64_t initial_max_streams_uni;
    uint64_t ack_delay_exponent;                /* 20 at most */
    uint64_t max_ack_delay;                     /* milliseconds, under 2^14 */
    uint64_t active_connection_id_limit;        /* 2 at least */
    uint64_t max_datagram_frame_size;           /* 0: no DATAGRAM frames */
    uint64_t present;                           /* HTTPASM_QUIC_TP_PRESENT(id) bits */
    uint64_t reserved_id;                       /* written only: a reserved parameter (31N + 27)
                                                   sent empty after the others; 0 none */
    const uint8_t *available_versions;          /* version_information's, network order */
    uint32_t available_count;
    uint32_t chosen_version;
    uint8_t original_dcid_length;
    uint8_t initial_scid_length;
    uint8_t retry_scid_length;
    uint8_t preferred_cid_length;               /* 1-20 */
    uint16_t preferred_ipv4_port;               /* host order */
    uint16_t preferred_ipv6_port;
    uint8_t original_dcid[20];
    uint8_t initial_scid[20];
    uint8_t retry_scid[20];
    uint8_t stateless_reset_token[16];
    uint8_t preferred_ipv4[4];                  /* network order */
    uint8_t preferred_ipv6[16];
    uint8_t preferred_cid[20];
    uint8_t preferred_token[16];
    uint8_t padding[4];
} httpasm_quic_params;
```

<a id="httpasm_quic_params_read"></a>

### `httpasm_quic_params_read`

```c
/* Reads transport parameters in[0..length) sent by a server (from_server non-zero) or a client
 * into *params. Returns 0, or -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR for a parameter cut short, a
 * known one twice (RFC 9000 7.4), a server-only one from a client (18.2), an invalid value (an
 * integer not exactly one varint, max_udp_payload_size under 1200, ack_delay_exponent over 20,
 * max_ack_delay at 2^14 or more, initial_max_streams_* over 2^60, active_connection_id_limit under
 * 2, a connection ID over 20 octets, a reset token not 16 octets, disable_active_migration or
 * grease_quic_bit with a value, a preferred_address not exactly its fields or with an ID not 1-20
 * octets), or a version_information that does not parse (RFC 9368 4: under 4 octets, not a
 * multiple of 4, a zero version, or - from a client - a chosen version not among its available
 * ones). Unknown parameters are skipped. available_versions points into in: keep in alive. The
 * connection IDs' match (7.3) and 0-RTT's remembered limits (7.4.1) are the transport's. */
int httpasm_quic_params_read(const uint8_t *in, size_t length, int from_server,
                             httpasm_quic_params *params);
```

<a id="httpasm_quic_params_write"></a>

### `httpasm_quic_params_write`

```c
/* Writes the parameters whose present bit is set, by identifier, then the reserved one, to
 * out[0..capacity); `server` says who sends them. Returns the octets; -1 when they do not fit, or
 * for what the reader would refuse from this sender (a server-only parameter from a client, a
 * value out of bounds, a zero version, a client's chosen version missing from its available ones),
 * an unknown present bit, or a reserved_id not 31N + 27. */
int64_t httpasm_quic_params_write(const httpasm_quic_params *params, int server, uint8_t *out,
                                  size_t capacity);
```

```c
/* Packet kinds httpasm_quic_header tells apart; the four that carry frames are numbered as their
 * encryption levels. */
#define HTTPASM_QUIC_PACKET_INITIAL             0
#define HTTPASM_QUIC_PACKET_0RTT                1
#define HTTPASM_QUIC_PACKET_HANDSHAKE           2
#define HTTPASM_QUIC_PACKET_1RTT                3       /* a short header */
#define HTTPASM_QUIC_PACKET_RETRY               4
#define HTTPASM_QUIC_PACKET_VERSION_NEGOTIATION 5
#define HTTPASM_QUIC_PACKET_UNKNOWN             6       /* another version: invariants only */
```

<a id="httpasm_quic_header_view"></a>

### `httpasm_quic_header_view`

```c
/* A packet's unprotected header fields (56 octets). */
typedef struct httpasm_quic_header_view {
    uint32_t version;                   /* a long header's (0: Version Negotiation); 0 short */
    uint8_t type;                       /* HTTPASM_QUIC_PACKET_* */
    uint8_t first;                      /* the first octet as received, fixed bit included */
    uint8_t dcid_length;
    uint8_t scid_length;                /* 0 for a short header */
    const uint8_t *dcid;                /* into the datagram */
    const uint8_t *scid;
    const uint8_t *token;               /* an Initial's or a Retry's; NULL otherwise or empty */
    uint64_t token_length;
    uint64_t length;                    /* this packet's octets: the next coalesced one starts
                                           there (the datagram's rest for a short header, a Retry,
                                           a Version Negotiation, an unknown version) */
    uint64_t pn_offset;                 /* the packet number's offset (frame-carrying kinds) */
} httpasm_quic_header_view;
```

<a id="httpasm_quic_header"></a>

### `httpasm_quic_header`

```c
/* Reads the header of the packet starting datagram[0..size) - a datagram, or the rest after the
 * packets coalesced before it - into *view; cid_length is our connection IDs' length, which a
 * short header does not carry. Versions 1 and 2 are read whole (RFC 9369's type bits mapped);
 * another version only to its invariants (RFC 8999: IDs up to 255 octets, so a server can answer
 * it), version 0 as a Version Negotiation. Returns 0, or -1 (drop it and what follows) when it is
 * cut short, a version 1 or 2 connection ID passes 20 octets (RFC 9000 17.2), a Retry lacks room
 * for its tag, cid_length passes 20, or size is 0. The fixed bit is left to the caller (view->first:
 * RFC 9287 lets a peer that negotiated it clear the bit). */
int httpasm_quic_header(const uint8_t *datagram, size_t size, size_t cid_length,
                        httpasm_quic_header_view *view);
```

<a id="httpasm_quic_version_negotiation"></a>

### `httpasm_quic_version_negotiation`

```c
/* A Version Negotiation packet (RFC 9000 17.2.1; RFC 9368 2.1) answering `received`, the first
 * packet of a client's datagram of `size` octets in a version this server does not accept (one
 * the library does not speak, or version 1 or 2 left out of versions), into out[0..capacity): the
 * IDs swapped, versions[0..count) in network order and one reserved version (0x?a?a?a?a) from
 * random, which also fills the first octet's unused bits (0x40 kept set). Returns its octets; -1
 * when size is under 1,200 octets (5.2.2: such datagrams are dropped), received starts no
 * connection (a Version Negotiation - never one for one: RFC 9000 6.1 -, a Retry, a Handshake or a
 * short header packet; an Initial or 0-RTT packet of versions 1 and 2 and any long header of
 * another version do), its version is among versions (acceptable: nothing to negotiate), count is
 * 0 or over 256, or it does not fit. One per datagram at most (17.2.1). */
int64_t httpasm_quic_version_negotiation(const httpasm_quic_header_view *received, size_t size,
                                         const uint32_t *versions, size_t count, uint32_t random,
                                         uint8_t *out, size_t capacity);
```

<a id="httpasm_quic_retry"></a>

### `httpasm_quic_retry`

```c
/* A Retry (RFC 9000 17.2.5) answering `received`, a client's Initial or 0-RTT packet, in its
 * version, into out[0..capacity): the client's Source Connection ID as the Destination, scid as the
 * Source (the ID the client addresses next), the token (httpasm_quic_token_seal's: the address
 * proof, 8.1.2), the Retry Integrity Tag over the client's Destination Connection ID (RFC 9001
 * 5.8). Returns its octets; -1 when received is another kind, scid passes 20 octets or equals the
 * client's Destination Connection ID (17.2.5.1), the token is empty, it does not fit, or the tag
 * refuses it. One per datagram at most. */
int64_t httpasm_quic_retry(const httpasm_quic_header_view *received, const uint8_t *scid,
                           size_t scid_length, const uint8_t *token, size_t token_length,
                           uint8_t *out, size_t capacity);
```

<a id="httpasm_quic_stateless_reset"></a>

### `httpasm_quic_stateless_reset`

```c
/* A Stateless Reset (RFC 9000 10.3) answering a datagram of `received` octets, ending in token
 * (httpasm_quic_reset_token of the connection ID it was addressed to), into out[0..capacity):
 * 0b01 then unpredictable octets from random, the token last; one octet under received up to 43,
 * else a random size from 43 to received - 1 (1,200 at most): always smaller than what it answers
 * (10.3.3) and 21 octets at least. Returns its octets; -1 when received is 21 or fewer, it does not
 * fit, or random fails. Answer only IDs this server issued, within a budget per address. */
int64_t httpasm_quic_stateless_reset(const uint8_t token[16], size_t received,
                                     httpasm_tls_random_fn random, void *context, uint8_t *out,
                                     size_t capacity);
```

<a id="httpasm_quic_steer_program"></a>

### `httpasm_quic_steer_program`

```c
/* (6a) Worker steering's classic BPF program (M4's datapath): for a server that runs
 * a UDP socket per worker in the port's SO_REUSEPORT group (one group per address family), it maps a
 * datagram to the socket of index (f x M) mod 2^32 >> S - f the first four octets of a short header's
 * Destination Connection ID, or of a long header's when that ID is 8 octets (any other length goes by
 * the kernel's hash of the addresses and ports, as does an index past the group). With the workers'
 * configurations steering by the same M and S (config.steer, config.steer_shift; each its own
 * config.worker) and the sockets bound in worker order - the kernel appends each socket to the group at
 * its bind -, every datagram addressed to one of our IDs reaches the worker that issued it, after a
 * migration or a NAT rebinding too; a client's first datagrams, which carry its own random ID, reach
 * one worker every time. Our IDs must then be 8 octets (config.cid_length 0 or 8): a short header
 * carries no length, and the program reads a long header's only at 8. Writes
 * HTTPASM_QUIC_STEER_LENGTH records to out, each Linux's struct sock_filter (8 octets: code, jt, jf,
 * k), for setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &(struct sock_fprog){
 * HTTPASM_QUIC_STEER_LENGTH, out }, ...) on any socket of the group (no privilege needed). Returns
 * HTTPASM_QUIC_STEER_LENGTH, or -1 (nothing written) for an even multiplier, a shift outside 1-31,
 * or a NULL out. Footgun: classic BPF ends a program whose load passes the datagram's end with 0, so a
 * datagram under 5 octets (a long header's under 10) goes to the group's first socket - none is a QUIC
 * packet. M hides the worker from an observer (RFC 9000 9.5) but does not encrypt it: draw a new one
 * at every start, and keep it secret. */
#define HTTPASM_QUIC_STEER_LENGTH    11
int httpasm_quic_steer_program(uint32_t multiplier, uint32_t shift, void *out);
```
