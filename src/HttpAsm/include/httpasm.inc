; =============================================================================
; httpasm.inc - libhttpasm.so's C ABI for NASM programs: the same functions as httpasm.h, with
; the same System V calling convention. The structures, flags and ids are in httpasm_abi.inc,
; which this file includes (it comes from HttpAsm.Core's include folder).
; =============================================================================
%ifndef HTTPASM_INC
%define HTTPASM_INC

%include "httpasm_abi.inc"

; The ABI version httpasm_abi_version() returns. 0 until the first release: no compatibility is
; promised before it.
HTTPASM_ABI_VERSION equ 0

; -----------------------------------------------------------------------------
; httpasm_h2_limits (httpasm.h): what a server's HTTP/2 connections may take (32 octets). Zero fields take their defaults.
; -----------------------------------------------------------------------------
struc httpasm_h2_limits
    .max_streams:       resd 1  ; requests that a client may have open on a connection (SETTINGS_MAX_CONCURRENT_STREAMS); default 100
    .stream_window:     resd 1  ; octets of content that it may send ahead on a stream (SETTINGS_INITIAL_WINDOW_SIZE); default 262144
    .connection_window: resd 1  ; and on all of a connection's together; default 16 MiB, 65535 at the least
    .max_frame:         resd 1  ; a frame's octets, its header not counted (SETTINGS_MAX_FRAME_SIZE): 16384, the default, to 16777215
    .table:             resd 1  ; HPACK's table, for each direction (SETTINGS_HEADER_TABLE_SIZE); default 4096, 16 MiB at the most; HTTPASM_H2_NO_TABLE: none
    .flags:             resd 1  ; HTTPASM_H2_*
    .ping_delay_ms:     resd 1  ; behind so long a silence of the client's it is sent a PING; 0: none is
    .ping_timeout_ms:   resd 1  ; and then it has so long for any frame, or the connection ends; default 20000
endstruc

HTTPASM_H2_NO_TABLE         equ 0xFFFFFFFF  ; .table: HPACK keeps nothing from one head to the next
HTTPASM_H2_PLAIN_FIELDS     equ 1       ; .flags: an answer's fields are written out each time, none by what a head before it had
HTTPASM_H2_PING_IS_ACTIVITY equ 2       ; .flags: a PING, and the ACK to one of ours, begins an idle connection's time anew

; -----------------------------------------------------------------------------
; httpasm_server_times (httpasm.h): how long clients are waited for, by what for (32 octets). Zero fields take their defaults, which go by .idle_timeout_ms.
; -----------------------------------------------------------------------------
struc httpasm_server_times
    .handshake_ms:      resd 1  ; TLS's handshake, and QUIC's with it, all of it
    .keep_alive_ms:     resd 1  ; the next request's first octet; HTTP/2 and HTTP/3: for as long as no request is open
    .head_ms:           resd 1  ; the rest of a head; HTTP/2: of a field block; HTTP/3: the type of a unidirectional stream as well
    .body_rate:         resd 1  ; octets a second that a content has to bring; default: .min_data_rate, in each window of .idle_timeout_ms
    .body_grace_ms:     resd 1  ; with a rate: from when on it is judged. 0 without one, and not with one
    .answer_rate:       resd 1  ; octets a second at which an answer that waits has to be taken; the same default
    .answer_grace_ms:   resd 1  ; with a rate: the least time that its next piece has
    .reserved:          resd 1  ; 0
endstruc

HTTPASM_NO_LIMIT            equ 0xFFFFFFFF  ; in any of them but a grace, and in httpasm_h2_limits.ping_timeout_ms: for as long as it takes

; -----------------------------------------------------------------------------
; httpasm_answer_part (httpasm.h): a part of an answer (72 octets).
; -----------------------------------------------------------------------------
struc httpasm_answer_part
    .flags:             resd 1  ; HTTPASM_PART_*
    .status:            resw 1  ; with BEGIN: 200 to 599
    .reserved:          resw 1  ; 0
    .fields:            resq 1  ; with BEGIN: httpasm_field[field_count], the head's
    .field_count:       resd 1
    .trailer_count:     resd 1
    .trailers:          resq 1  ; with END: httpasm_field[trailer_count], behind the content
    .length:            resq 1  ; with BEGIN: the content's octets, all parts' together, or HTTPASM_LENGTH_UNKNOWN
    .octets:            resq 1  ; this part's content
    .size:              resq 1  ; its octets
    .done:              resq 1  ; with LENT: void (*)(void *context), once nothing reads .octets any more; 0: the uint32_t at .context becomes 1
    .context:           resq 1
endstruc

HTTPASM_PART_BEGIN          equ 1       ; the first one: it has the head
HTTPASM_PART_END            equ 2       ; the last one
HTTPASM_PART_LENT           equ 4       ; its content is sent from where it lies
HTTPASM_PART_FLAGS          equ 7       ; every flag known

HTTPASM_EVENT_ROOM          equ 1       ; httpasm_exchange_watch: no more octets of the answer wait than the program said
HTTPASM_EVENT_GONE          equ 2       ; the client takes no more of the answer
HTTPASM_EVENT_LEFT          equ 4       ; the client has ended its side of the connection: it asks for nothing more, and may be gone
HTTPASM_EVENTS              equ 7       ; every event known
HTTPASM_EVENT_FAILED        equ 0x80000000      ; its answer alone: nobody waits

; What httpasm_ring_take gives (16 octets).
struc httpasm_ring_entry
    .exchange:          resq 1  ; a request, or 0: an event,
    .context:           resq 1  ; and this is what the program gave httpasm_exchange_watch
endstruc

; -----------------------------------------------------------------------------
; httpasm_server_options (httpasm.h): 280 octets. Zero fields take their defaults.
; -----------------------------------------------------------------------------
struc httpasm_server_options
    .handler:           resq 1  ; void (*)(void *context, httpasm_exchange *exchange)
    .context:           resq 1
    .max_body:          resq 1  ; request bodies past this get 413; default 1 MiB
    .workers:           resd 1  ; worker threads; default: the CPUs this process may run on
    .idle_timeout_ms:   resd 1  ; how long a client is waited for where .times says nothing; default 60000
    .address4:          resd 1  ; (6a) IPv4 in network order; 0 = 0.0.0.0 (HTTPASM_SERVER_IPV4's rule)
    .port:              resw 1  ; 0: any free port (httpasm_server_port tells which), every family's
    .flags:             resw 1  ; HTTPASM_SERVER_*
    .limits:            resb httpasm_h1_limits_size
    .min_data_rate:     resd 1  ; octets a second a transfer keeps in each window of .idle_timeout_ms, where .times has no rate for it; default 240
    .scope_id:          resd 1  ; (6a) address6's interface index (a link-local address's), else 0
    .tls:               resq 1  ; HTTPS (M2 step 5): const httpasm_tls13_server_config *, or 0 for cleartext
    ; How requests reach the caller (httpasm.h): exactly one of .handler and .ring_slots.
    .ring_slots:        resd 1  ; a power of two, 16 to 65536: each worker's ring (httpasm_ring_take)
    .refusal_status:    resw 1  ; a full ring's HTTP/1.1 answer: 0 = 503, or 400-599 (HTTP/2: REFUSED_STREAM)
    .refusal_retry_after: resw 1 ; its Retry-After in seconds; 0: none
    .address6:          resb 16 ; (6a) IPv6 in network order; all zero = :: (HTTPASM_SERVER_IPV6's rule)
    ; (6b) QUIC on UDP beside TCP (httpasm.h): the configuration (0: TCP alone) and its limits.
    .quic:              resq 1  ; const httpasm_quic_config *: a server's, TLS with HTTPASM_TLS_QUIC
    .quic_connections:  resd 1  ; per worker at most (0: 1024)
    .quic_retry_above:  resd 1  ; handshakes in progress per worker past which a Retry comes first (0: half of the places that
                                ; established connections leave, with a token key; HTTPASM_QUIC_RETRY_NEVER: never)
    ; (M4 step 11b) AF_XDP's datapath (httpasm.h): the interface whose NIC's rings QUIC's datagrams use (0: none).
    .xdp_ifindex:       resd 1
    .pad_xdp:           resd 1  ; (C's padding to the struct's 8-octet alignment, named here)
    ; Phase G, after M4's fields since the merge of 2026-12-12 (phase G had put them where M4's ring,
    ; IPv6, QUIC and AF_XDP fields went first):
    .tls_select:        resq 1  ; const httpasm_tls13_server_config *(*)(void *context,
                                ; const httpasm_address *peer) - a connection's configuration by its
                                ; client's address, either family (0 from it: .tls); 0: .tls for every
                                ; connection. Needs .tls
    .tls_select_context: resq 1 ; its first argument
    ; (2026-12-31) Who judges the certificates that clients show, and who gets back what is kept with a connection (httpasm.h)
    .tls_judge:         resq 1  ; int (*)(void *context, httpasm_tls_question *question, const httpasm_tls13_connection *tls,
                                ; const httpasm_tls13_server_config *config): 0, an alert, or HTTPASM_TLS_LATER. Needs .tls or .quic
    .tls_judge_context: resq 1  ; its first argument
    .connection_end:    resq 1  ; void (*)(void *context, void *state), as such a connection is gone
    .connection_end_context: resq 1 ; its first argument
    .h2:                resb httpasm_h2_limits_size ; (2027-01-01) HTTP/2's own limits
    .times:             resb httpasm_server_times_size ; (2027-01-01) how long clients are waited for
    .max_connections:   resd 1  ; (2027-01-01) connections at once, of TCP's and of QUIC's each so many; 0: no such limit
    .backlog:           resd 1  ; connections over TCP that may wait to be accepted, for each worker and family; default 4096
    .connection_refused: resq 1 ; void (*)(void *context, const httpasm_address *peer, uint32_t flags), for one that is sent away for want of a place; or 0
    .connection_refused_context: resq 1 ; its first argument
    .event:             resq 1  ; (2027-01-02) with a handler: void (*)(void *context, void *event_context): something that httpasm_exchange_watch asked for has happened; or 0
endstruc
HTTPASM_REFUSED_QUIC        equ 1       ; .connection_refused's flags: the client came over QUIC

HTTPASM_TLS_LATER           equ -1      ; from .tls_judge: httpasm_tls_answer says it
HTTPASM_TLS_FORGET          equ 1       ; httpasm_tls_answer's flags: the certificates are needed no more
HTTPASM_TLS_TICKETS         equ 2       ; the client gets session tickets, with which it comes back unasked

; httpasm_server_options.flags
HTTPASM_SERVER_URING        equ 0x0001  ; io_uring per worker, epoll where refused (default: epoll, measured; httpasm.h)
; (6a) The families that listen (httpasm.h): with neither flag, each family whose address is set; with
; neither address set either, both (IPv6 left out where the kernel has none).
HTTPASM_SERVER_IPV4         equ 0x0002  ; listen on address4
HTTPASM_SERVER_IPV6         equ 0x0004  ; listen on address6 (IPV6_V6ONLY)
HTTPASM_SERVER_QUIC_RETRY   equ 0x0008  ; (6b) every new QUIC connection proves its address with a Retry first
HTTPASM_QUIC_RETRY_NEVER    equ 0xFFFFFFFF  ; in .quic_retry_above, no flag: never (httpasm.h says what that leaves open)
HTTPASM_SERVER_NO_ALT_SVC   equ 0x0010  ; (7d) no Alt-Svc advertisement of HTTP/3 on HTTPS answers (httpasm.h)
HTTPASM_SERVER_XDP_COPY     equ 0x0020  ; (11b) AF_XDP in copy mode where zero-copy is refused: for tests (httpasm.h)
HTTPASM_SERVER_NO_LISTEN    equ 0x0040  ; (M5's client, C0) no listener: the workers carry posted upstream requests alone
; One version alone in the clear (httpasm.h). Over TLS the configuration's protocols say it, and neither is taken beside one.
HTTPASM_SERVER_HTTP1_ONLY   equ 0x0080  ; HTTP/2's preface is answered with a GOAWAY, HTTP_1_1_REQUIRED
HTTPASM_SERVER_HTTP2_ONLY   equ 0x0100  ; an HTTP/1.x request is answered with a 400 that says why
HTTPASM_SERVER_HTTP3_ONLY   equ 0x0200  ; (2026-12-31) QUIC's sockets alone: no TCP listener (httpasm.h)
HTTPASM_SERVER_NAGLE        equ 0x0400  ; (2027-01-01) Nagle's algorithm stays on for the connections over TCP (httpasm.h)
HTTPASM_SERVER_FLAGS        equ HTTPASM_SERVER_URING | HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6 | HTTPASM_SERVER_QUIC_RETRY | HTTPASM_SERVER_NO_ALT_SVC | HTTPASM_SERVER_XDP_COPY | HTTPASM_SERVER_NO_LISTEN | HTTPASM_SERVER_HTTP1_ONLY | HTTPASM_SERVER_HTTP2_ONLY | HTTPASM_SERVER_HTTP3_ONLY | HTTPASM_SERVER_NAGLE ; every flag known
; (M4 step 11b) httpasm_server_xdp_stats's answer: the AF_XDP datapath's counts since the start, every worker's summed.
struc httpasm_xdp_stats
    .received:          resq 1  ; frames taken from the NIC's rings and handed to QUIC
    .handed:            resq 1  ; of those, datagrams handed to another worker (a peer that moved queues)
    .refused:           resq 1  ; frames the parser refused: dropped, as the kernel drops them
    .sent:              resq 1  ; datagrams sent as frames on the NIC's rings
    .fallbacks:         resq 1  ; bursts sent on the kernel's UDP socket instead (no MAC known yet, no frame free,
                                ; a datagram larger than a frame)
    .sockets:           resd 1  ; workers with an AF_XDP socket (the NIC's queues, the workers' count at most)
    .zero_copy:         resd 1  ; 1: every socket is zero-copy; 0: some run in copy mode (HTTPASM_SERVER_XDP_COPY)
endstruc
; httpasm_server_io's answers: what the server's workers wait and do their I/O with (MIXED:
; the kernel refused some workers' rings, e.g. past RLIMIT_MEMLOCK on a kernel that charges
; rings to it; httpasm.h)
HTTPASM_SERVER_IO_NONE      equ 0       ; not running
HTTPASM_SERVER_IO_EPOLL     equ 1       ; every worker
HTTPASM_SERVER_IO_URING     equ 2       ; every worker
HTTPASM_SERVER_IO_MIXED     equ 3       ; some workers on io_uring, the others on epoll

; -----------------------------------------------------------------------------
; httpasm_client_response (httpasm.h): what httpasm_client_send reads (96 octets). Every
; pointer is valid until the next call on the client.
; -----------------------------------------------------------------------------
struc httpasm_client_response
    .head:              resb httpasm_response_head_size ; status, reason, fields, flags
    .body:              resq 1  ; the decoded body
    .body_length:       resq 1
    .trailers:          resq 1  ; a chunked body's trailer fields, or NULL
    .trailer_count:     resd 1
    .result:            resd 1  ; (M4 step 9b) int32: this response's answer - 0, or what httpasm_client_send would
                                ; answer for its request alone (httpasm_client_send_many's per request)
endstruc

extern httpasm_abi_version          ; uint32_t (void)
extern httpasm_struct_size          ; uint32_t (uint32_t which)
extern httpasm_cpu_found            ; uint64_t (void): HTTPASM_CPU_* bits the CPU and OS offer
extern httpasm_cpu_features         ; uint64_t (void): the bits the library uses
extern httpasm_cpu_limit            ; uint64_t (uint64_t cap): replaces the cap, returns the bits used
extern httpasm_sha256_init          ; void (httpasm_sha256_ctx *h)
extern httpasm_sha256_update        ; void (httpasm_sha256_ctx *h, const uint8_t *data, size_t n)
extern httpasm_sha256_final         ; void (httpasm_sha256_ctx *h, uint8_t digest[32]): wipes h
extern httpasm_sha256               ; void (const uint8_t *data, size_t n, uint8_t digest[32])
extern httpasm_sha1_init            ; void (httpasm_sha1_ctx *h): SHA-1, for the protocols that fix it
extern httpasm_sha1_update          ; void (httpasm_sha1_ctx *h, const uint8_t *data, size_t n)
extern httpasm_sha1_final           ; void (httpasm_sha1_ctx *h, uint8_t digest[20]): wipes h
extern httpasm_sha1                 ; void (const uint8_t *data, size_t n, uint8_t digest[20])
extern httpasm_md5_init             ; void (httpasm_md5_ctx *h): MD5, for HTTP Digest alone (C5)
extern httpasm_md5_update           ; void (httpasm_md5_ctx *h, const uint8_t *data, size_t n)
extern httpasm_md5_final            ; void (httpasm_md5_ctx *h, uint8_t digest[16]): wipes h
extern httpasm_md5                  ; void (const uint8_t *data, size_t n, uint8_t digest[16])
extern httpasm_sha224_init          ; void (httpasm_sha256_ctx *h): SHA-224 in SHA-256's context (fed by _sha256_update)
extern httpasm_sha224_final         ; void (httpasm_sha256_ctx *h, uint8_t digest[28]): wipes h
extern httpasm_sha224               ; void (const uint8_t *data, size_t n, uint8_t digest[28])
extern httpasm_sha512_224_init      ; void (httpasm_sha512_ctx *h): SHA-512/224 (fed by _sha512_update)
extern httpasm_sha512_224_final     ; void (httpasm_sha512_ctx *h, uint8_t digest[28]): wipes h
extern httpasm_sha512_224           ; void (const uint8_t *data, size_t n, uint8_t digest[28])
extern httpasm_sha512_256_init      ; void (httpasm_sha512_ctx *h): SHA-512/256 (fed by _sha512_update)
extern httpasm_sha512_256_final     ; void (httpasm_sha512_ctx *h, uint8_t digest[32]): wipes h
extern httpasm_sha512_256           ; void (const uint8_t *data, size_t n, uint8_t digest[32])
extern httpasm_sha512_init          ; void (httpasm_sha512_ctx *h)
extern httpasm_sha384_init          ; void (httpasm_sha512_ctx *h): the same context, SHA-384's H(0)
extern httpasm_sha512_update        ; void (httpasm_sha512_ctx *h, const uint8_t *data, size_t n): both
extern httpasm_sha512_final         ; void (httpasm_sha512_ctx *h, uint8_t digest[64]): wipes h
extern httpasm_sha384_final         ; void (httpasm_sha512_ctx *h, uint8_t digest[48]): wipes h
extern httpasm_sha512               ; void (const uint8_t *data, size_t n, uint8_t digest[64])
extern httpasm_sha384               ; void (const uint8_t *data, size_t n, uint8_t digest[48])
extern httpasm_sha3_224_init        ; void (httpasm_sha3_ctx *h): rate 144
extern httpasm_sha3_256_init        ; void (httpasm_sha3_ctx *h): rate 136
extern httpasm_sha3_384_init        ; void (httpasm_sha3_ctx *h): rate 104
extern httpasm_sha3_512_init        ; void (httpasm_sha3_ctx *h): rate 72
extern httpasm_shake128_init        ; void (httpasm_sha3_ctx *h): rate 168
extern httpasm_shake256_init        ; void (httpasm_sha3_ctx *h): rate 136
extern httpasm_sha3_update          ; void (httpasm_sha3_ctx *h, const uint8_t *data, size_t n)
extern httpasm_sha3_final           ; void (httpasm_sha3_ctx *h, uint8_t *digest): (200 - rate) / 2 octets; wipes h
extern httpasm_shake_squeeze        ; void (httpasm_sha3_ctx *h, uint8_t *out, size_t n): the stream goes on
extern httpasm_sha3_224             ; void (data, n, digest[28])
extern httpasm_sha3_256             ; void (data, n, digest[32])
extern httpasm_sha3_384             ; void (data, n, digest[48])
extern httpasm_sha3_512             ; void (data, n, digest[64])
extern httpasm_shake128             ; void (data, n, out, out_n)
extern httpasm_shake256             ; void (data, n, out, out_n)
extern httpasm_hmac_sha256_init     ; void (httpasm_hmac_sha256_ctx *h, const uint8_t *key, size_t n)
extern httpasm_hmac_sha256_update   ; void (httpasm_hmac_sha256_ctx *h, const uint8_t *data, size_t n)
extern httpasm_hmac_sha256_final    ; void (httpasm_hmac_sha256_ctx *h, uint8_t mac[32]): wipes h
extern httpasm_hmac_sha256          ; void (key, key_length, data, n, mac[32])
extern httpasm_hkdf_sha256_extract  ; void (salt, salt_length, ikm, ikm_length, prk[32])
extern httpasm_hkdf_sha256_expand   ; int (prk, prk_length, info, info_length, okm, length): 0, -1 past 8160
extern httpasm_aes_init             ; int (httpasm_aes_key *k, const uint8_t *key, size_t length): 0, -1 (not 16, 24 or 32)
extern httpasm_aes_gcm_init         ; int (httpasm_aes_gcm_key *k, const uint8_t *key, size_t length): 0, -1
extern httpasm_aes_gcm_seal         ; int (k, nonce[12], aad, aad_length, in, length, out, tag[16]): 0, -1 past the limits
extern httpasm_aes_gcm_open         ; int (k, nonce[12], aad, aad_length, in, length, tag[16], out): 0, -1 (out zeroed)
extern httpasm_aes_encrypt_block    ; void (const httpasm_aes_key *k, const uint8_t in[16], uint8_t out[16])
extern httpasm_aes_decrypt_block    ; void (const httpasm_aes_key *k, const uint8_t in[16], uint8_t out[16]): M3, the inverse cipher
extern httpasm_aes_cbc_encrypt      ; int (k, iv[16], in, length, out): raw CBC, 0, -1 (a partial block)
extern httpasm_aes_cbc_decrypt      ; int (k, iv[16], in, length, out): raw CBC, 0, -1 (a partial block)
extern httpasm_pkcs7_unpad          ; int64_t (data, length, block): the content's length, -1 (constant time)
extern httpasm_chacha20             ; void (key[32], uint32_t counter, nonce[12], in, length, out): counter wraps at 2^32
extern httpasm_poly1305             ; void (key[32], message, length, tag[16]): a one-time key per message
extern httpasm_chacha20_poly1305_seal ; int (key[32], nonce[12], aad, aad_length, in, length, out, tag[16]): 0, -1 past 2^38 - 64
extern httpasm_chacha20_poly1305_open ; int (key[32], nonce[12], aad, aad_length, in, length, tag[16], out): 0, -1 (out zeroed)
extern httpasm_x25519               ; int (out[32], scalar[32], point[32]): 0, -1 when out is all zeros (small-order point)
extern httpasm_x25519_public_key    ; void (out[32], scalar[32]): X25519(scalar, 9)
extern httpasm_x448                 ; int (out[56], scalar[56], point[56]): 0, -1 when out is all zeros (small-order point)
extern httpasm_x448_public_key      ; int (out[56], scalar[56]): X448(scalar, 5); -1 for the one all-zero key (scalar 4q)
extern httpasm_p256_public_key      ; int (public_key[65], private_key[32]): 0, -1 when the key is not in [1, n)
extern httpasm_p256_ecdh            ; int (shared[32], private_key[32], peer_key[65]): 0, -1 (key or point refused; zeros)
extern httpasm_p256_sign            ; int (signature[64], private_key[32], digest, length, entropy[32] or NULL): 0, -1
extern httpasm_p256_verify          ; int (public_key[65], digest, length, signature[64]): 0 valid, -1 not
extern httpasm_p384_public_key      ; int (public_key[97], private_key[48]): 0, -1 when the key is not in [1, n)
extern httpasm_p384_ecdh            ; int (shared[48], private_key[48], peer_key[97]): 0, -1 (key or point refused; zeros)
extern httpasm_p384_sign            ; int (signature[96], private_key[48], digest, length, entropy[48] or NULL): 0, -1
extern httpasm_p384_verify          ; int (public_key[97], digest, length, signature[96]): 0 valid, -1 not
extern httpasm_p521_public_key      ; int (public_key[133], private_key[66]): 0, -1 when the key is not in [1, n)
extern httpasm_p521_ecdh            ; int (shared[66], private_key[66], peer_key[133]): 0, -1 (key or point refused; zeros)
extern httpasm_p521_sign            ; int (signature[132], private_key[66], digest, length, entropy[66] or NULL): 0, -1
extern httpasm_p521_verify          ; int (public_key[133], digest, length, signature[132]): 0 valid, -1 not
extern httpasm_ed25519_public_key   ; void (public_key[32], private_key[32]): A of the seed
extern httpasm_ed25519_private_key_init ; void (httpasm_ed25519_private_key *key, private_key[32]): a mod L, prefix, A
extern httpasm_ed25519_sign         ; void (signature[64], const httpasm_ed25519_private_key *key, message, length)
extern httpasm_ed25519_verify       ; int (public_key[32], message, length, signature[64]): 0 valid, -1 not
extern httpasm_ed448_public_key     ; void (public_key[57], private_key[57])
extern httpasm_ed448_private_key_init ; void (key, private_key[57])
extern httpasm_ed448_sign           ; int (signature[114], key, message, length, context, context_length): 0, -1 context over 255
extern httpasm_ed448_verify         ; int (public_key[57], message, length, context, context_length, signature[114]): 0 valid, -1 not
extern httpasm_mlkem512_keypair     ; void (ek[800], dk[1632], seed[64])
extern httpasm_mlkem512_encaps      ; int (c[768], shared[32], ek[800], m[32]): 0, -1 (ek's modulus check; zeros)
extern httpasm_mlkem512_decaps      ; int (shared[32], dk[1632], c[768]): 0, -1 (dk's hash check; zeros)
extern httpasm_mlkem768_keypair     ; void (ek[1184], dk[2400], seed[64])
extern httpasm_mlkem768_encaps      ; int (c[1088], shared[32], ek[1184], m[32])
extern httpasm_mlkem768_decaps      ; int (shared[32], dk[2400], c[1088])
extern httpasm_mlkem1024_keypair    ; void (ek[1568], dk[3168], seed[64])
extern httpasm_mlkem1024_encaps     ; int (c[1568], shared[32], ek[1568], m[32])
extern httpasm_mlkem1024_decaps     ; int (shared[32], dk[3168], c[1568])
extern httpasm_ffdhe_size           ; size_t (group): p's octets (256 .. 1024), 0 for another code
extern httpasm_ffdhe_public_key     ; int (group, public_key[size], x, x_length): 0, -1 (group, length)
extern httpasm_ffdhe_shared         ; int (group, shared[size], x, x_length, peer[size]): 0, -1 (and 1 < Y < p - 1)
extern httpasm_rsa_public_key_init  ; int (httpasm_rsa_public_key *key, n, n_length, e, e_length): 0, -1 refused
extern httpasm_rsa_verify_pkcs1     ; int (key, hash, digest, signature, signature_length): 0 valid, -1 not
extern httpasm_rsa_verify_pss       ; int (key, hash, digest, salt_length, signature, signature_length): 0 valid, -1 not
extern httpasm_rsa_private_key_init ; int (httpasm_rsa_private_key *key, const httpasm_rsa_private_numbers *numbers): 0, -1 refused
extern httpasm_rsa_sign_pkcs1       ; int (key, hash, digest, signature, signature_length): 0, -1 (signature zeroed)
extern httpasm_rsa_sign_pss         ; int (key, hash, digest, salt, salt_length, signature, signature_length): 0, -1
extern httpasm_random               ; int (void *buffer, size_t length): 0, or -errno (getrandom refused)
extern httpasm_hmac_sha384_init     ; void (httpasm_hmac_sha384_ctx *h, const uint8_t *key, size_t n)
extern httpasm_hmac_sha384_update   ; void (httpasm_hmac_sha384_ctx *h, const uint8_t *data, size_t n)
extern httpasm_hmac_sha384_final    ; void (httpasm_hmac_sha384_ctx *h, uint8_t mac[48]): wipes h
extern httpasm_hmac_sha384          ; void (key, key_length, data, n, mac[48])
extern httpasm_hkdf_sha384_extract  ; void (salt, salt_length, ikm, ikm_length, prk[48])
extern httpasm_hkdf_sha384_expand   ; int (prk, prk_length, info, info_length, okm, length): 0, -1 past 12240
extern httpasm_hmac_sha512_init     ; void (httpasm_hmac_sha512_ctx *h, const uint8_t *key, size_t n)
extern httpasm_hmac_sha512_update   ; void (httpasm_hmac_sha512_ctx *h, const uint8_t *data, size_t n)
extern httpasm_hmac_sha512_final    ; void (httpasm_hmac_sha512_ctx *h, uint8_t mac[64]): wipes h
extern httpasm_hmac_sha512          ; void (key, key_length, data, n, mac[64])
extern httpasm_hkdf_sha512_extract  ; void (salt, salt_length, ikm, ikm_length, prk[64])
extern httpasm_hkdf_sha512_expand   ; int (prk, prk_length, info, info_length, okm, length): 0, -1 past 16320
extern httpasm_hmac_sha1_init       ; void (httpasm_hmac_sha1_ctx *h, const uint8_t *key, size_t n)
extern httpasm_hmac_sha1_update     ; void (httpasm_hmac_sha1_ctx *h, const uint8_t *data, size_t n)
extern httpasm_hmac_sha1_final      ; void (httpasm_hmac_sha1_ctx *h, uint8_t mac[20]): wipes h
extern httpasm_hmac_sha1            ; void (key, key_length, data, n, mac[20])
extern httpasm_hkdf_sha1_extract    ; void (salt, salt_length, ikm, ikm_length, prk[20])
extern httpasm_hkdf_sha1_expand     ; int (prk, prk_length, info, info_length, okm, length): 0, -1 past 5100
extern httpasm_hmac_sha224_init     ; void (httpasm_hmac_sha256_ctx *h, key, n): HMAC-SHA224 (PBKDF2's PRF)
extern httpasm_hmac_sha224_update   ; void (h, data, n)
extern httpasm_hmac_sha224_final    ; void (h, uint8_t mac[28]): wipes h
extern httpasm_hmac_sha224          ; void (key, key_length, data, n, mac[28])
extern httpasm_hmac_sha512_224_init ; void (httpasm_hmac_sha512_ctx *h, key, n): HMAC-SHA512/224
extern httpasm_hmac_sha512_224_update ; void (h, data, n)
extern httpasm_hmac_sha512_224_final ; void (h, uint8_t mac[28]): wipes h
extern httpasm_hmac_sha512_224      ; void (key, key_length, data, n, mac[28])
extern httpasm_hmac_sha512_256_init ; void (httpasm_hmac_sha512_ctx *h, key, n): HMAC-SHA512/256
extern httpasm_hmac_sha512_256_update ; void (h, data, n)
extern httpasm_hmac_sha512_256_final ; void (h, uint8_t mac[32]): wipes h
extern httpasm_hmac_sha512_256      ; void (key, key_length, data, n, mac[32])
extern httpasm_pbkdf2               ; int (prf, password, password_length, salt, salt_length, iterations, out, length): 0, -1 (M3, RFC 8018 5.2)
extern httpasm_tls12_prf_sha256     ; void (secret, secret_length, label, label_length, seed, seed_length, out, length): TLS 1.2's PRF (RFC 5246 5)
extern httpasm_tls12_prf_sha384     ; void (the same): over HMAC-SHA384 (RFC 5289's *_SHA384 suites)
extern httpasm_rc2_cbc_decrypt      ; int (key, key_length, effective_bits, iv[8], in, length, out): 0, -1 (RFC 2268, decryption only)
extern httpasm_des_ede3_cbc_decrypt ; int (key[24], iv[8], in, length, out): 0, -1 (3DES-CBC, decryption only; ~40 KiB of stack)
extern httpasm_asn1_read            ; int (httpasm_asn1 *element, const uint8_t *in, size_t length, int rules): 0, -1
extern httpasm_asn1_check           ; int (const httpasm_asn1 *element, uint32_t type, int rules): 0, -1
extern httpasm_asn1_check_set_of    ; int (const httpasm_asn1 *set, int rules): 0, -1
extern httpasm_asn1_octets          ; int64_t (element, out, capacity, rules): the octets, -1
extern httpasm_asn1_bits            ; int64_t (element, out, capacity, uint32_t *unused, rules): the octets, -1
extern httpasm_pem_read             ; int (httpasm_pem *block, text, length, der, capacity): 0, 1 none, -1 malformed, -2 too small
extern httpasm_pem_text_length      ; size_t (label_length, der_length): the octets httpasm_pem_write writes (M3 step 3)
extern httpasm_pem_write            ; int64_t (text, capacity, label, label_length, der, der_length): the octets, -1 label refused, -2 short
extern httpasm_der_init             ; void (httpasm_der *w, buffer, capacity): DER's writer, back to front (M3 step 3)
extern httpasm_der_mark             ; size_t (w): where the encoding starts now
extern httpasm_der_result           ; int64_t (w, const uint8_t **encoding): its length, -1 once a write failed
extern httpasm_der_wrap             ; int (w, tag, mark): the octets since mark become one element's contents (read back under DER)
extern httpasm_der_raw              ; int (w, octets, length): octets in front as they are
extern httpasm_der_boolean          ; int (w, value)
extern httpasm_der_null             ; int (w)
extern httpasm_der_integer          ; int (w, magnitude, length): a non-negative INTEGER from its big-endian magnitude
extern httpasm_der_int64            ; int (w, int64_t value)
extern httpasm_der_octet_string     ; int (w, octets, length)
extern httpasm_der_bit_string       ; int (w, bits, length, unused)
extern httpasm_der_oid              ; int (w, const uint32_t *arcs, count)
extern httpasm_der_string           ; int (w, type, text, length): a restricted character string
extern httpasm_der_time             ; int (w, int64_t seconds): RFC 5280's UTCTime or GeneralizedTime
extern httpasm_der_generalized_time ; int (w, int64_t seconds)
extern httpasm_der_sort             ; int (w, mark): the elements since mark in SET OF order (X.690 11.6)
extern httpasm_private_key_load     ; int (httpasm_private_key *key, data, length): the kind, -1 refused, -2 encrypted (httpasm_private_key_load_encrypted)
extern httpasm_certificate_read     ; int (httpasm_certificate *c, der, length): 0, -1
extern httpasm_public_key_read      ; int (httpasm_public_key *key, spki, length): the kind, -1
extern httpasm_private_key_matches  ; int (const httpasm_private_key *key, const httpasm_public_key *pub): 0 a pair, -1
extern httpasm_certificate_extension ; int (certificate, oid, oid_length, const uint8_t **value, size_t *value_length): 0 none, 1, 2 critical, -1 twice
extern httpasm_x500_prepare         ; int64_t (out, capacity, uint32_t type, value, length): RFC 4518's prepared UTF-8, -1 Undefined, -2 short (M3 step 4a)
extern httpasm_name_equal           ; int (a, a_length, b, b_length): 1 the Names match (RFC 5280 7.1), 0 not, -1 not a Name
extern httpasm_name_canonical       ; int64_t (out, capacity, name, length): the canonical Name's octets, -1 not a Name, -2 short (HTTPASM_NAME_VALUE_MAX per value)
extern httpasm_uri_equal            ; int (a, a_length, b, b_length): 1 the same URI as RFC 5280 7.4 prepares URIs, 0 not (M3 step 10a)
extern httpasm_certificate_extensions ; int (httpasm_x509_extensions *x, const httpasm_certificate *c): 0, -1 a rule broken (M3 step 4b)
extern httpasm_general_name_read    ; int64_t (name, in, length, uint32_t flags): the GeneralName's length, -1
extern httpasm_general_subtree_read ; int64_t (base, in, length): the GeneralSubtree's length, -1 (minimum, maximum refused)
extern httpasm_policy_read          ; int64_t (policy, in, length): the PolicyInformation's length, -1
extern httpasm_policy_mapping_read  ; int64_t (mapping, in, length): the PolicyMapping's length, -1 (anyPolicy refused)
extern httpasm_distribution_point_read ; int64_t (point, in, length): the DistributionPoint's length, -1
extern httpasm_access_description_read ; int64_t (description, in, length): the AccessDescription's length, -1
extern httpasm_crl_read             ; int (httpasm_crl *crl, der, length): 0, -1 (M3 step 4c: the CRL checked whole)
extern httpasm_crl_cursor_init      ; void (httpasm_crl_cursor *cursor, const httpasm_crl *crl)
extern httpasm_crl_next             ; int (cursor, httpasm_crl_entry *entry): 1 an entry, 0 the end, -1 no entry
extern httpasm_crl_extensions       ; int (httpasm_x509_crl_extensions *x, const httpasm_crl *crl): 0, -1 a rule broken
extern httpasm_signature_verify     ; int (key, algorithm, algorithm_length, data, length, signature, signature_length): 0, -1, -4 unsupported (M3 step 6a)
extern httpasm_certificate_verify   ; int (const httpasm_certificate *c, const httpasm_public_key *issuer): 0, -1, -4 unsupported
extern httpasm_trust_store_room     ; size_t (size_t anchors, size_t der_octets): a store's capacity (M3 step 6b)
extern httpasm_trust_store_init     ; int (httpasm_trust_store *store, void *room, size_t capacity): 0, -1
extern httpasm_trust_store_add      ; int (store, const uint8_t *der, size_t length): 1 added, 0 held, -1 no anchor, -2 full
extern httpasm_trust_store_add_pem  ; int64_t (store, const uint8_t *text, size_t length): the anchors added, -1, -2 (all or nothing)
extern httpasm_trust_store_anchor   ; const httpasm_trust_anchor * (store, size_t i), NULL past the last
extern httpasm_trust_store_query    ; int (store, httpasm_trust_query *query, const uint8_t *name, size_t length): 0, -1 no Name
extern httpasm_trust_store_next     ; const httpasm_trust_anchor * (store, query): the next match, NULL
extern httpasm_trust_store_load     ; httpasm_trust_store * (const char *const *paths, size_t count, int *error) (trust.asm)
extern httpasm_trust_store_load_first   ; httpasm_trust_store * (files, file_count, dirs, dir_count, int *error): the first file that reads, and the directories
extern httpasm_trust_store_load_system  ; httpasm_trust_store * (int *error): load_first over the distributions' places
extern httpasm_trust_store_free     ; void (httpasm_trust_store *store): a loaded store freed
extern httpasm_crl_store_room       ; size_t (size_t crls, size_t entries, size_t der_octets): a store's capacity (M3 step 7a)
extern httpasm_crl_store_init       ; int (httpasm_crl_store *store, void *room, size_t capacity): 0, -1
extern httpasm_crl_store_add        ; int (store, const uint8_t *der, size_t length): 1 added, 0 held, -1 no CRL, -2 full, -3 unusable
extern httpasm_crl_store_load       ; httpasm_crl_store * (const char *const *paths, size_t count, int *error) (7d: trust.asm)
extern httpasm_crl_store_free       ; void (httpasm_crl_store *store): a loaded store freed (7d)
extern httpasm_path_work            ; size_t (size_t count): the work room a path of count certificates needs (M3 step 6c)
extern httpasm_path_validate        ; int (result, anchor, certificates, lengths, count, options, work, work_size): 0 valid, -1 not (result says why), -2 work/arguments
extern httpasm_chain_work           ; size_t (size_t count): the work room a search over count received certificates needs (M3 step 6d)
extern httpasm_chain_verify         ; int (chain_result, store, certificates, lengths, count, options, work, work_size): 0 a path valid, -1 none (result says why), -2 work/arguments
extern httpasm_identity_dns         ; int (extensions, name, length): 1 a dNSName matches the DNS-ID, 0 none, -1 no name (M3 step 6e, RFC 9525)
extern httpasm_identity_ip          ; int (extensions, address, length 4|16): 1 an iPAddress matches, 0 none, -1 arguments
extern httpasm_identity_host        ; int (extensions, host, length): RFC 9110 4.3.4 - an IP literal an IP-ID, else a DNS-ID
extern httpasm_ip_parse             ; int (address[16], text, length): 4 IPv4, 16 IPv6, -1 no address (RFC 3986)
extern httpasm_socks_write          ; int (httpasm_socks *, out, capacity): the SOCKS message due, 0 none, -1 refused (C5)
extern httpasm_socks_read           ; int (httpasm_socks *, in, length): an answer's octets, 0 not whole, < 0 the server refused
extern httpasm_pkcs12_kdf           ; int (hash, id, password, password_length, salt, salt_length, iterations, out, length): 0, -1 (M3 step 5, RFC 7292 App. B)
extern httpasm_pbkdf1_sha1          ; int (password, password_length, salt[8], iterations, out[16]): 0, -1 (RFC 8018 5.1, PBES1)
extern httpasm_pkcs12_password      ; int64_t (out, capacity, utf8, length): the BMPString password's octets, -1 (RFC 7292 B.1)
extern httpasm_pkcs7_certificates   ; int64_t (in, length, certificates, lengths, capacity): a certs-only CMS message's certificates, -1 (7d)
extern httpasm_pkcs12_load          ; int (httpasm_pkcs12 *p12, httpasm_private_key *key or NULL, pfx, length, password, password_length): the kind, 0 no key, -1..-5
extern httpasm_private_key_load_encrypted ; int (key, data, length, password, password_length): the kind, -1 malformed, -2 wrong password, -4 unsupported, -5 work
extern httpasm_tls13_extract        ; int (hash, salt, salt_length, ikm, ikm_length, secret): 0, -1
extern httpasm_tls13_expand_label   ; int (hash, secret, label, label_length, context, context_length, out, length): 0, -1
extern httpasm_tls13_derive_secret  ; int (hash, secret, label, label_length, transcript_hash or NULL, out): 0, -1
extern httpasm_tls13_finished       ; int (hash, base_key, transcript_hash, verify_data): 0, -1
extern httpasm_tls13_update_secret  ; int (hash, secret, next): 0, -1
extern httpasm_tls13_export         ; int (hash, exporter_secret, label, label_length, context, context_length, out, length): 0, -1
extern httpasm_tls_record_length    ; int64_t (in, length): the record's length, 0 for more, -record_overflow
extern httpasm_tls13_record_key_init ; int (httpasm_tls13_record_key *key, suite, traffic_secret): 0, -1
extern httpasm_tls13_seal           ; int64_t (key, content_type, content, length, padding, out, capacity): the record's length, -1, -2
extern httpasm_tls13_open           ; int64_t (key, record, length, uint8_t *content_type): the content's length, or -alert
extern httpasm_tls12_record_length  ; int64_t (in, length): a TLS 1.2 record's length, 0 for more, -record_overflow past 2^14 + 2048 (M3 step 9a)
extern httpasm_tls12_record_key_init ; int (key, suite, write_key, write_iv): 0, -1
extern httpasm_tls12_seal           ; int64_t (key, content_type, content, length, out, capacity): the record's length, -1, -2
extern httpasm_tls12_open           ; int64_t (key, record, length, uint8_t **content): the plaintext's length, or -alert
extern httpasm_tls12_master_secret  ; int (hash, premaster, premaster_length, session_hash, master): 0, -1 (RFC 7627)
extern httpasm_tls12_finished       ; int (hash, master, server, transcript_hash, verify_data): 0, -1
extern httpasm_tls12_record_keys    ; int (suite, master, client_random, server_random, client, server): 0, -1
extern httpasm_tls_message          ; int64_t (in, length, uint32_t *type, size_t *body_length): the message's length, 0 for more
extern httpasm_tls_extensions_read  ; int (httpasm_tls_extensions *ext, message bit, block, length): 0, -alert
extern httpasm_tls13_hello_read     ; int (httpasm_tls13_hello *hello, type 1 or 2, body, length): 0, -alert, -1
extern httpasm_tls13_extensions_message_read ; int (ext, message bit, body, length): 0, -alert
extern httpasm_tls13_certificate_request_read ; int (ext, const uint8_t **context, size_t *context_length, body, length): 0, -alert
extern httpasm_tls13_certificate_read ; int64_t (body, length, **context, *context_length, **list, *list_length): entries, -alert
extern httpasm_tls13_certificate_entry ; int64_t (list, list_length, offset, **cert, *cert_length, ext): the next offset, -alert
extern httpasm_tls13_certificate_verify_read ; int (body, length, uint32_t *scheme, **signature, *signature_length): 0, -alert
extern httpasm_tls13_new_session_ticket_read ; int (ext, body, length, uint64_t *lifetime_age_add, **nonce, **ticket): 0, -alert
extern httpasm_tls13_key_update_read ; int (body, length): 0, 1, -alert
extern httpasm_tls_random            ; int (context, out, length): getrandom as the engine's random source
extern httpasm_tls_time              ; uint64_t (context): CLOCK_REALTIME's milliseconds as the engine's clock (4e)
extern httpasm_quic_room             ; void * (context, memory, octets): the heap as a QUIC connection's room (C4g)
extern httpasm_tls13_binder          ; int (hash, psk, psk_length, external, transcript_hash, binder): 0, -1
extern httpasm_tls13_ticket_keys_add ; int (httpasm_tls13_ticket_keys *keys, name[16], secret[32]): 0, -1
extern httpasm_tls13_replay_init     ; int (httpasm_tls13_replay *filter, size, tolerance, now): 0, -1
extern httpasm_tls13_replay_check    ; int (filter, key, length, expected, now): 0 (fresh: recorded), 1 (refuse 0-RTT)
extern httpasm_tls13_server_config_init ; int (config, chain, lengths, count, buffer, capacity): 0, -1, -2, -3
extern httpasm_tls13_server_init     ; int (connection, config, memory, length): 0, -1
extern httpasm_tls13_client_config_init ; int (config, chain, lengths, count, buffer, capacity): 0, -1, -2, -3
extern httpasm_tls13_client_init     ; int (connection, config, memory, length, options): 0, -1,
                                     ; -2 (a session it cannot offer), -3 (options it refuses);
                                     ; 0 queued the ClientHello (a session's PSK offered)
extern httpasm_tls13_session_save    ; int64_t (connection, index, out, capacity): a TICKET event's session's
                                     ; octets, 0, or minus those it needs
extern httpasm_tls13_resumed         ; int (connection, uint8_t leaf[32]): -1, 0, 1, 2
extern httpasm_tls13_receive         ; int64_t (connection, in, length, event): consumed, 0 (more), -1 (failed)
extern httpasm_tls13_output          ; size_t (connection, const uint8_t **out): octets queued
extern httpasm_tls13_output_done     ; void (connection, n)
extern httpasm_tls13_send            ; int64_t (connection, data, length): octets taken, -1
extern httpasm_tls13_send_to         ; int64_t (connection, data, length, out, capacity, size_t *written):
                                     ;   send's records into the caller's buffer, behind an empty output
extern httpasm_tls13_close           ; int (connection): 0, -1
extern httpasm_tls13_abort           ; int (connection, alert 1 to 255): 0, -1
extern httpasm_tls13_hold_tickets    ; void (a server's connection, right behind its init)
extern httpasm_tls13_give_tickets    ; int (connection): 0, -1
extern httpasm_tls13_key_update      ; int (connection, request): 0, -1
extern httpasm_tls13_request_certificate ; int (connection): 0, -1 (post-handshake authentication)
extern httpasm_tls13_negotiated      ; int (connection, *suite, *group, *scheme): 0, 1, 2, -1
extern httpasm_tls13_version         ; int (connection): 0x0304, 0x0303 (M3 step 9), 0 before settled
extern httpasm_tls13_peer_certificates ; int (connection, *list, *length): entries, -1 before the client's Certificate
extern httpasm_tls_server_end_point ; int (certificate, length, uint8_t out[64]): (M5's client, C5) RFC 5929 4's hash of it; 0: none
; TLS 1.3's QUIC mode (M4 step 3; httpasm.h: "TLS 1.3's QUIC mode")
extern httpasm_tls13_quic_server_init ; int (connection, config, memory, length, params, n, context, n): 0, -1
extern httpasm_tls13_quic_client_init ; int (connection, config, memory, length, options, params, n): as client_init
extern httpasm_tls13_quic_receive     ; int64_t (connection, level, data, length, event): length, or -1 (failed)
extern httpasm_tls13_quic_output      ; size_t (connection, *level, *out): the first chunk's octets, 0: none
extern httpasm_tls13_quic_output_done ; void (connection, n)
extern httpasm_tls13_quic_secret      ; int (connection, level, write, secret[48], *suite): octets, 0, -1
extern httpasm_tls13_quic_discard     ; void (connection, level)
extern httpasm_tls13_quic_params      ; int (connection, *params, *length): 0, -1 before they came
extern httpasm_tls13_quic_version     ; int (connection, version): 0, -1 for a record connection
extern httpasm_tls13_peer_verified   ; int (connection, httpasm_chain_result *): 0 not validated,
                                     ;   1 validated here (its result), 2 resumed from a validated handshake (6f)
extern httpasm_tls13_peer_ct         ; int (connection, httpasm_ct_result *): 0 not judged, 1 judged
                                     ;   here (its result), 2 resumed, judged compliant behind it (8b)
extern httpasm_tls13_wipe            ; void (connection)
extern httpasm_token_length         ; size_t (const uint8_t *p, size_t n)
extern httpasm_field_value_scan     ; size_t (const uint8_t *p, size_t n)
extern httpasm_field_id             ; uint32_t (const uint8_t *name, size_t n)
extern httpasm_field_name           ; const uint8_t * (uint32_t id, size_t *length)
extern httpasm_alt_svc_next         ; int (value, length, offset, httpasm_alt_svc *): 1, 2 "clear", 0, -1 (C4c)
; HTTP authentication (M5's client, C5: RFC 9110 11, RFC 7616, RFC 7617)
extern httpasm_challenge_next       ; int (value, length, offset, httpasm_challenge *): 1, 0 the end, -1 malformed
extern httpasm_auth_param_next      ; int (text, length, offset, httpasm_auth_param *): 1, 0 the end, -1 malformed
extern httpasm_auth_param_value     ; size_t (httpasm_auth_param *, out, capacity): its octets, the quoted-pairs undone
extern httpasm_auth_choose          ; uint32_t (fields, count, field id, schemes, httpasm_challenge *): HTTPASM_AUTH_* or 0
extern httpasm_basic_text_length    ; size_t (user_length, password_length)
extern httpasm_basic_write          ; int64_t (out, capacity, user, user_length, password, password_length)
extern httpasm_basic_covers         ; int (authenticated, authenticated_length, target, target_length): 1, 0
extern httpasm_digest_strength      ; int (httpasm_challenge *): 0 not to be answered, 1 MD5, 2 a SHA-2
extern httpasm_digest_stale         ; int (httpasm_challenge *): 1, 0
extern httpasm_digest_size          ; size_t (httpasm_challenge *, user_length)
extern httpasm_digest_init          ; int (httpasm_digest *, size, httpasm_challenge *, user, user_length, password,
                                    ;   password_length, random, random_length): 0 or -HTTPASM_ERROR_AUTH_*
extern httpasm_digest_wipe          ; void (httpasm_digest *)
extern httpasm_digest_qop           ; uint32_t (httpasm_digest *): HTTPASM_DIGEST_AUTH, _AUTH_INT
extern httpasm_digest_text_length   ; size_t (httpasm_digest *, target_length)
extern httpasm_digest_write         ; int64_t (httpasm_digest *, httpasm_digest_request *, out, capacity)
extern httpasm_digest_verify        ; int (httpasm_digest *, httpasm_digest_request *, info, length): 1, 0, -error
extern httpasm_digest_next_size     ; size_t (httpasm_digest *, length)
extern httpasm_digest_next          ; int (httpasm_digest *, info, length, httpasm_digest *next, size): 1, 0, -error
extern httpasm_digest_covers        ; int (httpasm_digest *, origin, origin_length, target, target_length): 1, 0
extern httpasm_digest_content_init  ; void (httpasm_digest *, httpasm_sha512_ctx *h)
extern httpasm_digest_content_update ; void (httpasm_digest *, httpasm_sha512_ctx *h, data, n)
extern httpasm_digest_content_final ; void (httpasm_digest *, httpasm_sha512_ctx *h, out): 16 or 32 octets; wipes h
extern httpasm_h1_parse_request     ; int64_t (buf, len, scan_from, limits, request, fields)
extern httpasm_h1_parse_response    ; int64_t (buf, len, scan_from, limits, request_method, head, fields)
extern httpasm_h1_chunked_decode    ; int64_t (state, in, len, produced)
extern httpasm_h1_parse_trailers    ; int64_t (buf, len, scan_from, limits, fields, count)
extern httpasm_h1_write_response    ; int64_t (out, cap, response)
extern httpasm_h1_write_request     ; int64_t (out, cap, request)
extern httpasm_h1_write_chunk       ; int64_t (out, cap, data, len)
extern httpasm_h1_write_last_chunk  ; int64_t (out, cap, trailers, count)
extern httpasm_hpack_size           ; size_t (uint32_t limit)
extern httpasm_hpack_init           ; int (memory, size, limit, flags)
extern httpasm_hpack_decode         ; int64_t (table, block, length, output)
extern httpasm_hpack_encode_bound   ; size_t (fields, count)
extern httpasm_hpack_encode         ; int64_t (table, fields, count, out, cap)
extern httpasm_hpack_encoder_limit  ; void (table, limit)
extern httpasm_hpack_decoder_limit  ; void (table, limit)
extern httpasm_hpack_table_size     ; uint32_t (table, uint32_t *max_size)
extern httpasm_hpack_entry          ; int (table, index, field)
extern httpasm_qpack_decoder_size   ; size_t (uint32_t capacity, uint32_t blocked)
extern httpasm_qpack_decoder_init   ; int (memory, size, capacity, blocked)
extern httpasm_qpack_decoder_feed   ; int64_t (decoder, in, length): octets taken
extern httpasm_qpack_decode         ; int64_t (decoder, stream, section, length, output)
extern httpasm_qpack_decoder_cancel ; int (decoder, stream)
extern httpasm_qpack_decoder_drain  ; size_t (decoder, out, cap)
extern httpasm_qpack_decoder_table  ; uint32_t (decoder, uint32_t *capacity, uint64_t *inserted, uint64_t *first)
extern httpasm_qpack_decoder_entry  ; int (decoder, uint64_t index, field)
extern httpasm_qpack_encoder_size   ; size_t (uint32_t capacity, uint32_t sections)
extern httpasm_qpack_encoder_init   ; int (memory, size, capacity, sections, flags)
extern httpasm_qpack_encoder_settings ; int (encoder, uint64_t max_capacity, uint64_t blocked)
extern httpasm_qpack_encode_bound   ; size_t (fields, count)
extern httpasm_qpack_encode         ; int64_t (encoder, stream, fields, count, out, cap)
extern httpasm_qpack_encoder_feed   ; int64_t (encoder, in, length): octets taken
extern httpasm_qpack_encoder_drain  ; size_t (encoder, out, cap): whole instructions
extern httpasm_qpack_encoder_table  ; uint32_t (encoder, *capacity, *inserted, *first, *known)
extern httpasm_qpack_encoder_entry  ; int (encoder, uint64_t index, field)
extern httpasm_h2_request           ; int (fields, count, request, flags): flags HTTPASM_H1_RAW_TARGETS, or 0
extern httpasm_h2_trailers          ; int (fields, count)
extern httpasm_h3_request           ; int (fields, count, request, flags): HTTP/2's rules, version 30, and RFC 9114 4.3.1's
extern httpasm_h3_trailers          ; int (fields, count)
extern httpasm_h2_response          ; int (fields, count, head): a response's rules, version 20 (M4 step 9)
extern httpasm_h3_response          ; int (fields, count, head): the same rules, version 30 (M4 step 9)
extern httpasm_h3_reader_init       ; int (reader, uint32_t kind): 0, or -1 for an unknown kind
extern httpasm_h3_read              ; int64_t (reader, in, length, event): octets taken, or -HTTPASM_H3_*
extern httpasm_h3_reader_end        ; int (reader): the stream's clean end - 0, or -HTTPASM_H3_*
extern httpasm_h3_write_head        ; size_t (out, cap, type, length): DATA's, HEADERS' or an extension's head
extern httpasm_h3_write_value       ; size_t (out, cap, type, value): CANCEL_PUSH, GOAWAY, MAX_PUSH_ID
extern httpasm_h3_write_promise     ; size_t (out, cap, push_id, section_length): PUSH_PROMISE's head
extern httpasm_h3_write_settings    ; size_t (out, cap, settings, count): a SETTINGS frame
extern httpasm_quic_varint_read     ; int64_t (in, length, uint64_t *value): octets taken, 0 short
extern httpasm_quic_varint_size     ; size_t (value): 1, 2, 4, 8, or 0 past 2^62 - 1
extern httpasm_quic_varint_write    ; size_t (out, capacity, value): octets written, 0 refused
extern httpasm_quic_pn_length       ; size_t (full, int64_t largest_acked): 1 to 4
extern httpasm_quic_pn_decode       ; uint64_t (int64_t largest, truncated, octets)
extern httpasm_quic_initial_secrets ; int (version, dcid, dcid_length, client[32], server[32])
extern httpasm_quic_key_init        ; int (key, version, suite, secret)
extern httpasm_quic_key_update      ; int (current, secret, next_secret, next)
extern httpasm_quic_hp_mask         ; void (key, sample[16], mask[5])
extern httpasm_quic_hp_masks        ; void (key, samples, stride, count, masks)
extern httpasm_quic_seal            ; int64_t (key, packet, header_length, payload_length, pn): length, -1, -2
extern httpasm_quic_seals           ; int64_t (key, items, count): 0, -1, -2 (M4 step 10: a burst at a time)
extern httpasm_quic_unprotect_ct    ; int (key, packet, length, pn_offset, largest, *pn, *pn_length): 0, -1 (M4 step 10e)
extern httpasm_quic_open_ct         ; int64_t (key, packet, length, pn_offset, pn_length, pn): payload at pn_offset + 4, -1
extern httpasm_quic_unprotect       ; int64_t (key, packet, length, pn_offset, largest, uint64_t *pn): header length, -1
extern httpasm_quic_open            ; int64_t (key, packet, header_length, length, pn): payload length, -1
extern httpasm_quic_retry_tag       ; int (version, odcid, odcid_length, retry, length, tag[16])
extern httpasm_quic_retry_verify    ; int (version, odcid, odcid_length, retry, length): 0, -1
extern httpasm_quic_reset_token     ; void (key, key_length, cid, cid_length, token[16])
extern httpasm_quic_reset_token_equal ; int (a[16], b[16]): 1 equal, 0 not
extern httpasm_quic_token_seal      ; int64_t (key, nonce[12], address, address_length, content, content_length, out, capacity)
extern httpasm_quic_token_open      ; int64_t (key, address, address_length, token, length): content length, -1
extern httpasm_quic_frame_read      ; int64_t (in, length, level, frame): octets, 0 none, -error
extern httpasm_quic_frame_write     ; int64_t (frame, out, capacity): octets, -1
extern httpasm_quic_params_read     ; int (in, length, from_server, params): 0, -TRANSPORT_PARAMETER_ERROR
extern httpasm_quic_params_write    ; int64_t (params, server, out, capacity): octets, -1
extern httpasm_quic_header          ; int (datagram, size, cid_length, view): 0, -1 drop
extern httpasm_quic_version_negotiation ; int64_t (received, size, versions, count, random, out, capacity): octets, -1
extern httpasm_quic_retry           ; int64_t (received, scid, scid_length, token, token_length, out, capacity): octets, -1
extern httpasm_quic_stateless_reset ; int64_t (token[16], received, random, context, out, capacity): octets, -1
extern httpasm_quic_steer_program   ; int (multiplier, shift, out): HTTPASM_QUIC_STEER_LENGTH, -1 (6a)
extern httpasm_xdp_frame_parse      ; int (frame, length, view): 0, -1 (M4 step 11: AF_XDP's frames)
extern httpasm_xdp_frame_build      ; int64_t (frame, path, local_mac, remote_mac, payload_length, ecn, flow_label): headers' octets, -1
extern httpasm_xdp_program          ; int (port, address4, address6, map_fd, out): HTTPASM_XDP_PROGRAM_LENGTH, -1 (M4 step 11b)
extern httpasm_quic_config_init     ; int (config): 0, -1 (fills config->memory)
extern httpasm_quic_config_h3_client ; int (config, tls): 0, -1: an HTTP/3 client's, the library's choices (M5 C4a)
extern httpasm_quic_connect         ; int (c, config, memory, length, path, tls, now): 0, -1
extern httpasm_quic_accept          ; int (c, config, memory, length, datagram, size, path, ecn, now): 0, -1, -2, -3
extern httpasm_quic_receive         ; int64_t (c, datagram, size, path, ecn, now, events, capacity): events, -1
extern httpasm_quic_send            ; int64_t (c, out, capacity, now, burst): octets, -1
extern httpasm_quic_deadline        ; uint64_t (c): the next timer, UINT64_MAX none
extern httpasm_quic_expire          ; int64_t (c, now, events, capacity): events, -1
extern httpasm_quic_close           ; int (c, error, application, reason, length): 0, -1
extern httpasm_quic_state           ; int (c): HTTPASM_QUIC_STATE_*
extern httpasm_quic_scid            ; size_t (c, const uint8_t **cid): its octets
extern httpasm_quic_session_save    ; int64_t (c, index, out, capacity): octets, -1
extern httpasm_quic_send_retry      ; int64_t (config, received, path, now, out, capacity): octets, -1
extern httpasm_quic_send_refusal    ; int64_t (config, received, out, capacity): octets, -1 (M4 step 12a)
extern httpasm_quic_set_token       ; int (c, token, length): 0, -1
extern httpasm_quic_stream_open     ; int64_t (c, unidirectional): the stream's ID, -1 (6b: from here on the
                                    ; whole connection API is declared - hq-interop writes its streams)
extern httpasm_quic_stream_write    ; int (c, stream, data, length, fin): 0, -1 (data not copied: kept until ACKED)
extern httpasm_quic_streams_left    ; uint64_t (c, unidirectional): streams of ours that may open now (M5 C4a)
extern httpasm_quic_stream_detach   ; int64_t (c, stream, copy, capacity): octets kept in copy, -1 (M5 C4a)
extern httpasm_quic_stream_consumed ; int (c, stream, octets): 0, -1 (opens flow control)
extern httpasm_quic_stream_reset    ; int (c, stream, error): 0, -1
extern httpasm_quic_stream_stop     ; int (c, stream, error): 0, -1
extern httpasm_quic_stream_priority ; int (c, stream, urgency): 0, -1
extern httpasm_quic_datagram_send   ; int64_t (c, data, length): 0, -1
extern httpasm_quic_probe           ; int (c, path, now): 0, -1
extern httpasm_quic_migrate         ; int (c, path, now): 0, -1
extern httpasm_quic_max_datagram    ; size_t (c): the active path's datagram octets
extern httpasm_quic_idle_timeout    ; uint64_t (c): the idle timeout in force, us; 0 none (M5 C4a)
extern httpasm_quic_update_keys     ; int (c, now): 0, -1
extern httpasm_quic_ping            ; int (c): 0, -1
extern httpasm_quic_wipe            ; void (c)
extern httpasm_server_create        ; httpasm_server * (options, int *error)
extern httpasm_server_start         ; int (server)
extern httpasm_server_port          ; uint16_t (server)
extern httpasm_server_io            ; uint32_t (server): HTTPASM_SERVER_IO_*
extern httpasm_server_listening     ; uint32_t (server): HTTPASM_SERVER_IPV4 | _IPV6 listening (6a)
extern httpasm_server_xdp_stats     ; int (server, stats): 0, -1 not running on AF_XDP (M4 step 11b)
extern httpasm_server_stop          ; void (server)
extern httpasm_server_destroy       ; void (server)
extern httpasm_server_workers       ; uint32_t (server): the workers (one ring each under ring delivery)
extern httpasm_server_connections_refused ; uint64_t (server): clients sent away for want of a place since create
extern httpasm_ring_take            ; int (server, worker, httpasm_ring_entry *, max, timeout_ms): ring delivery's taker
extern httpasm_exchange_request     ; const httpasm_request * (exchange)
extern httpasm_exchange_body        ; const uint8_t * (exchange, size_t *length)
extern httpasm_exchange_trailers    ; const httpasm_field * (exchange, uint32_t *count)
extern httpasm_exchange_defer       ; int (exchange)
extern httpasm_exchange_respond     ; int (exchange, status, fields, count, body, length)
extern httpasm_exchange_respond_borrowed    ; int (exchange, status, fields, count, body, length, done, context): the body lent until done(context)
extern httpasm_exchange_part        ; int64_t (exchange, const httpasm_answer_part *): a part of an answer; the octets that have not left yet
extern httpasm_exchange_abort       ; int (exchange, uint64_t error): it ends here, its answer whole or not
extern httpasm_exchange_watch       ; uint32_t (exchange, events, size_t room, void *context): told once of each
extern httpasm_exchange_refuse      ; int (exchange, status, retry_after): 4xx/5xx (HTTP/1.1), REFUSED_STREAM (HTTP/2)
extern httpasm_exchange_push        ; httpasm_exchange * (exchange, promised): server push (M4 step 8), or 0
extern httpasm_exchange_tls         ; const httpasm_tls13_connection * (exchange): HTTPS's state, or 0
extern httpasm_exchange_peer        ; int (exchange, httpasm_address *peer): the client's (phase G)
extern httpasm_exchange_local       ; int (exchange, httpasm_address *local): ours, that the client speaks to (2026-12-31)
extern httpasm_exchange_connection_state ; void * (exchange, void *state): what the program keeps with the connection
extern httpasm_tls_answer           ; int (httpasm_tls_question *, uint32_t alert, uint32_t flags, void *state): 0, -EINVAL
extern httpasm_client_connect       ; httpasm_client * (const httpasm_address *, timeout_ms, int *error)
extern httpasm_client_create        ; httpasm_client * (void): not connected yet (M5's client, C5)
extern httpasm_client_open          ; int (client, const httpasm_address *, timeout_ms, config or 0, options)
extern httpasm_client_cancel        ; int (client): from another thread, its calls end with -ECANCELED
extern httpasm_client_send          ; int (client, request, body, length, response)
extern httpasm_client_close         ; void (client)
extern httpasm_client_limit         ; void (client, size_t max_response, uint32_t total_ms) (M3 step 7d)
extern httpasm_client_timeout       ; int (client, uint32_t timeout_ms): each later wait's bound (M5's client, C5)
extern httpasm_client_connect_tls   ; httpasm_client * (const httpasm_address *, timeout_ms, config, options, int *error)
                                    ;  (M2 step 5)
extern httpasm_client_tls           ; const httpasm_tls13_connection * (client): its TLS state, or 0
extern httpasm_client_session       ; int64_t (client, session, capacity): the newest session's octets, 0, or -needed
extern httpasm_client_connect_quic  ; httpasm_client * (const httpasm_address *, timeout_ms, tls, server_name,
                                    ;  session, session_length, int *error): HTTP/3 over QUIC (M4 step 9)
extern httpasm_client_send_many     ; int (client, requests, count, responses): HTTP/3's requests at once (M4 step 9b)
extern httpasm_client_update_keys   ; int (client): a QUIC client's key update, from its next packet (M4 step 12c)

; -----------------------------------------------------------------------------
; Fetching what certificates name (M3 step 7d, fetch.asm; httpasm.h has the rules)
; -----------------------------------------------------------------------------
; httpasm_fetch_options: how a fetch reaches a URI (32 octets). Zero fields take their defaults.
struc httpasm_fetch_options
    .resolver:          resq 1  ; int (*)(void *context, const char *host, uint32_t *addresses,
                                ;  uint32_t capacity), or 0: httpasm_resolve (getaddrinfo)
    .context:           resq 1  ; the resolver's
    .timeout_ms:        resd 1  ; the connect and each wait; 0: HTTPASM_FETCH_TIMEOUT_MS
    .total_ms:          resd 1  ; the whole fetch, the name's resolution included; 0: _TOTAL_MS
    .flags:             resd 1  ; HTTPASM_FETCH_* (others refused: -EINVAL)
    .reserved:          resd 1  ; 0
endstruc

HTTPASM_FETCH_TIMEOUT_MS        equ 5000
HTTPASM_FETCH_TOTAL_MS          equ 10000
; httpasm_fetch_options.flags: the address ranges a fetch may connect to beyond the globally
; reachable ones (RFC 6890's registry), and the request's own asks
HTTPASM_FETCH_ALLOW_LOOPBACK    equ 0x0001  ; 127.0.0.0/8
HTTPASM_FETCH_ALLOW_PRIVATE     equ 0x0002  ; 10/8, 100.64/10, 172.16/12, 192.168/16, 192.0.0/24,
                                            ; 192.0.2/24, 192.88.99/24, 198.18/15, 198.51.100/24,
                                            ; 203.0.113/24
HTTPASM_FETCH_ALLOW_LINK_LOCAL  equ 0x0004  ; 169.254.0.0/16 (cloud metadata services live here)
HTTPASM_FETCH_NO_CACHE          equ 0x0010  ; Cache-Control: no-cache and Pragma: no-cache sent
                                            ; (RFC 9919 7.2: after a stale response only)

; httpasm_fetch_result: what a fetch did (32 octets)
struc httpasm_fetch_result
    .length:            resq 1  ; the body's octets in out (0 unless the fetch returned them)
    .max_age:           resq 1  ; int64: Cache-Control's max-age less Age, seconds; -1 without
    .address:           resd 1  ; the address connected to or last tried (network order), 0: none
    .status:            resw 1  ; the response's status, 0 before one
    .port:              resw 1  ; the port connected to or last tried
    .flags:             resd 1  ; HTTPASM_FETCH_RESULT_*
    .reserved:          resd 1
endstruc

HTTPASM_FETCH_RESULT_NO_STORE   equ 0x0001  ; the response's Cache-Control said no-store
HTTPASM_FETCH_RESULT_NO_CACHE   equ 0x0002  ; ... no-cache (qualified or not)
HTTPASM_FETCH_RESULT_POST       equ 0x0004  ; an OCSP request that went as POST (GET otherwise)

; The fetch's own failures, negated (above every errno, rule and TLS code)
HTTPASM_ERROR_FETCH_URI         equ 0x2001  ; no http URI (httpasm_url_read's -1)
HTTPASM_ERROR_FETCH_UNSUPPORTED equ 0x2002  ; a URI the library does not fetch (its -2)
HTTPASM_ERROR_FETCH_RESOLVE     equ 0x2003  ; the name resolved to no IPv4 address
HTTPASM_ERROR_FETCH_REFUSED     equ 0x2004  ; every address of the name is one the policy refuses
HTTPASM_ERROR_FETCH_STATUS      equ 0x2005  ; a status other than 200 (result.status)

extern httpasm_url_read             ; int (httpasm_url *url, const uint8_t *uri, size_t length) (7d: core)
extern httpasm_resolve              ; int (context, const char *host, uint32_t *addresses, uint32_t capacity)
extern httpasm_fetch_address_allowed ; int (uint32_t address, uint32_t flags): 1 or 0
extern httpasm_fetch                ; int64_t (options, uri, length, out, capacity, result)
extern httpasm_ocsp_fetch           ; int64_t (options, uri, length, request, request_length, out, capacity, result)

; -----------------------------------------------------------------------------
; Online verification (M3 step 7d, online.asm; httpasm.h has the rules)
; -----------------------------------------------------------------------------
; httpasm_online_options: the online object's settings (64 octets). Zero fields take the defaults.
struc httpasm_online_options
    .fetch:             resb httpasm_fetch_options_size ; every fetch's (resolver, timeouts, policy)
    .max_octets:        resq 1  ; the cache's bodies, at most; 0: HTTPASM_ONLINE_MAX_OCTETS
    .max_body:          resd 1  ; one fetched CRL, at most; 0: HTTPASM_ONLINE_MAX_BODY
    .max_fetches:       resd 1  ; one verification's fetches, at most; 0: HTTPASM_ONLINE_MAX_FETCHES
    .flags:             resd 1  ; HTTPASM_ONLINE_*
    .reserved:          resd 3  ; 0
endstruc

; httpasm_online_stats: what the cache holds and has done (56 octets)
struc httpasm_online_stats
    .entries:           resq 1
    .octets:            resq 1
    .fetches:           resq 1
    .dropped:           resq 1
    .searches:          resq 1
    .crls:              resq 1
    .room:              resq 1
endstruc

HTTPASM_ONLINE_NO_OCSP          equ 0x0001  ; never ask a responder
HTTPASM_ONLINE_NO_CRLS          equ 0x0002  ; never fetch a CRL
HTTPASM_ONLINE_NO_ISSUERS       equ 0x0004  ; never fetch a missing issuer
HTTPASM_ONLINE_CACHED           equ 0x0008  ; never fetch: the cache alone
HTTPASM_ONLINE_MAX_OCTETS       equ 64 << 20
HTTPASM_ONLINE_MAX_BODY         equ 16 << 20
HTTPASM_ONLINE_MAX_FETCHES      equ 4
HTTPASM_ONLINE_SMALL_MAX        equ 65536   ; an OCSP response's or a caIssuers body's octets, at most
HTTPASM_ONLINE_ISSUERS          equ 4       ; certificates one verification may add to its list
HTTPASM_ONLINE_CERTIFICATE_MAX  equ 16384   ; each one's octets, at most

extern httpasm_online_create        ; httpasm_online * (options, int *error)
extern httpasm_online_destroy       ; void (online)
extern httpasm_online_stats_get     ; void (online, stats)
extern httpasm_online_work          ; size_t (count)
extern httpasm_chain_verify_online  ; int (result, online, store, certificates, lengths, count, options, work, work_size)
extern httpasm_online_verify        ; int (online, result, store, certificates, lengths, count, options, work, work_size) (7d3)
extern httpasm_online_staple        ; int64_t (online, result, store, certificates, lengths, count, time, out, capacity, expires, work, work_size) (7d3b)
extern httpasm_ocsp_request_write   ; int64_t (out, capacity, certificate, issuer, hash, nonce, nonce_length) (7b: core)
extern httpasm_sct_list_init        ; int (cursor, list, length) (8a: core)
extern httpasm_sct_next             ; int (cursor, sct) (8a: core)
extern httpasm_ct_log_init          ; int (log) (8a: core)
extern httpasm_sct_verify           ; int (sct, source, input, logs, count, log) (8a: core)
extern httpasm_ct_check             ; int (result, input, logs, count, policy) (8a: core)
extern httpasm_ocsp_response_read   ; int (response, der, length) (7b: core)
extern httpasm_ocsp_cursor_init     ; void (cursor, response) (7b: core)
extern httpasm_ocsp_next            ; int (cursor, single) (7b: core)
extern httpasm_crl_store_record     ; const httpasm_crl_record * (store, i) (7a: core)

; -----------------------------------------------------------------------------
; Redirects (M5's client, C5; httpasm.h "Redirects"): where an answer sends a client next.
; -----------------------------------------------------------------------------
extern httpasm_uri_resolve          ; int64_t (out, capacity, base, base_length, reference, reference_length): octets, -1, -2 (core)
extern httpasm_redirect_next        ; int (httpasm_redirect *): HTTPASM_REDIRECT_*, -1, -2 (core)
extern httpasm_redirect_keeps       ; int (const httpasm_redirect *, name, length): whether a request's field goes along (core)

; -----------------------------------------------------------------------------
; Cookies (M5's client, C5; httpasm.h "Cookies"): RFC 6265's grammar, and a store that threads share.
; -----------------------------------------------------------------------------
extern httpasm_cookie_read          ; int (httpasm_cookie *, value, length, now): HTTPASM_SET_COOKIE_KEPT, _MALFORMED, _CONTROL (core)
extern httpasm_cookie_date          ; int (text, length, int64_t *time): 0, -1 (core)
extern httpasm_cookie_domain_match  ; int (host, host_length, domain, domain_length): 1 or 0 (core)
extern httpasm_cookie_path_match    ; int (path, path_length, cookie_path, cookie_path_length): 1 or 0 (core)
extern httpasm_cookie_default_path  ; size_t (target, length): how much of it is the default-path, 0 for "/" (core)
extern httpasm_cookies_create       ; httpasm_cookies * (const httpasm_cookies_options *, int *error)
extern httpasm_cookies_destroy      ; void (cookies)
extern httpasm_cookies_receive      ; int (cookies, const httpasm_cookie_request *from, value, length): HTTPASM_SET_COOKIE_*, -errno
extern httpasm_cookies_write        ; int64_t (cookies, const httpasm_cookie_request *to, out, capacity): octets, 0 none
extern httpasm_cookies_set          ; int (cookies, const httpasm_cookie *, now): HTTPASM_SET_COOKIE_*, -errno
extern httpasm_cookies_remove       ; int (cookies, const httpasm_cookie *): 1, 0 none
extern httpasm_cookies_clear        ; int (cookies, flags): how many went, -EINVAL
extern httpasm_cookies_count        ; uint32_t (cookies)
extern httpasm_cookies_list         ; int64_t (cookies, const httpasm_cookie_request *of, room, size, uint32_t *count): octets needed

; -----------------------------------------------------------------------------
; Upstreams (phase G, httpasm.h "Upstreams"): an asynchronous HTTP client inside the server's own
; workers, over HTTP/1.1, HTTP/2 and HTTP/3. A handler sends its exchange's request to an upstream
; and returns; the same worker calls done() with the answer, and done() answers the exchange there.
; Any other thread posts its request, and a worker sends it the same way.
; -----------------------------------------------------------------------------
; httpasm_upstream_policy (an enum: 4 octets)
HTTPASM_UPSTREAM_FIRST          equ 0   ; the first member that is not resting (Caddy's lb_policy first)
HTTPASM_UPSTREAM_ROUND_ROBIN    equ 1   ; each request starts one member further
; httpasm_upstream_member_flags (an enum: 4 octets)
HTTPASM_UPSTREAM_MEMBER_PLAIN   equ 0   ; HTTP/1.1 in the clear
HTTPASM_UPSTREAM_MEMBER_TLS     equ 1   ; (M5's client, C1) HTTP/1.1 over TLS, under the options' tls and tls_options
HTTPASM_UPSTREAM_MEMBER_H2C     equ 2   ; (M5's client, C3a) HTTP/2 in the clear by prior knowledge (uh2.asm); (C3a
                                        ; step 4) with TLS (3), HTTP/2 over TLS alone; TLS (1) speaks HTTP/2 too when
                                        ; its configuration offers h2 and the server chooses it
HTTPASM_UPSTREAM_MEMBER_H3      equ 4   ; (M5's client, C4a) HTTP/3 over QUIC by prior knowledge, its address UDP's, under
                                        ; the options' quic and tls_options (uh3.asm)
HTTPASM_UPSTREAM_FAIL_FAST      equ 1   ; (C1) httpasm_upstream_options.flags: a failed dial fails its request at once
                                        ; with its own error, and no member rests
HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS equ 2   ; (C3a step 3) the same flags: more HTTP/2 connections past the
                                        ; server's stream limit, within max_connections
HTTPASM_UPSTREAM_PING_ALWAYS    equ 4   ; (C3c) the same flags: HTTP/2 connections ping while idle too
HTTPASM_UPSTREAM_ONE_WORKER     equ 8   ; (C3c) the same flags: every post to the upstream's one worker (its turn)
HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS equ 16  ; (C4a) the same flags: more HTTP/3 connections past the server's
                                        ; stream limit, within max_connections
HTTPASM_UPSTREAM_NO_RESUMPTION  equ 32  ; (C4e) the same flags: every HTTP/3 connection shakes hands in full
HTTPASM_UPSTREAM_EARLY_DATA     equ 64  ; (C4e) the same flags: safe requests go in a resumed HTTP/3 connection's early data
; (C2) httpasm_upstream_post_streamed's flags
HTTPASM_UPSTREAM_STREAM_PULL    equ 1   ; pulled reads (httpasm_upstream_read); pushed chunks without it
HTTPASM_UPSTREAM_STREAM_LENT    equ 2   ; the request's body lent until the answer's head, as _post_borrowed
HTTPASM_UPSTREAM_READ_FILL      equ 1   ; (C2) httpasm_upstream_read's flag: answered once its buffer is full, the
                                        ; body ended or it failed
HTTPASM_UPSTREAM_PIECE_LAST     equ 1   ; (C2) httpasm_upstream_piece's flag: the upload's body ends with this piece
HTTPASM_UPSTREAM_LENGTH_UNKNOWN equ -1  ; (C2) httpasm_upstream_post_upload's length: the body goes chunked (C3b:
                                        ; over HTTP/2, DATA frames to END_STREAM, no chunked framing)

; httpasm_upstream_piece (httpasm.h): 48 octets - (C2) an upload's piece, the caller's, lent until on_sent.
struc httpasm_upstream_piece
    .library:           resq 3  ; the library's while lent (upstream.asm: PIECE_NEXT, PIECE_UPLOAD, PIECE_MARK)
    .octets:            resq 1  ; const uint8_t *: NULL only with a length of 0
    .length:            resq 1
    .flags:             resd 1  ; HTTPASM_UPSTREAM_PIECE_LAST
    .reserved:          resd 1  ; zero
endstruc

; httpasm_upstream_member (httpasm.h): 32 octets (2026-12-18; 16, IPv4 alone, before).
struc httpasm_upstream_member
    .address:           resb httpasm_address_size  ; IPv4 or IPv6, and its port (not 0)
    .flags:             resd 1  ; httpasm_upstream_member_flags
    .reserved:          resd 1  ; zero
endstruc

; (C5) httpasm_upstream_proxy_kind (an enum: 4 octets): how an upstream's members, proxies, lead to the origin
HTTPASM_UPSTREAM_PROXY_FORWARD  equ 1   ; an HTTP proxy that reads the requests: the whole URI in each request-line
HTTPASM_UPSTREAM_PROXY_CONNECT  equ 2   ; an HTTP proxy, a tunnel through it
HTTPASM_UPSTREAM_PROXY_SOCKS4   equ 3
HTTPASM_UPSTREAM_PROXY_SOCKS4A  equ 4
HTTPASM_UPSTREAM_PROXY_SOCKS5   equ 5

; httpasm_upstream_proxy (httpasm.h, C5): 104 octets, copied by create.
struc httpasm_upstream_proxy
    .kind:                  resd 1  ; HTTPASM_UPSTREAM_PROXY_*
    .port:                  resd 1  ; the origin's (FORWARD: 0)
    .host:                  resq 1  ; the origin's (FORWARD: 0): a name, an IPv4 address, an IPv6 one in brackets
    .authorization:         resq 1  ; FORWARD, CONNECT: Proxy-Authorization's value, or 0
    .user:                  resq 1  ; SOCKS 5's user name, SOCKS 4's user id, or 0
    .password:              resq 1  ; SOCKS 5's, or 0
    .fields:                resq 1  ; CONNECT: const httpasm_field *: its other fields, or 0
    .host_length:           resd 1
    .authorization_length:  resd 1
    .user_length:           resd 1
    .password_length:       resd 1
    .field_count:           resd 1
    .reserved:              resd 1  ; zero
    .tls:                   resq 1  ; FORWARD, CONNECT: const httpasm_tls13_client_config *: TLS to the proxy itself, or 0
    .tls_options:           resq 1  ; const httpasm_tls13_client_options *: under the proxy's name, or 0
    .on_tunnel:             resq 1  ; CONNECT: httpasm_upstream_tunnel_fn, asked before each one, or 0
    .tunnel_context:        resq 1
endstruc

; httpasm_upstream_options (httpasm.h): 120 octets (C5: 112 before .proxy). A zero field takes its default.
struc httpasm_upstream_options
    .members:               resq 1  ; const httpasm_upstream_member *
    .member_count:          resd 1  ; 1 to 64
    .policy:                resd 1  ; httpasm_upstream_policy
    .connect_timeout_ms:    resd 1  ; default 3000
    .response_timeout_ms:   resd 1  ; until the head, and between a body's octets; default 30000
    .keepalive_ms:          resd 1  ; an idle connection closes after this; default 5000
    .fail_duration_ms:      resd 1  ; a member whose dial failed rests this long; default 30000
    .try_duration_ms:       resd 1  ; members are tried this long before a request fails; default 5000
    .max_connections:       resd 1  ; per member and worker, idle ones included; default 64
    .max_response:          resq 1  ; the largest answer read whole, octets; default 64 MiB
    .tls:                   resq 1  ; (M5's client, C1) const httpasm_tls13_client_config *: the TLS members'
    .tls_options:           resq 1  ; const httpasm_tls13_client_options *: their server name, or NULL
    .lifetime_ms:           resd 1  ; (C1) a connection older than this from its dial is not reused; 0: no limit
    .flags:                 resd 1  ; (C1) HTTPASM_UPSTREAM_FAIL_FAST, (C3a step 3) _MULTIPLE_HTTP2_CONNECTIONS;
                                    ; other bits: create's -EINVAL
    .expect_timeout_ms:     resd 1  ; (C2) how long a post expecting 100 (Continue) holds its body; default 1000
    .ping_delay_ms:         resd 1  ; (C3c) an HTTP/2 connection silent this long sends a PING; 0: none
    .ping_timeout_ms:       resd 1  ; (C3c) its ACK's window, else the connection fails -ETIMEDOUT; default 20000
    .quic_rest_ms:          resd 1  ; (C4c) HTTP/3 that failed on a raced member is not tried for this; default 600000
    .quic:                  resq 1  ; (C4a) const httpasm_quic_config *: the HTTP/3 members', a client's, or NULL
    .on_alternative:        resq 1  ; (C4c) httpasm_upstream_alternative_fn: hears of an HTTP/3 alternative on another host, or NULL
    .alternative_context:   resq 1
    .proxy:                 resq 1  ; (C5) const httpasm_upstream_proxy *: the members are proxies, and lead to the origin so; or NULL
endstruc

extern httpasm_upstream_create      ; httpasm_upstream * (const httpasm_upstream_options *, int *error)
extern httpasm_upstream_destroy     ; void (upstream): releases the caller's reference (freed once no proxy or worker holds it)
extern httpasm_upstream_in_use      ; int (upstream): (C5) 1: something beside one owner's reference holds it; from any thread
extern httpasm_upstream_retire      ; int (server or NULL, upstream): (C5) no connection of it is kept from now on; from any thread
extern httpasm_upstream_field_limit ; uint64_t (upstream, member): (C5) the largest request head that the member's server takes; -1: it named no limit
extern httpasm_upstream_alternative ; int (upstream, member, httpasm_alt_svc *, httpasm_address *): (C4c) a raced member's HTTP/3 is
                                    ;  there, or (NULL, NULL) at its own address again; from any thread
extern httpasm_upstream_network_changed ; void (upstream): (C4c) alternatives that do not persist, and every failure, forgotten
extern httpasm_upstream_tunnel_authorize ; int (server, uint64_t tunnel, value, length): (C5) on_tunnel's answer, from any thread
extern httpasm_upstream_unpin       ; int (server, uint64_t connection): (C5) a pinned connection back to its pool, from any thread
extern httpasm_upstream_unpin_close ; int (server, uint64_t connection): (C5) a pinned connection closed instead, from any thread
extern httpasm_upstream_end_point   ; int (httpasm_client_response *answer, uint8_t out[64]): (C5) what binds a token to its TLS; 0: nothing
extern httpasm_exchange_send        ; int (exchange, upstream, request, body, length, done, context)
extern httpasm_upstream_post        ; int (server, upstream, request, body, length, done, context): from any thread (M5's client)
extern httpasm_upstream_post_borrowed ; int (server, upstream, request, body, length, done, context): the body lent until done() (M5's client, C1)
extern httpasm_upstream_cancel      ; int (server, context): ends a posted request early, done() hears -ECANCELED (M5's client, C1)
extern httpasm_upstream_post_streamed ; int (server, upstream, request, body, length, flags, head, on_body, context): (C2)
                                    ;  the head at once, then the body pushed to on_body or pulled by reads
extern httpasm_upstream_resume      ; int (server, stream): (C2) a pushed body paused by on_body reads on
extern httpasm_upstream_read        ; int (server, stream, buffer, capacity, flags): (C2) a pulled body's next octets
extern httpasm_upstream_drain       ; int (server, stream, max, timeout_ms): (C2) a body given up: the rest dropped,
                                    ; its connection kept when that is cheap
extern httpasm_upstream_trailers    ; const httpasm_field * (stream, uint32_t *count): (C5) the fields behind a streamed body, inside
                                    ; on_body's call with status 1; 0: none
extern httpasm_upstream_post_upload ; int (server, upstream, request, length, flags, head, on_body, on_sent, context,
                                    ;  stream): (C2) a post whose body follows in pieces; (C3b) to an HTTP/2 member
                                    ;  a stream, its pieces copied into DATA frames and back once in them
extern httpasm_upstream_send        ; int (server, stream, piece): (C2) an upload's next piece, lent until on_sent

; -----------------------------------------------------------------------------
; The proxy (phase G2, httpasm.h "The proxy"): an httpasm_handler that routes each request by its
; host to an upstream and relays the answer, behind access rules by the client's network and by
; a client certificate's fingerprint; its routes, rules and fingerprints swap live.
; -----------------------------------------------------------------------------
; httpasm_access (an enum: 4 octets): what a rule asks of the clients of its network
HTTPASM_ACCESS_ALLOW            equ 0   ; served
HTTPASM_ACCESS_DENY             equ 1   ; answered 403
HTTPASM_ACCESS_CERTIFICATE      equ 2   ; served over TLS with a listed client certificate; 403 otherwise

; httpasm_proxy_route (httpasm.h): 32 octets.
struc httpasm_proxy_route
    .host:              resq 1  ; const uint8_t *: compared without case and the request's port; 0: the default route
    .host_length:       resd 1  ; 1 to 255 (0 with no host)
    .flags:             resd 1  ; zero
    .upstream:          resq 1  ; httpasm_upstream *: the proxy holds its own reference
    .reserved:          resq 1  ; zero
endstruc

; httpasm_access_rule (httpasm.h): 16 octets.
struc httpasm_access_rule
    .network:           resd 1  ; IPv4, network byte order, no bits set past the prefix
    .prefix:            resd 1  ; 0 to 32
    .access:            resd 1  ; httpasm_access
    .reserved:          resd 1  ; zero
endstruc

; httpasm_proxy_options (httpasm.h): 56 octets.
struc httpasm_proxy_options
    .routes:            resq 1  ; const httpasm_proxy_route *: copied
    .route_count:       resd 1  ; 1 to 1024
    .rule_count:        resd 1  ; 0 to 256
    .rules:             resq 1  ; const httpasm_access_rule *: copied; the first that holds the client decides
    .fingerprints:      resq 1  ; const uint8_t *: SHA-256 of each listed client leaf certificate, 32 octets each
    .fingerprint_count: resd 1  ; 0 to 65536
    .flags:             resd 1  ; zero
    .certificate_tls:   resq 1  ; const httpasm_tls13_server_config *: httpasm_proxy_tls_select's choice for
                                ; clients a CERTIFICATE rule covers (it asks for a certificate); 0: none
    .reserved:          resq 1  ; zero
endstruc

extern httpasm_proxy_create         ; httpasm_proxy * (const httpasm_proxy_options *, int *error)
extern httpasm_proxy_update         ; int (proxy, options): a live swap of routes, rules and fingerprints
extern httpasm_proxy_destroy        ; void (proxy): after every server that runs it stopped
extern httpasm_proxy_handler        ; void (context = proxy, exchange): an httpasm_handler
extern httpasm_proxy_tls_select     ; const httpasm_tls13_server_config * (context = proxy, const httpasm_address *peer):
                                    ;  a tls_select

; -----------------------------------------------------------------------------
; Content codings (M5's client, C5; httpasm.h: "Content codings"): the constants, HTTPASM_CODING_*, HTTPASM_DECODER_*
; and HTTPASM_ERROR_CODING_*, and httpasm_decoder_io are in httpasm_abi.inc
; -----------------------------------------------------------------------------
extern httpasm_coding               ; uint32_t (const uint8_t *name, size_t length): HTTPASM_CODING_* or 0
extern httpasm_crc32                ; uint32_t (uint32_t crc, const uint8_t *p, size_t n)
extern httpasm_decoder_room         ; size_t (uint32_t coding)
extern httpasm_decoder_init         ; int (httpasm_decoder *d, size_t room, uint32_t coding)
extern httpasm_decoder_decode       ; int (httpasm_decoder *d, httpasm_decoder_io *io)
extern httpasm_decoder_wanted       ; size_t (const httpasm_decoder *d)
extern httpasm_decoder_move         ; int (httpasm_decoder *to, size_t room, httpasm_decoder *from)

%endif
