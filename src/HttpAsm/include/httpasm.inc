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
; httpasm_server_options (httpasm.h): 88 octets. Zero fields take their defaults.
; -----------------------------------------------------------------------------
struc httpasm_server_options
    .handler:           resq 1  ; void (*)(void *context, httpasm_exchange *exchange)
    .context:           resq 1
    .max_body:          resq 1  ; request bodies past this get 413; default 1 MiB
    .workers:           resd 1  ; worker threads; default: the CPUs this process may run on
    .idle_timeout_ms:   resd 1  ; idle and request-head timeout; default 60000
    .bind_address:      resd 1  ; IPv4 in network order; 0 = 0.0.0.0
    .port:              resw 1  ; 0: any free port (httpasm_server_port tells which)
    .flags:             resw 1  ; HTTPASM_SERVER_*
    .limits:            resb httpasm_h1_limits_size
    .min_data_rate:     resd 1  ; octets a second a transfer keeps to outlive idle_timeout_ms; default 240
    .reserved:          resd 1
    .tls:               resq 1  ; HTTPS (M2 step 5): const httpasm_tls13_server_config *, or 0 for cleartext
    .tls_select:        resq 1  ; phase G: const httpasm_tls13_server_config *(*)(void *context, uint32_t address,
                                ; uint16_t port) - a connection's configuration by its client's
                                ; address (0 from it: .tls); 0: .tls for every connection. Needs .tls
    .tls_select_context: resq 1 ; its first argument
endstruc

; httpasm_server_options.flags
HTTPASM_SERVER_URING        equ 0x0001  ; io_uring per worker, epoll where refused (default: epoll, measured; httpasm.h)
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
    .reserved:          resd 1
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
extern httpasm_aes_init             ; int (httpasm_aes_key *k, const uint8_t *key, size_t length): 0, -1 (not 16 or 32)
extern httpasm_aes_gcm_init         ; int (httpasm_aes_gcm_key *k, const uint8_t *key, size_t length): 0, -1
extern httpasm_aes_gcm_seal         ; int (k, nonce[12], aad, aad_length, in, length, out, tag[16]): 0, -1 past the limits
extern httpasm_aes_gcm_open         ; int (k, nonce[12], aad, aad_length, in, length, tag[16], out): 0, -1 (out zeroed)
extern httpasm_aes_encrypt_block    ; void (const httpasm_aes_key *k, const uint8_t in[16], uint8_t out[16])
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
extern httpasm_asn1_read            ; int (httpasm_asn1 *element, const uint8_t *in, size_t length, int rules): 0, -1
extern httpasm_asn1_check           ; int (const httpasm_asn1 *element, uint32_t type, int rules): 0, -1
extern httpasm_asn1_check_set_of    ; int (const httpasm_asn1 *set, int rules): 0, -1
extern httpasm_asn1_octets          ; int64_t (element, out, capacity, rules): the octets, -1
extern httpasm_asn1_bits            ; int64_t (element, out, capacity, uint32_t *unused, rules): the octets, -1
extern httpasm_pem_read             ; int (httpasm_pem *block, text, length, der, capacity): 0, 1 none, -1 malformed, -2 too small
extern httpasm_private_key_load     ; int (httpasm_private_key *key, data, length): the kind, -1 refused, -2 encrypted
extern httpasm_certificate_read     ; int (httpasm_certificate *c, der, length): 0, -1
extern httpasm_public_key_read      ; int (httpasm_public_key *key, spki, length): the kind, -1
extern httpasm_private_key_matches  ; int (const httpasm_private_key *key, const httpasm_public_key *pub): 0 a pair, -1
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
extern httpasm_tls13_key_update      ; int (connection, request): 0, -1
extern httpasm_tls13_request_certificate ; int (connection): 0, -1 (post-handshake authentication)
extern httpasm_tls13_negotiated      ; int (connection, *suite, *group, *scheme): 0, 1, 2, -1
extern httpasm_tls13_peer_certificates ; int (connection, *list, *length): entries, -1 before the client's Certificate
extern httpasm_tls13_wipe            ; void (connection)
extern httpasm_token_length         ; size_t (const uint8_t *p, size_t n)
extern httpasm_field_value_scan     ; size_t (const uint8_t *p, size_t n)
extern httpasm_field_id             ; uint32_t (const uint8_t *name, size_t n)
extern httpasm_field_name           ; const uint8_t * (uint32_t id, size_t *length)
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
extern httpasm_hpack_table_size     ; uint32_t (table, uint32_t *max_size)
extern httpasm_hpack_entry          ; int (table, index, field)
extern httpasm_h2_request           ; int (fields, count, request)
extern httpasm_h2_trailers          ; int (fields, count)
extern httpasm_server_create        ; httpasm_server * (options, int *error)
extern httpasm_server_start         ; int (server)
extern httpasm_server_port          ; uint16_t (server)
extern httpasm_server_io            ; uint32_t (server): HTTPASM_SERVER_IO_*
extern httpasm_server_stop          ; void (server)
extern httpasm_server_destroy       ; void (server)
extern httpasm_exchange_request     ; const httpasm_request * (exchange)
extern httpasm_exchange_body        ; const uint8_t * (exchange, size_t *length)
extern httpasm_exchange_trailers    ; const httpasm_field * (exchange, uint32_t *count)
extern httpasm_exchange_defer       ; int (exchange)
extern httpasm_exchange_respond     ; int (exchange, status, fields, count, body, length)
extern httpasm_exchange_tls         ; const httpasm_tls13_connection * (exchange): HTTPS's state, or 0
extern httpasm_exchange_peer        ; int (exchange, uint32_t *address, uint16_t *port): the client's (phase G)
extern httpasm_client_connect       ; httpasm_client * (address, port, timeout_ms, int *error)
extern httpasm_client_send          ; int (client, request, body, length, response)
extern httpasm_client_close         ; void (client)

; -----------------------------------------------------------------------------
; Upstreams (phase G, httpasm.h "Upstreams"): an asynchronous HTTP/1.1 client inside the
; server's own workers. A handler sends its exchange's request to an upstream and returns; the
; same worker calls done() with the answer, and done() answers the exchange there.
; -----------------------------------------------------------------------------
; httpasm_upstream_policy (an enum: 4 octets)
HTTPASM_UPSTREAM_FIRST          equ 0   ; the first member that is not resting (Caddy's lb_policy first)
HTTPASM_UPSTREAM_ROUND_ROBIN    equ 1   ; each request starts one member further
; httpasm_upstream_member_flags (an enum: 4 octets)
HTTPASM_UPSTREAM_MEMBER_PLAIN   equ 0   ; HTTP/1.1 in the clear: the only kind so far

; httpasm_upstream_member (httpasm.h): 16 octets.
struc httpasm_upstream_member
    .address:           resd 1  ; IPv4, network byte order
    .port:              resw 1  ; host byte order, as httpasm_client_connect takes it
    .reserved0:         resw 1  ; zero
    .flags:             resd 1  ; httpasm_upstream_member_flags
    .reserved1:         resd 1  ; zero
endstruc

; httpasm_upstream_options (httpasm.h): 56 octets. A zero field takes its default.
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
    .reserved:              resq 1  ; zero
endstruc

extern httpasm_upstream_create      ; httpasm_upstream * (const httpasm_upstream_options *, int *error)
extern httpasm_upstream_destroy     ; void (upstream): releases the caller's reference (freed once no proxy or worker holds it)
extern httpasm_exchange_send        ; int (exchange, upstream, request, body, length, done, context)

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
extern httpasm_proxy_tls_select     ; const httpasm_tls13_server_config * (context = proxy, address, port): a tls_select

%endif
