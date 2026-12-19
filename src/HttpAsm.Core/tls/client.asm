; =============================================================================
; tls/client.asm - TLS 1.3's client (RFC 9846 Appendix A.1, 4.1-4.7; M2 step 4d): a connection's
; start and its ClientHello (4.2.2), the ServerHello and a HelloRetryRequest with the second
; ClientHello (4.2.3, 4.2.4), the key schedule through the resumption secret (7.1), the server's
; flight (EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify, Finished: 4.4,
; 4.5) and ours (our Certificate and CertificateVerify when asked, Finished), and after the
; handshake the NewSessionTicket (ignored until 4e) and a post-handshake CertificateRequest
; (4.7.2: answered). Records, KeyUpdate, application data and close_notify are tls/engine.asm's,
; shared with the server.
;
; What we offer (docs/DESIGN.md M2 4d): TLS 1.3 (supported_versions) - and since M3 step 9 TLS
; 1.2 beside it (T2_OFFERED: no HTTPASM_TLS_TLS13_ONLY, no ECH offered), with its suites (each of
; ours' ECDHE twins), ec_point_formats, extended_master_secret, renegotiation_info, session_ticket
; and rsa_pkcs1_* after our schemes; its ServerHello is tls/client12.asm's -, the
; configuration's suites and groups in its order, key shares for its first share_count groups,
; the 11 signature schemes the engine verifies (tls/sign.asm's ha_tls_request list: what we
; offer and what ha_tls_verify accepts are one list), post_handshake_auth when configured, and a
; 32-octet legacy_session_id with one change_cipher_spec before our second flight (middlebox
; compatibility, Appendix E.4, as OpenSSL, BoringSSL and Go always do). 4f: the options'
; server_name first (a DNS host name client_init checked), the configuration's protocols (ALPN),
; and record_size_limit of 2^14 + 1 always (RFC 8449 4's SHOULD). 4f5: Encrypted Client Hello
; (RFC 9849) - with a config the options' list offers, the hello built is ClientHelloInner (in
; the ECH span, its encrypted_client_hello of type inner after server_name) and the one sent is
; ClientHelloOuter around it (tls/ech.asm's ha_tls_ech_outer); the server's first answer settles
; acceptance by its confirmation (.ech_settle), the transcript the inner hellos' or the outer's;
; a rejected handshake ends at the server's Finished with ech_required, the retry configs kept.
; GREASE (ha_tls_ech_grease) otherwise, when asked for or when the list has nothing usable. 4g:
; compress_certificate (RFC 8879) with the configuration's algorithms; the server's Certificate
; may then come as a CompressedCertificate, decoded into the peer-chain span and read as the
; Certificate (.server_compressed: tls/compression.asm's rules), and our answer to a request
; listing an algorithm goes compressed (.authenticate).
;
; What we hold the server to:
;   - the ServerHello (4.2.3, 4.3.1, 4.3.8): supported_versions present (else - found by a loose
;     walk before any other rule - TLS 1.2's or an older version's: tls/client12.asm's when we
;     offered TLS 1.2 and no retry settled 1.3, E.1's protocol_version otherwise) and 0x0304
;     (illegal_parameter), checked first (4.3.1-6#1);
;     legacy_version 0x0303 (protocol_version, 4.2.3-4.2.1#2); our legacy_session_id echoed, a
;     suite we offered (illegal_parameter); supported_versions and key_share and nothing else
;     (unsupported_extension: nothing we did not offer; key_share missing: missing_extension);
;     its share in a group we sent a share for (after a retry that named one, that group:
;     illegal_parameter), checked by the group's own code (tls/kex.asm);
;   - a HelloRetryRequest (4.2.4): one only (unexpected_message), supported_versions, key_share
;     and cookie and nothing else, a change asked for (illegal_parameter), its group one of our
;     supported_groups that had no share (illegal_parameter, 4.3.8-15), its cookie echoed
;     (TE_COOKIE_MAX octets at most: internal_error past our bound); the ServerHello after it
;     keeps its suite (illegal_parameter, 4.2.4-6#3);
;   - EncryptedExtensions with nothing we did not offer (unsupported_extension; supported_groups,
;     the server's information, 4.3.7, is taken); 4f's: record_size_limit 64 to 2^14 + 1
;     (illegal_parameter past TLS 1.3's: RFC 8449 4's MAY), bounding our records under this
;     handshake's keys; server_name's empty acknowledgment when we named the server; one
;     protocol we offered (illegal_parameter for another: RFC 7301), and with 0-RTT accepted the
;     session's own (illegal_parameter: 4.3.10); a CertificateRequest with an empty context
;     (illegal_parameter, 4.4.2-4.2.1#2; its other extensions ignored, 4.4.2-4.4.1#2); a
;     Certificate with an empty context and at least one entry (decode_error, 4.5.1.3-2), its
;     entries judged by ha_tls_peer_leaf; the CertificateVerify by ha_tls_verify (a scheme we
;     offered that the leaf's key makes, the signature: decrypt_error); Finished compared in
;     constant time (decrypt_error);
;   - after the handshake: a NewSessionTicket read and dropped (4.7.1-2#2: no resumption until
;     4e; counted among the records that bring nothing), a CertificateRequest only when we offered
;     post_handshake_auth (unexpected_message otherwise), anything else unexpected_message.
; The chain's trust (issuers, names, dates): with a trust store in the configuration (6f) the
; Certificate goes to tls/verify.asm's ha_tls_peer_validate as it is kept - a path to an anchor,
; its end entity the reference identity's (client_init canonicalized it: the options' identity,
; else the server_name; with ECH rejected, the offered config's public_name) - and a chain that
; fails ends the handshake with its reason's alert; a session resumes only when the engine
; validated its handshake for the same reference. Without a store the engine proves the server
; holds its leaf's key, and httpasm_tls13_peer_certificates hands the chain to the caller, whose
; decision it is.
;
; Our flight: change_cipher_spec (once: before a second hello, or here), then under our handshake
; key our Certificate (the configuration's, or an empty one when we have no key or no scheme in
; the request's list: we decline, 4.5.1-3#2) and its CertificateVerify, then Finished; then our
; application key. A post-handshake request is answered the same way under our application key,
; over ClientHello .. our Finished + the request (the handshake's transcript kept aside in
; .auth_base, as the server's 4c5 keeps it), its Finished under our current application traffic
; secret (4.4's Base Key); under AES-GCM a KeyUpdate of ours goes first when the answer's records
; could pass the key's 2^24.5-record limit (5.5: .answer_room), as httpasm_tls13_send updates
; the key before data could.
;
; State kept between messages (httpasm_abi.inc): the server's handshake traffic secret in
; .server_secret until its Finished is verified; our shares' private parts in the peer-chain span
; until the ServerHello (wiped there, whatever the outcome); our CertificateVerify's scheme in
; .own_scheme from the request to our flight; the client random in .client_random for a second
; hello. Constant time: the secrets go through the key schedule, the exchange and the signer;
; the Finished check is an OR of XORs with only its verdict declassified; the frame is wiped
; before every return. Declassified by design (the constant-time build's HA_DECLASSIFY sites,
; tests/native/ct.c's client handshakes): the messages we send once built, those we receive once
; opened, the legacy_session_id once drawn (it goes out in the hello's clear text, and the
; ServerHello's echo is compared with our copy of it).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_tls13_hello_read
extern httpasm_tls13_extensions_message_read
extern httpasm_tls13_certificate_request_read
extern httpasm_tls13_certificate_read
extern httpasm_tls13_new_session_ticket_read
extern httpasm_tls13_extract
extern httpasm_tls13_derive_secret
extern httpasm_tls13_finished
extern ha_tls_draw                          ; (the hashes' externs are httpasm_core.inc's)
extern ha_tls_transcript_init
extern ha_tls_transcript_add
extern ha_tls_transcript_hash
extern ha_tls_out_free
extern ha_tls_out_plain
extern ha_tls_out_split                     ; (4f5: a GREASE hello may pass one record)
extern ha_tls_flight_begin
extern ha_tls_flight_put
extern ha_tls_flight_end
extern ha_tls_set_read
extern ha_tls_set_write
extern ha_tls_key_update_send
extern ha_tls_forget                        ; (M2 step 6: a failed client_init forgets its secrets)
extern ha_tls_out_record                    ; (4e: EndOfEarlyData, change_cipher_spec before early data)
extern ha_tls_now
extern httpasm_tls13_binder
extern httpasm_tls13_expand_label
extern ha_tls_kex_client_share
extern ha_tls_kex_client_secret
extern ha_tls_kex_client_length
extern ha_tls_sign
extern ha_tls_peer_leaf
extern ha_tls_verify
extern ha_tls_dc_offer                      ; (4f3: delegated_credential in our hellos)
extern ha_tls_request
extern ha_tls_host_name_check               ; (4f: tls/names.asm)
extern ha_tls_keylog                        ; (4f: tls/keylog.asm)
extern ha_tls_name_hash
extern ha_tls_alpn_find
extern ha_tls_is_h2                         ; (M5's client, C3d step 1: RFC 9113 9.2.3)
extern ha_tls_alpn_hash
extern ha_tls_alpn_listed
extern ha_tls_ech_choose                    ; (4f5: tls/ech.asm)
extern ha_tls_ech_grease
extern ha_tls_ech_outer
extern ha_tls_ech_confirm
extern ha_tls_compress_offer                ; (4g: tls/compression.asm)
extern ha_tls_quic_params_put               ; (M4 step 3: tls/tls_quic.asm)
extern ha_tls_quic_params_take
extern ha_tls_compress_listed
extern ha_tls_compress_choose
extern ha_tls_config_variant                ; (7c: tls/config.asm - the variants' places)
extern ha_tls_compress_take
extern ha_tls_verify_room                   ; (6f: tls/verify.asm)
extern ha_tls_verify_reference
extern ha_tls_verify_init
extern ha_tls_peer_validate
extern ha_tls12_client_hello                ; (M3 step 9: tls/client12.asm - a TLS 1.2 ServerHello)
extern ha_tls12_client_message              ; (M3 step 9: its HelloRequest rule, before the ServerHello)

; A session's fields (CS_*): tls/engine.inc (M3 step 9: tls/client12.asm reads them too).

; ha_tls_client_hello's modes: which shares the hello carries
CH_FIRST        equ 0                               ; the first hello's, each drawn
CH_RETRY        equ 1                               ; one, for .group (a retry named it): drawn
CH_AGAIN        equ 2                               ; the first hello's again, rebuilt from the
                                                    ; private parts kept (a retry with a cookie only)

; ha_tls_client_hello's frame
CH_COOKIE       equ 0                               ; the cookie to echo, its octets
CH_COOKIE_LENGTH equ 8
CH_SHARES       equ 16                              ; key_share's client_shares length field
CH_PRIVATE      equ 24                              ; the next share's private parts' offset
CH_INDEX        equ 32                              ; the next share's place in the groups
CH_SIZE         equ 40                              ; the message's octets (the room measured)
CH_GROUP        equ 48                              ; the share's group, kept over its calls
CH_CURSOR       equ 56                              ; (4e) the write cursor, kept over the clock's call
CH_TRUNCATE     equ 64                              ; Truncate(ClientHello)'s end: its identities' (4.3.11.2)
CH_BINDER_AT    equ 72                              ; where our binder goes, once the message is whole
CH_HASH         equ 80                              ; the binder's transcript hash (48)
CH_COPY         equ CH_HASH + 48                    ; a second hello's: the transcript's context, copied
CH_GREASE       equ CH_COPY + httpasm_sha512_ctx_size   ; (4f5) a first GREASE payload's octets
CH_FRAME        equ (CH_GREASE + 8 + 15) / 16 * 16
                                                    ; (five pushes + this: rsp 16-aligned at the calls)

; ha_tls_client_message's frame (rbp-based: the local subroutines below are leaves but .put and
; .authenticate, which realign)
CL_HELLO        equ 0                               ; the ServerHello read (httpasm_tls13_hello)
CL_EXT          equ CL_HELLO + httpasm_tls13_hello.extensions
CL_PRESENT      equ CL_EXT + httpasm_tls_extensions.present
CL_COUNT        equ CL_EXT + httpasm_tls_extensions.count
CL_DATA         equ CL_EXT + httpasm_tls_extensions.data
CL_BLOCK        equ CL_HELLO                        ; another message's extensions (EE, CR, NST:
                                                    ; httpasm_tls_extensions) in the hello's place
CL_BLOCK_PRESENT equ CL_BLOCK + httpasm_tls_extensions.present
CL_BLOCK_COUNT  equ CL_BLOCK + httpasm_tls_extensions.count
CL_BLOCK_DATA   equ CL_BLOCK + httpasm_tls_extensions.data
CL_BLOCK_LENGTHS equ CL_BLOCK + httpasm_tls_extensions.length   ; (M4 step 3: QUIC's parameters)
CL_HASH         equ (CL_HELLO + httpasm_tls13_hello_size + 15) / 16 * 16   ; a transcript hash (48)
CL_EARLY        equ CL_HASH + 48                    ; the early secret
CL_DERIVED      equ CL_EARLY + 48                   ; Derive-Secret(., "derived", "")
CL_VERIFY       equ CL_DERIVED + 48                 ; a Finished's verify_data
CL_MESSAGE      equ CL_VERIFY + 48                  ; a short message built (CertificateVerify's
                                                    ; header, Finished, a Certificate's head)
CL_CONTEXT      equ CL_MESSAGE + 128                ; a Certificate's or a request's context, its
CL_CONTEXT_LENGTH equ CL_CONTEXT + 8                ; octets; a Certificate's list, its octets
CL_LIST         equ CL_CONTEXT_LENGTH + 8           ; (a NewSessionTicket's fields too)
CL_LIST_LENGTH  equ CL_LIST + 8
CL_SECRET       equ CL_LIST_LENGTH + 8              ; the exchange's secret (1024: ffdhe8192's)
CL_SIGNATURE    equ CL_SECRET + 1024                ; our CertificateVerify's signature (1024)
CL_FRAME        equ (CL_SIGNATURE + 1024 + 15) / 16 * 16   ; (five pushes + this: aligned)
CL_ORIGINAL     equ CL_SECRET                       ; (4g) the server's Certificate or
CL_ORIGINAL_LENGTH equ CL_SECRET + 8                ; CompressedCertificate as it came, its octets:
                                                    ; the transcript's, while the decoded body is
                                                    ; read (the exchange's slot: free after the
                                                    ; ServerHello)

; A post-handshake answer's octets beyond our Certificate message, at most: the request's context
; (255), our CertificateVerify (its header's 8 and RSA-4096's 512-octet signature, the largest the
; engine makes) and our Finished (4 + 48), rounded up: the bound .answer_room counts records by
CL_ANSWER_SLACK equ 1024

section .rodata
cl_derived:     db "derived"                        ; the key schedule's labels (7.1)
cl_c_hs:        db "c hs traffic"
cl_s_hs:        db "s hs traffic"
cl_c_ap:        db "c ap traffic"
cl_s_ap:        db "s ap traffic"
cl_exp:         db "exp master"
cl_res:         db "res master"
cl_ccs:         db 1                                ; change_cipher_spec's one octet
cl_c_e:         db "c e traffic"                    ; (4e: our early traffic secret, 7.1)
cl_resumption:  db "resumption"                     ; (4.7.1: a ticket's PSK)
cl_versions:    db 0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04   ; supported_versions: TLS 1.3
; (M3 step 9) supported_versions with TLS 1.2 offered beside 1.3 (T2_OFFERED): 1.3 first, our best
cl_versions12:  db 0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03
; (M3 step 9) each TLS 1.3 suite's TLS 1.2 twins, big-endian, by the suite's code less 0x1301 (the
; same AEAD and PRF hash): its ECDHE_RSA suite, then its ECDHE_ECDSA one (RFC 5289, 7905) - so
; with the library's order TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 is our first TLS 1.2 proposal, as
; RFC 9325 4.2.1 has clients make it (a server takes the suites of its own key's kind whatever
; the order between kinds)
cl_twins:       db 0xC0, 0x2F, 0xC0, 0x2B   ; TLS_AES_128_GCM_SHA256
                db 0xC0, 0x30, 0xC0, 0x2C   ; TLS_AES_256_GCM_SHA384
                db 0xCC, 0xA8, 0xCC, 0xA9   ; TLS_CHACHA20_POLY1305_SHA256

; the frame stays under a page's probe distance, so one subtraction takes it (HA_STACK_DOWN's
; rule: 4032)
    times -(CL_FRAME > 4032) db 0

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls13_client_init(httpasm_tls13_connection *c, const httpasm_tls13_client_config *config,
;                               uint8_t *memory, size_t length,
;                               const httpasm_tls13_client_options *options)
;   Starts a client connection and queues its ClientHello: the connection zeroed and kept to the
;   configuration, memory[0..length) split into the reassembly span (config->max_message octets),
;   the peer-chain span (max_message again: our shares' private parts until the ServerHello, then
;   the server's certificate_list, kept for the caller), with ECH the ECH span, with a trust
;   store (6f) the validation's room (ha_tls_verify_room of chain_max: its head the reference
;   identity, canonical, and its hash), and the output span (the rest, config->output_min at
;   least); the random source drawn (the client random, the
;   legacy_session_id, then each share's private parts in the hello's order; 4f5: the outer
;   hello's random and HPKE ikm, or GREASE's octets) and the hello queued in the output
;   (httpasm_tls13_output). options (4f; NULL: none of them): a server_name
;   (RFC 6066 3, kept in the connection: the options need not outlive the call), and a session
;   (4e: one httpasm_tls13_session_save wrote) whose PSK the hello offers (psk_dhe_ke: still with
;   key shares) - only under the server_name it was got under (RFC 9846 4.7.1-5: the client
;   SHOULD resume only under the same name, and MUST only under one its certificate is valid
;   for, which the same name is) - and with HTTPASM_TLS_RESUME_EARLY_DATA and a session that
;   allows it, 0-RTT: under the session's protocol alone (none, or one the configuration offers
;   again: 4.3.10), in records within the session's record_size_limit (RFC 8449 4),
;   change_cipher_spec right after the hello, and httpasm_tls13_send sealing early data under the
;   early traffic key until the server's Finished. Returns 0; -1 when length is under
;   config->memory or the configuration no longer holds init's bounds (1 to 16 groups, 1 to 4
;   suites, 1 to TE_SHARES_MAX shares and no more than the groups, the shares' private parts
;   within max_message, 6f's chain_max within HTTPASM_CHAIN_MAX: a caller may edit a
;   configuration after init, and these bound what the engine writes into memory), nothing
;   written; -3 for options init cannot take (a reserved
;   field or a flag it does not know, a length without its pointer, a server_name that is not a
;   DNS host name: ha_tls_host_name_check; 4f5: ech_configs or HTTPASM_TLS_GREASE_ECH on a
;   configuration without HTTPASM_TLS_CLIENT_ECH, ech_configs that are not an ECHConfigList:
;   ha_tls_ech_choose; 6f: an identity that is no reference identity, an identity on a
;   configuration without a trust store, a store with neither an identity nor a server_name, or
;   a reference - the identity, else the server_name - outside RFC 9525's syntax:
;   ha_tls_verify_reference), nothing written; -2 for a session that cannot be
;   offered (one not written by httpasm_tls13_session_save, a ticket past TE_SESSION_TICKET_MAX,
;   past its lifetime or seven days by the configuration's clock, no clock to judge it by, no
;   suite of its hash in the configuration, got under another server_name, or - 6f, with a
;   store - one whose handshake the engine did not validate, or validated for another
;   reference identity), nothing written;
;   or -1 when the random source failed, when (4f5) HPKE's Encap refuses the chosen config's
;   public key (ha_tls_ech_outer: an all-zero X25519/X448 shared secret, a point off its curve -
;   found out only by sealing), or when an output_min edited down leaves no room for the hello
;   (the connection is then failed, internal_error, and nothing is queued: wipe it). The configuration and the session must outlive the connection's
;   handshake and stay as given (a second hello names the session's ticket again). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
CI_OPTIONS      equ 0                               ; the options (0: none)
CI_SESSION_LENGTH equ 8                             ; the session's octets
CI_FLAGS        equ 16                              ; the options' flags
CI_NAME_HASH    equ 24                              ; the server_name's hash (32: zeros for none)
CI_ECH          equ 56                              ; (4f5) the chosen ECHConfig's fields (EC_SIZE)
CI_ECH_CONFIG   equ CI_ECH + EC_SIZE                ; the chosen ECHConfig (0: none)
CI_ROOM         equ CI_ECH_CONFIG + 8               ; (6f) the validation room's octets (0: no store)
CI_BOUND        equ CI_ROOM + 8                     ; its bound: the configuration's chain_max
CI_REFERENCE    equ CI_BOUND + 8                    ; the reference area (tls/engine.inc's VS_*
                                                    ; offsets up to VS_RESULT): the identity,
                                                    ; canonical, and its hash
CI_QUIC_PARAMS  equ CI_REFERENCE + VS_RESULT        ; (M4 step 3) our transport parameters
CI_QUIC_LENGTH  equ CI_QUIC_PARAMS + 8              ; their octets; -1: a record connection
CI_FRAME        equ ((CI_QUIC_LENGTH + 8 + 15) & -16) + 8   ; (six pushes + this: rsp
                                                    ; 16-aligned at the calls)
    times -(CI_FRAME % 16 != 8) db 0
    times -(CI_QUIC_PARAMS % 8 != 0) db 0

global httpasm_tls13_client_init:function (httpasm_tls13_client_init.end - httpasm_tls13_client_init)
align 16
httpasm_tls13_client_init:
    ; (M4 step 3) a QUIC configuration starts QUIC connections alone: httpasm_tls13_quic_client_init
    mov     eax, -1
    test    dword [rsi + httpasm_tls13_client_config.flags], HTTPASM_TLS_QUIC
    jnz     .refused
    xor     r9d, r9d
    mov     r10, -1                         ; a record connection
    jmp     ha_tls_client_start
.refused:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_quic_client_init(httpasm_tls13_connection *c,
;                                    const httpasm_tls13_client_config *config, uint8_t *memory,
;                                    size_t length, const httpasm_tls13_client_options *options,
;                                    const uint8_t *params, size_t params_length)
;   (M4 step 3, RFC 9001) Starts a QUIC client connection as httpasm_tls13_client_init starts a
;   record one - the same options, draws and answers - on a configuration with HTTPASM_TLS_QUIC
;   (-1 on any other, nothing written), its memory holding the QUIC span too (config->memory
;   counts it). params[0..params_length) are our transport parameters (RFC 9000 18, encoded by
;   the caller), sent in the ClientHello's quic_transport_parameters (RFC 9001 8.2) and again in
;   a second hello after a HelloRetryRequest: kept by pointer, they must stay as given until the
;   ServerHello (-1 for more than HTTPASM_TLS_QUIC_PARAMS_MAX octets, or a length without its
;   pointer). The hello goes into the output as an Initial-level chunk (httpasm_tls13_quic_output)
;   with an empty legacy_session_id (RFC 9001 8.4: no compatibility mode - so no 32 octets drawn
;   for it: the draws are init's but that), TLS 1.3 alone (4.2), no record_size_limit; with 0-RTT
;   offered, no change_cipher_spec, and the 0-RTT secret is httpasm_tls13_quic_secret's at once
;   (level HTTPASM_QUIC_EARLY, write, the session's suite: RFC 9001 4.1.4). The server's CRYPTO
;   data then goes to httpasm_tls13_quic_receive, level by level.
;   Footgun: the configuration's protocols are required (RFC 9001 8.1; config_init refuses a QUIC
;   configuration without them), and a server that chooses none fails the handshake
;   (no_application_protocol, 0x0178).
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_client_init:function (httpasm_tls13_quic_client_init.end - httpasm_tls13_quic_client_init)
align 16
httpasm_tls13_quic_client_init:
    mov     eax, -1
    test    dword [rsi + httpasm_tls13_client_config.flags], HTTPASM_TLS_QUIC
    jz      .refused
    mov     r10, [rsp + 8]                  ; params_length (the seventh argument)
    cmp     r10, HTTPASM_TLS_QUIC_PARAMS_MAX
    ja      .refused
    test    r9, r9
    jnz     ha_tls_client_start             ; (r9: the parameters)
    test    r10, r10
    jz      ha_tls_client_start             ; none at all: an empty extension (QUIC's to judge)
.refused:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_client_start: httpasm_tls13_client_init's body (its header above says what it does),
;   for both modes: rdi .. r8 as the C functions take them, r9 = our transport parameters and
;   r10 = their octets on a QUIC connection, or r10 = -1 on a record one. Returns as they do.
; -----------------------------------------------------------------------------
align 16
ha_tls_client_start:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, CI_FRAME
    mov     rbx, rdi                        ; the connection
    mov     r12, rsi                        ; the configuration
    mov     r13, rdx                        ; memory
    mov     r14, rcx                        ; its length
    mov     [rsp + CI_OPTIONS], r8
    mov     [rsp + CI_QUIC_PARAMS], r9
    mov     [rsp + CI_QUIC_LENGTH], r10
    xor     ebp, ebp                        ; the session (0: none)
    mov     qword [rsp + CI_SESSION_LENGTH], 0
    mov     qword [rsp + CI_FLAGS], 0
    mov     qword [rsp + CI_ECH_CONFIG], 0  ; (4f5: none chosen - without options too)
    mov     eax, -1
    cmp     r14, [r12 + httpasm_tls13_client_config.memory]
    jb      .done
    mov     ecx, [r12 + httpasm_tls13_client_config.group_count]
    lea     edx, [rcx - 1]
    cmp     edx, HTTPASM_TLS_GROUPS_MAX - 1
    ja      .done                           ; 0, or more than the array holds
    mov     edx, [r12 + httpasm_tls13_client_config.suite_count]
    dec     edx
    cmp     edx, 4 - 1
    ja      .done
    mov     edx, [r12 + httpasm_tls13_client_config.share_count]
    lea     r8d, [rdx - 1]
    cmp     r8d, TE_SHARES_MAX - 1
    ja      .done                           ; 0, or more than a hello carries
    cmp     edx, ecx
    ja      .done                           ; more shares than groups
    ; the shares' private parts within the peer-chain span: the first hello's together, and
    ; each group's alone (a retry may name any of the list)
    xor     r15d, r15d                      ; the group's place
    xor     r8d, r8d                        ; the first hello's private parts
    xor     r9d, r9d                        ; the most one group's take
.private_next:
    movzx   edi, word [r12 + httpasm_tls13_client_config.groups + r15 * 2]
    call    ha_tls_kex_client_length        ; -> edx = its private parts' octets
    cmp     r9d, edx
    cmovb   r9d, edx
    cmp     r15d, [r12 + httpasm_tls13_client_config.share_count]
    jae     .private_later
    add     r8d, edx
.private_later:
    inc     r15d
    cmp     r15d, [r12 + httpasm_tls13_client_config.group_count]
    jb      .private_next
    mov     r15d, [r12 + httpasm_tls13_client_config.max_message]
    mov     eax, -1
    cmp     r8, r15
    ja      .done
    cmp     r9, r15
    ja      .done
    ; (6f) the validation's room, with a trust store: its bound within HTTPASM_CHAIN_MAX (a
    ; configuration edited since init is held to it here, where it bounds memory)
    mov     qword [rsp + CI_ROOM], 0
    cmp     qword [r12 + httpasm_tls13_client_config.trust], 0
    je      .roomless
    mov     edi, [r12 + httpasm_tls13_client_config.chain_max]
    test    edi, edi
    jnz     .room_bound
    mov     edi, HTTPASM_TLS_CHAIN_DEFAULT
.room_bound:
    cmp     edi, HTTPASM_CHAIN_MAX
    ja      .done                           ; (eax: -1)
    mov     [rsp + CI_BOUND], rdi
    ; (7d3) the search's room, held to its bound again (a configuration edited after its init)
    mov     rsi, [r12 + httpasm_tls13_client_config.verify_room]
    mov     eax, HTTPASM_TLS_VERIFY_ROOM_MAX
    cmp     rsi, rax
    mov     eax, -1
    ja      .done
    call    ha_tls_verify_room              ; (clobbers rax, rcx, rdx, rdi)
    mov     [rsp + CI_ROOM], rax
    mov     eax, -1
.roomless:
    ; the spans' sum within length (two max_message - with the ECH span, 4f5, its head and three
    ; more - uint32s: no carry; the validation's room, 6f, under 2^18: none either; output_min
    ; carried)
    lea     rcx, [r15 * 2]
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_ECH
    jz      .spans_summed
    lea     rcx, [rcx + r15 * 2 + ES_CLIENT]
    add     rcx, r15
.spans_summed:
    add     rcx, [rsp + CI_ROOM]
    cmp     qword [rsp + CI_QUIC_LENGTH], -1
    je      .quic_summed
    add     rcx, QS_SIZE                    ; (M4 step 3) the QUIC span
.quic_summed:
    add     rcx, [r12 + httpasm_tls13_client_config.output_min]
    jc      .done
    cmp     r14, rcx
    jb      .done
    ; ---- the options (4f), checked whole before anything is written (-3): nothing reserved set
    ; (a later library's field this one would not honor), the flags this one knows, pointers
    ; with their lengths, a server_name that is a DNS host name
    mov     rsi, [rsp + CI_OPTIONS]
    xor     edx, edx                        ; (no options: no name)
    test    rsi, rsi
    jz      .options_hashed
    mov     eax, -3
    cmp     dword [rsi + httpasm_tls13_client_options.reserved0], 0
    jne     .done
    cmp     qword [rsi + httpasm_tls13_client_options.reserved], 0
    jne     .done
    mov     ecx, [rsi + httpasm_tls13_client_options.flags]
    test    ecx, ~(HTTPASM_TLS_RESUME_EARLY_DATA | HTTPASM_TLS_GREASE_ECH)
    jnz     .done
    mov     [rsp + CI_FLAGS], rcx
    ; (4f5) ECH: a list with its pointer; it, or GREASE, only on a configuration whose memory keeps
    ; the ECH span; a list that does not read is refused, its first config we can use chosen (none:
    ; GREASE, RFC 9849 6.1)
    mov     rdx, [rsi + httpasm_tls13_client_options.ech_configs]
    mov     r8, [rsi + httpasm_tls13_client_options.ech_configs_length]
    test    rdx, rdx
    jnz     .options_ech
    test    r8, r8
    jnz     .done                           ; a length without a list
    test    ecx, HTTPASM_TLS_GREASE_ECH
    jz      .options_ech_done
.options_ech:
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_ECH
    jz      .done                           ; no ECH span in this configuration's memory
    test    rdx, rdx
    jz      .options_ech_done               ; GREASE alone
    lea     rdi, [rsp + CI_ECH]
    mov     rsi, rdx
    mov     rdx, r8
    lea     ecx, [r15 - 8]                  ; its HPKE info, "tls ech" || 0 and it, within area E
    call    ha_tls_ech_choose
    mov     [rsp + CI_ECH_CONFIG], rax
    test    rax, rax
    mov     eax, -3
    js      .done                           ; not an ECHConfigList
    mov     rsi, [rsp + CI_OPTIONS]
.options_ech_done:
    mov     rbp, [rsi + httpasm_tls13_client_options.session]
    mov     rcx, [rsi + httpasm_tls13_client_options.session_length]
    mov     [rsp + CI_SESSION_LENGTH], rcx
    test    rbp, rbp
    jnz     .options_session
    test    rcx, rcx
    jnz     .done                           ; a length without a session
.options_session:
    mov     rdx, [rsi + httpasm_tls13_client_options.server_name_length]
    mov     rsi, [rsi + httpasm_tls13_client_options.server_name]
    test    rsi, rsi
    jnz     .options_named
    test    rdx, rdx
    jnz     .done                           ; a length without a name
    jmp     .options_hashed
.options_named:
    call    ha_tls_host_name_check          ; (1 to 253 octets, labels, no address)
    test    eax, eax
    mov     eax, -3
    jnz     .done
    mov     rsi, [rsp + CI_OPTIONS]
    mov     rdx, [rsi + httpasm_tls13_client_options.server_name_length]
    mov     rsi, [rsi + httpasm_tls13_client_options.server_name]
.options_hashed:
    ; the name's hash (zeros for none): what the session must have been got under, and what this
    ; connection's own sessions will carry
    lea     rdi, [rsp + CI_NAME_HASH]
    call    ha_tls_name_hash
    ; ---- (6f) the reference identity a validating connection holds the server's chain to: the
    ; options' identity, else the server_name - canonicalized into the frame, still before
    ; anything is written. -3: an identity that is no reference identity (or a length without
    ; it), an identity on a configuration without a trust store (nothing would hold the server
    ; to it: a caller who gave one meant the engine to), a store with neither (a chain naming
    ; any server authenticates none)
    mov     rsi, [rsp + CI_OPTIONS]
    xor     edx, edx                        ; the identity (0: none) ...
    xor     ecx, ecx                        ; ... and its octets
    test    rsi, rsi
    jz      .identity_read
    mov     rdx, [rsi + httpasm_tls13_client_options.identity]
    mov     rcx, [rsi + httpasm_tls13_client_options.identity_length]
.identity_read:
    mov     eax, -3
    test    rdx, rdx
    jnz     .identity_given
    test    rcx, rcx
    jnz     .done                           ; a length without its identity
    cmp     qword [rsp + CI_ROOM], 0
    je      .referenced                     ; no store: no reference to hold
    test    rsi, rsi
    jz      .done                           ; a store, and no options: no name
    mov     rdx, [rsi + httpasm_tls13_client_options.server_name]
    mov     rcx, [rsi + httpasm_tls13_client_options.server_name_length]
    test    rdx, rdx
    jz      .done                           ; a store, and neither an identity nor a name
    jmp     .reference
.identity_given:
    cmp     qword [rsp + CI_ROOM], 0
    je      .done                           ; an identity without a store
.reference:
    lea     rdi, [rsp + CI_REFERENCE]
    mov     rsi, rdx
    mov     rdx, rcx
    call    ha_tls_verify_reference         ; -> eax 0, or -1: no reference identity
    test    eax, eax
    mov     eax, -3
    jnz     .done
.referenced:
    ; ---- a session to resume (4e): checked whole before anything is written (-2: the caller
    ; drops it and starts without one)
    test    rbp, rbp
    jz      .fresh
    mov     rsi, rbp
    mov     rdx, [rsp + CI_SESSION_LENGTH]
    call    .session_check                  ; -> eax = 0, or -2
    test    eax, eax
    jnz     .done
    ; (M3 step 9) a TLS 1.2 session is offered without ECH alone (RFC 9849 6.1-3.2.1: a hello
    ; offering ECH "MUST NOT offer to resume any session for TLS 1.2 and below")
    mov     eax, -2
    test    byte [rbp + CS_FLAGS], HTTPASM_TLS_TICKET_TLS12
    jz      .session_version_known
    cmp     qword [rsp + CI_ECH_CONFIG], 0
    jne     .done
.session_version_known:
    ; got under this very server_name (4f: 4.7.1-5; a name's case does not count; no name
    ; matches only a session got without one)
    lea     rsi, [rbp + CS_SERVER_NAME]
    lea     rdi, [rsp + CI_NAME_HASH]
    mov     ecx, 32
    repe    cmpsb
    mov     eax, -2
    jne     .done
    ; (6f) a validating connection resumes only a session whose full handshake the engine
    ; validated, for this very reference identity: the PSK carries that authentication over
    ; (4.7.1-5: the certificate must be valid for the name - the validation is what made it so)
    cmp     qword [rsp + CI_ROOM], 0
    je      .fresh
    test    byte [rbp + CS_FLAGS], HTTPASM_TLS_TICKET_VERIFIED
    jz      .done
    ; (8b) and with CT logs, only one whose server's SCTs the engine judged compliant: a resumption
    ; sends no chain to judge, so the session's verdict is all there is (httpasm_tls13_peer_ct's 2)
    cmp     qword [r12 + httpasm_tls13_client_config.ct_logs], 0
    je      .ct_session
    test    byte [rbp + CS_FLAGS], HTTPASM_TLS_TICKET_CT
    jz      .done
.ct_session:
    lea     rsi, [rbp + CS_IDENTITY]
    lea     rdi, [rsp + CI_REFERENCE + VS_HASH]
    mov     ecx, 32
    repe    cmpsb
    jne     .done
.fresh:
    ; ---- the connection: zeroed, then the configuration, the role, the spans
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, httpasm_tls13_connection_size / 8
    rep     stosq                           ; no keys, no peer chain yet
    mov     [rbx + httpasm_tls13_connection.config], r12
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_SH
    mov     eax, TF_CLIENT
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_POST_AUTH
    jz      .credentials
    or      eax, TF_POST_AUTH               ; (we offer post_handshake_auth: 4.3.6)
.credentials:
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS
    jz      .role
    or      eax, TF_DC_ASKED                ; (4f3: our hellos offer delegated_credential)
.role:
    mov     [rbx + httpasm_tls13_connection.flags], eax
    ; (M3 step 9) TLS 1.2 offered beside 1.3, unless the configuration speaks 1.3 alone or ECH is
    ; offered (an ECH handshake is TLS 1.3's: RFC 9849 7.1 - GREASE offers nothing, so 1.2 stays),
    ; or (M4 step 3) on QUIC (RFC 9001 4.2-3#1: "Clients MUST NOT offer TLS versions older than 1.3")
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_TLS13_ONLY | HTTPASM_TLS_QUIC
    jnz     .versions_set
    cmp     qword [rsp + CI_ECH_CONFIG], 0
    jne     .versions_set
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
.versions_set:
    ; (7c) our hellos ask for the server's staples (status_request): TS_ASKED for the connection's
    ; life - a CertificateEntry may then carry one (the byte zeroed above otherwise)
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_STATUS_REQUEST
    jz      .staples_unasked
    mov     byte [rbx + httpasm_tls13_connection.staple], TS_ASKED
.staples_unasked:
    ; (8b) and for its SCTs (signed_certificate_timestamp: RFC 6962 3.3.1) when we judge them -
    ; TS_CT_ASKED for the connection's life: its CertificateEntries may then carry a list
    cmp     qword [r12 + httpasm_tls13_client_config.ct_logs], 0
    je      .scts_unasked
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_ASKED
.scts_unasked:
    ; the server_name (4f), kept for the hellos (a second repeats it) and the caller, with its hash
    mov     rsi, [rsp + CI_OPTIONS]
    test    rsi, rsi
    jz      .named
    mov     rcx, [rsi + httpasm_tls13_client_options.server_name_length]
    mov     rsi, [rsi + httpasm_tls13_client_options.server_name]
    test    rsi, rsi
    jz      .named
    mov     [rbx + httpasm_tls13_connection.server_name], cl
    lea     rdi, [rbx + httpasm_tls13_connection.server_name + 1]
    rep     movsb
.named:
    lea     rdi, [rbx + httpasm_tls13_connection.name_hash]
    lea     rsi, [rsp + CI_NAME_HASH]
    mov     ecx, 32
    rep     movsb
    test    rbp, rbp
    jz      .spans
    ; the session kept (its ticket names our PSK in every hello), its PSK copied, its facts for
    ; httpasm_tls13_resumed; 0-RTT when asked for and the session allows it with a suite we offer.
    ; (M3 step 9) A TLS 1.2 session's ticket goes in session_ticket instead (T2_SESSION: RFC 5077
    ; 3.4), its master secret in .psk until the ServerHello says whether it resumed; no PSK
    ; extension (no TLS 1.3 server takes it: RFC 9846 E.1) and no 0-RTT (TLS 1.2 has none)
    mov     [rbx + httpasm_tls13_connection.session], rbp
    mov     rax, [rsp + CI_SESSION_LENGTH]
    mov     [rbx + httpasm_tls13_connection.session_length], rax
    mov     eax, TF_OFFER_PSK
    test    byte [rbp + CS_FLAGS], HTTPASM_TLS_TICKET_TLS12
    jz      .session_offered
    or      byte [rbx + httpasm_tls13_connection.tls12], T2_SESSION
    xor     eax, eax
.session_offered:
    or      dword [rbx + httpasm_tls13_connection.flags], eax
    lea     rdi, [rbx + httpasm_tls13_connection.psk]
    lea     rsi, [rbp + CS_PSK]
    movzx   ecx, byte [rbp + CS_PSK_LENGTH]
    rep     movsb
    lea     rdi, [rbx + httpasm_tls13_connection.resumed_leaf]
    lea     rsi, [rbp + CS_LEAF]
    mov     ecx, 32
    rep     movsb
    mov     rax, [rbp + CS_AUTHENTICATED]   ; (carried into this connection's own sessions)
    mov     [rbx + httpasm_tls13_connection.authenticated], rax
    movzx   eax, word [rbp + CS_SUITE]
    mov     [rbx + httpasm_tls13_connection.early_suite], ax
    mov     al, [rbp + CS_FLAGS]
    mov     [rbx + httpasm_tls13_connection.resumed_flags], al
    test    dword [rsp + CI_FLAGS], HTTPASM_TLS_RESUME_EARLY_DATA
    jz      .spans
    test    byte [rbp + CS_FLAGS], HTTPASM_TLS_TICKET_EARLY_DATA
    jz      .spans
    cmp     dword [rbp + CS_EARLY], 0
    je      .spans
    ; (4f) under the session's protocol: none, or one we offer again (4.3.10: the server takes
    ; 0-RTT only when it chooses the ticket's protocol; offering it with that protocol missing
    ; from our list would only lose the early data)
    mov     rax, [rbp + CS_ALPN]
    or      rax, [rbp + CS_ALPN + 8]
    or      rax, [rbp + CS_ALPN + 16]
    or      rax, [rbp + CS_ALPN + 24]
    jz      .early_protocol
    mov     rdi, [r12 + httpasm_tls13_client_config.alpn]
    test    rdi, rdi
    jz      .spans                          ; we offer none: the server can choose no protocol
    lea     rsi, [rbp + CS_ALPN]
    mov     edx, [r12 + httpasm_tls13_client_config.alpn_length]
    call    ha_tls_alpn_listed
    test    eax, eax
    jz      .spans
.early_protocol:
    mov     eax, [rbp + CS_EARLY]
    movzx   edx, word [rbp + CS_SUITE]      ; the very suite offered (4.3.10: 0-RTT is under it)
    xor     ecx, ecx
.early_suite:
    cmp     ecx, [r12 + httpasm_tls13_client_config.suite_count]
    jae     .spans
    cmp     dx, [r12 + httpasm_tls13_client_config.suites + rcx * 2]
    je      .early_offered
    inc     ecx
    jmp     .early_suite
.early_offered:
    mov     [rbx + httpasm_tls13_connection.early_limit], eax
    or      dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_OFFERED
    ; its records within the session's record_size_limit (4f, RFC 8449 4: the early key is the
    ; session's handshake's; ha_tls_set_write gives it .peer_limit, which this handshake's
    ; EncryptedExtensions replaces before any other key of ours writes)
    movzx   eax, word [rbp + CS_LIMIT]
    mov     [rbx + httpasm_tls13_connection.peer_limit], ax
.spans:
    mov     [rbx + httpasm_tls13_connection.message], r13
    mov     [rbx + httpasm_tls13_connection.message_capacity], r15
    add     r13, r15
    mov     [rbx + httpasm_tls13_connection.peer], r13
    mov     [rbx + httpasm_tls13_connection.peer_capacity], r15
    add     r13, r15
    ; (4f5) the ECH span when the configuration keeps one: its head and three max_message areas
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_ECH
    jz      .verify_span
    mov     [rbx + httpasm_tls13_connection.ech], r13
    mov     [rbx + httpasm_tls13_connection.ech_capacity], r15
    lea     rax, [r15 + r15 * 2 + ES_CLIENT]
    add     r13, rax
    sub     r14, rax
.verify_span:
    ; (6f) the validation's room when the configuration has a trust store: its head written
    ; (the bound, the reference and its hash from the frame) and .verify set
    mov     rax, [rsp + CI_ROOM]
    test    rax, rax
    jz      .output_span
    mov     rdi, r13
    mov     esi, [rsp + CI_BOUND]
    lea     rdx, [rsp + CI_REFERENCE]
    add     r13, rax
    sub     r14, rax
    call    ha_tls_verify_init              ; (a leaf: rax, rcx, rsi, rdi)
.output_span:
    ; (M4 step 3) a QUIC connection's span before the output's: zeroed (no secrets, the Initial
    ; level read and written, no peer parameters), our transport parameters' place kept
    mov     rax, [rsp + CI_QUIC_LENGTH]
    cmp     rax, -1
    je      .quic_spanned
    mov     [rbx + httpasm_tls13_connection.quic], r13
    mov     rdi, r13
    xor     eax, eax
    mov     ecx, QS_SIZE / 8
    rep     stosq
    mov     rax, [rsp + CI_QUIC_PARAMS]
    mov     [r13 + QS_PARAMS], rax
    mov     rax, [rsp + CI_QUIC_LENGTH]
    mov     [r13 + QS_PARAMS_LENGTH], rax
    add     r13, QS_SIZE
    sub     r14, QS_SIZE
.quic_spanned:
    mov     [rbx + httpasm_tls13_connection.output], r13
    sub     r14, r15
    sub     r14, r15
    mov     [rbx + httpasm_tls13_connection.output_capacity], r14
    call    .ech_setup                      ; (4f5: ECH offered, or GREASE)
    ; ---- the draws: the client random, the legacy_session_id (32 octets: middlebox
    ; compatibility, 4.2.2-7.6.1#3), then the hello's shares
    lea     rdi, [rbx + httpasm_tls13_connection.client_random]
    mov     esi, 32
    call    ha_tls_draw
    test    rax, rax
    jnz     .failed
    ; (M4 step 3) QUIC's legacy_session_id is empty (RFC 9001 8.4-2#1): nothing drawn for it, the
    ; length left 0 (the connection was zeroed), so the hellos send none and the ServerHello's echo
    ; must be empty too
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .session_id_drawn
    mov     byte [rbx + httpasm_tls13_connection.session_id_length], 32
    lea     rdi, [rbx + httpasm_tls13_connection.session_id]
    mov     esi, 32
    call    ha_tls_draw
    test    rax, rax
    jnz     .failed
    ; (public by design: the legacy_session_id goes out in the hello's clear text, and the
    ; ServerHello's echo is compared with this copy, not the hello's; the random source's octets
    ; are secret to a constant-time check until the engine says otherwise)
    HA_DECLASSIFY_MEM rbx + httpasm_tls13_connection.session_id, 32
.session_id_drawn:
%ifdef HTTPASM_CT
    ; (M3 step 9) the client random too, when TLS 1.2 is offered: it goes out in the hello's clear
    ; text, and a TLS 1.2 ServerKeyExchange's signature - verified over our copy, which is no
    ; constant-time work: its inputs are public - covers it. Not with ECH offered (T2_OFFERED
    ; clear then): the inner hello's random stays the secret it is. (Only the constant-time build
    ; carries the test: the macro is empty elsewhere, and so would the branch be.)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .random_kept
    HA_DECLASSIFY_MEM rbx + httpasm_tls13_connection.client_random, 32
.random_kept:
%endif
    xor     esi, esi                        ; no cookie
    xor     edx, edx
    mov     ecx, CH_FIRST
    call    ha_tls_client_hello
    test    eax, eax
    jnz     .failed
    ; 0-RTT offered (4e): change_cipher_spec at once, then the early traffic key writes
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_OFFERED
    jz      .started
    call    ha_tls_client_early
    test    eax, eax
    jnz     .failed
.started:
    xor     eax, eax
    jmp     .done
.failed:
    ; nothing stays queued: the hello commits only when whole, and when 0-RTT's
    ; change_cipher_spec finds no room after it (init's measure holds both, so only an output
    ; span edited below it - the C header's footgun - gets here) the hello is taken back, the
    ; output empty again (a finding of the edge tests: it was left queued on the failed
    ; connection). The connection fails, quietly (no peer has heard from it), and every call
    ; answers its internal_error
    xor     eax, eax
    mov     [rbx + httpasm_tls13_connection.output_start], rax
    mov     [rbx + httpasm_tls13_connection.output_end], rax
    mov     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    mov     dword [rbx + httpasm_tls13_connection.alert], HTTPASM_TLS_ALERT_INTERNAL_ERROR
    call    ha_tls_forget                   ; (M2 step 6, RFC 9846 6: the session's PSK, an early
                                            ; key, the shares' private parts drawn so far)
    mov     eax, -1
.done:
    add     rsp, CI_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; .ech_setup: (4f5) the ECH this connection offers, before the first hello: a config chosen
; (TF_ECH_OFFERED) - its config_id, suite (kdf_id, aead_id), kem, maximum_name_length and
; public_name kept in the connection and its span, and its HPKE info, "tls ech" || 0 || ECHConfig,
; copied into area E with the public key's place in it (the caller's list need not outlive
; client_init); a list without a config we can use, or GREASE asked for: TF_ECH_GREASE (RFC 9849
; 6.1, 6.2); neither: nothing. Called from the body: the frame's fields 8 up. A leaf: clobbers
; rax, rcx, rsi, rdi, r8.
.ech_setup:
    mov     rax, [rsp + 8 + CI_ECH_CONFIG]
    test    rax, rax
    jnz     .ech_offer
    mov     rsi, [rsp + 8 + CI_OPTIONS]
    test    rsi, rsi
    jz      .ech_set
    cmp     qword [rsi + httpasm_tls13_client_options.ech_configs], 0
    jne     .ech_grease                     ; a list without a config we can use (6.1)
    test    dword [rsp + 8 + CI_FLAGS], HTTPASM_TLS_GREASE_ECH
    jz      .ech_set
.ech_grease:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ECH_GREASE
    ret
.ech_offer:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    mov     r8, [rbx + httpasm_tls13_connection.ech]
    mov     ecx, [rsp + 8 + CI_ECH + EC_CONFIG_ID]
    mov     [rbx + httpasm_tls13_connection.ech_config_id], cl
    mov     ecx, [rsp + 8 + CI_ECH + EC_SUITE]
    mov     [rbx + httpasm_tls13_connection.ech_suite], ecx
    mov     ecx, [rsp + 8 + CI_ECH + EC_KEM]
    mov     [r8 + ES_KEM], cx
    mov     ecx, [rsp + 8 + CI_ECH + EC_MAX_NAME]
    mov     [r8 + ES_MAX_NAME], cl
    mov     rcx, [rsp + 8 + CI_ECH + EC_NAME_LENGTH]
    mov     [r8 + ES_NAME], cl
    lea     rdi, [r8 + ES_NAME + 1]
    mov     rsi, [rsp + 8 + CI_ECH + EC_NAME]
    rep     movsb
    mov     rdi, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rdi, [r8 + ES_AREAS + rdi]      ; area E
    mov     rax, 0x0068636520736C74         ; "tls ech" and its 0
    mov     [rdi], rax
    add     rdi, 8
    mov     rsi, [rsp + 8 + CI_ECH_CONFIG]
    mov     rcx, [rsp + 8 + CI_ECH + EC_LENGTH]
    lea     rax, [rcx + 8]
    mov     [r8 + ES_INFO], rax
    rep     movsb
    mov     rax, [rsp + 8 + CI_ECH + EC_KEY]
    sub     rax, [rsp + 8 + CI_ECH_CONFIG]
    add     rax, 8                          ; (past the info's "tls ech" and 0)
    mov     [r8 + ES_KEY], rax
    mov     rax, [rsp + 8 + CI_ECH + EC_KEY_LENGTH]
    mov     [r8 + ES_KEY_LENGTH], rax
.ech_set:
    ret

; .session_check: rsi = a session, rdx = its octets, r12 = the configuration -> eax = 0 when it
; can be offered, or -2: its layout one httpasm_tls13_session_save wrote (this version, a ticket of
; 1 to TE_SESSION_TICKET_MAX octets filling the rest, a suite of RFC 9846 9.1's with its hash's
; PSK length), a suite of its hash among ours (4.3.11: the server must choose one; we could not
; resume otherwise), its age by the configuration's clock (no clock: -2) within its lifetime and
; seven days (4.7.1: a client MUST NOT use a ticket longer, whatever its lifetime said), and the
; full handshake behind it no more than seven days ago (4.7.1-15: a chain of resumptions does not
; stretch one authentication of the server further); a time "ahead" of the clock - the clock set
; back - counts as now. (M3 step 9) A TLS 1.2 session (HTTPASM_TLS_TICKET_TLS12): a 48-octet
; master secret, one of TLS 1.2's six suites whose AEAD the configuration lists (.check12), a
; configuration that still offers TLS 1.2; its clock's checks the same. Called from the body (rsp
; 8 below 16-aligned: realigned for the clock's call); keeps the callee-saved registers.
.session_check:
    cmp     rdx, HTTPASM_TLS_SESSION_HEADER + 1
    jb      .unusable
    cmp     rdx, HTTPASM_TLS_SESSION_HEADER + TE_SESSION_TICKET_MAX
    ja      .unusable
    cmp     byte [rsi + CS_VERSION], HTTPASM_TLS_SESSION_VERSION
    jne     .unusable
    movzx   eax, word [rsi + CS_TICKET_LENGTH]
    test    eax, eax
    jz      .unusable
    add     rax, HTTPASM_TLS_SESSION_HEADER
    cmp     rax, rdx
    jne     .unusable
    movzx   eax, word [rsi + CS_SUITE]
    test    byte [rsi + CS_FLAGS], HTTPASM_TLS_TICKET_TLS12
    jnz     .check12
    mov     ecx, 32
    cmp     eax, HTTPASM_TLS_AES_128_GCM_SHA256
    je      .check_psk
    cmp     eax, HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .check_psk
    mov     ecx, 48
    cmp     eax, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .unusable
.check_psk:
    movzx   edx, byte [rsi + CS_PSK_LENGTH]
    cmp     edx, ecx
    jne     .unusable
    ; a suite of its hash among ours
    xor     edx, edx
.check_suite:
    cmp     edx, [r12 + httpasm_tls13_client_config.suite_count]
    jae     .unusable
    movzx   eax, word [r12 + httpasm_tls13_client_config.suites + rdx * 2]
    mov     r8d, 32
    cmp     eax, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .check_hash
    mov     r8d, 48
.check_hash:
    inc     edx
    cmp     r8d, ecx
    jne     .check_suite
.check_clock:
    ; its age, by our clock
    mov     rax, [r12 + httpasm_tls13_client_config.time]
    test    rax, rax
    jz      .unusable
    push    rsi                             ; (and rsp 16-aligned at the call)
    mov     rdi, [r12 + httpasm_tls13_client_config.time_context]
    call    rax
    pop     rsi
    test    rax, rax
    jz      .unusable
    mov     rcx, rax
    sub     rcx, [rsi + CS_AUTHENTICATED]
    jb      .check_received                 ; (authenticated "later" than now: the clock went back)
    cmp     rcx, HTTPASM_TLS_TICKET_LIFETIME_MAX * 1000
    ja      .unusable                       ; the chain's seven days are over
.check_received:
    sub     rax, [rsi + CS_RECEIVED]
    jae     .check_age
    xor     eax, eax                        ; received "later" than now: the clock went back
.check_age:
    mov     ecx, [rsi + CS_LIFETIME]
    cmp     ecx, HTTPASM_TLS_TICKET_LIFETIME_MAX
    jbe     .check_lifetime
    mov     ecx, HTTPASM_TLS_TICKET_LIFETIME_MAX
.check_lifetime:
    imul    rcx, rcx, 1000
    cmp     rax, rcx
    ja      .unusable
    xor     eax, eax
    ret
.check12:
    ; (M3 step 9) a TLS 1.2 session (HTTPASM_TLS_TICKET_TLS12, RFC 5077's ticket): its master
    ; secret's 48 octets, one of the six suites whose AEAD our configuration still lists (its TLS
    ; 1.3 twin: we offer TLS 1.2's suites as twins of our own), TLS 1.2 still ours to offer (no
    ; HTTPASM_TLS_TLS13_ONLY); then the clock's checks as TLS 1.3's (eax: its suite)
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_TLS13_ONLY
    jnz     .unusable
    cmp     byte [rsi + CS_PSK_LENGTH], 48
    jne     .unusable
    mov     edx, HTTPASM_TLS_AES_128_GCM_SHA256
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256
    je      .check12_twin
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256
    je      .check12_twin
    mov     edx, HTTPASM_TLS_AES_256_GCM_SHA384
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384
    je      .check12_twin
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    je      .check12_twin
    mov     edx, HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    cmp     eax, HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
    je      .check12_twin
    cmp     eax, HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256
    jne     .unusable                       ; none of the six
.check12_twin:
    xor     ecx, ecx
.check12_suite:
    cmp     ecx, [r12 + httpasm_tls13_client_config.suite_count]
    jae     .unusable                       ; its AEAD no longer ours: not offered
    cmp     dx, [r12 + httpasm_tls13_client_config.suites + rcx * 2]
    je      .check_clock
    inc     ecx
    jmp     .check12_suite
.unusable:
    mov     eax, -2
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_client_early: rbx = a client connection whose first hello, offering 0-RTT
;   (TF_EARLY_OFFERED, 4e), is queued alone in the output: change_cipher_spec right after it
;   (Appendix E.4: a client offering early data sends it there, once), then our early traffic
;   secret - Derive-Secret(Extract(0, PSK), "c e traffic", ClientHello) under the session's
;   hash (7.1) - its key in .write under the session's suite, and TF_EARLY_WRITE:
;   httpasm_tls13_send seals early data from now, up to the session's allowance (2.3). .suite,
;   .hash and .hash_length are the session's for the key's making only (left 0 again: the
;   ServerHello names the handshake's). -> eax = 0, or -HTTPASM_TLS_ALERT_INTERNAL_ERROR (no room
;   for the change_cipher_spec: never at init, whose span holds the hello and it). The secrets
;   wiped. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
CE_EARLY        equ 0                               ; the early secret
CE_TRAFFIC      equ 48                              ; our early traffic secret
CE_HASH         equ 96                              ; Hash(ClientHello)
CE_FRAME        equ 144                             ; (one push + this: rsp 16-aligned at the calls)

global ha_tls_client_early:function hidden (ha_tls_client_early.end - ha_tls_client_early)
align 16
ha_tls_client_early:
    push    r12
    sub     rsp, CE_FRAME
    ; the hello: the output's one record, as init queued it - offering ECH (4f5), ClientHelloInner
    ; in area I: a server that accepts answers the inner hello and keys 0-RTT from it (RFC 9849
    ; 6.1), one that rejects takes no early data
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .from_output
    mov     rdi, [rbx + httpasm_tls13_connection.ech]
    mov     rsi, [rdi + ES_INNER]
    add     rdi, ES_AREAS
    jmp     .hello_found
.from_output:
    mov     rdi, [rbx + httpasm_tls13_connection.output]
    add     rdi, [rbx + httpasm_tls13_connection.output_start]
    add     rdi, HTTPASM_TLS_RECORD_HEADER  ; its message
    mov     rsi, [rbx + httpasm_tls13_connection.output_end]
    sub     rsi, [rbx + httpasm_tls13_connection.output_start]
    sub     rsi, HTTPASM_TLS_RECORD_HEADER
.hello_found:
    lea     rdx, [rsp + CE_HASH]
    mov     rax, [rbx + httpasm_tls13_connection.session]
    cmp     byte [rax + CS_PSK_LENGTH], 48
    je      .hash384
    call    httpasm_sha256
    jmp     .hashed
.hash384:
    call    httpasm_sha384
.hashed:
    ; the session's suite and hash for the key's making
    mov     rax, [rbx + httpasm_tls13_connection.session]
    movzx   ecx, word [rax + CS_SUITE]
    mov     [rbx + httpasm_tls13_connection.suite], cx
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA256
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 32
    cmp     byte [rax + CS_PSK_LENGTH], 48
    jne     .suited
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 48
.suited:
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]   ; extract(hash, no salt, psk, early)
    xor     esi, esi
    xor     edx, edx
    lea     rcx, [rbx + httpasm_tls13_connection.psk]
    movzx   r8d, byte [rbx + httpasm_tls13_connection.hash_length]
    lea     r9, [rsp + CE_EARLY]
    call    httpasm_tls13_extract
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rsp + CE_EARLY]
    lea     rdx, [rel cl_c_e]
    mov     ecx, 11
    lea     r8, [rsp + CE_HASH]
    lea     r9, [rsp + CE_TRAFFIC]
    call    httpasm_tls13_derive_secret
    ; change_cipher_spec first, in the clear; then the early key writes. (M4 step 3) QUIC sends
    ; none (RFC 9001 8.4: ha_tls_out_plain drops it) and keeps the secret for 0-RTT's packets
    ; (level HTTPASM_QUIC_EARLY, under the session's suite set above: RFC 9001 4.1.4 - "after
    ; providing a QUIC client with the first handshake bytes, the TLS stack might signal the
    ; change to 0-RTT keys")
    mov     esi, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    lea     rdx, [rel cl_ccs]
    mov     ecx, 1
    xor     r8d, r8d
    call    ha_tls_out_plain
    mov     r12d, eax
    test    eax, eax
    jnz     .done
    or      dword [rbx + httpasm_tls13_connection.flags], TF_CCS_SENT
    lea     rsi, [rsp + CE_TRAFFIC]
    mov     edx, HTTPASM_QUIC_EARLY
    call    ha_tls_set_write
    or      dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    mov     esi, KL_EARLY                   ; (4f: the key log, when one is installed; under the
    lea     rdx, [rsp + CE_TRAFFIC]         ; session's hash, still .hash_length's here)
    call    ha_tls_keylog
.done:
    xor     eax, eax
    mov     [rbx + httpasm_tls13_connection.suite], ax          ; (the ServerHello's to name)
    mov     [rbx + httpasm_tls13_connection.hash], ax           ; (.hash and .hash_length)
    mov     rdi, rsp                        ; the secrets wiped
    mov     ecx, CE_FRAME
    rep     stosb
    mov     eax, r12d
    add     rsp, CE_FRAME
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_client_hello: rbx = the connection, rsi = a cookie to echo (0: none), rdx = its octets
;   (TE_COOKIE_MAX at most: the caller's check), ecx = the shares it carries (CH_FIRST, CH_RETRY,
;   CH_AGAIN) -> eax = 0, or minus an alert: internal_error when the random source fails or the
;   output cannot hold the hello (the configuration's output_min holds any hello: only a caller
;   that left output untaken meets this). The hello is built in place as a plaintext record at
;   the output's end (4f's server_name when there is one, TLS 1.3 alone, our suites and groups,
;   the shares, our 11 signature schemes, 4f's protocols and record_size_limit, 4g's
;   compress_certificate when the configuration takes compressed certificates, 4f3's
;   delegated_credential when we take a server's credential, post_handshake_auth when we offer
;   it, the cookie; its size counted first, each of them in it), its message published (HA_DECLASSIFY_MEM:
;   the drawn random and session id and our shares go out as they are) and added to the
;   transcript: the first hello to both contexts (.transcript's SHA-256, .auth_base's SHA-384:
;   the ServerHello's suite picks one), a second to .transcript (the retry's suite chose). The
;   shares' private parts go to the peer-chain span in the hello's order (CH_RETRY: its start).
;   Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_client_hello:function hidden (ha_tls_client_hello.end - ha_tls_client_hello)
align 16
ha_tls_client_hello:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CH_FRAME
    mov     [rsp + CH_COOKIE], rsi
    mov     [rsp + CH_COOKIE_LENGTH], rdx
    mov     r14d, ecx                       ; the mode
    mov     r12, [rbx + httpasm_tls13_connection.config]
    ; ---- its size, so the room is known before anything is written: the fixed parts (see
    ; tls/config.asm's client .sizes), the lists, the shares, the cookie's extension
    mov     eax, [r12 + httpasm_tls13_client_config.suite_count]
    mov     ecx, [r12 + httpasm_tls13_client_config.group_count]
    lea     rax, [rax * 2 + 4 + 2 + 32 + 1 + 2 + 2 + 2]
    lea     r13, [rax + rcx * 2 + 7 + 6 + 6 + 28]
    movzx   eax, byte [rbx + httpasm_tls13_connection.session_id_length]
    add     r13, rax                        ; the legacy_session_id: 32 octets, QUIC's none
    test    dword [rbx + httpasm_tls13_connection.flags], TF_POST_AUTH
    jz      .no_post
    add     r13, 4
.no_post:
    ; 4f: record_size_limit (6) always - (M4 step 3) on TCP: QUIC has no records, and its
    ; transport parameters instead (4 and ours, RFC 9001 8.2); server_name (9 and the name) when
    ; the options gave one; ALPN (6 and the list) when the configuration offers protocols
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      .limit_room
    mov     rax, [rax + QS_PARAMS_LENGTH]
    lea     r13, [r13 + rax + 4]
    jmp     .limit_roomed
.limit_room:
    add     r13, 6
.limit_roomed:
    movzx   eax, byte [rbx + httpasm_tls13_connection.server_name]
    test    eax, eax
    jz      .no_name_room
    lea     r13, [r13 + rax + 9]
.no_name_room:
    mov     eax, [r12 + httpasm_tls13_client_config.alpn_length]
    cmp     qword [r12 + httpasm_tls13_client_config.alpn], 0
    je      .no_alpn_room
    lea     r13, [r13 + rax + 6]
.no_alpn_room:
    ; 4f3: delegated_credential (ha_tls_dc_offer) when we take a server's credential
    test    dword [rbx + httpasm_tls13_connection.flags], TF_DC_ASKED
    jz      .no_offer_room
    add     r13, TE_DC_OFFER_LENGTH
.no_offer_room:
    ; 7c: status_request when we ask for the server's staples
    test    byte [rbx + httpasm_tls13_connection.staple], TS_ASKED
    jz      .no_status_room
    add     r13, TE_STATUS_OFFER_LENGTH
.no_status_room:
    ; 8b: signed_certificate_timestamp when we judge the server's SCTs
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_ASKED
    jz      .no_sct_room
    add     r13, TE_SCT_OFFER_LENGTH
.no_sct_room:
    ; 4g: compress_certificate (ha_tls_compress_offer) when we take a compressed Certificate: its
    ; header, the list's length octet, two octets an algorithm (no POPCNT: the baseline tier has none)
    mov     eax, [r12 + httpasm_tls13_client_config.compression]
    test    eax, eax
    jz      .no_compress_room
    xor     ecx, ecx
    bt      eax, 1
    adc     ecx, 0
    bt      eax, 2
    adc     ecx, 0
    bt      eax, 3
    adc     ecx, 0
    lea     r13, [r13 + rcx * 2 + 5]
.no_compress_room:
    mov     rax, [rsp + CH_COOKIE_LENGTH]
    test    rax, rax
    jz      .no_cookie_room
    lea     r13, [r13 + rax + 6]
.no_cookie_room:
    ; 4e: psk_key_exchange_modes (6) always; ticket_request (6) when configured; early_data (4)
    ; in a first hello offering 0-RTT; pre_shared_key with the session's ticket and its binder
    add     r13, 6
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_TICKET_REQUEST
    jz      .no_request_room
    add     r13, 6
.no_request_room:
    cmp     r14d, CH_FIRST
    jne     .no_early_room
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_OFFERED
    jz      .no_early_room
    add     r13, 4
.no_early_room:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OFFER_PSK
    jz      .no_psk_room
    mov     rax, [rbx + httpasm_tls13_connection.session]
    movzx   ecx, word [rax + CS_TICKET_LENGTH]
    movzx   edx, byte [rax + CS_PSK_LENGTH]
    lea     r13, [r13 + rcx + 4 + 2 + 2 + 4 + 2 + 1]    ; header, identities, the identity's
    add     r13, rdx                                    ; length and age, binders, the binder
.no_psk_room:
    ; (4f5) the inner hello's encrypted_client_hello (5 octets: type inner) when we offer ECH
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .no_inner_room
    add     r13, 5
.no_inner_room:
    ; (M3 step 9) TLS 1.2 offered (T2_OFFERED): its suites (two a TLS 1.3 suite of ours: the AEAD's
    ; ECDHE_ECDSA and ECDHE_RSA twins), supported_versions' second version (2), ec_point_formats
    ; (6), extended_master_secret (4), renegotiation_info (5), session_ticket (4, and a TLS 1.2
    ; session's ticket) and signature_algorithms' three PKCS#1 v1.5 schemes (6)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .no_tls12_room
    mov     eax, [r12 + httpasm_tls13_client_config.suite_count]
    lea     r13, [r13 + rax * 4 + 2 + 6 + 4 + 5 + 4 + 6]
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_SESSION
    jz      .no_tls12_room
    mov     rax, [rbx + httpasm_tls13_connection.session]
    movzx   eax, word [rax + CS_TICKET_LENGTH]
    add     r13, rax
.no_tls12_room:
    cmp     r14d, CH_RETRY
    jne     .first_room
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    call    ha_tls_kex_client_length
    lea     r13, [r13 + rax + 4]
    jmp     .measured
.first_room:
    xor     r15d, r15d
.share_room:
    movzx   edi, word [r12 + httpasm_tls13_client_config.groups + r15 * 2]
    call    ha_tls_kex_client_length
    lea     r13, [r13 + rax + 4]
    inc     r15d
    cmp     r15d, [r12 + httpasm_tls13_client_config.share_count]
    jb      .share_room
.measured:
    ; (4f5) GREASE's encrypted_client_hello: a second hello's the first's (area O, ES_FIRST octets
    ; of data), a first's with a payload as long as a real one would be for a hello this size
    ; (RFC 9849 6.2.1: its octets up to a multiple of 32, and the AEAD's tag)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_GREASE
    jz      .grease_measured
    cmp     r14d, CH_FIRST
    jne     .grease_again
    lea     rax, [r13 + 31]
    and     rax, -32
    add     rax, 16
    mov     [rsp + CH_GREASE], rax
    lea     r13, [r13 + rax + 4 + 1 + 2 + 2 + 1 + 2 + 32 + 2]
    jmp     .grease_measured
.grease_again:
    mov     rax, [rbx + httpasm_tls13_connection.ech]
    mov     rax, [rax + ES_FIRST]
    lea     r13, [r13 + rax + 4]
.grease_measured:
    mov     [rsp + CH_SIZE], r13
    ; (4f5) offering ECH, the hello is ClientHelloInner, built in area I (never sent as it is:
    ; ha_tls_ech_outer sends the outer hello built from it, taking the output's room itself;
    ; client_config_init holds the inner hello within max_message)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .in_output
    mov     rbp, [rbx + httpasm_tls13_connection.ech]
    add     rbp, ES_AREAS
    jmp     .placed
.in_output:
    xor     edx, edx                        ; (the alert reserve stays)
    call    ha_tls_out_free
    lea     rcx, [r13 + HTTPASM_TLS_PLAINTEXT_MAX - 1]
    shr     rcx, 14                         ; its records (4f5: GREASE can pass one: 2^14 each)
    lea     rcx, [rcx + rcx * 4]            ; their headers
    add     rcx, r13
    cmp     rax, rcx
    jb      .no_room
    ; ---- the message, where its record's content goes
    mov     rbp, [rbx + httpasm_tls13_connection.output]
    add     rbp, [rbx + httpasm_tls13_connection.output_end]
    add     rbp, HTTPASM_TLS_RECORD_HEADER  ; the message's first octet
.placed:
    lea     eax, [r13 - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_CLIENT_HELLO
    mov     [rbp], eax                      ; type, uint24 length
    mov     word [rbp + 4], 0x0303          ; legacy_version (4.2.2-7.2.1#1)
    lea     rdi, [rbp + 6]
    lea     rsi, [rbx + httpasm_tls13_connection.client_random]
    mov     ecx, 32
    rep     movsb
    movzx   ecx, byte [rbx + httpasm_tls13_connection.session_id_length]
    mov     [rdi], cl                       ; legacy_session_id: 32 drawn octets (middlebox
    inc     rdi                             ; compatibility), or (M4 step 3) QUIC's empty one
    lea     rsi, [rbx + httpasm_tls13_connection.session_id]   ; (RFC 9001 8.4-2#1: a client MUST
    rep     movsb                                              ; NOT request compatibility mode)
    ; cipher_suites, our order - (M3 step 9) with TLS 1.2 offered, each TLS 1.3 suite's TLS 1.2
    ; twins after them all (ECDHE_RSA's, then ECDHE_ECDSA's: cl_twins), in the same order
    mov     ecx, [r12 + httpasm_tls13_client_config.suite_count]
    lea     eax, [rcx * 2]
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .suites_counted
    lea     eax, [rcx + rcx * 2]            ; (three a suite: its own and two twins - two octets
    add     eax, eax                        ;  each; no scale of 6 in an address)
.suites_counted:
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    xor     edx, edx
.suite:
    movzx   eax, word [r12 + httpasm_tls13_client_config.suites + rdx * 2]
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    inc     edx
    cmp     edx, ecx
    jb      .suite
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .suites_done
    xor     edx, edx
.twin:
    movzx   eax, word [r12 + httpasm_tls13_client_config.suites + rdx * 2]
    sub     eax, HTTPASM_TLS_AES_128_GCM_SHA256 ; 0, 1, 2 (init holds the list to the three)
    lea     rsi, [rel cl_twins]
    mov     eax, [rsi + rax * 4]
    mov     [rdi], eax                      ; the two twins, big-endian as stored
    add     rdi, 4
    inc     edx
    cmp     edx, ecx
    jb      .twin
.suites_done:
    mov     word [rdi], 0x0001              ; legacy_compression_methods: null alone (01 00)
    add     rdi, 2
    mov     r15, rdi                        ; the extensions' length, set at the end
    add     rdi, 2
    ; server_name (RFC 6066 3; 4f), first as browsers send it: one host_name, the options' name
    movzx   ecx, byte [rbx + httpasm_tls13_connection.server_name]
    test    ecx, ecx
    jz      .versions
    mov     word [rdi], 0x0000              ; 00 00
    lea     eax, [rcx + 5]
    xchg    al, ah
    mov     [rdi + 2], ax                   ; extension_data's octets
    lea     eax, [rcx + 3]
    xchg    al, ah
    mov     [rdi + 4], ax                   ; ServerNameList's
    mov     byte [rdi + 6], 0               ; NameType host_name
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 7], ax                   ; HostName's
    add     rdi, 9
    lea     rsi, [rbx + httpasm_tls13_connection.server_name + 1]
    rep     movsb
.versions:
    ; (4f5) encrypted_client_hello of type inner (RFC 9849 5), ClientHelloInner's, right after
    ; server_name: the run ha_tls_ech_outer compresses (supported_versions .. signature_algorithms)
    ; stays one, as 6.1 requires
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .versions_listed
    mov     dword [rdi], 0x01000DFE         ; fe 0d 00 01
    mov     byte [rdi + 4], 1               ; inner
    add     rdi, 5
.versions_listed:
    ; supported_versions: TLS 1.3, and (M3 step 9, T2_OFFERED) TLS 1.2 after it
    lea     rsi, [rel cl_versions]
    mov     ecx, 7
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .versions_copy
    lea     rsi, [rel cl_versions12]
    mov     ecx, 9
.versions_copy:
    rep     movsb
    ; supported_groups, our order
    mov     ecx, [r12 + httpasm_tls13_client_config.group_count]
    mov     word [rdi], 0x0A00              ; 00 0a
    lea     eax, [rcx * 2 + 2]
    xchg    al, ah
    mov     [rdi + 2], ax
    lea     eax, [rcx * 2]
    xchg    al, ah
    mov     [rdi + 4], ax
    add     rdi, 6
    xor     edx, edx
.group:
    movzx   eax, word [r12 + httpasm_tls13_client_config.groups + rdx * 2]
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    inc     edx
    cmp     edx, ecx
    jb      .group
    ; key_share: each share made in place, its private parts after the last one's
    mov     word [rdi], 0x3300              ; 00 33, its lengths set below
    mov     [rsp + CH_SHARES], rdi
    add     rdi, 6
    mov     qword [rsp + CH_PRIVATE], 0
    mov     qword [rsp + CH_INDEX], 0
    mov     r13, rdi                        ; the cursor (the size measured above is kept)
.share:
    cmp     r14d, CH_RETRY
    jne     .share_listed
    movzx   eax, word [rbx + httpasm_tls13_connection.group]
    jmp     .share_group
.share_listed:
    mov     rcx, [rsp + CH_INDEX]
    movzx   eax, word [r12 + httpasm_tls13_client_config.groups + rcx * 2]
.share_group:
    mov     edi, eax
    xchg    al, ah
    mov     [r13], ax                       ; KeyShareEntry.group
    mov     [rsp + CH_GROUP], edi
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    add     rsi, [rsp + CH_PRIVATE]         ; its private parts
    lea     rdx, [r13 + 4]                  ; its key_exchange
    xor     ecx, ecx
    cmp     r14d, CH_AGAIN
    je      .share_make                     ; rebuilt from the private parts kept
    mov     ecx, 1                          ; drawn
.share_make:
    call    ha_tls_kex_client_share
    test    rax, rax
    js      .done                           ; (the random source failed)
    xchg    al, ah
    mov     [r13 + 2], ax                   ; its length
    xchg    al, ah
    lea     r13, [r13 + rax + 4]
    mov     edi, [rsp + CH_GROUP]
    call    ha_tls_kex_client_length        ; -> edx = its private parts' octets
    add     [rsp + CH_PRIVATE], rdx
    cmp     r14d, CH_RETRY
    je      .shares_made                    ; one share
    inc     qword [rsp + CH_INDEX]
    mov     eax, [r12 + httpasm_tls13_client_config.share_count]
    cmp     [rsp + CH_INDEX], rax
    jb      .share
.shares_made:
    mov     rdi, [rsp + CH_SHARES]
    mov     rax, r13
    sub     rax, rdi
    sub     eax, 6                          ; client_shares' octets
    lea     ecx, [rax + 2]                  ; the extension's data
    xchg    al, ah
    mov     [rdi + 4], ax
    xchg    cl, ch
    mov     [rdi + 2], cx
    mov     rdi, r13
    ; signature_algorithms: the 11 schemes the engine verifies, as our CertificateRequest lists
    ; them (ha_tls_request: ha_tls_verify checks a server's scheme against the same octets) -
    ; (M3 step 9) with TLS 1.2 offered, rsa_pkcs1_sha256/384/512 after them (TLS 1.2's own
    ; codes, which RFC 9846 4.2.3 lets a TLS 1.3 hello carry for older servers; a TLS 1.3
    ; server's CertificateVerify is still held to the 11)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jnz     .schemes12
    mov     dword [rdi], 0x18000D00         ; 00 0d 00 18
    mov     word [rdi + 4], 0x1600          ; 00 16: 11 schemes
    jmp     .schemes_head
.schemes12:
    mov     dword [rdi], 0x1E000D00         ; 00 0d 00 1e
    mov     word [rdi + 4], 0x1C00          ; 00 1c: 14 schemes
.schemes_head:
    add     rdi, 6
    lea     rsi, [rel ha_tls_request + TE_REQUEST_LENGTH - 22]
    mov     ecx, 22
    rep     movsb
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .schemes_done
    mov     dword [rdi], 0x01050104         ; 04 01 05 01
    mov     word [rdi + 4], 0x0106          ; 06 01
    add     rdi, 6
.schemes_done:
    ; application_layer_protocol_negotiation (RFC 7301 3.1; 4f): the configuration's list, our
    ; order of preference (the server chooses by its own)
    mov     rsi, [r12 + httpasm_tls13_client_config.alpn]
    test    rsi, rsi
    jz      .limit
    mov     ecx, [r12 + httpasm_tls13_client_config.alpn_length]
    mov     word [rdi], 0x1000              ; 00 10
    lea     eax, [rcx + 2]
    xchg    al, ah
    mov     [rdi + 2], ax                   ; extension_data's octets
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 4], ax                   ; ProtocolNameList's
    add     rdi, 6
    rep     movsb
.limit:
    ; record_size_limit (RFC 8449 4; 4f): 2^14 + 1, the most TLS 1.3 allows - we take whole
    ; records, and advertising it lets a server state its own limit (4's SHOULD; a TLS 1.2 server
    ; reads more than its 2^14 as 2^14: 4-p6#2, it MUST NOT enforce the bound). (M4 step 3) A QUIC
    ; hello carries no limit - QUIC has no records - but our transport parameters in their place
    ; (RFC 9001 8.2: "Endpoints MUST send the quic_transport_parameters extension")
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jnz     .transport_parameters
    mov     dword [rdi], 0x02001C00         ; 00 1c 00 02
    mov     word [rdi + 4], 0x0140          ; 40 01
    add     rdi, 6
    jmp     .limit_done
.transport_parameters:
    call    ha_tls_quic_params_put          ; rdi = past it (rax = the span; a leaf)
.limit_done:
    ; (M3 step 9) TLS 1.2's own, offered beside 1.3: ec_point_formats - uncompressed alone (RFC
    ; 8422 5.1.2) -, extended_master_secret (RFC 7627 5.2: every hello of ours), renegotiation_info
    ; empty (RFC 5746 3.4: an initial handshake's), session_ticket - empty to ask for a ticket (RFC
    ; 5077 3.2), or a TLS 1.2 session's ticket to resume it (3.4)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .tls12_offered
    mov     dword [rdi], 0x02000B00         ; 00 0b 00 02
    mov     word [rdi + 4], 0x0001          ; 01 00
    mov     dword [rdi + 6], 0x00001700     ; 00 17 00 00
    mov     dword [rdi + 10], 0x010001FF    ; ff 01 00 01
    mov     byte [rdi + 14], 0              ; 00
    mov     word [rdi + 15], 0x2300         ; 00 23
    add     rdi, 17
    xor     ecx, ecx
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_SESSION
    jz      .ticket_length
    mov     rsi, [rbx + httpasm_tls13_connection.session]
    movzx   ecx, word [rsi + CS_TICKET_LENGTH]
    add     rsi, CS_TICKET
.ticket_length:
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    rep     movsb                           ; (no ticket: nothing)
.tls12_offered:
    ; compress_certificate (RFC 8879 3; 4g) when the configuration takes compressed certificates:
    ; its algorithms, our order (tls/compression.asm)
    mov     esi, [r12 + httpasm_tls13_client_config.compression]
    test    esi, esi
    jz      .compress_offered
    call    ha_tls_compress_offer           ; -> rax = past it (a leaf: rax, rcx)
    mov     rdi, rax
.compress_offered:
    ; delegated_credential (RFC 9345 4.1.1-1; 4f3) when we take a server's credential: the
    ; schemes we take one's CertificateVerify under (ha_tls_dc_offer)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_DC_ASKED
    jz      .status_offer
    lea     rsi, [rel ha_tls_dc_offer]
    mov     ecx, TE_DC_OFFER_LENGTH
    rep     movsb
.status_offer:
    ; status_request (RFC 6066 8; 7c) when we judge a server's staples: a CertificateStatusRequest
    ; naming ocsp, with no responder named (the server's own, by prior arrangement: RFC 6066 8's
    ; zero-length list) and no request_extensions (no nonce: a stapled response is fetched before
    ; our hello, so it could carry none of ours - RFC 9919 5's client ignores one it did not ask for)
    test    byte [rbx + httpasm_tls13_connection.staple], TS_ASKED
    jz      .sct_offer
    mov     dword [rdi], 0x05000500         ; 00 05 00 05: status_request, 5 octets of data
    mov     dword [rdi + 4], 0x00000001     ; 01 00 00 00: ocsp, responder_id_list<0>, request_
    mov     byte [rdi + 8], 0               ; 00             extensions<0>
    add     rdi, TE_STATUS_OFFER_LENGTH
.sct_offer:
    ; signed_certificate_timestamp (RFC 6962 3.3.1; 8b) when we judge the server's SCTs: the
    ; extension's type with empty data - its 3.3.1 "SHOULD send a ClientHello extension with the
    ; appropriate type and empty extension_data" (a second hello after a retry repeats it, as
    ; every hello of ours: a resumption's too, 3.3.1's SHOULD)
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_ASKED
    jz      .post_auth
    mov     dword [rdi], 0x00001200         ; 00 12 00 00
    add     rdi, TE_SCT_OFFER_LENGTH
.post_auth:
    ; post_handshake_auth (4.3.6), empty, when we answer post-handshake requests
    test    dword [rbx + httpasm_tls13_connection.flags], TF_POST_AUTH
    jz      .cookie
    mov     dword [rdi], 0x00003100         ; 00 31 00 00
    add     rdi, 4
.cookie:
    ; the retry's cookie, echoed (4.3.2-4#2)
    mov     rcx, [rsp + CH_COOKIE_LENGTH]
    test    rcx, rcx
    jz      .modes
    mov     word [rdi], 0x2C00              ; 00 2c
    lea     eax, [rcx + 2]
    xchg    al, ah
    mov     [rdi + 2], ax
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 4], ax
    add     rdi, 6
    mov     rsi, [rsp + CH_COOKIE]
    rep     movsb
.modes:
    ; psk_key_exchange_modes (4.3.9; 4e), always: a server sends tickets only to a client that
    ; offered a mode; psk_dhe_ke alone, the one we resume in (a key exchange beside every PSK)
    mov     dword [rdi], 0x02002D00         ; 00 2d 00 02
    mov     word [rdi + 4], 0x0101          ; ke_modes: 1 octet, psk_dhe_ke (1)
    add     rdi, 6
    ; ticket_request (RFC 9149 3) when configured, the same values in a second hello (3: MUST)
    test    dword [r12 + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_TICKET_REQUEST
    jz      .no_request
    mov     dword [rdi], 0x02003A00         ; 00 3a 00 02
    movzx   eax, word [r12 + httpasm_tls13_client_config.tickets_new]   ; new, then resumed
    mov     [rdi + 4], ax
    add     rdi, 4 + 2
.no_request:
    ; early_data (4.3.10), empty, in the first hello alone (a second MUST NOT carry it)
    cmp     r14d, CH_FIRST
    jne     .no_early
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_OFFERED
    jz      .no_early
    mov     dword [rdi], 0x00002A00         ; 00 2a 00 00
    add     rdi, 4
.no_early:
    ; (4f5) GREASE's encrypted_client_hello (RFC 9849 6.2.1), before pre_shared_key (last)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_GREASE
    jz      .psk
    xor     esi, esi
    cmp     r14d, CH_FIRST
    setne   sil                             ; a second hello repeats the first's
    mov     rdx, [rsp + CH_GREASE]
    call    ha_tls_ech_grease               ; -> rax = past it, or minus an alert
    test    rax, rax
    js      .done
    mov     rdi, rax
.psk:
    ; pre_shared_key, last (4.3.11): our one identity - the session's ticket, our age of it
    ; obfuscated (4.3.11.1) - then its binder's room (filled once the message is whole)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OFFER_PSK
    jz      .extensions_done
    mov     [rsp + CH_CURSOR], rdi
    call    ha_tls_now                      ; (the session's check saw a clock that reads)
    mov     rdi, [rsp + CH_CURSOR]
    mov     rsi, [rbx + httpasm_tls13_connection.session]
    ; Our age is D - 1 on a floored clock, D on an exact one: a real clock's readings are its
    ; milliseconds floored (httpasm_tls_time's), so their difference D can run over the true age
    ; by up to 1 ms (received at x.9 ms, now at y.1), while a server's view is a precise span
    ; truncated - and GnuTLS refuses the early data of a client whose age exceeds its own
    ; (anti_replay.c: "the server's view of ticket age" never smaller), which made 0-RTT against
    ; gnutls-serv fail at random. D - 1 is under the true age, so under every server's view; a
    ; millisecond short is nothing to a freshness window (8.3: seconds). A configuration whose
    ; clock reads exact milliseconds (HTTPASM_TLS_CLIENT_EXACT_CLOCK: a simulated clock, as
    ; BoGo's shim keeps one and checks the age to the millisecond) gets D itself. A clock gone
    ; back, or D 0, gives 0.
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    xor     r8d, r8d
    test    dword [rcx + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_EXACT_CLOCK
    setz    r8b                             ; 1 to take off: the clock is floored
    xor     ecx, ecx
    sub     rax, [rsi + CS_RECEIVED]
    cmovb   rax, rcx                        ; received "later" than now: the clock went back
    sub     rax, r8
    cmovb   rax, rcx                        ; D was 0 (floored): no age yet
    add     eax, [rsi + CS_AGE_ADD]         ; obfuscated_ticket_age: + ticket_age_add, mod 2^32
    mov     r8d, eax
    movzx   ecx, word [rsi + CS_TICKET_LENGTH]
    movzx   edx, byte [rsi + CS_PSK_LENGTH]
    mov     word [rdi], 0x2900              ; 00 29
    lea     eax, [rcx + rdx + 2 + 2 + 4 + 2 + 1]
    xchg    al, ah
    mov     [rdi + 2], ax                   ; extension_data's octets
    lea     eax, [rcx + 2 + 4]
    xchg    al, ah
    mov     [rdi + 4], ax                   ; identities<7..2^16-1>
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 6], ax                   ; identity<1..2^16-1>
    add     rdi, 8
    lea     rsi, [rsi + CS_TICKET]
    rep     movsb                           ; (rcx: the ticket's octets)
    bswap   r8d
    mov     [rdi], r8d
    add     rdi, 4
    mov     [rsp + CH_TRUNCATE], rdi        ; Truncate(ClientHello) ends here
    lea     eax, [rdx + 1]
    xchg    al, ah
    mov     [rdi], ax                       ; binders<33..2^16-1>
    mov     [rdi + 2], dl                   ; PskBinderEntry<32..255>
    add     rdi, 3
    mov     [rsp + CH_BINDER_AT], rdi
    add     rdi, rdx
.extensions_done:
    mov     rax, rdi
    sub     rax, r15
    sub     eax, 2                          ; the extensions' octets
    xchg    al, ah
    mov     [r15], ax
    ; ---- the binder (4.3.11.2, 4e), over the message whole but its binders: a first hello's
    ; cut alone under the PSK's hash; a second's after message_hash and the retry (.transcript,
    ; under the retry's suite's hash, which is the PSK's: a retry of another kept no PSK)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OFFER_PSK
    jz      .bound
    mov     rdx, [rsp + CH_TRUNCATE]
    sub     rdx, rbp                        ; the cut's octets
    mov     rax, [rbx + httpasm_tls13_connection.session]
    cmp     r14d, CH_FIRST
    jne     .binder_second
    mov     rdi, rbp
    mov     rsi, rdx
    lea     rdx, [rsp + CH_HASH]
    cmp     byte [rax + CS_PSK_LENGTH], 48
    je      .binder_384
    call    httpasm_sha256
    jmp     .binder_hashed
.binder_384:
    call    httpasm_sha384
    jmp     .binder_hashed
.binder_second:
    lea     rdi, [rsp + CH_COPY]
    lea     rsi, [rbx + httpasm_tls13_connection.transcript]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    lea     rdi, [rsp + CH_COPY]
    mov     rsi, rbp
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .binder_second_384
    call    httpasm_sha256_update
    lea     rdi, [rsp + CH_COPY]
    lea     rsi, [rsp + CH_HASH]
    call    httpasm_sha256_final
    jmp     .binder_hashed
.binder_second_384:
    call    httpasm_sha512_update
    lea     rdi, [rsp + CH_COPY]
    lea     rsi, [rsp + CH_HASH]
    call    httpasm_sha384_final
.binder_hashed:
    mov     rax, [rbx + httpasm_tls13_connection.session]
    mov     edi, HTTPASM_HASH_SHA256        ; binder(hash, psk, length, resumption, hash, out)
    movzx   edx, byte [rax + CS_PSK_LENGTH]
    cmp     edx, 48
    jne     .binder_hash
    mov     edi, HTTPASM_HASH_SHA384
.binder_hash:
    lea     rsi, [rbx + httpasm_tls13_connection.psk]
    xor     ecx, ecx
    lea     r8, [rsp + CH_HASH]
    mov     r9, [rsp + CH_BINDER_AT]
    call    httpasm_tls13_binder
.bound:
    ; ---- published, into the transcript, queued
    mov     r13, [rsp + CH_SIZE]
    HA_DECLASSIFY_MEM rbp, r13              ; (public by design: a message we send - its binder,
                                            ; computed from the PSK, too)
    ; (4f5) ClientHelloInner is the transcript's unless a retry rejected ECH (the outer hello then
    ; is the handshake's: ha_tls_ech_outer adds it); ha_tls_ech_outer sends the outer hello
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jz      .transcript
    mov     rax, [rbx + httpasm_tls13_connection.ech]
    mov     [rax + ES_INNER], r13
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jnz     .outer
.transcript:
    cmp     r14d, CH_FIRST
    jne     .second
    ; the first hello: both TLS 1.3 hashes, until the ServerHello names the suite
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    call    httpasm_sha256_init
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    call    httpasm_sha384_init
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    mov     rsi, rbp
    mov     rdx, r13
    call    httpasm_sha256_update
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    mov     rsi, rbp
    mov     rdx, r13
    call    httpasm_sha512_update           ; (SHA-384's update is SHA-512's)
    jmp     .queue
.second:
    mov     rsi, rbp
    mov     rdx, r13
    call    ha_tls_transcript_add
.queue:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jnz     .outer
    mov     rdx, rbp
    mov     rcx, r13
    call    ha_tls_out_split                ; (in place: its records' headers written, queued)
    jmp     .done
.outer:
    mov     esi, r14d                       ; (CH_FIRST, 0: the first hello)
    call    ha_tls_ech_outer
    jmp     .done
.no_room:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.done:
    add     rsp, CH_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_client_message: rbx = the connection (a client's, in any state but FAILED), rsi = a
;   whole handshake message (header and body), rdx = its octets -> eax = TM_* flags, or minus an
;   alert (the connection is failed by the caller). WAIT_SH takes a ServerHello or a
;   HelloRetryRequest, WAIT_EE EncryptedExtensions, WAIT_CERT_CR a CertificateRequest or the
;   Certificate, WAIT_CERT the Certificate, WAIT_CV its CertificateVerify, WAIT_FINISHED its
;   Finished; CONNECTED a NewSessionTicket or a post-handshake CertificateRequest (KeyUpdate is
;   tls/engine.asm's); anything else is unexpected_message (the file's header has every rule).
;   Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_client_message:function hidden (ha_tls_client_message.end - ha_tls_client_message)
align 16
ha_tls_client_message:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CL_FRAME
    mov     rbp, rsp                        ; the frame's base
    mov     r12, rsi                        ; the message
    mov     r13, rdx
    movzx   eax, byte [r12]
    mov     ecx, [rbx + httpasm_tls13_connection.state]
    cmp     ecx, TS_CONNECTED
    je      .post
    cmp     ecx, TC_WAIT_EE
    je      .wait_ee
    cmp     ecx, TC_WAIT_CERT_CR
    je      .wait_cert_cr
    cmp     ecx, TC_WAIT_CERT
    je      .wait_cert
    cmp     ecx, TC_WAIT_CV
    je      .wait_cv
    cmp     ecx, TC_WAIT_FINISHED
    je      .wait_finished
    cmp     ecx, TC_WAIT_SH
    jne     .unexpected                     ; (never: a client is in one of these, FAILED
                                            ; does not call in)
    test    eax, eax
    jz      .hello_request                  ; (M3 step 9: HelloRequest, 0 - TLS 1.2's)
    cmp     eax, HTTPASM_TLS_SERVER_HELLO
    jne     .unexpected

    ; ---- the version the server chose, before the hello's TLS 1.3 rules (M2 step 6c): Appendix
    ; E.1, "If the version chosen by the server is not supported by the client ... the client
    ; MUST abort the handshake with a "protocol_version" alert" - and a TLS 1.2 or older
    ; ServerHello carries what those rules refuse with other alerts first (no extensions block,
    ; renegotiation_info, ec_point_formats: BoGo's MinimumVersion-Client tests met decode_error).
    ; Its extensions walked loosely: none, or no supported_versions among them, is an older
    ; version's hello; a body that does not walk is left to the rules (their decode_error)
    lea     rsi, [r12 + 4]                  ; the body
    lea     rcx, [r13 - 4]                  ; its octets
    cmp     rcx, 35                         ; legacy_version, random, the session id's length
    jb      .sh_rules
    movzx   edx, byte [rsi + 34]
    add     edx, 35 + 3                     ; past the session id, the suite, the compression
    cmp     rdx, rcx
    ja      .sh_rules                       ; cut short
    je      .older                          ; no extensions at all: TLS 1.2 or older chose
    lea     rax, [rdx + 2]
    cmp     rax, rcx
    ja      .sh_rules
    movzx   eax, word [rsi + rdx]
    rol     ax, 8                           ; the extensions' octets
    add     rdx, 2
    lea     rdi, [rdx + rax]
    cmp     rdi, rcx
    jne     .sh_rules                       ; not the rest of the body
.sh_walk:
    cmp     rdx, rcx
    je      .older                          ; walked them all: no supported_versions
    lea     rax, [rdx + 4]
    cmp     rax, rcx
    ja      .sh_rules
    cmp     word [rsi + rdx], 0x2B00        ; supported_versions (00 2b): the rules judge it
    je      .sh_rules
    movzx   eax, word [rsi + rdx + 2]
    rol     ax, 8                           ; this extension's octets
    lea     rdx, [rdx + rax + 4]
    cmp     rdx, rcx
    jbe     .sh_walk                        ; (past the end: the rules' decode_error)
.sh_rules:
    ; ---- the ServerHello or the HelloRetryRequest: its own rules (tls/messages.asm), then
    ; supported_versions first (4.3.1-6#1)
    lea     rdi, [rbp + CL_HELLO]
    mov     esi, HTTPASM_TLS_SERVER_HELLO
    lea     rdx, [r12 + 4]
    lea     rcx, [r13 - 4]
    call    httpasm_tls13_hello_read
    test    eax, eax
    jnz     .answer
    bt      qword [rbp + CL_PRESENT], HTTPASM_TLS_EXT_SUPPORTED_VERSIONS
    jnc     .protocol_version               ; TLS 1.2 or older: M3's (we offered 1.3 alone)
    mov     rsi, [rbp + CL_DATA + HTTPASM_TLS_EXT_SUPPORTED_VERSIONS * 8]
    movzx   eax, word [rsi]                 ; (checked: two octets)
    xchg    al, ah
    cmp     eax, 0x0304
    jne     .illegal                        ; a version we did not offer (4.3.1-6#4)
    cmp     word [rbp + CL_HELLO + httpasm_tls13_hello.legacy_version], 0x0303
    jne     .protocol_version               ; (4.2.3-4.2.1#2)
    ; our legacy_session_id echoed (4.2.3-4.6.1): its 32 octets, or (M4 step 3) QUIC's empty one
    ; - a QUIC server echoing anything else is illegal_parameter as any wrong echo
    movzx   ecx, byte [rbx + httpasm_tls13_connection.session_id_length]
    cmp     [rbp + CL_HELLO + httpasm_tls13_hello.session_id_length], cl
    jne     .illegal
    mov     rsi, [rbp + CL_HELLO + httpasm_tls13_hello.session_id]
    lea     rdi, [rbx + httpasm_tls13_connection.session_id]
    repe    cmpsb                           ; (no octets: ZF still the length compare's)
    jne     .illegal
    ; a suite we offered (4.2.3-4.8.1, 4.2.4-6#1); after a retry, the retry's (4.2.4-6#3)
    movzx   edx, word [rbp + CL_HELLO + httpasm_tls13_hello.cipher_suite]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jz      .suite_offered
    cmp     dx, [rbx + httpasm_tls13_connection.suite]
    jne     .illegal
    jmp     .suite_known
.suite_offered:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    xor     ecx, ecx
.suite_next:
    cmp     ecx, [rax + httpasm_tls13_client_config.suite_count]
    jae     .illegal
    cmp     dx, [rax + httpasm_tls13_client_config.suites + rcx * 2]
    je      .suite_found
    inc     ecx
    jmp     .suite_next
.suite_found:
    call    .suite_hash                     ; the suite, its hash, the transcript's context
.suite_known:
    ; (4f5) ECH: the server's first answer settles it (RFC 9849 6.1.4), and the state
    ; httpasm_tls13_ech reports
    call    .ech_settle
    test    eax, eax
    jnz     .answer
    cmp     byte [rbp + CL_HELLO + httpasm_tls13_hello.retry], 0
    jne     .retry

    ; ---- the ServerHello's extensions: supported_versions and key_share, and pre_shared_key when
    ; our hello offered one (4e), nothing else
    mov     rax, [rbp + CL_PRESENT]
    mov     rcx, rax
    and     rcx, ~((1 << HTTPASM_TLS_EXT_SUPPORTED_VERSIONS) | (1 << HTTPASM_TLS_EXT_KEY_SHARE) | (1 << HTTPASM_TLS_EXT_PRE_SHARED_KEY))
    jnz     .unsupported_extension          ; one we did not offer
    mov     ecx, 2                          ; supported_versions and key_share
    bt      rax, HTTPASM_TLS_EXT_PRE_SHARED_KEY
    jnc     .psk_counted
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OFFER_PSK
    jz      .unsupported_extension          ; a PSK we did not offer
    ; the PSK taken (4.3.11): our one identity (selected_identity 0), a suite of its hash, a
    ; key_share beside it (we offered psk_dhe_ke alone): illegal_parameter for each
    mov     rsi, [rbp + CL_DATA + HTTPASM_TLS_EXT_PRE_SHARED_KEY * 8]
    cmp     word [rsi], 0                   ; (the reader's check: two octets)
    jne     .illegal
    mov     rsi, [rbx + httpasm_tls13_connection.session]
    movzx   edx, byte [rsi + CS_PSK_LENGTH]
    cmp     dl, [rbx + httpasm_tls13_connection.hash_length]
    jne     .illegal
    bt      rax, HTTPASM_TLS_EXT_KEY_SHARE
    jnc     .illegal
    or      dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    ; (6f) the session's validation carried over (a validating connection offered only one the
    ; engine validated, for this reference identity: client_init's check)
    test    byte [rbx + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_VERIFIED
    jz      .psk_verified
    mov     byte [rbx + httpasm_tls13_connection.verified], 2
.psk_verified:
    mov     ecx, 3
.psk_counted:
    bt      rax, HTTPASM_TLS_EXT_KEY_SHARE
    jnc     .missing                        ; no (EC)DHE without a PSK (9.2)
    cmp     [rbp + CL_COUNT], ecx
    jne     .unsupported_extension          ; an unknown type besides them
    ; the server's share: a group we sent a share for, or the one a retry named
    mov     rsi, [rbp + CL_DATA + HTTPASM_TLS_EXT_KEY_SHARE * 8]
    movzx   edx, word [rsi]
    xchg    dl, dh                          ; its group
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jz      .first_shares
    cmp     word [rbx + httpasm_tls13_connection.group], 0
    je      .first_shares                   ; a retry that named no group: our first shares stand
    cmp     dx, [rbx + httpasm_tls13_connection.group]
    jne     .illegal                        ; (4.3.8-19#4)
    xor     r14d, r14d                      ; its private parts at the span's start
    jmp     .share_found
.first_shares:
    ; among the first hello's shares (the list's first share_count groups), its private parts'
    ; offset summed on the way
    mov     r15, [rbx + httpasm_tls13_connection.config]
    xor     r14d, r14d                      ; the offset
    xor     ecx, ecx                        ; the place
.share_next:
    cmp     ecx, [r15 + httpasm_tls13_client_config.share_count]
    jae     .illegal                        ; no share of ours in it (4.3.8-19#1)
    cmp     dx, [r15 + httpasm_tls13_client_config.groups + rcx * 2]
    je      .share_found
    push    rcx
    push    rdx
    movzx   edi, word [r15 + httpasm_tls13_client_config.groups + rcx * 2]
    call    ha_tls_kex_client_length
    add     r14, rdx
    pop     rdx
    pop     rcx
    inc     ecx
    jmp     .share_next
.share_found:
    mov     [rbx + httpasm_tls13_connection.group], dx
    call    .add                            ; ClientHello (or message_hash .. the second) .. this
    ; the shared secret, then our private parts wiped, whatever its outcome (a failure ends the
    ; handshake, a success leaves them done with)
    movzx   edi, word [rbx + httpasm_tls13_connection.group]
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    add     rsi, r14
    mov     rdx, [rbp + CL_DATA + HTTPASM_TLS_EXT_KEY_SHARE * 8]
    movzx   ecx, word [rdx + 2]
    xchg    cl, ch                          ; key_exchange's octets (checked: the rest)
    add     rdx, 4
    lea     r8, [rbp + CL_SECRET]
    call    ha_tls_kex_client_secret
    mov     r15, rax
    call    .wipe_private
    mov     rax, r15
    test    rax, rax
    js      .answer
    ; ---- the handshake secret: Extract(Derive-Secret(early, "derived", ""), (EC)DHE), the early
    ; secret Extract(0, PSK) when the server took our PSK (4e), else Extract(0, 0)
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    xor     esi, esi                        ; no salt (HKDF's zeros)
    xor     edx, edx
    xor     ecx, ecx                        ; no IKM: TLS's "0" (no PSK)
    xor     r8d, r8d
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .early_ikm
    lea     rcx, [rbx + httpasm_tls13_connection.psk]
    movzx   r8d, byte [rbx + httpasm_tls13_connection.hash_length]
.early_ikm:
    lea     r9, [rbp + CL_EARLY]
    call    httpasm_tls13_extract
    lea     rdi, [rbx + httpasm_tls13_connection.psk]   ; the PSK done with: wiped
    xor     eax, eax
    mov     ecx, 48
    rep     stosb
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + CL_EARLY]
    lea     rdx, [rel cl_derived]
    mov     ecx, 7
    xor     r8d, r8d                        ; Hash("")
    lea     r9, [rbp + CL_DERIVED]
    call    httpasm_tls13_derive_secret
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + CL_DERIVED]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    lea     rcx, [rbp + CL_SECRET]
    mov     r8d, r15d                       ; the secret's octets
    lea     r9, [rbx + httpasm_tls13_connection.secret]
    call    httpasm_tls13_extract
    ; the handshake traffic secrets over ClientHello .. ServerHello: the server's kept (its
    ; Finished's key, until it is verified), ours for our Finished
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    lea     rdx, [rel cl_c_hs]
    lea     r9, [rbx + httpasm_tls13_connection.client_handshake]
    call    .derive
    lea     rdx, [rel cl_s_hs]
    lea     r9, [rbx + httpasm_tls13_connection.server_secret]
    call    .derive
    mov     esi, KL_CLIENT_HS               ; (4f: the key log)
    lea     rdx, [rbx + httpasm_tls13_connection.client_handshake]
    call    ha_tls_keylog
    mov     esi, KL_SERVER_HS
    lea     rdx, [rbx + httpasm_tls13_connection.server_secret]
    call    ha_tls_keylog
    lea     rsi, [rbx + httpasm_tls13_connection.server_secret]
    mov     edx, HTTPASM_QUIC_HANDSHAKE
    call    ha_tls_set_read
    ; our handshake key writes from here (an alert goes protected, 6.2) - unless our early data
    ; still flows (4e): its key stays until EncryptedExtensions says whether the server takes it.
    ; (M4 step 3) A QUIC client's handshake secret is handed over at once, 0-RTT or not: QUIC
    ; acknowledges the server's Handshake packets before our Finished goes (RFC 9001 4.1.4: "a
    ; client might need to acknowledge Handshake packets before it is ready to send CRYPTO frames
    ; at that encryption level"), and its 0-RTT packets keep their own key meanwhile
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .write_handshake
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    jnz     .write_kept
.write_handshake:
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    mov     edx, HTTPASM_QUIC_HANDSHAKE
    call    ha_tls_set_write
.write_kept:
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_EE
    mov     eax, TM_BOUNDARY                ; the read key changed: the ServerHello ends its record
    jmp     .answer

.retry:
    ; ---- a HelloRetryRequest (4.2.4): one only, its extensions what it may answer with
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .unexpected                     ; (4.2.4-3#3)
    mov     rax, [rbp + CL_PRESENT]
    mov     rcx, rax
    ; (4f5) encrypted_client_hello when ours went (real: .ech_settle read it; GREASE: the reader's
    ; syntax alone, 6.2.1)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED | TF_ECH_GREASE
    jz      .retry_mask
    btr     rcx, HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
.retry_mask:
    and     rcx, ~((1 << HTTPASM_TLS_EXT_SUPPORTED_VERSIONS) | (1 << HTTPASM_TLS_EXT_KEY_SHARE) | (1 << HTTPASM_TLS_EXT_COOKIE))
    jnz     .unsupported_extension          ; (4.2.4-2#3: only what we offered, and the cookie)
    mov     ecx, 1                          ; supported_versions
    bt      rax, HTTPASM_TLS_EXT_KEY_SHARE
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_COOKIE
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
    adc     ecx, 0
    cmp     [rbp + CL_COUNT], ecx
    jne     .unsupported_extension          ; an unknown type besides them
    test    rax, (1 << HTTPASM_TLS_EXT_KEY_SHARE) | (1 << HTTPASM_TLS_EXT_COOKIE)
    jz      .illegal                        ; no change asked for (4.2.4-3#2)
    xor     edx, edx                        ; the group: none named
    bt      rax, HTTPASM_TLS_EXT_KEY_SHARE
    jnc     .retry_group
    ; its group: one of our supported_groups (4.3.8-15#1) with no share in our first hello
    mov     rsi, [rbp + CL_DATA + HTTPASM_TLS_EXT_KEY_SHARE * 8]
    movzx   edx, word [rsi]
    xchg    dl, dh
    mov     r15, [rbx + httpasm_tls13_connection.config]
    xor     ecx, ecx
.retry_supported:
    cmp     ecx, [r15 + httpasm_tls13_client_config.group_count]
    jae     .illegal                        ; not one we support
    cmp     dx, [r15 + httpasm_tls13_client_config.groups + rcx * 2]
    je      .retry_listed
    inc     ecx
    jmp     .retry_supported
.retry_listed:
    cmp     ecx, [r15 + httpasm_tls13_client_config.share_count]
    jb      .illegal                        ; we sent its share (4.3.8-15#2)
.retry_group:
    mov     [rbx + httpasm_tls13_connection.group], dx
    or      dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    ; 4e: a retry ends 0-RTT (4.3.10: a second hello carries no early_data) - our early data is
    ; lost (CONNECTED will say EARLY_REJECTED), the early key dropped (the second hello and any
    ; alert go in the clear until the ServerHello's keys); and our PSK stays offered only under a
    ; suite of its hash (4.1.2: removed, since its binder could not cover the retry's transcript)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    jz      .retry_psk
    and     dword [rbx + httpasm_tls13_connection.flags], ~(TF_EARLY_WRITE | TF_WRITE_KEY)
    lea     rdi, [rbx + httpasm_tls13_connection.write]
    xor     eax, eax
    mov     ecx, httpasm_tls13_record_key_size
    rep     stosb
.retry_psk:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OFFER_PSK
    jz      .retry_kept
    mov     rax, [rbx + httpasm_tls13_connection.session]
    movzx   ecx, byte [rax + CS_PSK_LENGTH]
    cmp     cl, [rbx + httpasm_tls13_connection.hash_length]
    je      .retry_kept
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_OFFER_PSK
.retry_kept:
    ; the transcript turns into message_hash: Hash(ClientHello1) in a message of its own (4.4.1),
    ; then this retry
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    call    ha_tls_transcript_init
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    shl     eax, 24
    or      eax, HTTPASM_TLS_MESSAGE_HASH   ; FE 00 00 Hash.length
    mov     [rbp + CL_MESSAGE], eax
    lea     rsi, [rbp + CL_MESSAGE]
    mov     edx, 4
    call    ha_tls_transcript_add
    lea     rsi, [rbp + CL_HASH]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    call    ha_tls_transcript_add
    call    .add
    ; change_cipher_spec before our second flight (E.4), once
    call    .ccs
    test    eax, eax
    jnz     .answer
    ; the second hello: a new share for the group named (the first ones' private parts wiped),
    ; or the first shares again; the cookie echoed, within our bound
    mov     r14d, CH_AGAIN
    cmp     word [rbx + httpasm_tls13_connection.group], 0
    je      .retry_cookie
    call    .wipe_private
    mov     r14d, CH_RETRY
.retry_cookie:
    xor     esi, esi
    xor     edx, edx
    bt      qword [rbp + CL_PRESENT], HTTPASM_TLS_EXT_COOKIE
    jnc     .retry_hello
    mov     rsi, [rbp + CL_DATA + HTTPASM_TLS_EXT_COOKIE * 8]
    movzx   edx, word [rsi]
    xchg    dl, dh                          ; its octets (checked: the rest, 1 at least)
    add     rsi, 2
    cmp     edx, TE_COOKIE_MAX
    ja      .internal                       ; past our bound (the output span's room)
.retry_hello:
    mov     ecx, r14d
    call    ha_tls_client_hello
    test    eax, eax
    jnz     .answer
    mov     eax, TM_BOUNDARY                ; nothing may follow a retry in its record: the server
    jmp     .answer                         ; waits for our second hello

.wait_ee:
    ; ---- EncryptedExtensions (4.4.1): nothing we did not offer (4.2: unsupported_extension);
    ; supported_groups is the server's information (4.3.7: taken, not acted on)
    cmp     eax, HTTPASM_TLS_ENCRYPTED_EXTENSIONS
    jne     .unexpected
    lea     rdi, [rbp + CL_BLOCK]
    mov     esi, HTTPASM_TLS_IN_EE
    lea     rdx, [r12 + 4]
    lea     rcx, [r13 - 4]
    call    httpasm_tls13_extensions_message_read
    test    eax, eax
    jnz     .answer
    ; what may come (4e besides supported_groups): early_data when the hello it answers offered
    ; 0-RTT (not after a retry), ticket_request when we sent one (RFC 9149 3: its expected_count,
    ; the server's information); 4f's record_size_limit (we always send ours), server_name (its
    ; empty acknowledgment, the reader's check) when we named the server, and the protocol when
    ; we offered protocols. (M4 step 3) A QUIC hello offers no record_size_limit but our
    ; transport parameters: the server's quic_transport_parameters in its place (RFC 9001 8.2).
    ; The mask is 64 bits wide and every addition below keeps it so (rdx, never edx): a 32-bit
    ; write zero-extends, and so dropped bit 34 (ticket_request) whenever a server name or the
    ; protocols were offered after it - a server's answer to our ticket_request then refused as
    ; unsupported_extension - until M4 step 3's tests found it through bit 33
    mov     rax, [rbp + CL_BLOCK_PRESENT]
    mov     edx, (1 << HTTPASM_TLS_EXT_SUPPORTED_GROUPS) | (1 << HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT)
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    je      .ee_transport_known
    mov     edx, 1 << HTTPASM_TLS_EXT_SUPPORTED_GROUPS
    bts     rdx, HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS  ; (bit 33: past an immediate's reach)
.ee_transport_known:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    jz      .ee_request
    or      rdx, 1 << HTTPASM_TLS_EXT_EARLY_DATA
.ee_request:
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    test    dword [rcx + httpasm_tls13_client_config.flags], HTTPASM_TLS_CLIENT_TICKET_REQUEST
    jz      .ee_named
    bts     rdx, HTTPASM_TLS_EXT_TICKET_REQUEST ; (bit 34: past an immediate's reach)
.ee_named:
    cmp     byte [rbx + httpasm_tls13_connection.server_name], 0
    je      .ee_protocols
    or      rdx, 1 << HTTPASM_TLS_EXT_SERVER_NAME
.ee_protocols:
    cmp     qword [rcx + httpasm_tls13_client_config.alpn], 0
    je      .ee_ech
    or      rdx, 1 << HTTPASM_TLS_EXT_ALPN
.ee_ech:
    ; (4f5) encrypted_client_hello's retry_configs when the outer hello is the handshake's (6.1.6)
    ; or to our GREASE (6.2.1): the reader checked the list's syntax (decode_error); with ECH
    ; accepted none may come (5: unsupported_extension)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED | TF_ECH_GREASE
    jz      .ee_allowed
    bts     rdx, HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
.ee_allowed:
    not     rdx
    test    rax, rdx
    jnz     .unsupported_extension
    xor     ecx, ecx                        ; (counted bit by bit: POPCNT is not x86-64-v1's)
    bt      rax, HTTPASM_TLS_EXT_SUPPORTED_GROUPS
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_EARLY_DATA
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_TICKET_REQUEST
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_SERVER_NAME
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_ALPN
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
    adc     ecx, 0
    bt      rax, HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS
    adc     ecx, 0
    cmp     [rbp + CL_BLOCK_COUNT], ecx
    jne     .unsupported_extension          ; an unknown type: none we offered
    ; (M4 step 3) a QUIC server's transport parameters, required (RFC 9001 8.2-5: "endpoints that
    ; receive ... EncryptedExtensions messages without the quic_transport_parameters extension
    ; MUST close the connection with an error of type 0x016d"), copied for the caller
    ; (httpasm_tls13_quic_params: authenticated once the handshake completes, 4.1.3)
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    je      .ee_transported
    bt      rax, HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS
    jnc     .missing
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS * 8]
    movzx   edx, word [rbp + CL_BLOCK_LENGTHS + HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS * 2]
    call    ha_tls_quic_params_take         ; (a leaf: rax, rcx, rsi, rdi)
    test    eax, eax
    jnz     .answer                         ; past our room: TRANSPORT_PARAMETER_ERROR
    mov     rax, [rbp + CL_BLOCK_PRESENT]
.ee_transported:
    ; (4f5) the retry configs kept in area I (the inner hello there is done with) when our real
    ; ECH was rejected: httpasm_tls13_ech hands them on; GREASE's are read and dropped (6.2.1-4)
    bt      rax, HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
    jnc     .ee_retry_kept
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jz      .ee_retry_kept
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO * 8]
    movzx   ecx, word [rsi]
    xchg    cl, ch
    add     ecx, 2                          ; the list, its length octets too (the data whole)
    mov     rdi, [rbx + httpasm_tls13_connection.ech]
    mov     [rdi + ES_RETRY], rcx           ; (handed on only once the server's Finished verifies:
    add     rdi, ES_AREAS                   ;  6.1.6-1, a failed handshake's are not to be used)
    rep     movsb                           ; (within max_message: the message was)
.ee_retry_kept:
    ; ---- the server's record_size_limit (RFC 8449 4; 4f): over TLS 1.3's 2^14 + 1 is
    ; illegal_parameter (4's MAY: no server may send more; one that does is broken), under 64 the
    ; reader's illegal_parameter; it bounds every record we protect under this handshake's keys
    ; (.peer_limit: ha_tls_set_write gives it to each key set from now; the handshake key, set at
    ; the ServerHello, takes it here). None sent: whole records (0). The early key, the session's
    ; handshake's, keeps the session's limit until EndOfEarlyData
    xor     eax, eax
    bt      qword [rbp + CL_BLOCK_PRESENT], HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT
    jnc     .ee_limited
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT * 8]
    movzx   eax, word [rsi]                 ; (checked: two octets, 64 at least)
    xchg    al, ah
    cmp     eax, HTTPASM_TLS_INNER_MAX
    ja      .illegal
.ee_limited:
    mov     [rbx + httpasm_tls13_connection.peer_limit], ax
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    jnz     .ee_protocol
    test    eax, eax
    jnz     .ee_limit_set
    mov     eax, HTTPASM_TLS_INNER_MAX
.ee_limit_set:
    mov     [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit], eax
.ee_protocol:
    ; ---- the protocol (RFC 7301 3.1; 4f): one name (the reader's check), one we offered
    ; (illegal_parameter: a server may not choose what we did not offer), kept as our list's
    ; entry with its hash
    bt      qword [rbp + CL_BLOCK_PRESENT], HTTPASM_TLS_EXT_ALPN
    jnc     .ee_no_protocol
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_ALPN * 8]
    add     rsi, 2                          ; the one name, its length octet first
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rdi, [rcx + httpasm_tls13_client_config.alpn]
    mov     edx, [rcx + httpasm_tls13_client_config.alpn_length]
    call    ha_tls_alpn_find
    test    rax, rax
    jz      .illegal
    mov     [rbx + httpasm_tls13_connection.alpn], rax
    lea     rdi, [rbx + httpasm_tls13_connection.alpn_hash]
    mov     rsi, rax
    call    ha_tls_alpn_hash
    jmp     .ee_early
.ee_no_protocol:
    ; (M4 step 3) QUIC requires one (RFC 9001 8.1-2: "QUIC clients MUST use error 0x0178 to
    ; terminate a connection when ALPN negotiation fails"): a server that chose none fails it
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .no_protocol
.ee_early:
    mov     rax, [rbp + CL_BLOCK_PRESENT]
    ; 0-RTT's answer (4.3.10): early_data takes our early data - only with our PSK taken under
    ; the session's very suite (4.3.11: the server's selected_identity 0; illegal_parameter
    ; otherwise); without it our early data is rejected, its key stops, ours for the handshake
    ; writes from here
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    jz      .ee_done
    bt      rax, HTTPASM_TLS_EXT_EARLY_DATA
    jnc     .early_rejected
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .illegal
    movzx   ecx, word [rbx + httpasm_tls13_connection.early_suite]
    cmp     cx, [rbx + httpasm_tls13_connection.suite]
    jne     .illegal
    ; (4f) under the session's protocol (4.3.10: the server takes 0-RTT only so; one that takes
    ; it under another would have our early data read as the other protocol: illegal_parameter,
    ; BoringSSL's check)
    mov     rsi, [rbx + httpasm_tls13_connection.session]
    add     rsi, CS_ALPN
    lea     rdi, [rbx + httpasm_tls13_connection.alpn_hash]
    mov     ecx, 32
    repe    cmpsb
    jne     .illegal
    or      dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_ACCEPTED
    jmp     .ee_done
.early_rejected:
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_EARLY_WRITE
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    mov     edx, HTTPASM_QUIC_HANDSHAKE     ; (QUIC: installed at the ServerHello already - the
    call    ha_tls_set_write                ;  same secret again; its 0-RTT packets are QUIC's to stop)
.ee_done:
    call    .add
    ; a resumed handshake has the server's Finished next (4.4: no certificate behind a PSK)
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_CERT_CR
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .ee_state
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_FINISHED
.ee_state:
    xor     eax, eax
    jmp     .answer

.wait_cert_cr:
    ; ---- a CertificateRequest (4.4.2) or the server's Certificate (4g: or its CompressedCertificate)
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    je      .server_certificate
    cmp     eax, HTTPASM_TLS_COMPRESSED_CERTIFICATE
    je      .server_compressed
    cmp     eax, HTTPASM_TLS_CERTIFICATE_REQUEST
    jne     .unexpected
    lea     rdi, [rbp + CL_BLOCK]
    lea     rsi, [rbp + CL_CONTEXT]
    lea     rdx, [rbp + CL_CONTEXT_LENGTH]
    lea     rcx, [r12 + 4]
    lea     r8, [r13 - 4]
    call    httpasm_tls13_certificate_request_read
    test    eax, eax
    jnz     .answer
    cmp     qword [rbp + CL_CONTEXT_LENGTH], 0
    jne     .illegal                        ; the handshake's is empty (4.4.2-4.2.1#2)
    call    .choose_scheme
    call    .choose_credential              ; (4f3)
    call    .choose_staple                  ; (7c)
    call    .compress_peer                  ; (4g)
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    call    .add
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_CERT
    xor     eax, eax
    jmp     .answer

.wait_cert:
    cmp     eax, HTTPASM_TLS_COMPRESSED_CERTIFICATE
    je      .server_compressed
    cmp     eax, HTTPASM_TLS_CERTIFICATE
    jne     .unexpected
.server_certificate:
    ; ---- the server's Certificate (4.5.1): an empty context (4.5.1-6.2.1), one entry at least
    ; (4.5.1.3-2: decode_error), each judged (ha_tls_peer_leaf), the list kept in the peer-chain
    ; span (the message lies in the caller's record or the reassembly span, neither of which
    ; lasts) for the CertificateVerify and the caller; (4g) the message as it came is what the
    ; transcript takes, kept aside since a CompressedCertificate's decoded body is read in its place
    mov     [rbp + CL_ORIGINAL], r12
    mov     [rbp + CL_ORIGINAL_LENGTH], r13
    mov     byte [rbx + httpasm_tls13_connection.compress_received], 0   ; (it came as it is)
.server_parse:
    lea     rdi, [r12 + 4]                  ; read(body, length, &context, &n, &list, &n)
    lea     rsi, [r13 - 4]
    lea     rdx, [rbp + CL_CONTEXT]
    lea     rcx, [rbp + CL_CONTEXT_LENGTH]
    lea     r8, [rbp + CL_LIST]
    lea     r9, [rbp + CL_LIST_LENGTH]
    call    httpasm_tls13_certificate_read
    test    rax, rax
    js      .answer                         ; (eax: minus its alert)
    mov     r14, rax                        ; the entries
    cmp     qword [rbp + CL_CONTEXT_LENGTH], 0
    jne     .illegal
    test    r14, r14
    jz      .decode
    mov     rsi, [rbp + CL_LIST]
    mov     rdx, [rbp + CL_LIST_LENGTH]
    call    ha_tls_peer_leaf
    test    eax, eax
    jnz     .answer
    mov     rcx, [rbp + CL_LIST_LENGTH]
    cmp     rcx, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .internal                       ; (never: the message was within max_message, the
                                            ; span's size, both client_init's)
    mov     [rbx + httpasm_tls13_connection.peer_length], rcx
    mov     [rbx + httpasm_tls13_connection.peer_count], r14d
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    mov     rsi, [rbp + CL_LIST]
    rep     movsb
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    ; (6f) with a trust store the chain is judged here, before its CertificateVerify (as
    ; OpenSSL, BoringSSL and Go judge it): a path to an anchor, its end entity the reference
    ; identity's (tls/verify.asm) - or the reason's alert ends the handshake
    call    ha_tls_peer_validate
    test    eax, eax
    jnz     .answer
    ; the leaf's SHA-256 (4e): the sessions this connection's tickets make name the server by it
    ; (its cert_data: the list's first entry, a uint24 length then the octets, ha_tls_peer_leaf's
    ; check passed)
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    movzx   eax, byte [rsi]
    shl     eax, 16
    movzx   ecx, word [rsi + 1]
    xchg    cl, ch
    or      eax, ecx
    lea     rdi, [rsi + 3]
    mov     esi, eax
    lea     rdx, [rbx + httpasm_tls13_connection.resumed_leaf]
    call    httpasm_sha256
    mov     r12, [rbp + CL_ORIGINAL]        ; (4g) the message as it came, into the transcript
    mov     r13, [rbp + CL_ORIGINAL_LENGTH]
    call    .add
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_CV
    xor     eax, eax
    jmp     .answer

.server_compressed:
    ; ---- (4g, RFC 8879 4) the server's Certificate compressed, where our hello offered
    ; compress_certificate (where it did not, unexpected_message: a message we never said we
    ; take): decoded into the peer-chain span (tls/compression.asm's ha_tls_compress_take: its
    ; rules and alerts), then read as the Certificate it stands for (5-1: "as if it were encoded
    ; without being compressed") from its body there - the list's copy to the span's start moves
    ; it down over itself, a forward copy safe so (the destination below the source); the
    ; transcript takes the message as it came
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     dword [rax + httpasm_tls13_client_config.compression], 0
    je      .unexpected
    mov     [rbp + CL_ORIGINAL], r12
    mov     [rbp + CL_ORIGINAL_LENGTH], r13
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_compress_take            ; -> rax = the body's octets at .peer, or minus an alert
    test    rax, rax
    js      .answer
    mov     r12, [rbx + httpasm_tls13_connection.peer]
    sub     r12, 4                          ; (a message's place: its header never read)
    lea     r13, [rax + 4]
    jmp     .server_parse

.wait_cv:
    ; ---- the server's CertificateVerify (4.5.2): over ClientHello .. Certificate, a scheme we
    ; offered that its leaf's key makes (ha_tls_verify, the server's context string)
    cmp     eax, HTTPASM_TLS_CERTIFICATE_VERIFY
    jne     .unexpected
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_verify
    test    eax, eax
    jnz     .answer
    movzx   eax, word [r12 + 4]             ; the scheme it signed with (httpasm_tls13_negotiated)
    xchg    al, ah
    mov     [rbx + httpasm_tls13_connection.scheme], ax
    call    .add
    mov     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_FINISHED
    xor     eax, eax
    jmp     .answer

.wait_finished:
    ; ---- the server's Finished (4.5.3) over ClientHello .. CertificateVerify, under the
    ; server's handshake traffic secret, compared whole in constant time (only its verdict public)
    cmp     eax, HTTPASM_TLS_FINISHED
    jne     .unexpected
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    lea     rax, [rcx + 4]
    cmp     r13, rax
    jne     .decode                         ; verify_data is Hash.length octets
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.server_secret]
    lea     rdx, [rbp + CL_HASH]
    lea     rcx, [rbp + CL_VERIFY]
    call    httpasm_tls13_finished
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    xor     eax, eax
    xor     edx, edx
.compare:
    movzx   esi, byte [r12 + 4 + rdx]
    xor     sil, [rbp + CL_VERIFY + rdx]
    or      eax, esi
    inc     edx
    cmp     edx, ecx
    jb      .compare
    HA_DECLASSIFY rax
    test    eax, eax
    jnz     .decrypt_error
    ; (4f5, M2 step 6) our ECH rejected: the outer handshake completes as any does - the server
    ; proved its leaf's key - with our flight as RFC 9849 6.1.7 has it: an empty Certificate when
    ; the server asked (no client certificate goes to a server authenticated for the public name
    ; alone; a credential neither), no CertificateVerify, our Finished; then ech_required under
    ; our application key (6.1.6: "when the handshake completes successfully with the public name
    ; authenticated, the client MUST abort the connection with an ech_required alert"). Until M2
    ; step 6 the alert went at once, our flight unsent (BoGo's ECH-Client-Reject-
    ; NoClientCertificate-TLS13 wants the empty Certificate). The caller has the chain to check
    ; for the public_name and the retry configs (httpasm_tls13_ech).
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jz      .ech_settled
    mov     word [rbx + httpasm_tls13_connection.own_scheme], 0  ; .authenticate declines
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_OWN_DC
.ech_settled:
    call    .add
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_FINISHED
    ; ---- the master secret: Extract(Derive-Secret(handshake secret, "derived", ""), 0); the
    ; application traffic and exporter secrets over ClientHello .. server Finished (the server's
    ; replaces its handshake secret in .server_secret: verified, it is done with)
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     rdx, [rel cl_derived]
    mov     ecx, 7
    xor     r8d, r8d
    lea     r9, [rbp + CL_DERIVED]
    call    httpasm_tls13_derive_secret
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbp + CL_DERIVED]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    xor     ecx, ecx                        ; IKM "0"
    xor     r8d, r8d
    lea     r9, [rbx + httpasm_tls13_connection.secret]   ; the master secret, in its place
    call    httpasm_tls13_extract
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    lea     rdx, [rel cl_c_ap]
    lea     r9, [rbx + httpasm_tls13_connection.client_secret]
    call    .derive
    lea     rdx, [rel cl_s_ap]
    lea     r9, [rbx + httpasm_tls13_connection.server_secret]
    call    .derive
    lea     rdx, [rel cl_exp]
    mov     ecx, 10
    lea     r9, [rbx + httpasm_tls13_connection.exporter]
    call    .derive_n
    mov     esi, KL_CLIENT_AP               ; (4f: the key log)
    lea     rdx, [rbx + httpasm_tls13_connection.client_secret]
    call    ha_tls_keylog
    mov     esi, KL_SERVER_AP
    lea     rdx, [rbx + httpasm_tls13_connection.server_secret]
    call    ha_tls_keylog
    mov     esi, KL_EXPORTER
    lea     rdx, [rbx + httpasm_tls13_connection.exporter]
    call    ha_tls_keylog
    lea     rsi, [rbx + httpasm_tls13_connection.server_secret]
    mov     edx, HTTPASM_QUIC_APPLICATION
    call    ha_tls_set_read                 ; the server's records from here: its application key
    ; ---- 0-RTT accepted (4e): EndOfEarlyData (4.6) closes our early data, under the early key,
    ; into the transcript (our Finished covers it); then our handshake key writes. (M4 step 3)
    ; Not on QUIC (RFC 9001 8.3-2#1: "Clients MUST NOT send the EndOfEarlyData message"): no
    ; message, nothing in the transcript - the server's Finished check and ours both run over the
    ; handshake without it - and our handshake secret was handed over at the ServerHello
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_ACCEPTED
    jz      .our_flight
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .early_ended
    mov     dword [rbp + CL_MESSAGE], HTTPASM_TLS_END_OF_EARLY_DATA   ; 05 00 00 00: no body
    lea     rsi, [rbp + CL_MESSAGE]
    mov     edx, 4
    call    ha_tls_transcript_add
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    lea     rdx, [rbp + CL_MESSAGE]
    mov     ecx, 4
    xor     r8d, r8d
    call    ha_tls_out_record
    test    eax, eax
    jnz     .internal                       ; (no room for it: the caller left output untaken)
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_EARLY_WRITE
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    mov     edx, HTTPASM_QUIC_HANDSHAKE
    call    ha_tls_set_write
    jmp     .our_flight
.early_ended:
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_EARLY_WRITE
.our_flight:
    ; ---- our flight: change_cipher_spec (once, E.4: already out when we offered 0-RTT), then
    ; under our handshake key our Certificate and CertificateVerify when asked, and our Finished
    call    .ccs
    test    eax, eax
    jnz     .answer
    call    ha_tls_flight_begin
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ASKED
    jz      .our_finished
    xor     r14d, r14d                      ; the handshake's context: none
    xor     r15d, r15d
    call    .authenticate
    test    eax, eax
    jnz     .answer
.our_finished:
    lea     rsi, [rbx + httpasm_tls13_connection.client_handshake]
    call    .finished
    test    eax, eax
    jnz     .answer
    call    ha_tls_flight_end
    test    eax, eax
    jnz     .answer
    ; our application key; the resumption secret over ClientHello .. our Finished (4e's tickets)
    lea     rsi, [rbx + httpasm_tls13_connection.client_secret]
    mov     edx, HTTPASM_QUIC_APPLICATION
    call    ha_tls_set_write
    or      dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
    ; (M2 step 6) ECH rejected: our flight is queued, and the alert goes after it under the key
    ; just set (the server reads our application key once our Finished verified) - no session is
    ; kept from a connection that only triggers a retry (6.1.7)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jnz     .ech_required
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    lea     rdx, [rel cl_res]
    mov     ecx, 10
    lea     r9, [rbx + httpasm_tls13_connection.resumption]
    call    .derive_n
    ; a full handshake authenticated the server now: its sessions' chain starts here (4.7.1-15); a
    ; resumed one keeps the session's time (client_init copied it)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .authenticated_kept
    call    ha_tls_now                      ; (0 without a clock: no session is kept then anyway)
    mov     [rbx + httpasm_tls13_connection.authenticated], rax
.authenticated_kept:
    mov     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    mov     eax, TM_CONNECTED | TM_BOUNDARY ; the read key changed: the Finished ends its record
    jmp     .answer

.post:
    ; ---- after the handshake (KeyUpdate is tls/engine.asm's): a NewSessionTicket, or a
    ; post-handshake CertificateRequest when we offered post_handshake_auth - never on QUIC (M4
    ; step 3, RFC 9001 4.4-5: "clients MUST treat receipt of such messages as a connection error
    ; of type PROTOCOL_VIOLATION")
    cmp     eax, HTTPASM_TLS_NEW_SESSION_TICKET
    je      .ticket
    cmp     eax, HTTPASM_TLS_CERTIFICATE_REQUEST
    jne     .unexpected
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .violation
    ; (M5's client, C3d step 1) RFC 9113 9.2.3: "HTTP/2 clients MUST treat a TLS post-handshake
    ; CertificateRequest message as a connection error of type PROTOCOL_ERROR" (RFC 8740 3 before it) -
    ; refused as one never offered is, though the configuration offered post_handshake_auth for the
    ; connections that choose another protocol: a connection error, TLS's fatal alert, after which no
    ; HTTP/2 frame can follow (RFC 9113 5.4.1's GOAWAY is a SHOULD)
    mov     rdi, rbx
    call    ha_tls_is_h2                    ; (a leaf: rax, rdx)
    test    eax, eax
    jnz     .unexpected
    test    dword [rbx + httpasm_tls13_connection.flags], TF_POST_AUTH
    jz      .unexpected                     ; not offered (4.3.6-1#1 is the server's MUST NOT)
    lea     rdi, [rbp + CL_BLOCK]
    lea     rsi, [rbp + CL_CONTEXT]
    lea     rdx, [rbp + CL_CONTEXT_LENGTH]
    lea     rcx, [r12 + 4]
    lea     r8, [r13 - 4]
    call    httpasm_tls13_certificate_request_read
    test    eax, eax
    jnz     .answer
    ; after our close_notify we send nothing (6.1): the request goes unanswered, counted as a
    ; record that brought nothing
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .ignored
    call    .choose_scheme
    call    .choose_credential              ; (4f3)
    call    .choose_staple                  ; (7c)
    call    .compress_peer                  ; (4g: an empty context's answer may go compressed)
    ; the exchange's transcript (4.4): ClientHello .. our Finished, kept aside, + the request
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    lea     rsi, [rbx + httpasm_tls13_connection.transcript]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    call    .add
    ; under AES-GCM a KeyUpdate of ours goes first when the answer's records could pass the
    ; write key's limit (5.5), as send keeps the key from refusing data
    call    .answer_room
    test    eax, eax
    jnz     .answer
    mov     r14, [rbp + CL_CONTEXT]         ; our Certificate echoes its context
    mov     r15, [rbp + CL_CONTEXT_LENGTH]
    call    ha_tls_flight_begin
    call    .authenticate
    test    eax, eax
    jnz     .answer
    ; Finished under our current application traffic secret (4.4's Base Key for this mode)
    lea     rsi, [rbx + httpasm_tls13_connection.client_secret]
    call    .finished
    test    eax, eax
    jnz     .answer
    call    ha_tls_flight_end
    test    eax, eax
    jnz     .answer
    ; the transcript back to the handshake's (each exchange starts from it)
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    lea     rsi, [rbx + httpasm_tls13_connection.auth_base]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0   ; an answer is progress
    xor     eax, eax
    jmp     .answer
.ticket:
    ; a NewSessionTicket (4.7.1; 4e): read (its syntax: the reader's), then kept for the TICKET
    ; event - its ticket in place, its PSK made from our resumption secret, its lifetime,
    ; ticket_age_add and early_data's allowance (its other extensions ignored: 4.7.1's MUST)
    lea     rdi, [rbp + CL_BLOCK]
    lea     rsi, [r12 + 4]
    lea     rdx, [r13 - 4]
    lea     rcx, [rbp + CL_LIST]            ; (lifetime in the low half, age_add in the high)
    lea     r8, [rbp + CL_CONTEXT]          ; (the nonce: its length octet)
    lea     r9, [rbp + CL_LIST_LENGTH]      ; (the ticket: its uint16 length)
    call    httpasm_tls13_new_session_ticket_read
    test    eax, eax
    jnz     .answer
    ; a lifetime past seven days is a server breaking a MUST NOT (4.7.1; Go answers
    ; illegal_parameter so); 0 discards the ticket at once (4.7.1)
    mov     eax, [rbp + CL_LIST]
    cmp     eax, HTTPASM_TLS_TICKET_LIFETIME_MAX
    ja      .illegal
    test    eax, eax
    jz      .ignored
    ; kept, unless past our bound (TE_SESSION_TICKET_MAX: our hello's room) or the record's
    ; HTTPASM_TLS_TICKETS_PENDING already came: dropped, as a client that does not resume would
    mov     rsi, [rbp + CL_LIST_LENGTH]
    movzx   ecx, word [rsi]
    xchg    cl, ch
    cmp     ecx, TE_SESSION_TICKET_MAX
    ja      .ignored
    cmp     dword [rbx + httpasm_tls13_connection.tickets_pending], HTTPASM_TLS_TICKETS_PENDING
    jae     .ignored
    cmp     dword [rbx + httpasm_tls13_connection.tickets_pending], 0
    jne     .ticket_clocked
    call    ha_tls_now                      ; the record's first ticket: its age starts now
    test    rax, rax
    jz      .ignored                        ; (no clock: no session could be judged later)
    mov     [rbx + httpasm_tls13_connection.ticket_received], rax
.ticket_clocked:
    mov     eax, [rbx + httpasm_tls13_connection.tickets_pending]
    imul    eax, eax, httpasm_tls13_pending_size
    lea     r14, [rbx + httpasm_tls13_connection.tickets + rax]   ; the entry
    mov     rsi, [rbp + CL_LIST_LENGTH]
    movzx   ecx, word [rsi]
    xchg    cl, ch
    add     rsi, 2
    mov     [r14 + httpasm_tls13_pending.ticket], rsi
    mov     [r14 + httpasm_tls13_pending.length], rcx
    mov     rax, [rbp + CL_LIST]
    mov     [r14 + httpasm_tls13_pending.lifetime], eax
    shr     rax, 32
    mov     [r14 + httpasm_tls13_pending.age_add], eax
    xor     eax, eax
    bt      qword [rbp + CL_BLOCK_PRESENT], HTTPASM_TLS_EXT_EARLY_DATA
    jnc     .ticket_early
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_EARLY_DATA * 8]
    mov     eax, [rsi]                      ; max_early_data_size (the reader's check: 4 octets)
    bswap   eax
    ; (M4 step 3) on QUIC 0xffffffff alone (RFC 9001 4.6.1-2: "A client MUST treat receipt of a
    ; NewSessionTicket that contains an early_data extension with any other value as a
    ; connection error of type PROTOCOL_VIOLATION")
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    je      .ticket_early
    cmp     eax, 0xFFFFFFFF
    jne     .violation
.ticket_early:
    mov     [r14 + httpasm_tls13_pending.early], eax
    ; its PSK: HKDF-Expand-Label(resumption_secret, "resumption", ticket_nonce, Hash.length)
    sub     rsp, 16
    lea     rax, [r14 + httpasm_tls13_pending.psk]
    mov     [rsp], rax
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    mov     [rsp + 8], rax
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.resumption]
    lea     rdx, [rel cl_resumption]
    mov     ecx, 10
    mov     r8, [rbp + CL_CONTEXT]
    movzx   r9d, byte [r8]                  ; ticket_nonce<0..255>: its octets
    inc     r8
    call    httpasm_tls13_expand_label
    add     rsp, 16
    inc     dword [rbx + httpasm_tls13_connection.tickets_pending]
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0   ; a ticket is something
    mov     eax, TM_TICKET
    jmp     .answer
.ignored:
    inc     dword [rbx + httpasm_tls13_connection.ignored]
    cmp     dword [rbx + httpasm_tls13_connection.ignored], TE_IGNORED_MAX
    ja      .unexpected                     ; a flood of them (tls/engine.asm's bound)
    xor     eax, eax
    jmp     .answer

.ech_required:
    ; the outer handshake completed: the retry configs EncryptedExtensions brought, if any, are
    ; now the caller's (httpasm_tls13_ech); a handshake that failed before here hands over none
    mov     rax, [rbx + httpasm_tls13_connection.ech]
    mov     rax, [rax + ES_RETRY]
    mov     [rbx + httpasm_tls13_connection.ech_retry_length], rax
    mov     eax, -HTTPASM_TLS_ALERT_ECH_REQUIRED
    jmp     .answer
.unsupported_extension:
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_EXTENSION
    jmp     .answer
.missing:
    mov     eax, -HTTPASM_TLS_ALERT_MISSING_EXTENSION
    jmp     .answer
.no_protocol:
    mov     eax, -HTTPASM_TLS_ALERT_NO_APPLICATION_PROTOCOL
    jmp     .answer
.violation:
    mov     eax, -TE_QUIC_VIOLATION         ; (M4 step 3) a QUIC rule: PROTOCOL_VIOLATION
    jmp     .answer
.older:
    ; (M3 step 9) a ServerHello of TLS 1.2 or older (no supported_versions): tls/client12.asm's when
    ; our first hello offered TLS 1.2 (T2_OFFERED) - a retry settled TLS 1.3 (RFC 9846 4.1.4: the
    ; ServerHello after a HelloRetryRequest keeps its version), so after one it is refused too;
    ; and a hello that offered 0-RTT (TF_EARLY_OFFERED: its early data may already be out) fails
    ; the connection on a TLS 1.2 answer (RFC 9846 E.3: a client that attempts 0-RTT MUST fail a
    ; connection whose ServerHello is TLS 1.2's or older - protocol_version)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .protocol_version
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .protocol_version
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_OFFERED
    jnz     .protocol_version
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls12_client_hello           ; -> eax = TM_* flags, or minus an alert
    jmp     .answer
.hello_request:
    ; (M3 step 9) a HelloRequest before the ServerHello: with TLS 1.2 offered (T2_OFFERED) and no
    ; retry behind us (a retry settled TLS 1.3), the server may be TLS 1.2's, whose HelloRequest
    ; "can be sent at any time" and is ignored by a client in the middle of a handshake (RFC 5246
    ; 7.4, 7.4.1.1 - as OpenSSL's client ignores one before its ServerHello): tls/client12.asm's
    ; rule - an empty body (decode_error otherwise), never in the transcript, counted among the
    ; records that bring nothing. Without TLS 1.2 offered, a type TLS 1.3 reserves (RFC 9846 B):
    ; unexpected_message
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .unexpected
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .unexpected
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls12_client_message         ; -> eax = 0, or minus an alert
    jmp     .answer
.protocol_version:
    mov     eax, -HTTPASM_TLS_ALERT_PROTOCOL_VERSION
    jmp     .answer
.decrypt_error:
    mov     eax, -HTTPASM_TLS_ALERT_DECRYPT_ERROR
    jmp     .answer
.decode:
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .answer
.illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .answer
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jmp     .answer
.unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
.answer:
    ; the frame wiped (the exchange's secret, the early and derived secrets, the MACs, our
    ; signature's copy), eax kept
    mov     r8d, eax
    mov     rdi, rbp
    xor     eax, eax
    mov     ecx, CL_FRAME
    rep     stosb
    mov     eax, r8d
    add     rsp, CL_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .ech_settle: (4f5, RFC 9849 6.1.4) the ServerHello or HelloRetryRequest at r12 (r13 octets, read
; into CL_HELLO, its suite's hash set by .suite_hash) settles ECH. Without an offer, the state
; "none" (GREASE is no offer, 6.2.1). Offering it, unless a retry already rejected it: a retry
; accepts when its encrypted_client_hello (8 octets: the reader's check) is the confirmation over
; message_hash(ClientHelloInner1) and the retry with those octets zeroed (7.2.1), and rejects
; without one or with another; a ServerHello accepts when its random's last 8 octets are the
; confirmation over the inner transcript and it with them zeroed (7.2), else rejects - after a
; retry that accepted, illegal_parameter (6.1.5). Rejected, the outer hello's transcript under the
; suite's hash becomes the handshake's; then a ServerHello taking a PSK is illegal_parameter (6.1.2:
; the outer hello offered a GREASE one). Octets zeroed are put back, and the transcript after a
; retry's confirmation, before anything reads them again. -> eax = 0, or minus an alert. Called
; from the body (rsp 8 below 16-aligned: realigned for the calls).
.ech_settle:
    sub     rsp, 8
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_OFFERED
    jnz     .ech_offered
    mov     byte [rbx + httpasm_tls13_connection.ech_state], HTTPASM_TLS_ECH_NONE + 1
    jmp     .ech_fine
.ech_offered:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jnz     .ech_outer                      ; a retry settled it: the outer handshake
    cmp     byte [rbp + CL_HELLO + httpasm_tls13_hello.retry], 0
    jne     .ech_retry
    ; a ServerHello: random[24..32) set aside and zeroed; the confirmation over .transcript (the
    ; inner hellos', under the suite's hash) and the message; the octets put back
    mov     rax, [r12 + 4 + 2 + 24]
    mov     [rbp + CL_MESSAGE], rax
    mov     qword [r12 + 4 + 2 + 24], 0
    lea     rdi, [rbp + CL_VERIFY]
    mov     rsi, r12
    mov     rdx, r13
    lea     rcx, [rbx + httpasm_tls13_connection.client_random]   ; (ClientHelloInner's)
    xor     r8d, r8d
    lea     r9, [rbx + httpasm_tls13_connection.transcript]
    call    ha_tls_ech_confirm
    mov     rax, [rbp + CL_MESSAGE]
    mov     [r12 + 4 + 2 + 24], rax
    xor     rax, [rbp + CL_VERIFY]          ; (the verdict alone published: the confirmation is
    HA_DECLASSIFY rax                       ;  derived from our inner random, which the network
    test    rax, rax                        ;  never saw; whether it matched shows in all we do next)
    jz      .ech_accepted
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_HRR
    jnz     .ech_illegal                    ; the retry accepted; this ServerHello does not (6.1.5)
    jmp     .ech_rejected
.ech_retry:
    bt      qword [rbp + CL_PRESENT], HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO
    jnc     .ech_rejected
    ; message_hash(ClientHelloInner1) made in .transcript (kept in CL_SECRET, free at a retry,
    ; and put back: the retry's own message_hash follows, of the hello settled on)
    lea     rdi, [rbp + CL_SECRET]
    lea     rsi, [rbx + httpasm_tls13_connection.transcript]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    call    ha_tls_transcript_init
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    shl     eax, 24
    or      eax, HTTPASM_TLS_MESSAGE_HASH   ; FE 00 00 Hash.length
    mov     [rbp + CL_MESSAGE], eax
    lea     rsi, [rbp + CL_MESSAGE]
    mov     edx, 4
    call    ha_tls_transcript_add
    lea     rsi, [rbp + CL_HASH]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    call    ha_tls_transcript_add
    mov     rsi, [rbp + CL_DATA + HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO * 8]
    mov     rax, [rsi]                      ; its 8 octets set aside, zeroed
    mov     [rbp + CL_MESSAGE + 8], rax
    mov     qword [rsi], 0
    lea     rdi, [rbp + CL_VERIFY]
    mov     rsi, r12
    mov     rdx, r13
    lea     rcx, [rbx + httpasm_tls13_connection.client_random]
    mov     r8d, 1
    lea     r9, [rbx + httpasm_tls13_connection.transcript]
    call    ha_tls_ech_confirm
    mov     rsi, [rbp + CL_DATA + HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO * 8]
    mov     rax, [rbp + CL_MESSAGE + 8]
    mov     [rsi], rax                      ; put back
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    lea     rsi, [rbp + CL_SECRET]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb                           ; and ClientHelloInner1's transcript
    xor     rax, [rbp + CL_VERIFY]
    HA_DECLASSIFY rax                       ; (the verdict alone published, as the ServerHello's)
    test    rax, rax
    jnz     .ech_rejected
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ECH_HRR
.ech_accepted:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ECH_ACCEPTED
    mov     byte [rbx + httpasm_tls13_connection.ech_state], HTTPASM_TLS_ECH_ACCEPTED + 1
    jmp     .ech_fine
.ech_rejected:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    mov     byte [rbx + httpasm_tls13_connection.ech_state], HTTPASM_TLS_ECH_REJECTED + 1
    ; (M2 step 6, RFC 9850 2.1) the outer hello is the handshake's now: its random is the one the
    ; key log names the handshake by ("Otherwise, the Random field from the Outer ClientHello
    ; MUST be used") - .client_random kept the inner hello's, right only when ECH is accepted;
    ; nothing else reads it past here (a second outer hello takes its random from ES_RANDOM)
    mov     rsi, [rbx + httpasm_tls13_connection.ech]
%assign k 0
%rep 4
    mov     rax, [rsi + ES_RANDOM + k]
    mov     [rbx + httpasm_tls13_connection.client_random + k], rax
%assign k k + 8
%endrep
    mov     rsi, [rbx + httpasm_tls13_connection.ech]   ; the outer hello's transcript: the suite's hash's
    add     rsi, ES_OUTER256
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    jne     .ech_outer_copy
    add     rsi, ES_OUTER384 - ES_OUTER256
.ech_outer_copy:
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
.ech_outer:
    ; the outer handshake: a ServerHello taking a PSK took the outer hello's GREASE one (6.1.2)
    cmp     byte [rbp + CL_HELLO + httpasm_tls13_hello.retry], 0
    jne     .ech_fine
    bt      qword [rbp + CL_PRESENT], HTTPASM_TLS_EXT_PRE_SHARED_KEY
    jc      .ech_illegal
.ech_fine:
    xor     eax, eax
    jmp     .ech_out
.ech_illegal:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
.ech_out:
    add     rsp, 8
    ret

; .suite_hash: dx = the suite the server chose: .suite, .hash and .hash_length set; under
; SHA-384 the first hello's SHA-384 transcript (.auth_base) becomes the transcript. A leaf:
; clobbers rcx, rsi, rdi.
.suite_hash:
    mov     [rbx + httpasm_tls13_connection.suite], dx
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA256
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 32
    cmp     edx, HTTPASM_TLS_AES_256_GCM_SHA384
    jne     .suite_done
    mov     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    mov     byte [rbx + httpasm_tls13_connection.hash_length], 48
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    lea     rsi, [rbx + httpasm_tls13_connection.auth_base]
    mov     ecx, httpasm_sha512_ctx_size
    rep     movsb
.suite_done:
    ret

; .wipe_private: our shares' private parts zeroed in the peer-chain span: the first hello's
; together (a retry's single share is never larger than the most one group takes, which
; client_init bounded by max_message too: the larger of the two is zeroed). Calls a leaf:
; clobbers rax, rcx, rdx, rdi, r8, r9.
.wipe_private:
    mov     r9, [rbx + httpasm_tls13_connection.config]
    xor     r8d, r8d                        ; the octets
    push    r10
    xor     r10d, r10d                      ; the place
.wipe_next:
    movzx   edi, word [r9 + httpasm_tls13_client_config.groups + r10 * 2]
    call    ha_tls_kex_client_length
    cmp     r10d, [r9 + httpasm_tls13_client_config.share_count]
    jae     .wipe_single
    add     r8, rdx
    jmp     .wipe_more
.wipe_single:
    cmp     r8, rdx
    cmovb   r8, rdx                         ; (a retry's group: its own size, if larger)
.wipe_more:
    inc     r10d
    cmp     r10d, [r9 + httpasm_tls13_client_config.group_count]
    jb      .wipe_next
    pop     r10
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    mov     rcx, r8
    xor     eax, eax
    rep     stosb
    ret

; .choose_scheme: the CertificateRequest at CL_BLOCK (its signature_algorithms, required by the
; reader): its first scheme our key makes (4.5.2-15: one of its list; the requester's order) into
; .own_scheme, or 0 (no key, or none in common: we decline with an empty Certificate, 4.5.1-3#2).
; A leaf: clobbers rax, rcx, rdx, rsi, r8.
.choose_scheme:
    mov     word [rbx + httpasm_tls13_connection.own_scheme], 0
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r8, [rax + httpasm_tls13_client_config.schemes]
    test    r8, r8
    jz      .chosen                         ; no key
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS * 8]
    movzx   ecx, word [rsi]
    xchg    cl, ch                          ; the list's octets (checked: pairs, one at least)
    add     rsi, 2
.choose_next:
    test    ecx, ecx
    jz      .chosen
    movzx   eax, word [rsi]
    xchg    al, ah
    call    .scheme_bit
    test    eax, eax
    js      .choose_skip
    bt      r8, rax
    jc      .choose_found
.choose_skip:
    add     rsi, 2
    sub     ecx, 2
    jmp     .choose_next
.choose_found:
    movzx   eax, word [rsi]
    xchg    al, ah
    mov     [rbx + httpasm_tls13_connection.own_scheme], ax
.chosen:
    ret

; .choose_credential: (4f3, RFC 9345 4.1.2) after .choose_scheme, for the CertificateRequest at
; CL_BLOCK: our delegated credential in place of our key when the request carries
; delegated_credential listing our dc_cert_verify_algorithm, its signature_algorithms list our
; credential's algorithm (4.1.2-4#1), and - by our clock, when we have one - the credential has
; not expired and expires within the maximum validity period (the server judges it so): TF_OWN_DC
; set and .own_scheme its dc_cert_verify_algorithm. Otherwise TF_OWN_DC clear and our key as
; .choose_scheme chose (4.1.2-2#2: without the extension, never the credential). Called from the
; body (rsp 8 below 16-aligned: realigned for the clock's call); keeps the callee-saved registers.
.choose_credential:
    sub     rsp, 8
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_OWN_DC
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_client_config.dc], 0
    je      .credential_done
    bt      qword [rbp + CL_BLOCK_PRESENT], HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL
    jnc     .credential_done
    movzx   edx, word [rax + httpasm_tls13_client_config.dc_schemes]       ; dc_cert_verify_algorithm
    xchg    dl, dh                          ; big-endian, as the lists hold it
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL * 8]
    call    .credential_listed
    jne     .credential_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    movzx   edx, word [rax + httpasm_tls13_client_config.dc_schemes + 2]   ; its algorithm
    xchg    dl, dh
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS * 8]
    call    .credential_listed
    jne     .credential_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_client_config.time], 0
    je      .credential_take                ; no clock: the server's alone judges its time
    call    ha_tls_now
    test    rax, rax
    jz      .credential_done                ; (unreadable: our key instead)
    xor     edx, edx
    mov     ecx, 1000
    div     rcx                             ; seconds
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rdx, [rcx + httpasm_tls13_client_config.dc_expiry]
    cmp     rax, rdx
    jg      .credential_done                ; expired
    add     rax, HTTPASM_TLS_DC_VALIDITY_MAX
    cmp     rdx, rax
    jg      .credential_done                ; past the maximum validity period
.credential_take:
    or      dword [rbx + httpasm_tls13_connection.flags], TF_OWN_DC
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     eax, [rax + httpasm_tls13_client_config.dc_schemes]
    mov     [rbx + httpasm_tls13_connection.own_scheme], ax
.credential_done:
    add     rsp, 8
    ret

; .choose_staple: (7c, RFC 9846 4.5.1.1-3) for the CertificateRequest at CL_BLOCK: our stapled twin
; when the request carries status_request (xc_status: empty) and our configuration made one (our
; chain's responses given at init) - TS_OWN set; otherwise TS_OWN clear (the client "opts to send":
; never unasked). (8c) Likewise our SCT twin: TS_CT_OWN when the request carries
; signed_certificate_timestamp (xc_sct: empty) and our configuration has an SCT list - RFC 6962
; 3.3.1's rule, only to a peer that asked. Each request chooses anew. A leaf: clobbers rax.
.choose_staple:
    and     byte [rbx + httpasm_tls13_connection.staple], ~(TS_OWN | TS_CT_OWN)
    bt      qword [rbp + CL_BLOCK_PRESENT], HTTPASM_TLS_EXT_STATUS_REQUEST
    jnc     .staple_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_client_config.stapled], 0
    je      .staple_done                    ; asked, and nothing of ours to staple
    or      byte [rbx + httpasm_tls13_connection.staple], TS_OWN
.staple_done:
    bt      qword [rbp + CL_BLOCK_PRESENT], HTTPASM_TLS_EXT_SCT
    jnc     .sct_done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    cmp     qword [rax + httpasm_tls13_client_config.scts], 0
    je      .sct_done                       ; asked, and no list of ours
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_OWN
.sct_done:
    ret

; .own_variant: (4f3, 7c, 8c) rbx = the connection -> rax = our Certificate message's offset from
; the configuration's .certificate and rdx = its octets - variant TF_OWN_DC + 2 TS_OWN + 4
; TS_CT_OWN (ha_tls_config_variant: the plain message, the credential's, their stapled twins, and
; the SCT twins of the four; each flag set only for what init made) - and rdi = the
; configuration. A leaf (a tail call into the helper): clobbers rax, rcx, rdx, rdi, r8, r9.
.own_variant:
    xor     eax, eax
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OWN_DC
    setnz   al
    test    byte [rbx + httpasm_tls13_connection.staple], TS_OWN
    jz      .own_variant_sct
    add     eax, 2
.own_variant_sct:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_OWN
    jz      .own_variant_known
    add     eax, 4
.own_variant_known:
    mov     rdi, [rbx + httpasm_tls13_connection.config]
    jmp     ha_tls_config_variant           ; (its ret returns to our caller)

; .compress_peer: (4g) the CertificateRequest at CL_BLOCK: the algorithms its compress_certificate
; lists that we know into .peer_compress (0 without the extension: our answer then goes as it
; is). Called from the body; ha_tls_compress_listed is a leaf (no alignment needed). Clobbers
; rax, rcx, rdx, rsi.
.compress_peer:
    xor     eax, eax
    bt      qword [rbp + CL_BLOCK_PRESENT], HTTPASM_TLS_EXT_COMPRESS_CERTIFICATE
    jnc     .compress_known
    mov     rsi, [rbp + CL_BLOCK_DATA + HTTPASM_TLS_EXT_COMPRESS_CERTIFICATE * 8]
    call    ha_tls_compress_listed          ; (the reader checked its syntax: xc_compression)
.compress_known:
    mov     [rbx + httpasm_tls13_connection.peer_compress], al
    ret

; .credential_listed: dx = a SignatureScheme (big-endian), rsi = a SignatureSchemeList's extension
; data (its uint16 length, then the pairs: the reader checked them whole) -> ZF set when it is
; listed. A leaf: clobbers rcx, rsi.
.credential_listed:
    movzx   ecx, word [rsi]
    xchg    cl, ch
    add     rsi, 2
.credential_next:
    test    ecx, ecx
    jz      .credential_absent
    cmp     [rsi], dx
    je      .credential_found
    add     rsi, 2
    sub     ecx, 2
    jmp     .credential_next
.credential_absent:
    or      ecx, 1                          ; (ZF clear: not there)
.credential_found:
    ret

; .scheme_bit: eax = a SignatureScheme -> eax = its HTTPASM_TLS_SCHEME_BIT_*, or -1 for one the
; engine does not make. A leaf: clobbers rdx.
.scheme_bit:
    lea     edx, [rax - HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256]
    cmp     edx, 2
    jbe     .bit_rsae                       ; 0x0804-0x0806: bits 0-2
    lea     edx, [rax - HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256]
    cmp     edx, 2
    jbe     .bit_pss                        ; 0x0809-0x080B: bits 3-5
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256
    je      .bit_p256
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384
    je      .bit_p384
    cmp     eax, HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512
    je      .bit_p521
    cmp     eax, HTTPASM_TLS_SCHEME_ED25519
    je      .bit_ed25519
    cmp     eax, HTTPASM_TLS_SCHEME_ED448
    je      .bit_ed448
    mov     eax, -1
    ret
.bit_rsae:
    mov     eax, edx
    ret
.bit_pss:
    lea     eax, [rdx + HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA256]
    ret
.bit_p256:
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP256R1_SHA256
    ret
.bit_p384:
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP384R1_SHA384
    ret
.bit_p521:
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP521R1_SHA512
    ret
.bit_ed25519:
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ED25519
    ret
.bit_ed448:
    mov     eax, HTTPASM_TLS_SCHEME_BIT_ED448
    ret

; .authenticate: r14 = a request's context, r15 = its octets (0 for the handshake's): our
; Certificate in the open flight, its context the request's - the configuration's message when
; .own_scheme names a scheme (its empty context replaced), an empty certificate_list when we
; decline (no key, or no scheme in common) - and with certificates our CertificateVerify over
; the transcript through it (ha_tls_sign under .own_scheme, the client's context string) ->
; eax = 0 or minus an alert. (4g) With certificates and an empty context, the configuration's
; CompressedCertificate goes in the Certificate's place when the request's compress_certificate
; listed an algorithm we made one in (ha_tls_compress_choose: the smallest; .compress_sent says
; which); a request's own context is not in the messages init made, so its answer goes as it is
; (RFC 8879 4's MAY), as a declining one does. Called from the body (rsp then 8 below
; 16-aligned: realigned here); keeps r12-r15.
.authenticate:
    sub     rsp, 8
    mov     byte [rbx + httpasm_tls13_connection.compress_sent], 0
    cmp     word [rbx + httpasm_tls13_connection.own_scheme], 0
    je      .decline
    test    r15, r15
    jnz     .plain_answer                   ; (a context of its own: none of init's messages)
    call    ha_tls_compress_choose          ; -> rsi, rdx: the message (rdx 0: none to send)
    test    rdx, rdx
    jz      .plain_answer
    call    .put                            ; the transcript takes it as it goes (RFC 8879 4)
    test    eax, eax
    jnz     .authenticated
    jmp     .our_verify
.plain_answer:
    ; the configuration's message: header, its empty context's octet, then its certificate_list
    ; (from octet 5); ours carries the request's context instead - (4f3) with TF_OWN_DC the
    ; second message, our leaf's entry carrying our credential; (7c) with TS_OWN their stapled
    ; twin; (8c) with TS_CT_OWN its SCT twin (.own_variant)
    call    .own_variant                    ; -> rdx = its octets
    mov     rcx, rdx
.own_length:
    lea     rax, [rcx + r15 - 4]            ; the body's octets with the context
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE
    mov     [rbp + CL_MESSAGE], eax
    mov     [rbp + CL_MESSAGE + 4], r15b
    lea     rsi, [rbp + CL_MESSAGE]
    mov     edx, 5
    call    .put
    test    eax, eax
    jnz     .authenticated
    test    r15, r15
    jz      .our_list
    mov     rsi, r14
    mov     rdx, r15
    call    .put
    test    eax, eax
    jnz     .authenticated
.our_list:
    call    .own_variant                    ; -> rax = its offset, rdx = its octets, rdi = the
    mov     rsi, [rdi + httpasm_tls13_client_config.certificate]    ; configuration
    add     rsi, rax                        ; (4f3, 7c: the variant's message)
.plain_list:
    add     rsi, 5
    sub     rdx, 5
    call    .put
    test    eax, eax
    jnz     .authenticated
.our_verify:
    ; CertificateVerify (4.4.3) over the transcript through our Certificate (or 4g's
    ; CompressedCertificate: the message as it went)
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    lea     rdi, [rbp + CL_SIGNATURE]
    lea     rsi, [rbp + CL_HASH]
    movzx   edx, word [rbx + httpasm_tls13_connection.own_scheme]
    call    ha_tls_sign
    test    rax, rax
    js      .authenticated
    mov     ecx, eax                        ; the signature's octets
    lea     eax, [rcx + 4]
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE_VERIFY
    mov     [rbp + CL_MESSAGE], eax
    movzx   eax, word [rbx + httpasm_tls13_connection.own_scheme]
    xchg    al, ah
    mov     [rbp + CL_MESSAGE + 4], ax
    mov     eax, ecx
    xchg    al, ah
    mov     [rbp + CL_MESSAGE + 6], ax
    mov     [rbp + CL_LIST_LENGTH], rcx     ; (kept over the call)
    lea     rsi, [rbp + CL_MESSAGE]
    mov     edx, 8
    call    .put
    test    eax, eax
    jnz     .authenticated
    lea     rsi, [rbp + CL_SIGNATURE]
    mov     rdx, [rbp + CL_LIST_LENGTH]
    call    .put
    jmp     .authenticated
.decline:
    ; an empty Certificate: header, the context, a certificate_list of no octets
    lea     eax, [r15 + 4]                  ; the body: the context's octet and itself, the list's 3
    bswap   eax
    mov     al, HTTPASM_TLS_CERTIFICATE
    mov     [rbp + CL_MESSAGE], eax
    mov     [rbp + CL_MESSAGE + 4], r15b
    lea     rsi, [rbp + CL_MESSAGE]
    mov     edx, 5
    call    .put
    test    eax, eax
    jnz     .authenticated
    test    r15, r15
    jz      .empty_list
    mov     rsi, r14
    mov     rdx, r15
    call    .put
    test    eax, eax
    jnz     .authenticated
.empty_list:
    mov     dword [rbp + CL_MESSAGE], 0     ; certificate_list<0..2^24-1>: 00 00 00
    lea     rsi, [rbp + CL_MESSAGE]
    mov     edx, 3
    call    .put
.authenticated:
    add     rsp, 8
    ret

; .answer_room: before a post-handshake answer, the write key's room for its records (RFC 9846
; 5.5): under AES-GCM, when the records the answer may take - our Certificate message and
; CL_ANSWER_SLACK, in records of the key's content size, rounded up, and two to spare as
; httpasm_tls13_send keeps - would pass HTTPASM_TLS_GCM_RECORDS, our KeyUpdate (not requesting
; the server's) moves us to the next key first; the server takes a KeyUpdate before an answer
; begins (4.7.2: not between its messages). Without it, a client that had sent close to 2^24.5
; records would fail its answer with internal_error where send would have updated its key.
; ChaCha20-Poly1305's 2^64 - 1 records no connection reaches. -> eax = 0, or
; -HTTPASM_TLS_ALERT_INTERNAL_ERROR when the KeyUpdate does not fit the output (no room: the
; answer could not have either). Realigns as .add does; keeps r12-r15.
.answer_room:
    xor     eax, eax
    cmp     word [rbx + httpasm_tls13_connection.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .room_done
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     rax, [rcx + httpasm_tls13_client_config.certificate_length]
    add     rax, CL_ANSWER_SLACK
    cmp     qword [rcx + httpasm_tls13_client_config.dc], 0
    je      .room_counted
    add     rax, [rcx + httpasm_tls13_client_config.dc_length]   ; (4f3: the credential's message,
    add     rax, 4                                               ; the larger)
.room_counted:
    mov     ecx, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
    dec     ecx                             ; a record's content: the limit less the type octet
    xor     edx, edx
    div     rcx                             ; (the limit is 64 at least: no division by 0)
    add     rax, 3                          ; rounded up, and the two send keeps to spare
    add     rax, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.sequence]
    cmp     rax, HTTPASM_TLS_GCM_RECORDS
    jbe     .room_kept
    sub     rsp, 8
    xor     esi, esi                        ; update_not_requested
    call    ha_tls_key_update_send
    add     rsp, 8
    test    eax, eax
    jz      .room_done
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    ret
.room_kept:
    xor     eax, eax
.room_done:
    ret

; .finished: rsi = the Base Key (our handshake traffic secret, or after the handshake our current
; application one): our Finished over the transcript, into the open flight -> eax = 0 or minus an
; alert. Called from the body (realigns as .authenticate does); keeps r12-r15.
.finished:
    sub     rsp, 8
    mov     [rbp + CL_LIST], rsi            ; (kept over the hash)
    lea     rdi, [rbp + CL_HASH]
    call    ha_tls_transcript_hash
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    mov     rsi, [rbp + CL_LIST]
    lea     rdx, [rbp + CL_HASH]
    lea     rcx, [rbp + CL_MESSAGE + 4]
    call    httpasm_tls13_finished
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    shl     eax, 24
    or      eax, HTTPASM_TLS_FINISHED       ; 14 00 00 Hash.length
    mov     [rbp + CL_MESSAGE], eax
    lea     rsi, [rbp + CL_MESSAGE]
    movzx   edx, byte [rbx + httpasm_tls13_connection.hash_length]
    add     edx, 4
    call    .put
    add     rsp, 8
    ret

; .put: rsi = octets, rdx = their count: published (our messages go out as built: a
; CertificateVerify's signature and a Finished's verify_data come from secrets), into the
; transcript and the flight -> eax = 0 or minus an alert. Called with rsp 8 below 16-aligned
; (from .authenticate and .finished, which realigned): realigned here; keeps r12-r15.
.put:
    HA_DECLASSIFY_MEM rsi, rdx              ; (public by design: a message we send)
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12, rsi
    mov     r13, rdx
    call    ha_tls_transcript_add
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_flight_put
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; .add: the message being handled (r12, r13) into the transcript. Called from the body (rsp 8
; below 16-aligned: realigned here); keeps r12-r15.
.add:
    sub     rsp, 8
    mov     rsi, r12
    mov     rdx, r13
    call    ha_tls_transcript_add
    add     rsp, 8
    ret

; .ccs: our one change_cipher_spec record (Appendix E.4), unless it went already -> eax = 0 or
; minus an alert. Realigns as .add does.
.ccs:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CCS_SENT
    jnz     .ccs_sent
    sub     rsp, 8
    mov     esi, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    lea     rdx, [rel cl_ccs]
    mov     ecx, 1
    xor     r8d, r8d
    call    ha_tls_out_plain
    add     rsp, 8
    test    eax, eax
    jnz     .ccs_done
    or      dword [rbx + httpasm_tls13_connection.flags], TF_CCS_SENT
.ccs_sent:
    xor     eax, eax
.ccs_done:
    ret

; .derive / .derive_n: rdx = a label (12 octets; .derive_n: ecx octets), r9 = out: Derive-Secret
; (the connection's .secret, the label, the transcript hash at CL_HASH). Realigns as .add does.
.derive:
    mov     ecx, 12
.derive_n:
    sub     rsp, 8
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.secret]
    lea     r8, [rbp + CL_HASH]
    call    httpasm_tls13_derive_secret
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls13_session_save(const httpasm_tls13_connection *c, size_t index,
;                                    uint8_t *out, size_t capacity)
;   A client's session (4e) made from the index-th ticket the last TICKET event reported (its
;   length field: how many; valid until the next httpasm_tls13_receive, which also forgets
;   them, and only while that call's input stays as it was: a pending ticket's .ticket may point
;   into it): HTTPASM_TLS_SESSION_HEADER octets - the suite, the ticket's lifetime, ticket_age_add
;   and 0-RTT allowance, when it came, its PSK, the server's leaf certificate's SHA-256 (this
;   connection's, or the session it resumed carried), and 4f's server_name and protocol hashes
;   and the server's record_size_limit, and 6f's validation (HTTPASM_TLS_TICKET_VERIFIED in the
;   flags when the engine validated the server's chain - here or behind the session resumed -
;   and the reference identity's hash; 8b: HTTPASM_TLS_TICKET_CT beside it when the engine judged
;   that chain's SCTs compliant, likewise) - then the ticket, into out[0..capacity),
;   for httpasm_tls13_client_init to resume with. (M3 step 9) A TLS 1.2 connection's: the session
;   the server's NewSessionTicket made (the CONNECTED event's HTTPASM_TLS_EVENT_SESSION, index 0),
;   HTTPASM_TLS_TICKET_TLS12 in its flags, its PSK the 48-octet master secret, no 0-RTT. Returns
;   its octets; 0 when there is no such
;   ticket (index past the count, no TICKET event since the last call, a server connection); or
;   minus the octets it needs when capacity is too small (nothing written). The session holds the
;   PSK, a secret: the caller keeps it as it keeps keys, and wipes it. A leaf: clobbers rax, rcx,
;   rdx, rsi, rdi, r8-r10.
; -----------------------------------------------------------------------------
global httpasm_tls13_session_save:function (httpasm_tls13_session_save.end - httpasm_tls13_session_save)
align 16
httpasm_tls13_session_save:
    xor     eax, eax
    test    dword [rdi + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .done
    mov     r8d, [rdi + httpasm_tls13_connection.tickets_pending]
    cmp     rsi, r8
    jae     .done                           ; no such ticket (none since the last call)
    imul    r8, rsi, httpasm_tls13_pending_size
    lea     r8, [rdi + httpasm_tls13_connection.tickets + r8]   ; the entry
    mov     r9, [r8 + httpasm_tls13_pending.length]
    lea     rax, [r9 + HTTPASM_TLS_SESSION_HEADER]
    cmp     rcx, rax
    jb      .short
    mov     r10, rax                        ; the answer
    ; the header (native order: only this library reads it)
    mov     byte [rdx + CS_VERSION], HTTPASM_TLS_SESSION_VERSION
    xor     eax, eax
    cmp     dword [r8 + httpasm_tls13_pending.early], 0
    je      .flags
    mov     al, HTTPASM_TLS_TICKET_EARLY_DATA
.flags:
    cmp     byte [rdi + httpasm_tls13_connection.verified], 0
    je      .flags_set
    or      al, HTTPASM_TLS_TICKET_VERIFIED ; (6f) the engine validated the server's chain
    ; (8b) and judged its SCTs compliant - here (TS_CT_COMPLIANT), or behind the session resumed
    ; (verified 2, its flags' CT): a configuration with ct_logs resumes only so
    test    byte [rdi + httpasm_tls13_connection.staple], TS_CT_COMPLIANT
    jnz     .ct_compliant
    cmp     byte [rdi + httpasm_tls13_connection.verified], 2
    jne     .flags_set
    test    byte [rdi + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_CT
    jz      .flags_set
.ct_compliant:
    or      al, HTTPASM_TLS_TICKET_CT
.flags_set:
    ; (M3 step 9) a TLS 1.2 connection's session: HTTPASM_TLS_TICKET_TLS12 - resumed by TLS 1.2's
    ; session_ticket alone, its PSK the master secret
    test    byte [rdi + httpasm_tls13_connection.tls12], T2_ON
    jz      .version_flagged
    or      al, HTTPASM_TLS_TICKET_TLS12
.version_flagged:
    mov     [rdx + CS_FLAGS], al
    movzx   eax, word [rdi + httpasm_tls13_connection.suite]
    mov     [rdx + CS_SUITE], ax
    mov     eax, [r8 + httpasm_tls13_pending.lifetime]
    mov     [rdx + CS_LIFETIME], eax
    mov     eax, [r8 + httpasm_tls13_pending.age_add]
    mov     [rdx + CS_AGE_ADD], eax
    mov     eax, [r8 + httpasm_tls13_pending.early]
    mov     [rdx + CS_EARLY], eax
    mov     rax, [rdi + httpasm_tls13_connection.ticket_received]
    mov     [rdx + CS_RECEIVED], rax
    xor     eax, eax
    mov     [rdx + CS_PSK_LENGTH], rax      ; (its octet, the limit and the rest: zero)
    movzx   eax, byte [rdi + httpasm_tls13_connection.hash_length]
    test    byte [rdi + httpasm_tls13_connection.tls12], T2_ON
    jz      .psk_sized
    mov     eax, 48                         ; (M3 step 9: TLS 1.2's master secret, whatever the hash)
.psk_sized:
    mov     [rdx + CS_PSK_LENGTH], al
    movzx   eax, word [rdi + httpasm_tls13_connection.peer_limit]
    mov     [rdx + CS_LIMIT], ax            ; (4f: the server's limit, 0-RTT's bound)
    ; the PSK (48 octets of room: SHA-256's 32 used, the rest zero as the entry holds it)
    push    rdi
    lea     rsi, [r8 + httpasm_tls13_pending.psk]
    lea     rdi, [rdx + CS_PSK]
    mov     ecx, 48
    rep     movsb
    pop     rdi
    push    rdi
    lea     rsi, [rdi + httpasm_tls13_connection.resumed_leaf]
    lea     rdi, [rdx + CS_LEAF]
    mov     ecx, 32
    rep     movsb
    pop     rdi
    mov     rax, [rdi + httpasm_tls13_connection.authenticated]
    mov     [rdx + CS_AUTHENTICATED], rax
    push    rdi                             ; (4f: the name and the protocol, as one copy)
    lea     rsi, [rdi + httpasm_tls13_connection.name_hash]
    lea     rdi, [rdx + CS_SERVER_NAME]
    mov     ecx, 64
    rep     movsb
    pop     rdi
    ; (6f) the reference identity's hash the validation held the server to (zeros without a
    ; validation room: the configuration has no trust store)
    xor     eax, eax
    mov     rsi, [rdi + httpasm_tls13_connection.verify]
    test    rsi, rsi
    jz      .identity_zero
%assign k 0
%rep 4
    mov     rax, [rsi + VS_HASH + k]
    mov     [rdx + CS_IDENTITY + k], rax
%assign k k + 8
%endrep
    jmp     .identity_set
.identity_zero:
%assign k 0
%rep 4
    mov     [rdx + CS_IDENTITY + k], rax
%assign k k + 8
%endrep
.identity_set:
    mov     eax, r9d
    mov     [rdx + CS_TICKET_LENGTH], ax
    mov     rsi, [r8 + httpasm_tls13_pending.ticket]
    lea     rdi, [rdx + CS_TICKET]
    mov     rcx, r9
    rep     movsb
    mov     rax, r10
.done:
    ret
.short:
    neg     rax                             ; minus the octets it needs
    ret
.end:
